"""In-process OpenAI-compatible chat + meta-tool proxy for daweb.

Replaces direct browser-to-LLM calls with a server-side loop that:
- Solves browser CORS and keeps LLM API keys out of browser storage.
- Exposes the exact 5 harness meta-tools (``tools_search``, ``tools_execute``,
  ``memory_search``, ``memory_recall``, ``scratch_search``) as native OpenAI
  function-calling tools — no MCP JSON-RPC framing or ``TextContent`` double-
  encoding hop inside the same process.
- Dispatches tool calls through an injected ``dispatch_fn`` wired directly to
  ``APIGateway``'s shared ``ToolRegistry`` / ``MemoryService`` /
  ``ToolBudget`` / ``scratch_store`` handlers.
- Streams structured SSE events (``user_message``, ``tool_call``,
  ``tool_result``, ``assistant_message``, ``error``, ``done``) and persists
  every turn (including tool calls/results) into ``ChatSessionStore``.
"""
#TODO: COME BACK LATER AND DECIDE SCRIPTS FATE. (codemode makes this a tad redundent)
from __future__ import annotations

import json
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import httpx

from utils.chat_sessions import ChatSessionStore, normalize_model_agent_id
from utils.runtime_config import validate_http_url

logger = logging.getLogger(__name__)

TOOL_SEARCH = "tools_search"
TOOL_EXECUTE = "tools_execute"
MEMORY_SEARCH = "memory_search"
MEMORY_RECALL = "memory_recall"
SCRATCH_SEARCH = "scratch_search"

DEFAULT_MAX_ITERATIONS = 12
MAX_ITERATIONS_CEILING = 20

META_TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": TOOL_SEARCH,
            "description": (
                "Semantic search over the tool registry. Returns up to top_k "
                "candidate tools (ids, descriptions, parameter schemas, semantic "
                "distance). ALWAYS call this BEFORE tools_execute so you pick "
                "the exact tool_id instead of guessing."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "intent": {
                        "type": "string",
                        "description": "Natural-language description of what you want to do.",
                    },
                    "top_k": {
                        "type": "integer",
                        "default": 5,
                        "description": "Number of candidate tools to return.",
                    },
                },
                "required": ["intent"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": TOOL_EXECUTE,
            "description": (
                "Execute a registered tool. Prefer passing exact tool_id from "
                "a tools_search result along with arguments matching its schema."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "tool_id": {
                        "type": "string",
                        "description": "Exact dotted tool id from tools_search.",
                    },
                    "intent": {
                        "type": "string",
                        "description": "Fallback natural-language intent when tool_id is omitted.",
                    },
                    "arguments": {
                        "type": "object",
                        "description": "Keyword arguments declared in the tool manifest schema.",
                    },
                    "result_mode": {
                        "type": "string",
                        "enum": ["large", "digest", "page", "full"],
                        "default": "large",
                        "description": (
                            "Result projection mode. 'large' (default) passes small "
                            "results verbatim and spills oversized payloads to scratch "
                            "with a scratch_ref continuation."
                        ),
                    },
                    "page_offset": {"type": "integer", "default": 0},
                    "page_limit": {"type": "integer", "default": 50},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": MEMORY_SEARCH,
            "description": "Keyword search over a shared memory namespace.",
            "parameters": {
                "type": "object",
                "properties": {
                    "namespace": {"type": "string"},
                    "query_text": {"type": "string"},
                    "agent_id": {
                        "type": "string",
                        "description": "Optional owner filter; omit to search the shared pool.",
                    },
                },
                "required": ["namespace", "query_text"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": MEMORY_RECALL,
            "description": (
                "Semantic vector recall from a memory namespace. Provide "
                "query_text (preferred; embedded server-side) or query_embedding."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "namespace": {"type": "string"},
                    "query_text": {
                        "type": "string",
                        "description": "Natural-language query embedded server-side.",
                    },
                    "query_embedding": {
                        "type": "array",
                        "items": {"type": "number"},
                        "description": "Optional precomputed embedding vector.",
                    },
                    "limit": {"type": "integer", "default": 5},
                    "agent_id": {"type": "string"},
                },
                "required": ["namespace"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": SCRATCH_SEARCH,
            "description": (
                "Retrieve stored output for a scratch_ref returned by an "
                "oversized/digested/paged tools_execute result. Supports "
                "offset/limit paging, filter substring grep, regex, and fields."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "scratch_ref": {"type": "string"},
                    "offset": {"type": "integer", "default": 0},
                    "limit": {"type": "integer", "default": 0},
                    "filter": {"type": "string"},
                    "regex": {"type": "string"},
                    "fields": {"type": "string"},
                    "context_lines": {"type": "integer", "default": 0},
                },
                "required": ["scratch_ref"],
            },
        },
    },
]

DispatchFn = Callable[..., Awaitable[tuple[Any, bool]]]


def format_sse(event: dict[str, Any]) -> str:
    """Serialize one event dict as a standard SSE ``data:`` frame."""
    return f"data: {json.dumps(event, default=str)}\n\n"


def _parse_tool_args(raw_args: Any) -> tuple[dict[str, Any], str | None]:
    if isinstance(raw_args, dict):
        return raw_args, None
    if raw_args is None or raw_args == "":
        return {}, None
    if isinstance(raw_args, str):
        try:
            parsed = json.loads(raw_args)
        except json.JSONDecodeError as exc:
            return {}, f"Invalid JSON arguments: {exc}"
        if not isinstance(parsed, dict):
            return {}, "Tool arguments must decode to a JSON object."
        return parsed, None
    return {}, f"Unsupported tool arguments type: {type(raw_args).__name__}"


def _extract_error_message(resp: httpx.Response) -> str:
    try:
        data = resp.json()
    except ValueError:
        text = resp.text.strip()
        return text[:400] if text else f"Upstream model request failed ({resp.status_code})."
    if isinstance(data, dict):
        err = data.get("error")
        if isinstance(err, dict) and isinstance(err.get("message"), str):
            return err["message"][:400]
        if isinstance(data.get("detail"), str):
            return data["detail"][:400]
    return f"Upstream model request failed ({resp.status_code})."


def build_openai_messages(history: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert stored ``ChatSessionStore`` messages into OpenAI chat format.

    Only emits ``role='tool'`` rows whose ``tool_call_id`` matches a preceding
    assistant ``tool_calls`` entry so strict providers never reject history.
    """
    out: list[dict[str, Any]] = []
    known_call_ids: set[str] = set()

    for row in history:
        role = row.get("role")
        content = row.get("content") or ""
        meta = row.get("metadata") if isinstance(row.get("metadata"), dict) else {}

        if role == "assistant":
            raw_calls = meta.get("tool_calls")
            if isinstance(raw_calls, list) and raw_calls:
                valid_calls = []
                for tc in raw_calls:
                    if isinstance(tc, dict) and isinstance(tc.get("id"), str) and isinstance(tc.get("function"), dict):
                        known_call_ids.add(tc["id"])
                        valid_calls.append(tc)
                if valid_calls:
                    msg: dict[str, Any] = {
                        "role": "assistant",
                        "content": content or None,
                        "tool_calls": valid_calls,
                    }
                    out.append(msg)
                    continue
            if content:
                out.append({"role": "assistant", "content": content})
        elif role == "tool":
            call_id = meta.get("tool_call_id")
            if isinstance(call_id, str) and call_id in known_call_ids:
                out.append(
                    {
                        "role": "tool",
                        "tool_call_id": call_id,
                        "content": content,
                    }
                )
        elif role in ("user", "system"):
            out.append({"role": role, "content": content})

    return out


async def run_chat_tool_loop(
    *,
    store: ChatSessionStore,
    session_id: str,
    user_text: str,
    base_url: str,
    model: str,
    api_key: str = "",
    system_prompt: str = "",
    use_tools: bool = True,
    max_iterations: int = DEFAULT_MAX_ITERATIONS,
    dispatch_fn: DispatchFn | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> AsyncIterator[dict[str, Any]]:
    """Run one user turn with optional in-process meta-tool calling."""
    try:
        endpoint_base = validate_http_url(base_url, field_name="base_url")
    except ValueError as exc:
        yield {"type": "error", "message": str(exc)}
        yield {"type": "done"}
        return

    clean_model = (model or "").strip()
    clean_text = (user_text or "").strip()
    if not endpoint_base or not clean_model:
        yield {"type": "error", "message": "Model base URL and model name are required."}
        yield {"type": "done"}
        return
    if not clean_text:
        yield {"type": "error", "message": "Message text must not be empty."}
        yield {"type": "done"}
        return

    session = store.get_session(session_id)
    if session is None:
        yield {"type": "error", "message": f"Session '{session_id}' not found."}
        yield {"type": "done"}
        return

    # Persist the user turn first so it has a stable id for turn_key budgeting.
    user_msg = store.append_message(
        session_id,
        role="user",
        content=clean_text,
        model=clean_model,
    )
    if user_msg is None:
        yield {"type": "error", "message": f"Session '{session_id}' not found."}
        yield {"type": "done"}
        return

    session = store.get_session(session_id) or session
    yield {"type": "session", "session": session}
    yield {"type": "user_message", "message": user_msg}

    agent_id = normalize_model_agent_id(clean_model) or session.get("agent_id") or "0"
    turn_key = f"{session_id}:{user_msg['message_id']}"
    history = store.list_messages(session_id, limit=200)
    messages = build_openai_messages(history)
    clean_sys = (system_prompt or "").strip()
    if clean_sys:
        messages = [{"role": "system", "content": clean_sys}, *messages]

    headers = {"Content-Type": "application/json"}
    if api_key and api_key.strip():
        headers["Authorization"] = f"Bearer {api_key.strip()}"

    tools_active = bool(use_tools and dispatch_fn is not None)
    cap = max(1, min(int(max_iterations or DEFAULT_MAX_ITERATIONS), MAX_ITERATIONS_CEILING))
    completions_url = f"{endpoint_base}/chat/completions"

    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=120.0)
    try:
        for _step in range(cap):
            payload: dict[str, Any] = {
                "model": clean_model,
                "messages": messages,
            }
            if tools_active:
                payload["tools"] = META_TOOLS
                payload["tool_choice"] = "auto"

            try:
                resp = await client.post(completions_url, headers=headers, json=payload)
            except httpx.HTTPError as exc:
                # Never include Authorization headers or raw secrets in error text.
                yield {
                    "type": "error",
                    "message": f"Upstream model connection failed: {type(exc).__name__}: {exc}",
                }
                yield {"type": "done"}
                return

            if not resp.is_success:
                yield {"type": "error", "message": _extract_error_message(resp)}
                yield {"type": "done"}
                return

            try:
                body = resp.json()
            except ValueError:
                yield {"type": "error", "message": "Upstream endpoint returned unreadable JSON."}
                yield {"type": "done"}
                return

            choices = body.get("choices") if isinstance(body, dict) else None
            first = choices[0] if isinstance(choices, list) and choices else None
            msg = first.get("message") if isinstance(first, dict) else None
            if not isinstance(msg, dict):
                yield {"type": "error", "message": "Upstream endpoint returned no assistant message."}
                yield {"type": "done"}
                return

            raw_tool_calls = msg.get("tool_calls")
            assistant_text = msg.get("content") if isinstance(msg.get("content"), str) else ""

            if tools_active and isinstance(raw_tool_calls, list) and raw_tool_calls:
                normalized_calls: list[dict[str, Any]] = []
                for idx, tc in enumerate(raw_tool_calls):
                    if not isinstance(tc, dict):
                        continue
                    fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                    fn_name = fn.get("name")
                    if not isinstance(fn_name, str) or not fn_name.strip():
                        continue
                    call_id = tc.get("id") if isinstance(tc.get("id"), str) and tc.get("id") else f"call_{idx}"
                    fn_args_raw = fn.get("arguments", "{}")
                    if not isinstance(fn_args_raw, str):
                        fn_args_raw = json.dumps(fn_args_raw, default=str)
                    normalized_calls.append(
                        {
                            "id": call_id,
                            "type": "function",
                            "function": {"name": fn_name.strip(), "arguments": fn_args_raw},
                        }
                    )

                if normalized_calls:
                    stored_tc_msg = store.append_message(
                        session_id,
                        role="assistant",
                        content=assistant_text or "(calling tools)",
                        model=clean_model,
                        metadata={"tool_calls": normalized_calls, "intermediate": True},
                    )
                    if stored_tc_msg is not None:
                        yield {"type": "assistant_tool_intent", "message": stored_tc_msg}
                    messages.append(
                        {
                            "role": "assistant",
                            "content": assistant_text or None,
                            "tool_calls": normalized_calls,
                        }
                    )

                    for tc in normalized_calls:
                        call_id = tc["id"]
                        fn_name = tc["function"]["name"]
                        parsed_args, parse_err = _parse_tool_args(tc["function"]["arguments"])
                        yield {
                            "type": "tool_call",
                            "id": call_id,
                            "name": fn_name,
                            "arguments": parsed_args if parse_err is None else tc["function"]["arguments"],
                        }

                        if parse_err is not None:
                            result_payload: Any = {"error": parse_err}
                            is_error = True
                        else:
                            try:
                                assert dispatch_fn is not None
                                result_payload, is_error = await dispatch_fn(
                                    fn_name,
                                    parsed_args,
                                    agent_id=agent_id,
                                    turn_key=turn_key,
                                )
                            except Exception as exc:
                                logger.error(
                                    "[chat_proxy] dispatch '%s' failed: %s",
                                    fn_name,
                                    exc,
                                    exc_info=True,
                                )
                                result_payload = {"error": f"{fn_name}: {exc}"}
                                is_error = True

                        serialized = json.dumps(result_payload, default=str)
                        stored_tool = store.append_message(
                            session_id,
                            role="tool",
                            content=serialized,
                            model=clean_model,
                            metadata={
                                "tool_call_id": call_id,
                                "name": fn_name,
                                "is_error": is_error,
                            },
                        )
                        yield {
                            "type": "tool_result",
                            "id": call_id,
                            "name": fn_name,
                            "result": result_payload,
                            "is_error": is_error,
                            "message": stored_tool,
                        }
                        messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": call_id,
                                "content": serialized,
                            }
                        )
                    continue

            if not assistant_text.strip():
                yield {"type": "error", "message": "Upstream endpoint returned an empty assistant reply."}
                yield {"type": "done"}
                return

            saved_reply = store.append_message(
                session_id,
                role="assistant",
                content=assistant_text,
                model=clean_model,
            )
            session = store.get_session(session_id) or session
            yield {"type": "session", "session": session}
            yield {
                "type": "assistant_message",
                "message": saved_reply,
                "content": assistant_text,
            }
            yield {"type": "done"}
            return

        yield {
            "type": "error",
            "message": f"Stopped after {cap} tool-calling iterations without a final reply.",
        }
        yield {"type": "done"}
    finally:
        if owns_client:
            await client.aclose()
