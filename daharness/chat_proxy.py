"""In-process OpenAI-compatible chat + codemode/meta-tool proxy for daweb.

Replaces direct browser-to-LLM calls with a server-side streaming loop that:
- Solves browser CORS and keeps LLM API keys out of browser storage.
- Promotes ``quickjs`` (shared ``CodemodeService`` backend runner) as the
  primary tool while keeping direct meta-tools (``tools_search``,
  ``tools_execute``, ``memory_search``, ``memory_recall``, ``memory_remember``,
  ``memory_list_namespaces``, ``scratch_search``) as fallback for smaller models.
- Streams SSE deltas (``thinking_delta``, ``content_delta``) from upstream
  OpenAI-compatible providers (supporting both ``reasoning_content``/``reasoning``
  fields and inline ``<think>...</think>`` tags across chunk boundaries), falling
  back cleanly when an upstream ignores ``stream: true`` and returns JSON.
- Persists thinking and compact codemode cell summaries strictly for human
  review — ``build_openai_messages()`` never re-injects ``metadata.reasoning``
  into future LLM context (prevents persistent indirect prompt injection).
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any
from uuid import uuid4

import httpx

from utils.chat_sessions import ChatSessionStore, normalize_model_agent_id
from utils.runtime_config import validate_http_url

logger = logging.getLogger(__name__)

QUICKJS_TOOL = "quickjs"
TOOL_SEARCH = "tools_search"
TOOL_EXECUTE = "tools_execute"
MEMORY_SEARCH = "memory_search"
MEMORY_RECALL = "memory_recall"
MEMORY_REMEMBER = "memory_remember"
MEMORY_LIST_NAMESPACES = "memory_list_namespaces"
SCRATCH_SEARCH = "scratch_search"

DEFAULT_MAX_ITERATIONS = 12
MAX_ITERATIONS_CEILING = 20

_MAX_REASONING_PERSIST_CHARS = 65_536
_MAX_CELL_CODE_PERSIST_CHARS = 32_768
_MAX_CELL_PREVIEW_CHARS = 32_768
_MAX_STREAM_CONTENT_CHARS = 262_144
_MAX_STREAM_REASONING_CHARS = 262_144
_MAX_STREAM_TOOL_ARGS_CHARS = 262_144
_MAX_NON_SSE_BYTES = 2 * 1024 * 1024
_MAX_SSE_LINE_BYTES = 1 * 1024 * 1024
_MAX_STREAM_TOOL_NAME_CHARS = 256
_MAX_STREAM_TOOL_ID_CHARS = 256
_MAX_TOOL_CALL_INDEX = 1000
_FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_FENCE_PREFIX_RE = re.compile(r"^ {0,3}[`~]*$")


def _untrusted_target_stamp() -> dict[str, Any]:
    return {"untrusted_target": True, "source": "analysis_target"}


def _parse_timeout_ms(raw: Any) -> int | None:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw if raw > 0 else None
    try:
        parsed = int(raw)
    except (TypeError, ValueError):
        return None
    return parsed if parsed > 0 else None


def _parse_tool_call_index(raw_idx: Any) -> int | None:
    if raw_idx is None or isinstance(raw_idx, bool):
        return 0
    if isinstance(raw_idx, int):
        return raw_idx if 0 <= raw_idx < _MAX_TOOL_CALL_INDEX else None
    try:
        parsed = int(raw_idx)
    except (TypeError, ValueError):
        return None
    if parsed < 0 or parsed >= _MAX_TOOL_CALL_INDEX:
        return None
    return parsed


async def _read_bounded_bytes(resp: httpx.Response, max_bytes: int) -> tuple[bytes | None, bool]:
    chunks: list[bytes] = []
    total = 0
    async for chunk in resp.aiter_bytes():
        total += len(chunk)
        if total > max_bytes:
            return None, True
        chunks.append(chunk)
    return b"".join(chunks), False


async def _iter_bounded_sse_lines(
    resp: httpx.Response, max_line_bytes: int
) -> AsyncIterator[str]:
    """Yield SSE lines from ``resp`` while bounding memory per line."""
    buf = bytearray()
    async for chunk in resp.aiter_bytes():
        if not chunk:
            continue
        start = 0
        while True:
            nl = chunk.find(b"\n", start)
            if nl == -1:
                tail = chunk[start:]
                if len(buf) + len(tail) > max_line_bytes:
                    raise ValueError(
                        f"Upstream SSE line exceeded {max_line_bytes} byte limit."
                    )
                buf.extend(tail)
                break
            part = chunk[start:nl]
            if len(buf) + len(part) > max_line_bytes:
                raise ValueError(
                    f"Upstream SSE line exceeded {max_line_bytes} byte limit."
                )
            buf.extend(part)
            yield buf.decode("utf-8", errors="replace").rstrip("\r")
            buf.clear()
            start = nl + 1
    if buf:
        yield buf.decode("utf-8", errors="replace").rstrip("\r")

QUICKJS_TOOL_DEF: dict[str, Any] = {
    "type": "function",
    "function": {
        "name": QUICKJS_TOOL,
        "description": (
            "Primary tool: execute JavaScript inside an isolated QuickJS-WASI cell "
            "with async/await access to scoped daharness tools (`tools.search`, "
            "`tools.execute`, `tools.scratch`, `tools.recall`, `tools.remember`, "
            "`tools.namespaces`), `text(...)` output emission, `console.log`, and "
            "session-scoped `store(k, v)`/`load(k)`. Prefer batching, filtering, and "
            "parsing inside QuickJS so raw target payloads stay out of context."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": (
                        "Async-capable JavaScript body. Call `await tools.search(...)` "
                        "or `await tools.execute(...)`, emit concise findings with "
                        "`text(...)`, or return a JSON-serializable value."
                    ),
                },
                "scope_mode": {
                    "type": "string",
                    "enum": ["pure", "scratch-only", "target-touching"],
                    "default": "target-touching",
                    "description": (
                        "Capability scope for the cell: 'pure' (no tools), "
                        "'scratch-only' (search/memory/scratch only), or "
                        "'target-touching' (full scoped tools_execute)."
                    ),
                },
                "timeout_ms": {
                    "type": "integer",
                    "description": "Optional timeout override in milliseconds (clamped server-side).",
                },
            },
            "required": ["code"],
        },
    },
}

META_TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": TOOL_SEARCH,
            "description": (
                "Fallback/direct meta-tool: semantic search over the tool registry. "
                "Returns up to top_k candidate tools (ids, descriptions, parameter "
                "schemas, semantic distance). ALWAYS call this BEFORE tools_execute "
                "so you pick the exact tool_id instead of guessing."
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
                "Fallback/direct meta-tool: execute a registered tool. Prefer passing "
                "exact tool_id from a tools_search result along with arguments matching "
                "its schema."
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
            "name": MEMORY_REMEMBER,
            "description": "Store a durable note or observation into a memory namespace.",
            "parameters": {
                "type": "object",
                "properties": {
                    "text": {"type": "string"},
                    "namespace": {"type": "string", "default": "engagement"},
                    "memory_id": {"type": "string"},
                    "important": {"type": "boolean", "default": False},
                },
                "required": ["text"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": MEMORY_LIST_NAMESPACES,
            "description": "List available vector-memory namespaces.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": SCRATCH_SEARCH,
            "description": (
                "Retrieve stored output for a scratch_ref returned by an "
                "oversized/digested/paged tools_execute result. Supports "
                "offset/limit paging, filter substring grep, regex, and fields. "
                "Does not consume TOOL_BUDGET_PER_TURN."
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


def build_tool_definitions(*, codemode_enabled: bool) -> list[dict[str, Any]]:
    """Return OpenAI tool definitions: ``quickjs`` primary + meta-tools fallback."""
    if codemode_enabled:
        return [QUICKJS_TOOL_DEF, *META_TOOLS]
    return list(META_TOOLS)


def format_sse(event: dict[str, Any]) -> str:
    """Serialize one event dict as a standard SSE ``data:`` frame."""
    return f"data: {json.dumps(event, default=str)}\n\n"


def _clip(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n… [truncated to {limit} chars for storage]"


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


class ThinkStreamSplitter:
    """Stateful splitter separating inline ``<think>...</think>`` tags across
    arbitrary streamed chunk boundaries while ignoring literal tags inside
    fenced code blocks (```` ``` ```` / ``~~~``)."""

    _OPEN = "<think>"
    _CLOSE = "</think>"

    def __init__(self) -> None:
        self._in_think = False
        self._in_fence: tuple[str, int] | None = None
        self._at_line_start = True
        self._buf = ""

    def _consume_fenced(self, out: list[tuple[str, str]]) -> bool:
        """Consume one step while inside a fenced code block. Return True to wait."""
        assert self._in_fence is not None
        fence_char, fence_len = self._in_fence
        nl = self._buf.find("\n")
        if self._at_line_start:
            if nl == -1:
                # Wait for enough chars to decide whether this line closes the fence.
                if len(self._buf) <= 64 and re.fullmatch(
                    rf" {{0,3}}{re.escape(fence_char)}* *", self._buf.rstrip("\r")
                ):
                    return True
                out.append(("content", self._buf))
                self._buf = ""
                self._at_line_start = False
                return True
            line = self._buf[: nl + 1]
            self._buf = self._buf[nl + 1 :]
            out.append(("content", line))
            if re.fullmatch(
                rf" {{0,3}}{re.escape(fence_char)}{{{fence_len},}} *\r?\n", line
            ):
                self._in_fence = None
            self._at_line_start = True
            return False
        if nl != -1:
            out.append(("content", self._buf[: nl + 1]))
            self._buf = self._buf[nl + 1 :]
            self._at_line_start = True
            return False
        out.append(("content", self._buf))
        self._buf = ""
        return True

    def feed(self, chunk: str) -> list[tuple[str, str]]:
        if not chunk:
            return []
        self._buf += chunk
        out: list[tuple[str, str]] = []
        while self._buf:
            if self._in_think:
                idx = self._buf.find(self._CLOSE)
                if idx != -1:
                    if idx > 0:
                        out.append(("thinking", self._buf[:idx]))
                    self._buf = self._buf[idx + len(self._CLOSE) :]
                    self._in_think = False
                    self._at_line_start = False
                    continue
                keep = 0
                max_check = min(len(self._CLOSE) - 1, len(self._buf))
                for n in range(max_check, 0, -1):
                    if self._buf.endswith(self._CLOSE[:n]):
                        keep = n
                        break
                emit_len = len(self._buf) - keep
                if emit_len > 0:
                    out.append(("thinking", self._buf[:emit_len]))
                    self._buf = self._buf[emit_len:]
                break

            if self._in_fence is not None:
                if self._consume_fenced(out):
                    break
                continue

            if self._at_line_start:
                if len(self._buf) <= 16 and _FENCE_PREFIX_RE.match(self._buf):
                    break
                m = _FENCE_OPEN_RE.match(self._buf)
                if m:
                    fence = m.group(1)
                    self._in_fence = (fence[0], len(fence))
                    nl = self._buf.find("\n")
                    if nl != -1:
                        out.append(("content", self._buf[: nl + 1]))
                        self._buf = self._buf[nl + 1 :]
                        self._at_line_start = True
                    else:
                        out.append(("content", self._buf))
                        self._buf = ""
                        self._at_line_start = False
                    continue

            idx_tag = self._buf.find(self._OPEN)
            idx_nl = self._buf.find("\n")
            if idx_tag != -1 and (idx_nl == -1 or idx_tag < idx_nl):
                if idx_tag > 0:
                    out.append(("content", self._buf[:idx_tag]))
                self._buf = self._buf[idx_tag + len(self._OPEN) :]
                self._in_think = True
                self._at_line_start = False
                continue
            if idx_nl != -1:
                out.append(("content", self._buf[: idx_nl + 1]))
                self._buf = self._buf[idx_nl + 1 :]
                self._at_line_start = True
                continue
            keep = 0
            max_check = min(len(self._OPEN) - 1, len(self._buf))
            for n in range(max_check, 0, -1):
                if self._buf.endswith(self._OPEN[:n]):
                    keep = n
                    break
            emit_len = len(self._buf) - keep
            if emit_len > 0:
                out.append(("content", self._buf[:emit_len]))
                self._buf = self._buf[emit_len:]
                self._at_line_start = False
            break
        return out

    def flush(self) -> list[tuple[str, str]]:
        if not self._buf:
            return []
        kind = "thinking" if self._in_think else "content"
        rem = self._buf
        self._buf = ""
        return [(kind, rem)]


def build_openai_messages(history: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert stored ``ChatSessionStore`` messages into OpenAI chat format.

    Only emits ``role='tool'`` rows whose ``tool_call_id`` matches a preceding
    assistant ``tool_calls`` entry so strict providers never reject history.

    Security invariant: NEVER re-inject ``metadata.reasoning`` (or raw codemode
    event logs) back into upstream LLM context. Persisted thinking traces are
    display-only so untrusted target content noted during reasoning cannot
    become a persistent indirect prompt injection across turns/reloads.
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
                    if (
                        isinstance(tc, dict)
                        and isinstance(tc.get("id"), str)
                        and isinstance(tc.get("function"), dict)
                    ):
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


def _extract_reasoning_text(obj: dict[str, Any]) -> str:
    for key in ("reasoning_content", "reasoning"):
        val = obj.get(key)
        if isinstance(val, str) and val:
            return val
    return ""


async def _stream_or_fetch_completion(
    client: httpx.AsyncClient,
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any],
) -> AsyncIterator[dict[str, Any]]:
    """Send an OpenAI chat completion request with ``stream: true`` and fall
    back gracefully to non-streaming JSON responses when an upstream returns
    plain JSON (e.g. non-streaming proxies or mock transports).

    Yields:
    - ``{"kind": "thinking", "text": str}``
    - ``{"kind": "content", "text": str}``
    - ``{"kind": "error", "message": str}``
    - ``{"kind": "final", "content": str, "reasoning": str, "tool_calls": list}``
    """
    stream_payload = {**payload, "stream": True}
    splitter = ThinkStreamSplitter()
    content_parts: list[str] = []
    content_len = 0
    reasoning_parts: list[str] = []
    reasoning_len = 0
    reasoning_capped = False
    tc_accum: dict[int, dict[str, Any]] = {}
    tc_args_len = 0

    def _append_reasoning(chunk: str) -> dict[str, Any] | None:
        nonlocal reasoning_len, reasoning_capped
        if not chunk or reasoning_capped:
            return None
        remaining = _MAX_STREAM_REASONING_CHARS - reasoning_len
        if remaining <= 0:
            reasoning_capped = True
            note = "\n… [reasoning stream capped]"
            reasoning_parts.append(note)
            return {"kind": "thinking", "text": note}
        if len(chunk) > remaining:
            piece = chunk[:remaining]
            reasoning_parts.append(piece)
            reasoning_len += len(piece)
            reasoning_capped = True
            note = "\n… [reasoning stream capped]"
            reasoning_parts.append(note)
            return {"kind": "thinking", "text": piece + note}
        reasoning_parts.append(chunk)
        reasoning_len += len(chunk)
        return {"kind": "thinking", "text": chunk}

    def _emit_split(segments: list[tuple[str, str]]) -> tuple[list[dict[str, Any]], str | None]:
        nonlocal content_len
        evts: list[dict[str, Any]] = []
        for seg_kind, seg_text in segments:
            if not seg_text:
                continue
            if seg_kind == "thinking":
                ev = _append_reasoning(seg_text)
                if ev is not None:
                    evts.append(ev)
            else:
                content_len += len(seg_text)
                if content_len > _MAX_STREAM_CONTENT_CHARS:
                    return evts, (
                        f"Upstream response exceeded {_MAX_STREAM_CONTENT_CHARS} character limit."
                    )
                content_parts.append(seg_text)
                evts.append({"kind": "content", "text": seg_text})
        return evts, None

    async with client.stream("POST", url, headers=headers, json=stream_payload) as resp:
        if not resp.is_success:
            await resp.aread()
            yield {"kind": "error", "message": _extract_error_message(resp)}
            return

        ctype = (resp.headers.get("content-type") or "").lower()
        if "text/event-stream" not in ctype:
            raw, overflow = await _read_bounded_bytes(resp, _MAX_NON_SSE_BYTES)
            if overflow or raw is None:
                yield {
                    "kind": "error",
                    "message": f"Upstream JSON response exceeded {_MAX_NON_SSE_BYTES} byte limit.",
                }
                return
            try:
                body = json.loads(raw.decode("utf-8", errors="replace"))
            except ValueError:
                yield {"kind": "error", "message": "Upstream endpoint returned unreadable JSON."}
                return
            choices = body.get("choices") if isinstance(body, dict) else None
            first = choices[0] if isinstance(choices, list) and choices else None
            msg = first.get("message") if isinstance(first, dict) else None
            if not isinstance(msg, dict):
                yield {"kind": "error", "message": "Upstream endpoint returned no assistant message."}
                return
            explicit_reasoning = _extract_reasoning_text(msg)
            if explicit_reasoning:
                r_ev = _append_reasoning(explicit_reasoning)
                if r_ev is not None:
                    yield r_ev
            raw_content = msg.get("content") if isinstance(msg.get("content"), str) else ""
            if raw_content:
                evts, split_err = _emit_split(splitter.feed(raw_content))
                for ev in evts:
                    yield ev
                if split_err:
                    yield {"kind": "error", "message": split_err}
                    return
                evts, split_err = _emit_split(splitter.flush())
                for ev in evts:
                    yield ev
                if split_err:
                    yield {"kind": "error", "message": split_err}
                    return
            raw_tcs = msg.get("tool_calls") if isinstance(msg.get("tool_calls"), list) else []
            yield {
                "kind": "final",
                "content": "".join(content_parts),
                "reasoning": "".join(reasoning_parts),
                "tool_calls": raw_tcs,
            }
            return

        try:
            async for line in _iter_bounded_sse_lines(resp, _MAX_SSE_LINE_BYTES):
                trimmed = line.strip()
                if not trimmed or not trimmed.startswith("data:"):
                    continue
                data_str = trimmed[5:].strip()
                if not data_str or data_str == "[DONE]":
                    continue
                try:
                    frame = json.loads(data_str)
                except json.JSONDecodeError:
                    continue
                if not isinstance(frame, dict):
                    continue
                if isinstance(frame.get("error"), dict):
                    msg_text = str(frame["error"].get("message") or frame["error"])[:400]
                    yield {"kind": "error", "message": msg_text}
                    return
                choices = frame.get("choices")
                first = choices[0] if isinstance(choices, list) and choices else None
                if not isinstance(first, dict):
                    continue
                delta = first.get("delta")
                if not isinstance(delta, dict):
                    continue

                r_chunk = _extract_reasoning_text(delta)
                if r_chunk:
                    r_ev = _append_reasoning(r_chunk)
                    if r_ev is not None:
                        yield r_ev

                c_chunk = delta.get("content")
                if isinstance(c_chunk, str) and c_chunk:
                    evts, split_err = _emit_split(splitter.feed(c_chunk))
                    for ev in evts:
                        yield ev
                    if split_err:
                        yield {"kind": "error", "message": split_err}
                        return

                tcs_delta = delta.get("tool_calls")
                if isinstance(tcs_delta, list):
                    for item in tcs_delta:
                        if not isinstance(item, dict):
                            continue
                        idx = _parse_tool_call_index(item.get("index", 0))
                        if idx is None:
                            logger.debug("ignoring malformed tool_calls index %r", item.get("index"))
                            continue
                        slot = tc_accum.setdefault(
                            idx,
                            {"id": "", "type": "function", "function": {"name": "", "arguments": ""}},
                        )
                        if isinstance(item.get("id"), str) and item["id"]:
                            if len(item["id"]) > _MAX_STREAM_TOOL_ID_CHARS:
                                yield {
                                    "kind": "error",
                                    "message": (
                                        "Upstream tool_calls id exceeded "
                                        f"{_MAX_STREAM_TOOL_ID_CHARS} character limit."
                                    ),
                                }
                                return
                            slot["id"] = item["id"]
                        fn = item.get("function")
                        if isinstance(fn, dict):
                            if isinstance(fn.get("name"), str) and fn["name"]:
                                if (
                                    len(slot["function"]["name"]) + len(fn["name"])
                                    > _MAX_STREAM_TOOL_NAME_CHARS
                                ):
                                    yield {
                                        "kind": "error",
                                        "message": (
                                            "Upstream tool_calls function name exceeded "
                                            f"{_MAX_STREAM_TOOL_NAME_CHARS} character limit."
                                        ),
                                    }
                                    return
                                slot["function"]["name"] += fn["name"]
                            if isinstance(fn.get("arguments"), str) and fn["arguments"]:
                                tc_args_len += len(fn["arguments"])
                                if tc_args_len > _MAX_STREAM_TOOL_ARGS_CHARS:
                                    yield {
                                        "kind": "error",
                                        "message": (
                                            "Upstream tool_calls arguments exceeded "
                                            f"{_MAX_STREAM_TOOL_ARGS_CHARS} character limit."
                                        ),
                                    }
                                    return
                                slot["function"]["arguments"] += fn["arguments"]
        except ValueError as exc:
            yield {"kind": "error", "message": str(exc)}
            return

    evts, split_err = _emit_split(splitter.flush())
    for ev in evts:
        yield ev
    if split_err:
        yield {"kind": "error", "message": split_err}
        return

    ordered_tcs = [tc_accum[i] for i in sorted(tc_accum.keys())]
    yield {
        "kind": "final",
        "content": "".join(content_parts),
        "reasoning": "".join(reasoning_parts),
        "tool_calls": ordered_tcs,
    }


def _normalize_tool_calls(raw_tool_calls: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_tool_calls, list):
        return []
    normalized: list[dict[str, Any]] = []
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
        normalized.append(
            {
                "id": call_id,
                "type": "function",
                "function": {"name": fn_name.strip(), "arguments": fn_args_raw},
            }
        )
    return normalized


# TODO: [R27] chat_proxy.py exceeds 1000 lines and duplicates 7 meta-tool constants + ~208L schemas from api_gateway.py (MEMORY_RECALL already drifted: missing target/since_hours). Split into chat_schemas.py + chat_stream.py and extract _run_one_tool_call().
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
    codemode_service: Any | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> AsyncIterator[dict[str, Any]]:
    """Run one user turn with streaming, thinking separation, and QuickJS + fallback tools."""
    try:
        endpoint_base = validate_http_url(base_url, field_name="base_url", for_base_url=True)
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

    session = await asyncio.to_thread(store.get_session, session_id)
    if session is None:
        yield {"type": "error", "message": f"Session '{session_id}' not found."}
        yield {"type": "done"}
        return

    # Persist the user turn first so it has a stable id for turn_key budgeting.
    user_msg = await asyncio.to_thread(
        store.append_message,
        session_id,
        role="user",
        content=clean_text,
        model=clean_model,
    )
    if user_msg is None:
        yield {"type": "error", "message": f"Session '{session_id}' not found."}
        yield {"type": "done"}
        return

    session = await asyncio.to_thread(store.get_session, session_id) or session
    yield {"type": "session", "session": session}
    yield {"type": "user_message", "message": user_msg}

    agent_id = normalize_model_agent_id(clean_model) or session.get("agent_id") or "0"
    turn_key = f"{session_id}:{user_msg['message_id']}"
    history = await asyncio.to_thread(
        store.list_messages, session_id, limit=200, tail=True
    )
    messages = build_openai_messages(history)
    clean_sys = (system_prompt or "").strip()
    if clean_sys:
        messages = [{"role": "system", "content": clean_sys}, *messages]

    headers = {"Content-Type": "application/json"}
    if api_key and api_key.strip():
        headers["Authorization"] = f"Bearer {api_key.strip()}"

    codemode_active = bool(use_tools and codemode_service is not None)
    tools_active = bool(use_tools and (dispatch_fn is not None or codemode_active))
    tool_defs = build_tool_definitions(codemode_enabled=codemode_active)
    cap = max(1, min(int(max_iterations or DEFAULT_MAX_ITERATIONS), MAX_ITERATIONS_CEILING))
    completions_url = f"{endpoint_base}/chat/completions"

    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=120.0)
    try:
        for step in range(cap):
            payload: dict[str, Any] = {
                "model": clean_model,
                "messages": messages,
            }
            if tools_active:
                payload["tools"] = tool_defs
                payload["tool_choice"] = "auto"

            assistant_text = ""
            reasoning_text = ""
            raw_tool_calls: list[dict[str, Any]] = []
            stream_err: str | None = None

            try:
                async for item in _stream_or_fetch_completion(
                    client, completions_url, headers, payload
                ):
                    kind = item["kind"]
                    if kind == "thinking":
                        yield {
                            "type": "thinking_delta",
                            "turn_key": turn_key,
                            "step": step,
                            "text": item["text"],
                        }
                    elif kind == "content":
                        yield {
                            "type": "content_delta",
                            "turn_key": turn_key,
                            "step": step,
                            "text": item["text"],
                        }
                    elif kind == "error":
                        stream_err = item["message"]
                        break
                    elif kind == "final":
                        assistant_text = item["content"]
                        reasoning_text = item["reasoning"]
                        raw_tool_calls = item["tool_calls"]
            except httpx.HTTPError as exc:
                # Never include Authorization headers or raw secrets in error text.
                yield {
                    "type": "error",
                    "message": f"Upstream model connection failed: {type(exc).__name__}: {exc}",
                }
                yield {"type": "done"}
                return

            if stream_err is not None:
                yield {"type": "error", "message": stream_err}
                yield {"type": "done"}
                return

            clipped_reasoning = (
                _clip(reasoning_text.strip(), _MAX_REASONING_PERSIST_CHARS)
                if reasoning_text and reasoning_text.strip()
                else ""
            )
            normalized_calls = _normalize_tool_calls(raw_tool_calls) if tools_active else []

            if normalized_calls:
                intent_meta: dict[str, Any] = {
                    "tool_calls": normalized_calls,
                    "intermediate": True,
                }
                if clipped_reasoning:
                    intent_meta["reasoning"] = clipped_reasoning
                stored_tc_msg = await asyncio.to_thread(
                    store.append_message,
                    session_id,
                    role="assistant",
                    content=assistant_text or "(calling tools)",
                    model=clean_model,
                    metadata=intent_meta,
                )
                if stored_tc_msg is not None:
                    yield {"type": "assistant_tool_intent", "message": stored_tc_msg}
                if clipped_reasoning or (assistant_text and assistant_text.strip()):
                    yield {
                        "type": "thinking_message",
                        "turn_key": turn_key,
                        "step": step,
                        "message_id": stored_tc_msg["message_id"] if stored_tc_msg else None,
                        "reasoning": clipped_reasoning,
                        "narration": assistant_text.strip() if assistant_text else "",
                    }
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

                    tool_meta: dict[str, Any] = {
                        "tool_call_id": call_id,
                        "name": fn_name,
                        "arguments": parsed_args if parse_err is None else tc["function"]["arguments"],
                    }

                    if parse_err is not None:
                        result_payload: Any = {"error": parse_err}
                        is_error = True
                    elif fn_name == QUICKJS_TOOL and codemode_service is not None:
                        code_str = str(parsed_args.get("code") or "")
                        scope_mode = str(parsed_args.get("scope_mode") or "target-touching").strip()
                        timeout_ms = _parse_timeout_ms(parsed_args.get("timeout_ms"))
                        cell_id = f"cell-{uuid4().hex[:12]}"
                        yield {
                            "type": "codemode_start",
                            "call_id": call_id,
                            "cell_id": cell_id,
                            "code": code_str,
                            "scope_mode": scope_mode,
                        }
                        try:
                            cm_res = await codemode_service.execute(
                                code_str,
                                agent_id=agent_id,
                                turn_key=turn_key,
                                chat_id=session_id,
                                cell_id=cell_id,
                                scope_mode=scope_mode,
                                timeout_ms=timeout_ms,
                            )
                            is_error = bool(
                                isinstance(cm_res, dict) and cm_res.get("status") == "error"
                            )
                            result_payload = cm_res
                        except Exception as exc:
                            logger.error(
                                "[chat_proxy] codemode cell '%s' failed: %s",
                                cell_id,
                                exc,
                                exc_info=True,
                            )
                            result_payload = {
                                "cell_id": cell_id,
                                "status": "error",
                                "error": {"name": type(exc).__name__, "message": str(exc)},
                            }
                            is_error = True

                        # Stamp untrusted-target provenance on BOTH the payload returned
                        # to the LLM (matching daweb_system_prompt.md) and stored metadata.
                        if isinstance(result_payload, dict):
                            result_payload.setdefault("_provenance", _untrusted_target_stamp())
                        else:
                            result_payload = {
                                "result": result_payload,
                                "_provenance": _untrusted_target_stamp(),
                            }

                        # Store bounded summary for display-only review on reload;
                        # never auto-executed or re-injected as reasoning.
                        preview_raw = json.dumps(result_payload, default=str)
                        tool_meta.update(
                            {
                                "kind": "codemode",
                                "cell_id": cell_id,
                                "scope_mode": scope_mode,
                                "code": _clip(code_str, _MAX_CELL_CODE_PERSIST_CHARS),
                                "status": result_payload.get("status", "error")
                                if isinstance(result_payload, dict)
                                else "error",
                                "wall_ms": result_payload.get("wall_ms")
                                if isinstance(result_payload, dict)
                                else None,
                                "tool_calls": result_payload.get("tool_calls", 0)
                                if isinstance(result_payload, dict)
                                else 0,
                                "truncated": bool(
                                    isinstance(result_payload, dict)
                                    and result_payload.get("truncated")
                                ),
                                "output_preview": _clip(preview_raw, _MAX_CELL_PREVIEW_CHARS),
                                "_provenance": _untrusted_target_stamp(),
                            }
                        )
                    elif dispatch_fn is not None:
                        try:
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
                    else:
                        result_payload = {"error": f"Tool '{fn_name}' is unavailable."}
                        is_error = True

                    tool_meta["is_error"] = is_error
                    serialized = json.dumps(result_payload, default=str)
                    stored_tool = await asyncio.to_thread(
                        store.append_message,
                        session_id,
                        role="tool",
                        content=serialized,
                        model=clean_model,
                        metadata=tool_meta,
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

            if not assistant_text.strip() and not clipped_reasoning:
                yield {
                    "type": "error",
                    "message": "Upstream endpoint returned an empty assistant reply.",
                }
                yield {"type": "done"}
                return

            reply_meta: dict[str, Any] = {}
            if clipped_reasoning:
                reply_meta["reasoning"] = clipped_reasoning
            saved_reply = await asyncio.to_thread(
                store.append_message,
                session_id,
                role="assistant",
                content=assistant_text or "(no text reply — see Thinking pane)",
                model=clean_model,
                metadata=reply_meta,
            )
            if clipped_reasoning:
                yield {
                    "type": "thinking_message",
                    "turn_key": turn_key,
                    "step": step,
                    "message_id": saved_reply["message_id"] if saved_reply else None,
                    "reasoning": clipped_reasoning,
                    "narration": "",
                }
            session = await asyncio.to_thread(store.get_session, session_id) or session
            yield {"type": "session", "session": session}
            yield {
                "type": "assistant_message",
                "message": saved_reply,
                "content": assistant_text or "(no text reply — see Thinking pane)",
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
