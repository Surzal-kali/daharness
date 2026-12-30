import asyncio
import contextvars
import json
import logging
import os
import secrets
import threading
import time
import uuid
from pathlib import Path

# --- .env loading (sudo-safe) ------------------------------------------------
# When the framework is launched under sudo, the shell environment is stripped
# and .env is never sourced.  Load it here so all env vars are available
# regardless of how the process is started.
try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).resolve().parent / ".env", override=True)
except Exception:
    logging.getLogger(__name__).debug("swallowed exception at module scope", exc_info=True)

# Load the engagement-cobweb Postgres lane env (/etc/daharness/pg.env on the
# deb). The systemd units pick this up via EnvironmentFile=-, but a non-
# systemd launch (sudo python api_gateway.py, dev lane) does not. override=False
# so systemd-provided vars and explicit env exports still win.
try:
    from dotenv import load_dotenv as _ld
    _pg_env = Path("/etc/daharness/pg.env")
    if _pg_env.is_file():
        _ld(_pg_env, override=False)
except Exception:
    logging.getLogger(__name__).debug("swallowed exception at module scope", exc_info=True)

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel
from typing import Any, Literal
from starlette.routing import Route

# Per-turn tool budget (utils/tool_budget.py) — see ToolRequest.turn_key.
from utils.tool_budget import (
    BUDGET_EXHAUSTED,
    BUDGET_LAST,
    ToolBudget,
    terminal_directive,
    wrap_result,
)

# ---------------------------------------------------------------------------
# Per-request HTTP trace (gap-h root-cause hunt).  Append-only JSONL to
# /tmp/gw_http_trace.log; one line per event.  Never raises into the request
# path — instrumentation must not itself become a fault source.
# ---------------------------------------------------------------------------
_TRACE_PATH = "/tmp/gw_http_trace.log"
_trace_lock = threading.Lock()
_in_flight = 0                       # current accepted-but-not-completed requests
_op_id_var: contextvars.ContextVar = contextvars.ContextVar("gw_op_id", default=None)
#: The resolved initialize-time MCP client identity for THIS request (set
#: only when the request was an announcing `initialize`; read by the response
#: wrapper to stamp the id back so a wired client can adopt it).
_mcp_init_agent_id: contextvars.ContextVar = contextvars.ContextVar(
    "gw_mcp_init_agent", default=None
)
_disp_result_len_var: contextvars.ContextVar = contextvars.ContextVar(
    "gw_disp_result_len", default=0
)


def _trace(event: str, **fields) -> None:
    """Append one structured JSON line to the trace log. Best-effort, never raises."""
    try:
        rec = {"event": event, "ts": time.time()}
        rec.update(fields)
        line = json.dumps(rec, default=str)
        with _trace_lock:
            with open(_TRACE_PATH, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
    except Exception:
        logging.getLogger(__name__).debug("trace write failed", exc_info=True)


def _get_nested(d, dotted: str):
    """Best-effort nested key lookup 'a.b.c' on a dict; returns None on any miss."""
    cur = d
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _parse_rpc_body(body) -> tuple[dict | None, int | None]:
    """Best-effort JSON-RPC parse of a request body chunk.

    Returns ``(first_message_dict, batch_size)`` — single objects parse as
    themselves with ``batch_size=None``; batches parse as the FIRST message
    with the batch length. Never raises (identity/trace instrumentation must
    not become a fault source).
    """
    rpc = json.loads(body) if body else None
    batch_n = None
    if isinstance(rpc, dict):
        cand = rpc
    elif isinstance(rpc, list) and rpc and isinstance(rpc[0], dict):
        cand = rpc[0]
        batch_n = len(rpc)
    else:
        cand = None
    return cand, batch_n


def _scope_headers(scope) -> dict[str, str]:
    """Lowercased ASGI scope header dict for the identity/trace read path.

    Best-effort like every /mcp instrument here — a malformed scope must
    not fault the request; the identity lane just stays unpinned."""
    out = {}
    try:
        raw = list(scope.get("headers") or [])
        for name, value in raw:
            lowered = name.decode("latin-1").lower() if isinstance(name, bytes) else str(name).lower()
            out[lowered] = value.decode("latin-1") if isinstance(value, bytes) else str(value)
    except Exception:  # noqa: BLE001, S110 - never a fault source
        logging.getLogger(__name__).debug("swallowed exception in _scope_headers", exc_info=True)
    return out


def _mcp_initialize_identity(scope, cand: dict | None) -> str | None:
    """Phase 0.5 — resolve + pin the initialize-time client identity.

    Reads the handshake announcement from, in precedence: the
    ``X-Daharness-Agent-Id`` request header, ``params._meta`` extras, then
    ``params.clientInfo`` extras. Only an announced handshake registers:
    the resolved id (announce-or-mint, same chain as every lane — an
    announce-but-unusable name resolves to a pinned mint) registers under
    the client fingerprint so later ``tools/call`` requests WITHOUT their
    own announcement resolve to it. The returned id is stamped on the
    initialize response header so a wired client can learn (and adopt)
    what it now resolves to.

    Returns the resolved agent_id, or None when this POST was not an
    initialized-announcing request (no registration, no header — zero
    behavior change).
    """
    if not isinstance(cand, dict) or cand.get("method") != "initialize":
        return None
    from utils.agent_identity import (
        MCP_AGENT_ID_HEADER,
        mcp_fingerprint,
        register_mcp_handshake,
        resolve_agent_id,
    )

    params = cand.get("params") if isinstance(cand.get("params"), dict) else {}
    client_info = params.get("clientInfo") if isinstance(params.get("clientInfo"), dict) else {}
    headers = _scope_headers(scope)
    announcement = (
        headers.get(MCP_AGENT_ID_HEADER)
        or _safe_announcement(params.get("_meta"))
        or _safe_announcement(client_info)
    )
    if not announcement:
        # No announcement at the handshake -> NO pin.  A client that opted
        # out of identity keeps today's exact behavior on every later call
        # (per-call mint, or the "0" tail on the scratch lane); the register
        # below is reserved for clients that engaged the identity lane,
        # including announce-but-unusable (which resolve to a pinned mint).
        return None
    agent_id, provenance = resolve_agent_id(announcement)
    fingerprint = mcp_fingerprint(
        (scope.get("client") or [None])[0] if scope.get("client") else None,
        headers.get("user-agent"),
    )
    register_mcp_handshake(fingerprint, agent_id, provenance)
    _trace(
        "MCP_IDENTIFY",
        agent_id=agent_id,
        provenance=provenance,
        fingerprint=f"{fingerprint[0]}|{fingerprint[1][:64]}",
        client_info=json.dumps(client_info, default=str),
    )
    return agent_id


def _safe_announcement(meta) -> str | None:
    from utils.agent_identity import extract_meta_agent_id

    return extract_meta_agent_id(meta)


# Trusted transport-level envelope keys for the /mcp call lane (never
# exposed in LLM-facing tool argument schemas). Mirrors the
# X-Daharness-Agent-Id / params._meta pattern from utils/agent_identity.py so
# host bridges (Pi, DaWeb, QuickJS runner) can supply turn_key/chat_id/cell_id
# out-of-band without letting the model mint fresh budgets.
MCP_TURN_KEY_HEADER = "x-daharness-turn-key"
MCP_CHAT_ID_HEADER = "x-daharness-chat-id"
MCP_CELL_ID_HEADER = "x-daharness-cell-id"
MCP_META_TURN_KEY = "turn_key"
MCP_META_CHAT_ID_KEY = "chat_id"
MCP_META_CELL_ID_KEY = "cell_id"


def _extract_meta_field(meta, key: str) -> str | None:
    """Read an extra field from MCP ``params._meta`` (dict or Pydantic model)."""
    if meta is None:
        return None
    if isinstance(meta, dict):
        raw = meta.get(key)
    else:
        raw = getattr(meta, key, None)
        if raw is None:
            extra = getattr(meta, "model_extra", None)
            raw = extra.get(key) if isinstance(extra, dict) else None
    if raw is None:
        return None
    return str(raw).strip() or None


def _blocked_before_dispatch(result: Any) -> bool:
    """True when executor refused a call before running any tool body.

    Covers preflight validation rejections and operator ``disabled_tools``
    refusals so ``ToolBudget.refund`` can release the reserved slot.
    """
    if not isinstance(result, dict):
        return False
    if result.get("phase") == "preflight" and result.get("status") == "Rejected":
        return True
    return result.get("disabled") is True


def _budget_exhausted_envelope(
    budget_meta: dict,
    *,
    tool_id: str | None = None,
    tool_name: str | None = None,
) -> dict:
    """Unified top-level ``budget_exhausted`` envelope across REST, DaWeb, and MCP."""
    out = dict(budget_meta)
    if tool_id is not None:
        out["tool_id"] = tool_id
    if tool_name is not None:
        out["tool_name"] = tool_name
    return out


def _rest_envelope_ctx(
    request: Request,
    req_turn_key: str | None = None,
    req_chat_id: str | None = None,
    req_cell_id: str | None = None,
) -> tuple[str | None, str | None, str | None]:
    """Resolve ``(turn_key, chat_id, cell_id)`` for REST routes.

    Trusted ``X-Daharness-*`` headers take precedence over body fields so
    host bridges (QuickJS runner, DaWeb, operators) can pin turn/cell scope
    out-of-band.
    """
    headers = getattr(request, "headers", None)
    getter = getattr(headers, "get", None) if headers is not None else None

    def _pick(header_name: str, body_val: str | None) -> str | None:
        if getter is not None:
            raw = getter(header_name)
            if raw is not None:
                cleaned = str(raw).strip()
                if cleaned:
                    return cleaned
        if body_val is not None:
            cleaned = str(body_val).strip()
            if cleaned:
                return cleaned
        return None

    return (
        _pick(MCP_TURN_KEY_HEADER, req_turn_key),
        _pick(MCP_CHAT_ID_HEADER, req_chat_id),
        _pick(MCP_CELL_ID_HEADER, req_cell_id),
    )


def _mcp_text(payload) -> list:
    """Serialize a payload to a single MCP TextContent list and record its
    byte length for the DISPATCH_DONE trace. Centralizes the json.dumps so
    every success return path reports response-composition size."""
    text = json.dumps(payload, default=str)
    try:
        _disp_result_len_var.set(len(text.encode("utf-8", "replace")))
    except Exception:
        logging.getLogger(__name__).debug("swallowed exception in _mcp_text", exc_info=True)
    if mcp_types is None:
        # Fail-soft lane: only reachable if a handler ran without the mcp
        # wheel — degrade to a plain-text content list instead of NameError.
        return [text]
    return [mcp_types.TextContent(type="text", text=text)]

# Fail-soft (0.2.0+pkg8): the mcp wheel rides the Kali apt lane and the
# deb postinst vendor lane (pip --target vendor/, armed by sitecustomize)
# but is NOT a guaranteed import on every host. When neither ran, the
# module-level names go None, the gateway still boots fully for REST, and
# /mcp answers an honest 503 (health reports the lane) instead of the
# whole gateway process dying at import. The lane re-arms once the wheel
# is installed and the process restarts.
try:
    from mcp.server.lowlevel import Server
    from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
    import mcp.types as mcp_types
    _MCP_IMPORT_ERROR = None
except ImportError as _mcp_exc:
    _MCP_IMPORT_ERROR = _mcp_exc
    Server = None
    StreamableHTTPSessionManager = None
    mcp_types = None

# Raw-ASGI answer for the lane on hosts without the wheel. A Response
# instance is itself an ASGI app, which keeps Route methods-open (the
# parity the real /mcp route holds — a coroutine-function endpoint would
# default Route to GET-only and 405 every POST).
_MCP_UNAVAILABLE = JSONResponse(
    {
        "error": "mcp lane unavailable — the mcp wheel failed to import "
                 "at gateway boot. Kali: apt install python3-mcp. "
                 "Debian: (re)install the deb with network access so "
                 "the postinst vendor lane can pip-install it, or "
                 "manually: python3 -m pip install --target "
                 "/usr/share/daharness/vendor mcp. Restart afterwards."
    },
    status_code=503,
)


class _MCPEndpoint:
    """Tiny ASGI adapter around the session manager's request handler.

    ``StreamableHTTPSessionManager.handle_request`` is a *bound method*, which
    Starlette would otherwise treat as an HTTP endpoint (``func(request)``)
    rather than an ASGI app.  Wrapping it in a class instance makes Starlette
    recognise it as a plain ASGI app, so a ``Route`` (exact path, all HTTP
    methods) can serve ``/mcp`` directly — no trailing-slash ``307`` redirect
    like ``app.mount("/mcp", ...)`` would produce.
    """

    def __init__(self, session_manager: "StreamableHTTPSessionManager | None"):
        self._sm = session_manager

    async def __call__(self, scope, receive, send) -> None:
        # Only HTTP requests carry the client-addr + reply-leg signals we want.
        # Lifespan/non-http scopes pass through uninstrumented.
        if scope.get("type") != "http":
            await self._sm.handle_request(scope, receive, send)
            return

        global _in_flight
        op_id = uuid.uuid4().hex[:12]
        client = scope.get("client") or [None, None]
        client_addr = f"{client[0]}:{client[1]}" if client and client[0] else "unknown"
        in_flight_before = _in_flight
        _in_flight += 1
        t0 = time.monotonic()
        _trace(
            "REQUEST_START",
            op_id=op_id,
            client_addr=client_addr,
            in_flight=in_flight_before,
            http_method=scope.get("method"),
            path=scope.get("path"),
        )
        token = _op_id_var.set(op_id)

        resp_bytes = 0
        resp_status = None
        write_ok = True
        exc_type = None

        async def send_wrap(message):
            nonlocal resp_bytes, resp_status, write_ok, exc_type
            try:
                if message.get("type") == "http.response.start":
                    resp_status = message.get("status")
                    # Initialize-time adoption channel (Phase 0.5): when this
                    # POST was an announcing initialize, echo the resolved id
                    # as a response header so a wired client learns what it
                    # now resolves to — and can replay it per call without
                    # the tool-argument lane.
                    init_id = _mcp_init_agent_id.get()
                    if init_id:
                        headers = list(message.get("headers") or [])
                        headers.append((b"x-daharness-agent-id", str(init_id).encode("utf-8")))
                        message = {**message, "headers": headers}
                elif message.get("type") == "http.response.body":
                    resp_bytes += len(message.get("body") or b"")
                await send(message)
            except Exception as e:
                # Client that timed out and closed its socket surfaces HERE as
                # ConnectionResetError / BrokenPipeError / similar. This is the
                # reply-leg-loss signature we are hunting.
                write_ok = False
                exc_type = type(e).__name__
                _trace(
                    "WRITE_EXC",
                    op_id=op_id,
                    exc_type=exc_type,
                    exc_msg=str(e),
                    elapsed_ms=round((time.monotonic() - t0) * 1000, 2),
                    resp_bytes_so_far=resp_bytes,
                )
                raise

        async def receive_wrap():
            msg = await receive()
            # Parse the JSON-RPC body once on the first http.request chunk to
            # extract the jsonrpc id, method, and (for tools/call) the tool name
            # + tool_id. Best-effort: never break the request on a parse miss.
            if msg.get("type") == "http.request":
                body = msg.get("body") or b""
                try:
                    cand, batch_n = _parse_rpc_body(body)
                    if cand is not None:
                        # Phase 0.5 — initialize-time client identity: resolve
                        # + pin (and remember the id for the response header).
                        init_id = _mcp_initialize_identity(scope, cand)
                        if init_id:
                            _mcp_init_agent_id.set(init_id)
                        _trace(
                            "REQUEST_PARSED",
                            op_id=op_id,
                            batch=batch_n,
                            jsonrpc_id=cand.get("id"),
                            rpc_method=cand.get("method"),
                            tool=_get_nested(cand, "params.name"),
                            tool_id=_get_nested(cand, "params.arguments.tool_id"),
                        )
                except Exception:
                    _trace("REQUEST_PARSE_FAIL", op_id=op_id, body_len=len(body))
            return msg

        try:
            await self._sm.handle_request(scope, receive_wrap, send_wrap)
        except Exception as e:
            _trace(
                "HANDLER_EXC",
                op_id=op_id,
                exc_type=type(e).__name__,
                exc_msg=str(e),
                elapsed_ms=round((time.monotonic() - t0) * 1000, 2),
            )
            raise
        finally:
            _in_flight -= 1
            _op_id_var.reset(token)
            _trace(
                "RESPONSE_DONE",
                op_id=op_id,
                elapsed_ms=round((time.monotonic() - t0) * 1000, 2),
                response_bytes=resp_bytes,
                status=resp_status,
                write_completed=write_ok,
                exc_type=exc_type,
                in_flight_after=_in_flight,
            )

from daharness import ToolRegistry, OllamaEmbeddingFunction

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Request models shared by the REST endpoints and the MCP tool wrappers.
# ---------------------------------------------------------------------------
class ToolRequest(BaseModel):
    intent: str | None = None
    # When tool_id is supplied, skip semantic search and execute that exact
    # tool (the model picked it from a tools_search menu).  When only intent
    # is supplied, fall back to the legacy auto-resolve-and-execute path.
    tool_id: str | None = None
    arguments: dict | None = None
    # agent_id doubles as the Brain session id and scopes memory reads/writes.
    # Must be a TOP-LEVEL request field, NOT a tool argument (concurrent MCP
    # clients each pass their own; tool schemas stay clean).
    agent_id: str | None = None
    # Result projection mode: "digest" (default — stores full result in
    # scratch, returns a compact summary + scratch_ref), "page" (bounded page
    # of list results + scratch_ref), "full" (raw result, no projection).
    # Small results (under ~2KB) always pass through in full regardless of
    # mode — only large outputs trigger projection.  This is an execution-
    # envelope field — it never reaches the tool body.
    result_mode: str | None = "large"
    # Page-mode parameters (ignored unless result_mode="page").
    page_offset: int | None = 0
    page_limit: int | None = 50
    # Optional chat id for scratch ownership scoping.
    chat_id: str | None = None
    # Per-turn tool budget key (utils/tool_budget.py). Each distinct value
    # starts a fresh budget (e.g. DaWeb passes chat_id:message_id);
    # omit for a rolling per-agent counter with idle-TTL reset.
    turn_key: str | None = None
    # Optional codemode cell identifier (also accepted via X-Daharness-Cell-Id).
    cell_id: str | None = None

class ToolSearchRequest(BaseModel):
    intent: str
    top_k: int | None = 5
    agent_id: str | None = None

class ToolLookupRequest(BaseModel):
    tool_id: str

class MemorySearchRequest(BaseModel):
    namespace: str
    query_text: str | None = None
    agent_id: str | None = None

class MemoryRecallRequest(BaseModel):
    namespace: str = "engagement"
    query_text: str | None = None
    query_embedding: list | None = None
    limit: int | None = 5
    agent_id: str | None = None
    target: str | None = None
    since_hours: float | None = 0.0

class MemoryRememberRequest(BaseModel):
    text: str
    namespace: str = "engagement"
    memory_id: str | None = ""
    agent_id: str | None = None
    important: bool | None = False

class ScratchSearchRequest(BaseModel):
    scratch_ref: str
    agent_id: str | None = None
    offset: int | None = 0
    limit: int | None = 0
    filter: str | None = None
    regex: str | None = None
    fields: str | None = None
    context_lines: int | None = 0
    # Kept optional for backwards-compat REST callers; scratch_search no
    # longer consumes TOOL_BUDGET_PER_TURN (target-touching budget).
    turn_key: str | None = None
    # Optional codemode cell identifier (also accepted via X-Daharness-Cell-Id).
    cell_id: str | None = None


class CodemodeExecuteRequest(BaseModel):
    code: str
    agent_id: str | None = None
    chat_id: str | None = None
    turn_key: str | None = None
    cell_id: str | None = None
    scope_mode: Literal["pure", "scratch-only", "target-touching"] = "target-touching"
    timeout_ms: int | None = None
    max_output_tokens: int | None = None
    memory_limit_mb: int | None = None
    interrupt_budget: int | None = None


# Input schemas advertised over MCP — kept in sync with the models above so a
# tool/call and the matching REST endpoint accept exactly the same payload.
_MCP_TOOL_EXECUTE_SCHEMA = {
    "type": "object",
    "properties": {
        "intent": {
            "type": "string",
            "description": (
                "Natural-language description of what the caller wants. "
                "Used to auto-resolve the best matching tool when tool_id "
                "is NOT supplied. Ignored when tool_id is supplied."
            ),
        },
        "tool_id": {
            "type": "string",
            "description": (
                "Exact tool id (dotted python path, e.g. "
                "'auxiliaries.nmap.run_scan') from a tools_search result. "
                "When supplied, this tool is executed directly — no semantic "
                "search is performed. Call tools_search first to get the menu "
                "of candidates, then pass the chosen tool_id here."
            ),
        },
        "arguments": {"type": "object"},
        "agent_id": {
            "type": "string",
            "description": (
                "Identity of the running model/agent. Used as the Brain "
                "session id so concurrent agents get isolated tool state "
                "(e.g. separate msfconsole handles). Backwards-compat "
                "per-call lane — always wins over the initialize-time "
                "pin. Preferred: announce once on the /mcp initialize "
                "handshake (X-Daharness-Agent-Id header, params._meta, or "
                "clientInfo extra); later calls resolve through that pin "
                "(and the initialize response echoes the resolved id in "
                "X-Daharness-Agent-Id). Omit both to get a minted "
                "anon-<hex> per call from the shared default behavior."
            ),
        },
        "result_mode": {
            "type": "string",
            "enum": ["full", "digest", "page"],
            "default": "digest",
            "description": (
                "Result projection mode. 'digest' (default) stores the full "
                "result in scratch and returns a compact per-tool digest + a "
                "scratch_ref for later retrieval. 'page' returns a bounded "
                "page of list results + a scratch_ref. 'full' returns the raw "
                "tool result with no projection. Small results (under ~2KB) "
                "always pass through in full regardless of mode. Use 'full' "
                "only when you need the complete raw output in context."
            ),
        },
        "page_offset": {
            "type": "integer",
            "default": 0,
            "description": "Page offset (page mode only).",
        },
        "page_limit": {
            "type": "integer",
            "default": 50,
            "description": "Page size cap (page mode only).",
        },
        # turn_key / chat_id / cell_id are intentionally NOT exposed in the
        # LLM-facing MCP schema: a model that can supply turn_key can mint a
        # fresh tool budget at will. Host bridges pass them out-of-band via
        # params._meta or X-Daharness-Turn-Key / X-Daharness-Chat-Id /
        # X-Daharness-Cell-Id headers.
    },
    # At least one of intent or tool_id must be present; validated in the handler.
}
_MCP_TOOL_SEARCH_SCHEMA = {
    "type": "object",
    "properties": {
        "intent": {
            "type": "string",
            "description": (
                "Natural-language description of what the caller wants. "
                "Returns up to top_k candidate tools with their ids, "
                "capabilities, parameter schemas, and semantic distances. "
                "Call this BEFORE tools_execute so the model can pick the "
                "right tool from the menu instead of relying on auto-resolve."
            ),
        },
        "top_k": {
            "type": "integer",
            "default": 5,
            "description": "Number of candidate tools to return (max 10).",
        },
        "agent_id": {
            "type": "string",
            "description": "Identity of the running model/agent (scopes tool state). Omit for the shared default session.",
        },
    },
    "required": ["intent"],
}
_MCP_MEMORY_SEARCH_SCHEMA = {
    "type": "object",
    "properties": {
        "namespace": {"type": "string"},
        "query_text": {"type": "string"},
        "agent_id": {"type": "string", "description": "Scope to one running model's memories; omit for the shared pool."},
    },
    "required": ["namespace", "query_text"],
}
_MCP_MEMORY_RECALL_SCHEMA = {
    "type": "object",
    "properties": {
        "namespace": {"type": "string", "default": "engagement"},
        "query_text": {
            "type": "string",
            "description": "Natural-language query embedded server-side (preferred).",
        },
        "query_embedding": {
            "type": "array",
            "items": {"type": "number"},
            "description": "Optional precomputed embedding vector.",
        },
        "limit": {"type": "integer", "default": 5},
        "agent_id": {"type": "string", "description": "Scope to one running model's memories; omit for the shared pool."},
        "target": {"type": "string", "description": "Optional host/IP substring filter."},
        "since_hours": {"type": "number", "default": 0, "description": "Optional recency window in hours (0 = all ages)."},
    },
    "required": ["namespace"],
}
_MCP_MEMORY_REMEMBER_SCHEMA = {
    "type": "object",
    "properties": {
        "text": {"type": "string", "description": "Self-contained fact/finding to store."},
        "namespace": {"type": "string", "default": "engagement"},
        "memory_id": {"type": "string", "description": "Optional stable id (reusing upserts)."},
        "agent_id": {"type": "string", "description": "Optional owner tag; omit for the shared pool."},
        "important": {"type": "boolean", "default": False, "description": "Protect entry from deletion."},
    },
    "required": ["text"],
}
_MCP_MEMORY_LIST_NAMESPACES_SCHEMA = {
    "type": "object",
    "properties": {},
}

# Tool names exposed over MCP.  These wrap the same operations the REST
# entrypoints perform — the gateway is now an MCP wrapper around the same
# simple ``tools/execute`` + memory operations, not a replacement for them.
TOOL_EXECUTE = "tools_execute"
TOOL_SEARCH = "tools_search"
MEMORY_SEARCH = "memory_search"
MEMORY_RECALL = "memory_recall"
MEMORY_REMEMBER = "memory_remember"
MEMORY_LIST_NAMESPACES = "memory_list_namespaces"
SCRATCH_SEARCH = "scratch_search"


class APIGateway:
    def __init__(self, tool_registry: ToolRegistry, memory_service, api_key: str | None = None):
        self.tool_registry = tool_registry
        self.memory_service = memory_service
        self.api_key = api_key
        # Per-turn tool-call budget (utils/tool_budget.py) shared by the
        # REST and MCP dispatch paths below.
        self.tool_budget = ToolBudget()

        # Shared QuickJS codemode execution service (DaWeb + Pi parity).
        from daharness.codemode import CodemodeService
        self.codemode = CodemodeService(self.in_process_dispatch)

        # Registry availability guard (degraded-mode lane). ``tool_registry``
        # is None when the SQLite-backed vector store failed to open at
        # gateway boot; the manifest store IS the registry, so every tool
        # op (exact-id included) needs it on this lane. Semantic lookup +
        # dispatch return the same remediation; /health, scratch (the
        # durable store) and memory (own embedded store) are registry-
        # independent and stay fully live.
        self.registry_down_reason = None
        if tool_registry is None:
            self.registry_down_reason = (
                "tool registry unavailable — the SQLite vector store "
                "failed to open. Remediation: `sudo daharness doctor` "
                "grades the lane; check that the workspace root is "
                "writable and tool_registry.db is not locked."
            )
        # Build self.app (FastAPI + MCP transport + every route) — kept in a
        # named method so the degraded-guard above and the app assembly have
        # an explicit boundary. self.app exists by the time __init__ returns.
        self._init_mcp_and_app()

    def _registry_unavailable(self, what: str):
        """Uniform degraded-lane answer for every registry consumer.

        ``what`` names the operation for the log line; the response shape
        matches each caller's lane (HTTPException on REST, dict on MCP —
        callers wrap). Never a bare 500: an operator mid-incident gets the
        doctor's remediation, not a stack dump."""
        assert self.registry_down_reason
        logging.info("Refused %s: registry unavailable (vector store down)", what)
        return self.registry_down_reason

    def _init_mcp_and_app(self) -> None:
        """MCP server + FastAPI app assembly — the continuation of __init__.

        Named method so the degraded-guard insert and the app build have an
        explicit boundary; run() calls it after constructing APIGateway."""
        # --- MCP server + transport ------------------------------------------
        # Fail-soft (0.2.0+pkg8): when the mcp wheel failed to import the
        # session manager is never built (self.session_manager stays None)
        # and the app boots WITHOUT a lifespan — REST routes stay up, /mcp
        # serves _mcp_unavailable's 503, /health reports the lane. With the
        # wheel present, behavior is byte-identical to the pre-split build.
        self.mcp_server = None
        self.session_manager = None
        if StreamableHTTPSessionManager is None:
            logging.getLogger(__name__).error(
                "[gateway] mcp wheel failed to import at module load — the "
                "REST routes stay up, /mcp serves a 503 until it is "
                "installed and this process restarts. Import error: %s",
                _MCP_IMPORT_ERROR,
            )
        else:
            # One low-level MCP server exposes the framework's operations as
            # MCP tools; the streamable-HTTP session manager turns it into an
            # ASGI app that we mount on the *same* FastAPI app as the REST
            # routes, so REST callers and MCP clients hit the identical
            # dispatch logic.
            self.mcp_server = Server("daharness")
            self._register_mcp_handlers()
            # json_response=True: plain application/json POST responses instead of
            # SSE framing, for simple clients that do not parse event streams.
            # stateless=True: accept requests that do not echo Mccp-Session-Id;
            # otherwise clients that don't track sessions get a green initialize
            # but tools/list fails 400 "Missing session ID" and lists no tools.
            self.session_manager = StreamableHTTPSessionManager(
                app=self.mcp_server, json_response=True, stateless=True
            )

            async def lifespan(app: FastAPI):
                # The session manager owns the per-connection MCP sessions; it must
                # be started for the lifetime of the app.  Running it here (rather
                # than as the mounted app's own lifespan, which Starlette does not
                # propagate to mounts) keeps every connection's state alive for as
                # long as uvicorn is serving.
                async with self.session_manager.run():
                    try:
                        yield
                    finally:
                        await self.codemode.shutdown()

        self.app = FastAPI(lifespan=lifespan if self.session_manager else None)

        # --- API key middleware -------------------------------------------------
        # If GATEWAY_API_KEY is set (either via constructor or env), every
        # request must carry a matching ``X-API-Key`` header (or
        # ``Authorization: Bearer <key>``).  When no key is configured the
        # gateway runs in open dev mode — but logs a prominent warning so the
        # operator knows it's unauthenticated.  This gates the REST routes AND
        # the mounted MCP endpoint at ``/mcp``.
        expected_key = self.api_key or os.getenv("GATEWAY_API_KEY")
        if expected_key:
            logger.info("[gateway] API key authentication enabled")
        else:
            logger.warning("[gateway] GATEWAY_API_KEY not set — running in unauthenticated dev mode")

        @self.app.middleware("http")
        async def verify_api_key(request: Request, call_next):
            if not expected_key:
                return await call_next(request)
            # Skip docs/health endpoints so the OpenAPI spec stays reachable.
            if request.url.path in ("/docs", "/redoc", "/openapi.json", "/health"):
                return await call_next(request)
            provided = request.headers.get("X-API-Key")
            if not provided:
                auth = request.headers.get("Authorization", "")
                if auth.lower().startswith("bearer "):
                    provided = auth[7:].strip()
            if not provided or not secrets.compare_digest(provided, expected_key):
                return JSONResponse(status_code=401, content={"detail": "Invalid or missing API key"})
            return await call_next(request)

        # --- REST entrypoints (unchanged) ------------------------------------
        @self.app.get("/health")
        async def health():
            # Registry lane graded honestly: degraded (not "down") when
            # chroma was unreachable at boot — the process answers, the
            # semantic half doesn't. Consumers poll this instead of
            # interpreting a 503 on /tools/*.
            health: dict = {
                "status": "degraded" if self.tool_registry is None else "ok",
                "registry": ("down — " + self.registry_down_reason
                             if self.tool_registry is None else "ready (SQLite vector store)"),
            }
            # MCP lane graded the same way (fail-soft import): a 503 on /mcp
            # is legible from here without a probe against the endpoint.
            health["mcp"] = (
                "ready (streamable-HTTP at /mcp)" if self.session_manager
                else "unavailable — mcp wheel failed to import at boot; "
                     "install it and restart the gateway"
            )
            return health

        @self.app.post("/tools/execute")
        async def execute_tool(req: ToolRequest, request: Request):
            # Two dispatch modes:
            # 1. tool_id supplied → execute that exact tool (model picked it
            #    from a /tools/search menu).  Skip semantic search entirely.
            # 2. only intent supplied → legacy auto-resolve-and-execute:
            #    find_best_tool picks the single best match and fires it.
            if req.tool_id:
                if self.tool_registry is None:
                    raise HTTPException(503, self._registry_unavailable("exact tool dispatch"))
                manifest = await self.tool_registry.find_tool_by_id(req.tool_id)
                if not manifest:
                    raise HTTPException(404, f"No tool found with id '{req.tool_id}'")
            else:
                if not req.intent:
                    raise HTTPException(400, "Either 'intent' or 'tool_id' is required")
                if self.tool_registry is None:
                    raise HTTPException(503, self._registry_unavailable("intent dispatch"))
                manifest = await self.tool_registry.find_best_tool(req.intent)
                if not manifest:
                    raise HTTPException(404, "No tool found for intent")

            # Single deterministic preflight gate (daharness/preflight.py) — runs
            # BEFORE tool_budget.pre_dispatch so malformed args never burn a
            # budget slot and all lanes share one rejection schema.
            preflight_args, preflight_rej = self._preflight_args(manifest, req.arguments)
            if preflight_rej is not None:
                raise HTTPException(422, detail=preflight_rej)

            # Phase 0 identity (announce-or-mint): the client's announced
            # agent_id is normalized and used as-is; "0" stays the explicit
            # shared session; null/bad announcements get a minted
            # anon-<8hex> with an adopt-on-echo hint on the response. This
            # is THE minting point for the REST lane — downstream consumers
            # (budget, Brain session, scratch, jobs, journal) all key on the
            # resolved value.
            from utils.agent_identity import resolve_agent_id
            resolved_agent_id, agent_provenance = resolve_agent_id(req.agent_id)

            # Per-turn / per-cell tool budget (utils/tool_budget.py): count
            # the call, refuse executions past the cap, and wrap the final
            # result with an end-turn directive. Terminal-lane tools
            # (memory/findings) stay callable past the cap so the model can
            # still write itself up.
            turn_key, chat_id, cell_id = _rest_envelope_ctx(
                request, req.turn_key, req.chat_id, req.cell_id
            )
            budget_decision, budget_meta = self.tool_budget.pre_dispatch(
                resolved_agent_id, turn_key, manifest.module_id, cell_id=cell_id
            )
            if budget_decision == BUDGET_EXHAUSTED:
                logging.info(
                    "Budget refused tool %s for agent '%s' (turn %r, cell %r): %s/%s used",
                    manifest.module_id, req.agent_id, turn_key, cell_id,
                    budget_meta.get("used"), budget_meta.get("limit"),
                )
                return _budget_exhausted_envelope(
                    budget_meta,
                    tool_id=manifest.module_id,
                    tool_name=manifest.external_sanitized_description,
                )

            # agent_id doubles as the Brain session id, so each identified
            # agent gets its own isolated tool state on the sidecar. The
            # RESOLVED identity is passed through verbatim — the executor
            # must not re-resolve (a minted id re-resolved by normalize re-
            # minted into a DIFFERENT anon id, so the executor ran as an
            # identity the client never saw; adoption then keyed nothing).
            async with self.tool_budget.acquire_outbound(
                resolved_agent_id, turn_key, cell_id=cell_id
            ):
                execution_result = await self.tool_registry.execute_tool(
                    manifest, preflight_args, session_id=resolved_agent_id,
                    agent_identity=(resolved_agent_id, agent_provenance),
                )
            if _blocked_before_dispatch(execution_result):
                self.tool_budget.refund(
                    resolved_agent_id, turn_key, manifest.module_id, cell_id=cell_id
                )

            # Result projection: ``large`` (default) caps field sizes so a single
            # response can't blow up the model's context; ``digest`` compacts
            # to a one-liner; ``page`` returns a bounded page.  ``full`` is
            # gone — aliased to ``large`` by the projection layer.
            # See utils/result_projection.py.
            mode = (req.result_mode or "large").strip().lower()
            if mode != "large" or True:
                # Every mode goes through project_result now — large is the
                # passthrough-with-caps path, not a skip.
                from utils.result_projection import project_result
                execution_result = project_result(
                    execution_result,
                    result_mode=mode,
                    tool_id=manifest.module_id,
                    agent_id=resolved_agent_id,
                    chat_id=chat_id,
                    page_offset=req.page_offset or 0,
                    page_limit=req.page_limit or 50,
                )

            # End-turn directive for the turn's final call — applied AFTER
            # projection so it survives digest replacement and reaches the
            # model's context either way.
            if budget_decision == BUDGET_LAST:
                execution_result = wrap_result(
                    execution_result,
                    terminal_directive(
                        BUDGET_LAST,
                        budget_meta["used"],
                        budget_meta["limit"],
                        scope=budget_meta.get("scope", "turn"),
                    ),
                    budget_meta,
                )

            # Return the result along with identifying information about the
            # tool used + the resolved identity (a minted id echoes here as
            # identity.hint so a client can adopt it for continuity).
            logging.info(f"Executed tool {manifest.module_id} for intent '{req.intent}' with result: {execution_result}")
            return {
                "tool_id": manifest.module_id,
                "tool_name": manifest.external_sanitized_description,
                "identity": {
                    "agent_id": resolved_agent_id,
                    "provenance": agent_provenance,
                    **(
                        {"hint": (
                            f"No agent_id was announced; this call ran as minted "
                            f"identity '{resolved_agent_id}'. Adopt this id on "
                            "your next calls (agent_id field) for scratch/job "
                            "continuity."
                        )}
                        if agent_provenance == "minted" else {}
                    ),
                },
                "result": execution_result
            }

        @self.app.post("/tools/search")
        async def search_tools(req: ToolSearchRequest):
            """Return a menu of up to top_k candidate tools for an intent.

            Mirrors the secretary's search_tools: the model calls this first,
            picks a tool_id from the results, then calls /tools/execute with
            that tool_id.  This avoids the misfires that happen when
            /tools/execute auto-resolves a vague intent to the wrong sibling.
            """
            from daharness.registry import SEARCH_MAX_TOP_K
            top_k = max(1, min(int(req.top_k or 5), SEARCH_MAX_TOP_K))
            if self.tool_registry is None:
                raise HTTPException(503, self._registry_unavailable("tool search"))
            manifests = await self.tool_registry.find_tools(req.intent, top_k=top_k)
            if not manifests:
                raise HTTPException(404, "No tools found for intent")
            return {
                "intent": req.intent,
                "candidates": [
                    self.tool_registry.describe_manifest(m, lean=True) for m in manifests
                ],
            }

        @self.app.post("/scratch/search")
        async def scratch_search(req: ScratchSearchRequest, request: Request):
            """Retrieve a stored tool result from the scratch store.

            Ownership is scoped to ``agent_id`` — a ref from another agent
            returns 'not found'. Scratch retrieval is a pure meta-command and
            does NOT consume ``TOOL_BUDGET_PER_TURN`` (the target-touching
            turn budget); field-capping still bounds every returned payload,
            and optional ``SCRATCH_SEARCH_MAX_*`` caps bound non-codemode reads.
            """
            from utils.agent_identity import resolve_agent_id
            resolved_agent_id, _agent_provenance = resolve_agent_id(req.agent_id)
            turn_key, _chat_id, cell_id = _rest_envelope_ctx(
                request, req.turn_key, None, req.cell_id
            )
            scratch_decision, scratch_meta = self.tool_budget.check_scratch_read(
                resolved_agent_id, turn_key, cell_id=cell_id
            )
            if scratch_decision == BUDGET_EXHAUSTED:
                return _budget_exhausted_envelope(scratch_meta, tool_id=SCRATCH_SEARCH)
            from utils.result_projection import _cap_result_fields, _LARGE_MODE_BYTE_CAP
            from utils.scratch_store import get_store
            store = get_store()
            result = store.retrieve(
                req.scratch_ref,
                agent_id=resolved_agent_id,
                offset=req.offset or 0,
                limit=req.limit or 0,
                filter_pattern=req.filter,
                regex_pattern=req.regex,
                fields=req.fields,
                context_lines=req.context_lines or 0,
            )
            if result.get("status") == "error":
                raise HTTPException(404, result["error"])
            # Cap the retrieved payload so scratch_search can't blow up
            # context any more than the original tool call could.
            import json as _json
            try:
                result_size = len(_json.dumps(result, default=str).encode("utf-8"))
            except (TypeError, ValueError):
                result_size = 0
            delivered_size = result_size
            if result_size > _LARGE_MODE_BYTE_CAP:
                result = _cap_result_fields(result)
                result["_scratch_search_capped"] = {
                    "original_size_bytes": result_size,
                    "byte_cap": _LARGE_MODE_BYTE_CAP,
                    "note": (
                        "Retrieved payload exceeded the large-mode byte cap and "
                        "was field-capped. Use 'filter' to grep text fields for "
                        "matching lines, 'regex' for pattern matching, 'fields' "
                        "to select specific fields, or increase 'limit' for more "
                        "list items."
                    ),
                }
                try:
                    delivered_size = len(_json.dumps(result, default=str).encode("utf-8"))
                except (TypeError, ValueError):
                    delivered_size = _LARGE_MODE_BYTE_CAP
            self.tool_budget.record_scratch_read(
                resolved_agent_id, turn_key, delivered_size, cell_id=cell_id
            )
            return result
        
        @self.app.get("/scratch/list")
        async def scratch_list(agent_id: str = "", limit: int = 20):
            """List recent scratch entries for an agent (metadata only)."""
            from utils.scratch_store import get_store
            store = get_store()
            return {"entries": store.list_entries(agent_id or "0", limit=limit)}

        @self.app.get("/scratch/stats")
        async def scratch_stats(agent_id: str = ""):
            """Scratch store statistics (global or per-agent)."""
            from utils.scratch_store import get_store
            store = get_store()
            return store.stats(agent_id or None)

        logging.basicConfig(level=logging.INFO)

        @self.app.post("/memory/search")
        async def search_memory(req: MemorySearchRequest):
            if not req.query_text:
                raise HTTPException(400, "query_text is required for text-based search")
            # Vector store calls are synchronous and would block the event loop
            # (and every concurrent MCP session / REST request) for the duration
            # of the query; run them in a worker thread instead.
            return await asyncio.to_thread(
                self.memory_service.search,
                namespace=req.namespace,
                query_text=req.query_text,
                agent_id=req.agent_id,
            )

        @self.app.post("/memory/recall")
        async def recall_memory(req: MemoryRecallRequest):
            if not req.query_embedding and not req.query_text:
                raise HTTPException(400, "Provide 'query_text' or 'query_embedding'")
            return await self._memory_recall_impl(
                namespace=req.namespace or "engagement",
                query_text=req.query_text,
                query_embedding=req.query_embedding,
                limit=int(req.limit or 5),
                agent_id=req.agent_id,
                target=req.target or "",
                since_hours=float(req.since_hours or 0.0),
            )

        @self.app.post("/memory/remember")
        async def remember_memory(req: MemoryRememberRequest):
            if not (req.text or "").strip():
                raise HTTPException(400, "'text' is required")
            return await self._memory_remember_impl(
                text=req.text,
                namespace=req.namespace or "engagement",
                memory_id=req.memory_id or "",
                agent_id=req.agent_id,
                important=bool(req.important),
            )

        @self.app.get("/memory/namespaces")
        async def list_memory_namespaces():
            namespaces = await asyncio.to_thread(self.memory_service.list_namespaces)
            return {"namespaces": namespaces}

        # --- Shared QuickJS codemode runner routes (DaWeb + Pi) -------------
        def _require_daweb_session_if_proxied(request: Request) -> None:
            if request.headers.get("X-Daweb-Proxy", "").strip() != "1":
                return
            from utils.web_auth import SITE_COOKIE_NAME, check_site_session

            rejection = check_site_session(request.cookies.get(SITE_COOKIE_NAME))
            if rejection is not None:
                status_code, detail = rejection
                raise HTTPException(status_code=status_code, detail=detail)

        def _require_daweb_operator_if_proxied(request: Request) -> None:
            if request.headers.get("X-Daweb-Proxy", "").strip() != "1":
                return
            _require_daweb_session_if_proxied(request)
            from utils.web_auth import OPERATOR_COOKIE_NAME, check_operator_auth

            rejection = check_operator_auth(
                request.headers.get("X-Operator-Key"),
                request.cookies.get(OPERATOR_COOKIE_NAME),
            )
            if rejection is not None:
                status_code, detail = rejection
                raise HTTPException(status_code=status_code, detail=detail)

        @self.app.post("/codemode/execute")
        async def codemode_execute(req: CodemodeExecuteRequest, request: Request):
            # Direct QuickJS cell execution from daweb requires tiered operator unlock.
            _require_daweb_operator_if_proxied(request)
            from utils.agent_identity import resolve_agent_id

            raw_agent = req.agent_id or request.headers.get("X-Daharness-Agent-Id")
            resolved_agent_id, agent_provenance = resolve_agent_id(raw_agent)
            turn_key, chat_id, cell_id = _rest_envelope_ctx(
                request, req.turn_key, req.chat_id, req.cell_id
            )
            result = await self.codemode.execute(
                req.code,
                agent_id=resolved_agent_id,
                turn_key=turn_key,
                chat_id=chat_id,
                cell_id=cell_id,
                scope_mode=req.scope_mode,
                timeout_ms=req.timeout_ms,
                max_output_tokens=req.max_output_tokens,
                memory_limit_mb=req.memory_limit_mb,
                interrupt_budget=req.interrupt_budget,
            )
            result["identity"] = {
                "agent_id": resolved_agent_id,
                "provenance": agent_provenance,
            }
            return result

        @self.app.get("/codemode/cells/{cell_id}/events")
        async def codemode_cell_events(
            cell_id: str,
            request: Request,
            offset: int = 0,
            agent_id: str | None = None,
        ):
            _require_daweb_session_if_proxied(request)
            log = self.codemode.get_event_log(cell_id)
            if log is None:
                raise HTTPException(404, f"Unknown cell_id '{cell_id}'")
            # TODO: decide whether omitting agent_id / X-Daharness-Agent-Id should fail closed
            # instead of skipping the cell ownership check (pre-existing behavior).
            caller_agent = agent_id or request.headers.get("X-Daharness-Agent-Id")
            if caller_agent:
                from utils.agent_identity import resolve_agent_id

                resolved_caller, _ = resolve_agent_id(caller_agent)
                if resolved_caller != log.agent_id:
                    raise HTTPException(404, f"Unknown cell_id '{cell_id}'")
            last_event_id = request.headers.get("Last-Event-ID")
            start_after = offset
            if last_event_id and last_event_id.strip().isdigit():
                start_after = int(last_event_id.strip())

            async def _sse():
                async for ev in log.stream(start_after_id=start_after):
                    yield f"id: {ev['id']}\ndata: {json.dumps(ev, default=str)}\n\n"

            return StreamingResponse(
                _sse(),
                media_type="text/event-stream",
                headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
            )

        @self.app.post("/codemode/cells/{cell_id}/cancel")
        async def codemode_cell_cancel(cell_id: str, request: Request):
            _require_daweb_session_if_proxied(request)
            log = self.codemode.get_event_log(cell_id)
            if log is None:
                raise HTTPException(404, f"Unknown cell_id '{cell_id}'")
            # TODO: decide whether omitting X-Daharness-Agent-Id should fail closed
            # instead of skipping the cell ownership check (pre-existing behavior).
            caller_agent = request.headers.get("X-Daharness-Agent-Id")
            if caller_agent:
                from utils.agent_identity import resolve_agent_id

                resolved_caller, _ = resolve_agent_id(caller_agent)
                if resolved_caller != log.agent_id:
                    raise HTTPException(404, f"Unknown cell_id '{cell_id}'")
            cancelled = await self.codemode.cancel_cell(cell_id)
            return {"cell_id": cell_id, "cancelled": cancelled}

        @self.app.get("/codemode/stats")
        async def codemode_stats(request: Request):
            _require_daweb_session_if_proxied(request)
            return self.codemode.stats()

        # --- Reusable web-bridge routes (/sessions, /chat, /memories) --------
        # Same-process mount keeps one port + shared auth middleware/memory
        # service; the router itself lives in web_bridge.py so it can also run
        # standalone if needed later.
        from web_bridge import create_bridge_router

        self.app.include_router(
            create_bridge_router(
                lambda: self.memory_service,
                tool_registry_provider=lambda: self.tool_registry,
                meta_tool_dispatcher=self.in_process_dispatch,
                codemode_service_provider=lambda: self.codemode,
            )
        )

        # --- MCP transport route --------------------------------------------
        # Serve the streamable-HTTP ASGI app at exactly /mcp via a Route (not
        # ``app.mount``).  Mount would 307-redirect /mcp -> /mcp/ and break MCP
        # clients that don't follow redirects; a Route on the ASGI adapter
        # above serves /mcp directly for all methods.  The API-key middleware
        # still wraps the whole router, so /mcp is gated by the same key as
        # the REST routes.  MCP clients connect here and use tools/list +
        # tools/call; the handlers route to the exact same registry/memory
        # code the REST endpoints use.
        self.app.router.routes.append(
            Route(
                "/mcp",
                _MCPEndpoint(self.session_manager) if self.session_manager
                else _MCP_UNAVAILABLE,
            )
        )

    # --- In-process meta-tool dispatch (used by daweb chat proxy) -------------

    async def in_process_dispatch(
        self,
        name: str,
        arguments: dict,
        *,
        agent_id: str,
        turn_key: str | None = None,
        chat_id: str | None = None,
        cell_id: str | None = None,
    ) -> tuple[Any, bool]:
        """Dispatch one of the 5 meta-tools directly in-process.

        Returns ``(payload, is_error)`` reusing the exact registry, budget,
        projection, memory, and scratch-store logic shared by REST and MCP —
        with zero JSON-RPC or ``TextContent`` double-encoding overhead.
        """
        from utils.agent_identity import resolve_agent_id

        resolved_agent_id, agent_provenance = resolve_agent_id(agent_id)
        try:
            if name == TOOL_SEARCH:
                intent = arguments.get("intent")
                if not intent:
                    return {"error": f"{TOOL_SEARCH}: 'intent' is required"}, True
                from daharness.registry import SEARCH_MAX_TOP_K

                top_k = max(1, min(int(arguments.get("top_k") or 5), SEARCH_MAX_TOP_K))
                if self.tool_registry is None:
                    return {"error": self._registry_unavailable("chat tools_search")}, True
                manifests = await self.tool_registry.find_tools(intent, top_k=top_k)
                if not manifests:
                    return {"intent": intent, "candidates": []}, False
                return {
                    "intent": intent,
                    "candidates": [
                        self.tool_registry.describe_manifest(m, lean=True) for m in manifests
                    ],
                }, False

            if name == TOOL_EXECUTE:
                if self.tool_registry is None:
                    return {"error": self._registry_unavailable("chat tools_execute")}, True
                tool_id = arguments.get("tool_id")
                intent = arguments.get("intent")
                if tool_id:
                    manifest = await self.tool_registry.find_tool_by_id(tool_id)
                    if not manifest:
                        return {"error": f"No tool found with id '{tool_id}'"}, True
                elif intent:
                    manifest = await self.tool_registry.find_best_tool(intent)
                    if not manifest:
                        return {"error": f"No tool found for intent: {intent}"}, True
                else:
                    return {
                        "error": f"{TOOL_EXECUTE}: either 'tool_id' or 'intent' is required."
                    }, True

                tool_args, preflight_rej = self._preflight_args(
                    manifest, arguments.get("arguments")
                )
                if preflight_rej is not None:
                    return preflight_rej, True

                budget_decision, budget_meta = self.tool_budget.pre_dispatch(
                    resolved_agent_id, turn_key, manifest.module_id, cell_id=cell_id
                )
                if budget_decision == BUDGET_EXHAUSTED:
                    return _budget_exhausted_envelope(
                        budget_meta,
                        tool_id=manifest.module_id,
                        tool_name=manifest.external_sanitized_description,
                    ), False

                async with self.tool_budget.acquire_outbound(
                    resolved_agent_id, turn_key, cell_id=cell_id
                ):
                    result = await self.tool_registry.execute_tool(
                        manifest,
                        tool_args,
                        session_id=resolved_agent_id,
                        agent_identity=(resolved_agent_id, agent_provenance),
                        journal_lane="daweb_lane",
                    )
                if _blocked_before_dispatch(result):
                    self.tool_budget.refund(
                        resolved_agent_id, turn_key, manifest.module_id, cell_id=cell_id
                    )
                mode = (arguments.get("result_mode") or "large").strip().lower()
                if isinstance(result, dict):
                    from utils.result_projection import project_result

                    result = project_result(
                        result,
                        result_mode=mode,
                        tool_id=manifest.module_id,
                        agent_id=resolved_agent_id,
                        chat_id=chat_id,
                        page_offset=int(arguments.get("page_offset") or 0),
                        page_limit=int(arguments.get("page_limit") or 50),
                    )
                if budget_decision == BUDGET_LAST:
                    result = wrap_result(
                        result,
                        terminal_directive(
                            BUDGET_LAST,
                            budget_meta["used"],
                            budget_meta["limit"],
                            scope=budget_meta.get("scope", "turn"),
                        ),
                        budget_meta,
                    )
                return {
                    "tool_id": manifest.module_id,
                    "tool_name": manifest.external_sanitized_description,
                    "result": result,
                }, False

            if name == MEMORY_SEARCH:
                namespace = arguments.get("namespace") or "engagement"
                query_text = arguments.get("query_text")
                if not query_text:
                    return {"error": f"{MEMORY_SEARCH}: 'query_text' is required"}, True
                res = await asyncio.to_thread(
                    self.memory_service.search,
                    namespace=namespace,
                    query_text=query_text,
                    agent_id=arguments.get("agent_id"),
                )
                return res, False

            if name == MEMORY_RECALL:
                namespace = arguments.get("namespace") or "engagement"
                query_embedding = arguments.get("query_embedding")
                query_text = arguments.get("query_text")
                if not query_embedding and not query_text:
                    return {
                        "error": f"{MEMORY_RECALL}: provide 'query_text' or 'query_embedding'"
                    }, True
                res = await self._memory_recall_impl(
                    namespace=namespace,
                    query_text=query_text,
                    query_embedding=query_embedding,
                    limit=int(arguments.get("limit") or 5),
                    agent_id=arguments.get("agent_id"),
                    target=arguments.get("target") or "",
                    since_hours=float(arguments.get("since_hours") or 0.0),
                )
                return res, False

            if name == MEMORY_REMEMBER:
                text = (arguments.get("text") or "").strip()
                if not text:
                    return {"error": f"{MEMORY_REMEMBER}: 'text' is required"}, True
                res = await self._memory_remember_impl(
                    text=text,
                    namespace=arguments.get("namespace") or "engagement",
                    memory_id=arguments.get("memory_id") or "",
                    agent_id=arguments.get("agent_id"),
                    important=bool(arguments.get("important")),
                )
                return res, False

            if name == MEMORY_LIST_NAMESPACES:
                namespaces = await asyncio.to_thread(self.memory_service.list_namespaces)
                return {"namespaces": namespaces}, False

            if name == SCRATCH_SEARCH:
                scratch_ref = arguments.get("scratch_ref")
                if not scratch_ref:
                    return {"error": f"{SCRATCH_SEARCH}: 'scratch_ref' is required"}, True
                # Pure meta-command: does not consume TOOL_BUDGET_PER_TURN.
                # Optional SCRATCH_SEARCH_MAX_* caps bound non-codemode reads.
                scratch_decision, scratch_meta = self.tool_budget.check_scratch_read(
                    resolved_agent_id, turn_key, cell_id=cell_id
                )
                if scratch_decision == BUDGET_EXHAUSTED:
                    return _budget_exhausted_envelope(
                        scratch_meta, tool_id=SCRATCH_SEARCH
                    ), False
                from utils.result_projection import _LARGE_MODE_BYTE_CAP, _cap_result_fields
                from utils.scratch_store import get_store

                store = get_store()
                result = store.retrieve(
                    scratch_ref,
                    agent_id=resolved_agent_id,
                    offset=int(arguments.get("offset") or 0),
                    limit=int(arguments.get("limit") or 0),
                    filter_pattern=arguments.get("filter"),
                    regex_pattern=arguments.get("regex"),
                    fields=arguments.get("fields"),
                    context_lines=int(arguments.get("context_lines") or 0),
                )
                if result.get("status") == "error":
                    return {"error": result["error"]}, True
                try:
                    result_size = len(json.dumps(result, default=str).encode("utf-8"))
                except (TypeError, ValueError):
                    result_size = 0
                delivered_size = result_size
                if result_size > _LARGE_MODE_BYTE_CAP:
                    result = _cap_result_fields(result)
                    result["_scratch_search_capped"] = {
                        "original_size_bytes": result_size,
                        "byte_cap": _LARGE_MODE_BYTE_CAP,
                    }
                    try:
                        delivered_size = len(json.dumps(result, default=str).encode("utf-8"))
                    except (TypeError, ValueError):
                        delivered_size = _LARGE_MODE_BYTE_CAP
                self.tool_budget.record_scratch_read(
                    resolved_agent_id, turn_key, delivered_size, cell_id=cell_id
                )
                return result, False

            return {"error": f"Unknown tool: {name}"}, True
        except Exception as exc:  # noqa: BLE001 - surface cleanly to chat loop
            logger.error("[gateway] in_process_dispatch '%s' failed: %s", name, exc, exc_info=True)
            return {"error": f"{name}: {exc}"}, True

    # --- MCP handlers ---------------------------------------------------------
    def _register_mcp_handlers(self) -> None:
        server = self.mcp_server

        @server.list_tools()
        async def list_tools() -> list[mcp_types.Tool]:
            return [
                mcp_types.Tool(
                    name=TOOL_SEARCH,
                    description=(
                        "Semantic search over the tool registry. Returns a menu "
                        "of up to top_k candidate tools (id, capability, parameter "
                        "schema, semantic distance) for a natural-language intent. "
                        "ALWAYS call this BEFORE tools_execute so the model can "
                        "pick the right tool from the menu instead of relying on "
                        "auto-resolve, which misfires on ambiguous intents. "
                        "Mirrors POST /tools/search."
                    ),
                    inputSchema=_MCP_TOOL_SEARCH_SCHEMA,
                ),
                mcp_types.Tool(
                    name=TOOL_EXECUTE,
                    description=(
                        "Execute a tool. Two modes: (1) Pass tool_id (from a "
                        "tools_search result) to execute that exact tool directly "
                        "— preferred, no semantic search. (2) Pass only intent to "
                        "auto-resolve and execute the best single match — legacy "
                        "mode, prone to misfiring on ambiguous intents. Mirrors "
                        "POST /tools/execute."
                    ),
                    inputSchema=_MCP_TOOL_EXECUTE_SCHEMA,
                ),
                mcp_types.Tool(
                    name=MEMORY_SEARCH,
                    description=(
                        "Search a memory namespace by text query. "
                        "Mirrors POST /memory/search."
                    ),
                    inputSchema=_MCP_MEMORY_SEARCH_SCHEMA,
                ),
                mcp_types.Tool(
                    name=MEMORY_RECALL,
                    description=(
                        "Recall memories from a namespace by vector similarity. "
                        "Provide query_text (embedded server-side) or query_embedding. "
                        "Supports optional target and since_hours filters. "
                        "Mirrors POST /memory/recall."
                    ),
                    inputSchema=_MCP_MEMORY_RECALL_SCHEMA,
                ),
                mcp_types.Tool(
                    name=MEMORY_REMEMBER,
                    description=(
                        "Store a self-contained fact or finding in persistent "
                        "vector memory (embedding computed server-side). "
                        "Mirrors POST /memory/remember."
                    ),
                    inputSchema=_MCP_MEMORY_REMEMBER_SCHEMA,
                ),
                mcp_types.Tool(
                    name=MEMORY_LIST_NAMESPACES,
                    description=(
                        "List all existing memory namespaces in the vector store. "
                        "Mirrors GET /memory/namespaces."
                    ),
                    inputSchema=_MCP_MEMORY_LIST_NAMESPACES_SCHEMA,
                ),
                mcp_types.Tool(
                    name=SCRATCH_SEARCH,
                    description=(
                        "Retrieve the full or filtered output of a prior tool "
                        "call whose result_mode was 'digest' or 'page'. Pass "
                        "the scratch_ref (e.g. 'scratch:abc123') returned by "
                        "tools_execute, plus the agent_id that was used for "
                        "the original call. Optional offset/limit page list "
                        "fields; 'filter' greps text fields line-by-line "
                        "(case-insensitive substring) AND narrows list items; "
                        "'regex' applies a Python regex to text fields; "
                        "'fields' selects specific fields by name "
                        "(comma-separated, e.g. 'body_head,http_status'); "
                        "'context_lines' adds N lines of context around each "
                        "grep match. Mirrors POST /scratch/search."
                    ),
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "scratch_ref": {
                                "type": "string",
                                "description": "The scratch:<hex> reference from a prior tools_execute result.",
                            },
                            "agent_id": {
                                "type": "string",
                                "description": "The agent_id used for the original call (ownership check).",
                            },
                            "offset": {
                                "type": "integer",
                                "default": 0,
                                "description": "Skip the first N items in list-bearing results.",
                            },
                            "limit": {
                                "type": "integer",
                                "default": 0,
                                "description": "Return at most N items (0 = no limit).",
                            },
                            "filter": {
                                "type": "string",
                                "description": "Case-insensitive substring filter. Greps long text fields (body_head, body, logs) line-by-line, returning only matching lines. Also narrows list items.",
                            },
                            "regex": {
                                "type": "string",
                                "description": "Python regex applied to text fields (line-by-line) and list items. Use for pattern extraction: '<input[^>]*type=[\"']hidden[\"']' or 'csrf|token'.",
                            },
                            "fields": {
                                "type": "string",
                                "description": "Comma-separated field names to select (drops all others). E.g. 'body_head,http_status,url' for just the response body and status.",
                            },
                            "context_lines": {
                                "type": "integer",
                                "default": 0,
                                "description": "Lines of context to include before/after each grep match (like grep -C). 0 = matches only.",
                            },
                        },
                        "required": ["scratch_ref"],
                    },
                ),
            ]

        @server.call_tool()
        async def call_tool(name: str, arguments: dict) -> Any:
            # Every branch dispatches to the same code the REST handlers call,
            # so REST and MCP stay behaviourally identical.
            dispatch_id = uuid.uuid4().hex[:12]
            linked_op = _op_id_var.get()
            disp_t0 = time.monotonic()
            _trace(
                "DISPATCH_START",
                dispatch_id=dispatch_id,
                op_id=linked_op,
                tool=name,
                tool_id=arguments.get("tool_id"),
            )
            _disp_result_len_var.set(0)
            try:
                if name == TOOL_SEARCH:
                    intent = arguments.get("intent")
                    if not intent:
                        return self._error(f"{TOOL_SEARCH}: 'intent' is required")
                    from daharness.registry import SEARCH_MAX_TOP_K
                    top_k = max(1, min(int(arguments.get("top_k") or 5), SEARCH_MAX_TOP_K))
                    if self.tool_registry is None:
                        return self._error(self._registry_unavailable("mcp tools_search"))
                    manifests = await self.tool_registry.find_tools(intent, top_k=top_k)
                    if not manifests:
                        return self._error(f"No tools found for intent: {intent}")
                    candidates = [
                        self.tool_registry.describe_manifest(m, lean=True) for m in manifests
                    ]
                    payload = {"intent": intent, "candidates": candidates}
                    return _mcp_text(payload)

                if name == TOOL_EXECUTE:
                    if self.tool_registry is None:
                        return self._error(self._registry_unavailable("mcp tools_call"))
                    tool_id = arguments.get("tool_id")
                    intent = arguments.get("intent")

                    # Mode 1: explicit tool_id → execute directly, no search.
                    if tool_id:
                        manifest = await self.tool_registry.find_tool_by_id(tool_id)
                        if not manifest:
                            return self._error(f"No tool found with id '{tool_id}'")
                    # Mode 2: intent only → legacy auto-resolve-and-execute.
                    elif intent:
                        manifest = await self.tool_registry.find_best_tool(intent)
                        if not manifest:
                            return self._error(f"No tool found for intent: {intent}")
                    else:
                        return self._error(
                            f"{TOOL_EXECUTE}: either 'tool_id' or 'intent' is required. "
                            "Call tools_search first to get candidate tool_ids."
                        )
                    tool_args, preflight_rej = self._preflight_args(
                        manifest, arguments.get("arguments")
                    )
                    if preflight_rej is not None:
                        from daharness.preflight import format_rejection
                        return self._error(
                            f"{TOOL_EXECUTE}: {format_rejection(preflight_rej)}"
                        )
                    # Phase 0/0.5 identity (announce-or-mint) — the MCP lane
                    # resolves in precedence: agent_id tool argument
                    # (documented contract, backwards compat — always wins),
                    # the call's params._meta, the X-Daharness-Agent-Id
                    # header, the initialize-time handshake pin, then mint
                    # anon-<8hex> exactly like the REST lane.
                    session_id, identity_provenance = self._mcp_call_identity(arguments)
                    # Budget & envelope context (turn_key/chat_id/cell_id) come
                    # ONLY from trusted transport metadata (params._meta or
                    # X-Daharness-* headers), never from model-supplied tool
                    # arguments — prevents a model from resetting its own budget.
                    turn_key, chat_id, cell_id = self._mcp_call_envelope_ctx()
                    if "turn_key" in arguments:
                        logger.warning(
                            "Ignoring model-supplied 'turn_key' in MCP %s arguments for agent '%s'",
                            TOOL_EXECUTE, session_id,
                        )
                    # Per-turn tool budget — same rules as the REST path.
                    budget_decision, budget_meta = self.tool_budget.pre_dispatch(
                        session_id, turn_key, manifest.module_id, cell_id=cell_id
                    )
                    if budget_decision == BUDGET_EXHAUSTED:
                        logging.info(
                            "Budget refused tool %s for agent '%s' (turn %r, cell %r): %s/%s used",
                            manifest.module_id, session_id,
                            turn_key, cell_id,
                            budget_meta.get("used"), budget_meta.get("limit"),
                        )
                        # Plain text, not isError — an instruction for the
                        # model to reason over, not a transient error.
                        return _mcp_text(
                            _budget_exhausted_envelope(
                                budget_meta,
                                tool_id=manifest.module_id,
                                tool_name=manifest.external_sanitized_description,
                            )
                        )
                    async with self.tool_budget.acquire_outbound(
                        session_id, turn_key, cell_id=cell_id
                    ):
                        result = await self.tool_registry.execute_tool(
                            manifest, tool_args, session_id=session_id,
                            agent_identity=(session_id, identity_provenance),
                            # Journal attribution: the /mcp route is its own lane
                            # distinct from the REST /tools/execute route sharing
                            # this process (gateway_lane). Socket-side Brain
                            # execution overrides this from _EXECUTED_LANE.
                            journal_lane="mcp_lane",
                        )
                    if _blocked_before_dispatch(result):
                        self.tool_budget.refund(
                            session_id, turn_key, manifest.module_id, cell_id=cell_id
                        )
                    # Result projection (same as REST path).  Default is
                    # ``large`` — capped passthrough, not unbounded ``full``.
                    mode = (arguments.get("result_mode") or "large").strip().lower()
                    if isinstance(result, dict):
                        from utils.result_projection import project_result
                        result = project_result(
                            result,
                            result_mode=mode,
                            tool_id=manifest.module_id,
                            agent_id=session_id,
                            chat_id=chat_id,
                            page_offset=int(arguments.get("page_offset") or 0),
                            page_limit=int(arguments.get("page_limit") or 50),
                        )
                    # End-turn directive for the turn's final call (after
                    # projection so it survives digest replacement).
                    if budget_decision == BUDGET_LAST:
                        result = wrap_result(
                            result,
                            terminal_directive(
                                BUDGET_LAST,
                                budget_meta["used"],
                                budget_meta["limit"],
                                scope=budget_meta.get("scope", "turn"),
                            ),
                            budget_meta,
                        )
                    logger.info(
                        "MCP executed tool %s for intent '%s' (session=%s) with result: %s",
                        manifest.module_id, intent, session_id, result,
                    )
                    payload = {
                        "tool_id": manifest.module_id,
                        "tool_name": manifest.external_sanitized_description,
                        "identity": {
                            "agent_id": session_id,
                            "provenance": identity_provenance,
                            **(
                                {"hint": (
                                    f"No agent_id was announced on this call; it ran as "
                                    f"minted identity '{session_id}'. Pin once on the "
                                    "initialize handshake (agent_id inside params._meta, "
                                    "in clientInfo, or the X-Daharness-Agent-Id header) "
                                    "— or adopt this id on your next calls (agent_id "
                                    "argument) — for scratch/job continuity."
                                )}
                                if identity_provenance == "minted" else {}
                            ),
                        },
                        "result": result,
                    }
                    return _mcp_text(payload)

                if name == MEMORY_SEARCH:
                    namespace = arguments.get("namespace")
                    query_text = arguments.get("query_text")
                    if not namespace:
                        return self._error(f"{MEMORY_SEARCH}: 'namespace' is required")
                    if not query_text:
                        return self._error(f"{MEMORY_SEARCH}: 'query_text' is required for text-based search")
                    agent_id = arguments.get("agent_id")
                    # Run the blocking vector store query off the event loop.
                    result = await asyncio.to_thread(
                        self.memory_service.search,
                        namespace=namespace, query_text=query_text, agent_id=agent_id,
                    )
                    return _mcp_text(result)

                if name == MEMORY_RECALL:
                    namespace = arguments.get("namespace") or "engagement"
                    query_embedding = arguments.get("query_embedding")
                    query_text = arguments.get("query_text")
                    if not query_embedding and not query_text:
                        return self._error(
                            f"{MEMORY_RECALL}: provide 'query_text' or 'query_embedding'"
                        )
                    result = await self._memory_recall_impl(
                        namespace=namespace,
                        query_text=query_text,
                        query_embedding=query_embedding,
                        limit=int(arguments.get("limit") or 5),
                        agent_id=arguments.get("agent_id"),
                        target=arguments.get("target") or "",
                        since_hours=float(arguments.get("since_hours") or 0.0),
                    )
                    return _mcp_text(result)

                if name == MEMORY_REMEMBER:
                    text = (arguments.get("text") or "").strip()
                    if not text:
                        return self._error(f"{MEMORY_REMEMBER}: 'text' is required")
                    result = await self._memory_remember_impl(
                        text=text,
                        namespace=arguments.get("namespace") or "engagement",
                        memory_id=arguments.get("memory_id") or "",
                        agent_id=arguments.get("agent_id"),
                        important=bool(arguments.get("important")),
                    )
                    return _mcp_text(result)

                if name == MEMORY_LIST_NAMESPACES:
                    namespaces = await asyncio.to_thread(self.memory_service.list_namespaces)
                    return _mcp_text({"namespaces": namespaces})

                if name == SCRATCH_SEARCH:
                    scratch_ref = arguments.get("scratch_ref")
                    if not scratch_ref:
                        return self._error(f"{SCRATCH_SEARCH}: 'scratch_ref' is required")
                    # Pure meta-command: does NOT consume TOOL_BUDGET_PER_TURN.
                    # Optional SCRATCH_SEARCH_MAX_* caps bound non-codemode reads.
                    scratch_agent, _scratch_prov = self._mcp_call_identity(
                        arguments, fallback_shared=True
                    )
                    turn_key, _chat_id, cell_id = self._mcp_call_envelope_ctx()
                    if "turn_key" in arguments:
                        logger.warning(
                            "Ignoring model-supplied 'turn_key' in MCP %s arguments for agent '%s'",
                            SCRATCH_SEARCH, scratch_agent,
                        )
                    scratch_decision, scratch_meta = self.tool_budget.check_scratch_read(
                        scratch_agent, turn_key, cell_id=cell_id
                    )
                    if scratch_decision == BUDGET_EXHAUSTED:
                        return _mcp_text(
                            _budget_exhausted_envelope(
                                scratch_meta, tool_id=SCRATCH_SEARCH
                            )
                        )
                    from utils.result_projection import _cap_result_fields, _LARGE_MODE_BYTE_CAP
                    from utils.scratch_store import get_store
                    import json as _json
                    store = get_store()
                    result = store.retrieve(
                        scratch_ref,
                        agent_id=scratch_agent,
                        offset=int(arguments.get("offset") or 0),
                        limit=int(arguments.get("limit") or 0),
                        filter_pattern=arguments.get("filter"),
                        regex_pattern=arguments.get("regex"),
                        fields=arguments.get("fields"),
                        context_lines=int(arguments.get("context_lines") or 0),
                    )
                    if result.get("status") == "error":
                        return self._error(result["error"])
                    # Cap the retrieved payload — same large-mode field
                    # capping as the REST path and the original tool call.
                    # Without this, scratch_search is the context-blowup
                    # escape hatch (1.6MB JS file retrieved wholesale).
                    try:
                        result_size = len(_json.dumps(result, default=str).encode("utf-8"))
                    except (TypeError, ValueError):
                        result_size = 0
                    delivered_size = result_size
                    if result_size > _LARGE_MODE_BYTE_CAP:
                        result = _cap_result_fields(result)
                        result["_scratch_search_capped"] = {
                            "original_size_bytes": result_size,
                            "byte_cap": _LARGE_MODE_BYTE_CAP,
                            "note": (
                                "Retrieved payload exceeded the large-mode byte "
                                "cap and was field-capped. Use 'filter' to grep "
                                "text fields for matching lines, 'regex' for "
                                "pattern matching, 'fields' to select specific "
                                "fields, or increase 'limit' for more list items."
                            ),
                        }
                        try:
                            delivered_size = len(_json.dumps(result, default=str).encode("utf-8"))
                        except (TypeError, ValueError):
                            delivered_size = _LARGE_MODE_BYTE_CAP
                    self.tool_budget.record_scratch_read(
                        scratch_agent, turn_key, delivered_size, cell_id=cell_id
                    )
                    return _mcp_text(result)

                return self._error(f"Unknown MCP tool: {name}")
            except Exception as exc:  # noqa: BLE001 - surface to the MCP client
                logger.error("[gateway] MCP call_tool '%s' failed: %s", name, exc, exc_info=True)
                return self._error(f"{name}: {exc}")
            finally:
                _trace(
                    "DISPATCH_DONE",
                    dispatch_id=dispatch_id,
                    op_id=linked_op,
                    tool=name,
                    dispatch_ms=round((time.monotonic() - disp_t0) * 1000, 2),
                    result_bytes=_disp_result_len_var.get(),
                )

    async def _memory_recall_impl(
        self,
        *,
        namespace: str,
        query_text: str | None = None,
        query_embedding: list | None = None,
        limit: int = 5,
        agent_id: str | None = None,
        target: str = "",
        since_hours: float = 0.0,
    ):
        if not query_embedding:
            from web_bridge import _compute_embedding
            query_embedding = await asyncio.to_thread(_compute_embedding, query_text)
        use_ranking = bool(target or since_hours)
        fetch_n = min(limit * 4, 50) if use_ranking else limit
        raw = await asyncio.to_thread(
            self.memory_service.recall,
            namespace=namespace,
            query_embedding=query_embedding,
            limit=fetch_n,
            agent_id=agent_id,
        )
        if not use_ranking:
            return raw
        from utils.memory_tools import rank_recall_hits
        return rank_recall_hits(raw, limit=limit, target=target, since_hours=since_hours)

    async def _memory_remember_impl(
        self,
        *,
        text: str,
        namespace: str = "engagement",
        memory_id: str = "",
        agent_id: str | None = None,
        important: bool = False,
    ) -> dict[str, Any]:
        mid = memory_id or f"mem-{int(time.time())}-{uuid.uuid4().hex[:6]}"
        from web_bridge import _compute_embedding
        embedding = await asyncio.to_thread(_compute_embedding, text)
        await asyncio.to_thread(
            self.memory_service.remember,
            namespace=namespace,
            memory_id=mid,
            text=text,
            embedding=embedding,
            agent_id=(agent_id or None),
            important=bool(important),
            created_at=time.time(),
        )
        return {
            "status": "stored",
            "namespace": namespace,
            "memory_id": mid,
            "text": text,
        }

    # --- Arg validation helpers (shared daharness.preflight) ----------------

    def _mcp_call_identity(self, arguments: dict, fallback_shared: bool = False):
        """Phase 0.5 identity chain for the /mcp call lane (announce-or-mint).

        Precedence: the ``agent_id`` TOOL ARGUMENT (backwards compat — always
        wins), the call's ``params._meta`` ``agent_id`` extra, the
        ``X-Daharness-Agent-Id`` header, the initialize-time handshake pin
        (this client's fingerprint), then mint — or the legacy shared ``"0"``
        bucket on the scratch lane (``fallback_shared=True``), which a
        pre-pin client can still address. Degrades to the pre-0.5 behavior
        (argument-only resolution) whenever the request context is missing.
        """
        from utils.agent_identity import resolve_mcp_call_identity

        http_request = None
        call_meta = None
        try:
            _ctx = self.mcp_server.request_context
            http_request = getattr(_ctx, "request", None)
            call_meta = getattr(_ctx, "meta", None)
        except Exception:  # noqa: BLE001 - degrade to argument-only on SDK drift
            http_request = call_meta = None
        headers = getattr(http_request, "headers", None)
        client = getattr(http_request, "client", None)
        return resolve_mcp_call_identity(
            announced=arguments.get("agent_id"),
            call_meta=call_meta,
            http_headers=headers,
            client_ip=getattr(client, "host", None) if client else None,
            user_agent=headers.get("user-agent") if headers is not None else None,
            fallback_shared=fallback_shared,
        )

    def _mcp_call_envelope_ctx(self) -> tuple[str | None, str | None, str | None]:
        """Resolve ``(turn_key, chat_id, cell_id)`` from trusted transport context.

        Reads ONLY MCP ``params._meta`` extras and ``X-Daharness-*`` HTTP
        headers (``params._meta`` takes precedence, matching
        ``resolve_mcp_call_identity``). Never reads tool ``arguments`` so an
        LLM cannot spoof ``turn_key`` to reset its budget. Degrades to
        ``(None, None, None)`` outside a request context (rolling per-agent
        budget fallback).
        """
        http_request = None
        call_meta = None
        try:
            _ctx = self.mcp_server.request_context
            http_request = getattr(_ctx, "request", None)
            call_meta = getattr(_ctx, "meta", None)
        except Exception:  # noqa: BLE001 - degrade to None tuple on SDK drift
            http_request = call_meta = None
        headers = getattr(http_request, "headers", None)
        getter = getattr(headers, "get", None) if headers is not None else None

        def _pick(meta_key: str, header_name: str) -> str | None:
            val = _extract_meta_field(call_meta, meta_key)
            if val is not None:
                return val
            if getter is None:
                return None
            raw = getter(header_name)
            if raw is None:
                return None
            return str(raw).strip() or None

        return (
            _pick(MCP_META_TURN_KEY, MCP_TURN_KEY_HEADER),
            _pick(MCP_META_CHAT_ID_KEY, MCP_CHAT_ID_HEADER),
            _pick(MCP_META_CELL_ID_KEY, MCP_CELL_ID_HEADER),
        )

    @staticmethod
    def _preflight_args(manifest, raw_args: Any) -> tuple[dict | None, dict | None]:
        """Run ``daharness.preflight`` normalization + manifest validation.

        Returns ``(coerced_args, None)`` on pass or ``(None, rejection_envelope)``
        on reject — single source of truth shared by REST, MCP, DaWeb, and
        ``ExecutorMixin._execute_tool_inner``.
        """
        from daharness.preflight import normalize_arguments, validate_against_manifest

        args, rej = normalize_arguments(raw_args)
        if rej is not None:
            rej["tool_id"] = getattr(manifest, "module_id", "") or rej.get("tool_id", "")
            return None, rej
        rej = validate_against_manifest(args, manifest)
        if rej is not None:
            return None, rej
        return args, None

    @staticmethod
    def _error(message: str) -> "mcp_types.CallToolResult | None":
        """Build an MCP CallToolResult flagged as an error.

        Returns None on the fail-soft lane (mcp wheel absent): the caller
        falls through to its plain-dict answer shape."""
        if mcp_types is None:
            logger.error("MCP _error called without the mcp wheel: %s", message)
            return None
        return mcp_types.CallToolResult(
            content=[mcp_types.TextContent(type="text", text=message)],
            isError=True,
        )

async def run(loader, host="127.0.0.1", port=5000):
    # Reuse the loader's already-initialized ToolRegistry instead of building a
    # second one.  The loader's registry shares the same SQLite vector store,
    # cached tool instances (MetasploitClient, SMBScanner, ...), and Brain
    # dispatch state that bootstrap spent startup time priming.  Constructing a
    # fresh registry here would create a parallel set of class instances and
    # silently desync state (e.g. two MetasploitClient objects fighting over
    # the same console handle).
    #
    # Degraded-registry lane: the SQLite-backed vector store opens a local
    # file in its constructor — if the workspace root is unwritable or the
    # DB file is locked, the constructor raises and the registry stays None.
    # The framework's contract is degrade-honestly: exact tool_id dispatch,
    # scratch, memory, and /health must stay callable past a dead registry —
    # the same posture the Brain's in-process fallback lane already holds.
    # Semantic lookup returns the remediation instead of a 500; the lane
    # self-heals when the DB becomes writable (recreated registry).
    tool_registry = loader.vector_registry
    if tool_registry is None:
        # Fallback: if the loader failed to init its registry, construct one
        # so the gateway still boots (tools won't work, but the API is up).
        try:
            logger.warning("[gateway] loader.vector_registry is None; constructing a standalone registry")
            embedding_function = OllamaEmbeddingFunction()
            tool_registry = ToolRegistry(
                embedding_model=embedding_function,
                rpc_servers={"metasploit": os.getenv("MCP_ENDPOINT", "http://127.0.0.1:55553")},
            )
        except Exception as exc:
            logger.error(
                "[gateway] registry unavailable (vector store failed to "
                "open) — booting in degraded mode: exact tool_id dispatch, "
                "scratch, memory and /health stay up; semantic lookup "
                "returns the remediation until the DB is writable. Error: %s",
                exc,
            )
            tool_registry = None

    # Initialize MemoryService
    from memories import MemoryService
    memory_service = MemoryService()

    # Start the API gateway
    api_gateway = APIGateway(tool_registry, memory_service)
    # Bind-posture guard (ZAP pattern): the unauthenticated gateway is only
    # acceptable on loopback. Widen + unauth = off-host tool execution.
    if not (api_gateway.api_key or os.getenv("GATEWAY_API_KEY")) and host not in (
        "127.0.0.1", "localhost", "::1",
    ):
        logger.error(
            "[gateway] binding %s:%s WITHOUT GATEWAY_API_KEY — tool execution "
            "is reachable off-host. Set GATEWAY_API_KEY (daharness-safety(7)) "
            "or keep the bind on loopback.",
            host, port,
        )
    import uvicorn
    config = uvicorn.Config(api_gateway.app, host=host, port=port, log_level="info")
    server = uvicorn.Server(config)
    # Expose the server so bootstrap.stop() can request a graceful shutdown
    # (should_exit=True) instead of cancelling our task mid-lifespan, which
    # would surface as a CancelledError traceback from starlette's receive().
    # The MCP session manager is started/stopped via the FastAPI lifespan, so
    # uvicorn's clean shutdown also winds down every live MCP session.
    loader.api_server = server
    await server.serve()
