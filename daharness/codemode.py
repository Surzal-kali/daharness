"""Shared QuickJS codemode execution service for DaWeb and Pi.

Python owns policy, queuing, ``store``/``load`` state, per-``cell_id`` SSE
event logs, and tool dispatch (wired straight to ``APIGateway.in_process_dispatch``).
A persistent Node supervisor (``daharness/codemode_runner/supervisor.mjs``)
runs one fresh QuickJS-WASI VM per cell inside a worker thread — no ``asyncify``,
no diverging JS runtimes between DaWeb and Pi, and no duplicated policy logic.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
from collections import OrderedDict
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

logger = logging.getLogger(__name__)

ScopeMode = Literal["pure", "scratch-only", "target-touching"]
VALID_SCOPE_MODES: tuple[ScopeMode, ...] = ("pure", "scratch-only", "target-touching")

DEFAULT_MAX_WORKERS = 30
DEFAULT_TIMEOUT_MS = 60_000
MAX_TIMEOUT_MS = 300_000
DEFAULT_MEMORY_MB = 128
MAX_MEMORY_MB = 256
DEFAULT_MAX_OUTPUT_TOKENS = 10_000
MAX_OUTPUT_TOKENS = 40_000
MAX_STORE_VALUE_BYTES = 262_144
MAX_STORE_TOTAL_BYTES = 1_048_576
MAX_STORE_BUCKETS = 256
MAX_STORE_TTL_SECONDS = 3600.0
MAX_CELL_LOGS = 512
MAX_EVENTS_PER_CELL = 2_000
CHARS_PER_TOKEN = 4

_OPTIONS_PREFIX = "// @options:"
_OPTIONS_ANYWHERE_RE = re.compile(r"^\s*//\s*@options\s*:", re.MULTILINE)

_RUNNER_SUPERVISOR = Path(__file__).resolve().parent.parent / "codemode_runner" / "supervisor.mjs"

TOOL_SPECS: dict[str, str] = {
    "tools_search": "Semantic search over the daharness tool registry.",
    "tools_execute": "Execute a framework tool by exact tool_id (or fallback intent).",
    "scratch_search": "Retrieve, page, grep, or field-project a stored scratch:<hex> result.",
    "memory_search": "Keyword search over a vector-memory namespace.",
    "memory_recall": "Vector similarity recall over a memory namespace (query_text or query_embedding).",
    "memory_remember": "Store a text memory entry in a namespace.",
    "memory_list_namespaces": "List available memory namespaces.",
}

SCOPE_MODE_TOOLS: dict[ScopeMode, tuple[str, ...]] = {
    "pure": (),
    "scratch-only": (
        "scratch_search",
        "memory_search",
        "memory_recall",
        "memory_list_namespaces",
        "tools_search",
    ),
    "target-touching": (
        "tools_search",
        "tools_execute",
        "scratch_search",
        "memory_search",
        "memory_recall",
        "memory_remember",
        "memory_list_namespaces",
    ),
}

DispatchFn = Callable[..., Awaitable[tuple[Any, bool]]]


def _env_int(name: str, default: int, *, minimum: int = 0) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        logger.warning("Invalid integer for %s=%r; using default %d", name, raw, default)
        return default


def _parse_pragma_int(
    raw: Any,
    name: str,
    *,
    minimum: int,
    maximum: int | None = None,
) -> tuple[int, str | None]:
    if isinstance(raw, bool) or not isinstance(raw, int):
        return 0, f"{name} must be an integer"
    if raw < minimum:
        op = "> 0" if minimum == 1 else f">= {minimum}"
        return 0, f"{name} must be {op}"
    return (min(raw, maximum) if maximum is not None else raw), None


def parse_cell_options(
    code: str,
    *,
    default_timeout_ms: int = DEFAULT_TIMEOUT_MS,
    max_timeout_ms: int = MAX_TIMEOUT_MS,
    default_memory_mb: int = DEFAULT_MEMORY_MB,
    max_memory_mb: int = MAX_MEMORY_MB,
    default_max_output_tokens: int = DEFAULT_MAX_OUTPUT_TOKENS,
    max_output_tokens: int = MAX_OUTPUT_TOKENS,
    default_interrupt_budget: int = 0,
) -> tuple[dict[str, Any], str | None]:
    """Parse an optional ``// @options: {...}`` directive on line 1.

    Script pragmas may tune resource limits (clamped to host ceilings) but can
    never widen ``scope_mode``. Returns ``(options, error_message)``.
    """
    opts = {
        "timeout_ms": default_timeout_ms,
        "memory_limit_mb": default_memory_mb,
        "max_output_tokens": default_max_output_tokens,
        "interrupt_budget": default_interrupt_budget,
    }
    first_nl = code.find("\n")
    first_line = code if first_nl == -1 else code[:first_nl]
    rest = "" if first_nl == -1 else code[first_nl + 1 :]

    if _OPTIONS_ANYWHERE_RE.search(rest):
        return opts, "// @options: must appear only on the first line"

    stripped = first_line.strip()
    if not stripped.startswith(_OPTIONS_PREFIX):
        return opts, None

    raw_json = stripped[len(_OPTIONS_PREFIX) :].strip()
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        return opts, f"Invalid // @options JSON: {exc}"

    if not isinstance(parsed, dict):
        return opts, "// @options must be a JSON object"

    if "scope_mode" in parsed:
        return opts, "scope_mode cannot be overridden inside // @options"

    specs = (
        ("timeout_ms", 1, max_timeout_ms),
        ("memory_limit_mb", 1, max_memory_mb),
        ("max_output_tokens", 1, max_output_tokens),
        ("interrupt_budget", 0, None),
    )
    for key, minimum, maximum in specs:
        if key in parsed:
            val, err = _parse_pragma_int(parsed[key], key, minimum=minimum, maximum=maximum)
            if err is not None:
                return opts, err
            opts[key] = val

    return opts, None


def _clip_utf8_bytes(text: str, max_bytes: int) -> tuple[str, int, bool]:
    """Clip ``text`` on a UTF-8 character boundary to at most ``max_bytes``."""
    raw = text.encode("utf-8", errors="replace")
    if len(raw) <= max_bytes:
        return text, len(raw), False
    if max_bytes <= 0:
        return "", 0, True
    clipped = raw[:max_bytes].decode("utf-8", errors="ignore")
    return clipped, len(clipped.encode("utf-8")), True


def _truncate_text(text: str, max_chars: int) -> tuple[str, bool]:
    if max_chars <= 0 or len(text) <= max_chars:
        return text, False
    marker = f"\n...[truncated {len(text) - max_chars} chars]...\n"
    if max_chars <= len(marker) + 16:
        return text[:max_chars], True
    budget = max_chars - len(marker)
    head = budget // 2
    tail = budget - head
    return f"{text[:head]}{marker}{text[-tail:]}", True


def _extract_call_error(payload: Any, is_error: bool) -> dict[str, Any] | None:
    """Return verbatim error metadata when a dispatched tool call failed/refused.

    Inspects both the outer envelope and nested ``payload["result"]`` so
    ``ScopeGateError``, ``disabled_tools``, ``budget_exhausted``, and preflight
    rejections propagate into QuickJS without being swallowed or re-wrapped.
    """
    error_keys = (
        "error_type",
        "status",
        "disabled",
        "matched_prefix",
        "remediation",
        "scope",
        "call_class",
        "used",
        "limit",
        "remaining",
        "directive",
        "phase",
        "tool_id",
        "tool_name",
    )

    def _is_err_dict(obj: Any) -> bool:
        if not isinstance(obj, dict):
            return False
        if obj.get("status") in ("budget_exhausted", "error", "Rejected"):
            return True
        if obj.get("disabled") is True:
            return True
        if isinstance(obj.get("error_type"), str) and obj["error_type"]:
            return True
        return False

    source: dict[str, Any] | None = None
    if _is_err_dict(payload):
        source = payload
    elif isinstance(payload, dict) and _is_err_dict(payload.get("result")):
        source = payload["result"]
    elif is_error:
        source = payload if isinstance(payload, dict) else {"message": str(payload)}

    if source is None:
        return None

    props: dict[str, Any] = {}
    for key in error_keys:
        if key in source and source[key] is not None:
            props[key] = source[key]
    if "tool_id" not in props and isinstance(payload, dict) and payload.get("tool_id"):
        props["tool_id"] = payload["tool_id"]
    if "tool_name" not in props and isinstance(payload, dict) and payload.get("tool_name"):
        props["tool_name"] = payload["tool_name"]

    msg = (
        source.get("error")
        or source.get("message")
        or source.get("directive")
        or json.dumps(source, default=str)
    )
    if isinstance(props.get("error_type"), str):
        props["name"] = props["error_type"]
    elif props.get("status") == "budget_exhausted":
        props["name"] = "BudgetExhaustedError"
    elif props.get("disabled") is True:
        props["name"] = "DisabledToolError"
    elif props.get("phase") == "preflight":
        props["name"] = "PreflightError"

    props["raw"] = source
    return {"message": str(msg), "properties": props}


@dataclass
class CellEventLog:
    """Append-only event log per ``cell_id`` for SSE replay / reload recovery."""

    cell_id: str
    agent_id: str
    events: list[dict[str, Any]] = field(default_factory=list)
    done: bool = False
    condition: asyncio.Condition = field(default_factory=asyncio.Condition)
    _next_id: int = 1

    async def append(self, event: dict[str, Any]) -> dict[str, Any]:
        async with self.condition:
            seq = self._next_id
            self._next_id += 1
            record = {**event, "id": seq}
            if len(self.events) >= MAX_EVENTS_PER_CELL:
                # Preserve tail events + mark done cleanly on runaway logs.
                # Readers filter by monotonic event id (never list index), so
                # overwriting events[-1] still delivers done.
                if event.get("type") == "done":
                    self.events[-1] = record
            else:
                self.events.append(record)
            if event.get("type") == "done":
                self.done = True
            self.condition.notify_all()
            return record

    async def stream(self, start_after_id: int = 0) -> AsyncIterator[dict[str, Any]]:
        cursor = max(0, int(start_after_id))
        while True:
            async with self.condition:
                while not self.done and (
                    not self.events or int(self.events[-1]["id"]) <= cursor
                ):
                    await self.condition.wait()
                batch = [ev for ev in self.events if int(ev["id"]) > cursor]
                is_done = self.done
                last_id = int(self.events[-1]["id"]) if self.events else cursor
            for ev in batch:
                cursor = int(ev["id"])
                yield ev
            if is_done and cursor >= last_id:
                break


@dataclass
class _ActiveCell:
    cell_id: str
    agent_id: str
    turn_key: str | None
    chat_id: str | None
    scope_mode: ScopeMode
    store_key: tuple[str, str]
    event_log: CellEventLog
    done_future: asyncio.Future[dict[str, Any]]
    outputs: list[str] = field(default_factory=list)
    console: list[dict[str, str]] = field(default_factory=list)
    output_bytes: int = 0
    console_bytes: int = 0
    output_truncated: bool = False
    console_truncated: bool = False
    tool_calls: int = 0
    max_output_tokens: int = DEFAULT_MAX_OUTPUT_TOKENS
    started_at: float = field(default_factory=time.monotonic)
    in_flight_tasks: set[asyncio.Task[Any]] = field(default_factory=set)
    cancelled: bool = False
    finalized: bool = False


class CodemodeService:
    """Async orchestrator wrapping the persistent QuickJS Node supervisor."""

    def __init__(
        self,
        dispatch_fn: DispatchFn,
        *,
        max_workers: int | None = None,
        node_bin: str | None = None,
        supervisor_path: Path | None = None,
    ) -> None:
        self._dispatch_fn = dispatch_fn
        self.max_workers = (
            max(1, int(max_workers))
            if max_workers is not None
            else _env_int("MAX_CONCURRENT_CODEMODE_WORKERS", DEFAULT_MAX_WORKERS, minimum=1)
        )
        self._node_bin = node_bin or os.getenv("CODEMODE_NODE_BIN", "node")
        self._supervisor_path = supervisor_path or _RUNNER_SUPERVISOR
        self._worker_sem: asyncio.Semaphore | None = None
        self._worker_sem_loop: asyncio.AbstractEventLoop | None = None
        self._proc: asyncio.subprocess.Process | None = None
        self._reader_task: asyncio.Task[None] | None = None
        self._start_lock = asyncio.Lock()
        self._write_lock = asyncio.Lock()
        self._active: dict[str, _ActiveCell] = {}
        self._reserved_ids: set[str] = set()
        self._logs: OrderedDict[str, CellEventLog] = OrderedDict()
        # Bounded LRU + TTL map: store_key -> (last_access_monotonic, {k: v}).
        self._stores: OrderedDict[tuple[str, str], tuple[float, dict[str, str]]] = OrderedDict()
        self._queued = 0

    def _get_worker_sem(self) -> asyncio.Semaphore:
        loop = asyncio.get_running_loop()
        if self._worker_sem is None or self._worker_sem_loop is not loop:
            self._worker_sem = asyncio.Semaphore(self.max_workers)
            self._worker_sem_loop = loop
        return self._worker_sem

    def stats(self) -> dict[str, Any]:
        return {
            "max_workers": self.max_workers,
            "active_cells": len(self._active),
            "queued_cells": self._queued,
            "supervisor_alive": bool(self._proc and self._proc.returncode is None),
            "stored_logs": len(self._logs),
        }

    def get_event_log(self, cell_id: str) -> CellEventLog | None:
        return self._logs.get(cell_id)

    def _store_key(
        self,
        agent_id: str,
        chat_id: str | None,
        turn_key: str | None,
        cell_id: str = "",
    ) -> tuple[str, str]:
        # Scope to session branch when chat_id is supplied; else turn_key; else
        # isolate per cell_id so unrelated calls never share a global bucket.
        clean_chat = (chat_id or "").strip()
        clean_turn = (turn_key or "").strip()
        branch = clean_chat or clean_turn or f"__cell__:{cell_id}"
        return (agent_id, branch)

    def _prune_stores(self, now: float | None = None) -> None:
        ts = time.monotonic() if now is None else now
        expired = [k for k, (last_ts, _b) in self._stores.items() if ts - last_ts > MAX_STORE_TTL_SECONDS]
        for k in expired:
            self._stores.pop(k, None)
        while len(self._stores) > MAX_STORE_BUCKETS:
            self._stores.popitem(last=False)

    def _read_store_snapshot(self, key: tuple[str, str]) -> dict[str, str]:
        now = time.monotonic()
        self._prune_stores(now)
        entry = self._stores.get(key)
        if entry is None:
            return {}
        _old_ts, bucket = entry
        self._stores[key] = (now, bucket)
        self._stores.move_to_end(key)
        return dict(bucket)

    def _apply_store_writes(self, key: tuple[str, str], writes_json: str) -> None:
        try:
            writes = json.loads(writes_json or "[]")
        except (TypeError, json.JSONDecodeError):
            logger.debug("ignoring malformed codemode store writes", exc_info=True)
            return
        if not isinstance(writes, list) or not writes:
            return
        now = time.monotonic()
        self._prune_stores(now)
        existing_entry = self._stores.get(key)
        bucket = dict(existing_entry[1]) if existing_entry is not None else {}
        for item in writes:
            if not isinstance(item, list) or not item:
                continue
            k = item[0]
            if not isinstance(k, str) or not k:
                continue
            if len(item) == 1:
                bucket.pop(k, None)
            elif (
                len(item) >= 2
                and isinstance(item[1], str)
                and len(item[1].encode("utf-8")) <= MAX_STORE_VALUE_BYTES
            ):
                bucket[k] = item[1]
        total = sum(len(k.encode("utf-8")) + len(v.encode("utf-8")) for k, v in bucket.items())
        if total <= MAX_STORE_TOTAL_BYTES:
            if bucket:
                self._stores[key] = (now, bucket)
                self._stores.move_to_end(key)
                self._prune_stores(now)
            else:
                self._stores.pop(key, None)
        else:
            logger.warning("codemode store write rejected for %s: total %d > %d", key, total, MAX_STORE_TOTAL_BYTES)

    async def _ensure_supervisor(self) -> asyncio.subprocess.Process:
        async with self._start_lock:
            if self._proc is not None and self._proc.returncode is None:
                return self._proc
            if not self._supervisor_path.exists():
                raise RuntimeError(f"Codemode supervisor not found: {self._supervisor_path}")
            env = dict(os.environ)
            proc = await asyncio.create_subprocess_exec(
                self._node_bin,
                str(self._supervisor_path),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
                limit=16 * 1024 * 1024,
            )
            assert proc.stdout is not None
            ready_line = await asyncio.wait_for(proc.stdout.readline(), timeout=15.0)
            if not ready_line:
                stderr_bytes = await proc.stderr.read() if proc.stderr else b""
                raise RuntimeError(
                    f"Codemode supervisor exited before ready: {stderr_bytes.decode(errors='replace').strip()}"
                )
            ready = json.loads(ready_line.decode("utf-8"))
            if ready.get("type") != "ready":
                raise RuntimeError(f"Unexpected codemode supervisor handshake: {ready}")
            self._proc = proc
            self._reader_task = asyncio.create_task(self._read_loop(proc))
            return proc

    async def _send_supervisor(self, msg: dict[str, Any]) -> None:
        proc = self._proc
        if proc is None or proc.returncode is not None or proc.stdin is None:
            return
        line = (json.dumps(msg, default=str) + "\n").encode("utf-8")
        async with self._write_lock:
            proc.stdin.write(line)
            await proc.stdin.drain()

    async def _read_loop(self, proc: asyncio.subprocess.Process) -> None:
        assert proc.stdout is not None
        try:
            while True:
                line = await proc.stdout.readline()
                if not line:
                    break
                try:
                    msg = json.loads(line.decode("utf-8"))
                except json.JSONDecodeError:
                    logger.debug("ignoring non-JSON line from codemode supervisor", exc_info=True)
                    continue
                await self._handle_message(msg)
        except Exception:  # noqa: BLE001 - fail in-flight cells cleanly on pipe error
            logger.debug("swallowed exception in CodemodeService._read_loop", exc_info=True)
        finally:
            if self._proc is proc:
                self._proc = None
            if proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                try:
                    await asyncio.wait_for(proc.wait(), timeout=2.0)
                except (TimeoutError, ProcessLookupError, OSError):
                    logger.debug(
                        "codemode supervisor reap failed after _read_loop exit",
                        exc_info=True,
                    )
            await self._fail_all_active("Codemode supervisor exited unexpectedly")

    async def _fail_all_active(self, message: str) -> None:
        for cell in list(self._active.values()):
            await self._finalize_cell(cell, ok=False, error={"name": "CrashError", "message": message})

    async def _handle_message(self, msg: dict[str, Any]) -> None:
        cell_id = str(msg.get("cell_id") or "")
        cell = self._active.get(cell_id)
        if cell is None:
            return
        mtype = msg.get("type")

        if mtype == "output":
            kind = msg.get("kind")
            text = str(msg.get("text") or "")
            max_bytes = max(1024, cell.max_output_tokens * CHARS_PER_TOKEN)
            if kind == "console":
                level = str(msg.get("level") or "log")
                remaining = max_bytes - cell.console_bytes
                if remaining <= 0:
                    if not cell.console_truncated:
                        cell.console_truncated = True
                        notice = "...[console output truncated]..."
                        cell.console.append({"level": "warn", "text": notice})
                        await cell.event_log.append(
                            {"type": "output", "kind": "console", "level": "warn", "text": notice}
                        )
                    return
                clipped, nbytes, was_trunc = _clip_utf8_bytes(text, remaining)
                cell.console_bytes += nbytes
                if was_trunc:
                    cell.console_truncated = True
                if clipped:
                    cell.console.append({"level": level, "text": clipped})
                    await cell.event_log.append(
                        {"type": "output", "kind": "console", "level": level, "text": clipped}
                    )
            else:
                remaining = max_bytes - cell.output_bytes
                if remaining <= 0:
                    if not cell.output_truncated:
                        cell.output_truncated = True
                        notice = "...[output truncated]..."
                        cell.outputs.append(notice)
                        await cell.event_log.append({"type": "output", "kind": "text", "text": notice})
                    return
                clipped, nbytes, was_trunc = _clip_utf8_bytes(text, remaining)
                cell.output_bytes += nbytes
                if was_trunc:
                    cell.output_truncated = True
                if clipped:
                    cell.outputs.append(clipped)
                    await cell.event_log.append({"type": "output", "kind": "text", "text": clipped})
            return

        if mtype == "call":
            task = asyncio.create_task(self._dispatch_inner_call(cell, msg))
            cell.in_flight_tasks.add(task)
            task.add_done_callback(cell.in_flight_tasks.discard)
            return

        if mtype == "done":
            if msg.get("ok"):
                writes_json = str(msg.get("writes") or "[]")
                self._apply_store_writes(cell.store_key, writes_json)
                await self._finalize_cell(cell, ok=True, value=msg.get("value"))
            else:
                raw_err = msg.get("error")
                try:
                    err_obj = json.loads(raw_err) if isinstance(raw_err, str) else raw_err
                except json.JSONDecodeError:
                    err_obj = {"name": "Error", "message": str(raw_err)}
                await self._finalize_cell(cell, ok=False, error=err_obj)
            return

        if mtype == "crash":
            await self._finalize_cell(
                cell,
                ok=False,
                error={
                    "name": "InterruptedError" if msg.get("interrupted") else "CrashError",
                    "message": str(msg.get("message") or "Worker crashed"),
                    "interrupted": bool(msg.get("interrupted")),
                },
            )

    async def _dispatch_inner_call(self, cell: _ActiveCell, msg: dict[str, Any]) -> None:
        call_id = int(msg.get("id") or 0)
        tool_name = str(msg.get("name") or "")
        allowed = SCOPE_MODE_TOOLS[cell.scope_mode]
        if tool_name not in allowed:
            err = {
                "error_type": "CapabilityError",
                "name": "CapabilityError",
                "scope_mode": cell.scope_mode,
                "message": f"Tool '{tool_name}' is not permitted in scope_mode '{cell.scope_mode}'",
            }
            await self._send_supervisor(
                {
                    "type": "result",
                    "cell_id": cell.cell_id,
                    "id": call_id,
                    "ok": False,
                    "payload": err["message"],
                    "properties": json.dumps(err),
                }
            )
            return

        raw_args = msg.get("args") or "{}"
        try:
            args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
            if not isinstance(args, dict):
                raise ValueError("Tool arguments must be a JSON object")
        except (ValueError, json.JSONDecodeError) as exc:
            await self._send_supervisor(
                {
                    "type": "result",
                    "cell_id": cell.cell_id,
                    "id": call_id,
                    "ok": False,
                    "payload": str(exc),
                    "properties": json.dumps({"name": "TypeError", "error_type": "TypeError"}),
                }
            )
            return

        cell.tool_calls += 1
        await cell.event_log.append(
            {
                "type": "tool_call",
                "call_id": f"{cell.cell_id}:{call_id}",
                "name": tool_name,
                "arguments": args,
            }
        )
        try:
            payload, is_error = await self._dispatch_fn(
                tool_name,
                args,
                agent_id=cell.agent_id,
                turn_key=cell.turn_key,
                chat_id=cell.chat_id,
                cell_id=cell.cell_id,
            )
        except asyncio.CancelledError:
            return
        except Exception as exc:  # noqa: BLE001 - surface unexpected host error verbatim
            logger.debug("swallowed exception in CodemodeService._dispatch_inner_call", exc_info=True)
            err_msg = f"{type(exc).__name__}: {exc}"
            await cell.event_log.append(
                {
                    "type": "tool_result",
                    "call_id": f"{cell.cell_id}:{call_id}",
                    "name": tool_name,
                    "result": {"error_type": type(exc).__name__, "error": err_msg},
                    "is_error": True,
                }
            )
            await self._send_supervisor(
                {
                    "type": "result",
                    "cell_id": cell.cell_id,
                    "id": call_id,
                    "ok": False,
                    "payload": err_msg,
                    "properties": json.dumps({"name": type(exc).__name__, "error_type": type(exc).__name__}),
                }
            )
            return

        if cell.cancelled or cell.done_future.done():
            return

        err_info = _extract_call_error(payload, is_error)
        await cell.event_log.append(
            {
                "type": "tool_result",
                "call_id": f"{cell.cell_id}:{call_id}",
                "name": tool_name,
                "result": payload,
                "is_error": err_info is not None,
            }
        )
        if err_info is not None:
            await self._send_supervisor(
                {
                    "type": "result",
                    "cell_id": cell.cell_id,
                    "id": call_id,
                    "ok": False,
                    "payload": err_info["message"],
                    "properties": json.dumps(err_info["properties"], default=str),
                }
            )
        else:
            await self._send_supervisor(
                {
                    "type": "result",
                    "cell_id": cell.cell_id,
                    "id": call_id,
                    "ok": True,
                    "payload": json.dumps(payload, default=str),
                }
            )

    async def _finalize_cell(
        self,
        cell: _ActiveCell,
        *,
        ok: bool,
        value: Any = None,
        error: Any = None,
    ) -> None:
        if cell.finalized:
            return
        cell.finalized = True
        self._active.pop(cell.cell_id, None)
        for task in list(cell.in_flight_tasks):
            if not task.done():
                task.cancel()

        wall_ms = round((time.monotonic() - cell.started_at) * 1000.0, 2)
        max_chars = cell.max_output_tokens * CHARS_PER_TOKEN
        truncated = cell.output_truncated or cell.console_truncated
        capped_outputs: list[str] = []
        remaining = max_chars
        for item in cell.outputs:
            if remaining <= 0:
                truncated = True
                break
            chunk, was_trunc = _truncate_text(item, remaining)
            capped_outputs.append(chunk)
            remaining -= len(chunk)
            truncated = truncated or was_trunc

        parsed_value = value
        if isinstance(value, str):
            try:
                parsed_value = json.loads(value)
            except json.JSONDecodeError:
                parsed_value = value
            if isinstance(parsed_value, str):
                parsed_value, val_trunc = _truncate_text(parsed_value, max(256, remaining))
                truncated = truncated or val_trunc

        if not ok:
            await cell.event_log.append(
                {
                    "type": "error",
                    "message": error.get("message") if isinstance(error, dict) else str(error),
                    "error": error,
                }
            )

        result: dict[str, Any] = {
            "cell_id": cell.cell_id,
            "scope_mode": cell.scope_mode,
            "status": "ok" if ok else "error",
            "value": parsed_value if ok else None,
            "outputs": capped_outputs,
            "console": cell.console,
            "truncated": truncated,
            "error": None if ok else error,
            "tool_calls": cell.tool_calls,
            "wall_ms": wall_ms,
            "events_count": 0,
            "_provenance": {"untrusted_target": True, "source": "analysis_target"},
        }
        done_ev = await cell.event_log.append({"type": "done", "status": result["status"]})
        result["events_count"] = done_ev["id"]
        if not cell.done_future.done():
            cell.done_future.set_result(result)

    async def cancel_cell(self, cell_id: str, reason: str = "Cell cancelled") -> bool:
        cell = self._active.get(cell_id)
        if cell is None or cell.finalized:
            return False
        cell.cancelled = True
        for task in list(cell.in_flight_tasks):
            if not task.done():
                task.cancel()
        try:
            await self._send_supervisor({"type": "cancel", "cell_id": cell_id, "reason": reason})
        except Exception:
            logger.debug(
                "swallowed exception sending cancel to codemode supervisor for %s",
                cell_id,
                exc_info=True,
            )
        await self._finalize_cell(
            cell,
            ok=False,
            error={"name": "CancelledError", "message": reason, "interrupted": True},
        )
        return True

    async def execute(
        self,
        code: str,
        *,
        agent_id: str,
        turn_key: str | None = None,
        chat_id: str | None = None,
        cell_id: str | None = None,
        scope_mode: ScopeMode = "target-touching",
        timeout_ms: int | None = None,
        max_output_tokens: int | None = None,
        memory_limit_mb: int | None = None,
        interrupt_budget: int | None = None,
    ) -> dict[str, Any]:
        if scope_mode not in VALID_SCOPE_MODES:
            return {
                "cell_id": cell_id or "",
                "status": "error",
                "error": {
                    "name": "ValueError",
                    "message": f"Invalid scope_mode '{scope_mode}'; expected one of {VALID_SCOPE_MODES}",
                },
            }

        def _resolve_limit(
            value: int | None,
            *,
            name: str,
            env_key: str,
            default: int,
            minimum: int,
            maximum: int | None = None,
        ) -> tuple[int, str | None]:
            if value is None:
                resolved = _env_int(env_key, default, minimum=minimum)
            elif isinstance(value, bool) or not isinstance(value, int):
                return 0, f"Invalid {name}: expected an integer >= {minimum}."
            elif value < minimum:
                return 0, f"Invalid {name} ({value}): must be >= {minimum}."
            else:
                resolved = value
            if maximum is not None:
                resolved = min(resolved, maximum)
            return resolved, None

        def _error_envelope(err_name: str, err_msg: str) -> dict[str, Any]:
            return {
                "cell_id": cell_id or f"cell-{uuid4().hex[:12]}",
                "scope_mode": scope_mode,
                "status": "error",
                "value": None,
                "outputs": [],
                "console": [],
                "truncated": False,
                "error": {"name": err_name, "message": err_msg},
                "tool_calls": 0,
                "wall_ms": 0.0,
                "events_count": 0,
            }

        eff_timeout_ms, lim_err = _resolve_limit(
            timeout_ms,
            name="timeout_ms",
            env_key="CODEMODE_DEFAULT_TIMEOUT_MS",
            default=DEFAULT_TIMEOUT_MS,
            minimum=1,
            maximum=MAX_TIMEOUT_MS,
        )
        if lim_err is None:
            eff_memory_mb, lim_err = _resolve_limit(
                memory_limit_mb,
                name="memory_limit_mb",
                env_key="CODEMODE_DEFAULT_MEMORY_MB",
                default=DEFAULT_MEMORY_MB,
                minimum=1,
                maximum=MAX_MEMORY_MB,
            )
        if lim_err is None:
            eff_max_tokens, lim_err = _resolve_limit(
                max_output_tokens,
                name="max_output_tokens",
                env_key="CODEMODE_DEFAULT_MAX_OUTPUT_TOKENS",
                default=DEFAULT_MAX_OUTPUT_TOKENS,
                minimum=1,
                maximum=MAX_OUTPUT_TOKENS,
            )
        if lim_err is None:
            eff_interrupt_budget, lim_err = _resolve_limit(
                interrupt_budget,
                name="interrupt_budget",
                env_key="CODEMODE_INTERRUPT_BUDGET",
                default=0,
                minimum=0,
            )
        if lim_err is not None:
            return _error_envelope("ValueError", lim_err)

        opts, opt_err = parse_cell_options(
            code,
            default_timeout_ms=eff_timeout_ms,
            default_memory_mb=eff_memory_mb,
            default_max_output_tokens=eff_max_tokens,
            default_interrupt_budget=eff_interrupt_budget,
        )
        if opt_err is not None:
            return _error_envelope("SyntaxError", opt_err)

        cid = (cell_id or "").strip() or f"cell-{uuid4().hex[:12]}"
        if cid in self._active or cid in self._reserved_ids:
            return {
                "cell_id": cid,
                "scope_mode": scope_mode,
                "status": "error",
                "value": None,
                "outputs": [],
                "console": [],
                "truncated": False,
                "error": {"name": "ValueError", "message": f"Duplicate active cell_id '{cid}'"},
                "tool_calls": 0,
                "wall_ms": 0.0,
                "events_count": 0,
            }

        self._reserved_ids.add(cid)
        event_log = CellEventLog(cell_id=cid, agent_id=agent_id)
        self._logs[cid] = event_log
        while len(self._logs) > MAX_CELL_LOGS:
            self._logs.popitem(last=False)

        loop = asyncio.get_running_loop()
        store_key = self._store_key(agent_id, chat_id, turn_key, cid)
        cell = _ActiveCell(
            cell_id=cid,
            agent_id=agent_id,
            turn_key=turn_key,
            chat_id=chat_id,
            scope_mode=scope_mode,
            store_key=store_key,
            event_log=event_log,
            done_future=loop.create_future(),
            max_output_tokens=opts["max_output_tokens"],
        )

        sem = self._get_worker_sem()
        self._queued += 1
        dequeued = False
        try:
            async with sem:
                self._queued -= 1
                dequeued = True
                self._reserved_ids.discard(cid)
                self._active[cid] = cell
                await self._ensure_supervisor()
                tools_payload = [
                    {"name": name, "description": TOOL_SPECS[name]}
                    for name in SCOPE_MODE_TOOLS[scope_mode]
                ]
                store_snapshot = self._read_store_snapshot(store_key)
                await self._send_supervisor(
                    {
                        "type": "start",
                        "cell_id": cid,
                        "code": code,
                        "tools": tools_payload,
                        "memory_limit_bytes": opts["memory_limit_mb"] * 1024 * 1024,
                        "timeout_ms": opts["timeout_ms"],
                        "interrupt_budget": opts["interrupt_budget"],
                        "store": store_snapshot,
                    }
                )
                return await cell.done_future
        except asyncio.CancelledError:
            if dequeued:
                await self.cancel_cell(cid, "Request cancelled")
            else:
                await self._finalize_cell(
                    cell,
                    ok=False,
                    error={"name": "CancelledError", "message": "Request cancelled", "interrupted": True},
                )
            raise
        except Exception as exc:  # noqa: BLE001 - surface supervisor launch errors cleanly
            logger.debug("swallowed exception in CodemodeService.execute", exc_info=True)
            await self._finalize_cell(
                cell,
                ok=False,
                error={"name": type(exc).__name__, "message": str(exc)},
            )
            return await cell.done_future
        finally:
            self._reserved_ids.discard(cid)
            if not dequeued:
                self._queued -= 1

    async def shutdown(self) -> None:
        if self._proc is not None and self._proc.returncode is None:
            try:
                await self._send_supervisor({"type": "shutdown"})
                await asyncio.wait_for(self._proc.wait(), timeout=3.0)
            except Exception:  # noqa: BLE001 - force kill on shutdown timeout
                logger.debug("swallowed exception in CodemodeService.shutdown", exc_info=True)
                try:
                    self._proc.kill()
                except ProcessLookupError:
                    pass
        if self._reader_task is not None and not self._reader_task.done():
            self._reader_task.cancel()
        self._proc = None
        await self._fail_all_active("CodemodeService shutting down")
