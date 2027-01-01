#!/usr/bin/env python3
"""dadeb Brain tool-worker.

The Rust brain owns the client-facing socket, framing, and dispatch ROUTING.
Tool EXECUTION stays here, in Python — this is the long-lived worker the brain
forwards CALL_TOOL / SCAN_TOOLS to, over the SAME length-prefixed framing
(4-byte big-endian length + payload) as listeners/thebrain.py. One wire format,
both links.

Backend selection (load_backend):
  * REAL: imports the harness registry + execution tracker and primes it with a
    startup scan. Requires the harness env (frameit.so built, scapy + tool deps
    installed) — i.e. a normal checkout on the box.
  * DEMO: a stdlib-only registry (demo.echo/add/sysinfo/sleep) + a no-op tracker,
    used when BRAIN_WORKER_DEMO=1 or when the real import fails (bare env). Lets
    the transport be smoke-tested without the full tool chain.

Both backends execute through the SAME core, tool_exec.execute_call_tool.

Run:
    BRAIN_WORKER_SOCKET=/run/daharness/brain-worker.sock python3 worker.py
    BRAIN_WORKER_DEMO=1 BRAIN_WORKER_SOCKET=run/brain-worker.sock python3 worker.py
"""
import asyncio
import json
import logging
import math
import os
import signal
import socket
import struct
import sys
from pathlib import Path

logger = logging.getLogger(__name__)

# This worker lives at rust/brain/worker.py; put the framework ROOT on sys.path
# (rust/brain -> rust -> root) so `import tool_exec` and the `listeners` package
# resolve, same trick thebrain.py uses when launched directly.
_FRAMEWORK_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_FRAMEWORK_ROOT) not in sys.path:
    sys.path.insert(0, str(_FRAMEWORK_ROOT))

import tool_exec  # root-level, import-light shared execution core

# --- framing: identical wire shape to thebrain.py / the Rust codec ----------
HEADER = "!I"
HEADER_SIZE = struct.calcsize(HEADER)
MAX_MESSAGE_SIZE = 10 * 1024 * 1024
DEFAULT_READ_TIMEOUT = 30.0


def socket_lane_perms(dir_mode: int) -> tuple[int, int, int]:
    """Map a socket-dir's permission bits to (umask, socket_perm, lock_perm).

    Matches listeners/thebrain.py `socket_lane_perms` and rust/brain/src/singleton.rs.
    """
    if dir_mode & 0o020:
        return 0o007, 0o770, 0o660
    if dir_mode & 0o002:
        return 0o000, 0o777, 0o666
    return 0o077, 0o700, 0o600


def read_timeout_secs() -> float | None:
    """Parse BRAIN_READ_TIMEOUT (default 30s; 0 or negative disables)."""
    raw = os.environ.get("BRAIN_READ_TIMEOUT")
    if raw is None:
        return DEFAULT_READ_TIMEOUT
    try:
        val = float(raw.strip())
    except ValueError:
        return DEFAULT_READ_TIMEOUT
    if not math.isfinite(val):
        return DEFAULT_READ_TIMEOUT
    return val if val > 0 else None


def worker_socket_path() -> str:
    return os.environ.get("BRAIN_WORKER_SOCKET", "run/brain-worker.sock")


def pack_message(payload: bytes) -> bytes:
    return struct.pack(HEADER, len(payload)) + payload


async def read_message(reader: asyncio.StreamReader) -> bytes:
    header = await reader.readexactly(HEADER_SIZE)
    (length,) = struct.unpack(HEADER, header)
    if length > MAX_MESSAGE_SIZE:
        raise ValueError(f"declared length {length} exceeds max {MAX_MESSAGE_SIZE}")
    return await reader.readexactly(length)


# --- DEMO backend (stdlib-only, scapy-free) ---------------------------------
def _echo(*args, **kwargs):
    return {"args": list(args), "kwargs": kwargs}


def _add(a, b):
    return a + b


def _sysinfo():
    return {"pid": os.getpid(), "python": sys.version.split()[0]}


async def _sleep(seconds):
    # Async tool, used to exercise the ceiling / kill path end to end.
    await asyncio.sleep(float(seconds))
    return f"slept {seconds}s"


class DemoRegistry:
    """Minimal FunctionRegistry-shaped stand-in so demo mode runs through the
    exact same tool_exec path as the real registry (get_tool / _class_tools /
    instance_for_session)."""

    def __init__(self):
        self._tools = {
            "demo.echo": _echo,
            "demo.add": _add,
            "demo.sysinfo": _sysinfo,
            "demo.sleep": _sleep,
        }
        self._class_tools = {}  # no class-method tools in the demo set

    def get_tool(self, name):
        return self._tools.get(name)

    def instance_for_session(self, session_id, cls):  # pragma: no cover - unused
        return cls()

    def names(self):
        return list(self._tools)


class NoopTracker:
    """A tracker that satisfies tool_exec's contract without real bookkeeping —
    enough for demo mode. The REAL EXECUTION_TRACKER (zombie reaping, ceilings,
    kill switch) is used in real mode."""

    def set_caller_session(self, session_id): pass
    def begin(self, tool_id, session_id, kind): return "demo-exec"
    def attach_task(self, exec_id, task): pass
    def attach_future(self, exec_id, future): pass
    def finish(self, exec_id): pass

    async def kill(self, exec_id, force=False, reason=""):
        return {"status": "noop", "reason": reason}


def load_backend():
    """Return (registry, scan_fn_or_None, tracker, mode, is_allowed_scan_path, allowed_scan_dirs)."""
    if os.getenv("BRAIN_WORKER_DEMO") == "1":
        print("[worker] BRAIN_WORKER_DEMO=1 — demo backend")
        return DemoRegistry(), None, NoopTracker(), "demo", None, ()
    from listeners.thebrain import (
        DEFAULT_SCAN_DIRS,
        _is_allowed_scan_path,
        _startup_scan,
        registry,
        scan_tools,
    )
    from listeners.execution_tracker import EXECUTION_TRACKER

    _startup_scan()  # prime the registry (scans the harness tool dirs)
    print(f"[worker] real backend — {len(registry.tools)} tools registered")
    return registry, scan_tools, EXECUTION_TRACKER, "real", _is_allowed_scan_path, DEFAULT_SCAN_DIRS


# Initialized in main() so importing worker.py never triggers _startup_scan()
# or fails before tests/callers configure the backend.
REGISTRY = None
SCAN_FN = None
TRACKER = None
MODE = "uninitialized"
IS_ALLOWED_SCAN_PATH = None
ALLOWED_SCAN_DIRS: tuple[str, ...] = ()


def configure_backend() -> None:
    global REGISTRY, SCAN_FN, TRACKER, MODE, IS_ALLOWED_SCAN_PATH, ALLOWED_SCAN_DIRS
    REGISTRY, SCAN_FN, TRACKER, MODE, IS_ALLOWED_SCAN_PATH, ALLOWED_SCAN_DIRS = load_backend()


def handle_scan_tools(payload: str) -> str:
    if SCAN_FN is not None:
        if not payload:
            results = [
                SCAN_FN(str(_FRAMEWORK_ROOT / d))
                for d in ALLOWED_SCAN_DIRS
                if (_FRAMEWORK_ROOT / d).exists()
            ]
            return "\n".join(results)
        candidate = Path(payload)
        if not candidate.is_absolute():
            candidate = _FRAMEWORK_ROOT / candidate
        if IS_ALLOWED_SCAN_PATH is None or not IS_ALLOWED_SCAN_PATH(candidate):
            allowed = ", ".join(ALLOWED_SCAN_DIRS)
            return (
                f"ERROR: Scan path {payload!r} is outside allowed tool "
                f"roots ({allowed})."
            )
        return SCAN_FN(str(candidate))
    tools = ",".join(f"{name}:(demo tool)" for name in REGISTRY.names())
    return "SCAN_COMPLETE|" + tools


async def handle_client(reader, writer):
    timeout = read_timeout_secs()
    try:
        coro = read_message(reader)
        data = await (asyncio.wait_for(coro, timeout=timeout) if timeout is not None else coro)
    except (asyncio.IncompleteReadError, TimeoutError, ValueError) as e:
        print(f"[worker] dropped connection: {e}")
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            logger.debug("swallowed exception closing worker writer after read error", exc_info=True)
        return
    try:
        message = data.decode(errors="replace")
        try:
            event_type, session_id, payload = message.split("|", 2)
            session_id = int(session_id)
        except ValueError:
            writer.write(pack_message(b"Error: Malformed event"))
            await writer.drain()
            return

        print(f"[worker:{MODE}] {event_type} session={session_id} :: {payload}")
        try:
            if event_type == "SCAN_TOOLS":
                resp = handle_scan_tools(payload)
            elif event_type == "CALL_TOOL":
                resp = await tool_exec.execute_call_tool(REGISTRY, payload, session_id, TRACKER)
            else:
                resp = json.dumps(
                    {"status": "error",
                     "error": f"worker received a non-tool event {event_type!r}"}
                )
        except Exception as e:
            logger.exception("worker failed handling %s", event_type)
            if event_type == "CALL_TOOL":
                tool_id = payload.split("|", 1)[0] if payload else "unknown"
                resp = json.dumps({"status": "error", "tool_id": tool_id, "error": str(e)})
            else:
                resp = f"ERROR: {e}"
        writer.write(pack_message(resp.encode()))
        await writer.drain()
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            logger.debug("swallowed exception closing worker writer", exc_info=True)


async def main():
    configure_backend()
    path = worker_socket_path()
    sock_dir = os.path.dirname(path) or "."
    os.makedirs(sock_dir, exist_ok=True)
    if os.path.lexists(path):
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            if probe.connect_ex(path) == 0:
                raise RuntimeError(
                    f"{path} already has a live worker listener; refusing to clobber it"
                )
        finally:
            probe.close()
        os.remove(path)

    dir_mode = os.stat(sock_dir).st_mode
    lane_umask, _sock_perm, _lock_perm = socket_lane_perms(dir_mode)
    old_umask = os.umask(lane_umask)
    try:
        server = await asyncio.start_unix_server(handle_client, path=path)
    finally:
        os.umask(old_umask)
    bound_ino = os.lstat(path).st_ino
    print(f"[worker] listening on {path} (mode={MODE})")

    loop = asyncio.get_running_loop()
    main_task = asyncio.current_task()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, main_task.cancel)
        except NotImplementedError:
            pass  # non-unix event loop; best effort only

    try:
        async with server:
            await server.serve_forever()
    except asyncio.CancelledError:
        pass
    finally:
        try:
            if os.lstat(path).st_ino == bound_ino:
                os.remove(path)
        except OSError:
            logger.debug("swallowed exception cleaning up worker socket", exc_info=True)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
