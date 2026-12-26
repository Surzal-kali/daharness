"""Operator-only console backend: replkit CLI REPL + real daharness IPython kernel.

Matches the repository's authority split between ``replkit``'s two surfaces:
- **CLI (terminal) mode** exposes the full operator REPL surface — including
  the verbs deliberately kept OUT of the kernel namespace (``scope``,
  ``engagement``) plus ``list``, ``search``, ``info``, ``resolve``,
  ``sessions``, ``run``, ``reindex``, and ``help``. Uses ``shlex.split`` —
  never ``shell=True`` — and reuses ``replkit.completer.ToolReplCompleter``
  directly for Tab completion.
- **IPython cell mode** launches ``tool_repl.py --kernel -f {connection_file}``
  via an explicit ``KernelSpec`` (note: ``jupyter_client`` 8+ ignores
  ``KernelManager.kernel_cmd`` in favor of ``kernel_spec.argv``).
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import logging
import os
import queue
import re
import shlex
import sys
import threading
import time
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_ENGAGEMENT_SUBCOMMANDS = {
    "on": "arm engagement cobweb: on <slug> [roe note...]",
    "off": "disarm engagement cobweb",
    "status": "show armed engagement slug and metadata",
    "purge": "purge engagement rows: purge <slug>",
}


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _capture_stdout_stderr(fn, *args, **kwargs) -> tuple[str, str, str | None]:
    out = io.StringIO()
    err = io.StringIO()
    exc_text: str | None = None
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            fn(*args, **kwargs)
        except SystemExit as exc:
            if exc.code not in (None, 0):
                exc_text = f"Exited with status {exc.code}"
        except Exception as exc:
            logger.error("[console_lane] CLI command failed: %s", exc, exc_info=True)
            exc_text = f"{type(exc).__name__}: {exc}"
    return out.getvalue(), err.getvalue(), exc_text


_manifest_lock = threading.Lock()
_cached_manifests: list[Any] | None = None
_cached_completer: Any = None


def _get_manifests(*, refresh: bool = False) -> list[Any]:
    global _cached_manifests, _cached_completer
    with _manifest_lock:
        if _cached_manifests is None or refresh:
            from replkit.core import discover_tools

            _cached_manifests = discover_tools()
            if _cached_completer is not None:
                _cached_completer.refresh(_cached_manifests)
        return list(_cached_manifests)


def get_completions(text: str, cursor_pos: int | None = None) -> list[dict[str, Any]]:
    """Run ``replkit.completer.ToolReplCompleter`` over ``text``."""
    global _cached_completer
    if cursor_pos is None:
        cursor_pos = len(text)
    cursor_pos = max(0, min(int(cursor_pos), len(text)))

    prefix = text[:cursor_pos]
    parts = prefix.split()
    ends_space = prefix.endswith(" ")

    # Lightweight completion for ``engagement`` subcommands (not yet in ToolReplCompleter).
    if parts and parts[0].lower() == "engagement" and (len(parts) == 1 or (len(parts) == 2 and not ends_space)):
        word = parts[1].lower() if len(parts) > 1 else ""
        return [
            {
                "text": sub,
                "display": sub,
                "meta": desc,
                "start_position": -len(word),
            }
            for sub, desc in sorted(_ENGAGEMENT_SUBCOMMANDS.items())
            if sub.startswith(word)
        ]

    # Add engagement to Tier-1 command matches too.
    extra_tier1: list[dict[str, Any]] = []
    if not parts or (len(parts) == 1 and not ends_space):
        word = parts[0] if parts else ""
        for cmd_name, meta in (
            ("engagement", "arm/disarm/status/purge engagement cobweb"),
            ("clear", "clear terminal scrollback"),
        ):
            if cmd_name.startswith(word):
                extra_tier1.append(
                    {"text": cmd_name, "display": cmd_name, "meta": meta, "start_position": -len(word)}
                )

    from replkit.completer import ToolReplCompleter

    # Only trigger tool discovery when completing a tool-accepting command
    # (run / info / resolve); Tier-1, scope, and engagement completions stay
    # instant and avoid importing tool modules unnecessarily.
    needs_tools = bool(parts and parts[0].lower() in ToolReplCompleter.TOOL_COMMANDS and (len(parts) > 1 or ends_space))
    manifests = _get_manifests() if needs_tools else []
    with _manifest_lock:
        if needs_tools:
            if _cached_completer is None:
                _cached_completer = ToolReplCompleter(manifests)
            completer = _cached_completer
        else:
            completer = ToolReplCompleter(_cached_manifests or [])

    try:
        from prompt_toolkit.completion import CompleteEvent
        from prompt_toolkit.document import Document

        doc = Document(text=text, cursor_position=cursor_pos)
        event = CompleteEvent(completion_requested=True)
        items = []
        seen: set[str] = set()
        for c in completer.get_completions(doc, event):
            # Exclude terminal-only commands that don't make sense inside the web CLI tab.
            if (not parts or (len(parts) == 1 and not ends_space)) and c.text in ("quit", "exit", "ipython", "replkit"):
                continue
            display_meta = ""
            if getattr(c, "display_meta", None) is not None:
                raw_meta = c.display_meta_text if hasattr(c, "display_meta_text") else str(c.display_meta)
                display_meta = raw_meta or ""
            items.append(
                {
                    "text": c.text,
                    "display": c.display_text if hasattr(c, "display_text") else c.text,
                    "meta": display_meta,
                    "start_position": int(c.start_position),
                }
            )
            seen.add(c.text)
        for ex in extra_tier1:
            if ex["text"] not in seen:
                items.append(ex)
        items.sort(key=lambda item: item["text"])
        return items[:80]
    except Exception:
        logger.debug("prompt_toolkit completion unavailable; using basic fallback", exc_info=True)
        word = parts[0] if parts and not ends_space else ""
        base_cmds = [
            "list", "run", "info", "resolve", "search", "sessions",
            "reindex", "help", "scope", "engagement", "clear",
        ]
        return [
            {"text": c, "display": c, "meta": "", "start_position": -len(word)}
            for c in sorted(base_cmds)
            if c.startswith(word)
        ]


async def run_cli_command(line: str, *, registry: Any = None) -> dict[str, Any]:
    """Execute one operator REPL CLI line (no shell interpolation)."""
    t0 = time.monotonic()
    clean = (line or "").strip()
    if not clean:
        return {"ok": True, "command": "", "stdout": "", "stderr": "", "duration_ms": 0.0}

    try:
        tokens = shlex.split(clean)
    except ValueError as exc:
        return {
            "ok": False,
            "command": clean,
            "stdout": "",
            "stderr": f"Argument parse error: {exc}",
            "duration_ms": round((time.monotonic() - t0) * 1000, 2),
        }

    verb = tokens[0].lower()
    rest = " ".join(tokens[1:])

    def _done(ok: bool, stdout: str = "", stderr: str = "") -> dict[str, Any]:
        return {
            "ok": ok,
            "command": clean,
            "stdout": stdout,
            "stderr": stderr,
            "duration_ms": round((time.monotonic() - t0) * 1000, 2),
        }

    if verb == "help":
        from replkit.commands import repl_help

        stdout, stderr, exc_text = _capture_stdout_stderr(repl_help)
        return _done(exc_text is None, stdout, stderr or (exc_text or ""))

    if verb == "scope":
        from replkit.operator_cli import _scope_command

        stdout, stderr, exc_text = await asyncio.to_thread(
            _capture_stdout_stderr, _scope_command, rest
        )
        if exc_text:
            stderr = (stderr + ("\n" if stderr else "") + exc_text).strip()
        return _done(exc_text is None, stdout, stderr)

    if verb == "engagement":
        from replkit.operator_cli import _engagement_command

        stdout, stderr, exc_text = await asyncio.to_thread(
            _capture_stdout_stderr, _engagement_command, rest
        )
        if exc_text:
            stderr = (stderr + ("\n" if stderr else "") + exc_text).strip()
        return _done(exc_text is None, stdout, stderr)

    if verb == "list":
        filt = rest.strip().lower()
        manifests = await asyncio.to_thread(_get_manifests)
        rows = [
            f"  {m.module_id:<52} [{m.transport.value}]"
            for m in sorted(manifests, key=lambda item: item.module_id)
            if not filt or filt in m.module_id.lower() or filt in (m.external_sanitized_description or "").lower()
        ]
        header = f"{len(rows)} tool(s)" + (f" matching {filt!r}" if filt else "") + ":"
        return _done(True, "\n".join([header, *rows]) if rows else "No matching tools.")

    if verb == "reindex":
        manifests = await asyncio.to_thread(_get_manifests, refresh=True)
        return _done(True, f"Re-discovered {len(manifests)} tool manifest(s).")

    if verb == "sessions":
        from replkit.brain_lane import _sessions_command

        buf = io.StringIO()
        err_text = ""
        ok = True
        try:
            with contextlib.redirect_stdout(buf):
                await _sessions_command()
        except Exception as exc:
            ok = False
            err_text = f"{type(exc).__name__}: {exc}"
        return _done(ok, buf.getvalue(), err_text)

    if verb == "resolve":
        if len(tokens) < 2:
            return _done(False, "", "Usage: resolve <tool_id>")
        from replkit.commands import _normalise_tool_id
        from replkit.core import resolve_callable

        tool_id = _normalise_tool_id(tokens[1])
        try:
            fn = await asyncio.to_thread(resolve_callable, tool_id)
            return _done(True, f"Resolved {tool_id} -> {fn!r}")
        except Exception as exc:
            return _done(False, "", f"Resolve failed: {exc}")

    if verb == "info":
        if len(tokens) < 2:
            return _done(False, "", "Usage: info <tool_id>")
        from replkit.commands import _normalise_tool_id
        from replkit.core import find_manifest, print_manifest

        tool_id = _normalise_tool_id(tokens[1])
        manifests = await asyncio.to_thread(_get_manifests)
        manifest = find_manifest(tool_id, manifests)
        if manifest is None and registry is not None:
            manifest = await registry.find_tool_by_id(tool_id)
        if manifest is None:
            return _done(False, "", f"Tool not found: {tool_id}")
        stdout, stderr, exc_text = _capture_stdout_stderr(print_manifest, manifest, verbose=True)
        return _done(exc_text is None, stdout, stderr or (exc_text or ""))

    if verb == "search":
        if len(tokens) < 2:
            return _done(False, "", "Usage: search <query>")
        if registry is None:
            return _done(False, "", "Tool registry unavailable.")
        try:
            results = await registry.find_tools(rest, top_k=5)
        except Exception as exc:
            return _done(False, "", f"Search failed: {exc}")
        lines = [
            f"- {m.module_id}"
            + (f" (dist={m.distance:.3f})" if getattr(m, "distance", None) is not None else "")
            + f"\n  {m.external_sanitized_description}"
            for m in reversed(results)
        ]
        return _done(True, "\n".join(lines) if lines else "No matching tools.")

    if verb == "run":
        if len(tokens) < 2:
            return _done(False, "", "Usage: run <tool_id> [--flag val ...] | run <tool_id> --json '{...}'")
        from replkit.commands import _normalise_tool_id
        from replkit.core import find_manifest, parse_flag_args

        tool_id = _normalise_tool_id(tokens[1])
        manifests = await asyncio.to_thread(_get_manifests)
        manifest = find_manifest(tool_id, manifests)
        if manifest is None and registry is not None:
            manifest = await registry.find_tool_by_id(tool_id)
        if manifest is None:
            return _done(False, "", f"Tool not found: {tool_id}")

        arg_tokens = tokens[2:]
        try:
            if arg_tokens and arg_tokens[0] == "--json":
                if len(arg_tokens) < 2:
                    raise ValueError("--json requires a JSON object argument")
                parsed_args = json.loads(arg_tokens[1])
                if not isinstance(parsed_args, dict):
                    raise ValueError("--json argument must be a JSON object")
            else:
                parsed_args = parse_flag_args(arg_tokens, manifest)
        except Exception as exc:
            return _done(False, "", f"Argument error: {exc}")

        if registry is not None:
            try:
                result = await registry.execute_tool(
                    manifest, parsed_args, session_id="0", journal_lane="daweb_cli"
                )
                return _done(True, json.dumps(result, indent=2, default=str))
            except Exception as exc:
                logger.error("[console_lane] run '%s' failed: %s", tool_id, exc, exc_info=True)
                return _done(False, "", f"{type(exc).__name__}: {exc}")
        return _done(False, "", "Tool registry unavailable.")

    if verb == "clear":
        return _done(True, "__CLEAR__", "")

    return _done(False, "", f"Unknown CLI verb '{verb}'. Type 'help' or press Tab.")


def _make_daharness_kernel_manager(script: Path):
    """Build a ``KernelManager`` pinned to ``tool_repl.py --kernel``.

    In ``jupyter_client`` 8+, ``km.kernel_cmd`` is ignored — the provisioner
    reads ``kernel_spec.argv`` via ``format_kernel_cmd``. Overriding
    ``kernel_spec`` guarantees the real daharness kernel (with all tool
    aliases, envelope helpers, and ``scope_status`` in ``user_ns``) boots
    instead of a bare ``ipykernel_launcher``.
    """
    from jupyter_client import KernelManager
    from jupyter_client.kernelspec import KernelSpec

    argv = [sys.executable, str(script), "--kernel", "-f", "{connection_file}"]

    class _DaharnessKernelManager(KernelManager):
        def __init__(self, **kwargs):
            super().__init__(**kwargs)
            self._fixed_spec = KernelSpec(
                argv=argv,
                display_name="daharness",
                language="python",
            )

        @property
        def kernel_spec(self):
            return self._fixed_spec

    return _DaharnessKernelManager()


class KernelSessionManager:
    """Lazy singleton manager for one ``tool_repl.py --kernel`` subprocess."""

    def __init__(self, framework_root: Path | None = None) -> None:
        self._framework_root = framework_root or Path(__file__).resolve().parent.parent
        self._lock = threading.RLock()
        self._km: Any = None
        self._client: Any = None
        self._started_at: float | None = None
        self._execution_count: int = 0

    def _is_alive_locked(self) -> bool:
        if self._km is None:
            return False
        try:
            return bool(self._km.is_alive())
        except Exception:
            return False

    def _status_unlocked(self) -> dict[str, Any]:
        alive = self._is_alive_locked()
        pid = None
        if alive and getattr(self._km, "provisioner", None) is not None:
            proc = getattr(self._km.provisioner, "process", None)
            pid = getattr(proc, "pid", None)
        uptime = round(time.time() - self._started_at, 1) if alive and self._started_at else None
        return {
            "running": alive,
            "pid": pid,
            "uptime_s": uptime,
            "execution_count": self._execution_count if alive else 0,
        }

    def status(self) -> dict[str, Any]:
        with self._lock:
            return self._status_unlocked()

    def start(self, timeout: float = 45.0) -> dict[str, Any]:
        with self._lock:
            if self._is_alive_locked():
                return self._status_unlocked()
            self._cleanup_unlocked()

            script = self._framework_root / "tool_repl.py"
            if not script.is_file():
                raise RuntimeError(f"Kernel entry point missing: {script}")

            km = _make_daharness_kernel_manager(script)
            env = dict(os.environ)
            env.setdefault("PYTHONUNBUFFERED", "1")
            root_str = str(self._framework_root)
            existing_py = env.get("PYTHONPATH", "")
            if root_str not in existing_py.split(os.pathsep):
                env["PYTHONPATH"] = f"{root_str}{os.pathsep}{existing_py}" if existing_py else root_str
            km.start_kernel(env=env, cwd=root_str)

            client = km.client()
            client.start_channels()
            try:
                client.wait_for_ready(timeout=timeout)
            except Exception:
                try:
                    client.stop_channels()
                except Exception:
                    pass
                try:
                    km.shutdown_kernel(now=True)
                except Exception:
                    pass
                raise

            self._km = km
            self._client = client
            self._started_at = time.time()
            self._execution_count = 0
            return self._status_unlocked()

    def execute(self, code: str, timeout: float = 120.0) -> dict[str, Any]:
        t0 = time.monotonic()
        clean_code = code if isinstance(code, str) else ""
        if not clean_code.strip():
            return {
                "ok": True,
                "execution_count": self._execution_count,
                "stdout": "",
                "stderr": "",
                "result": "",
                "error": None,
                "duration_ms": 0.0,
            }

        with self._lock:
            if not self._is_alive_locked():
                self.start()

            client = self._client
            if client is None:
                raise RuntimeError("Kernel client unavailable after start.")

            msg_id = client.execute(clean_code, store_history=True, allow_stdin=False)
            stdout_parts: list[str] = []
            stderr_parts: list[str] = []
            result_parts: list[str] = []
            error_info: dict[str, Any] | None = None
            exec_count = self._execution_count + 1
            deadline = time.monotonic() + max(1.0, float(timeout))

            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"Kernel cell timed out after {timeout:.0f}s.")
                try:
                    msg = client.get_iopub_msg(timeout=min(remaining, 1.0))
                except queue.Empty:
                    continue

                if msg.get("parent_header", {}).get("msg_id") != msg_id:
                    continue
                msg_type = msg.get("msg_type", "")
                content = msg.get("content") or {}

                if msg_type == "stream":
                    text = content.get("text", "")
                    if content.get("name") == "stderr":
                        stderr_parts.append(text)
                    else:
                        stdout_parts.append(text)
                elif msg_type == "execute_input":
                    if isinstance(content.get("execution_count"), int):
                        exec_count = content["execution_count"]
                elif msg_type in ("execute_result", "display_data"):
                    data = content.get("data") or {}
                    plain = data.get("text/plain")
                    if isinstance(plain, str):
                        result_parts.append(plain)
                elif msg_type == "error":
                    tb_raw = content.get("traceback") or []
                    error_info = {
                        "ename": content.get("ename", "Error"),
                        "evalue": content.get("evalue", ""),
                        "traceback": [_strip_ansi(str(line)) for line in tb_raw],
                    }
                elif msg_type == "status" and content.get("execution_state") == "idle":
                    break

            self._execution_count = exec_count
            return {
                "ok": error_info is None,
                "execution_count": exec_count,
                "stdout": "".join(stdout_parts),
                "stderr": "".join(stderr_parts),
                "result": "\n".join(result_parts),
                "error": error_info,
                "duration_ms": round((time.monotonic() - t0) * 1000, 2),
            }

    def interrupt(self) -> dict[str, Any]:
        with self._lock:
            if not self._is_alive_locked():
                return {"ok": False, "error": "Kernel is not running."}
            self._km.interrupt_kernel()
            return {"ok": True, **self._status_unlocked()}

    def restart(self, timeout: float = 45.0) -> dict[str, Any]:
        with self._lock:
            if self._km is None:
                return {"ok": False, "error": "Kernel is not running."}
            self._km.restart_kernel(now=True)
            self._client.wait_for_ready(timeout=timeout)
            self._started_at = time.time()
            self._execution_count = 0
            return {"ok": True, **self._status_unlocked()}

    def stop(self) -> dict[str, Any]:
        with self._lock:
            self._cleanup_unlocked()
            return {"ok": True, "running": False, "pid": None, "uptime_s": None, "execution_count": 0}

    def _cleanup_unlocked(self) -> None:
        if self._client is not None:
            try:
                self._client.stop_channels()
            except Exception:
                logger.debug("swallowed exception stopping kernel channels", exc_info=True)
            self._client = None
        if self._km is not None:
            try:
                self._km.shutdown_kernel(now=True)
            except Exception:
                logger.debug("swallowed exception shutting down kernel", exc_info=True)
            self._km = None
        self._started_at = None
        self._execution_count = 0


_default_kernel_lock = threading.Lock()
_default_kernel_manager: KernelSessionManager | None = None


def get_kernel_manager() -> KernelSessionManager:
    global _default_kernel_manager
    with _default_kernel_lock:
        if _default_kernel_manager is None:
            _default_kernel_manager = KernelSessionManager()
        return _default_kernel_manager
