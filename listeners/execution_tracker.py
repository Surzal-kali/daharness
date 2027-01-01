"""Brain-side execution tracker + zombie kill switch.

Fuzz 2026-09-20 residual: the Brain ran tools to completion even after the
caller timed out (zombie executions) and neither models nor the operator had
a way to see or stop them. This module is the shared control-plane state:

- ``thebrain.py`` CALL_TOOL registers every execution here (async task or
  executor-thread future, plus a baseline snapshot of descendant PIDs).
- ``listeners.brain_control.list_tool_executions()`` reads it (model-facing).
- ``listeners.brain_control.kill_tool_execution(exec_id, force)`` cancels
  async tasks and kills the execution's spawned child-process tree
  (SIGTERM -> 3s grace -> SIGKILL).
- ``BRAIN_EXEC_CEILING`` (default 3600s, 0 = off) hard-stops an execution
  that outlives every caller's timeout, even when nobody kills it manually.

Honest limits: a sync tool running in the executor thread pool cannot be
force-killed in Python — its child PROCESSES are killed and the thread is
marked 'abandoned' (it ends when its blocking call returns). Kill defaults
to same-session only; ``force=True`` crosses sessions (operator-level).
Target-independent control plane: never scope-gated by design (like
read_logs). Every kill is logged with session attribution.
"""

import asyncio
import contextvars
import logging
import os
import signal
import threading
import time
from typing import Any

try:
    import psutil
except Exception:  # pragma: no cover - degraded install only
    psutil = None

logger = logging.getLogger(__name__)

# Seconds between SIGTERM and SIGKILL escalation when sweeping child processes.
KILL_GRACE_S = 3.0

# The caller's Brain session for the CURRENT dispatch. thebrain.py sets this
# at the top of CALL_TOOL so kill_tool_execution can enforce same-session
# semantics without threading session ids through every tool signature.
CURRENT_SESSION: contextvars.ContextVar = contextvars.ContextVar(
    "brain_caller_session", default=None
)


def _descendants(pid: int) -> set:
    """All descendant PIDs of ``pid`` (psutil preferred, /proc fallback)."""
    if psutil is not None:
        try:
            return {p.pid for p in psutil.Process(pid).children(recursive=True)}
        except Exception:
            logging.getLogger(__name__).debug("swallowed exception in _descendants", exc_info=True)
    try:
        ppid: dict[int, int] = {}
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            try:
                with open(f"/proc/{entry}/stat") as fh:
                    after = fh.read().rsplit(") ", 1)[-1].split()
                ppid[int(entry)] = int(after[1])
            except (OSError, IndexError, ValueError):
                continue
        kids: set = set()
        stack = [pid]
        while stack:
            parent = stack.pop()
            for child, parent_pid in ppid.items():
                if parent_pid == parent and child not in kids:
                    kids.add(child)
                    stack.append(child)
        return kids
    except OSError:
        return set()


def _is_zombie(pid: int) -> bool:
    """True if ``pid`` is a zombie (already exited, awaiting wait())."""
    if psutil is not None:
        try:
            return psutil.Process(pid).status() == psutil.STATUS_ZOMBIE
        except Exception:
            return False
    try:
        with open(f"/proc/{pid}/stat") as fh:
            after = fh.read().rsplit(") ", 1)[-1].split()
        return after[0] == "Z"
    except (OSError, IndexError):
        return False


def _pid_create_time(pid: int) -> float | None:
    """Return process start timestamp (for PID-reuse fencing), or None."""
    if psutil is not None:
        try:
            return float(psutil.Process(pid).create_time())
        except Exception:
            return None
    return None


class ExecutionTracker:
    """Registry of the Brain's running tool executions."""

    def __init__(self) -> None:
        self._running: dict[str, dict[str, Any]] = {}
        self._counter = 0
        self._lock = threading.Lock()

    # --- registration ------------------------------------------------------

    def begin(self, tool_id: str, session_id: Any, kind: str) -> str:
        """Register an execution; returns its exec_id (E-N)."""
        baseline = _descendants(os.getpid())
        started = time.time()
        with self._lock:
            self._counter += 1
            exec_id = f"E-{self._counter}"
            self._running[exec_id] = {
                "tool_id": tool_id,
                "session": str(session_id),
                "kind": kind,  # "async" (cancellable Task) | "thread" (executor)
                "started": started,
                # Descendant PIDs at start: at kill time, children NOT in this
                # snapshot are attributed to this execution (baseline-diff).
                "baseline_pids": baseline,
                "task": None,
                "future": None,
                "status": "running",
            }
        return exec_id

    def attach_task(self, exec_id: str, task: "asyncio.Task") -> None:
        with self._lock:
            info = self._running.get(exec_id)
            if info is not None:
                info["task"] = task

    def attach_future(self, exec_id: str, future: Any) -> None:
        with self._lock:
            info = self._running.get(exec_id)
            if info is not None:
                info["future"] = future

    def finish(self, exec_id: str) -> None:
        with self._lock:
            self._running.pop(exec_id, None)

    def set_caller_session(self, session_id: Any) -> None:
        CURRENT_SESSION.set(str(session_id))

    # --- views --------------------------------------------------------------

    def list_executions(self) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            snapshot = sorted(self._running.items())
        executions = [
            {
                "exec_id": exec_id,
                "tool_id": info["tool_id"],
                "session": info["session"],
                "kind": info["kind"],
                "age_s": round(now - info["started"], 1),
                "status": info["status"],
            }
            for exec_id, info in snapshot
        ]
        return {"executions": executions, "count": len(executions)}

    # --- kill ----------------------------------------------------------------

    async def kill(
        self,
        exec_id: str,
        force: bool = False,
        reason: str = "",
    ) -> dict[str, Any]:
        """Kill one tracked execution. Returns a verdict envelope.

        - async execution: Task.cancel() (precise).
        - thread execution: child processes SIGTERM -> grace -> SIGKILL;
          the executor thread is abandoned (Python cannot force-kill threads).
        - same-session only unless force=True (operator-level).
        """
        with self._lock:
            info = self._running.get(exec_id)
            other_starts = [
                v["started"] for k, v in self._running.items() if k != exec_id
            ]
        if info is None:
            return {
                "status": "Failed",
                "error": (
                    f"no running execution '{exec_id}'; call "
                    "list_tool_executions for current ids."
                ),
            }
        caller = str(CURRENT_SESSION.get() or "0")
        if not force and str(info["session"]) != caller:
            return {
                "status": "Failed",
                "error": (
                    f"execution {exec_id} belongs to session '{info['session']}' "
                    f"(you are '{caller}'). Use force=True to cross sessions — "
                    "that is an operator-level action."
                ),
            }

        verdict: dict[str, Any] = {
            "exec_id": exec_id,
            "tool_id": info["tool_id"],
            "cancelled": False,
            "cancel_observed": None,
            "children_sigterm": [],
            "children_sigkill": [],
            "ambiguous_children_skipped": [],
            "abandoned_thread": False,
        }

        task = info.get("task")
        if task is not None and not task.done():
            task.cancel()
            verdict["cancelled"] = True
            done, _pending = await asyncio.wait([task], timeout=2.0)
            verdict["cancel_observed"] = bool(done)

        # Kill child processes this execution spawned (baseline diff).
        # Guard against two hazards:
        #   1) Collateral kill: if another execution is active and started
        #      at/before the child's create_time, ownership is ambiguous —
        #      skip it and report instead of killing a sibling tool's child.
        #   2) PID reuse: fence SIGKILL against the create_time recorded
        #      before SIGTERM, and skip already-exited zombies.
        baseline = set(info.get("baseline_pids") or ())
        candidates = sorted(_descendants(os.getpid()) - baseline)
        earliest_other = min(other_starts) if other_starts else None
        tracked_children: list[tuple[int, float | None]] = []
        for pid in candidates:
            if _is_zombie(pid):
                continue
            ctime = _pid_create_time(pid)
            if earliest_other is not None:
                # Without psutil create_time we cannot prove ownership when
                # another execution overlaps, so err on the side of safety.
                if ctime is None or ctime >= earliest_other:
                    verdict["ambiguous_children_skipped"].append(pid)
                    continue
            try:
                os.kill(pid, signal.SIGTERM)
                verdict["children_sigterm"].append(pid)
                tracked_children.append((pid, ctime))
            except OSError:
                pass
        if tracked_children:
            await asyncio.sleep(KILL_GRACE_S)
            for pid, orig_ctime in tracked_children:
                if _is_zombie(pid):
                    continue
                alive = False
                if psutil is not None:
                    try:
                        proc = psutil.Process(pid)
                        if orig_ctime is not None and proc.create_time() != orig_ctime:
                            continue  # PID was reused by an unrelated process
                        alive = proc.is_running()
                    except Exception:
                        alive = False
                else:
                    alive = os.path.exists(f"/proc/{pid}")
                if alive:
                    try:
                        os.kill(pid, signal.SIGKILL)
                        verdict["children_sigkill"].append(pid)
                    except OSError:
                        pass

        fut = info.get("future")
        if fut is not None and not fut.done():
            fut.cancel()
            verdict["abandoned_thread"] = True

        with self._lock:
            self._running.pop(exec_id, None)
        verdict["status"] = "Success"
        logger.warning(
            "[EXEC_KILL] %s %s session=%s reason=%s sigterm=%s sigkill=%s skipped=%s abandoned_thread=%s",
            exec_id, info["tool_id"], info["session"], reason or "manual kill",
            verdict["children_sigterm"], verdict["children_sigkill"],
            verdict["ambiguous_children_skipped"],
            verdict["abandoned_thread"],
        )
        return verdict


EXECUTION_TRACKER = ExecutionTracker()

__all__ = ["CURRENT_SESSION", "EXECUTION_TRACKER", "ExecutionTracker", "KILL_GRACE_S"]