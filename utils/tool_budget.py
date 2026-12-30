"""Per-turn tool budget — a hard brake on runaway tool-call loops.

Enforced in the API gateway (REST ``/tools/execute`` and the MCP
``tools/call`` path) so every conversational lane (Open WebUI bridge, MCP
clients, REST integrations) shares one counter per ``agent_id`` + turn.

Turn semantics:
- ``turn_key`` supplied (e.g. Open WebUI ``chat_id:message_id``): each
  distinct key starts a fresh budget.
- ``turn_key`` omitted: per-agent rolling counter that auto-resets after
  the same agent goes idle longer than ``TOOL_BUDGET_IDLE_RESET_MIN``
  (turn boundaries are then an approximation).
- ``TOOL_BUDGET_PER_TURN=0`` disables the budget entirely.

The final allowed call of a turn executes normally but its result is
wrapped with a terminal directive telling the model to report findings and
end the turn. Past-the-limit calls are refused outright with a structured
envelope (HTTP 200 / plain MCP text — an instruction to reason over, not a
transient error to retry) EXCEPT for the terminal lane: non-traffic
reporting tools (memory + findings) stay callable so the model can
actually comply instead of being trapped.

Counters live in gateway process memory and reset on gateway restart.
"""

import os
import threading
import time

# Decision states returned by pre_dispatch.
BUDGET_OK = "ok"                      # within budget — execute normally
BUDGET_LAST = "last_call"             # final call of the turn — wrap the result
BUDGET_EXHAUSTED = "budget_exhausted" # refused — not a terminal-lane tool
BUDGET_TERMINAL_LANE = "terminal_lane"  # past limit, but allowed (report tools)

DEFAULT_LIMIT = 12
DEFAULT_IDLE_RESET_MIN = 5.0
DEFAULT_KEYED_TTL_SEC = 3600.0
DEFAULT_MAX_ENTRIES = 4096

# Non-traffic reporting families that stay callable after exhaustion, so the
# model can write itself up. Prefix match on the tool_id.
# scratch_search is NOT here — it counts against the budget like a regular
# tool call (it pulls context into the model, so it must be metered).
DEFAULT_TERMINAL_ALLOWLIST = (
    "utils.memory_tools.,utils.findings.")

_LAST_CALL_DIRECTIVE = (
    "TOOL BUDGET: this was the FINAL tool call of this turn "
    "({used}/{limit} used). Do not call any more tools this turn. "
    "Report your findings now (report_finding / summaries), then END YOUR TURN."
)

_EXHAUSTED_DIRECTIVE = (
    "TOOL BUDGET EXHAUSTED: {used}/{limit} tool calls used this turn and "
    "further executions are refused. Do NOT retry. Summarize what you have, "
    "record findings (report_finding) and memory (remember_text) if needed — "
    "only memory and findings tools remain available — then END YOUR TURN."
)


def terminal_directive(kind: str, used: int, limit: int) -> str:
    return (
        _LAST_CALL_DIRECTIVE if kind == BUDGET_LAST else _EXHAUSTED_DIRECTIVE
    ).format(used=used, limit=limit)


def wrap_result(result, directive: str, meta: dict):
    """Attach the budget directive to a result without destroying it."""
    if isinstance(result, dict):
        out = dict(result)
        out.setdefault("tool_budget", {**meta, "directive": directive})
        return out
    suffix = f"\n\n[budget:{meta['status']}] {directive}"
    if isinstance(result, str):
        return result + suffix
    return result


class ToolBudget:
    """Thread-safe per-turn tool-call budget for one gateway process."""

    def __init__(
        self,
        limit: int | None = None,
        idle_reset_min: float | None = None,
        allowlist: str | None = None,
        keyed_ttl_sec: float | None = None,
        max_entries: int | None = None,
    ):
        env = os.environ
        if limit is None:
            try:
                limit = int(env.get("TOOL_BUDGET_PER_TURN") or DEFAULT_LIMIT)
            except ValueError:
                limit = DEFAULT_LIMIT
        if idle_reset_min is None:
            try:
                idle_reset_min = float(
                    env.get("TOOL_BUDGET_IDLE_RESET_MIN", DEFAULT_IDLE_RESET_MIN)
                )
            except ValueError:
                idle_reset_min = DEFAULT_IDLE_RESET_MIN
        if allowlist is None:
            allowlist = env.get(
                "TOOL_BUDGET_TERMINAL_ALLOWLIST", DEFAULT_TERMINAL_ALLOWLIST
            )
        if keyed_ttl_sec is None:
            try:
                keyed_ttl_sec = float(
                    env.get("TOOL_BUDGET_KEYED_TTL_SEC", DEFAULT_KEYED_TTL_SEC)
                )
            except ValueError:
                keyed_ttl_sec = DEFAULT_KEYED_TTL_SEC
        if max_entries is None:
            try:
                max_entries = int(
                    env.get("TOOL_BUDGET_MAX_ENTRIES", DEFAULT_MAX_ENTRIES)
                )
            except ValueError:
                max_entries = DEFAULT_MAX_ENTRIES
        self.limit = max(0, int(limit))          # 0 = disabled
        self.idle_reset_sec = max(0.0, float(idle_reset_min) * 60.0)
        self.keyed_ttl_sec = max(self.idle_reset_sec, float(keyed_ttl_sec))
        self.max_entries = max(1, int(max_entries))
        self.terminal_prefixes = tuple(
            p.strip() for p in str(allowlist).split(",") if p.strip()
        )
        self._lock = threading.Lock()
        self._counts: dict[str, int] = {}
        self._last_ts: dict[str, float] = {}
        self._keyed_keys: set[str] = set()
        # TODO [ ]: add separate per-cell / global outbound tool concurrency semaphore (distinct from MAX_CONCURRENT_CODEMODE_WORKERS)
        # TODO [ ]: bucket/weight call classes (pure / scratch-only / target-touching) so scratch_search and local reads do not cannibalize target-touching slots

    def _key(self, agent_id: str, turn_key: str | None) -> str:
        base = agent_id or "0"
        return f"{base}|{turn_key}" if turn_key else base

    def _drop_key(self, key: str) -> None:
        self._counts.pop(key, None)
        self._last_ts.pop(key, None)
        self._keyed_keys.discard(key)

    def _sweep_expired(self, now: float) -> None:
        """Evict stale unkeyed/keyed entries and enforce ``max_entries``.

        Caller must hold ``self._lock``.
        """
        expired = [
            k
            for k, ts in self._last_ts.items()
            if now - ts > (self.keyed_ttl_sec if k in self._keyed_keys else self.idle_reset_sec)
        ]
        for k in expired:
            self._drop_key(k)
        if len(self._counts) > self.max_entries:
            overflow = len(self._counts) - self.max_entries
            oldest = sorted(self._last_ts.items(), key=lambda item: item[1])[:overflow]
            for k, _ in oldest:
                self._drop_key(k)

    def is_terminal_lane(self, tool_id: str) -> bool:
        return bool(tool_id) and any(
            tool_id.startswith(p) for p in self.terminal_prefixes
        )

    def consumes_budget(self, tool_id: str) -> bool:
        """Whether a successful dispatch of this tool counts against the cap."""
        # TODO [ ]: classify read-only local/meta tools (scratch_search, memory_*, tools_search) separately from target-touching calls
        return not self.is_terminal_lane(tool_id)

    def _evaluate_unlocked(
        self, key: str, tool_id: str
    ) -> tuple[str, dict, int]:
        """Compute the next decision without mutating ``_counts``."""
        used = self._counts.get(key, 0)
        if used >= self.limit:
            if self.is_terminal_lane(tool_id):
                meta = {
                    "status": BUDGET_TERMINAL_LANE,
                    "used": used,
                    "limit": self.limit,
                    "remaining": 0,
                }
                return BUDGET_TERMINAL_LANE, meta, used
            meta = {
                "status": BUDGET_EXHAUSTED,
                "used": used,
                "limit": self.limit,
                "remaining": 0,
                "directive": terminal_directive(BUDGET_EXHAUSTED, used, self.limit),
            }
            return BUDGET_EXHAUSTED, meta, used
        next_used = used + 1
        decision = BUDGET_LAST if next_used >= self.limit else BUDGET_OK
        meta = {
            "status": decision,
            "enabled": True,
            "used": next_used,
            "limit": self.limit,
            "remaining": max(0, self.limit - next_used),
        }
        return decision, meta, used

    def check(
        self,
        agent_id: str | None,
        turn_key: str | None,
        tool_id: str,
        *,
        cell_id: str | None = None,
    ) -> tuple[str, dict]:
        """Non-mutating budget peek (does not increment ``_counts``).

        Useful before running expensive validation; callers must still use
        :meth:`pre_dispatch` atomically right before dispatch so concurrent
        calls cannot overshoot ``self.limit``.
        """
        # TODO [ ]: split cell-level turn budget (codemode cells/turn) from inner-cell dispatch budget keyed by (agent_id, turn_key, cell_id)
        del cell_id
        if self.limit <= 0:
            return BUDGET_OK, {"enabled": False}
        key = self._key(agent_id or "0", turn_key)
        now = time.time()
        with self._lock:
            self._sweep_expired(now)
            decision, meta, _used = self._evaluate_unlocked(key, tool_id)
            return decision, meta

    def pre_dispatch(
        self,
        agent_id: str | None,
        turn_key: str | None,
        tool_id: str,
        *,
        cell_id: str | None = None,
    ) -> tuple[str, dict]:
        """Atomically check and consume one call before dispatch.

        Returns ``(decision, meta)``. Decisions:
        - ``ok`` — execute normally.
        - ``last_call`` — execute, then wrap the result with the terminal
          directive (call ``terminal_directive(BUDGET_LAST, ...)``).
        - ``budget_exhausted`` — refuse; ``meta`` already carries the
          envelope (status + directive) to return instead of executing.
        - ``terminal_lane`` — past the limit but in the reporting lane;
          execute normally and do not count it.

        If downstream preflight or ``is_disabled`` blocks the call before it
        actually executes, call :meth:`refund` to release the reserved slot.
        """
        # TODO [ ]: split cell-level turn budget (codemode cells/turn) from inner-cell dispatch budget keyed by (agent_id, turn_key, cell_id)
        del cell_id
        if self.limit <= 0:
            return BUDGET_OK, {"enabled": False}

        key = self._key(agent_id or "0", turn_key)
        now = time.time()
        with self._lock:
            self._sweep_expired(now)
            decision, meta, _used = self._evaluate_unlocked(key, tool_id)
            if decision in (BUDGET_EXHAUSTED, BUDGET_TERMINAL_LANE):
                return decision, meta

            self._counts[key] = meta["used"]
            self._last_ts[key] = now
            if turn_key:
                self._keyed_keys.add(key)
            else:
                self._keyed_keys.discard(key)
            if len(self._counts) > self.max_entries:
                overflow = len(self._counts) - self.max_entries
                oldest = sorted(self._last_ts.items(), key=lambda item: item[1])[:overflow]
                for k, _ in oldest:
                    self._drop_key(k)
            return decision, meta

    def refund(
        self,
        agent_id: str | None,
        turn_key: str | None,
        tool_id: str,
        *,
        cell_id: str | None = None,
    ) -> bool:
        """Release one previously reserved slot (e.g. preflight/disabled reject).

        Returns ``True`` if a slot was refunded, ``False`` if nothing was
        decremented (budget disabled, missing entry, or already at 0).
        """
        # TODO [ ]: refund against the matching (agent_id, turn_key, cell_id) bucket once cell/class budgets land
        del tool_id, cell_id
        if self.limit <= 0:
            return False
        key = self._key(agent_id or "0", turn_key)
        with self._lock:
            used = self._counts.get(key, 0)
            if used <= 0:
                return False
            if used == 1:
                self._drop_key(key)
            else:
                self._counts[key] = used - 1
                self._last_ts[key] = time.time()
            return True