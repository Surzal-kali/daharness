"""Per-turn & per-cell tool budget — a hard brake on runaway tool-call loops.

Enforced in the API gateway (REST ``/tools/execute``, REST ``/scratch/search``,
``in_process_dispatch``, and MCP ``tools/call``) so every lane shares one
budget tracker per ``agent_id`` + turn (+ optional codemode ``cell_id``).

Accounting model:
- **Call classes** (``classify_tool``):
  - ``pure``: terminal/reporting families (``utils.findings.``,
    ``utils.memory_tools.``). Always allowed past limits and never consume
    target-touching slots.
  - ``meta``: read-only local/meta tools (``tools_search``, ``scratch_search``,
    ``memory_search``, ``memory_recall``, ``memory_remember``,
    ``memory_list_namespaces``). Never cannibalize target-touching slots;
    optionally bounded by ``TOOL_BUDGET_META_LIMIT`` (default ``0`` =
    unmetered).
  - ``target``: everything else. Consumes target-touching budget.
- **Direct (non-codemode) calls** (``cell_id`` omitted):
  - Bounded by ``TOOL_BUDGET_PER_TURN`` (default ``12``, ``0`` = disabled)
    target-touching calls per ``(agent_id, turn_key)``.
  - ``turn_key`` omitted: rolling per-agent counter that auto-resets after
    ``TOOL_BUDGET_IDLE_RESET_MIN`` idle.
- **Codemode cells** (``cell_id`` supplied):
  - Distinct ``cell_id``s per ``(agent_id, turn_key)`` are bounded by
    ``TOOL_BUDGET_CELLS_PER_TURN`` (default ``14``, ``0`` = disabled).
  - Target-touching calls inside one ``(agent_id, turn_key, cell_id)`` are
    bounded by ``TOOL_BUDGET_INNER_CELL_LIMIT`` (default ``12``, or ``limit``
    when passed explicitly to ``ToolBudget(limit=...)``; ``0`` = disabled).
- **Non-codemode ``scratch_search`` cap** (optional, default disabled):
  - ``SCRATCH_SEARCH_MAX_CALLS_PER_TURN`` and
    ``SCRATCH_SEARCH_MAX_BYTES_PER_TURN`` bound repeated non-codemode reads
    without touching the target-touching turn budget.
- **Outbound concurrency semaphores** (distinct from
  ``MAX_CONCURRENT_CODEMODE_WORKERS``):
  - ``TOOL_MAX_OUTBOUND_CONCURRENCY`` (global, default ``16``, ``0`` = none)
  - ``TOOL_MAX_OUTBOUND_PER_CELL`` (per cell/turn, default ``6``, ``0`` = none)

Counters live in gateway process memory and reset on gateway restart.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import os
import threading
import time
import weakref

# Decision states returned by check / pre_dispatch.
BUDGET_OK = "ok"                      # within budget — execute normally
BUDGET_LAST = "last_call"             # final call of the scope — wrap the result
BUDGET_EXHAUSTED = "budget_exhausted" # refused — past limit
BUDGET_TERMINAL_LANE = "terminal_lane"  # past limit, but allowed (report tools)

# Call classes — keep local/meta reads out of target-touching buckets.
CALL_CLASS_PURE = "pure"
CALL_CLASS_META = "meta"
CALL_CLASS_TARGET = "target"

DEFAULT_LIMIT = 12
DEFAULT_CELL_LIMIT = 14
DEFAULT_INNER_CELL_LIMIT = 12
DEFAULT_META_LIMIT = 0
DEFAULT_IDLE_RESET_MIN = 5.0
DEFAULT_KEYED_TTL_SEC = 3600.0
DEFAULT_MAX_ENTRIES = 4096
DEFAULT_MAX_OUTBOUND_GLOBAL = 16
DEFAULT_MAX_OUTBOUND_PER_CELL = 6
DEFAULT_SCRATCH_MAX_CALLS = 0
DEFAULT_SCRATCH_MAX_BYTES = 0

# Non-traffic reporting families that stay callable after exhaustion, so the
# model can write itself up. Prefix match on the tool_id.
DEFAULT_TERMINAL_ALLOWLIST = (
    "utils.memory_tools.,utils.findings.")

# Local/meta tools that never consume target-touching slots.
DEFAULT_META_TOOLS = frozenset({
    "tools_search",
    "scratch_search",
    "memory_search",
    "memory_recall",
    "memory_remember",
    "memory_list_namespaces",
})

_LAST_CALL_DIRECTIVE = (
    "TOOL BUDGET: this was the FINAL {scope_label} call "
    "({used}/{limit} used). Do not call any more tools in this {scope_noun}. "
    "Report your findings now (report_finding / summaries), then END YOUR TURN."
)

_EXHAUSTED_DIRECTIVE = (
    "TOOL BUDGET EXHAUSTED: {used}/{limit} {scope_label} calls used and "
    "further executions are refused. Do NOT retry. Summarize what you have, "
    "record findings (report_finding) and memory (remember_text) if needed — "
    "only memory and findings tools remain available — then END YOUR TURN."
)

_EXHAUSTED_BYTE_DIRECTIVE = (
    "TOOL BUDGET EXHAUSTED: {used}/{limit} {scope_label} bytes used and "
    "further executions are refused. Do NOT retry. Summarize what you have, "
    "record findings (report_finding) and memory (memory_remember) if needed — "
    "only memory and findings tools remain available — then END YOUR TURN."
)

_SCOPE_LABELS = {
    "turn": ("tool", "turn"),
    "cell_turn": ("codemode cell", "turn"),
    "inner_cell": ("inner-cell tool", "cell"),
    "meta": ("meta tool", "turn"),
    "scratch_read": ("scratch_search read", "turn"),
    "scratch_bytes": ("scratch_search", "turn"),
}


def terminal_directive(kind: str, used: int, limit: int, scope: str = "turn") -> str:
    scope_label, scope_noun = _SCOPE_LABELS.get(scope, ("tool", "turn"))
    if scope == "scratch_bytes" and kind != BUDGET_LAST:
        template = _EXHAUSTED_BYTE_DIRECTIVE
    else:
        template = _LAST_CALL_DIRECTIVE if kind == BUDGET_LAST else _EXHAUSTED_DIRECTIVE
    return template.format(
        used=used, limit=limit, scope_label=scope_label, scope_noun=scope_noun
    )


def wrap_result(result, directive: str, meta: dict):
    """Attach the budget directive to a result without destroying it."""
    if isinstance(result, dict):
        out = dict(result)
        # Never let an untrusted tool dict shadow/suppress the budget directive.
        if "tool_budget" in out and isinstance(out["tool_budget"], dict):
            out["_tool_budget_from_tool"] = out["tool_budget"]
        out["tool_budget"] = {**meta, "directive": directive}
        return out
    suffix = f"\n\n[budget:{meta['status']}] {directive}"
    if isinstance(result, str):
        return result + suffix
    return {"result": result, "tool_budget": {**meta, "directive": directive}}


def _parse_int_env(env, name: str, default: int) -> int:
    raw = env.get(name)
    if raw is None or raw == "":
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _parse_float_env(env, name: str, default: float) -> float:
    raw = env.get(name)
    if raw is None or raw == "":
        return default
    try:
        return float(raw)
    except ValueError:
        return default


class ToolBudget:
    """Thread-safe per-turn & per-cell tool budget + outbound concurrency limiter."""

    def __init__(
        self,
        limit: int | None = None,
        idle_reset_min: float | None = None,
        allowlist: str | None = None,
        keyed_ttl_sec: float | None = None,
        max_entries: int | None = None,
        *, 
        cell_limit: int | None = None,
        inner_cell_limit: int | None = None,
        meta_limit: int | None = None,
        max_outbound_global: int | None = None,
        max_outbound_per_cell: int | None = None,
        scratch_max_calls: int | None = None,
        scratch_max_bytes: int | None = None,
    ):
        env = os.environ
        explicit_limit = limit is not None
        if limit is None:
            limit = _parse_int_env(env, "TOOL_BUDGET_PER_TURN", DEFAULT_LIMIT)
        if cell_limit is None:
            cell_limit = _parse_int_env(env, "TOOL_BUDGET_CELLS_PER_TURN", DEFAULT_CELL_LIMIT)
        if inner_cell_limit is None:
            if explicit_limit and "TOOL_BUDGET_INNER_CELL_LIMIT" not in env:
                inner_cell_limit = limit
            else:
                inner_cell_limit = _parse_int_env(
                    env, "TOOL_BUDGET_INNER_CELL_LIMIT", DEFAULT_INNER_CELL_LIMIT
                )
        if meta_limit is None:
            meta_limit = _parse_int_env(env, "TOOL_BUDGET_META_LIMIT", DEFAULT_META_LIMIT)
        if idle_reset_min is None:
            idle_reset_min = _parse_float_env(
                env, "TOOL_BUDGET_IDLE_RESET_MIN", DEFAULT_IDLE_RESET_MIN
            )
        if allowlist is None:
            allowlist = env.get(
                "TOOL_BUDGET_TERMINAL_ALLOWLIST", DEFAULT_TERMINAL_ALLOWLIST
            )
        if keyed_ttl_sec is None:
            keyed_ttl_sec = _parse_float_env(
                env, "TOOL_BUDGET_KEYED_TTL_SEC", DEFAULT_KEYED_TTL_SEC
            )
        if max_entries is None:
            max_entries = _parse_int_env(
                env, "TOOL_BUDGET_MAX_ENTRIES", DEFAULT_MAX_ENTRIES
            )
        if max_outbound_global is None:
            max_outbound_global = _parse_int_env(
                env, "TOOL_MAX_OUTBOUND_CONCURRENCY", DEFAULT_MAX_OUTBOUND_GLOBAL
            )
        if max_outbound_per_cell is None:
            max_outbound_per_cell = _parse_int_env(
                env, "TOOL_MAX_OUTBOUND_PER_CELL", DEFAULT_MAX_OUTBOUND_PER_CELL
            )
        if scratch_max_calls is None:
            scratch_max_calls = _parse_int_env(
                env, "SCRATCH_SEARCH_MAX_CALLS_PER_TURN", DEFAULT_SCRATCH_MAX_CALLS
            )
        if scratch_max_bytes is None:
            scratch_max_bytes = _parse_int_env(
                env, "SCRATCH_SEARCH_MAX_BYTES_PER_TURN", DEFAULT_SCRATCH_MAX_BYTES
            )

        self.limit = max(0, int(limit))                              # 0 = disabled
        self.cell_limit = max(0, int(cell_limit))                    # 0 = disabled
        self.inner_cell_limit = max(0, int(inner_cell_limit))        # 0 = disabled
        self.meta_limit = max(0, int(meta_limit))                    # 0 = unmetered
        self.idle_reset_sec = max(0.0, float(idle_reset_min) * 60.0)
        self.keyed_ttl_sec = max(self.idle_reset_sec, float(keyed_ttl_sec))
        self.max_entries = max(1, int(max_entries))
        self.max_outbound_global = max(0, int(max_outbound_global))  # 0 = unbounded
        self.max_outbound_per_cell = max(0, int(max_outbound_per_cell))
        self.scratch_max_calls = max(0, int(scratch_max_calls))      # 0 = unmetered
        self.scratch_max_bytes = max(0, int(scratch_max_bytes))      # 0 = unmetered
        self.terminal_prefixes = tuple(
            p.strip() for p in str(allowlist).split(",") if p.strip()
        )

        self._lock = threading.Lock()
        # Direct (non-codemode) target-touching counters keyed by turn key.
        self._counts: dict[str, int] = {}
        self._last_ts: dict[str, float] = {}
        self._keyed_keys: set[str] = set()
        # Codemode cell tracking keyed by turn key -> ordered set of cell_ids.
        self._turn_cells: dict[str, dict[str, None]] = {}
        self._turn_cells_ts: dict[str, float] = {}
        self._turn_cells_keyed: set[str] = set()
        # Inner-cell target-touching counters keyed by (turn_key, cell_id).
        self._cell_counts: dict[str, int] = {}
        self._cell_last_ts: dict[str, float] = {}
        self._cell_keyed: set[str] = set()
        # Meta-class counters keyed by turn key.
        self._meta_counts: dict[str, int] = {}
        self._meta_last_ts: dict[str, float] = {}
        self._meta_keyed: set[str] = set()
        # Non-codemode scratch_search read/byte counters keyed by turn key.
        self._scratch_usage: dict[str, tuple[int, int]] = {}  # key -> (calls, bytes)
        self._scratch_last_ts: dict[str, float] = {}
        self._scratch_keyed: set[str] = set()

        # Per-event-loop outbound concurrency semaphores (distinct from
        # MAX_CONCURRENT_CODEMODE_WORKERS which bounds QuickJS VMs).
        self._global_sems: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = (
            weakref.WeakKeyDictionary()
        )
        self._cell_sems: weakref.WeakKeyDictionary[
            asyncio.AbstractEventLoop, dict[str, asyncio.Semaphore]
        ] = weakref.WeakKeyDictionary()

    def _turn_key(self, agent_id: str | None, turn_key: str | None) -> str:
        base = agent_id or "0"
        return f"{base}|{turn_key}" if turn_key else base

    # Backwards-compatible alias used by internal callers/tests.
    _key = _turn_key

    def _cell_bucket_key(self, agent_id: str | None, turn_key: str | None, cell_id: str) -> str:
        return f"{self._turn_key(agent_id, turn_key)}#cell:{cell_id}"

    def _drop_key(self, key: str) -> None:
        self._counts.pop(key, None)
        self._last_ts.pop(key, None)
        self._keyed_keys.discard(key)

    def _sweep_map(
        self,
        now: float,
        counts: dict,
        last_ts: dict[str, float],
        keyed: set[str],
    ) -> None:
        expired = [
            k
            for k, ts in last_ts.items()
            if now - ts > (self.keyed_ttl_sec if k in keyed else self.idle_reset_sec)
        ]
        for k in expired:
            counts.pop(k, None)
            last_ts.pop(k, None)
            keyed.discard(k)
        if len(counts) > self.max_entries:
            overflow = len(counts) - self.max_entries
            oldest = sorted(last_ts.items(), key=lambda item: item[1])[:overflow]
            for k, _ in oldest:
                counts.pop(k, None)
                last_ts.pop(k, None)
                keyed.discard(k)

    def _sweep_expired(self, now: float) -> None:
        """Evict stale unkeyed/keyed entries and enforce ``max_entries``.

        Caller must hold ``self._lock``.
        """
        self._sweep_map(now, self._counts, self._last_ts, self._keyed_keys)
        self._sweep_map(now, self._turn_cells, self._turn_cells_ts, self._turn_cells_keyed)
        self._sweep_map(now, self._cell_counts, self._cell_last_ts, self._cell_keyed)
        self._sweep_map(now, self._meta_counts, self._meta_last_ts, self._meta_keyed)
        self._sweep_map(now, self._scratch_usage, self._scratch_last_ts, self._scratch_keyed)

    def is_terminal_lane(self, tool_id: str) -> bool:
        return bool(tool_id) and any(
            tool_id.startswith(p) for p in self.terminal_prefixes
        )

    def classify_tool(self, tool_id: str) -> str:
        """Classify a tool call into ``pure``, ``meta``, or ``target``."""
        if not tool_id:
            return CALL_CLASS_TARGET
        if self.is_terminal_lane(tool_id):
            return CALL_CLASS_PURE
        if tool_id in DEFAULT_META_TOOLS:
            return CALL_CLASS_META
        return CALL_CLASS_TARGET

    def consumes_budget(self, tool_id: str) -> bool:
        """Whether a dispatch of this tool consumes target-touching budget."""
        return self.classify_tool(tool_id) == CALL_CLASS_TARGET

    def _build_decision(
        self,
        used: int,
        limit: int,
        *,
        scope: str,
        tool_id: str,
        cell_id: str | None = None,
        extra: dict | None = None,
    ) -> tuple[str, dict]:
        call_class = self.classify_tool(tool_id)
        if used >= limit:
            if call_class == CALL_CLASS_PURE:
                meta = {
                    "status": BUDGET_TERMINAL_LANE,
                    "scope": scope,
                    "call_class": call_class,
                    "used": used,
                    "limit": limit,
                    "remaining": 0,
                }
                if cell_id is not None:
                    meta["cell_id"] = cell_id
                if extra:
                    meta.update(extra)
                return BUDGET_TERMINAL_LANE, meta
            meta = {
                "status": BUDGET_EXHAUSTED,
                "scope": scope,
                "call_class": call_class,
                "used": used,
                "limit": limit,
                "remaining": 0,
                "directive": terminal_directive(BUDGET_EXHAUSTED, used, limit, scope=scope),
            }
            if cell_id is not None:
                meta["cell_id"] = cell_id
            if extra:
                meta.update(extra)
            return BUDGET_EXHAUSTED, meta
        next_used = used + 1
        decision = BUDGET_LAST if next_used >= limit else BUDGET_OK
        meta = {
            "status": decision,
            "enabled": True,
            "scope": scope,
            "call_class": call_class,
            "used": next_used,
            "limit": limit,
            "remaining": max(0, limit - next_used),
        }
        if cell_id is not None:
            meta["cell_id"] = cell_id
        if extra:
            meta.update(extra)
        return decision, meta

    def _evaluate_cell_slot_unlocked(
        self,
        turn_key_id: str,
        cell_id: str,
        tool_id: str,
    ) -> tuple[str | None, dict | None]:
        """Check whether ``cell_id`` fits inside the per-turn cell limit.

        Returns ``(None, None)`` when ``cell_id`` is already active in this
        turn or within ``self.cell_limit``; returns ``(BUDGET_EXHAUSTED, meta)``
        when registering a brand-new cell would exceed ``self.cell_limit``.
        """
        if self.cell_limit <= 0:
            return None, None
        seen = self._turn_cells.get(turn_key_id)
        if seen is not None and cell_id in seen:
            return None, None
        used_cells = len(seen) if seen is not None else 0
        if used_cells >= self.cell_limit:
            if self.is_terminal_lane(tool_id):
                return None, None
            meta = {
                "status": BUDGET_EXHAUSTED,
                "scope": "cell_turn",
                "call_class": self.classify_tool(tool_id),
                "cell_id": cell_id,
                "used": used_cells,
                "limit": self.cell_limit,
                "remaining": 0,
                "directive": terminal_directive(
                    BUDGET_EXHAUSTED, used_cells, self.cell_limit, scope="cell_turn"
                ),
            }
            return BUDGET_EXHAUSTED, meta
        return None, None

    def _evaluate_unlocked(
        self,
        agent_id: str,
        turn_key: str | None,
        tool_id: str,
        cell_id: str | None,
    ) -> tuple[str, dict, str, str]:
        """Compute the next decision without mutating state.

        Returns ``(decision, meta, bucket_kind, bucket_key)``.
        """
        call_class = self.classify_tool(tool_id)
        tkey = self._turn_key(agent_id, turn_key)

        if call_class == CALL_CLASS_PURE:
            if cell_id is not None and self.inner_cell_limit > 0:
                ckey = self._cell_bucket_key(agent_id, turn_key, cell_id)
                used = self._cell_counts.get(ckey, 0)
                if used >= self.inner_cell_limit:
                    d, m = self._build_decision(
                        used, self.inner_cell_limit, scope="inner_cell",
                        tool_id=tool_id, cell_id=cell_id,
                    )
                    return d, m, "pure", ckey
            elif self.limit > 0:
                used = self._counts.get(tkey, 0)
                if used >= self.limit:
                    d, m = self._build_decision(
                        used, self.limit, scope="turn", tool_id=tool_id
                    )
                    return d, m, "pure", tkey
            return BUDGET_OK, {"enabled": False, "call_class": CALL_CLASS_PURE}, "pure", tkey

        if call_class == CALL_CLASS_META:
            if self.meta_limit <= 0:
                return BUDGET_OK, {"enabled": False, "call_class": CALL_CLASS_META}, "meta", tkey
            used = self._meta_counts.get(tkey, 0)
            d, m = self._build_decision(
                used, self.meta_limit, scope="meta", tool_id=tool_id, cell_id=cell_id
            )
            return d, m, "meta", tkey

        # target-touching call
        if cell_id is not None:
            cell_decision, cell_meta = self._evaluate_cell_slot_unlocked(tkey, cell_id, tool_id)
            if cell_decision == BUDGET_EXHAUSTED:
                return cell_decision, cell_meta, "cell_turn", tkey
            if self.inner_cell_limit <= 0:
                return (
                    BUDGET_OK,
                    {"enabled": False, "scope": "inner_cell", "call_class": CALL_CLASS_TARGET, "cell_id": cell_id},
                    "cell_register",
                    tkey,
                )
            ckey = self._cell_bucket_key(agent_id, turn_key, cell_id)
            used = self._cell_counts.get(ckey, 0)
            d, m = self._build_decision(
                used, self.inner_cell_limit, scope="inner_cell",
                tool_id=tool_id, cell_id=cell_id,
            )
            return d, m, "inner_cell", ckey

        if self.limit <= 0:
            return BUDGET_OK, {"enabled": False}, "turn", tkey
        used = self._counts.get(tkey, 0)
        d, m = self._build_decision(used, self.limit, scope="turn", tool_id=tool_id)
        return d, m, "turn", tkey

    def check(
        self,
        agent_id: str | None,
        turn_key: str | None,
        tool_id: str,
        *,
        cell_id: str | None = None,
    ) -> tuple[str, dict]:
        """Non-mutating budget peek (does not increment any counter).

        Useful before running expensive validation; callers must still use
        :meth:`pre_dispatch` atomically right before dispatch so concurrent
        calls cannot overshoot limits.
        """
        now = time.time()
        with self._lock:
            self._sweep_expired(now)
            decision, meta, _bkind, _bkey = self._evaluate_unlocked(
                agent_id or "0", turn_key, tool_id, cell_id
            )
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
          envelope (status + scope + directive) to return instead of executing.
        - ``terminal_lane`` — past the limit but in the reporting lane;
          execute normally and do not count it.

        If downstream preflight or ``is_disabled`` blocks the call before it
        actually executes, call :meth:`refund` to release the reserved slot.
        """
        norm_agent = agent_id or "0"
        tkey = self._turn_key(norm_agent, turn_key)
        now = time.time()
        with self._lock:
            self._sweep_expired(now)
            decision, meta, bkind, bkey = self._evaluate_unlocked(
                norm_agent, turn_key, tool_id, cell_id
            )
            if decision in (BUDGET_EXHAUSTED, BUDGET_TERMINAL_LANE):
                return decision, meta

            if bkind == "pure":
                return decision, meta

            if bkind == "meta":
                if self.meta_limit > 0:
                    self._meta_counts[bkey] = meta["used"]
                    self._meta_last_ts[bkey] = now
                    if turn_key:
                        self._meta_keyed.add(bkey)
                    else:
                        self._meta_keyed.discard(bkey)
                return decision, meta

            if bkind in ("inner_cell", "cell_register"):
                assert cell_id is not None
                if self.cell_limit > 0:
                    seen = self._turn_cells.setdefault(tkey, {})
                    seen[cell_id] = None
                    self._turn_cells_ts[tkey] = now
                    if turn_key:
                        self._turn_cells_keyed.add(tkey)
                    else:
                        self._turn_cells_keyed.discard(tkey)
                if bkind == "inner_cell":
                    self._cell_counts[bkey] = meta["used"]
                    self._cell_last_ts[bkey] = now
                    if turn_key:
                        self._cell_keyed.add(bkey)
                    else:
                        self._cell_keyed.discard(bkey)
                self._sweep_expired(now)
                return decision, meta

            # direct turn bucket (cell_id is None)
            if self.limit <= 0:
                return decision, meta
            self._counts[bkey] = meta["used"]
            self._last_ts[bkey] = now
            if turn_key:
                self._keyed_keys.add(bkey)
            else:
                self._keyed_keys.discard(bkey)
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
        decremented (budget disabled, pure tool, missing entry, or already 0).
        """
        call_class = self.classify_tool(tool_id)
        if call_class == CALL_CLASS_PURE:
            return False
        norm_agent = agent_id or "0"
        tkey = self._turn_key(norm_agent, turn_key)
        with self._lock:
            if call_class == CALL_CLASS_META:
                if self.meta_limit <= 0:
                    return False
                used = self._meta_counts.get(tkey, 0)
                if used <= 0:
                    return False
                if used == 1:
                    self._meta_counts.pop(tkey, None)
                    self._meta_last_ts.pop(tkey, None)
                    self._meta_keyed.discard(tkey)
                else:
                    self._meta_counts[tkey] = used - 1
                    self._meta_last_ts[tkey] = time.time()
                return True

            if cell_id is not None:
                if self.inner_cell_limit <= 0:
                    return False
                ckey = self._cell_bucket_key(norm_agent, turn_key, cell_id)
                used = self._cell_counts.get(ckey, 0)
                if used <= 0:
                    return False
                if used == 1:
                    self._cell_counts.pop(ckey, None)
                    self._cell_last_ts.pop(ckey, None)
                    self._cell_keyed.discard(ckey)
                    # Release the turn-level cell slot when the cell's only
                    # call was refunded (e.g. preflight reject before execute).
                    tcells = self._turn_cells.get(tkey)
                    if tcells is not None:
                        tcells.pop(cell_id, None)
                        if not tcells:
                            self._turn_cells.pop(tkey, None)
                            self._turn_cells_ts.pop(tkey, None)
                            self._turn_cells_keyed.discard(tkey)
                else:
                    self._cell_counts[ckey] = used - 1
                    self._cell_last_ts[ckey] = time.time()
                return True

            if self.limit <= 0:
                return False
            used = self._counts.get(tkey, 0)
            if used <= 0:
                return False
            if used == 1:
                self._drop_key(tkey)
            else:
                self._counts[tkey] = used - 1
                self._last_ts[tkey] = time.time()
            return True

    # --- Optional non-codemode scratch_search read/byte cap -----------------

    def check_scratch_read(
        self,
        agent_id: str | None,
        turn_key: str | None,
        *,
        cell_id: str | None = None,
    ) -> tuple[str, dict]:
        """Check whether a non-codemode ``scratch_search`` call is within cap.

        Codemode cells (``cell_id`` set) bypass this cap because retrieved
        data stays inside the QuickJS VM unless explicitly returned.
        """
        if cell_id is not None or (
            self.scratch_max_calls <= 0 and self.scratch_max_bytes <= 0
        ):
            return BUDGET_OK, {"enabled": False, "scope": "scratch_read"}
        tkey = self._turn_key(agent_id or "0", turn_key)
        now = time.time()
        with self._lock:
            self._sweep_expired(now)
            calls, nbytes = self._scratch_usage.get(tkey, (0, 0))
            if self.scratch_max_calls > 0 and calls >= self.scratch_max_calls:
                return BUDGET_EXHAUSTED, {
                    "status": BUDGET_EXHAUSTED,
                    "scope": "scratch_read",
                    "call_class": CALL_CLASS_META,
                    "used": calls,
                    "limit": self.scratch_max_calls,
                    "bytes_used": nbytes,
                    "bytes_limit": self.scratch_max_bytes,
                    "remaining": 0,
                    "directive": terminal_directive(
                        BUDGET_EXHAUSTED, calls, self.scratch_max_calls, scope="scratch_read"
                    ),
                }
            if self.scratch_max_bytes > 0 and nbytes >= self.scratch_max_bytes:
                return BUDGET_EXHAUSTED, {
                    "status": BUDGET_EXHAUSTED,
                    "scope": "scratch_read",
                    "call_class": CALL_CLASS_META,
                    "used": nbytes,
                    "limit": self.scratch_max_bytes,
                    "calls_used": calls,
                    "calls_limit": self.scratch_max_calls,
                    "remaining": 0,
                    "directive": terminal_directive(
                        BUDGET_EXHAUSTED, nbytes, self.scratch_max_bytes, scope="scratch_bytes"
                    ),
                }
            return BUDGET_OK, {
                "enabled": True,
                "scope": "scratch_read",
                "calls_used": calls,
                "calls_limit": self.scratch_max_calls,
                "bytes_used": nbytes,
                "bytes_limit": self.scratch_max_bytes,
            }

    def record_scratch_read(
        self,
        agent_id: str | None,
        turn_key: str | None,
        num_bytes: int,
        *,
        cell_id: str | None = None,
    ) -> None:
        """Record one completed non-codemode ``scratch_search`` read."""
        if cell_id is not None or (
            self.scratch_max_calls <= 0 and self.scratch_max_bytes <= 0
        ):
            return
        tkey = self._turn_key(agent_id or "0", turn_key)
        now = time.time()
        with self._lock:
            calls, nbytes = self._scratch_usage.get(tkey, (0, 0))
            self._scratch_usage[tkey] = (calls + 1, nbytes + max(0, int(num_bytes)))
            self._scratch_last_ts[tkey] = now
            if turn_key:
                self._scratch_keyed.add(tkey)
            else:
                self._scratch_keyed.discard(tkey)
            self._sweep_expired(now)

    # --- Outbound tool concurrency semaphores -------------------------------

    def _get_semaphores(
        self,
        agent_id: str | None,
        turn_key: str | None,
        cell_id: str | None,
    ) -> tuple[asyncio.Semaphore | None, asyncio.Semaphore | None]:
        loop = asyncio.get_running_loop()
        with self._lock:
            gsem = None
            if self.max_outbound_global > 0:
                gsem = self._global_sems.get(loop)
                if gsem is None:
                    gsem = asyncio.Semaphore(self.max_outbound_global)
                    self._global_sems[loop] = gsem
            csem = None
            if cell_id is not None and self.max_outbound_per_cell > 0:
                per_loop = self._cell_sems.get(loop)
                if per_loop is None:
                    per_loop = {}
                    self._cell_sems[loop] = per_loop
                ckey = self._cell_bucket_key(agent_id, turn_key, cell_id)
                csem = per_loop.get(ckey)
                if csem is None:
                    # Keep per-loop semaphore cache bounded — evict only idle
                    # semaphores so active coroutines never split limits.
                    if len(per_loop) >= self.max_entries:
                        idle_key = next(
                            (
                                k for k, s in per_loop.items()
                                if getattr(s, "_value", self.max_outbound_per_cell)
                                >= self.max_outbound_per_cell
                            ),
                            None,
                        )
                        if idle_key is not None:
                            per_loop.pop(idle_key, None)
                    csem = asyncio.Semaphore(self.max_outbound_per_cell)
                    per_loop[ckey] = csem
            return gsem, csem

    @asynccontextmanager
    async def acquire_outbound(
        self,
        agent_id: str | None = None,
        turn_key: str | None = None,
        *,
        cell_id: str | None = None,
    ):
        """Bound concurrent outbound ``tools_execute`` calls globally and per cell.

        Distinct from ``MAX_CONCURRENT_CODEMODE_WORKERS`` (which bounds
        QuickJS VM workers) so ``Promise.all`` inside cells cannot stampede
        targets or Brain.
        """
        gsem, csem = self._get_semaphores(agent_id, turn_key, cell_id)
        if csem is not None:
            async with csem:
                if gsem is not None:
                    async with gsem:
                        yield
                else:
                    yield
        elif gsem is not None:
            async with gsem:
                yield
        else:
            yield
