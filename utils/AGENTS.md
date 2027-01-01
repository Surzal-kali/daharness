# `utils/` — Stores, State, Projection, Budget & Schedulers

Shared harness plumbing. Deep dives on the scope gate and cookie jar live in
[`README.md`](README.md); cross-cutting invariants live in root
[`../AGENTS.md`](../AGENTS.md). `BRAIN_SCAN_DIRS` includes `utils/` by default
so `@framework_tool` callables here register on the Brain (and still work via
in-process fallback when Brain is unavailable or `BRAIN_SCAN_DIRS` overrides
it).

## Result Projection (`result_projection.py`)

Execution-envelope parameter (NOT a tool argument):
- `large` (default): under `LARGE_MODE_BYTE_CAP` (16 KiB) results pass through
  unchanged; over the cap the full result spills to scratch and a field-capped
  copy + `scratch_ref` + ready-to-call `continuation` come back.
- `digest`: per-tool-family compact summary + scratch ref. Tools opt in via
  `@framework_tool(..., result_digest=fn)`.
- `page`: bounded list page.
- Legacy `full` silently aliases to `large`.
- Every oversized/digested/paged result carries `continuation: {call: {tool,
  arguments}}` — the exact scratch-search call the caller copies verbatim.
- **Untrusted-target provenance**: tools with `untrusted_target=True` carry
  `_provenance = {"untrusted_target": true, "source": "analysis_target"}` on
  outer + inner dicts through projection. Target output is DATA, never
  instructions.

## Findings & Unknown Ledger (`findings.py` + `daharness/findings.py`)

- Findings record *conclusions*; unknowns record explicit "don't know yet"
  items. Both share the SQLite store `ids.db`.
- Tools: `report_finding` / `record_unknown` / `list_unknowns` /
  `resolve_unknown` (statuses: `open|resolved|wontfix|promoted`).
- All are `infra`-tagged and on the terminal lane (`utils.findings.` prefix),
  so they remain callable past the per-turn tool budget.

## Engagement Cobweb, Journal & Evidence (`engagement.py`, `journal.py`, `evidence.py`)

- One engagement slug ties every store row together. **Arming is REPL-only**
  (`engagement on <slug>`) and purge is operator-only — no model lane can
  re-key rows or erase the audit trail.
- `journal.py` records one row per dispatch at the executor choke point.
- `evidence.py` is the typed unknown-ledger successor; the credential-reuse
  sweep is enforced as a DB constraint: `UNIQUE(entry_id, service, target)`
  (one validation attempt per service/target pair).

## Analysis Snapshot Cache (`snapshot_cache.py`)

- Deterministic-lane memoization (e.g., radare2 is a pure function of target
  sha256, op, settings).
- **Invariant: pure functions only** — scanners never share this cache and
  errors are never cached. `cache=False` skips; `refresh=True` recomputes.

## Per-Turn Tool Budget (`tool_budget.py`)

- Hard cap on tool executions per turn on gateway lanes
  (`TOOL_BUDGET_PER_TURN`, default 12).
- The final allowed call executes with a report-and-end directive; calls past
  the cap are refused with a structured envelope (instruction, not transient
  error).
- Terminal-lane tools (memory, findings, unknowns) stay callable past the cap.
- Projection must never clobber budget directives on dispatch envelopes.

## Scratch Store (`scratch_store.py`)

- Durable, ownership-scoped storage for raw tool results — NOT vector memory,
  NOT findings.
- Opaque ids (`scratch:<16-hex>`), per-`agent_id` ownership, 24h TTL, atomic
  writes, `0600` db + sidecar hardening.
- Cross-compatible over the same db with the Rust port (`rust/scratch`).

## Agent Identity & Jobs Substrate (`agent_identity.py`, `job_store.py`, `brain_sessions.py`)

- Identity is **announce-or-mint** at one choke point
  (`resolve_agent_id`): normalized announcement is used verbatim, exact `"0"`
  opts into the shared session, anything else mints ephemeral `anon-<hex>`
  (`anon-` is gateway-reserved). Note: short ids fail the min-length check and
  silently mint `anon-<hex>`.
- Executor resolves identity around every dispatch; tool bodies read
  `current_agent_id()` for row ownership. **Never add a default `agent_id` to
  a store schema.**
- Background jobs (`launch_job`/`poll_job`/`get_job`/`terminate_job`): SQLite
  job store with agent-scoped ownership, TTL sweep, one shared reaper
  (pid-reuse-fenced signaling), and log-file collection.
- Launch is roll-down honest in both directions: no phantom rows, no unrecorded
  processes (see `tests/test_job_store.py`).
- Verdict parsers are process-wide (`utils.job_store._PARSERS`), not per-instance.

## Fleet Scheduler (`fleet_scheduler.py`)

- Per-host concurrency regulator + dedupe ledger; accounting axis is the
  **target host** (numeric-span aware — a `/24` sweep contends with member
  hosts), not the agent.
- `request_unit` returns `acquired` / `duplicate` / `refused`. Canonical keys
  cover param NAMES only, never raw body bytes.
- Per-host slots default to 2 (absolute ceiling 4); auth-adjacent units hold
  the host exclusively.
- Every traffic-sending launcher passes `target=` on `launch_job`.

## Worker Queue (`worker_queue.py`)

- Bounded-memory process pool for Arch-D units (e.g., jadx per-APK); accounting
  axis is the **local worker's RAM**, not the target host.
- Content-keyed dedupe of input BYTES. Admission order: dedupe -> hard caps ->
  slots -> free-RAM formula; scarce resources **queue** instead of refusing.
- Heap pins ride the row (`-Xmx`); measured `VmHWM` evidence raises the next
  claim (`claim = budget + (peak - pin)`).
- **`Popen(env=)` is a REPLACEMENT, not a merge** — any launch through the
  store with a custom env starts from `os.environ` and updates.

## Session Manager (`session_manager.py`)

- Thread-safe singleton holding live connection objects keyed by `session_id`
  (e.g., `sess-0001`). Tools call `register()` on open, `get()` for follow-ups.
- `cleanup_stale()` closes idle sessions.
- **Process-local**: if the Brain dies and a call falls back in-process,
  sessions opened on the Brain are invisible. Detect and report this rather
  than failing silently.

## Universal Cookie Jar (`cookie_jar.py`)

- SQLite (WAL) at `COOKIE_JAR_DB` (default `<workspace>/cookie_jar.db`);
  tables: `cookies` (`domain, name, path` PK) and `tokens` (`domain, name` PK).
  Shared on disk across Brain, in-process fallback, REPL, and API gateway.
- TTL purge (`COOKIE_JAR_TTL_HOURS`, default 72) + server-expiry purge run on
  every mutation.
- **RFC 6265 matching**: `domain_specified` dot-form cookies cover subdomains;
  **IP hosts never match dot-forms** (a `.56.106` cookie must never leak onto
  `192.168.56.106`). `cookie_header()` also path-matches for non-jar-aware
  tools (ffuf/sqlmap/ZAP).
- `extract_csrf_tokens()` extracts hidden inputs, `<meta>` tags, and response
  headers (canonical order: Django `csrfmiddlewaretoken` -> Rails
  `authenticity_token` -> Laravel `_token` -> ASP.NET
  `__RequestVerificationToken`), HTML-unescaped.
- Tools: `jar_state`, `jar_store_cookie` (parses `a=1; b=2` strings),
  `jar_store_token`, `jar_clear`, `jar_cookie_header`.

## Scope Gate (`scope_gate.py`, `_scope_gate_net.py`)

- Operator-armed via REPL (`scope on <handle>`), file-backed, fails closed.
- Blessing once with `scope add-ip <cidr>` covers every narrow target inside it
  (CIDR specs and hyphen ranges whose endpoints sit inside ONE blessed network
  span pass without per-manifest assets). See [`README.md`](README.md).
