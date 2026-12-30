# `auxiliaries/` — Web Session Lane, Snapshot Consumers & Doctor

Reconnaissance, scanning, stateful HTTP, and capability-probing modules. See
also [`README.md`](README.md) and root [`../AGENTS.md`](../AGENTS.md).

## Stateful HTTP Lane (`web_session.py`)

- `session_get` / `session_post` / `session_request` apply cookie/token state
  from [`../utils/cookie_jar.py`](../utils/AGENTS.md) to a per-call
  `requests.Session` via `gated_request(session=...)`.
- **Every redirect hop still passes the operator-armed scope gate** — the jar
  never bypasses it.
- `session_post` auto-injects CSRF: form field into the body +
  `X-CSRFToken`-style header derived from the vault/cookie. A Django login is
  three plain calls: `session_get /login/` -> `session_post` creds ->
  `session_get /dashboard/`.
- `utils/gated_http.py` (`gated_get` / `gated_request`) accepts an optional
  caller-managed `session` — used as-is, never closed (`None` preserves
  create-and-close stateless behavior).

## Analysis Snapshot Cache Consumer (`radare2.py`)

- Uses `utils/snapshot_cache.py` because r2 analysis is a pure function of
  `(target sha256, op, settings)`.
- **Pure functions only**: scanners never share this cache, and errors are
  never cached. `cache=False` skips; `refresh=True` recomputes.

## Capability Doctor (`framework_status.py`)

- `framework_health` answers "is the harness alive" (infra up/down).
- `framework_doctor` answers "can I actually run X" — per-provider
  `{available, reason, remediation}` probes (r2+ghidra, jadx, masscan caps,
  msf RPC, scanners, postgres, packetcraft). Drill down with `provider=`.
- Probes reuse the tools' own module helpers so doctor and tools cannot drift.
