# `payloads/` — Metasploit, msfvenom & Fleet Adapters

Exploitation, payload generation, and fleet-scheduled worker adapters.
Operational rules and Metasploit quirks live in [`README.md`](README.md) — read
it before MSF work. Cross-cutting invariants live in root
[`../AGENTS.md`](../AGENTS.md).

## Metasploit Client (`metasploiting.py`)

- `MetasploitClient` drives a standalone `msfrpcd` via `pymetasploit3` RPC.
  Singleton `get_instance()` shares one `MsfRpcClient`/daemon with bootstrap's
  `start_mcp()`.
- `dispatch_metasploit(module_path, category, options, start_handler=False)` is
  the single entry point for MSF module execution:
  - `category` must match the `module_path` prefix (`exploit`/`auxiliary`/`post`).
  - `post` requires `SESSION`.
  - Harness defaults: `AutoCheck=False` + `ForceExploit=True` for exploits.
  - Use `start_handler=True` for persistent handler jobs.
  - Use `cmd/unix/bind_*` payloads for unroutable targets.
- Transport note: `MCP_RPC` is partially implemented (`dispatch_metasploit`).

## msfvenom & Upload Lane (`msfvenom_tools.py`)

- Paired with `session_upload` for generate -> upload -> trigger file-upload
  flows.
- **`generate_payload` emits encrypted raw shellcode only** — there is no
  decryptor stub; an encrypted blob alone is inert.

## sqlmap Fleet Adapter (`sqlmap.py`)

- The fleet scheduler rides the **launch path**: `launch_job(..., target=...,
  fleet_body=...)` runs request -> launch -> bind atomically. Models never
  call `request_unit` directly.
- Fleet twins: `run_sqlmap_fleet` / `sqlmap_fleet_status` /
  `sqlmap_fleet_results` / `sqlmap_fleet_stop`.
- Verdict parsers register process-wide in `utils.job_store._PARSERS`, not on
  per-instance state.

## jadx Fleet (`jadx_fleet.py`)

- Arch-D units scheduled through `utils/worker_queue.py` (RAM-accounted,
  content-keyed on input bytes, queued when scarce). See
  [`../utils/AGENTS.md`](../utils/AGENTS.md).

## Burp Fleet Twins (`burp_fleet.py`, `burp_worker.py`)

- Replay/craft adapters over the worker queue with **no scan surface** (active
  scanning stays ZAP's job).
- One shared Burp JVM; a unit's claim is the child worker's RAM.
- Unit manifests embed the raw request (content-keyed on the bytes); the child
  emits structured `BURP-VERDICT` lines read by a registered parser.

## C Plugins (`payloads/plugins/`)

- Always set `ctypes` `argtypes` and `restype` explicitly.
- Resolve `.so` paths via `Path(__file__).resolve().parent / "plugins" /
  "name.so"`, never relative to CWD.
