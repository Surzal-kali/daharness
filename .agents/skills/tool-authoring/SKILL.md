---
name: tool-authoring
description: >-
  Adds, updates, or removes framework tools (@framework_tool functions/methods
  or argparse LOCAL_FILE modules), updates tags and REPL stubs, re-indexes the
  tool registry, and checks untrusted_target and scope-gate requirements. Use
  when creating, modifying, deprecating, or removing a daharness tool.
---

# Tool Authoring

Runbook for adding, modifying, or removing tools cleanly across discovery,
tagging, REPL ergonomics, and safety invariants.

## 1. Pick the Lane & Location

- **`@framework_tool` (`BRAIN_DISPATCH`, default)**: place under a Brain scan
  dir (`auxiliaries/`, `listeners/`, `payloads/`). Keep module-level side
  effects out — Brain's `_startup_scan()` imports the module.
- **Argparse CLI (`LOCAL_FILE`)**: place under `auxiliaries/`, `payloads/`,
  `listeners/`, or `utils/` with a module docstring and `argparse` flags. If
  the argparse is internal plumbing (not an operator CLI), set
  `_NO_LOCAL_TOOL = True` at module level.
- **C/C++ plugin**: build `.so` in `plugins/`, load via `ctypes.CDLL` using
  `Path(__file__).resolve().parent` and explicit `argtypes`/`restype`, wrap in
  `@framework_tool`.
- **Sync vs async**: keep blocking calls (subprocess, nmap, impacket) **sync**
  — dispatchers run them in a worker thread. Long-running listeners must bind
  and hand serving off to `asyncio.create_task()`.

## 2. Check Decorator & Safety Flags (`constants.py`)

```python
@framework_tool(
    "Clear semantic description for vector search.",
    tags=["net.services"],       # from daharness/tool_tags.py CANONICAL_TAGS
    untrusted_target=True,       # REQUIRED if output contains target-controlled data
    # accepted_handle_kinds=["ssh"],
    # result_digest=my_digest_fn,
    # next_hints=["..."],
)
```

- **`untrusted_target=True`**: required whenever the tool returns content from
  an analysis target / remote host so the executor stamps `_provenance`.
- **Scope gate**: any tool that sends traffic or makes HTTP requests must pass
  targets through the operator-armed scope gate (`utils/scope_gate.py` /
  `utils/gated_http.py`). Do not bypass redirects or accept raw unvalidated
  destinations.
- **Stateful clients**: implement `get_instance()` classmethod and register
  long-lived handles with `SessionManager`.

## 3. Update Tags & REPL Aliases/Stubs

- **Tags**: prefer inline `tags=[...]` on `@framework_tool` (overrides the bulk
  `TOOL_TAGS` map in `daharness/tool_tags.py`). Stick to `CANONICAL_TAGS`
  (`recon.subdomain`, `recon.web`, `recon.dns-certs`, `recon.scope`,
  `web.fuzz`, `web.probe`, `web.auth`, `exploit.web`, `exploit.msf`,
  `brute.crack`, `net.raw`, `net.services`, `net.interactive`, `infra`).
  When removing a tool, drop its entry from `TOOL_TAGS` if present.
- **REPL aliases**: check `replkit/aliases.py` if the auto-derived alias needs
  a curated name or collides with an existing tool.
- **REPL stubs** (when signatures/tools change): regenerate with
  `python3 scripts/gen_repl_stubs.py` if stubs are maintained for the lane.

## 4. Re-index & Verify

1. Re-index the tool registry (or clear stale entries after removing/renaming
   a tool):
   ```bash
   python3 -m daharness.core          # incremental re-index
   python3 -m daharness.core --clear  # wipe tool_inventory first (for removals/renames)
   ```
   *(If the Brain sidecar is running, restart it so `_startup_scan()` picks up
   new/changed/removed `@framework_tool` callables.)*
2. Verify syntax and any affected tests:
   ```bash
   python3 -m py_compile <changed_files>.py
   pytest -o cache_dir=/tmp/pytest_cache tests/test_repl_ux.py
   ```
3. Confirm there are no dangling references to removed tool IDs via `git grep`.
