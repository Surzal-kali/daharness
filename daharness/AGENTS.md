# `daharness/` — Tool Registry, Discovery, Preflight & Executor

Core orchestration package. Deep-dive docs live in [`../AGENTS.md`](../AGENTS.md)
and [`../packaging/man/`](../packaging/man/).

## Module Layout

- `daharness.core` — backwards-compat shim re-exporting legacy public names.
- `daharness.executor` — standalone execution helpers (no vector store client).
- `daharness.registry` — `ToolRegistry`, `OllamaEmbeddingFunction`, discovery.
- `daharness.preflight` — argument preflight (manifest-schema validation +
  `_coerce_arg_value` type coercion).
- `daharness.models` — `ToolManifest` and `ExecutionEnvelope` (pins the
  dispatch-result shape; projection can never clobber budget directives).
- `daharness._param_docs` — parameter introspection for `@framework_tool`
  discovery (Google/NumPy-style docstring `Args:` sections + type annotations
  feed the manifest's parameter schema).
- `daharness.embedding` — provider-agnostic embed lane shared by registry and
  memory (see below).
- `daharness.findings` — findings/unknowns models & SQLite store helpers
  (`_findings_store.py`, `_findings_ledger.py`, `_findings_render.py`).
- `daharness.tool_tags` — semantic/lane tag metadata.
- `daharness.vector_store` — SQLite + numpy vector backend.
- `daharness.chat_proxy` — chat proxy helper.

## Registry & Dispatch

- **Search**: `ToolRegistry.find_tools` performs semantic search over the
  SQLite-backed registry, bounded by `SEARCH_MAX_TOP_K`, returning full
  manifests.
- **Dispatch**: `find_best_tool` resolves an intent to one tool (abstains
  beyond `ROUTER_MAX_DISTANCE`) and executes through preflight manifest
  validation, the scope gate, and result projection.
- **No in-process approval loop**: the pydantic-ai chat lane
  (`daharness/agent.py`) was removed 2026-10-20. Any integrating harness that
  wants sign-off adds it in front of the gateway.

## Embedding (`daharness.embedding`)

- Both embedding consumers (registry and memory) resolve one shared triple:
  `EMBED_URL` / `EMBED_MODEL` / `EMBED_API_KEY` (empty = Ollama native
  `/api/embed` + `nomic-embed-text`), one request body shape, and a parser
  covering both Ollama-native and OpenAI-compatible response shapes.
- Decoupled from `OLLAMA_BASE_URL` (that knob is the driving-LLM / health
  endpoint only).
- **Invariant**: never implicitly cache embeddings keyed to a provider —
  changing provider changes vectors, so re-index after changing `EMBED_MODEL`.

## Tool Discovery (`registry.py:discover_local_tools`)

Two passes scan `ALLOWED_TOOL_ROOTS` (`auxiliaries/`, `payloads/`,
`listeners/`, `utils/`):

1. **Static AST analysis (`LOCAL_FILE` transport)**: `extract_module_profile()`
   parses each `.py` with `ast` — **never imports** — extracting the module
   docstring (embedding text) and `argparse` options (parameter schema). These
   run as subprocesses via `_execute_local_script()`.
   - Opt out with module-level `_NO_LOCAL_TOOL = True` when a module's argparse
     is internal plumbing (e.g., a job subprocess runner, not an operator CLI)
     so it is not minted as a second gate-bypassing entry point beside its
     `@framework_tool` members (`listeners/responder_analog.py` is the
     reference user). Dynamic discovery and Brain imports are unaffected.
2. **Dynamic import (`BRAIN_DISPATCH` transport)**: imports the module and
   walks its members for `@framework_tool`-decorated functions and methods.
   Methods on classes defined in that module include the class name in `tool_id`
   (e.g. `payloads.metasploiting.MetasploitClient.index_modules`).

Exclusions:
- `__init__.py` files are **skipped**, not required.
- Skip dirs: `venv`, `.venv`, `__pycache__`, `.git`, etc.
- `skip_files`: `bootstrap.py`, `memories.py` — **indexing exclusion only,
  not gitignore**. Both stay tracked framework entry points; skipping keeps
  discovery from minting or importing them.

Re-index after adding/changing tools: `python -m daharness.core` (pass
`--clear` to wipe first).

## In-Process Fallback (`executor.py:_execute_brain_tool`)

When the Brain socket is unavailable (`FileNotFoundError`, `ConnectionError`)
or doesn't know the tool, execution falls back to `_launch_in_process()`:

1. `_resolve_callable()` — longest importable module prefix wins, walks
   remaining attrs. Unbound methods bind to a cached class instance
   (`_tool_instances`), preferring `get_instance()` if available.
2. Async tools are awaited; sync tools run in `asyncio.to_thread()`.
3. Results wrap as `{"status", "result"}` envelopes. `stdout` is included only
   when the tool returned a bare string (never a stringified copy of `result`,
   which doubles context). Tools returning their own `stdout` key (e.g.,
   `ssh_exec`, `fastcgi`) preserve it inside `result`.

## Pitfalls

- **Brain timeout = no in-process retry**: if the Brain accepted a call but
  timed out (`BRAIN_DISPATCH_TIMEOUT`, default 600s), return failure and do
  **not** retry in-process — it may still be running on the Brain.
- **`_raw` argument passthrough**: registry arg parsing wraps unparseable JSON
  args as `{"_raw": ...}`. `_launch_in_process()` strips `_raw` before calling
  the tool; don't rely on it in tool functions.
- **Untrusted-target provenance**: tools decorated with
  `untrusted_target=True` must have `_provenance = {"untrusted_target": true,
  "source": "analysis_target"}` stamped on outer + inner dicts by the executor
  and carried through projection.
