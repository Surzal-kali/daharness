# First run — and when it doesn't work

You cloned, installed, ran `python bootstrap.py`, and something is unhappy.
This page is the decision tree for "is my setup broken, or is the framework
broken?" Run the probes below before filing anything.

All commands assume the repo root and your venv active.

## 1. The two diagnostic tools

```bash
# Run the pytest suite through the REPL macro (executes
# python -m pytest tests/ -q; failures name the tool lane that regressed).
python tool_repl.py selftest

# Subsystem health: Brain socket, embedding endpoint (EMBED_URL),
# tool registry, ZAP, findings DB, plus the registry tool count.
# Also works via MCP tools_execute (`framework_health` / `framework_doctor`):
python tool_repl.py run framework_health
python tool_repl.py run framework_doctor
```

Read them together:

| Signal | Meaning |
| --- | --- |
| `selftest` fails for tool X, but `framework_health` / `framework_doctor` are all-up | The tool (or its external CLI) — check that tool's backend binary is on `PATH` |
| `framework_health` / `framework_doctor` shows embedding endpoint down | Check `.env` → `EMBED_URL` (and `EMBED_MODEL`), and confirm your local embedding server is running |
| `framework_health` shows tool_registry down but the REPL `list` works | Discovery works; only *semantic search* needs the registry. Run `daharness-index` to build it |
| Brain socket down | `bootstrap.py` starts it; check `/tmp/brain.log`. In-process fallback still executes `BRAIN_DISPATCH` tools, but sessions held by the Brain are invisible to it (see AGENTS.md pitfalls) |

## 2. The three setup mistakes everyone makes first

1. **`.env` not created / `EMBED_URL` not set** — embeddings POST to
   `EMBED_URL` (e.g., `http://localhost:11434/api/embed` with `EMBED_MODEL`
   set alongside); if empty or unreachable, registry indexing and semantic
   search fail. Copy `.env.example` → `.env` and configure it. (Driving LLMs
   live in your MCP client, e.g., Pi — `OLLAMA_BASE_URL` is optional.)
2. **Registry not indexed** — a fresh clone has an empty vector registry:
   `python -m daharness.core` first (add `--clear` for a full rebuild).
3. **Code edited but embeddings stale** — the REPL `reindex` command
   refreshes manifests so `run` sees your edits immediately, but semantic
   `search` and the gateway search lane keeps seeing **old embeddings** until
   `python -m daharness.core` runs (then restart the Brain).

## 3. Scope-gate messages are not errors

If a tool raises `ScopeGateError`, the scope gate chose to block that
traffic — that is the framework working. Debian installs start with the
strict `lab/local-lab` scope armed; edit
`/var/lib/daharness/scope/lab_local-lab.json` for your lab before using
traffic tools. Source checkouts with no armed-state file are disarmed.
Arming/disarming is controlled only from the REPL (`scope on <handle>` /
`scope off` / `scope status`); no model lane can toggle the gate. Full
semantics: [`knowledge/scope_gate.md`](scope_gate.md).

## 4. Still stuck

- [`AGENTS.md`](../AGENTS.md) → **Pitfalls** section — most known sharp
  edges are documented there
- Run `pytest tests/` — if failures appear, check whether they reproduce on
  a clean checkout before assuming your environment
- File a [bug report](https://github.com/Surzal-kali/daharness/issues/new?template=bug_report.yml)
  with the commit, the repro, and redacted output

## 5. A minimal end-to-end sanity run

Lab target assumed (disarm the scope gate for lab work — `scope off`):

```bash
python tool_repl.py run nmap_status --target 127.0.0.1 --options "-p 11434"
# expect: your Ollama port as an open service → discovery + dispatch +
# the full tool path works end to end
```

If that round-trips, the harness core is healthy and whatever failed next
is downstream (a tool's backend, a missing CLI, or a model endpoint).