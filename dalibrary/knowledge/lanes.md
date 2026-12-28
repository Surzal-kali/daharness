# Framework Lanes — MCP Meta-Tools & Operator REPL

Model clients (e.g., Pi) interact with `daharness` **strictly through the 5
MCP meta-tools** over `POST /mcp` — there is no kernel lane and no chat-side
terminal lane.

## MCP meta-tool lane (agent surface)

The ONLY path to targets and framework state for agents. Exposed over
streamable-HTTP MCP (`POST /mcp`, stateless JSON responses):

- `tools_search` — semantic search over the tool registry (`intent`,
  `top_k`, optional `agent_id`). Always call first to get exact `tool_id`s
  and parameter schemas.
- `tools_execute` — dispatch by exact `tool_id` (preferred) or fallback
  `intent`. Accepts top-level envelope fields `result_mode` (`"large"`
  default, `"full"` aliases to `"large"`, `"digest"`, `"page"`),
  `page_offset`, `page_limit`, `turn_key`, and `agent_id`.
- `memory_search` — text/keyword search over a vector-memory namespace
  (`namespace`, `query_text`, optional `agent_id`).
- `memory_recall` — vector similarity search (`namespace`, precomputed
  `query_embedding` float array — does **not** accept `query_text` over
  `/mcp`). Use `memory_search` or `utils.memory_tools.recall_text` via
  `tools_execute` for text queries.
- `scratch_search` — page, grep, regex-filter, or field-project a stored
  `scratch:<16-hex>` result (capped at 16 KiB per return).

Enforcement:

- **Scope gate + `disabled_tools`** fire on every dispatch (operator-armed).
- **Per-turn tool budget** (`TOOL_BUDGET_PER_TURN`, default **`12`** in
  `utils/tool_budget.py`) meters `tools_execute` and `scratch_search`.
  Default terminal allowlist (`DEFAULT_TERMINAL_ALLOWLIST`):
  `utils.memory_tools.,utils.findings.`

## REPL / CLI lane (operator surface)

`tool_repl.py` (`daharness-repl` on packaged installs) is the operator
control plane that bypasses the LLM. It exposes direct tool execution
(`run nmap --target 10.10.10.50 -Pn -p 22,445`) plus operator-only verbs
deliberately absent from MCP:

- `scope status|on|off|add-ip|add-host|rm-ip|rm-host|disable|enable|disabled`
- `engagement status|on|off|purge`
- `search`, `reindex`, `selftest`

Same scope gate, same tool registry, same stores — operator-driven only.