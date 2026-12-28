# Framework Knowledge Directory

Version-controlled operational guides for `daharness` and its MCP meta-tool
surface (`tools_search`, `tools_execute`, `memory_search`, `memory_recall`,
`scratch_search`). Designed to be indexed locally by `dahelp` (or read
directly by operators and MCP clients such as Pi).

## Purpose

These docs capture durable framework contracts, store schemas, safety
boundaries, and runbooks — not live target data or engagement state. Keep
client prompts lean and retrieve detailed sections on demand through
`dahelp` (or direct file reads).

## File conventions

- One topic per file, sectioned by descriptive `##` headings so heading-based
  chunkers (like `dahelp`) return precise sections.
- Keep headings concrete: `## ids.db schema` retrieves better than `## DB`.
- Cross-reference source docs by name (`AGENTS.md`, per-lane `README.md`
  files, `packaging/man/` man pages) when deeper implementation detail lives
  elsewhere.
- No engagement data, credentials, or target specifics — framework-ops
  knowledge only.

## Syncing

Re-run `dahelp.py index` after editing docs here so the local FTS5 index
stays current. Treat `daharness/knowledge/` as authoritative (`runbook` kind)
over external third-party reference repos.