---
name: todo-sweep
description: >-
  Sweeps the repository for `BUG`, `HACK`, `TODO`, and `HALP` comment markers
  in code and docs. Fixes `BUG`/`HACK`/`TODO` clusters on request, and runs a
  read-only Q&A pool for `HALP` markers to explain confusing logic or docs
  without silently editing files. Use when the user asks to sweep, triage,
  answer, or clear TODO/BUG/HACK/HALP comments.
---

# Comment Sweep (`BUG` / `HACK` / `TODO` / `HALP`)

Handles both actionable markers and pooled codebase questions in one place:

| Marker | Intent | Default Mode |
|---|---|---|
| `BUG` | Broken or incorrect behavior | Action (highest priority) |
| `HACK` | Fragile workaround or temporary shortcut | Action (second priority) |
| `TODO` | Planned follow-up or stub | Action (third priority) |
| `HALP` | Question about confusing code or docs | **Read-only Q&A pool** |

## 1. Search the Repo

Exclude vendored/generated/changelog files so results stay real:

```bash
git grep -nE '(#|//|/\*|<!--)\s*(\[[ xX]?\]\s*)?(BUG|HACK|TODO)\b(\s*\[[ xX]?\])?\s*:' \
  -- ':!scripts/pyright_typeshed_builtins.pyi' ':!debian/changelog' ':!todos.txt' ':!.agents/*'

git grep -nE '(#|//|/\*|<!--)\s*(\[[ xX]?\]\s*)?HALP\b' \
  -- ':!scripts/pyright_typeshed_builtins.pyi' ':!debian/changelog' ':!todos.txt' ':!.agents/*'
```

If the user asked for a specific tag (e.g., "answer my HALP notes" or "sweep
BUGs"), run only the matching query.

## 2A. Question Pool Workflow (`HALP`)

Strictly **read-only** unless the user asks for edits after reading the answers.

1. **Collect & group** all `HALP` markers by file or topic (code and docs).
2. **Investigate properly** before answering:
   - Read the surrounding function/section, direct callers, and any relevant
     subsystem `AGENTS.md` / `README.md`.
   - If many files are involved, delegate broad lookups to the read-only
     `research` subagent and synthesize only the distilled answers.
3. **Write a crisp Q&A digest**:
   - Quote the exact `HALP` marker with a clickable `file:line` link.
   - Answer in plain English with zero fluff — trace concrete inputs/state when
     control flow is non-obvious, and say clearly if the code actually looks
     buggy or misleading (no defending bad code).
   - Keep each answer self-contained so the user can skim a whole batch at once.
4. **Ask what to do with each marker** — never delete `HALP` comments on your
   own. Offer per-item options:
   - Remove the `HALP` marker (question answered)
   - Replace with a short clarifying comment or doc note
   - Convert into a `BUG`, `HACK`, or `TODO` marker (or fix immediately)

## 2B. Action Sweep Workflow (`BUG` / `HACK` / `TODO`)

1. **Group by file/module cluster**, ordered `BUG` -> `HACK` -> `TODO`, with
   line numbers and a one-line summary per marker.
2. **Confirm scope**: if the user did not already name a cluster or marker,
   ask which cluster to tackle first.
3. **Read the relevant subsystem `AGENTS.md`** before editing (e.g.,
   `utils/AGENTS.md` before `utils/tool_budget.py`).
4. **Implement cleanly**:
   - Fix `BUG`s with a regression test where practical.
   - For `HACK`s, replace with the clean fix or document why the workaround
     must stay.
   - For `TODO`s, finish the stub cleanly without spilling into unrelated
     clusters; note cross-cluster dependencies.
   - Remove each resolved marker when done.
5. **Verify**:
   - Run targeted tests using `daharness-testing` conventions
     (`pytest -o cache_dir=/tmp/pytest_cache ...`).
   - Re-run the marker grep on touched files to confirm resolved markers are
     gone.
6. **Review gate**: invoke `code-review-and-quality` on the diff for
   non-trivial changes.
