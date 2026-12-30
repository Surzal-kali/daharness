---
name: daharness-testing
description: >-
  Runs and writes hermetic pytest tests for daharness without sandbox proxy,
  .env auth, cache permission, or agent-id minting pitfalls. Use when writing,
  debugging, or running tests against api_gateway.py, /mcp, ToolBudget,
  ScratchStore, or any FastAPI/async harness module.
---

# Daharness Testing

Repo-specific patterns for reliable, hermetic pytest runs (including inside
restricted sandboxes).

## Running Pytest

`pyproject.toml` sets `cache_dir = "run/pytest-cache"`, which can fail with
permission warnings in sandboxed or read-only runs. Always override it:

```bash
pytest -o cache_dir=/tmp/pytest_cache tests/<target>.py
```

`addopts` enables `--strict-markers --strict-config -W error::pytest.PytestUnknownMarkWarning`,
so do not use unregistered `@pytest.mark.*` decorators.

## FastAPI & `/mcp` Tests — Use `httpx.ASGITransport`

Avoid binding `uvicorn` on `127.0.0.1` + `httpx.Client()` — sandbox HTTP
proxies can reject loopback TCP with `400 Direct IP access is not allowed`.

Drive the ASGI app in-process instead (see `tests/test_mcp_budget_boundary.py`
and `tests/test_gateway_mcp_failsoft.py`):

```python
transport = httpx.ASGITransport(app=gw.app)
async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
    resp = await client.post("/mcp", json=..., headers=...)
```

## Avoid `.env` Auth 401s on `api_gateway` Import

`api_gateway.py` calls `load_dotenv(..., override=True)` at import time
(line 18), injecting `GATEWAY_API_KEY` from `.env` if present. In tests that do
not explicitly test API-key auth, clear it in your fixture or test:

```python
monkeypatch.delenv("GATEWAY_API_KEY", raising=False)
```

## `resolve_agent_id()` Minimum Length Rule

`utils/agent_identity.py:normalize_agent_id()` enforces:

- Charset: `[a-z0-9_.:-]{3,64}` (lowercased and stripped)
- Exact `"0"` opts into the shared session (`"shared"`)
- Any shorter string (e.g., `"ag"`), bad charset, or foreign `anon-` id
  **silently mints** a fresh `anon-<hex>` instead of staying declared.

Use test IDs that are at least 3 valid chars (e.g., `"test-agent"`, `"agent-a"`)
so assertions against `ToolBudget`, `ScratchStore`, or `JobStore` do not chase
phantom key mismatches.

## Quick Verification

1. Run the targeted test file(s) with `-o cache_dir=/tmp/pytest_cache`.
2. If you touched `api_gateway.py`, verify no test relies on a live loopback
   port or ambient `.env` key.
