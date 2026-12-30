"""Sandbox & gateway integration tests for the shared QuickJS codemode runner.

Covers every host <-> QuickJS boundary invariant from ``ideas.md``:
- CPU loop / async-loop interrupts & pool health
- Per-VM memory cap OOM isolation
- Stalled promises, syntax errors, thrown JS errors, unawaited promises
- Verbatim propagation of ScopeGateError, disabled_tools, budget_exhausted
- Capability-scoped cells (pure / scratch-only / target-touching)
- // @options pragma validation & scope_mode escalation block
- MAX_CONCURRENT_CODEMODE_WORKERS queueing & cancel_cell() cleanup
- store()/load() session isolation & rollback on failure
- REST /codemode/execute + SSE Last-Event-ID replay + ownership guard
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import sys
from pathlib import Path
from unittest.mock import MagicMock

import httpx
import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from daharness.codemode import CodemodeService, parse_cell_options


def _run(coro):
    return asyncio.run(coro)


def _quickjs_unavailable_reason() -> str | None:
    """Return a skip reason if Node or quickjs-wasi is absent (mirrors supervisor.mjs)."""
    node_bin = os.getenv("CODEMODE_NODE_BIN") or "node"
    if shutil.which(node_bin) is None:
        return f"codemode runtime unavailable: Node binary '{node_bin}' not found"

    candidates: list[Path] = []
    env_qjs = (os.getenv("CODEMODE_QUICKJS_PATH") or "").strip()
    if env_qjs:
        candidates.append(Path(env_qjs).resolve())
    candidates.append(ROOT / "codemode_runner" / "node_modules" / "quickjs-wasi")
    try:
        candidates.append(
            Path.home()
            / ".pi"
            / "profiles"
            / "hacking"
            / "install"
            / "releases"
            / "1.12.0"
            / "node_modules"
            / "quickjs-wasi"
        )
    except RuntimeError:
        pass

    for pkg_dir in dict.fromkeys(candidates):
        try:
            if (pkg_dir / "dist" / "index.js").is_file() and (pkg_dir / "quickjs.wasm").is_file():
                return None
        except OSError:
            continue

    checked = ", ".join(str(p) for p in dict.fromkeys(candidates))
    return (
        "quickjs-wasi not installed in this environment "
        f"(set CODEMODE_QUICKJS_PATH or run npm install in codemode_runner; checked: {checked})"
    )


_QUICKJS_SKIP_REASON = _quickjs_unavailable_reason()
requires_quickjs = pytest.mark.skipif(
    _QUICKJS_SKIP_REASON is not None,
    reason=_QUICKJS_SKIP_REASON or "",
)


def test_parse_cell_options_and_scope_escalation_blocked():
    opts, err = parse_cell_options('// @options: {"timeout_ms": 5000, "max_output_tokens": 200}\nreturn 1;')
    assert err is None
    assert opts["timeout_ms"] == 5000
    assert opts["max_output_tokens"] == 200

    _, err_late = parse_cell_options('const x = 1;\n// @options: {"timeout_ms": 500}\nreturn x;')
    assert err_late is not None

    _, err_scope = parse_cell_options('// @options: {"scope_mode": "target-touching"}\nreturn 1;')
    assert err_scope is not None
    assert "scope_mode" in err_scope

    opts_clamped, err_clamp = parse_cell_options('// @options: {"timeout_ms": 99999999}\nreturn 1;')
    assert err_clamp is None
    assert opts_clamped["timeout_ms"] <= 300_000


@requires_quickjs
def test_basic_execution_output_and_console():
    async def _go():
        async def dispatch(*_args, **_kwargs):
            return {"ok": True}, False

        svc = CodemodeService(dispatch, max_workers=4)
        try:
            res = await svc.execute(
                'text("hello"); console.log("dbg", 42); return { answer: 6 * 7 };',
                agent_id="test-agent",
                chat_id="chat-1",
                scope_mode="pure",
            )
            assert res["status"] == "ok", res
            assert res["outputs"] == ["hello"]
            assert res["console"] == [{"level": "log", "text": "dbg 42"}]
            assert res["value"] == {"answer": 42}
            assert res["tool_calls"] == 0
        finally:
            await svc.shutdown()

    _run(_go())


@requires_quickjs
def test_tight_cpu_loop_and_async_loop_interrupt_keep_pool_healthy():
    async def _go():
        async def dispatch(*_args, **_kwargs):
            return {}, False

        svc = CodemodeService(dispatch, max_workers=2)
        try:
            # 1. Tight sync CPU loop interrupted by timeout_ms.
            res_cpu = await svc.execute(
                '// @options: {"timeout_ms": 250}\nwhile (true) {}',
                agent_id="test-agent",
                scope_mode="pure",
            )
            assert res_cpu["status"] == "error"
            assert res_cpu["error"]["interrupted"] is True

            # 2. Tight async microtask loop interrupted cleanly.
            res_async = await svc.execute(
                '// @options: {"timeout_ms": 250}\nwhile (true) { await null; }',
                agent_id="test-agent",
                scope_mode="pure",
            )
            assert res_async["status"] == "error"
            assert res_async["error"]["interrupted"] is True

            # 3. Pool remains healthy immediately after both interrupts.
            res_ok = await svc.execute("return 99;", agent_id="test-agent", scope_mode="pure")
            assert res_ok["status"] == "ok"
            assert res_ok["value"] == 99
        finally:
            await svc.shutdown()

    _run(_go())


@requires_quickjs
def test_oom_in_cell_a_does_not_corrupt_cell_b():
    async def _go():
        async def dispatch(*_args, **_kwargs):
            return {}, False

        svc = CodemodeService(dispatch, max_workers=2)
        try:
            res_oom = await svc.execute(
                '// @options: {"memory_limit_mb": 4, "timeout_ms": 2000}\n'
                'const a = []; for (let i = 0; i < 1e6; i++) a.push("x".repeat(1024)); return a.length;',
                agent_id="test-agent",
                scope_mode="pure",
            )
            assert res_oom["status"] == "error"

            res_ok = await svc.execute(
                'return { ok: true, sum: 2 + 2 };',
                agent_id="test-agent",
                scope_mode="pure",
            )
            assert res_ok["status"] == "ok", res_ok
            assert res_ok["value"] == {"ok": True, "sum": 4}
        finally:
            await svc.shutdown()

    _run(_go())


@requires_quickjs
def test_stalled_promise_syntax_error_and_thrown_error_surface_cleanly():
    async def _go():
        async def dispatch(*_args, **_kwargs):
            return {}, False

        svc = CodemodeService(dispatch, max_workers=2)
        try:
            res_stall = await svc.execute(
                'await new Promise(() => {});',
                agent_id="test-agent",
                scope_mode="pure",
                timeout_ms=2000,
            )
            assert res_stall["status"] == "error"
            assert "stalled" in res_stall["error"]["message"].lower()

            res_syntax = await svc.execute(
                'return (;',
                agent_id="test-agent",
                scope_mode="pure",
            )
            assert res_syntax["status"] == "error"

            res_throw = await svc.execute(
                'throw new RangeError("boom");',
                agent_id="test-agent",
                scope_mode="pure",
            )
            assert res_throw["status"] == "error"
            assert res_throw["error"]["name"] == "RangeError"
            assert "boom" in res_throw["error"]["message"]
        finally:
            await svc.shutdown()

    _run(_go())


@requires_quickjs
def test_verbatim_error_propagation_scope_disabled_budget():
    async def _go():
        async def dispatch(name, args, **_kwargs):
            tid = args.get("tool_id")
            if tid == "scope.blocked":
                return {
                    "tool_id": tid,
                    "result": {
                        "error_type": "ScopeGateError",
                        "error": "Target example.org out of scope",
                    },
                }, False
            if tid == "tool.disabled":
                return {
                    "tool_id": tid,
                    "result": {
                        "disabled": True,
                        "matched_prefix": "msf.",
                        "remediation": "Operator may run /scope enable msf.",
                        "error": "Tool prefix disabled",
                    },
                }, False
            if tid == "tool.budget":
                return {
                    "status": "budget_exhausted",
                    "scope": "inner_cell",
                    "call_class": "target",
                    "used": 12,
                    "limit": 12,
                    "remaining": 0,
                    "directive": "Stop calling target tools.",
                    "tool_id": tid,
                }, False
            return {"tool_id": tid, "result": {"echo": args}}, False

        svc = CodemodeService(dispatch, max_workers=2)
        try:
            code = """
            const out = {};
            for (const tid of ["scope.blocked", "tool.disabled", "tool.budget", "tool.ok"]) {
              try {
                out[tid] = { ok: true, data: await tools.tools_execute({ tool_id: tid }) };
              } catch (e) {
                out[tid] = {
                  ok: false,
                  name: e.name,
                  message: e.message,
                  error_type: e.error_type,
                  status: e.status,
                  disabled: e.disabled,
                  matched_prefix: e.matched_prefix,
                  remediation: e.remediation,
                  scope: e.scope,
                  directive: e.directive,
                };
              }
            }
            return out;
            """
            res = await svc.execute(
                code,
                agent_id="test-agent",
                chat_id="chat-err",
                scope_mode="target-touching",
            )
            assert res["status"] == "ok", res
            out = res["value"]
            assert out["scope.blocked"]["ok"] is False
            assert out["scope.blocked"]["error_type"] == "ScopeGateError"
            assert "out of scope" in out["scope.blocked"]["message"]

            assert out["tool.disabled"]["ok"] is False
            assert out["tool.disabled"]["disabled"] is True
            assert out["tool.disabled"]["matched_prefix"] == "msf."
            assert "remediation" in out["tool.disabled"]

            assert out["tool.budget"]["ok"] is False
            assert out["tool.budget"]["status"] == "budget_exhausted"
            assert out["tool.budget"]["scope"] == "inner_cell"
            assert "Stop calling" in out["tool.budget"]["directive"]

            assert out["tool.ok"]["ok"] is True
            assert out["tool.ok"]["data"]["result"]["echo"] == {"tool_id": "tool.ok"}
        finally:
            await svc.shutdown()

    _run(_go())


@requires_quickjs
def test_capability_scoping_pure_and_scratch_only():
    async def _go():
        called = []

        async def dispatch(name, args, **_kwargs):
            called.append(name)
            return {"hits": []}, False

        svc = CodemodeService(dispatch, max_workers=2)
        try:
            res_pure = await svc.execute(
                'return { names: ALL_TOOLS.map(t => t.name), hasExec: typeof tools.tools_execute };',
                agent_id="test-agent",
                scope_mode="pure",
            )
            assert res_pure["status"] == "ok"
            assert res_pure["value"] == {"names": [], "hasExec": "undefined"}

            res_scratch = await svc.execute(
                'await tools.scratch_search({ scratch_ref: "scratch:0123456789abcdef" });'
                'await tools.search({ intent: "health" });'
                'return {'
                '  names: ALL_TOOLS.map(t => t.name),'
                '  hasExec: typeof tools.tools_execute,'
                '  hasExecAlias: typeof tools.execute,'
                '  hasRememberAlias: typeof tools.remember,'
                '  hasScratchAlias: typeof tools.scratch,'
                '};',
                agent_id="test-agent",
                scope_mode="scratch-only",
            )
            assert res_scratch["status"] == "ok"
            assert "tools_execute" not in res_scratch["value"]["names"]
            assert "memory_remember" not in res_scratch["value"]["names"]
            assert res_scratch["value"]["hasExec"] == "undefined"
            assert res_scratch["value"]["hasExecAlias"] == "undefined"
            assert res_scratch["value"]["hasRememberAlias"] == "undefined"
            assert res_scratch["value"]["hasScratchAlias"] == "function"
            assert called == ["scratch_search", "tools_search"]
        finally:
            await svc.shutdown()

    _run(_go())


@requires_quickjs
def test_store_load_isolation_and_rollback_on_failure():
    async def _go():
        async def dispatch(*_args, **_kwargs):
            return {}, False

        svc = CodemodeService(dispatch, max_workers=2)
        try:
            # Persists within (agent_id, chat_id).
            r1 = await svc.execute(
                'store("cursor", 42); return load("cursor");',
                agent_id="agent-a",
                chat_id="branch-1",
                scope_mode="pure",
            )
            assert r1["status"] == "ok" and r1["value"] == 42

            r2 = await svc.execute(
                'return load("cursor");',
                agent_id="agent-a",
                chat_id="branch-1",
                scope_mode="pure",
            )
            assert r2["status"] == "ok" and r2["value"] == 42

            # Failed cell does NOT commit writes.
            r_fail = await svc.execute(
                'store("cursor", 999); throw new Error("abort");',
                agent_id="agent-a",
                chat_id="branch-1",
                scope_mode="pure",
            )
            assert r_fail["status"] == "error"

            r_after = await svc.execute(
                'return load("cursor");',
                agent_id="agent-a",
                chat_id="branch-1",
                scope_mode="pure",
            )
            assert r_after["status"] == "ok" and r_after["value"] == 42

            # Does NOT leak across agent_ids.
            r_other_agent = await svc.execute(
                'return load("cursor") ?? "missing";',
                agent_id="agent-b",
                chat_id="branch-1",
                scope_mode="pure",
            )
            assert r_other_agent["value"] == "missing"

            # Without chat_id, does NOT leak across turn_keys.
            await svc.execute(
                'store("tk_val", "secret"); return true;',
                agent_id="agent-a",
                turn_key="turn-1",
                scope_mode="pure",
            )
            r_turn2 = await svc.execute(
                'return load("tk_val") ?? "missing";',
                agent_id="agent-a",
                turn_key="turn-2",
                scope_mode="pure",
            )
            assert r_turn2["value"] == "missing"
        finally:
            await svc.shutdown()

    _run(_go())


@requires_quickjs
def test_worker_queueing_and_cancel_in_flight_dispatch():
    async def _go():
        started = asyncio.Event()
        cancelled_dispatch = asyncio.Event()

        async def dispatch(_name, _args, **_kwargs):
            started.set()
            try:
                await asyncio.sleep(10)
            except asyncio.CancelledError:
                cancelled_dispatch.set()
                raise
            return {"ok": True}, False

        svc = CodemodeService(dispatch, max_workers=1)
        try:
            t1 = asyncio.create_task(
                svc.execute(
                    'return await tools.tools_execute({ tool_id: "slow" });',
                    agent_id="agent-a",
                    cell_id="cell-slow",
                    scope_mode="target-touching",
                )
            )
            await asyncio.wait_for(started.wait(), timeout=5.0)

            # Queue a second cell behind max_workers=1.
            t2 = asyncio.create_task(
                svc.execute(
                    'return "queued-ok";',
                    agent_id="agent-a",
                    cell_id="cell-queued",
                    scope_mode="pure",
                )
            )
            await asyncio.sleep(0.05)
            assert svc.stats()["queued_cells"] == 1

            ok_cancel = await svc.cancel_cell("cell-slow", "operator stop")
            assert ok_cancel is True
            r1 = await asyncio.wait_for(t1, timeout=5.0)
            assert r1["status"] == "error"
            assert r1["error"]["interrupted"] is True
            await asyncio.wait_for(cancelled_dispatch.wait(), timeout=2.0)

            # Queued cell immediately runs and succeeds.
            r2 = await asyncio.wait_for(t2, timeout=5.0)
            assert r2["status"] == "ok"
            assert r2["value"] == "queued-ok"
        finally:
            await svc.shutdown()

    _run(_go())


@requires_quickjs
def test_gateway_codemode_routes_and_sse_replay(monkeypatch):
    import api_gateway as ag

    monkeypatch.delenv("GATEWAY_API_KEY", raising=False)
    gw = ag.APIGateway(tool_registry=MagicMock(), memory_service=MagicMock())

    async def fake_dispatch(name, arguments, *, agent_id, turn_key=None, chat_id=None, cell_id=None):
        return {
            "tool": name,
            "args": arguments,
            "agent_id": agent_id,
            "turn_key": turn_key,
            "chat_id": chat_id,
            "cell_id": cell_id,
        }, False

    gw.codemode._dispatch_fn = fake_dispatch

    async def _go():
        try:
            transport = httpx.ASGITransport(app=gw.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                r = await client.post(
                    "/codemode/execute",
                    headers={
                        "X-Daharness-Agent-Id": "test-agent",
                        "X-Daharness-Turn-Key": "tk-header",
                        "X-Daharness-Chat-Id": "ch-header",
                        "X-Daharness-Cell-Id": "cell-hdr-1",
                    },
                    json={
                        "code": (
                            'text("step1"); '
                            'const res = await tools.tools_search({ intent: "nmap" }); '
                            'return res;'
                        ),
                        "turn_key": "spoofed-body",
                        "scope_mode": "scratch-only",
                    },
                )
                assert r.status_code == 200, r.text
                body = r.json()
                assert body["status"] == "ok", body
                assert body["cell_id"] == "cell-hdr-1"
                # Trusted headers override body fields.
                assert body["value"]["turn_key"] == "tk-header"
                assert body["value"]["chat_id"] == "ch-header"
                assert body["value"]["cell_id"] == "cell-hdr-1"
                assert body["value"]["agent_id"] == "test-agent"

                # SSE replay from start.
                ev_all = await client.get(
                    "/codemode/cells/cell-hdr-1/events",
                    headers={"X-Daharness-Agent-Id": "test-agent"},
                )
                assert ev_all.status_code == 200
                data_lines = [
                    json.loads(line[5:].strip())
                    for line in ev_all.text.splitlines()
                    if line.startswith("data:")
                ]
                types = [e["type"] for e in data_lines]
                assert "output" in types and "tool_call" in types and "tool_result" in types and types[-1] == "done"

                # SSE replay resumes cleanly after Last-Event-ID.
                ev_tail = await client.get(
                    "/codemode/cells/cell-hdr-1/events",
                    headers={"X-Daharness-Agent-Id": "test-agent", "Last-Event-ID": "2"},
                )
                tail_events = [
                    json.loads(line[5:].strip())
                    for line in ev_tail.text.splitlines()
                    if line.startswith("data:")
                ]
                assert all(e["id"] > 2 for e in tail_events)

                # Foreign agent cannot read another agent's cell events.
                ev_foreign = await client.get(
                    "/codemode/cells/cell-hdr-1/events",
                    headers={"X-Daharness-Agent-Id": "other-agent"},
                )
                assert ev_foreign.status_code == 404

                st = await client.get("/codemode/stats")
                assert st.status_code == 200
                assert st.json()["max_workers"] >= 1

                # Browser-proxied requests (X-Daweb-Proxy: 1) require site session auth.
                proxied = await client.get(
                    "/codemode/stats",
                    headers={"X-Daweb-Proxy": "1"},
                )
                assert proxied.status_code in (401, 503)
        finally:
            await gw.codemode.shutdown()

    _run(_go())
