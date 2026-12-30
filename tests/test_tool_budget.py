"""Tests for ToolBudget eviction, cell split, call classes, concurrency, and envelopes."""

from __future__ import annotations

import asyncio
import json
import time

import httpx

import api_gateway as gw
from utils.tool_budget import (
    BUDGET_EXHAUSTED,
    BUDGET_LAST,
    BUDGET_OK,
    BUDGET_TERMINAL_LANE,
    CALL_CLASS_META,
    CALL_CLASS_PURE,
    CALL_CLASS_TARGET,
    ToolBudget,
)


def test_keyed_turn_ttl_eviction():
    budget = ToolBudget(limit=3, idle_reset_min=0.001, keyed_ttl_sec=0.05)
    assert budget.pre_dispatch("agent-a", "turn-1", "mod.scan")[0] == BUDGET_OK
    assert budget.pre_dispatch("agent-a", "turn-1", "mod.scan")[0] == BUDGET_OK
    assert "agent-a|turn-1" in budget._counts
    assert "agent-a|turn-1" in budget._keyed_keys

    time.sleep(0.08)
    decision, meta = budget.pre_dispatch("agent-a", "turn-2", "mod.scan")
    assert decision == BUDGET_OK
    assert meta["used"] == 1
    assert "agent-a|turn-1" not in budget._counts
    assert "agent-a|turn-1" not in budget._last_ts
    assert "agent-a|turn-1" not in budget._keyed_keys


def test_unkeyed_rolling_reset_with_pipe_in_agent_id():
    budget = ToolBudget(limit=2, idle_reset_min=0.0005, keyed_ttl_sec=60.0)  # 0.03s idle reset
    assert budget.pre_dispatch("weird|agent", None, "mod.scan")[0] == BUDGET_OK
    assert "weird|agent" not in budget._keyed_keys

    time.sleep(0.06)
    decision, meta = budget.pre_dispatch("weird|agent", None, "mod.scan")
    assert decision == BUDGET_OK
    assert meta["used"] == 1


def test_max_entries_evicts_oldest():
    budget = ToolBudget(limit=5, max_entries=3, keyed_ttl_sec=60.0)
    budget.pre_dispatch("a", "t1", "mod.scan")
    time.sleep(0.01)
    budget.pre_dispatch("a", "t2", "mod.scan")
    time.sleep(0.01)
    budget.pre_dispatch("a", "t3", "mod.scan")
    time.sleep(0.01)
    budget.pre_dispatch("a", "t4", "mod.scan")

    assert len(budget._counts) == 3
    assert "a|t1" not in budget._counts
    assert "a|t4" in budget._counts


def test_check_is_non_mutating_and_matches_pre_dispatch():
    budget = ToolBudget(limit=2)
    assert budget.check("a", "t1", "mod.scan", cell_id="cell-1") == (
        BUDGET_OK,
        {
            "status": BUDGET_OK,
            "enabled": True,
            "scope": "inner_cell",
            "call_class": CALL_CLASS_TARGET,
            "cell_id": "cell-1",
            "used": 1,
            "limit": 2,
            "remaining": 1,
        },
    )
    assert budget._counts == {}
    assert budget._cell_counts == {}

    assert budget.pre_dispatch("a", "t1", "mod.scan", cell_id="cell-1")[0] == BUDGET_OK
    assert budget.check("a", "t1", "mod.scan", cell_id="cell-1")[0] == BUDGET_LAST
    assert budget._cell_counts["a|t1#cell:cell-1"] == 1
    assert budget._counts == {}

    # Direct (non-codemode) bucket stays independent.
    assert budget.pre_dispatch("a", "t1", "mod.scan")[0] == BUDGET_OK
    assert budget.check("a", "t1", "mod.scan")[0] == BUDGET_LAST
    assert budget._counts["a|t1"] == 1

    assert budget.pre_dispatch("a", "t1", "mod.scan")[0] == BUDGET_LAST
    assert budget.check("a", "t1", "mod.scan")[0] == BUDGET_EXHAUSTED
    assert budget.check("a", "t1", "utils.findings.report_finding")[0] == BUDGET_TERMINAL_LANE


def test_cell_turn_limit_and_inner_cell_limit_split():
    budget = ToolBudget(limit=1, cell_limit=2, inner_cell_limit=2)

    # Cell 1 gets 2 inner-cell calls independently of flat turn limit=1.
    d1, m1 = budget.pre_dispatch("agent-a", "t1", "mod.scan", cell_id="c1")
    d2, m2 = budget.pre_dispatch("agent-a", "t1", "mod.scan", cell_id="c1")
    d3, m3 = budget.pre_dispatch("agent-a", "t1", "mod.scan", cell_id="c1")
    assert (d1, m1["scope"]) == (BUDGET_OK, "inner_cell")
    assert (d2, m2["scope"]) == (BUDGET_LAST, "inner_cell")
    assert (d3, m3["status"], m3["scope"]) == (BUDGET_EXHAUSTED, BUDGET_EXHAUSTED, "inner_cell")

    # Cell 2 starts with a fresh inner-cell budget.
    d4, _ = budget.pre_dispatch("agent-a", "t1", "mod.scan", cell_id="c2")
    assert d4 == BUDGET_OK

    # Cell 3 exceeds cell_limit=2 for this turn.
    d5, m5 = budget.pre_dispatch("agent-a", "t1", "mod.scan", cell_id="c3")
    assert d5 == BUDGET_EXHAUSTED
    assert m5["scope"] == "cell_turn"
    assert m5["used"] == 2
    assert m5["limit"] == 2

    # Terminal-lane pure tools remain callable even past cell_limit.
    d6, _ = budget.pre_dispatch("agent-a", "t1", "utils.findings.report_finding", cell_id="c3")
    assert d6 == BUDGET_OK


def test_call_class_bucketing_and_meta_limit():
    budget = ToolBudget(limit=1, meta_limit=2)
    assert budget.classify_tool("utils.findings.report_finding") == CALL_CLASS_PURE
    assert budget.classify_tool("utils.memory_tools.remember") == CALL_CLASS_PURE
    assert budget.classify_tool("tools_search") == CALL_CLASS_META
    assert budget.classify_tool("scratch_search") == CALL_CLASS_META
    assert budget.classify_tool("mod.scan") == CALL_CLASS_TARGET
    assert budget.consumes_budget("scratch_search") is False
    assert budget.consumes_budget("utils.findings.report_finding") is False
    assert budget.consumes_budget("mod.scan") is True

    # Meta reads do not consume target-touching slots.
    assert budget.pre_dispatch("agent-a", "t1", "tools_search")[0] == BUDGET_OK
    assert budget._counts == {}
    assert budget.pre_dispatch("agent-a", "t1", "scratch_search")[0] == BUDGET_LAST
    d_meta, m_meta = budget.pre_dispatch("agent-a", "t1", "memory_search")
    assert d_meta == BUDGET_EXHAUSTED
    assert m_meta["scope"] == "meta"
    assert m_meta["call_class"] == CALL_CLASS_META
    assert budget.refund("agent-a", "t1", "scratch_search") is True
    assert budget.pre_dispatch("agent-a", "t1", "memory_search")[0] == BUDGET_LAST

    # Target slot is still fresh.
    assert budget.pre_dispatch("agent-a", "t1", "mod.scan")[0] == BUDGET_LAST


def test_refund_releases_slot_and_drops_at_zero():
    budget = ToolBudget(limit=2)
    assert budget.refund("a", "t1", "mod.scan", cell_id="cell-1") is False

    budget.pre_dispatch("a", "t1", "mod.scan")
    budget.pre_dispatch("a", "t1", "mod.scan")
    assert budget._counts["a|t1"] == 2

    assert budget.refund("a", "t1", "mod.scan") is True
    assert budget._counts["a|t1"] == 1
    assert budget.refund("a", "t1", "mod.scan") is True
    assert "a|t1" not in budget._counts
    assert "a|t1" not in budget._last_ts
    assert "a|t1" not in budget._keyed_keys
    assert budget.refund("a", "t1", "mod.scan") is False

    # Pure tools never refund.
    assert budget.refund("a", "t1", "utils.findings.report_finding") is False


def test_refund_noop_when_disabled():
    budget = ToolBudget(limit=0)
    assert budget.check("a", "t1", "mod.scan")[0] == BUDGET_OK
    assert budget.refund("a", "t1", "mod.scan") is False


def test_scratch_read_caps_only_non_codemode():
    budget = ToolBudget(limit=1, scratch_max_calls=2, scratch_max_bytes=100)

    assert budget.check_scratch_read("agent-a", "t1")[0] == BUDGET_OK
    budget.record_scratch_read("agent-a", "t1", 40)
    assert budget.check_scratch_read("agent-a", "t1")[0] == BUDGET_OK
    budget.record_scratch_read("agent-a", "t1", 60)
    d, meta = budget.check_scratch_read("agent-a", "t1")
    assert d == BUDGET_EXHAUSTED
    assert meta["scope"] == "scratch_read"

    # Codemode cells bypass non-codemode scratch caps.
    assert budget.check_scratch_read("agent-a", "t1", cell_id="c1")[0] == BUDGET_OK
    budget.record_scratch_read("agent-a", "t1", 9999, cell_id="c1")
    assert budget.check_scratch_read("agent-a", "t1", cell_id="c1")[0] == BUDGET_OK

    # Call cap check on fresh turn.
    budget.record_scratch_read("agent-a", "t2", 10)
    budget.record_scratch_read("agent-a", "t2", 10)
    d2, meta2 = budget.check_scratch_read("agent-a", "t2")
    assert d2 == BUDGET_EXHAUSTED
    assert meta2["limit"] == 2


def test_outbound_concurrency_semaphores():
    budget = ToolBudget(max_outbound_global=3, max_outbound_per_cell=2)

    async def _run():
        active_global = 0
        peak_global = 0
        active_per_cell: dict[str, int] = {}
        peak_per_cell: dict[str, int] = {}

        async def worker(cell_id: str):
            nonlocal active_global, peak_global
            async with budget.acquire_outbound("agent-a", "t1", cell_id=cell_id):
                active_global += 1
                active_per_cell[cell_id] = active_per_cell.get(cell_id, 0) + 1
                peak_global = max(peak_global, active_global)
                peak_per_cell[cell_id] = max(peak_per_cell.get(cell_id, 0), active_per_cell[cell_id])
                await asyncio.sleep(0.03)
                active_global -= 1
                active_per_cell[cell_id] -= 1

        await asyncio.gather(*(worker("c1") for _ in range(4)), *(worker("c2") for _ in range(4)))
        assert peak_per_cell["c1"] <= 2
        assert peak_per_cell["c2"] <= 2
        assert peak_global <= 3

    asyncio.run(_run())


def test_gateway_refunds_preflight_and_disabled_but_not_runtime_failure():
    responses = [
        {"status": "Rejected", "phase": "preflight", "error": "missing required"},
        {"status": "Failed", "disabled": True, "matched_prefix": "mod.", "error": "disabled"},
        {"status": "Failed", "error": "connection refused"},
    ]

    class _StubReg:
        async def find_tool_by_id(self, tool_id):
            return type(
                "M",
                (),
                {
                    "module_id": "mod.probe",
                    "module_path": "mod.probe",
                    "name": "mod.probe",
                    "external_sanitized_description": "probe",
                    "parameters": {"type": "object", "properties": {"target": {"type": "string"}}},
                },
            )()

        async def execute_tool(self, manifest, arguments, *, session_id="0",
                               agent_identity=None, journal_lane=None):
            return responses.pop(0)

    g = gw.APIGateway(_StubReg(), None)
    g.tool_budget = ToolBudget(limit=1)

    async def _run():
        # 1. Preflight reject -> refunded (used stays 0).
        await g.in_process_dispatch(
            gw.TOOL_EXECUTE, {"tool_id": "mod.probe", "arguments": {}},
            agent_id="test-agent", turn_key="tk", cell_id="c1",
        )
        assert g.tool_budget._cell_counts.get("test-agent|tk#cell:c1", 0) == 0

        # 2. Disabled reject -> refunded (used stays 0).
        await g.in_process_dispatch(
            gw.TOOL_EXECUTE, {"tool_id": "mod.probe", "arguments": {"target": "x"}},
            agent_id="test-agent", turn_key="tk", cell_id="c1",
        )
        assert g.tool_budget._cell_counts.get("test-agent|tk#cell:c1", 0) == 0

        # 3. Runtime failure (actually dispatched) -> NOT refunded (used becomes 1).
        await g.in_process_dispatch(
            gw.TOOL_EXECUTE, {"tool_id": "mod.probe", "arguments": {"target": "x"}},
            agent_id="test-agent", turn_key="tk", cell_id="c1",
        )
        assert g.tool_budget._cell_counts.get("test-agent|tk#cell:c1", 0) == 1

        # 4. Next call in same cell is now refused with unified top-level budget_exhausted.
        payload, is_err = await g.in_process_dispatch(
            gw.TOOL_EXECUTE, {"tool_id": "mod.probe", "arguments": {"target": "x"}},
            agent_id="test-agent", turn_key="tk", cell_id="c1",
        )
        assert is_err is False
        assert payload["status"] == BUDGET_EXHAUSTED
        assert payload["scope"] == "inner_cell"
        assert payload["tool_id"] == "mod.probe"

    asyncio.run(_run())


def test_rest_headers_and_unified_budget_exhausted_envelope(tmp_path, monkeypatch):
    monkeypatch.delenv("GATEWAY_API_KEY", raising=False)
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setenv("WORKSPACE_ROOT", str(ws))

    from utils.scratch_store import ScratchStore
    import utils.scratch_store as scratch_mod

    store = ScratchStore(
        db_path=str(ws / "scratch.db"),
        data_dir=str(ws / "scratch-data"),
    )
    monkeypatch.setattr(scratch_mod, "get_store", lambda: store)
    ref = store.store({"msg": "hello"}, agent_id="rest-agent", tool_id="mod.probe")["scratch_ref"]

    class _StubReg:
        async def find_tool_by_id(self, tool_id):
            return type(
                "M",
                (),
                {
                    "module_id": "mod.probe",
                    "module_path": "mod.probe",
                    "name": "mod.probe",
                    "external_sanitized_description": "probe",
                    "parameters": {"type": "object", "properties": {"target": {"type": "string"}}},
                },
            )()

        async def execute_tool(self, manifest, arguments, *, session_id="0",
                               agent_identity=None, journal_lane=None):
            return {"status": "Success", "target": arguments.get("target")}

    g = gw.APIGateway(_StubReg(), None)
    g.tool_budget = ToolBudget(limit=1, cell_limit=1, inner_cell_limit=1, scratch_max_calls=1)

    async def _run():
        transport = httpx.ASGITransport(app=g.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # First call in header-pinned cell-1 succeeds (overrides body cell_id="body-cell").
            r1 = await client.post(
                "/tools/execute",
                headers={"X-Daharness-Turn-Key": "hdr-turn", "X-Daharness-Cell-Id": "hdr-cell-1"},
                json={"tool_id": "mod.probe", "arguments": {"target": "a"}, "agent_id": "rest-agent", "cell_id": "body-cell"},
            )
            assert r1.status_code == 200
            assert r1.json()["result"]["tool_budget"]["scope"] == "inner_cell"

            # Second call in hdr-cell-1 returns unified top-level budget_exhausted.
            r2 = await client.post(
                "/tools/execute",
                headers={"X-Daharness-Turn-Key": "hdr-turn", "X-Daharness-Cell-Id": "hdr-cell-1"},
                json={"tool_id": "mod.probe", "arguments": {"target": "b"}, "agent_id": "rest-agent"},
            )
            assert r2.status_code == 200
            body2 = r2.json()
            assert body2["status"] == BUDGET_EXHAUSTED
            assert body2["scope"] == "inner_cell"
            assert body2["tool_id"] == "mod.probe"

            # Second distinct cell hits cell_limit=1.
            r3 = await client.post(
                "/tools/execute",
                headers={"X-Daharness-Turn-Key": "hdr-turn", "X-Daharness-Cell-Id": "hdr-cell-2"},
                json={"tool_id": "mod.probe", "arguments": {"target": "c"}, "agent_id": "rest-agent"},
            )
            assert r3.status_code == 200
            body3 = r3.json()
            assert body3["status"] == BUDGET_EXHAUSTED
            assert body3["scope"] == "cell_turn"

            # REST scratch_search honors optional non-codemode scratch_max_calls=1.
            s1 = await client.post(
                "/scratch/search",
                headers={"X-Daharness-Turn-Key": "hdr-turn"},
                json={"scratch_ref": ref, "agent_id": "rest-agent"},
            )
            assert s1.status_code == 200
            assert "hello" in json.dumps(s1.json())

            s2 = await client.post(
                "/scratch/search",
                headers={"X-Daharness-Turn-Key": "hdr-turn"},
                json={"scratch_ref": ref, "agent_id": "rest-agent"},
            )
            assert s2.status_code == 200
            assert s2.json()["status"] == BUDGET_EXHAUSTED
            assert s2.json()["scope"] == "scratch_read"
            assert s2.json()["tool_id"] == gw.SCRATCH_SEARCH

            # Codemode cell bypasses non-codemode scratch_max_calls cap.
            s3 = await client.post(
                "/scratch/search",
                headers={"X-Daharness-Turn-Key": "hdr-turn", "X-Daharness-Cell-Id": "hdr-cell-1"},
                json={"scratch_ref": ref, "agent_id": "rest-agent"},
            )
            assert s3.status_code == 200
            assert "hello" in json.dumps(s3.json())

    asyncio.run(_run())

