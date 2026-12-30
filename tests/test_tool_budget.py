"""Tests for ToolBudget eviction, check()/pre_dispatch()/refund(), and stubs."""

from __future__ import annotations

import asyncio
import time

import api_gateway as gw
from utils.tool_budget import (
    BUDGET_EXHAUSTED,
    BUDGET_LAST,
    BUDGET_OK,
    BUDGET_TERMINAL_LANE,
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
        {"status": BUDGET_OK, "enabled": True, "used": 1, "limit": 2, "remaining": 1},
    )
    assert budget._counts == {}

    assert budget.pre_dispatch("a", "t1", "mod.scan", cell_id="cell-1")[0] == BUDGET_OK
    assert budget.check("a", "t1", "mod.scan")[0] == BUDGET_LAST
    assert budget._counts["a|t1"] == 1

    assert budget.pre_dispatch("a", "t1", "mod.scan")[0] == BUDGET_LAST
    assert budget.check("a", "t1", "mod.scan")[0] == BUDGET_EXHAUSTED
    assert budget.check("a", "t1", "utils.findings.report_finding")[0] == BUDGET_TERMINAL_LANE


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


def test_refund_noop_when_disabled():
    budget = ToolBudget(limit=0)
    assert budget.check("a", "t1", "mod.scan")[0] == BUDGET_OK
    assert budget.refund("a", "t1", "mod.scan") is False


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
        assert g.tool_budget._counts.get("test-agent|tk", 0) == 0

        # 2. Disabled reject -> refunded (used stays 0).
        await g.in_process_dispatch(
            gw.TOOL_EXECUTE, {"tool_id": "mod.probe", "arguments": {"target": "x"}},
            agent_id="test-agent", turn_key="tk", cell_id="c1",
        )
        assert g.tool_budget._counts.get("test-agent|tk", 0) == 0

        # 3. Runtime failure (actually dispatched) -> NOT refunded (used becomes 1).
        await g.in_process_dispatch(
            gw.TOOL_EXECUTE, {"tool_id": "mod.probe", "arguments": {"target": "x"}},
            agent_id="test-agent", turn_key="tk", cell_id="c1",
        )
        assert g.tool_budget._counts.get("test-agent|tk", 0) == 1

        # 4. Next call is now refused as budget_exhausted.
        payload, is_err = await g.in_process_dispatch(
            gw.TOOL_EXECUTE, {"tool_id": "mod.probe", "arguments": {"target": "x"}},
            agent_id="test-agent", turn_key="tk", cell_id="c1",
        )
        assert is_err is False
        assert payload["status"] == BUDGET_EXHAUSTED

    asyncio.run(_run())
