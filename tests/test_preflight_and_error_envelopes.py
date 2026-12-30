"""Tests for unified gateway preflight and verbatim error-envelope propagation."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

import api_gateway as gw
from daharness.executor import ExecutorMixin, _brain_pack_message, _init_brain_session_state
from utils.scope_gate import ScopeGateError, disabled_reject_envelope
from utils.tool_budget import ToolBudget


class _ManifestRegistry:
    def __init__(self):
        self.executed: list[dict] = []

    async def find_tool_by_id(self, tool_id: str):
        return type(
            "M",
            (),
            {
                "module_id": "stub.scan",
                "module_path": "stub.scan",
                "name": "stub.scan",
                "external_sanitized_description": "stub scan",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "target": {"type": "string"},
                        "ports": {"type": "integer"},
                    },
                    "required": ["target"],
                },
            },
        )()

    async def execute_tool(
        self,
        manifest,
        arguments,
        *,
        session_id="0",
        agent_identity=None,
        journal_lane=None,
    ):
        self.executed.append(dict(arguments))
        return {"status": "Success", "result": {"args": dict(arguments)}}


def test_in_process_dispatch_uses_preflight_before_budget():
    reg = _ManifestRegistry()
    g = gw.APIGateway(reg, None)
    g.tool_budget = ToolBudget(limit=1)

    async def _run():
        # Missing required arg -> preflight rejection, zero budget consumed.
        res, is_err = await g.in_process_dispatch(
            gw.TOOL_EXECUTE,
            {"tool_id": "stub.scan", "arguments": {}},
            agent_id="test-agent",
            turn_key="t1",
        )
        assert is_err is True
        assert res["status"] == "Rejected"
        assert res["phase"] == "preflight"
        assert res["tool_id"] == "stub.scan"
        assert res["accepted_keys"] == ["ports", "target"]
        assert res["required"] == ["target"]
        assert g.tool_budget._counts == {}

        # Unknown key -> preflight rejection, zero budget consumed.
        res2, is_err2 = await g.in_process_dispatch(
            gw.TOOL_EXECUTE,
            {"tool_id": "stub.scan", "arguments": {"target": "10.0.0.1", "bogus": 1}},
            agent_id="test-agent",
            turn_key="t1",
        )
        assert is_err2 is True
        assert res2["phase"] == "preflight"
        assert g.tool_budget._counts == {}

        # Valid call with string integer -> coerced to int and dispatched.
        res3, is_err3 = await g.in_process_dispatch(
            gw.TOOL_EXECUTE,
            {"tool_id": "stub.scan", "arguments": {"target": "10.0.0.1", "ports": "80"}},
            agent_id="test-agent",
            turn_key="t1",
        )
        assert is_err3 is False
        assert reg.executed == [{"target": "10.0.0.1", "ports": 80}]
        assert res3["result"]["args"] == {"target": "10.0.0.1", "ports": 80}

    asyncio.run(_run())


def test_rest_and_mcp_preflight_reject_without_charging_budget(monkeypatch):
    monkeypatch.delenv("GATEWAY_API_KEY", raising=False)
    reg = _ManifestRegistry()
    g = gw.APIGateway(reg, None)
    g.tool_budget = ToolBudget(limit=1)

    async def _run():
        transport = httpx.ASGITransport(app=g.app)
        async with g.app.router.lifespan_context(g.app):
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                # REST missing required -> 422 structured preflight envelope, no charge.
                r = await client.post(
                    "/tools/execute",
                    json={"tool_id": "stub.scan", "arguments": {}, "agent_id": "rest-agent", "turn_key": "t1"},
                )
                assert r.status_code == 422
                detail = r.json()["detail"]
                assert detail["status"] == "Rejected"
                assert detail["phase"] == "preflight"
                assert detail["required"] == ["target"]
                assert g.tool_budget._counts == {}

                # MCP missing required -> isError formatted with accepted_keys + required, no charge.
                r_mcp = await client.post(
                    "/mcp",
                    headers={
                        "Accept": "application/json, text/event-stream",
                        "Content-Type": "application/json",
                        "X-Daharness-Agent-Id": "mcp-agent",
                        "X-Daharness-Turn-Key": "t1",
                    },
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": gw.TOOL_EXECUTE, "arguments": {"tool_id": "stub.scan", "arguments": {}}},
                    },
                )
                assert r_mcp.status_code == 200
                result = r_mcp.json()["result"]
                assert result["isError"] is True
                msg = result["content"][0]["text"]
                assert "accepted_keys=['ports', 'target']" in msg
                assert "required=['target']" in msg
                assert g.tool_budget._counts == {}
                assert reg.executed == []

    asyncio.run(_run())


def test_in_process_launch_preserves_scope_gate_error_type(monkeypatch):
    class _Exec(ExecutorMixin):
        pass

    ex = _Exec()
    ex._tool_instances = {}
    _init_brain_session_state(ex)

    def _boom():
        raise ScopeGateError("target not in armed scope")

    monkeypatch.setattr(ex, "_resolve_callable", lambda _tid: (_boom, ""))
    res = asyncio.run(ex._launch_in_process("stub.boom", {}))
    assert res["status"] == "Failed"
    assert res["error_type"] == "ScopeGateError"
    assert "target not in armed scope" in res["error"]


@pytest.mark.parametrize(
    "payload,expected_keys",
    [
        (
            {
                "status": "error",
                "tool_id": "stub.boom",
                "error_type": "ScopeGateError",
                "error": "Execution failed: target blocked",
            },
            {"status": "Failed", "error_type": "ScopeGateError"},
        ),
        (
            disabled_reject_envelope("payloads.hash_crack.run_john", "payloads.hash_crack."),
            {
                "status": "Failed",
                "disabled": True,
                "matched_prefix": "payloads.hash_crack.",
            },
        ),
    ],
)
def test_brain_envelope_parser_preserves_error_type_and_disabled_fields(
    monkeypatch, payload, expected_keys
):
    class _FakeReader:
        def __init__(self, frame: bytes):
            self._buf = frame

        async def readexactly(self, n: int) -> bytes:
            out, self._buf = self._buf[:n], self._buf[n:]
            return out

    class _FakeWriter:
        def write(self, _data: bytes) -> None:
            pass

        async def drain(self) -> None:
            pass

        def close(self) -> None:
            pass

        async def wait_closed(self) -> None:
            pass

    async def _fake_open(_path: str):
        frame = _brain_pack_message(json.dumps(payload).encode())
        return _FakeReader(frame), _FakeWriter()

    monkeypatch.setattr(asyncio, "open_unix_connection", _fake_open)

    class _Exec(ExecutorMixin):
        pass

    ex = _Exec()
    ex._tool_instances = {}
    _init_brain_session_state(ex)

    shaped, socket_down = asyncio.run(ex._dispatch_via_brain("stub.boom", {}))
    assert socket_down is False
    for k, v in expected_keys.items():
        assert shaped[k] == v
    if payload.get("remediation"):
        assert shaped["remediation"] == payload["remediation"]
