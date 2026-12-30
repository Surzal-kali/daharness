"""Tests for MCP trust-boundary enforcement on turn_key / chat_id / cell_id.

Verifies that:
- LLM-facing MCP tool schemas never advertise ``turn_key``, ``chat_id``, or
  ``cell_id``.
- ``_mcp_call_envelope_ctx`` reads those fields only from trusted transport
  metadata (``params._meta`` and ``X-Daharness-*`` HTTP headers), never from
  model-supplied tool ``arguments``.
- On the real ``/mcp`` wire, passing a spoofed ``turn_key`` inside tool
  ``arguments`` cannot bypass ``TOOL_BUDGET_PER_TURN`` on either
  ``tools_execute`` or ``scratch_search``, while ``X-Daharness-Turn-Key`` and
  ``params._meta.turn_key`` DO start a fresh budget.
- ``in_process_dispatch`` accepts optional keyword-only ``chat_id`` and
  ``cell_id`` without breaking existing callers.
"""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest
from mcp.shared.context import RequestContext
from mcp.types import RequestParams

import api_gateway as gw
import utils.scratch_store as scratch_store_mod
from utils.tool_budget import ToolBudget


class _StubRegistry:
    def __init__(self):
        self.calls: list[dict] = []

    async def find_tool_by_id(self, tool_id: str):
        return type(
            "M",
            (),
            {
                "module_id": "stub.echo",
                "module_path": "stub.echo",
                "name": "stub.echo",
                "external_sanitized_description": "stub",
                "parameters": {
                    "type": "object",
                    "properties": {"msg": {"type": "string"}},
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
        self.calls.append({"session_id": session_id, "arguments": dict(arguments)})
        return {"status": "Success", "result": {"echo": arguments.get("msg")}}


ACCEPT = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


def _mcp_result_json(resp: httpx.Response) -> dict:
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert "result" in body, body
    text = body["result"]["content"][0]["text"]
    return json.loads(text)


@pytest.fixture
def wire_env(tmp_path, monkeypatch):
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setenv("WORKSPACE_ROOT", str(ws))
    monkeypatch.setenv("TOOL_BUDGET_PER_TURN", "2")
    monkeypatch.delenv("GATEWAY_API_KEY", raising=False)

    saved_store = scratch_store_mod._store
    store = scratch_store_mod.ScratchStore(
        db_path=str(ws / "scratch.db"),
        data_dir=str(ws / "scratch-data"),
    )
    scratch_store_mod._store = store
    ref = store.store({"hello": "world"}, agent_id="pi-agent", tool_id="stub.echo")["scratch_ref"]

    registry = _StubRegistry()
    gateway = gw.APIGateway(registry, None)
    gateway.tool_budget = ToolBudget(limit=2)
    try:
        yield gateway, "http://testserver/mcp", registry, ref
    finally:
        scratch_store_mod._store = saved_store


def test_mcp_schemas_omit_budget_and_envelope_keys():
    forbidden = {"turn_key", "chat_id", "cell_id"}
    for schema in (
        gw._MCP_TOOL_EXECUTE_SCHEMA,
        gw._MCP_TOOL_SEARCH_SCHEMA,
        gw._MCP_MEMORY_SEARCH_SCHEMA,
        gw._MCP_MEMORY_RECALL_SCHEMA,
    ):
        props = set((schema.get("properties") or {}).keys())
        assert not (props & forbidden), f"Unexpected exposed keys: {props & forbidden}"


def test_wire_list_tools_omits_forbidden_keys(wire_env):
    import asyncio

    gateway, url, _registry, _ref = wire_env
    forbidden = {"turn_key", "chat_id", "cell_id"}

    async def _run():
        transport = httpx.ASGITransport(app=gateway.app)
        async with gateway.app.router.lifespan_context(gateway.app):
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                r = await client.post(
                    url,
                    headers=ACCEPT,
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                )
                assert r.status_code == 200, r.text
                tools = r.json()["result"]["tools"]
                for tool in tools:
                    props = set((tool["inputSchema"].get("properties") or {}).keys())
                    assert not (props & forbidden), f"{tool['name']} exposes {props & forbidden}"

    asyncio.run(_run())


class TestExtractEnvelopeCtx:
    def test_degrades_outside_request_context(self):
        g = gw.APIGateway(_StubRegistry(), None)
        assert g._mcp_call_envelope_ctx() == (None, None, None)

    def test_reads_headers_when_no_meta(self):
        from mcp.server.lowlevel.server import request_ctx

        g = gw.APIGateway(_StubRegistry(), None)
        req = type(
            "Req",
            (),
            {
                "headers": {
                    gw.MCP_TURN_KEY_HEADER: "t-hdr",
                    gw.MCP_CHAT_ID_HEADER: "c-hdr",
                    gw.MCP_CELL_ID_HEADER: "cell-hdr",
                }
            },
        )()
        token = request_ctx.set(
            RequestContext(
                request_id=1, session=None, lifespan_context=None, request=req, meta=None
            )
        )
        try:
            assert g._mcp_call_envelope_ctx() == ("t-hdr", "c-hdr", "cell-hdr")
        finally:
            request_ctx.reset(token)

    def test_meta_beats_header_and_blank_falls_through(self):
        from mcp.server.lowlevel.server import request_ctx

        g = gw.APIGateway(_StubRegistry(), None)
        req = type(
            "Req",
            (),
            {
                "headers": {
                    gw.MCP_TURN_KEY_HEADER: "t-hdr",
                    gw.MCP_CHAT_ID_HEADER: "c-hdr",
                    gw.MCP_CELL_ID_HEADER: "cell-hdr",
                }
            },
        )()
        meta = RequestParams.Meta.model_validate(
            {"turn_key": "t-meta", "chat_id": "   ", "cell_id": "cell-meta"}
        )
        token = request_ctx.set(
            RequestContext(
                request_id=1, session=None, lifespan_context=None, request=req, meta=meta
            )
        )
        try:
            assert g._mcp_call_envelope_ctx() == ("t-meta", "c-hdr", "cell-meta")
        finally:
            request_ctx.reset(token)


def test_wire_spoofed_turn_key_argument_cannot_bypass_budget(wire_env):
    import asyncio

    gateway, url, registry, ref = wire_env
    base_headers = {**ACCEPT, "X-Daharness-Agent-Id": "pi-agent"}

    async def _run():
        transport = httpx.ASGITransport(app=gateway.app)
        async with gateway.app.router.lifespan_context(gateway.app):
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                async def call_exec(req_id: int, arguments: dict, extra_headers=None, meta=None):
                    params: dict = {"name": gw.TOOL_EXECUTE, "arguments": arguments}
                    if meta is not None:
                        params["_meta"] = meta
                    return await client.post(
                        url,
                        headers={**base_headers, **(extra_headers or {})},
                        json={"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": params},
                    )

                # First 2 calls succeed under limit=2.
                r1 = _mcp_result_json(await call_exec(1, {"tool_id": "stub.echo", "arguments": {"msg": "1"}}))
                r2 = _mcp_result_json(await call_exec(2, {"tool_id": "stub.echo", "arguments": {"msg": "2"}}))
                assert r1["result"]["echo"] == "1"
                assert r2["result"]["tool_budget"]["status"] == "last_call"

                # 3rd call with a spoofed turn_key inside tool arguments is STILL refused.
                r3 = _mcp_result_json(
                    await call_exec(
                        3,
                        {"tool_id": "stub.echo", "arguments": {"msg": "3"}, "turn_key": "spoofed-reset"},
                    )
                )
                assert r3["status"] == "budget_exhausted"
                assert len(registry.calls) == 2

                # scratch_search is a pure meta-command: it stays callable even
                # after tools_execute exhausts the target-touching turn budget,
                # and still ignores any spoofed turn_key argument.
                r_scratch = _mcp_result_json(
                    await client.post(
                        url,
                        headers=base_headers,
                        json={
                            "jsonrpc": "2.0",
                            "id": 4,
                            "method": "tools/call",
                            "params": {
                                "name": gw.SCRATCH_SEARCH,
                                "arguments": {"scratch_ref": ref, "turn_key": "spoofed-scratch"},
                            },
                        },
                    )
                )
                assert r_scratch.get("status") != "budget_exhausted"
                assert "world" in json.dumps(r_scratch)

                # Trusted X-Daharness-Turn-Key header starts a fresh turn budget.
                r5 = _mcp_result_json(
                    await call_exec(
                        5,
                        {"tool_id": "stub.echo", "arguments": {"msg": "5"}},
                        extra_headers={"X-Daharness-Turn-Key": "host-turn-2"},
                    )
                )
                assert r5["result"]["echo"] == "5"
                assert len(registry.calls) == 3

                # Trusted params._meta.turn_key also starts a fresh turn budget.
                r6 = _mcp_result_json(
                    await call_exec(
                        6,
                        {"tool_id": "stub.echo", "arguments": {"msg": "6"}},
                        meta={"turn_key": "host-turn-3"},
                    )
                )
                assert r6["result"]["echo"] == "6"
                assert len(registry.calls) == 4

    asyncio.run(_run())


def test_in_process_dispatch_accepts_chat_id_and_cell_id(tmp_path, monkeypatch):
    import asyncio

    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setenv("WORKSPACE_ROOT", str(ws))
    gateway = gw.APIGateway(_StubRegistry(), None)

    captured: dict = {}

    import utils.result_projection as rp

    orig = rp.project_result

    def spy_project(result, **kwargs):
        captured.update(kwargs)
        return orig(result, **kwargs)

    monkeypatch.setattr(rp, "project_result", spy_project)

    payload, is_error = asyncio.run(
        gateway.in_process_dispatch(
            gw.TOOL_EXECUTE,
            {"tool_id": "stub.echo", "arguments": {"msg": "hi"}},
            agent_id="daweb-agent",
            turn_key="sess:1",
            chat_id="chat-42",
            cell_id="cell-7",
        )
    )
    assert is_error is False
    assert payload["tool_id"] == "stub.echo"
    assert captured.get("chat_id") == "chat-42"
