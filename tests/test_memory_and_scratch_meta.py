"""Tests for Step 4: promoted memory & scratch meta-commands."""

from __future__ import annotations

import asyncio
import json
import time

import httpx

import api_gateway as gw
import memories
import utils.memory_tools as mt
import web_bridge


class _StubMemoryService:
    def __init__(self):
        self.rows: list[dict] = []

    def remember(
        self,
        *,
        namespace: str,
        memory_id: str,
        text: str,
        embedding: list[float],
        agent_id: str | None = None,
        important: bool = False,
        created_at: float | None = None,
    ):
        self.rows.append(
            {
                "id": memory_id,
                "namespace": namespace,
                "document": text,
                "embedding": embedding,
                "distance": 0.1,
                "metadata": {
                    "agent_id": agent_id,
                    "important": important,
                    "created_at": created_at or time.time(),
                },
            }
        )

    def recall(
        self,
        *,
        namespace: str,
        query_embedding: list[float],
        limit: int = 5,
        agent_id: str | None = None,
    ):
        hits = [r for r in self.rows if r["namespace"] == namespace]
        return hits[:limit]

    def search(self, *, namespace: str, query_text: str, agent_id: str | None = None):
        return [
            r
            for r in self.rows
            if r["namespace"] == namespace and query_text.lower() in r["document"].lower()
        ]

    def list_namespaces(self) -> list[str]:
        return sorted({r["namespace"] for r in self.rows})


def test_memory_helpers_are_no_longer_framework_tools():
    for fn in (mt.remember_text, mt.recall_text, mt.list_text_namespaces):
        assert not getattr(fn, "_is_framework_tool", False), f"{fn.__name__} still decorated"
    for name in ("remember", "search", "recall", "get", "forget"):
        fn = getattr(memories.MemoryService, name)
        assert not getattr(fn, "_is_framework_tool", False), f"MemoryService.{name} still decorated"


def test_memory_meta_commands_rest_mcp_and_in_process(monkeypatch):
    monkeypatch.delenv("GATEWAY_API_KEY", raising=False)
    monkeypatch.setattr(web_bridge, "_compute_embedding", lambda _text: [0.1, 0.2, 0.3])

    mem = _StubMemoryService()
    g = gw.APIGateway(None, mem)

    async def _run():
        transport = httpx.ASGITransport(app=g.app)
        async with g.app.router.lifespan_context(g.app):
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                # REST remember -> namespaces -> recall by query_text + target filter.
                r1 = await client.post(
                    "/memory/remember",
                    json={"text": "admin creds on 10.10.10.5", "namespace": "eng", "memory_id": "m1"},
                )
                assert r1.status_code == 200
                assert r1.json()["memory_id"] == "m1"

                r_ns = await client.get("/memory/namespaces")
                assert r_ns.status_code == 200
                assert r_ns.json() == {"namespaces": ["eng"]}

                r_rec = await client.post(
                    "/memory/recall",
                    json={"namespace": "eng", "query_text": "creds", "target": "10.10.10.5"},
                )
                assert r_rec.status_code == 200
                hits = r_rec.json()
                assert len(hits) == 1 and hits[0]["id"] == "m1"
                assert "_score" in hits[0]

                # MCP list_tools includes memory_remember and memory_list_namespaces.
                hdrs = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
                r_list = await client.post(
                    "/mcp",
                    headers=hdrs,
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                )
                names = {t["name"] for t in r_list.json()["result"]["tools"]}
                assert {
                    gw.MEMORY_SEARCH,
                    gw.MEMORY_RECALL,
                    gw.MEMORY_REMEMBER,
                    gw.MEMORY_LIST_NAMESPACES,
                    gw.SCRATCH_SEARCH,
                } <= names

                # MCP memory_remember + memory_recall with query_text.
                r_mcp = await client.post(
                    "/mcp",
                    headers=hdrs,
                    json={
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": gw.MEMORY_REMEMBER,
                            "arguments": {"text": "ssh port 2222 open on 10.10.10.6", "namespace": "eng"},
                        },
                    },
                )
                assert r_mcp.status_code == 200
                stored = json.loads(r_mcp.json()["result"]["content"][0]["text"])
                assert stored["status"] == "stored"

                # in_process_dispatch parity.
                ns_payload, is_err = await g.in_process_dispatch(
                    gw.MEMORY_LIST_NAMESPACES, {}, agent_id="daweb-agent"
                )
                assert is_err is False
                assert ns_payload == {"namespaces": ["eng"]}

                rec_payload, is_err2 = await g.in_process_dispatch(
                    gw.MEMORY_RECALL,
                    {"namespace": "eng", "query_text": "ssh", "target": "10.10.10.6"},
                    agent_id="daweb-agent",
                )
                assert is_err2 is False
                assert len(rec_payload) == 1
                assert "2222" in rec_payload[0]["document"]

    asyncio.run(_run())
