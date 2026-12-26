"""Tests for daharness.chat_proxy, utils.runtime_config, and operator runtime routes."""

from __future__ import annotations

import json
import stat

import httpx
import pytest
from fastapi import FastAPI

from daharness import embedding
from daharness.chat_proxy import build_openai_messages, run_chat_tool_loop
from memories import MemoryService
from utils import runtime_config
from utils.chat_sessions import ChatSessionStore
from utils.web_auth import WebSessionStore
from web_bridge import create_bridge_router

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend():
    return "asyncio"


def _fake_embed(text: str) -> list[float]:
    return [0.1, 0.2, 0.3, 0.4]


class _FakeCollection:
    def __init__(self, ids, metas):
        self._ids = ids
        self._metas = metas

    def get(self, include=None):
        return {"ids": list(self._ids), "metadatas": list(self._metas)}


class _FakeRegistry:
    def __init__(self):
        self.collection = _FakeCollection(
            ["auxiliaries.nmap.run_scan", "payloads.hash_crack.run_john"],
            [
                {"description": "Run nmap", "transport": "BRAIN_DISPATCH"},
                {"description": "Run john", "transport": "BRAIN_DISPATCH"},
            ],
        )
        self.reindexed = 0

    def discover_local_tools(self):
        return [{"module_id": "auxiliaries.nmap.run_scan"}]

    async def register_tool(self, manifests, *, force: bool = False):
        self.reindexed += len(manifests)
        self.last_force = force
        return [m["module_id"] for m in manifests]


def test_runtime_config_masking_perms_and_embedding_override(tmp_path, monkeypatch):
    cfg_file = tmp_path / "runtime_config.json"
    monkeypatch.setenv("RUNTIME_CONFIG_PATH", str(cfg_file))
    monkeypatch.setenv("EMBED_URL", "http://127.0.0.1:11434/api/embed")
    monkeypatch.setenv("EMBED_MODEL", "env-model")
    monkeypatch.delenv("EMBED_API_KEY", raising=False)

    # Reject non-HTTP schemes.
    with pytest.raises(ValueError):
        runtime_config.update_overrides({"embed_url": "file:///etc/passwd"})

    # Save overrides -> 0600 perms, masked view never leaks secrets.
    _data, embed_changed = runtime_config.update_overrides(
        {
            "embed_url": "http://127.0.0.1:8080/v1/embeddings/",
            "embed_model": "override-model",
            "embed_api_key": "super-secret-embed-key",
            "model_base_url": "http://127.0.0.1:11434/v1/",
            "model_name": "qwen2.5:14b",
            "model_api_key": "super-secret-llm-key",
        }
    )
    assert embed_changed is True
    assert stat.S_IMODE(cfg_file.stat().st_mode) == 0o600

    view = runtime_config.masked_view()
    serialized = json.dumps(view)
    assert "super-secret-embed-key" not in serialized
    assert "super-secret-llm-key" not in serialized
    assert view["embed_api_key_set"] is True
    assert view["model_api_key_set"] is True
    assert view["embed_url_effective"] == "http://127.0.0.1:8080/v1/embeddings"
    assert view["embed_model_effective"] == "override-model"

    # daharness.embedding picks up overrides dynamically without restart.
    url, headers, body = embedding.embed_request(["hello"])
    assert url == "http://127.0.0.1:8080/v1/embeddings"
    assert headers["Authorization"] == "Bearer super-secret-embed-key"
    assert body["model"] == "override-model"

    # Clearing overrides falls back to env defaults.
    _data, embed_changed2 = runtime_config.update_overrides(
        {"embed_url": "", "embed_model": None, "embed_api_key": ""}
    )
    assert embed_changed2 is True
    url2, headers2, body2 = embedding.embed_request(["hello"])
    assert url2 == "http://127.0.0.1:11434/api/embed"
    assert "Authorization" not in headers2
    assert body2["model"] == "env-model"


def test_build_openai_messages_filters_orphan_tool_rows():
    history = [
        {"role": "user", "content": "hi", "metadata": {}},
        {"role": "tool", "content": "orphan", "metadata": {"tool_call_id": "missing"}},
        {
            "role": "assistant",
            "content": "(calling tools)",
            "metadata": {
                "tool_calls": [
                    {"id": "c1", "type": "function", "function": {"name": "tools_search", "arguments": "{}"}}
                ]
            },
        },
        {"role": "tool", "content": "{\"ok\": true}", "metadata": {"tool_call_id": "c1"}},
        {"role": "assistant", "content": "done", "metadata": {}},
    ]
    built = build_openai_messages(history)
    assert [m["role"] for m in built] == ["user", "assistant", "tool", "assistant"]
    assert built[2]["tool_call_id"] == "c1"


async def test_chat_proxy_tool_loop_and_error_safety(tmp_path):
    store = ChatSessionStore(tmp_path / "chat.db")
    sess = store.create_session(model="qwen2.5:14b")
    sid = sess["session_id"]

    calls_seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        calls_seen.append(body)
        if len(calls_seen) == 1:
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [
                                    {
                                        "id": "call_1",
                                        "type": "function",
                                        "function": {
                                            "name": "tools_search",
                                            "arguments": json.dumps({"intent": "port scan"}),
                                        },
                                    }
                                ],
                            }
                        }
                    ]
                },
            )
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "Found auxiliaries.nmap.run_scan.",
                        }
                    }
                ]
            },
        )

    dispatched = []

    async def fake_dispatch(name, arguments, *, agent_id, turn_key):
        dispatched.append((name, arguments, agent_id, turn_key))
        return {"candidates": [{"tool_id": "auxiliaries.nmap.run_scan"}]}, False

    try:
        events = []
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            async for ev in run_chat_tool_loop(
                store=store,
                session_id=sid,
                user_text="Find a port scanner",
                base_url="http://mock-llm/v1",
                model="qwen2.5:14b",
                api_key="never-leak-me",
                system_prompt="Always search before executing.",
                dispatch_fn=fake_dispatch,
                http_client=client,
            ):
                events.append(ev)

        assert calls_seen[0]["messages"][0] == {
            "role": "system",
            "content": "Always search before executing.",
        }

        ev_types = [e["type"] for e in events]
        assert "user_message" in ev_types
        assert "tool_call" in ev_types
        assert "tool_result" in ev_types
        assert "assistant_message" in ev_types
        assert ev_types[-1] == "done"

        assert len(dispatched) == 1
        assert dispatched[0][0] == "tools_search"
        assert dispatched[0][1] == {"intent": "port scan"}
        assert dispatched[0][2] == "qwen2.5:14b"
        assert dispatched[0][3].startswith(f"{sid}:")

        # Persisted transcript includes tool call & final reply without secret leakage.
        stored = store.list_messages(sid)
        assert [m["role"] for m in stored] == ["user", "assistant", "tool", "assistant"]
        assert "never-leak-me" not in json.dumps(stored)
    finally:
        store.close()


async def test_operator_runtime_routes_and_scope_toggles(tmp_path, monkeypatch):
    monkeypatch.setenv("RUNTIME_CONFIG_PATH", str(tmp_path / "runtime_config.json"))
    monkeypatch.setenv("SCOPE_STATE_PATH", str(tmp_path / "scope_state.json"))
    monkeypatch.setenv("GATEWAY_API_KEY", "gw-secret")

    # Seed an armed scope state file directly via scope_gate._write_state seam.
    from utils import scope_gate

    monkeypatch.setattr(scope_gate, "_state_path", lambda: tmp_path / "scope_state.json")
    scope_gate._write_state(
        {
            "handle": "acme-lab",
            "platform": "lab",
            "strict": True,
            "ip_boundary": False,
            "assets": [],
            "manual_ips": {},
            "disabled_tools": [],
        }
    )

    chat_store = ChatSessionStore(tmp_path / "chat.db")
    auth_store = WebSessionStore(tmp_path / "auth.db")
    memory = MemoryService(str(tmp_path / "vectors.db"))
    registry = _FakeRegistry()
    app = FastAPI()
    app.include_router(
        create_bridge_router(
            lambda: memory,
            lambda: chat_store,
            embed_fn=_fake_embed,
            operator_api_key="op-secret",
            auth_store_provider=lambda: auth_store,
            tool_registry_provider=lambda: registry,
        )
    )
    op_hdr = {"X-Operator-Key": "op-secret"}

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # Locked without operator key -> 403.
            assert (await client.get("/operator/config")).status_code == 403
            assert (await client.get("/operator/scope")).status_code == 403
            assert (await client.get("/operator/tools")).status_code == 403

            # Config PATCH & masked GET (including global system_prompt).
            patched = await client.patch(
                "/operator/config",
                headers=op_hdr,
                json={
                    "embed_model": "bge-large",
                    "embed_api_key": "tok-123",
                    "system_prompt": "Stay concise and cite scratch_ref.",
                },
            )
            assert patched.status_code == 200
            body = patched.json()
            assert body["embed_model"] == "bge-large"
            assert body["embed_api_key_set"] is True
            assert body["system_prompt"] == "Stay concise and cite scratch_ref."
            assert body["reindex_recommended"] is True
            assert "tok-123" not in patched.text

            # Re-index fails loudly (502) when the configured embed endpoint is unreachable.
            bad_embed = await client.patch(
                "/operator/config",
                headers=op_hdr,
                json={"embed_url": "http://127.0.0.1:1/unreachable-embed"},
            )
            assert bad_embed.status_code == 200
            fail_reidx = await client.post("/operator/registry/reindex", headers=op_hdr)
            assert fail_reidx.status_code == 502
            assert "probe failed" in fail_reidx.json()["detail"].lower()
            assert registry.reindexed == 0

            # Re-index succeeds with forced re-embed & honest counts when probe passes.
            import web_bridge

            real_async_client = httpx.AsyncClient

            def _mock_client(*args, **kwargs):
                def _probe_handler(request: httpx.Request) -> httpx.Response:
                    return httpx.Response(200, json={"embeddings": [[0.1, 0.2, 0.3]]})

                return real_async_client(transport=httpx.MockTransport(_probe_handler))

            monkeypatch.setattr(web_bridge.httpx, "AsyncClient", _mock_client)
            reidx = await client.post("/operator/registry/reindex", headers=op_hdr)
            assert reidx.status_code == 200
            rbody = reidx.json()
            assert rbody["ok"] is True
            assert rbody["discovered"] == 1
            assert rbody["reindexed"] == 1
            assert rbody["skipped"] == 0
            assert registry.reindexed == 1
            assert registry.last_force is True

            # Blessed IP allowlist shows up on /operator/scope and can be removed.
            add_ip = await client.post(
                "/operator/scope/ip",
                headers=op_hdr,
                json={"ip": "10.10.10.0/24", "hostname": "lab-net"},
            )
            assert add_ip.status_code == 200
            scope_snap = await client.get("/operator/scope", headers=op_hdr)
            assert scope_snap.status_code == 200
            assert scope_snap.json()["allowlist"] == {"10.10.10.0/24": "lab-net"}

            rm_ip = await client.delete(
                "/operator/scope/ip?ip=10.10.10.0/24", headers=op_hdr
            )
            assert rm_ip.status_code == 200
            scope_after = await client.get("/operator/scope", headers=op_hdr)
            assert scope_after.json()["allowlist"] == {}

            # Disable tool family & verify /operator/tools reflects it.
            dis = await client.post(
                "/operator/scope/disable",
                headers=op_hdr,
                json={"prefixes": ["payloads.hash_crack."]},
            )
            assert dis.status_code == 200
            assert "payloads.hash_crack." in dis.json()["disabled_tools"]

            tools_resp = await client.get("/operator/tools", headers=op_hdr)
            assert tools_resp.status_code == 200
            by_id = {t["tool_id"]: t for t in tools_resp.json()["tools"]}
            assert by_id["payloads.hash_crack.run_john"]["disabled"] is True
            assert by_id["auxiliaries.nmap.run_scan"]["disabled"] is False

            # Re-enable tool family.
            en = await client.post(
                "/operator/scope/enable",
                headers=op_hdr,
                json={"prefixes": ["payloads.hash_crack."]},
            )
            assert en.status_code == 200
            assert en.json()["disabled_tools"] == []

            # Terminal-lane protection still blocks disabling utils.findings. without force.
            blocked = await client.post(
                "/operator/scope/disable",
                headers=op_hdr,
                json={"prefixes": ["utils.findings."]},
            )
            assert blocked.status_code == 400
    finally:
        auth_store.close()
        chat_store.close()


class _FakeKernelManager:
    def __init__(self):
        self.running = False
        self.count = 0

    def status(self):
        return {
            "running": self.running,
            "pid": 1234 if self.running else None,
            "uptime_s": 1.0 if self.running else None,
            "execution_count": self.count,
        }

    def start(self):
        self.running = True
        return self.status()

    def execute(self, code, timeout=120.0):
        self.running = True
        self.count += 1
        return {
            "ok": True,
            "execution_count": self.count,
            "stdout": f"ran:{code}\n",
            "stderr": "",
            "result": "42",
            "error": None,
            "duration_ms": 1.2,
        }

    def interrupt(self):
        return {"ok": True, **self.status()}

    def restart(self):
        self.running = True
        self.count = 0
        return self.status()

    def stop(self):
        self.running = False
        self.count = 0
        return self.status()


async def test_operator_console_cli_and_kernel_routes(tmp_path, monkeypatch):
    from utils import scope_gate

    monkeypatch.setattr(scope_gate, "_state_path", lambda: tmp_path / "scope_state.json")
    scope_gate._write_state(
        {
            "handle": "acme-lab",
            "platform": "lab",
            "strict": True,
            "ip_boundary": False,
            "assets": [],
            "allowlist": {"10.0.0.1": "box"},
            "disabled_tools": [],
        }
    )

    chat_store = ChatSessionStore(tmp_path / "chat.db")
    auth_store = WebSessionStore(tmp_path / "auth.db")
    memory = MemoryService(str(tmp_path / "vectors.db"))
    fake_km = _FakeKernelManager()
    app = FastAPI()
    app.include_router(
        create_bridge_router(
            lambda: memory,
            lambda: chat_store,
            embed_fn=_fake_embed,
            operator_api_key="op-secret",
            auth_store_provider=lambda: auth_store,
            kernel_manager_provider=lambda: fake_km,
        )
    )
    op_hdr = {"X-Operator-Key": "op-secret"}

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # Strictly locked without operator auth (403).
            assert (await client.post("/operator/console/cli", json={"line": "help"})).status_code == 403
            assert (await client.get("/operator/console/kernel/status")).status_code == 403
            assert (
                await client.post("/operator/console/kernel/execute", json={"code": "1+1"})
            ).status_code == 403

            # CLI help & operator-only scope verbs work in-process.
            h = await client.post("/operator/console/cli", headers=op_hdr, json={"line": "help"})
            assert h.status_code == 200
            assert h.json()["ok"] is True
            assert "scope" in h.json()["stdout"]

            sc = await client.post(
                "/operator/console/cli", headers=op_hdr, json={"line": "scope list-ips"}
            )
            assert sc.status_code == 200
            assert sc.json()["ok"] is True
            assert "10.0.0.1" in sc.json()["stdout"]

            # Unknown verbs fail closed cleanly (no shell fallback).
            bad = await client.post(
                "/operator/console/cli", headers=op_hdr, json={"line": "rm -rf /"}
            )
            assert bad.status_code == 200
            assert bad.json()["ok"] is False
            assert "unknown cli verb" in bad.json()["stderr"].lower()

            # Tab-completion endpoint uses ToolReplCompleter + engagement subcommands.
            assert (
                await client.post("/operator/console/complete", json={"text": "scope "})
            ).status_code == 403
            comp_scope = await client.post(
                "/operator/console/complete",
                headers=op_hdr,
                json={"text": "scope "},
            )
            assert comp_scope.status_code == 200
            texts = {c["text"] for c in comp_scope.json()["completions"]}
            assert {"add-ip", "disable", "status", "list-ips"}.issubset(texts)

            comp_eng = await client.post(
                "/operator/console/complete",
                headers=op_hdr,
                json={"text": "engagement "},
            )
            assert comp_eng.status_code == 200
            assert "status" in {c["text"] for c in comp_eng.json()["completions"]}

            # Kernel lifecycle + cell execution.
            st0 = await client.get("/operator/console/kernel/status", headers=op_hdr)
            assert st0.status_code == 200
            assert st0.json()["running"] is False

            ex = await client.post(
                "/operator/console/kernel/execute",
                headers=op_hdr,
                json={"code": "print(42)"},
            )
            assert ex.status_code == 200
            assert ex.json()["ok"] is True
            assert ex.json()["execution_count"] == 1
            assert "ran:print(42)" in ex.json()["stdout"]

            rs = await client.post("/operator/console/kernel/restart", headers=op_hdr)
            assert rs.status_code == 200
            assert rs.json()["execution_count"] == 0

            sp = await client.post("/operator/console/kernel/stop", headers=op_hdr)
            assert sp.status_code == 200
            assert sp.json()["running"] is False
    finally:
        auth_store.close()
        chat_store.close()
