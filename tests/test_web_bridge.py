"""Tests for utils.chat_sessions and the reusable web_bridge router."""

from __future__ import annotations

import httpx
import pytest
from fastapi import FastAPI

import api_gateway as gw
from memories import MemoryService
from utils.chat_sessions import ChatSessionStore
from web_bridge import create_bridge_router

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend():
    return "asyncio"


def _fake_embed(text: str) -> list[float]:
    """Deterministic 4-dim unit-ish vector for offline vector-store tests."""
    low = text.lower()
    return [
        float("alpha" in low or "port" in low or "ssh" in low) + 0.1,
        float("beta" in low or "web" in low or "http" in low) + 0.1,
        float("secret" in low or "token" in low) + 0.1,
        float(len(text) % 7) * 0.05 + 0.1,
    ]


def _broken_embed(text: str) -> list[float]:
    raise httpx.ConnectError("embed server down")


@pytest.fixture
def bridge_app(tmp_path):
    store = ChatSessionStore(tmp_path / "chat_sessions.db")
    memory = MemoryService(str(tmp_path / "vectors.db"))
    MemoryService.reset_forget_strikes()
    app = FastAPI()
    app.include_router(
        create_bridge_router(
            lambda: memory,
            lambda: store,
            embed_fn=_fake_embed,
        )
    )
    yield app, store, memory
    MemoryService.reset_forget_strikes()
    store.close()


async def _req(app, method: str, path: str, **kwargs):
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        return await client.request(method, path, **kwargs)


def test_chat_session_store_crud_and_cascade(tmp_path):
    store = ChatSessionStore(tmp_path / "chat.db")
    try:
        sess = store.create_session()
        sid = sess["session_id"]
        assert sess["title"] == "New conversation"
        assert sess["agent_id"] == f"web:{sid}"

        m1 = store.append_message(sid, role="user", content="Check port 22 on lab host")
        m2 = store.append_message(sid, role="assistant", content="SSH banner is OpenSSH 9.6.")
        assert m1 is not None and m2 is not None
        assert (m1["seq"], m2["seq"]) == (1, 2)

        updated = store.get_session(sid)
        assert updated is not None
        assert updated["title"] == "Check port 22 on lab host"
        assert updated["message_count"] == 2

        renamed = store.update_session(sid, title="Lab SSH", archived=True)
        assert renamed is not None
        assert renamed["title"] == "Lab SSH"
        assert renamed["archived"] is True

        assert store.list_sessions(include_archived=False) == []
        assert len(store.list_sessions(include_archived=True)) == 1

        assert store.delete_session(sid) is True
        assert store.get_session(sid) is None
        assert store.list_messages(sid) == []
    finally:
        store.close()


async def test_bridge_sessions_and_chat_roundtrip(bridge_app):
    app, _store, _memory = bridge_app

    created = await _req(app, "POST", "/sessions", json={})
    assert created.status_code == 201
    sid = created.json()["session_id"]

    r_msg = await _req(
        app, "POST", f"/sessions/{sid}/chat", json={"role": "user", "content": "Hello bridge"}
    )
    assert r_msg.status_code == 201
    assert r_msg.json()["session"]["title"] == "Hello bridge"
    assert r_msg.json()["message"]["seq"] == 1

    r_reply = await _req(
        app,
        "POST",
        f"/sessions/{sid}/chat",
        json={"role": "assistant", "content": "Hi! Stored in SQLite."},
    )
    assert r_reply.status_code == 201
    assert r_reply.json()["message"]["seq"] == 2

    chat = await _req(app, "GET", f"/sessions/{sid}/chat")
    assert chat.status_code == 200
    assert [m["role"] for m in chat.json()["messages"]] == ["user", "assistant"]

    listed = await _req(app, "GET", "/sessions")
    assert listed.status_code == 200
    assert len(listed.json()["sessions"]) == 1
    assert listed.json()["sessions"][0]["message_count"] == 2

    patched = await _req(app, "PATCH", f"/sessions/{sid}", json={"title": "Renamed"})
    assert patched.status_code == 200
    assert patched.json()["title"] == "Renamed"

    deleted = await _req(app, "DELETE", f"/sessions/{sid}")
    assert deleted.status_code == 200
    assert (await _req(app, "GET", f"/sessions/{sid}")).status_code == 404


async def test_bridge_memories_isolation_recall_and_protection(bridge_app):
    app, _store, _memory = bridge_app

    s1 = (await _req(app, "POST", "/sessions", json={"title": "One"})).json()["session_id"]
    s2 = (await _req(app, "POST", "/sessions", json={"title": "Two"})).json()["session_id"]

    stored = await _req(
        app,
        "POST",
        f"/sessions/{s1}/memories",
        json={"text": "alpha ssh port open on host", "namespace": "chat"},
    )
    assert stored.status_code == 201
    mem_id = stored.json()["id"]

    prot = await _req(
        app,
        "POST",
        f"/sessions/{s1}/memories",
        json={"text": "critical token rule", "namespace": "chat", "important": True},
    )
    assert prot.status_code == 201
    prot_id = prot.json()["id"]

    # Session 2 cannot see session 1's memory unless include_shared=true
    s2_list = await _req(app, "GET", f"/sessions/{s2}/memories?namespace=chat")
    assert s2_list.status_code == 200
    assert s2_list.json()["memories"] == []

    shared_list = await _req(
        app, "GET", f"/sessions/{s2}/memories?namespace=chat&include_shared=true"
    )
    assert shared_list.status_code == 200
    assert len(shared_list.json()["memories"]) == 2

    # Semantic recall returns distance + best match
    recalled = await _req(
        app, "GET", f"/sessions/{s1}/memories?namespace=chat&q=alpha+ssh"
    )
    assert recalled.status_code == 200
    assert recalled.json()["search_mode"] == "semantic"
    assert recalled.json()["memories"][0]["id"] == mem_id
    assert isinstance(recalled.json()["memories"][0]["distance"], float)

    # Cross-session delete is blocked (404)
    cross_del = await _req(app, "DELETE", f"/sessions/{s2}/memories/{mem_id}?namespace=chat")
    assert cross_del.status_code == 404

    # Protected memory refuses deletion (403)
    prot_del = await _req(app, "DELETE", f"/sessions/{s1}/memories/{prot_id}?namespace=chat")
    assert prot_del.status_code == 403

    # Owner can delete non-protected memory
    ok_del = await _req(app, "DELETE", f"/sessions/{s1}/memories/{mem_id}?namespace=chat")
    assert ok_del.status_code == 200
    assert ok_del.json()["deleted"] is True

    # Invalid namespace returns 400
    bad_ns = await _req(app, "GET", f"/sessions/{s1}/memories?namespace=bad-name!")
    assert bad_ns.status_code == 400


async def test_bridge_embed_outage_fallback_and_503(tmp_path):
    store = ChatSessionStore(tmp_path / "chat.db")
    memory = MemoryService(str(tmp_path / "vectors.db"))
    try:
        app = FastAPI()
        app.include_router(
            create_bridge_router(
                lambda: memory,
                lambda: store,
                embed_fn=_broken_embed,
            )
        )
        sid = (await _req(app, "POST", "/sessions", json={})).json()["session_id"]
        # Seed one memory directly so keyword fallback can find it
        memory.remember(
            namespace="chat",
            memory_id="seed-1",
            text="nginx reverse proxy note",
            embedding=[1.0, 0.0],
            session_id=sid,
            agent_id=f"web:{sid}",
        )

        # POST requires embedding -> 503
        post_resp = await _req(
            app, "POST", f"/sessions/{sid}/memories", json={"text": "new note"}
        )
        assert post_resp.status_code == 503

        # GET mode=auto degrades cleanly to keyword search
        get_resp = await _req(app, "GET", f"/sessions/{sid}/memories?q=nginx")
        assert get_resp.status_code == 200
        body = get_resp.json()
        assert body["search_mode"] == "keyword_fallback"
        assert "warning" in body
        assert [m["id"] for m in body["memories"]] == ["seed-1"]

        # GET mode=semantic fails honestly with 503
        sem_resp = await _req(
            app, "GET", f"/sessions/{sid}/memories?q=nginx&mode=semantic"
        )
        assert sem_resp.status_code == 503
    finally:
        store.close()


async def test_mounted_in_api_gateway_inherits_api_key_auth(tmp_path, monkeypatch):
    monkeypatch.setenv("CHAT_SESSIONS_DB", str(tmp_path / "gw_chat.db"))
    memory = MemoryService(str(tmp_path / "gw_vectors.db"))
    gw_obj = gw.APIGateway(None, memory, api_key="secret-key")

    unauth = await _req(gw_obj.app, "GET", "/sessions")
    assert unauth.status_code == 401

    auth = await _req(
        gw_obj.app, "GET", "/sessions", headers={"X-API-Key": "secret-key"}
    )
    assert auth.status_code == 200
    assert auth.json() == {"sessions": []}
