"""Tests for utils.chat_sessions and the reusable web_bridge router."""

from __future__ import annotations

import httpx
import pytest
from fastapi import FastAPI

import api_gateway as gw
from memories import MemoryService
from utils.chat_sessions import ChatSessionStore, normalize_model_agent_id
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


def test_normalize_model_agent_id():
    assert normalize_model_agent_id("Qwen2.5:14b") == "qwen2.5:14b"
    assert normalize_model_agent_id("openai/gpt-4o") == "openai-gpt-4o"
    assert normalize_model_agent_id("  llama 3.2:latest ") == "llama-3.2:latest"
    assert normalize_model_agent_id("anon-spoof") is None
    assert normalize_model_agent_id("0") is None
    assert normalize_model_agent_id("") is None
    assert normalize_model_agent_id(None) is None


def test_chat_session_store_crud_model_identity_and_cascade(tmp_path):
    store = ChatSessionStore(tmp_path / "chat.db")
    try:
        sess = store.create_session()
        sid = sess["session_id"]
        assert sess["title"] == "New conversation"
        assert sess["agent_id"] == "0"  # no model tag -> shared/REPL default

        # First message carrying a model tag auto-populates session agent_id.
        m1 = store.append_message(
            sid, role="user", content="Check port 22 on lab host", model="Qwen2.5:14b"
        )
        m2 = store.append_message(
            sid, role="assistant", content="SSH banner is OpenSSH 9.6.", model="Qwen2.5:14b"
        )
        assert m1 is not None and m2 is not None
        assert (m1["seq"], m2["seq"]) == (1, 2)

        updated = store.get_session(sid)
        assert updated is not None
        assert updated["title"] == "Check port 22 on lab host"
        assert updated["agent_id"] == "qwen2.5:14b"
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

    created = await _req(app, "POST", "/sessions", json={"model": "openai/gpt-4o"})
    assert created.status_code == 201
    sid = created.json()["session_id"]
    assert created.json()["agent_id"] == "openai-gpt-4o"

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


async def test_bridge_shared_pool_and_model_ownership(bridge_app):
    app, _store, _memory = bridge_app

    s1 = (await _req(app, "POST", "/sessions", json={"title": "One"})).json()["session_id"]
    s2 = (await _req(app, "POST", "/sessions", json={"title": "Two"})).json()["session_id"]

    # User-included memory defaults to namespace="engagement", omits agent_id and session_id.
    user_mem = await _req(
        app,
        "POST",
        "/memories",
        json={"text": "operator note: lab target uses ssh port 22", "source": "user"},
    )
    assert user_mem.status_code == 201
    user_body = user_mem.json()
    assert user_body["namespace"] == "engagement"
    assert user_body["agent_id"] is None
    assert user_body["session_id"] is None
    assert "agent_id" not in user_body["metadata"]
    user_id = user_body["id"]

    # Model-authored memory auto-populates agent_id from the model tag.
    model_mem = await _req(
        app,
        "POST",
        f"/sessions/{s1}/memories",
        json={
            "text": "alpha ssh banner observed",
            "source": "assistant",
            "model": "Qwen2.5:14b",
        },
    )
    assert model_mem.status_code == 201
    model_body = model_mem.json()
    assert model_body["namespace"] == "engagement"
    assert model_body["agent_id"] == "qwen2.5:14b"
    assert model_body["session_id"] is None  # pool-visible across sessions
    assert model_body["metadata"]["agent_id"] == "qwen2.5:14b"
    model_id = model_body["id"]

    prot = await _req(
        app,
        "POST",
        "/memories",
        json={"text": "critical token rule", "important": True},
    )
    assert prot.status_code == 201
    prot_id = prot.json()["id"]

    # Namespaces endpoint lists the existing engagement namespace.
    ns_resp = await _req(app, "GET", "/memories/namespaces")
    assert ns_resp.status_code == 200
    assert "engagement" in ns_resp.json()["namespaces"]

    # Both sessions see the shared engagement pool by default.
    s2_list = await _req(app, "GET", f"/sessions/{s2}/memories")
    assert s2_list.status_code == 200
    assert {m["id"] for m in s2_list.json()["memories"]} == {user_id, model_id, prot_id}

    # Filtering by agent_id isolates model-owned entries.
    filtered = await _req(app, "GET", "/memories?agent_id=qwen2.5:14b")
    assert filtered.status_code == 200
    assert [m["id"] for m in filtered.json()["memories"]] == [model_id]

    # Semantic recall returns distance + best match across the pool.
    recalled = await _req(app, "GET", "/memories?q=alpha+ssh")
    assert recalled.status_code == 200
    assert recalled.json()["search_mode"] == "semantic"
    assert isinstance(recalled.json()["memories"][0]["distance"], float)

    # Wrong model cannot delete another model's memory (403).
    wrong_del = await _req(app, "DELETE", f"/memories/{model_id}?model=other-model")
    assert wrong_del.status_code == 403

    # Omitted caller cannot delete model-owned memory (403).
    anon_model_del = await _req(app, "DELETE", f"/memories/{model_id}")
    assert anon_model_del.status_code == 403

    # Matching model tag can delete its own memory.
    ok_model_del = await _req(app, "DELETE", f"/memories/{model_id}?model=Qwen2.5:14b")
    assert ok_model_del.status_code == 200

    # Protected pool memory refuses deletion (403).
    prot_del = await _req(app, "DELETE", f"/memories/{prot_id}")
    assert prot_del.status_code == 403

    # Operator (omitted agent_id) can delete unowned pool memory.
    ok_user_del = await _req(app, "DELETE", f"/memories/{user_id}")
    assert ok_user_del.status_code == 200

    # Invalid namespace returns 400.
    bad_ns = await _req(app, "GET", "/memories?namespace=bad-name!")
    assert bad_ns.status_code == 400

    # Reading a nonexistent/typo'd namespace must NOT auto-create a table.
    typo_resp = await _req(app, "GET", "/memories?namespace=engagemento")
    assert typo_resp.status_code == 200
    assert typo_resp.json()["memories"] == []
    ns_after = await _req(app, "GET", "/memories/namespaces")
    assert "engagemento" not in ns_after.json()["namespaces"]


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
        # Seed one pool memory directly so keyword fallback can find it.
        memory.remember(
            namespace="engagement",
            memory_id="seed-1",
            text="nginx reverse proxy note",
            embedding=[1.0, 0.0],
        )

        # POST requires embedding -> 503.
        post_resp = await _req(app, "POST", "/memories", json={"text": "new note"})
        assert post_resp.status_code == 503

        # GET mode=auto degrades cleanly to keyword search.
        get_resp = await _req(app, "GET", "/memories?q=nginx")
        assert get_resp.status_code == 200
        body = get_resp.json()
        assert body["search_mode"] == "keyword_fallback"
        assert "warning" in body
        assert [m["id"] for m in body["memories"]] == ["seed-1"]

        # GET mode=semantic fails honestly with 503.
        sem_resp = await _req(app, "GET", "/memories?q=nginx&mode=semantic")
        assert sem_resp.status_code == 503
    finally:
        store.close()


async def test_mounted_in_api_gateway_inherits_api_key_auth(tmp_path, monkeypatch):
    monkeypatch.setenv("CHAT_SESSIONS_DB", str(tmp_path / "gw_chat.db"))
    memory = MemoryService(str(tmp_path / "gw_vectors.db"))
    gw_obj = gw.APIGateway(None, memory, api_key="secret-key")

    unauth = await _req(gw_obj.app, "GET", "/memories/namespaces")
    assert unauth.status_code == 401

    auth = await _req(
        gw_obj.app, "GET", "/memories/namespaces", headers={"X-API-Key": "secret-key"}
    )
    assert auth.status_code == 200
    assert "namespaces" in auth.json()


async def test_operator_memory_routes_fail_closed_and_bypass_strikes(tmp_path, monkeypatch):
    monkeypatch.delenv("OPERATOR_API_KEY", raising=False)
    monkeypatch.setenv("GATEWAY_API_KEY", "gw-secret")
    store = ChatSessionStore(tmp_path / "chat.db")
    memory = MemoryService(str(tmp_path / "vectors.db"))
    MemoryService.reset_forget_strikes()
    try:
        # 1. Fail closed when OPERATOR_API_KEY is unset (503).
        app_disabled = FastAPI()
        app_disabled.include_router(
            create_bridge_router(lambda: memory, lambda: store, embed_fn=_fake_embed)
        )
        assert (await _req(app_disabled, "GET", "/operator/memories/status")).status_code == 503

        # 2. Fail closed if OPERATOR_API_KEY matches GATEWAY_API_KEY (503).
        app_same = FastAPI()
        app_same.include_router(
            create_bridge_router(
                lambda: memory,
                lambda: store,
                embed_fn=_fake_embed,
                operator_api_key="gw-secret",
            )
        )
        same_resp = await _req(
            app_same,
            "GET",
            "/operator/memories/status",
            headers={"X-Operator-Key": "gw-secret"},
        )
        assert same_resp.status_code == 503

        # 3. Armed with distinct OPERATOR_API_KEY.
        app = FastAPI()
        app.include_router(
            create_bridge_router(
                lambda: memory,
                lambda: store,
                embed_fn=_fake_embed,
                operator_api_key="op-secret",
            )
        )
        # Missing / wrong key -> 403.
        assert (await _req(app, "GET", "/operator/memories/status")).status_code == 403
        assert (
            await _req(
                app, "GET", "/operator/memories/status", headers={"X-Operator-Key": "wrong"}
            )
        ).status_code == 403
        assert (
            await _req(
                app, "GET", "/operator/memories/status", headers={"X-Operator-Key": "op-secret"}
            )
        ).status_code == 200

        # Ensure operator methods are NEVER decorated as @framework_tool.
        assert not getattr(MemoryService.operator_update, "_is_framework_tool", False)
        assert not getattr(MemoryService.operator_set_important, "_is_framework_tool", False)
        assert not getattr(MemoryService.operator_delete, "_is_framework_tool", False)

        # Seed a model-owned protected entry.
        memory.remember(
            namespace="engagement",
            memory_id="m-prot",
            text="original protected finding",
            embedding=_fake_embed("original protected finding"),
            agent_id="qwen2.5:14b",
            important=True,
        )

        # Update without force=true -> 409 conflict (NO strike against anonymous!).
        op_hdr = {"X-Operator-Key": "op-secret"}
        conflict = await _req(
            app,
            "PATCH",
            "/operator/memories/m-prot",
            headers=op_hdr,
            json={"namespace": "engagement", "text": "edited text"},
        )
        assert conflict.status_code == 409

        # Update with force=true succeeds and preserves previous_text + owner.
        updated = await _req(
            app,
            "PATCH",
            "/operator/memories/m-prot",
            headers=op_hdr,
            json={"namespace": "engagement", "text": "edited text", "force": True},
        )
        assert updated.status_code == 200
        body = updated.json()
        assert body["document"] == "edited text"
        assert body["metadata"]["previous_text"] == "original protected finding"
        assert body["metadata"]["edited_by"] == "operator"
        assert body["metadata"]["agent_id"] == "qwen2.5:14b"

        # Toggle important=false without needing re-embed.
        unprot = await _req(
            app,
            "PATCH",
            "/operator/memories/m-prot",
            headers=op_hdr,
            json={"namespace": "engagement", "important": False},
        )
        assert unprot.status_code == 200
        assert unprot.json()["metadata"]["important"] is False

        # Even if anonymous tries repeatedly on another protected entry, operator still works
        # and operator calls never burn anonymous's strike budget.
        memory.remember(
            namespace="engagement",
            memory_id="m-2",
            text="second model entry",
            embedding=_fake_embed("second model entry"),
            agent_id="qwen2.5:14b",
            important=True,
        )
        assert (
            await _req(
                app,
                "DELETE",
                "/operator/memories/m-2?namespace=engagement&force=false",
                headers=op_hdr,
            )
        ).status_code == 409
        assert (
            await _req(
                app,
                "DELETE",
                "/operator/memories/m-2?namespace=engagement&force=true",
                headers=op_hdr,
            )
        ).status_code == 200
        assert (
            await _req(
                app,
                "DELETE",
                "/operator/memories/m-prot?namespace=engagement",
                headers=op_hdr,
            )
        ).status_code == 200

        # Confirm agent-facing pool forget wasn't locked out by operator actions.
        memory.remember(
            namespace="engagement",
            memory_id="pool-ok",
            text="removable pool item",
            embedding=_fake_embed("removable pool item"),
        )
        assert (await _req(app, "DELETE", "/memories/pool-ok")).status_code == 200
    finally:
        MemoryService.reset_forget_strikes()
        store.close()


def test_web_session_store_hashing_kind_isolation_and_cascade(tmp_path):
    from utils.web_auth import WebSessionStore, hash_password, verify_site_credentials
    import sqlite3

    store = WebSessionStore(tmp_path / "daweb_sessions.db")
    try:
        site_tok, _ = store.create_session("site", username="alice")
        op_tok, _ = store.create_session("operator", parent_token=site_tok)

        # Kind isolation: site token is never valid as operator and vice versa.
        assert store.validate(site_tok, "site") is not None
        assert store.validate(site_tok, "operator") is None
        assert store.validate(op_tok, "operator") is not None
        assert store.validate(op_tok, "site") is None

        # Only SHA-256 hashes are persisted — raw tokens never appear in DB.
        conn = sqlite3.connect(str(tmp_path / "daweb_sessions.db"))
        rows = [r[0] for r in conn.execute("SELECT token_hash FROM web_sessions").fetchall()]
        conn.close()
        assert site_tok not in rows and op_tok not in rows
        assert all(len(r) == 64 for r in rows)

        # Revoking the parent site session cascades to its linked operator session.
        assert store.revoke(site_tok) is True
        assert store.validate(site_tok, "site") is None
        assert store.validate(op_tok, "operator") is None

        # Expired sessions fail validation and are cleaned up.
        exp_tok, _ = store.create_session("site", username="alice", ttl_seconds=-1)
        assert store.validate(exp_tok, "site") is None

        # scrypt helper sanity.
        encoded = hash_password("hunter2")
        assert encoded.startswith("scrypt$")
        assert encoded != "hunter2"
        assert verify_site_credentials("operator", "hunter2") is False
    finally:
        store.close()


async def test_web_bridge_login_gate_and_operator_cookie_flow(tmp_path, monkeypatch):
    from utils.web_auth import (
        OPERATOR_COOKIE_NAME,
        SITE_COOKIE_NAME,
        WebSessionStore,
        hash_password,
    )

    monkeypatch.setenv("GATEWAY_API_KEY", "gw-secret")
    monkeypatch.delenv("DAWEB_PASSWORD", raising=False)
    monkeypatch.delenv("DAWEB_PASSWORD_HASH", raising=False)

    chat_store = ChatSessionStore(tmp_path / "chat.db")
    auth_store = WebSessionStore(tmp_path / "auth.db")
    memory = MemoryService(str(tmp_path / "vectors.db"))
    MemoryService.reset_forget_strikes()
    app = FastAPI()
    app.include_router(
        create_bridge_router(
            lambda: memory,
            lambda: chat_store,
            embed_fn=_fake_embed,
            operator_api_key="op-secret",
            auth_store_provider=lambda: auth_store,
        )
    )
    proxy_hdr = {"X-Daweb-Proxy": "1"}

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # 1. Fail closed when DAWEB_PASSWORD / HASH unset.
            st0 = await client.get("/auth/status", headers=proxy_hdr)
            assert st0.status_code == 200
            assert st0.json()["auth_enabled"] is False
            assert (await client.get("/sessions", headers=proxy_hdr)).status_code == 503
            assert (
                await client.post(
                    "/auth/login",
                    headers=proxy_hdr,
                    json={"username": "operator", "password": "pw"},
                )
            ).status_code == 503

            # 2. Configure scrypt hash + username.
            monkeypatch.setenv("DAWEB_USERNAME", "surz")
            monkeypatch.setenv("DAWEB_PASSWORD_HASH", hash_password("s3cr3t-pass"))

            # Unauthenticated proxied calls are rejected (401).
            assert (await client.get("/sessions", headers=proxy_hdr)).status_code == 401
            assert (await client.get("/memories", headers=proxy_hdr)).status_code == 401
            assert (
                await client.post("/operator/unlock", headers=proxy_hdr, json={"key": "op-secret"})
            ).status_code == 401

            # Wrong credentials -> 401.
            bad = await client.post(
                "/auth/login",
                headers=proxy_hdr,
                json={"username": "surz", "password": "wrong"},
            )
            assert bad.status_code == 401

            # Valid login -> HttpOnly SameSite=Strict cookie.
            ok = await client.post(
                "/auth/login",
                headers=proxy_hdr,
                json={"username": "surz", "password": "s3cr3t-pass"},
            )
            assert ok.status_code == 200
            assert ok.json()["authenticated"] is True
            set_cookie = ok.headers.get("set-cookie", "").lower()
            assert SITE_COOKIE_NAME in set_cookie
            assert "httponly" in set_cookie
            assert "samesite=strict" in set_cookie

            # Site routes now work; operator routes are STILL locked (403).
            assert (await client.get("/sessions", headers=proxy_hdr)).status_code == 200
            assert (await client.get("/operator/status", headers=proxy_hdr)).status_code == 403

            # Unlock operator with wrong key -> 403.
            bad_op = await client.post(
                "/operator/unlock", headers=proxy_hdr, json={"key": "nope"}
            )
            assert bad_op.status_code == 403

            # Unlock operator with real key -> HttpOnly daweb_operator cookie.
            ok_op = await client.post(
                "/operator/unlock", headers=proxy_hdr, json={"key": "op-secret"}
            )
            assert ok_op.status_code == 200
            op_cookie_hdr = ok_op.headers.get("set-cookie", "").lower()
            assert OPERATOR_COOKIE_NAME in op_cookie_hdr
            assert "httponly" in op_cookie_hdr
            assert "samesite=strict" in op_cookie_hdr

            assert (await client.get("/operator/status", headers=proxy_hdr)).status_code == 200
            assert (
                await client.get("/operator/memories/status", headers=proxy_hdr)
            ).status_code == 200

            # Lock operator -> operator locked again, site login stays valid.
            assert (await client.post("/operator/lock", headers=proxy_hdr)).status_code == 200
            assert (await client.get("/operator/status", headers=proxy_hdr)).status_code == 403
            assert (await client.get("/sessions", headers=proxy_hdr)).status_code == 200

            # Re-unlock then logout -> BOTH site and operator sessions are revoked.
            assert (
                await client.post("/operator/unlock", headers=proxy_hdr, json={"key": "op-secret"})
            ).status_code == 200
            saved_op_token = client.cookies.get(OPERATOR_COOKIE_NAME)
            assert saved_op_token is not None
            assert (await client.post("/auth/logout", headers=proxy_hdr)).status_code == 200
            assert auth_store.validate(saved_op_token, "operator") is None
            assert (await client.get("/sessions", headers=proxy_hdr)).status_code == 401
            assert (await client.get("/operator/status", headers=proxy_hdr)).status_code == 401

            # Rate limiting kicks in after repeated login failures -> 429.
            for _ in range(10):
                r = await client.post(
                    "/auth/login",
                    headers=proxy_hdr,
                    json={"username": "surz", "password": "bad"},
                )
                assert r.status_code == 401
            limited = await client.post(
                "/auth/login",
                headers=proxy_hdr,
                json={"username": "surz", "password": "bad"},
            )
            assert limited.status_code == 429
            assert "retry-after" in {k.lower() for k in limited.headers}
    finally:
        MemoryService.reset_forget_strikes()
        auth_store.close()
        chat_store.close()


async def test_operator_engagement_read_only_endpoint(tmp_path, monkeypatch):
    from utils import engagement, journal

    chat_store = ChatSessionStore(tmp_path / "chat_sessions.db")
    memory = MemoryService(str(tmp_path / "vectors.db"))
    MemoryService.reset_forget_strikes()

    app = FastAPI()
    app.include_router(
        create_bridge_router(
            lambda: memory,
            lambda: chat_store,
            embed_fn=_fake_embed,
            operator_api_key="op-secret",
        )
    )

    sample_state = {"slug": "blue.htb", "roe_note": "lab only", "armed_at": 1700000000.0}
    seen_calls: list[tuple[str | None, int]] = []

    monkeypatch.setattr(engagement, "current", lambda: sample_state)
    monkeypatch.setattr(
        engagement,
        "db_status",
        lambda: {
            "connected": True,
            "role": "gateway_lane",
            "server": "PostgreSQL 16",
            "backoff_window_s": 300.0,
            "spooled_rows": 0,
            "armed_engagement": "blue.htb",
            "reason": None,
        },
    )

    def _fake_recent(engagement_slug: str | None = None, limit: int = 50):
        seen_calls.append((engagement_slug, limit))
        return (
            [
                {
                    "entry_id": 7,
                    "ts": "2026-12-27T22:00:00+00:00",
                    "engagement": engagement_slug or "blue.htb",
                    "lane": "gateway_lane",
                    "tool_id": "auxiliaries.framework_status.framework_doctor",
                    "status": "ok",
                    "duration_s": 0.4,
                    "scratch_ref": None,
                    "result_digest": "ok",
                    "agent_id": "pi",
                    "scope_verdict": "unarmed",
                }
            ],
            None,
        )

    monkeypatch.setattr(journal, "recent_entries", _fake_recent)

    op_hdr = {"X-Operator-Key": "op-secret"}
    try:
        # Missing operator key -> 403.
        r_unauth = await _req(app, "GET", "/operator/engagement")
        assert r_unauth.status_code == 403

        # Default filters to the armed engagement slug.
        r_default = await _req(app, "GET", "/operator/engagement", headers=op_hdr)
        assert r_default.status_code == 200
        body = r_default.json()
        assert body["armed"] is True
        assert body["current"] == sample_state
        assert body["filter_slug"] == "blue.htb"
        assert body["history_error"] is None
        assert len(body["history"]) == 1
        assert body["history"][0]["entry_id"] == 7
        assert "args" not in body["history"][0]

        # Explicit slug override and all=true.
        r_slug = await _req(
            app, "GET", "/operator/engagement?slug=other.htb&limit=10", headers=op_hdr
        )
        assert r_slug.status_code == 200
        assert r_slug.json()["filter_slug"] == "other.htb"

        r_all = await _req(
            app, "GET", "/operator/engagement?all=true&limit=25", headers=op_hdr
        )
        assert r_all.status_code == 200
        assert r_all.json()["filter_slug"] is None
        assert seen_calls == [("blue.htb", 50), ("other.htb", 10), (None, 25)]

        # Degrades honestly when Postgres is down (HTTP 200, empty history + reason).
        monkeypatch.setattr(
            engagement,
            "db_status",
            lambda: {
                "connected": False,
                "role": "gateway_lane",
                "server": None,
                "backoff_window_s": 300.0,
                "spooled_rows": 3,
                "armed_engagement": "blue.htb",
                "reason": "connection refused",
            },
        )
        r_down = await _req(app, "GET", "/operator/engagement", headers=op_hdr)
        assert r_down.status_code == 200
        down_body = r_down.json()
        assert down_body["history"] == []
        assert down_body["history_error"] == "connection refused"
        assert len(seen_calls) == 3  # skipped recent_entries when disconnected
    finally:
        MemoryService.reset_forget_strikes()
        chat_store.close()


async def test_operator_hunt_ledger_endpoints(tmp_path, monkeypatch):
    from daharness import findings as findings_mod
    from utils import job_store as job_store_mod

    db_file = tmp_path / "ids.db"
    real_store = findings_mod.FindingStore(str(db_file))
    f1 = real_store.add(
        title="Reflected XSS",
        severity="P2",
        asset="https://example.test/search",
        cwe="CWE-79",
        evidence={"excerpt": "<script>alert(1)</script>"},
        repro=["GET /search?q=1"],
        tool_chain=["web_probe"],
    )
    f2 = real_store.add(
        title="Stale banner",
        severity="P4",
        asset="https://example.test/",
    )
    real_store.update_status(f2.id, "closed", closed_by="op", closed_reason="benign")
    u1 = real_store.add_unknown(
        question="Does admin accept reused creds?",
        domain="creds",
        asset="https://example.test/admin",
    )
    real_store.close()

    # Factory returning isolated temp FindingStore for each route call.
    _OriginalFindingStore = findings_mod.FindingStore
    monkeypatch.setattr(
        findings_mod,
        "FindingStore",
        lambda db_path=None: _OriginalFindingStore(str(db_file)),
    )

    class _FakeJobStore:
        def list_jobs(self, agent_id=None, limit=50):
            return [
                {
                    "job_id": "job-1",
                    "agent_id": "test-agent",
                    "tool": "auxiliaries.nmap.run_scan",
                    "status": "running",
                    "started": 1700000000.0,
                    "timed_out": False,
                    "log_file": "/tmp/job-1.log",
                }
            ]

        def stats(self):
            return {"total": 1, "running": 1}

    monkeypatch.setattr(job_store_mod, "get_store", lambda: _FakeJobStore())

    chat_store = ChatSessionStore(tmp_path / "chat_sessions.db")
    memory = MemoryService(str(tmp_path / "vectors.db"))
    app = FastAPI()
    app.include_router(
        create_bridge_router(
            lambda: memory,
            lambda: chat_store,
            embed_fn=_fake_embed,
            operator_api_key="op-secret",
        )
    )
    op_hdr = {"X-Operator-Key": "op-secret"}
    try:
        # All 3 routes fail closed without operator auth.
        for path in ("/operator/findings", "/operator/unknowns", "/operator/jobs"):
            assert (await _req(app, "GET", path)).status_code == 403

        rf = await _req(app, "GET", "/operator/findings?include_closed=false", headers=op_hdr)
        assert rf.status_code == 200
        fb = rf.json()
        assert fb["total"] == 2
        assert fb["open_count"] == 1
        assert [x["id"] for x in fb["findings"]] == [f1.id]

        rf_sev = await _req(
            app, "GET", "/operator/findings?severity=p2&asset=search", headers=op_hdr
        )
        assert rf_sev.status_code == 200
        assert [x["id"] for x in rf_sev.json()["findings"]] == [f1.id]

        rf_miss = await _req(app, "GET", "/operator/findings?severity=p1", headers=op_hdr)
        assert rf_miss.status_code == 200
        assert rf_miss.json()["findings"] == []

        ru = await _req(app, "GET", "/operator/unknowns", headers=op_hdr)
        assert ru.status_code == 200
        ub = ru.json()
        assert ub["open_count"] == 1
        assert ub["unknowns"][0]["id"] == u1.id

        rj = await _req(app, "GET", "/operator/jobs", headers=op_hdr)
        assert rj.status_code == 200
        jb = rj.json()
        assert jb["stats"]["running"] == 1
        assert jb["jobs"][0]["job_id"] == "job-1"

        # Failures must not leak raw exception details in response payloads.
        def _boom(db_path=None):
            raise RuntimeError("/secret/internal/path/ids.db permission denied")

        monkeypatch.setattr(findings_mod, "FindingStore", _boom)
        r_err = await _req(app, "GET", "/operator/findings", headers=op_hdr)
        assert r_err.status_code == 200
        err_body = r_err.json()
        assert err_body["error"] == "Failed to load findings."
        assert "/secret/internal" not in err_body["error"]
    finally:
        MemoryService.reset_forget_strikes()
        chat_store.close()


