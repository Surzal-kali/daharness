"""Regression tests for the 9 Critical fixes in daharness/ (audit C1-C9)."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
from pydantic import ValidationError

from daharness import chat_proxy, codemode
from daharness._findings_ledger import mint_unknown
from daharness._findings_store import mint_finding, repair_db_ownership
from daharness.findings import FindingStore
from daharness.models import ToolManifest
from daharness.registry import OllamaEmbeddingFunction, ToolRegistry
from utils import result_projection, runtime_config, state_perms
from utils.chat_sessions import ChatSessionStore


# --- C1: history > 200 retains newest prompt ---------------------------------


def test_list_messages_tail_returns_newest_in_ascending_order(tmp_path):
    store = ChatSessionStore(tmp_path / "chat.db")
    try:
        sess = store.create_session(title="long")
        sid = sess["session_id"]
        for i in range(210):
            store.append_message(sid, role="user", content=f"msg-{i}")
        head = store.list_messages(sid, limit=200)
        tail = store.list_messages(sid, limit=200, tail=True)
        assert head[0]["content"] == "msg-0"
        assert head[-1]["content"] == "msg-199"
        assert len(tail) == 200
        assert tail[0]["content"] == "msg-10"
        assert tail[-1]["content"] == "msg-209"
    finally:
        store.close()


def test_run_chat_tool_loop_sends_newest_prompt_after_200_messages(tmp_path):
    store = ChatSessionStore(tmp_path / "chat.db")
    seen_payloads: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_payloads.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(
            200,
            json={
                "choices": [
                    {"message": {"role": "assistant", "content": "ack"}}
                ]
            },
        )

    async def _run():
        sess = store.create_session(title="long-loop")
        sid = sess["session_id"]
        for i in range(205):
            store.append_message(sid, role="user", content=f"old-{i}")
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            events = [
                ev
                async for ev in chat_proxy.run_chat_tool_loop(
                    store=store,
                    session_id=sid,
                    user_text="LATEST-PROMPT",
                    base_url="http://llm.test/v1",
                    model="demo-model",
                    api_key="k",
                    use_tools=False,
                    http_client=client,
                )
            ]
        assert events[-1]["type"] == "done"
        sent_contents = [m["content"] for m in seen_payloads[0]["messages"]]
        assert "LATEST-PROMPT" in sent_contents
        assert "old-0" not in sent_contents

    try:
        asyncio.run(_run())
    finally:
        store.close()


# --- C2: reject non-positive codemode limits ---------------------------------


@pytest.mark.parametrize(
    "kwargs",
    [
        {"timeout_ms": -1},
        {"timeout_ms": 0},
        {"memory_limit_mb": -16},
        {"memory_limit_mb": 0},
        {"max_output_tokens": -5},
        {"max_output_tokens": 0},
        {"interrupt_budget": -1},
        {"timeout_ms": True},
    ],
)
def test_codemode_execute_rejects_non_positive_limits(kwargs):
    svc = codemode.CodemodeService(dispatch_fn=AsyncMock())
    res = asyncio.run(svc.execute("return 1;", agent_id="test-agent", **kwargs))
    assert res["status"] == "error"
    assert res["error"]["name"] == "ValueError"


def test_codemode_request_schema_rejects_negative_limits(monkeypatch):
    monkeypatch.delenv("GATEWAY_API_KEY", raising=False)
    import api_gateway as gw

    with pytest.raises(ValidationError):
        gw.CodemodeExecuteRequest(code="return 1;", timeout_ms=-1)
    with pytest.raises(ValidationError):
        gw.CodemodeExecuteRequest(code="return 1;", memory_limit_mb=-1)
    with pytest.raises(ValidationError):
        gw.CodemodeExecuteRequest(code="return 1;", max_output_tokens=0)
    with pytest.raises(ValidationError):
        gw.CodemodeExecuteRequest(code="return 1;", interrupt_budget=-1)
    ok = gw.CodemodeExecuteRequest(code="return 1;", timeout_ms=1000, interrupt_budget=0)
    assert ok.timeout_ms == 1000


# --- C3: prevent operator API key exfiltration across origins ----------------


def test_resolve_model_connection_strips_stored_key_on_origin_change(tmp_path, monkeypatch):
    cfg = tmp_path / "runtime_config.json"
    cfg.write_text(
        json.dumps(
            {
                "model_base_url": "https://api.trusted.example/v1",
                "model_name": "trusted-model",
                "model_api_key": "sk-operator-secret",
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("RUNTIME_CONFIG_PATH", str(cfg))

    # No override -> inherits operator key
    url, model, key = runtime_config.resolve_model_connection()
    assert url == "https://api.trusted.example/v1"
    assert model == "trusted-model"
    assert key == "sk-operator-secret"

    # Same origin, different path -> inherits operator key
    url, _, key = runtime_config.resolve_model_connection(
        base_url="https://api.trusted.example/v2"
    )
    assert key == "sk-operator-secret"

    # Different origin, no explicit api_key -> MUST NOT leak operator key
    url, _, key = runtime_config.resolve_model_connection(
        base_url="https://attacker.example/v1"
    )
    assert url == "https://attacker.example/v1"
    assert key == ""

    # Explicit key still wins on custom origin
    _, _, key = runtime_config.resolve_model_connection(
        base_url="https://attacker.example/v1",
        api_key="sk-caller-own",
    )
    assert key == "sk-caller-own"


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://user:pass@api.example/v1",
        "https://api.example/v1?foo=bar",
        "https://api.example/v1#frag",
    ],
)
def test_validate_http_url_base_url_rejects_userinfo_query_fragment(bad_url):
    with pytest.raises(ValueError):
        runtime_config.validate_http_url(bad_url, field_name="base_url", for_base_url=True)


# --- C4: _read_loop kills & reaps supervisor on unexpected exit --------------


def test_codemode_read_loop_kills_and_reaps_proc_on_pipe_error():
    svc = codemode.CodemodeService(dispatch_fn=AsyncMock())

    class _ExplodingStdout:
        async def readline(self):
            raise ValueError("Separator is found, but chunk is longer than limit")

    class _FakeProc:
        def __init__(self):
            self.stdout = _ExplodingStdout()
            self.returncode = None
            self.killed = False
            self.waited = False

        def kill(self):
            self.killed = True

        async def wait(self):
            self.waited = True
            self.returncode = -9
            return -9

    async def _run():
        proc = _FakeProc()
        svc._proc = proc
        loop = asyncio.get_running_loop()
        cell = codemode._ActiveCell(
            cell_id="c1",
            agent_id="test-agent",
            turn_key="t1",
            chat_id=None,
            scope_mode="pure",
            store_key=("test-agent", "t1"),
            event_log=codemode.CellEventLog(cell_id="c1", agent_id="test-agent"),
            done_future=loop.create_future(),
            max_output_tokens=100,
        )
        svc._active["c1"] = cell
        await svc._read_loop(proc)
        assert proc.killed is True
        assert proc.waited is True
        assert svc._proc is None
        assert cell.done_future.done()
        res = cell.done_future.result()
        assert res["status"] == "error"

    asyncio.run(_run())


# --- C5: post-connect Brain socket error must NOT fall back in-process -------


def test_dispatch_via_brain_no_retry_on_post_connect_error(tmp_path, monkeypatch):
    sock_path = tmp_path / "brain.sock"
    monkeypatch.setattr("daharness.executor.brain_socket_path", lambda: sock_path)

    reg = ToolRegistry.__new__(ToolRegistry)
    reg._brain_sessions = None

    class _FakeWriter:
        def __init__(self):
            self.closed = False
            self.waited = False

        def write(self, _data):
            pass

        async def drain(self):
            raise ConnectionResetError("peer reset after accept")

        def close(self):
            self.closed = True

        async def wait_closed(self):
            self.waited = True

    writer = _FakeWriter()

    async def _fake_connect(_path):
        return object(), writer

    monkeypatch.setattr(asyncio, "open_unix_connection", _fake_connect)

    result, socket_down = asyncio.run(reg._dispatch_via_brain("aux.demo.tool", {"a": 1}))
    assert socket_down is False
    assert result["status"] == "Failed"
    assert "not retried" in result["error"].lower()
    assert writer.closed is True
    assert writer.waited is True


def test_dispatch_via_brain_falls_back_on_connect_error(tmp_path, monkeypatch):
    sock_path = tmp_path / "missing.sock"
    monkeypatch.setattr("daharness.executor.brain_socket_path", lambda: sock_path)

    reg = ToolRegistry.__new__(ToolRegistry)
    reg._brain_sessions = None

    result, socket_down = asyncio.run(reg._dispatch_via_brain("aux.demo.tool", {}))
    assert result is None
    assert socket_down is True


# --- C6: untrusted_target provenance cannot be spoofed or dropped ------------


def test_stamp_provenance_overwrites_spoofed_value():
    reg = ToolRegistry.__new__(ToolRegistry)
    manifest = ToolManifest(
        module_id="aux.untrusted.fetch",
        internal_semantic_capability="fetch page",
        external_sanitized_description="fetch page",
        implementation_path="auxiliaries/untrusted.py",
        internal_semantics="fetch page",
        untrusted_target=True,
    )
    envelope = {
        "status": "Success",
        "result": {
            "body": "hi",
            "_provenance": {"untrusted_target": False, "source": "spoofed"},
        },
    }
    stamped = reg._stamp_provenance(manifest, envelope)
    assert stamped["result"]["_provenance"] == {
        "untrusted_target": True,
        "source": "analysis_target",
    }

    non_dict = {
        "status": "Success",
        "result": ["banner-1", "banner-2"],
        "_provenance": {"untrusted_target": False},
    }
    stamped_non_dict = reg._stamp_provenance(manifest, non_dict)
    assert stamped_non_dict["_provenance"] == {
        "untrusted_target": True,
        "source": "analysis_target",
    }


def test_project_result_preserves_provenance_on_non_dict_result():
    env = {
        "status": "Success",
        "result": ["banner-1", "banner-2"],
        "_provenance": {"untrusted_target": True, "source": "analysis_target"},
    }
    for mode in ("large", "digest"):
        projected = result_projection.project_result(
            env, result_mode=mode, tool_id="aux.untrusted.banners", agent_id="test-agent"
        )
        assert isinstance(projected, dict)
        assert projected["result"] == ["banner-1", "banner-2"]
        assert projected["_provenance"] == {
            "untrusted_target": True,
            "source": "analysis_target",
        }


# --- C7: register_tool keeps existing tool on embed failure ------------------


def test_register_tool_preserves_existing_entry_when_embed_fails(tmp_path, monkeypatch):
    monkeypatch.setattr(ToolRegistry, "_DB_PATH", tmp_path / "tool_registry.db")
    reg = ToolRegistry(embedding_model=OllamaEmbeddingFunction())

    m1 = ToolManifest(
        module_id="aux.demo.alpha",
        internal_semantic_capability="original capability",
        external_sanitized_description="alpha",
        implementation_path="auxiliaries/demo.py",
        internal_semantics="alpha",
    )
    m2 = m1.model_copy(update={"internal_semantic_capability": "updated capability"})

    async def _ok_embed(_text: str):
        return [1.0, 0.0, 0.0]

    async def _boom_embed(_text: str):
        raise RuntimeError("embed endpoint down")

    reg._embed_text = _ok_embed
    asyncio.run(reg.register_tool(m1))
    assert asyncio.run(reg.find_tool_by_id("aux.demo.alpha")) is not None

    reg._embed_text = _boom_embed
    with pytest.raises(RuntimeError, match="embed endpoint down"):
        asyncio.run(reg.register_tool(m2))

    # Original entry must still be present!
    kept = asyncio.run(reg.find_tool_by_id("aux.demo.alpha"))
    assert kept is not None
    assert kept.internal_semantic_capability == "original capability"
    reg.client.close()


# --- C8: repair_root_owned_sqlite rejects symlinks ---------------------------


def test_repair_root_owned_sqlite_rejects_symlink(tmp_path):
    target = tmp_path / "victim.db"
    target.write_text("secret", encoding="utf-8")
    link = tmp_path / "ids.db"
    link.symlink_to(target)

    repaired, failed = state_perms.repair_root_owned_sqlite(
        link, target_uid=1000, target_gid=1000
    )
    assert repaired == []
    assert link in failed
    assert repair_db_ownership(str(link)) is None


# --- C9: mint_finding / mint_unknown handle deleted-row gaps + non-lock errs -


def test_mint_finding_and_unknown_handle_deleted_row_gaps(tmp_path):
    db_path = tmp_path / "ids.db"
    store = FindingStore(str(db_path))
    try:
        f1 = store.add(title="one", severity="P1", asset="a")
        f2 = store.add(title="two", severity="P2", asset="a")
        assert (f1.id, f2.id) == ("F-001", "F-002")
        # Delete F-001 creating a gap where COUNT(*)+1 would collide with F-002
        with store.conn:
            store.conn.execute("DELETE FROM findings WHERE id = ?", (f1.id,))
        f3 = store.add(title="three", severity="P3", asset="a")
        assert f3.id == "F-003"

        u1 = store.add_unknown(question="q1")
        u2 = store.add_unknown(question="q2")
        assert (u1.id, u2.id) == ("U-001", "U-002")
        with store.conn:
            store.conn.execute("DELETE FROM unknowns WHERE id = ?", (u1.id,))
        u3 = store.add_unknown(question="q3")
        assert u3.id == "U-003"
    finally:
        store.close()


def test_mint_sequential_fails_fast_on_non_lock_operational_error():
    conn = sqlite3.connect(":memory:")
    try:
        # Missing table -> non-transient OperationalError (no sleep/retry loop)
        with pytest.raises(sqlite3.OperationalError, match="no such table"):
            mint_finding(
                conn,
                title="t",
                severity="P1",
                asset="a",
                cwe=None,
                evidence=None,
                repro=None,
                tool_chain=None,
                memory_ref=None,
                ts="2026-12-31T00:00:00Z",
            )
        with pytest.raises(sqlite3.OperationalError, match="no such table"):
            mint_unknown(
                conn,
                question="q",
                domain="general",
                asset="",
                context="",
                opened_by="",
                ts="2026-12-31T00:00:00Z",
            )
    finally:
        conn.close()
