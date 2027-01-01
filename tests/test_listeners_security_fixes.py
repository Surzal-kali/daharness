"""Regression tests for listeners/ Batch 1 critical security & bug fixes."""

import asyncio
import ctypes
import json
import struct
import subprocess
import sys
from pathlib import Path

import pytest

import listeners.collaborator as collab
import listeners.listening as listening
import listeners.raw_scan as raw_scan
import listeners.responder_analog as responder
import listeners.thebrain as tb
import utils.scope_gate as scope_gate


# --- collaborator.py: CRLF injection on /r/<id>?to= ---------------------------

@pytest.mark.parametrize(
    "query_to",
    [
        "https://example.com%0d%0aX-Injected:%20yes",
        "https://example.com%0aSet-Cookie:%20a=b",
        "https://example.com%0dLocation:%20https://evil.test",
        "https://example.com/%00bar",
        "http://",
        "javascript:alert(1)",
        "file:///etc/passwd",
    ],
)
def test_redirect_decision_rejects_crlf_and_bad_urls(query_to):
    c = collab.CollaboratorListener()
    c.active_ids["abcd1234"] = 1.0
    status, location, rid = c.redirect_decision(f"/r/abcd1234?to={query_to}")
    assert status == "200"
    assert location == ""
    assert rid == "abcd1234"


def test_redirect_decision_allows_valid_http_and_blocks_unminted():
    c = collab.CollaboratorListener()
    c.active_ids["abcd1234"] = 1.0
    assert c.redirect_decision("/r/abcd1234?to=https://example.com/p?x=1") == (
        "302",
        "https://example.com/p?x=1",
        "abcd1234",
    )
    assert c.redirect_decision("/r/deadbeef?to=https://example.com/") == ("404", "", "")


# --- thebrain.py: SCAN_TOOLS allowlist + fail-closed is_disabled --------------

def _make_event(event_type: str, payload: str, session_id: int = 1):
    ev = tb.FrameworkEvent()
    ev.event_type = event_type.encode()[:31]
    ev.session_id = session_id
    ev.data = payload.encode()[:1023]
    ev.data_len = len(payload)
    return ev


@pytest.mark.parametrize("bad_path", ["/tmp", "/etc", "../outside", "daharness"])
def test_scan_tools_event_rejects_outside_allowed_roots(monkeypatch, bad_path):
    called = []
    monkeypatch.setattr(tb, "scan_tools", lambda p: called.append(p) or "SCAN_COMPLETE|")
    ev = _make_event("SCAN_TOOLS", bad_path)
    out = asyncio.run(tb.dispatch(ev, full_payload=bad_path))
    assert out.startswith("ERROR: Scan path")
    assert called == []


def test_scan_tools_event_allows_subtree_and_empty_default(monkeypatch):
    called = []
    monkeypatch.setattr(tb, "scan_tools", lambda p: called.append(p) or "SCAN_COMPLETE|ok")
    ev = _make_event("SCAN_TOOLS", "listeners")
    out = asyncio.run(tb.dispatch(ev, full_payload="listeners"))
    assert out == "SCAN_COMPLETE|ok"
    assert len(called) == 1
    assert Path(called[0]) == tb._FRAMEWORK_ROOT / "listeners"

    called.clear()
    ev_empty = _make_event("SCAN_TOOLS", "")
    out_empty = asyncio.run(tb.dispatch(ev_empty, full_payload=""))
    assert "SCAN_COMPLETE|ok" in out_empty
    assert called
    assert all(tb._is_allowed_scan_path(Path(p)) for p in called)


def test_call_tool_fails_closed_when_is_disabled_errors(monkeypatch):
    invoked = []
    tb.registry.register("test.dummy_fail_closed", lambda: invoked.append(1) or "ran", "d")
    try:
        def _boom(_tool_id):
            raise RuntimeError("corrupt state")

        monkeypatch.setattr(scope_gate, "is_disabled", _boom)
        payload = "test.dummy_fail_closed|{}"
        ev = _make_event("CALL_TOOL", payload)
        out = json.loads(asyncio.run(tb.dispatch(ev, full_payload=payload)))
        assert out["status"] == "error"
        assert "fail-closed" in out["error"]
        assert invoked == []
    finally:
        tb.registry.tools.pop("test.dummy_fail_closed", None)
        tb.registry.metadata.pop("test.dummy_fail_closed", None)


# --- listening.py: send_to_brain no longer exposed as @framework_tool ---------

def test_send_to_brain_is_not_framework_tool():
    assert not getattr(listening.TCPListener.send_to_brain, "_is_framework_tool", False)


# --- responder_analog.py: NBNS blacklist + NTLMSSP UTF-16LE -------------------

def _make_nbns_query(name: str, suffix: int = 0x20) -> bytes:
    enc = responder.encode_netbios_name(name, suffix=suffix)
    header = struct.pack("!HHHHHH", 0x1234, 0x0110, 1, 0, 0, 0)
    return header + bytes([len(enc)]) + enc + b"\x00" + struct.pack("!HH", 0x20, 0x01)


@pytest.mark.parametrize("name", ["WPAD", "NODE1", "BOX-A", "SERVER0F"])
def test_nbns_question_name_preserves_trailing_hex_chars(name):
    eng = responder.PoisonEngine("nbns", "127.0.0.1", 137)
    decoded = eng._question_name(_make_nbns_query(name, suffix=0x20))
    assert decoded == name


def test_nbns_wpad_is_blocked():
    eng = responder.PoisonEngine("nbns", "127.0.0.1", 137)
    qname = eng._question_name(_make_nbns_query("WPAD", suffix=0x00))
    assert responder._should_poison(qname)[0] is False


def test_ntlmssp_challenge_uses_utf16le_and_canonical_av_ids():
    msg = responder.build_ntlmssp_challenge(b"\x11" * 8, target="TESTDOM")
    assert msg.startswith(b"NTLMSSP\x00")
    msg_type, tn_len, _tn_max, tn_off, flags = struct.unpack_from("<IHHII", msg, 8)
    assert msg_type == 2
    assert flags & 0x00000001  # NTLMSSP_NEGOTIATE_UNICODE
    assert msg[tn_off : tn_off + tn_len].decode("utf-16le") == "TESTDOM"

    ti_len, _ti_max, ti_off = struct.unpack_from("<HHI", msg, 40)
    raw_ti = msg[ti_off : ti_off + ti_len]
    av = {}
    pos = 0
    while pos + 4 <= len(raw_ti):
        av_id, av_len = struct.unpack_from("<HH", raw_ti, pos)
        pos += 4
        if av_id == 0:
            break
        av[av_id] = raw_ti[pos : pos + av_len].decode("utf-16le")
        pos += av_len

    assert av[2] == "TESTDOM"  # MsvAvNbDomainName
    assert av[4] == "TESTDOM"  # MsvAvDnsDomainName
    assert 1 in av and 3 in av
    assert av[1] == av[3]  # MsvAvNbComputerName / MsvAvDnsComputerName


# --- raw_scan.py & raw_scan.cpp -----------------------------------------------

@pytest.mark.parametrize("bad_port", [0, -1, 65536, True])
def test_syn_scan_rejects_invalid_port(monkeypatch, bad_port):
    monkeypatch.setattr(scope_gate, "check_scan", lambda _t: (True, ""))
    with pytest.raises(ValueError, match="port"):
        raw_scan.syn_scan("127.0.0.1", bad_port)


@pytest.mark.parametrize("bad_timeout", [0, -10, False])
def test_syn_scan_rejects_invalid_timeout(monkeypatch, bad_timeout):
    monkeypatch.setattr(scope_gate, "check_scan", lambda _t: (True, ""))
    with pytest.raises(ValueError, match="timeout_ms"):
        raw_scan.syn_scan("127.0.0.1", 80, timeout_ms=bad_timeout)


def test_syn_scan_reports_missing_library_cleanly(monkeypatch, tmp_path):
    monkeypatch.setattr(scope_gate, "check_scan", lambda _t: (True, ""))
    monkeypatch.setattr(raw_scan, "LIB_PATH", tmp_path / "does_not_exist.so")
    res = raw_scan.syn_scan("127.0.0.1", 80)
    assert res["status"] == "error"
    assert "raw_scan.so" in res["reason"]


def test_raw_scan_cpp_compiles_cleanly_and_validates_inputs(tmp_path):
    src = Path(__file__).resolve().parent.parent / "listeners" / "plugins" / "raw_scan.cpp"
    so_path = tmp_path / "raw_scan.so"
    proc = subprocess.run(
        ["g++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-o", str(so_path), str(src)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr

    lib = ctypes.CDLL(str(so_path))
    lib.raw_syn_scan.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint16, ctypes.c_int]
    lib.raw_syn_scan.restype = ctypes.c_int
    assert lib.raw_syn_scan(None, b"127.0.0.1", 80, 100) == -1
    assert lib.raw_syn_scan(b"not-an-ip", b"127.0.0.1", 80, 100) == -1
    assert lib.raw_syn_scan(b"127.0.0.1", b"127.0.0.1", 0, 100) == -1
    assert lib.raw_syn_scan(b"127.0.0.1", b"127.0.0.1", 80, 0) == -1


# --- Batch 2 regression tests -------------------------------------------------

def test_brain_control_blocks_force_for_non_operator():
    import listeners.brain_control as bc
    import listeners.execution_tracker as et

    tok = et.CURRENT_SESSION.set("42")
    try:
        res = asyncio.run(bc.kill_tool_execution("E-999", force=True))
        assert res["status"] == "Failed"
        assert "operator-only" in res["error"]
    finally:
        et.CURRENT_SESSION.reset(tok)


def test_execution_tracker_skips_ambiguous_sibling_child(monkeypatch):
    import listeners.execution_tracker as et

    tracker = et.ExecutionTracker()
    killed = []
    monkeypatch.setattr(et, "_descendants", lambda _pid: set())
    e1 = tracker.begin("tool.a", "1", "async")
    e2 = tracker.begin("tool.b", "2", "async")
    # Simulate a child spawned AFTER e2 started
    monkeypatch.setattr(et, "_descendants", lambda _pid: {55555})
    monkeypatch.setattr(et, "_is_zombie", lambda _pid: False)
    monkeypatch.setattr(et, "_pid_create_time", lambda _pid: tracker._running[e2]["started"] + 0.1)
    monkeypatch.setattr(et.os, "kill", lambda pid, sig: killed.append((pid, sig)))

    tok = et.CURRENT_SESSION.set("1")
    try:
        verdict = asyncio.run(tracker.kill(e1))
    finally:
        et.CURRENT_SESSION.reset(tok)
        tracker.finish(e2)

    assert verdict["status"] == "Success"
    assert verdict["ambiguous_children_skipped"] == [55555]
    assert killed == []


def test_call_tool_rejects_malformed_json_list_and_logs_metadata_only(capsys):
    secret = "SUPER_SECRET_PASSWORD_12345"
    tb.registry.register("test.echo_secret", lambda: {"pw": secret}, "d")
    try:
        bad_payload = "test.echo_secret|[1, 2"
        ev_bad = _make_event("CALL_TOOL", bad_payload)
        out_bad = json.loads(asyncio.run(tb.dispatch(ev_bad, full_payload=bad_payload)))
        assert out_bad["status"] == "error"
        assert "Malformed arguments" in out_bad["error"]

        ok_payload = "test.echo_secret|{}"
        ev_ok = _make_event("CALL_TOOL", ok_payload)
        out_ok = json.loads(asyncio.run(tb.dispatch(ev_ok, full_payload=ok_payload)))
        assert out_ok["status"] == "success"
        captured = capsys.readouterr().out
        assert secret not in captured
    finally:
        tb.registry.tools.pop("test.echo_secret", None)
        tb.registry.metadata.pop("test.echo_secret", None)


def test_call_tool_bad_ceiling_env_does_not_leak_tracker(monkeypatch):
    monkeypatch.setenv("BRAIN_EXEC_CEILING", "not-a-number")
    tb.registry.register("test.ceiling_env", lambda: "ok", "d")
    try:
        before = tb.EXECUTION_TRACKER.list_executions()["count"]
        payload = "test.ceiling_env|{}"
        ev = _make_event("CALL_TOOL", payload)
        out = json.loads(asyncio.run(tb.dispatch(ev, full_payload=payload)))
        assert out["status"] == "success"
        after = tb.EXECUTION_TRACKER.list_executions()["count"]
        assert after == before
    finally:
        tb.registry.tools.pop("test.ceiling_env", None)
        tb.registry.metadata.pop("test.ceiling_env", None)


def test_dispatch_tolerates_invalid_utf8_struct_bytes():
    ev = tb.FrameworkEvent()
    ev.event_type = b"\xff\xfe"
    ev.session_id = 1
    ev.data = b"\xff\xfe"
    ev.data_len = 2
    assert asyncio.run(tb.dispatch(ev)) is None


def test_untrusted_target_set_on_listener_and_collab_poll():
    assert getattr(listening.TCPListener.read_listener, "_untrusted_target", False) is True
    assert getattr(collab.collab_poll, "_untrusted_target", False) is True


def test_open_listener_closes_session_when_bind_fails(monkeypatch):
    tl = listening.TCPListener()
    before_ids = set(listening._sm.list_sessions()) if hasattr(listening._sm, "list_sessions") else None

    async def _fail_start(*_a, **_kw):
        raise OSError("address already in use")

    monkeypatch.setattr(asyncio, "start_server", _fail_start)
    with pytest.raises(OSError, match="address already in use"):
        asyncio.run(tl.open_listener("127.0.0.1", 0))

    if before_ids is not None:
        assert set(listening._sm.list_sessions()) == before_ids


def test_dns_response_handles_qtypes_and_rejects_malformed():
    def _dns_query(name: str, qtype: int) -> bytes:
        hdr = struct.pack("!HHHHHH", 0xABCD, 0x0100, 1, 0, 0, 0)
        q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
        return hdr + q + struct.pack("!HH", qtype, 1)

    a_resp = collab._build_dns_response(_dns_query("x.oob.lab", 1), "10.0.0.1")
    assert a_resp is not None and struct.unpack_from("!H", a_resp, 6)[0] == 1

    aaaa_resp = collab._build_dns_response(_dns_query("x.oob.lab", 28), "10.0.0.1")
    assert aaaa_resp is not None and struct.unpack_from("!H", aaaa_resp, 6)[0] == 0

    # Compression pointer in question section -> rejected
    bad = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01"
    assert collab._build_dns_response(bad, "10.0.0.1") is None


def test_collab_append_jsonl_creates_0600_file(monkeypatch, tmp_path):
    monkeypatch.setattr(collab, "resolve_workspace_root", lambda: tmp_path)
    collab.CallbackStore._append_jsonl({"proto": "http", "path": "/x"})
    hits = tmp_path / "scope" / "collab_hits.jsonl"
    assert hits.is_file()
    assert (hits.stat().st_mode & 0o777) == 0o600


def test_nbss_read_handles_eof_and_4byte_0x82_and_24bit_len():
    import socket

    s1, s2 = socket.socketpair()
    try:
        # 0x81 session request followed by truncated EOF -> returns None (no infinite loop)
        s2.sendall(b"\x81\x00\x00\x10" + b"ABC")
        s2.shutdown(socket.SHUT_WR)
        assert responder.SMB2CaptureSink._read_nbss(s1) is None
    finally:
        s1.close()
        s2.close()

    s1, s2 = socket.socketpair()
    try:
        # Valid 0x81 then 0x00 direct-hosted message -> sends 4-byte 0x82 0x00 0x00 0x00
        s2.sendall(b"\x81\x00\x00\x04abcd" + b"\x00\x00\x00\x04PING")
        s2.shutdown(socket.SHUT_WR)
        assert responder.SMB2CaptureSink._read_nbss(s1) == b"PING"
        assert s2.recv(4) == b"\x82\x00\x00\x00"
    finally:
        s1.close()
        s2.close()

    s1, s2 = socket.socketpair()
    try:
        # Oversized NBSS frame -> rejected
        s2.sendall(b"\x00\x7f\x00\x00")
        assert responder.SMB2CaptureSink._read_nbss(s1) is None
    finally:
        s1.close()
        s2.close()


def test_read_captures_zero_limit_returns_empty(monkeypatch, tmp_path):
    cap = tmp_path / "captures.jsonl"
    cap.write_text('{"a": 1}\n{"a": 2}\n', encoding="utf-8")
    monkeypatch.setattr(responder, "capture_file", lambda: cap)
    assert responder._read_captures(0) == []
    assert responder._read_captures(-5) == []
    assert len(responder._read_captures(1)) == 1


def test_four45_capable_respects_custom_port():
    ok, why = responder._four45_capable(bind_ip="127.0.0.1", port=0)
    assert ok is True, why


# --- Batch 3 regression tests -------------------------------------------------

def test_function_registry_evicts_non_default_sessions():
    reg = tb.FunctionRegistry()
    reg._max_instances = 16

    class Dummy:
        pass

    default_inst = reg.instance_for_session("0", Dummy)
    for sid in range(1, 25):
        reg.instance_for_session(str(sid), Dummy)
    assert len(reg._instances) <= 16
    assert ("0", reg._class_key(Dummy)) in reg._instances
    assert reg.instance_for_session("0", Dummy) is default_inst


def test_frameit_c_compiles_cleanly(tmp_path):
    src = Path(__file__).resolve().parent.parent / "listeners" / "plugins" / "frameit.c"
    so_path = tmp_path / "frameit.so"
    proc = subprocess.run(
        ["gcc", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-o", str(so_path), str(src)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_smb2_sink_stop_closes_active_client_sockets():
    import socket

    sink = responder.SMB2CaptureSink("127.0.0.1", 0)
    s1, s2 = socket.socketpair()
    try:
        sink._active_conns.add(s1)
        sink.stop()
        assert s1.fileno() == -1
        assert not sink._active_conns
    finally:
        s2.close()


def test_listeners_init_all_has_no_duplicates():
    import listeners

    assert len(listeners.__all__) == len(set(listeners.__all__))
