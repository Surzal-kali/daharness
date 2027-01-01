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
