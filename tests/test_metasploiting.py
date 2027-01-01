"""Hermetic unit tests for payloads/metasploiting.py fixes."""

from __future__ import annotations

import asyncio
import importlib
import os
import sys
import time
from types import SimpleNamespace

import pytest


class _FakeModule:
    def __init__(self, options=None, moptions=None, payloads=None, target=0, defaults=None):
        self.options = list(options or [])
        self._moptions = dict(moptions or {})
        self.payloads = list(payloads or [])
        self.target = target
        self._store = dict(defaults or {})
        self.runoptions = {}

    def __getitem__(self, key):
        return self._store[key]

    def __setitem__(self, key, val):
        self._store[key] = val
        self.runoptions[key] = val

    def execute(self):
        return {"job_id": 1, "uuid": "u1"}


class _FakeSession:
    def __init__(self, chunks):
        self._chunks = list(chunks)
        self.written = []
        self.stopped = False

    def write(self, data):
        self.written.append(data)

    def read(self):
        if self._chunks:
            return self._chunks.pop(0)
        return ""

    def stop(self):
        self.stopped = True


def _make_client(fake_rpc):
    import payloads.metasploiting as msf

    c = msf.MetasploitClient()
    c.client = fake_rpc
    return c


def test_import_does_not_override_env(monkeypatch):
    monkeypatch.setenv("MSGRPC_PASSWORD", "keep-this-sentinel")
    import payloads.metasploiting as msf

    importlib.reload(msf)
    assert os.environ["MSGRPC_PASSWORD"] == "keep-this-sentinel"


def test_env_helpers_fallback_on_invalid(monkeypatch):
    import payloads.metasploiting as msf

    monkeypatch.setenv("_TEST_INT", "not-an-int")
    monkeypatch.setenv("_TEST_FLOAT", "not-a-float")
    assert msf._env_int("_TEST_INT", 42) == 42
    assert msf._env_float("_TEST_FLOAT", 3.5) == 3.5


def test_session_sort_key_handles_non_numeric():
    import payloads.metasploiting as msf

    assert sorted(["10", "2", "abc", "1"], key=msf._session_sort_key) == [
        "1",
        "2",
        "10",
        "abc",
    ]


def test_dispatch_metasploit_marked_untrusted_target():
    import payloads.metasploiting as msf

    assert getattr(msf.MetasploitClient.dispatch_metasploit, "_untrusted_target", False) is True


def test_dispatch_rejects_malformed_module_path(monkeypatch):
    monkeypatch.setattr("utils.scope_gate.is_armed", lambda: False)
    c = _make_client(SimpleNamespace())
    res = asyncio.run(c.dispatch_metasploit("no_slash", "exploit", {}))
    assert isinstance(res, dict) and res["status"] == "Failed"
    assert "Expected 'type/name'" in res["error"]


def test_execute_rejects_start_handler_with_multi_handler(monkeypatch):
    monkeypatch.setattr("utils.scope_gate.is_armed", lambda: False)
    fake_rpc = SimpleNamespace(sessions=SimpleNamespace(list={}))
    c = _make_client(fake_rpc)
    res = asyncio.run(
        c.dispatch_metasploit("exploit/multi/handler", "exploit", {"PAYLOAD": "php/reverse_php"}, start_handler=True)
    )
    assert "cannot be combined" in res


def test_execute_skips_payload_mod_when_no_handler_and_coerces_lport(monkeypatch):
    import payloads.metasploiting as msf

    monkeypatch.setattr(msf, "MSF_SESSION_POLL_SECONDS", 0.05)
    monkeypatch.setattr(msf, "MSF_SESSION_POLL_INTERVAL", 0.01)
    monkeypatch.setattr("utils.scope_gate.is_armed", lambda: False)

    used = []
    called_runopts = {}
    exploit_mod = _FakeModule(
        options=["RHOSTS", "AutoCheck", "ForceExploit"],
        payloads=["cmd/unix/reverse_perl"],
    )

    def fake_use(mtype, mname):
        used.append((mtype, mname))
        return exploit_mod

    def fake_call(method, args):
        called_runopts.update(args[2])
        return {"job_id": 7, "uuid": None}

    fake_rpc = SimpleNamespace(
        modules=SimpleNamespace(use=fake_use),
        sessions=SimpleNamespace(list={}),
        call=fake_call,
    )
    c = _make_client(fake_rpc)
    res = asyncio.run(
        c.dispatch_metasploit(
            "exploit/unix/test/demo",
            "exploit",
            {"RHOSTS": "127.0.0.1", "PAYLOAD": "cmd/unix/reverse_perl", "LHOST": "127.0.0.1", "LPORT": "4444"},
            start_handler=False,
        )
    )
    assert "job_id=7" in res
    assert ("payload", "cmd/unix/reverse_perl") not in used
    assert called_runopts["LPORT"] == 4444
    assert isinstance(called_runopts["LPORT"], int)


def test_execute_forwards_handler_defaults_into_runopts(monkeypatch):
    import payloads.metasploiting as msf

    monkeypatch.setattr(msf, "MSF_SESSION_POLL_SECONDS", 0.05)
    monkeypatch.setattr(msf, "MSF_SESSION_POLL_INTERVAL", 0.01)
    monkeypatch.setattr("utils.scope_gate.is_armed", lambda: False)

    exploit_mod = _FakeModule(
        options=["RHOSTS", "DisablePayloadHandler"],
        payloads=["cmd/unix/reverse_perl"],
    )
    payload_mod = _FakeModule(
        options=["LHOST", "LPORT"],
        moptions={"LPORT": {"type": "integer"}},
        defaults={"LHOST": "10.0.0.9", "LPORT": 5555},
    )
    calls = []

    def fake_use(mtype, _mname):
        return payload_mod if mtype == "payload" else exploit_mod

    def fake_call(method, args):
        calls.append(args)
        return {"job_id": 9, "uuid": None}

    fake_rpc = SimpleNamespace(
        modules=SimpleNamespace(use=fake_use),
        sessions=SimpleNamespace(list={}),
        call=fake_call,
    )
    c = _make_client(fake_rpc)
    res = asyncio.run(
        c.dispatch_metasploit(
            "exploit/unix/test/demo",
            "exploit",
            {"RHOSTS": "127.0.0.1", "PAYLOAD": "cmd/unix/reverse_perl"},
            start_handler=True,
        )
    )
    assert "job_id=9" in res
    exploit_call_opts = [a[2] for a in calls if a[1] == "unix/test/demo"][0]
    assert exploit_call_opts["LHOST"] == "10.0.0.9"
    assert exploit_call_opts["LPORT"] == 5555


def test_set_payload_warns_stateless_and_coerces():
    payload_mod = _FakeModule(
        options=["LHOST", "LPORT"],
        moptions={"LPORT": {"type": "integer"}},
    )
    fake_rpc = SimpleNamespace(modules=SimpleNamespace(use=lambda _t, _n: payload_mod))
    c = _make_client(fake_rpc)
    res = asyncio.run(c.set_payload("cmd/unix/reverse_perl", {"LPORT": "4444"}))
    assert "NOT saved globally" in res
    assert payload_mod["LPORT"] == 4444


def test_interact_and_close_reject_wrong_handle_kind():
    c = _make_client(SimpleNamespace(sessions=SimpleNamespace(list={})))
    r1 = asyncio.run(c.interact_session("ssh:sess-0001", "id"))
    r2 = asyncio.run(c.close_msf_session("ssh:sess-0001"))
    assert r1["status"] == "Failed" and "not an 'msf' session" in r1["error"]
    assert r2["status"] == "Failed" and "not an 'msf' session" in r2["error"]


def test_interact_session_posix_ignores_echoed_sentinel(monkeypatch):
    import payloads.metasploiting as msf

    monkeypatch.setattr(msf, "MSF_INTERACT_INITIAL_WAIT", 0.01)
    monkeypatch.setattr(msf, "MSF_INTERACT_POLL_INTERVAL", 0.01)
    monkeypatch.setattr(msf, "MSF_INTERACT_MAX_WAIT", 1.0)
    monkeypatch.setattr(msf.secrets, "token_hex", lambda _n: "deadbeef")

    sentinel = "__CMD_EXIT_deadbeef__"
    sess = _FakeSession([
        f"id; echo {sentinel}_$?_\n",  # echoed input arrives first
        "uid=0(root)\n",
        f"{sentinel}_0_\n",
    ])
    fake_rpc = SimpleNamespace(
        sessions=SimpleNamespace(
            list={"1": {"type": "shell", "platform": "linux"}},
            session=lambda _sid: sess,
        )
    )
    c = _make_client(fake_rpc)
    res = asyncio.run(c.interact_session("msf:1", "id"))
    assert res == "[SUCCESS exit=0] uid=0(root)"


def test_interact_session_windows_uses_errorlevel(monkeypatch):
    import payloads.metasploiting as msf

    monkeypatch.setattr(msf, "MSF_INTERACT_INITIAL_WAIT", 0.01)
    monkeypatch.setattr(msf, "MSF_INTERACT_POLL_INTERVAL", 0.01)
    monkeypatch.setattr(msf, "MSF_INTERACT_MAX_WAIT", 1.0)
    monkeypatch.setattr(msf.secrets, "token_hex", lambda _n: "cafebabe")

    sentinel = "__CMD_EXIT_cafebabe__"
    sess = _FakeSession([f"access denied\n{sentinel}_1_\n"])
    fake_rpc = SimpleNamespace(
        sessions=SimpleNamespace(
            list={"2": {"type": "shell", "desc": "Command shell Windows"}},
            session=lambda _sid: sess,
        )
    )
    c = _make_client(fake_rpc)
    res = asyncio.run(c.interact_session("msf:2", "dir C:\\secret"))
    assert "%ERRORLEVEL%" in sess.written[0]
    assert res == "[FAILED exit=1] access denied"


def test_index_modules_and_get_options_return_failed_envelope_on_error():
    def boom(*_a, **_kw):
        raise RuntimeError("rpc exploded")

    fake_rpc = SimpleNamespace(modules=SimpleNamespace(search=boom, use=boom))
    c = _make_client(fake_rpc)
    r1 = asyncio.run(c.index_modules(module_name="vsftpd"))
    r2 = asyncio.run(c.get_options("exploit/unix/ftp/vsftpd_234_backdoor"))
    assert r1["status"] == "Failed" and "rpc exploded" in r1["error"]
    assert r2["status"] == "Failed" and "rpc exploded" in r2["error"]


def test_index_modules_does_not_block_event_loop():
    def slow_search(_q):
        time.sleep(0.15)
        return [{"fullname": "exploit/test/demo", "name": "Demo"}]

    fake_rpc = SimpleNamespace(modules=SimpleNamespace(search=slow_search))
    c = _make_client(fake_rpc)

    async def runner():
        ticks = 0

        async def ticker():
            nonlocal ticks
            for _ in range(5):
                await asyncio.sleep(0.02)
                ticks += 1

        t_task = asyncio.create_task(ticker())
        res = await c.index_modules(module_name="demo")
        await t_task
        return res, ticks

    res, ticks = asyncio.run(runner())
    assert res["returned"] == 1
    assert ticks == 5


def test_open_msf_log_uses_nofollow(monkeypatch):
    import payloads.metasploiting as msf

    seen = []

    def fake_open(path, flags, mode):
        seen.append((path, flags, mode))
        raise OSError("nope")

    monkeypatch.setattr(msf.os, "open", fake_open)
    assert msf._open_msf_log() is None
    assert len(seen) == 2
    if hasattr(os, "O_NOFOLLOW"):
        assert all(flags & os.O_NOFOLLOW for _, flags, _ in seen)
