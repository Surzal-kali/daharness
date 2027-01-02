"""Regression tests for daharness Cluster B fixes ([R11]-[R15], [R17], [R19])."""

from __future__ import annotations

import asyncio
import json
import subprocess
from types import SimpleNamespace

import pytest

from constants import TransportType
from daharness import executor as executor_mod
from daharness import preflight
from daharness.executor import ExecutorMixin, _brain_pack_message, _init_brain_session_state
from daharness.models import ToolManifest


def _make_exec() -> ExecutorMixin:
    class _Exec(ExecutorMixin):
        @staticmethod
        def _ensure_valid_manifest(m):
            return m

        @staticmethod
        def _resolve_script_path(p):
            return p

    ex = _Exec()
    ex._tool_instances = {}
    _init_brain_session_state(ex)
    return ex


def _install_fake_brain(monkeypatch, payload: dict | str):
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    frame = _brain_pack_message(raw.encode())

    class _Reader:
        def __init__(self, buf: bytes):
            self._buf = buf

        async def readexactly(self, n: int) -> bytes:
            out, self._buf = self._buf[:n], self._buf[n:]
            return out

    class _Writer:
        def write(self, _d: bytes) -> None:
            pass

        async def drain(self) -> None:
            pass

        def close(self) -> None:
            pass

        async def wait_closed(self) -> None:
            pass

    async def _fake_open(_path: str):
        return _Reader(frame), _Writer()

    monkeypatch.setattr(asyncio, "open_unix_connection", _fake_open)


# --- [R11] Brain not-found matching requires exact string & no error_type ----


def test_dispatch_via_brain_does_not_fallback_on_substring_or_error_type(monkeypatch):
    ex = _make_exec()

    # Substring in a real tool error -> must NOT fall back (returns dict).
    _install_fake_brain(
        monkeypatch,
        {"status": "error", "error": "upstream said: target not found in registry"},
    )
    res, down, reached = asyncio.run(ex._dispatch_via_brain_checked("aux.demo.tool", {}))
    assert res is not None and res["status"] == "Failed"
    assert down is False and reached is True

    # Exact string WITH error_type -> must NOT fall back.
    _install_fake_brain(
        monkeypatch,
        {
            "status": "error",
            "error_type": "RuntimeError",
            "error": "Tool aux.demo.tool not found in registry.",
        },
    )
    res2, down2, reached2 = asyncio.run(ex._dispatch_via_brain_checked("aux.demo.tool", {}))
    assert res2 is not None and res2["status"] == "Failed"
    assert down2 is False and reached2 is True

    # Exact string from listeners/thebrain.py:949 with no error_type -> fallback.
    _install_fake_brain(
        monkeypatch,
        {"status": "error", "error": "Tool aux.demo.tool not found in registry."},
    )
    res3, down3, reached3 = asyncio.run(ex._dispatch_via_brain_checked("aux.demo.tool", {}))
    assert res3 is None and down3 is False and reached3 is False


# --- [R12] scope disable check fails closed on exception ---------------------


def test_execute_tool_inner_fails_closed_when_scope_check_raises(monkeypatch):
    ex = _make_exec()
    manifest = ToolManifest(
        module_id="aux.demo.sc",
        internal_semantic_capability="sc",
        external_sanitized_description="sc",
        implementation_path="aux.demo.sc",
        internal_semantics="sc",
        transport=TransportType.BRAIN_DISPATCH,
    )

    def _boom(_tid: str):
        raise RuntimeError("scope file unreadable")

    monkeypatch.setattr("utils.scope_gate.is_disabled", _boom)
    res = asyncio.run(
        ex._execute_tool_inner(
            manifest,
            {},
            session_id="test-agent",
            resolved_agent_id="test-agent",
            agent_provenance="declared",
        )
    )
    assert res["status"] == "Failed"
    assert res["error_type"] == "ScopeGateError"
    assert res["disabled"] is True


# --- [R13] _execute_local_script arg shaping, stdin, timeout, Failed status --


def test_execute_local_script_flags_values_keys_stdin_and_errors(monkeypatch):
    ex = _make_exec()
    seen: dict = {}

    def _fake_run(cmd, **kwargs):
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    monkeypatch.setenv("LOCAL_SCRIPT_TIMEOUT", "42")

    res = asyncio.run(
        ex._execute_local_script(
            "/tmp/fake.py",
            {"verbose": True, "dry_run": False, "opt": "-sV", "target": "10.0.0.1"},
        )
    )
    assert res["status"] == "Success"
    assert seen["cmd"][2:] == ["--verbose", "--opt=-sV", "--target", "10.0.0.1"]
    assert seen["kwargs"]["stdin"] is subprocess.DEVNULL
    assert seen["kwargs"]["timeout"] == 42.0

    # Invalid key rejected with Failed status.
    bad = asyncio.run(ex._execute_local_script("/tmp/fake.py", {"--evil": "x"}))
    assert bad["status"] == "Failed" and bad["return_code"] == -1

    # Timeout includes "status": "Failed".
    def _timeout_run(cmd, **_kwargs):
        raise subprocess.TimeoutExpired(cmd, 1)

    monkeypatch.setattr(subprocess, "run", _timeout_run)
    timed_out = asyncio.run(ex._execute_local_script("/tmp/fake.py", {}))
    assert timed_out["status"] == "Failed" and timed_out["return_code"] == -1


# --- [R14] object coercion validates pair lists without crashing -------------


def test_preflight_object_coercion_rejects_bad_list_items():
    manifest = SimpleNamespace(
        module_id="aux.demo.obj",
        parameters={
            "properties": {"headers": {"type": "object"}},
            "required": [],
        },
    )
    for bad in ([1, 2], ["ab"], [["only_one"]], [["a", "b"], "junk"]):
        rej = preflight.validate_against_manifest({"headers": bad}, manifest)
        assert rej is not None and rej["status"] == "Rejected"

    args = {"headers": [["X-Test", "1"], ("Accept", "*/*")]}
    assert preflight.validate_against_manifest(args, manifest) is None
    assert args["headers"] == {"X-Test": "1", "Accept": "*/*"}


# --- [R15] strict case-sensitive unknown keys & no underscore bypass ---------


def test_preflight_rejects_wrong_case_and_underscore_keys():
    manifest = SimpleNamespace(
        module_id="aux.demo.strict",
        parameters={
            "properties": {"target": {"type": "string"}, "ports": {"type": "integer"}},
            "required": ["target"],
        },
    )
    rej_case = preflight.validate_against_manifest(
        {"target": "10.0.0.1", "Ports": "80"}, manifest
    )
    assert rej_case is not None and rej_case["status"] == "Rejected"

    rej_under = preflight.validate_against_manifest(
        {"target": "10.0.0.1", "_secret": 1}, manifest
    )
    assert rej_under is not None and rej_under["status"] == "Rejected"


# --- [R17] normalize_arguments stamps real tool_id instead of raw payload ----


def test_normalize_arguments_uses_tool_id_not_raw_payload():
    args, rej = preflight.normalize_arguments("not-json-secret", tool_id="aux.real.tool")
    assert args is None
    assert rej["tool_id"] == "aux.real.tool"

    args2, rej2 = preflight.normalize_arguments(
        {"big": "x" * (preflight.MAX_ARG_STR_LEN + 1)},
        tool_id="aux.real.tool",
    )
    assert args2 is None
    assert rej2["tool_id"] == "aux.real.tool"


# --- [R19] _EXECUTED_LANE cleared before imports & skipped on connect timeout -


def test_executed_lane_not_stamped_on_connect_timeout_and_cleared_before_import(monkeypatch):
    ex = _make_exec()

    async def _timeout(_coro, _timeout):
        _coro.close()
        raise TimeoutError()

    monkeypatch.setattr(asyncio, "wait_for", _timeout)
    token = executor_mod._EXECUTED_LANE.set("")
    try:
        res = asyncio.run(ex._execute_brain_tool("aux.demo.timeout", {}))
        assert res["status"] == "Failed"
        assert executor_mod._EXECUTED_LANE.get("") == ""

        # Even if utils.journal raises during lazy import, _EXECUTED_LANE is cleared.
        executor_mod._EXECUTED_LANE.set("brain_lane")
        import builtins
        real_import = builtins.__import__

        def _fail_journal(name, *a, **kw):
            if name == "utils.journal":
                raise ImportError("no journal")
            return real_import(name, *a, **kw)

        monkeypatch.setattr(builtins, "__import__", _fail_journal)
        manifest = SimpleNamespace(
            module_id="aux.demo.t",
            transport=TransportType.BRAIN_DISPATCH,
            untrusted_target=False,
        )
        ex._journal_dispatch(manifest, {}, {"status": "Success"}, "ok", 0.1, "0")
        assert executor_mod._EXECUTED_LANE.get("") == ""
    finally:
        executor_mod._EXECUTED_LANE.reset(token)
