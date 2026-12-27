"""Tests for scope-gate enforcement in auxiliaries/cert_tools.py."""

from __future__ import annotations

import ssl
from typing import Any

import pytest

from auxiliaries import cert_tools
from utils.scope_gate import ScopeGateError


class _FakeTLSSocket:
    def __init__(self, der: bytes = b"fake-der") -> None:
        self._der = der

    def __enter__(self) -> _FakeTLSSocket:
        return self

    def __exit__(self, *args: Any) -> bool:
        return False

    def getpeercert(self, binary_form: bool = False) -> bytes:
        assert binary_form is True
        return self._der

    def version(self) -> str:
        return "TLSv1.3"

    def cipher(self) -> tuple[str, str, int]:
        return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)


class _FakeRawSocket:
    def __enter__(self) -> _FakeRawSocket:
        return self

    def __exit__(self, *args: Any) -> bool:
        return False

    def settimeout(self, timeout: float) -> None:
        self.timeout = timeout


class _FakeSSLContext:
    def __init__(self, *, fail_once: Exception | None = None) -> None:
        self.fail_once = fail_once
        self.server_names: list[str] = []
        self.check_hostname = True
        self.verify_mode = ssl.CERT_REQUIRED

    def wrap_socket(self, sock: Any, server_hostname: str) -> _FakeTLSSocket:
        self.server_names.append(server_hostname)
        if self.fail_once is not None:
            exc = self.fail_once
            self.fail_once = None
            raise exc
        return _FakeTLSSocket()


def test_inspect_host_blocks_out_of_scope_without_connecting(monkeypatch):
    def _deny(target: str) -> tuple[bool, str]:
        return False, "target not in armed scope"

    def _boom(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("socket.create_connection must not be called when denied")

    monkeypatch.setattr("utils.scope_gate.check_scan", _deny)
    monkeypatch.setattr(cert_tools.socket, "create_connection", _boom)

    with pytest.raises(ScopeGateError, match="target not in armed scope"):
        cert_tools.inspect_host("out-of-scope.example.com")


def test_inspect_host_blocks_empty_host_without_connecting(monkeypatch):
    def _boom(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("socket.create_connection must not be called for empty host")

    monkeypatch.setattr(cert_tools.socket, "create_connection", _boom)

    with pytest.raises(ScopeGateError, match="empty host"):
        cert_tools.inspect_host("   ")


def test_inspect_host_allows_in_scope_and_preserves_sni_override(monkeypatch):
    checked: list[str] = []
    connected: list[tuple[str, int]] = []
    ctx = _FakeSSLContext()

    def _allow(target: str) -> tuple[bool, str]:
        checked.append(target)
        return True, "ok"

    def _connect(addr: tuple[str, int], timeout: float) -> _FakeRawSocket:
        connected.append(addr)
        return _FakeRawSocket()

    monkeypatch.setattr("utils.scope_gate.check_scan", _allow)
    monkeypatch.setattr(cert_tools.socket, "create_connection", _connect)
    monkeypatch.setattr(cert_tools.ssl, "create_default_context", lambda: ctx)
    monkeypatch.setattr(cert_tools, "_cert_fields", lambda der: {"subject": "CN=edge"})

    res = cert_tools.inspect_host("  10.10.10.10  ", port=8443, sni="vhost.cdn.example")
    assert checked == ["10.10.10.10"]
    assert connected == [("10.10.10.10", 8443)]
    assert ctx.server_names == ["vhost.cdn.example"]
    assert res["status"] == "ok"
    assert res["verification"] == "ok"
    assert res["endpoint"] == "10.10.10.10:8443"
    assert res["sni"] == "vhost.cdn.example"


def test_inspect_host_retries_lax_ctx_only_after_scope_passes(monkeypatch):
    verified_ctx = _FakeSSLContext(fail_once=ssl.SSLCertVerificationError("self-signed cert"))
    lax_ctx = _FakeSSLContext()

    monkeypatch.setattr("utils.scope_gate.check_scan", lambda target: (True, "ok"))
    monkeypatch.setattr(cert_tools.socket, "create_connection", lambda addr, timeout: _FakeRawSocket())
    monkeypatch.setattr(cert_tools.ssl, "create_default_context", lambda: verified_ctx)
    monkeypatch.setattr(cert_tools.ssl, "SSLContext", lambda proto: lax_ctx)
    monkeypatch.setattr(cert_tools, "_cert_fields", lambda der: {"subject": "CN=lab"})

    res = cert_tools.inspect_host("lab.local")
    assert res["status"] == "ok"
    assert res["verification"] == "failed"
    assert lax_ctx.check_hostname is False
    assert lax_ctx.verify_mode == ssl.CERT_NONE
