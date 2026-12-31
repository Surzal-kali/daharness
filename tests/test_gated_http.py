"""Tests for streaming helpers in utils/gated_http.py and their callers."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import requests

from auxiliaries import cors_probe, web_probe
from payloads import js_recon
from utils import gated_http
from utils.scope_gate import ScopeGateError


class _FakeResponse:
    def __init__(
        self,
        url: str,
        status_code: int = 200,
        headers: dict[str, str] | None = None,
        chunks: list[bytes] | None = None,
        encoding: str | None = "utf-8",
        cookies: list[Any] | None = None,
    ) -> None:
        self.url = url
        self.status_code = status_code
        self.headers = headers or {}
        self._chunks = list(chunks or [])
        self.encoding = encoding
        self.cookies = cookies or []
        self.closed = False
        self.iter_calls = 0

    def iter_content(self, chunk_size: int = 1):
        self.iter_calls += 1
        yield from self._chunks

    @property
    def content(self) -> bytes:
        raise AssertionError("full .content accessed on streaming response")

    @property
    def text(self) -> str:
        raise AssertionError("full .text accessed on streaming response")

    def close(self) -> None:
        self.closed = True


class _FakeSession:
    def __init__(self, responses: dict[str, _FakeResponse]) -> None:
        self.responses = responses
        self.calls: list[dict[str, Any]] = []
        self.closed = False

    def get(self, url: str, **kwargs: Any) -> _FakeResponse:
        self.calls.append({"url": url, **kwargs})
        return self.responses[url]

    def close(self) -> None:
        self.closed = True


def _allow_all(url: str) -> tuple[bool, str]:
    return True, "ok"


def test_gated_get_stream_closes_redirects_and_owned_session(monkeypatch):
    r1 = _FakeResponse(
        "http://a.test/",
        status_code=302,
        headers={"Location": "http://b.test/final"},
    )
    r2 = _FakeResponse(
        "http://b.test/final",
        status_code=200,
        chunks=[b"hello ", b"world"],
    )
    fake_session = _FakeSession({r1.url: r1, r2.url: r2})
    monkeypatch.setattr(gated_http, "check_scan", _allow_all)
    monkeypatch.setattr(gated_http.requests, "Session", lambda: fake_session)

    with gated_http.gated_get_stream("http://a.test/") as (resp, hops):
        assert all(c["stream"] is True for c in fake_session.calls)
        assert all(c["allow_redirects"] is False for c in fake_session.calls)
        assert r1.closed is True
        assert r2.closed is False
        assert fake_session.closed is False
        assert [h["url"] for h in hops] == ["http://a.test/", "http://b.test/final"]
        data, truncated = gated_http.read_bounded(resp, max_bytes=32)
        assert data == b"hello world"
        assert truncated is False

    assert r2.closed is True
    assert fake_session.closed is True


def test_gated_get_stream_blocks_oos_redirect_and_cleans_up(monkeypatch):
    r1 = _FakeResponse(
        "http://in.test/",
        status_code=302,
        headers={"Location": "http://out.test/secret"},
    )
    fake_session = _FakeSession({r1.url: r1})

    def _gate(url: str) -> tuple[bool, str]:
        return (False, "out of scope") if "out.test" in url else (True, "ok")

    monkeypatch.setattr(gated_http, "check_scan", _gate)
    monkeypatch.setattr(gated_http.requests, "Session", lambda: fake_session)

    with pytest.raises(ScopeGateError, match="redirect hop 1"):
        with gated_http.gated_get_stream("http://in.test/"):
            raise AssertionError("should not yield on blocked hop")

    assert r1.closed is True
    assert fake_session.closed is True


def test_gated_get_stream_does_not_close_caller_session(monkeypatch):
    r = _FakeResponse("http://in.test/", chunks=[b"ok"])
    caller_session = _FakeSession({r.url: r})
    monkeypatch.setattr(gated_http, "check_scan", _allow_all)

    with gated_http.gated_get_stream("http://in.test/", session=caller_session) as (resp, _):
        assert resp is r

    assert r.closed is True
    assert caller_session.closed is False


def test_read_bounded_exact_and_truncated():
    exact = _FakeResponse("http://a.test/", chunks=[b"ab", b"cd"])
    data, truncated = gated_http.read_bounded(exact, max_bytes=4)
    assert data == b"abcd"
    assert truncated is False

    exact_plus_empty = _FakeResponse("http://a.test/", chunks=[b"abcd", b""])
    data, truncated = gated_http.read_bounded(exact_plus_empty, max_bytes=4)
    assert data == b"abcd"
    assert truncated is False

    over_next_chunk = _FakeResponse("http://a.test/", chunks=[b"abcd", b"e"])
    data, truncated = gated_http.read_bounded(over_next_chunk, max_bytes=4)
    assert data == b"abcd"
    assert truncated is True

    over_same_chunk = _FakeResponse("http://a.test/", chunks=[b"abc", b"defg"])
    data, truncated = gated_http.read_bounded(over_same_chunk, max_bytes=5)
    assert data == b"abcde"
    assert truncated is True


def test_read_bounded_deadline(monkeypatch):
    times = iter([10.0, 20.0])
    monkeypatch.setattr(gated_http.time, "monotonic", lambda: next(times))
    resp = _FakeResponse("http://slow.test/", chunks=[b"a", b"b"])

    with pytest.raises(requests.exceptions.ReadTimeout):
        gated_http.read_bounded(resp, max_bytes=10, max_seconds=5.0)


def test_stream_to_file_caps_bytes_and_accepts_path_or_str(tmp_path: Path):
    resp = _FakeResponse(
        "http://a.test/file",
        headers={"Content-Length": "999"},
        chunks=[b"01234", b"56789", b"abcde"],
    )
    dest = tmp_path / "out.bin"
    info = gated_http.stream_to_file(resp, dest, chunk_size=4, max_bytes=8)

    assert dest.read_bytes() == b"01234567"
    assert info == {
        "path": str(dest),
        "bytes_written": 8,
        "truncated": True,
        "timed_out": False,
        "content_length": "999",
    }

    resp2 = _FakeResponse("http://a.test/small", chunks=[b"xyz"])
    dest2 = tmp_path / "small.bin"
    info2 = gated_http.stream_to_file(resp2, str(dest2), max_bytes=8)
    assert dest2.read_bytes() == b"xyz"
    assert info2["truncated"] is False
    assert info2["timed_out"] is False


def test_web_probe_streams_head_and_uses_content_length(monkeypatch):
    big_chunk = b"x" * (web_probe._HEAD_BYTES + 1024)
    html_head = b"<html><head><title>  Streamed Title  </title></head><body>"
    r = _FakeResponse(
        "http://target.test/",
        headers={"Server": "nginx", "Content-Length": "500000"},
        chunks=[html_head, big_chunk],
    )
    fake_session = _FakeSession({r.url: r})
    monkeypatch.setattr(gated_http, "check_scan", _allow_all)
    monkeypatch.setattr(gated_http.requests, "Session", lambda: fake_session)

    res, err = web_probe._fetch_one("http://target.test/", timeout=5.0, insecure=False)
    assert err is None
    assert res is not None
    assert res["title"] == "Streamed Title"
    assert res["length"] == 500000
    assert res["truncated"] is True
    assert res["server"] == "nginx"
    assert r.closed is True
    assert fake_session.closed is True


def test_js_recon_rejects_oversized_body_while_streaming(monkeypatch):
    r = _FakeResponse(
        "http://target.test/app.js",
        chunks=[b"a" * js_recon._MAX_BODY_BYTES, b"b"],
    )
    fake_session = _FakeSession({r.url: r})
    monkeypatch.setattr(gated_http, "check_scan", _allow_all)
    monkeypatch.setattr(gated_http.requests, "Session", lambda: fake_session)

    text, status, err = js_recon._fetch("http://target.test/app.js", timeout=5.0, insecure=False)
    assert text is None
    assert status == 200
    assert err == "body-too-large"
    assert r.closed is True
    assert fake_session.closed is True


def test_cors_probe_never_reads_body(monkeypatch):
    r = _FakeResponse(
        "http://target.test/api",
        headers={
            "access-control-allow-origin": "https://evil.example.com",
            "access-control-allow-credentials": "true",
        },
        chunks=[b"huge-body"],
    )
    fake_session = _FakeSession({r.url: r})
    monkeypatch.setattr("utils.scope_gate.check_scan", _allow_all)
    monkeypatch.setattr(gated_http, "check_scan", _allow_all)
    monkeypatch.setattr(gated_http.requests, "Session", lambda: fake_session)

    out = cors_probe.check_cors("http://target.test/api")
    assert out["status"] == "Success"
    assert r.iter_calls == 0
    assert r.closed is True
    assert fake_session.closed is True
    assert out["probes"][0]["acao"] == "https://evil.example.com"
    assert out["probes"][0]["acac"] == "true"


def test_cors_probe_check_security_headers_case_insensitive(monkeypatch):
    r = _FakeResponse(
        "https://target.test/final",
        status_code=200,
        headers={
            "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
            "strict-transport-security": "max-age=31536000",
        },
        chunks=[b"huge-body"],
    )
    fake_session = _FakeSession({"http://target.test/api": r})
    monkeypatch.setattr("utils.scope_gate.check_scan", _allow_all)
    monkeypatch.setattr(gated_http, "check_scan", _allow_all)
    monkeypatch.setattr(gated_http.requests, "Session", lambda: fake_session)

    out = cors_probe.check_security_headers("http://target.test/api")
    assert out["status"] == "Success"
    assert out["status_code"] == 200
    assert out["final_url"] == "https://target.test/final"
    assert "Content-Security-Policy" in out["present"]
    assert "Strict-Transport-Security" in out["present"]
    # frame-ancestors in CSP satisfies clickjacking check -> X-Frame-Options suppressed.
    assert all(m["header"] != "X-Frame-Options" for m in out["missing"])
    assert r.iter_calls == 0
    assert r.closed is True
    assert fake_session.closed is True
