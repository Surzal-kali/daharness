"""Tests for WebSocket scope gating in auxiliaries/playwright_sidecar.py."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest

from auxiliaries import playwright_sidecar as sidecar
from utils import scope_gate


class _FakeWebSocketRoute:
    def __init__(self, url: str, *, async_close: bool = True) -> None:
        self.url = url
        self.async_close = async_close
        self.connected = False
        self.close_calls: list[tuple[Any, Any]] = []

    def connect_to_server(self) -> None:
        self.connected = True

    def close(self, *, code: int | None = None, reason: str | None = None):
        self.close_calls.append((code, reason))
        if self.async_close:
            async def _done() -> None:
                return None
            return _done()
        return None


class _FakeContext:
    def __init__(self, *, support_ws: bool = True) -> None:
        self.routes: list[tuple[Any, Any]] = []
        self.ws_routes: list[tuple[Any, Any]] = []
        if support_ws:
            self.route_web_socket = self._route_web_socket

    async def route(self, pattern: Any, handler: Any) -> None:
        self.routes.append((pattern, handler))

    async def _route_web_socket(self, pattern: Any, handler: Any) -> None:
        self.ws_routes.append((pattern, handler))


class _FakeBrowser:
    def __init__(self, ctx: _FakeContext) -> None:
        self._ctx = ctx

    async def new_context(self, **kwargs: Any) -> _FakeContext:
        return self._ctx


class _FakeChromium:
    def __init__(self, ctx: _FakeContext) -> None:
        self._ctx = ctx

    async def launch(self, **kwargs: Any) -> _FakeBrowser:
        return _FakeBrowser(self._ctx)


class _FakePW:
    def __init__(self, ctx: _FakeContext) -> None:
        self.chromium = _FakeChromium(ctx)

    async def start(self) -> _FakePW:
        return self


@pytest.fixture
def armed_ws_scope(state_root):
    scope_dir = state_root / "scope"
    scope_dir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "handle": "acme",
        "platform": "lab",
        "in_scope": [{"asset_type": "WILDCARD", "asset_identifier": "*.example.com"}],
        "out_of_scope_assets": [
            {"asset_type": "URL", "asset_identifier": "https://example.com/admin"}
        ],
    }
    (scope_dir / "lab_acme.json").write_text(json.dumps(manifest))
    scope_gate._CACHE.clear()
    res = scope_gate.arm("acme", platform="lab")
    assert res["ok"], res
    sidecar._BLOCKED.clear()
    yield state_root
    sidecar._BLOCKED.clear()
    scope_gate.disarm()
    scope_gate._CACHE.clear()


def test_ws_url_regex_matches_only_ws_schemes():
    assert sidecar._WS_URL_RE.search("ws://example.com/live")
    assert sidecar._WS_URL_RE.search("wss://example.com/live")
    assert sidecar._WS_URL_RE.search("WSS://EXAMPLE.COM/live")
    assert not sidecar._WS_URL_RE.search("http://example.com/ws")
    assert not sidecar._WS_URL_RE.search("https://example.com/ws")


def test_sidecar_start_registers_http_and_ws_routes(monkeypatch):
    ctx = _FakeContext(support_ws=True)
    monkeypatch.setattr(sidecar, "_HAS_PW", True)
    monkeypatch.setattr(sidecar, "async_playwright", lambda: _FakePW(ctx), raising=False)

    sc = sidecar.Sidecar()
    asyncio.run(sc.start())

    assert ctx.routes == [("**/*", sidecar._route_handler)]
    assert ctx.ws_routes == [(sidecar._WS_URL_RE, sidecar._ws_route_handler)]


def test_sidecar_start_fails_closed_without_route_web_socket(monkeypatch):
    ctx = _FakeContext(support_ws=False)
    monkeypatch.setattr(sidecar, "_HAS_PW", True)
    monkeypatch.setattr(sidecar, "async_playwright", lambda: _FakePW(ctx), raising=False)

    sc = sidecar.Sidecar()
    with pytest.raises(RuntimeError, match="route_web_socket"):
        asyncio.run(sc.start())


@pytest.mark.parametrize("async_close", [True, False])
def test_ws_route_handler_blocks_oos_host_and_path(armed_ws_scope, async_close):
    for url in ("wss://evil.test/exfil", "wss://example.com/admin/stream"):
        ws = _FakeWebSocketRoute(url, async_close=async_close)
        asyncio.run(sidecar._ws_route_handler(ws))

        assert ws.connected is False
        assert ws.close_calls == [(1008, "Blocked by scope gate")]

    assert [b["url"] for b in sidecar._BLOCKED] == [
        "wss://evil.test/exfil",
        "wss://example.com/admin/stream",
    ]
    assert all(b["type"] == "websocket" for b in sidecar._BLOCKED)


def test_ws_route_handler_connects_in_scope_socket(armed_ws_scope):
    for url in ("ws://example.com/socket", "wss://api.example.com/events"):
        ws = _FakeWebSocketRoute(url)
        asyncio.run(sidecar._ws_route_handler(ws))

        assert ws.connected is True
        assert ws.close_calls == []

    assert sidecar._BLOCKED == []


def test_scope_ok_fails_closed_on_exception_and_blocks_file_scheme(monkeypatch):
    def boom(_url: str):
        raise RuntimeError("gate-corrupt")

    monkeypatch.setattr("utils.scope_gate.check_scan", boom)
    ok, reason = sidecar._scope_ok("https://example.com/")
    assert ok is False
    assert "gate-check-error" in reason

    ok_file, reason_file = sidecar._scope_ok("file:///etc/passwd")
    assert ok_file is False
    assert "disallowed scheme" in reason_file


def test_gated_resource_types_and_service_workers_blocked(monkeypatch):
    captured_kwargs: dict[str, Any] = {}

    class _CapturingBrowser:
        async def new_context(self, **kwargs: Any) -> _FakeContext:
            captured_kwargs.update(kwargs)
            return _FakeContext(support_ws=True)

    class _CapturingChromium:
        async def launch(self, **kwargs: Any) -> _CapturingBrowser:
            return _CapturingBrowser()

    class _CapturingPW:
        chromium = _CapturingChromium()

        async def start(self) -> _CapturingPW:
            return self

    monkeypatch.setattr(sidecar, "_HAS_PW", True)
    monkeypatch.setattr(sidecar, "async_playwright", lambda: _CapturingPW(), raising=False)

    sc = sidecar.Sidecar()
    asyncio.run(sc.start())
    assert captured_kwargs.get("service_workers") == "block"
    assert {"eventsource", "ping", "websocket", "fetch", "xhr", "document"}.issubset(
        sidecar._GATED_RESOURCE_TYPES
    )


def test_read_json_exact_content_length_and_embedded_crlfcrlf():
    async def _run() -> dict[str, Any]:
        payload = json.dumps({"url": "https://example.com/", "note": "a\r\n\r\nb"}).encode()
        reader = asyncio.StreamReader()
        # Simulate fragmented TCP delivery across two chunks.
        reader.feed_data(payload[:15])
        reader.feed_data(payload[15:])
        reader.feed_eof()
        return await sidecar._read_json(reader, {"content-length": str(len(payload))})

    parsed = asyncio.run(_run())
    assert parsed == {"url": "https://example.com/", "note": "a\r\n\r\nb"}


def test_handle_enforces_host_origin_content_type_and_token(monkeypatch):
    monkeypatch.setattr(sidecar, "_AUTH_TOKEN", "secret-token-123")
    monkeypatch.setattr(sidecar, "_sidecar", None)

    async def _send(raw_req: bytes) -> str:
        reader = asyncio.StreamReader()
        reader.feed_data(raw_req)
        reader.feed_eof()
        written = bytearray()

        class _Writer:
            def write(self, data: bytes) -> None:
                written.extend(data)

            async def drain(self) -> None:
                return None

            def close(self) -> None:
                return None

            async def wait_closed(self) -> None:
                return None

        await sidecar._handle(reader, _Writer())  # type: ignore[arg-type]
        return written.decode()

    bad_host = asyncio.run(_send(b"GET /health HTTP/1.1\r\nHost: evil.rebind:8484\r\n\r\n"))
    assert bad_host.startswith("HTTP/1.1 403 Forbidden")

    bad_origin = asyncio.run(
        _send(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1:8484\r\nOrigin: https://evil.test\r\n\r\n")
    )
    assert bad_origin.startswith("HTTP/1.1 403 Forbidden")

    no_tok = asyncio.run(
        _send(b"POST /fetch HTTP/1.1\r\nHost: 127.0.0.1:8484\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
    )
    assert no_tok.startswith("HTTP/1.1 401 Unauthorized")

    bad_ctype = asyncio.run(
        _send(
            b"POST /fetch HTTP/1.1\r\nHost: 127.0.0.1:8484\r\n"
            b"X-Playwright-Token: secret-token-123\r\n"
            b"Content-Type: text/plain\r\nContent-Length: 2\r\n\r\n{}"
        )
    )
    assert bad_ctype.startswith("HTTP/1.1 415 Unsupported Media Type")

    bad_scheme = asyncio.run(
        _send(
            b"POST /fetch HTTP/1.1\r\nHost: 127.0.0.1:8484\r\n"
            b"X-Playwright-Token: secret-token-123\r\n"
            b"Content-Type: application/json\r\nContent-Length: 26\r\n\r\n"
            b'{"url":"file:///etc/pass"}'
        )
    )
    assert bad_scheme.startswith("HTTP/1.1 400 Bad Request")
    assert "http://" in bad_scheme


def test_route_handler_blocks_out_of_scope_redirect_hop(armed_ws_scope):
    actions: list[tuple[str, Any]] = []

    class _FakeResp:
        def __init__(self, status: int, headers: dict[str, str]) -> None:
            self.status = status
            self.headers = headers

    class _FakeReq:
        resource_type = "document"
        url = "https://example.com/go"
        headers: dict[str, str] = {}

    class _FakeRoute:
        async def fetch(self, **kwargs: Any) -> _FakeResp:
            actions.append(("fetch", kwargs))
            return _FakeResp(302, {"location": "http://169.254.169.254/latest/meta-data/"})

        async def abort(self, reason: str) -> None:
            actions.append(("abort", reason))

        async def fulfill(self, response: Any) -> None:
            actions.append(("fulfill", response))

        async def continue_(self, **kwargs: Any) -> None:
            actions.append(("continue", kwargs))

    asyncio.run(sidecar._route_handler(_FakeRoute(), _FakeReq()))
    assert actions[0] == ("fetch", {"max_redirects": 0})
    assert actions[1] == ("abort", "blockedbyclient")
    assert sidecar._BLOCKED[-1]["url"] == "http://169.254.169.254/latest/meta-data/"
