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
