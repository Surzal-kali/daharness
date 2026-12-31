"""Tests for stale include/exclude replacement in auxiliaries/_zap_scope_sync.py."""

from __future__ import annotations

import json
from typing import Any

import pytest

from auxiliaries import _zap_scope_sync
from utils import scope_gate


class _FakeZAP:
    def __init__(self) -> None:
        self.contexts: dict[str, dict[str, list[str]]] = {}
        self.mode = "standard"
        self.calls: list[tuple[str, Any]] = []

    def _context_exists(self, name: str) -> bool:
        return name in self.contexts

    def context_new(self, name: str) -> None:
        self.contexts.setdefault(name, {"includes": [], "excludes": []})

    def context_include(self, name: str, regex: str) -> None:
        self.contexts[name]["includes"].append(regex)
        self.calls.append(("include", regex))

    def context_exclude(self, name: str, regex: str) -> None:
        self.contexts[name]["excludes"].append(regex)
        self.calls.append(("exclude", regex))

    def context_set_regexs(
        self, name: str, includes: list[str], excludes: list[str]
    ) -> None:
        self.contexts[name] = {
            "includes": list(includes),
            "excludes": list(excludes),
        }
        self.calls.append(("set_regexs", (list(includes), list(excludes))))

    def set_mode(self, mode: str) -> None:
        self.mode = mode

    def get_mode(self) -> str:
        return self.mode


@pytest.fixture
def acme_scope(state_root):
    scope_dir = state_root / "scope"
    scope_dir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "handle": "acme",
        "platform": "lab",
        "in_scope": [{"asset_type": "DOMAIN", "asset_identifier": "keep.example.com"}],
        "out_of_scope_assets": [
            {"asset_type": "URL", "asset_identifier": "https://keep.example.com/admin"}
        ],
    }
    (scope_dir / "lab_acme.json").write_text(json.dumps(manifest))
    scope_gate._CACHE.clear()
    res = scope_gate.arm("acme", platform="lab")
    assert res["ok"], res
    yield scope_dir
    scope_gate.disarm()
    scope_gate._CACHE.clear()


def test_sync_protect_scope_replaces_stale_includes_and_excludes(acme_scope):
    zap = _FakeZAP()
    assert scope_gate.add_ip("10.0.0.9", "stale.example.com")["ok"]
    assert scope_gate.add_host("vhost.example.com", "10.0.0.9")["ok"]

    first = _zap_scope_sync.sync_protect_scope(zap)
    assert first["status"] == "Success"
    ctx_name = first["context"]
    assert any("stale\\.example\\.com" in rx for rx in zap.contexts[ctx_name]["includes"])
    assert any("vhost\\.example\\.com" in rx for rx in zap.contexts[ctx_name]["includes"])
    assert zap.mode == "protect"

    # Remove the blessed IP (cascades the vhost blessing) and re-sync.
    assert scope_gate.remove_ip("10.0.0.9")["ok"]
    second = _zap_scope_sync.sync_protect_scope(zap)
    assert second["status"] == "Success"
    inc = zap.contexts[ctx_name]["includes"]
    exc = zap.contexts[ctx_name]["excludes"]

    assert not any("10\\.0\\.0\\.9" in rx for rx in inc)
    assert not any("stale\\.example\\.com" in rx for rx in inc)
    assert not any("vhost\\.example\\.com" in rx for rx in inc)
    assert any("keep\\.example\\.com" in rx for rx in inc)
    assert any("keep\\.example\\.com" in rx and "/admin" in rx for rx in exc)
    assert not any(kind in ("include", "exclude") for kind, _ in zap.calls)


def test_sync_protect_scope_replaces_removed_manifest_assets(acme_scope):
    zap = _FakeZAP()
    manifest_path = acme_scope / "lab_acme.json"
    _zap_scope_sync.sync_protect_scope(zap)
    ctx_name = "framework-armed-acme"

    updated = {
        "handle": "acme",
        "platform": "lab",
        "in_scope": [{"asset_type": "DOMAIN", "asset_identifier": "new.example.com"}],
        "out_of_scope_assets": [],
    }
    manifest_path.write_text(json.dumps(updated))
    scope_gate._CACHE.clear()

    res = _zap_scope_sync.sync_protect_scope(zap)
    assert res["status"] == "Success"
    inc = zap.contexts[ctx_name]["includes"]
    exc = zap.contexts[ctx_name]["excludes"]
    assert not any("keep\\.example\\.com" in rx for rx in inc)
    assert any("new\\.example\\.com" in rx for rx in inc)
    assert exc == []


def test_url_asset_regex_does_not_match_attacker_suffix_or_sibling_path(acme_scope):
    import re

    manifest_path = acme_scope / "lab_acme.json"
    manifest = {
        "handle": "acme",
        "platform": "lab",
        "in_scope": [
            {"asset_type": "URL", "asset_identifier": "https://example.com"},
            {"asset_type": "URL", "asset_identifier": "https://api.example.com/v1/"},
        ],
        "out_of_scope_assets": [
            {"asset_type": "URL", "asset_identifier": "https://example.com/admin"},
        ],
    }
    manifest_path.write_text(json.dumps(manifest))
    scope_gate._CACHE.clear()

    zap = _FakeZAP()
    res = _zap_scope_sync.sync_protect_scope(zap)
    assert res["status"] == "Success"

    ctx = zap.contexts["framework-armed-acme"]
    inc_res = [re.compile(rx) for rx in ctx["includes"]]
    exc_res = [re.compile(rx) for rx in ctx["excludes"]]

    def _matches(patterns, url):
        return any(p.fullmatch(url) for p in patterns)

    # Exact origin URL asset: allow origin/paths/queries/fragments, block suffix & userinfo hosts.
    for ok_url in (
        "https://example.com",
        "https://example.com/",
        "https://example.com/app",
        "https://example.com?q=1",
        "https://example.com#top",
        "https://api.example.com/v1",
        "https://api.example.com/v1/",
        "https://api.example.com/v1/users",
    ):
        assert _matches(inc_res, ok_url), f"expected include match for {ok_url}"

    for bad_url in (
        "https://example.com.attacker.test",
        "https://example.com.attacker.test/",
        "https://example.com.attacker.test/app",
        "https://example.com@attacker.test/",
        "https://api.example.com/v10/users",
    ):
        assert not _matches(inc_res, bad_url), f"must not include {bad_url}"

    # OOS path rule matches /admin subtree without matching /administrator.
    for oos_url in (
        "https://example.com/admin",
        "https://example.com/admin/",
        "https://example.com/admin/panel",
        "https://example.com/admin?x=1",
    ):
        assert _matches(exc_res, oos_url), f"expected exclude match for {oos_url}"
    assert not _matches(exc_res, "https://example.com/administrator")
    assert not _matches(exc_res, "https://example.com.attacker.test/admin")


def test_zap_client_context_set_regexs_encodes_json_arrays():
    from auxiliaries.zap import ZAPClient

    sent: list[tuple[str, dict[str, Any]]] = []
    client = ZAPClient.__new__(ZAPClient)
    client._get = lambda view, **params: sent.append((view, params))  # type: ignore[method-assign]

    client.context_set_regexs("ctx", ["https://a\\.test/.*"], ["https://a\\.test/admin.*"])
    assert sent == [
        (
            "context/action/setContextRegexs",
            {
                "contextName": "ctx",
                "incRegexs": json.dumps(["https://a\\.test/.*"]),
                "excRegexs": json.dumps(["https://a\\.test/admin.*"]),
            },
        )
    ]


def test_host_patterns_multilevel_and_authority_confusion(acme_scope):
    import re

    manifest = {
        "handle": "acme",
        "platform": "lab",
        "in_scope": [
            {"asset_type": "WILDCARD", "asset_identifier": "*.example.com."},
            {"asset_type": "IP_ADDRESS", "asset_identifier": "203.0.113.10"},
        ],
        "out_of_scope_assets": [
            {"asset_type": "DOMAIN", "asset_identifier": "oos.example.com"},
            {"asset_type": "URL", "asset_identifier": "https://example.com/admin"},
        ],
    }
    (acme_scope / "lab_acme.json").write_text(json.dumps(manifest))
    scope_gate._CACHE.clear()

    zap = _FakeZAP()
    res = _zap_scope_sync.sync_protect_scope(zap)
    assert res["status"] == "Success"

    ctx = zap.contexts["framework-armed-acme"]
    inc = [re.compile(rx) for rx in ctx["includes"]]
    exc = [re.compile(rx) for rx in ctx["excludes"]]

    assert any(p.fullmatch("https://a.b.example.com/path") for p in inc)
    assert any(p.fullmatch("https://203.0.113.10:8443/api") for p in inc)
    assert not any(p.fullmatch("https://evil/a.example.com/bar") for p in inc)
    assert not any(p.fullmatch("https://evil@a.example.com/") for p in inc)
    assert not any(p.fullmatch("https://notexample.com/") for p in inc)

    assert any(p.fullmatch("https://a.b.oos.example.com/") for p in exc)
    assert any(p.fullmatch("HTTPS://EXAMPLE.COM:443/admin/panel") for p in exc)


def test_raw_request_gate_targets_header_only_and_conflict():
    # Absolute-form URI takes priority over Host header; both are returned on conflict.
    conflict = (
        "GET http://evil.example/admin HTTP/1.1\r\n"
        "Host: in-scope.example\r\n"
        "\r\n"
    )
    targets = _zap_scope_sync.raw_request_gate_targets(conflict)
    assert targets == [
        "http://evil.example/admin",
        "https://in-scope.example/admin",
    ]
    assert _zap_scope_sync._host_from_raw_request(conflict) == "evil.example"

    # Host: appearing only in the body must never be read.
    body_spoof = (
        "GET http://evil.example/ HTTP/1.1\r\n"
        "\r\n"
        "Host: in-scope.example\r\n"
    )
    assert _zap_scope_sync.raw_request_gate_targets(body_spoof) == ["http://evil.example/"]
    assert _zap_scope_sync._host_from_raw_request(body_spoof) == "evil.example"

    # Origin-form request keeps path for path-scoped OOS URL checks.
    origin = "GET /admin/panel?x=1 HTTP/1.1\nHost: example.com:8443\n\n"
    assert _zap_scope_sync.raw_request_gate_targets(origin) == [
        "https://example.com:8443/admin/panel?x=1"
    ]


def test_zap_client_sends_api_key_in_header_and_redacts_errors():
    from auxiliaries.zap import ZAPClient

    seen: list[dict[str, Any]] = []

    class _Resp:
        ok = True
        status_code = 200
        text = "{}"

        def json(self) -> dict[str, Any]:
            return {"ok": True}

    class _Sess:
        def get(self, url: str, params: dict[str, Any], headers: dict[str, str], timeout: float):
            seen.append({"url": url, "params": dict(params), "headers": dict(headers)})
            return _Resp()

    client = ZAPClient.__new__(ZAPClient)
    client.base = "http://127.0.0.1:8080"
    client.api_key = "super-secret-zap-key"
    client.session = _Sess()  # type: ignore[assignment]
    client._action_session = _Sess()  # type: ignore[assignment]

    assert client._get("core/view/version") == {"ok": True}
    assert seen[0]["headers"] == {"X-ZAP-API-Key": "super-secret-zap-key"}
    assert "apikey" not in seen[0]["params"]

    redacted = client._redact_secret(
        "Failed http://127.0.0.1:8080/JSON/core?apikey=super-secret-zap-key&x=1"
    )
    assert "super-secret-zap-key" not in redacted
    assert "apikey=***" in redacted
