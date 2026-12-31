"""Hermetic regression smoke tests for auxiliaries/ Cluster 1 crash fixes."""

from __future__ import annotations

import json
import ssl
from typing import Any
from urllib.parse import urlparse

import pytest

from auxiliaries import archived_urls, ssrf_probe, tls_info
from listeners.collaborator import CollaboratorListener


def test_archived_urls_uses_cdx_endpoint(monkeypatch):
    seen: list[str] = []

    class _Resp:
        status_code = 200

        def json(self) -> list[list[str]]:
            return [
                ["original", "timestamp", "statuscode", "mimetype"],
                ["https://example.com/backup.zip", "20240101000000", "200", "application/zip"],
                ["https://example.com/search?q=test", "20240102000000", "200", "text/html"],
            ]

    def fake_get(url: str, **kwargs: Any) -> _Resp:
        seen.append(url)
        return _Resp()

    monkeypatch.setattr("utils.scope_gate.check_scan", lambda _url: (True, "ok"))
    monkeypatch.setattr(archived_urls.requests, "get", fake_get)

    out = archived_urls.archived_urls("example.com", limit=10)
    assert out["status"] == "Success"
    assert len(seen) == 1
    assert seen[0].startswith(archived_urls._CDX_ENDPOINT + "?")
    assert out["archived"] == 2
    assert len(out["interesting_files"]) == 1
    assert len(out["param_urls"]) == 1


@pytest.mark.parametrize("public_mode", [True, False])
def test_ssrf_probe_redirect_to_accepted_by_collaborator(monkeypatch, public_mode: bool):
    listener = CollaboratorListener()
    gen = listener.generate()
    cid = gen["id"]
    target_redirect = "http://169.254.169.254/latest/meta-data/"
    captured_urls: list[str] = []

    class _FakeCollabMod:
        _PUBLIC_BASE_URL = "https://oob.example.test/collab" if public_mode else ""
        _COLLAB_DOMAIN = "oob.lab"

        @staticmethod
        def collab_generate() -> str:
            payload = {
                "id": cid,
                "mode": "public" if public_mode else "subdomain",
                "base": "https://oob.example.test/collab" if public_mode else "",
                "dns_name": f"{cid}.oob.lab",
            }
            return json.dumps(payload)

        @staticmethod
        def collab_poll(since: float = 0.0, id: str = "") -> str:
            return "[]"

    class _FakeResp:
        status_code = 200
        url = "https://target.test/fetch"
        headers: dict[str, str] = {}
        encoding = "utf-8"
        content = b"ok"
        text = "ok"

        def close(self) -> None:
            pass

    def fake_gated_request(method: str, url: str, **kwargs: Any) -> tuple[_FakeResp, list[Any]]:
        captured_urls.append(url)
        return _FakeResp(), []

    monkeypatch.setattr("utils.scope_gate.check_scan", lambda _url: (True, "ok"))
    monkeypatch.setattr("utils.gated_http.gated_request", fake_gated_request)
    monkeypatch.setattr(ssrf_probe, "_try_collab", lambda: _FakeCollabMod)
    monkeypatch.setattr(ssrf_probe.time, "sleep", lambda _s: None)

    out = ssrf_probe.scan_ssrf(
        "https://target.test/fetch?url=FUZZ",
        redirect_to=target_redirect,
        max_payloads=5,
    )
    assert out["status"] == "Success"
    redirect_payloads = [r for r in out["results"] if r["category"] == "redirect_oob"]
    assert len(redirect_payloads) == 1
    r_url = redirect_payloads[0]["payload"]
    parsed = urlparse(r_url)
    path_and_query = f"{parsed.path}?{parsed.query}"

    # Must NOT emit double "to=to=" and must use a minted id in active_ids.
    assert "?to=to=" not in path_and_query
    assert listener.redirect_decision(path_and_query) == ("302", target_redirect, cid)


def test_tls_info_loads_default_cas_when_verified(monkeypatch):
    seen_contexts: list[ssl.SSLContext] = []

    class _FakeTLSSock:
        def __enter__(self) -> _FakeTLSSock:
            return self

        def __exit__(self, *args: Any) -> bool:
            return False

        def getpeercert(self, binary_form: bool = False) -> bytes:
            return b"fake-der"

        def version(self) -> str:
            return "TLSv1.3"

        def cipher(self) -> tuple[str, str, int]:
            return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

    class _FakeRawSock:
        def __enter__(self) -> _FakeRawSock:
            return self

        def __exit__(self, *args: Any) -> bool:
            return False

    real_create_default_context = ssl.create_default_context

    def tracking_default_context(*args: Any, **kwargs: Any) -> ssl.SSLContext:
        ctx = real_create_default_context(*args, **kwargs)
        seen_contexts.append(ctx)

        def fake_wrap(sock: Any, server_hostname: str | None = None) -> _FakeTLSSock:
            return _FakeTLSSock()

        ctx.wrap_socket = fake_wrap  # type: ignore[method-assign]
        return ctx

    monkeypatch.setattr("utils.scope_gate.check_scan", lambda _url: (True, "ok"))
    monkeypatch.setattr(tls_info.ssl, "create_default_context", tracking_default_context)
    monkeypatch.setattr(tls_info.socket, "gethostbyname", lambda _h: "93.184.216.34")
    monkeypatch.setattr(tls_info.socket, "create_connection", lambda *_a, **_kw: _FakeRawSock())
    monkeypatch.setattr(
        tls_info,
        "_parse_cert",
        lambda _der: {"days_to_expiry": 90, "expiring_soon": False},
    )
    monkeypatch.setattr(
        tls_info,
        "_sweep_protocols",
        lambda _t, _p: {"accepted": ["TLSv1.3"], "refused": ["TLSv1", "TLSv1.1", "TLSv1.2"]},
    )

    out = tls_info.tls_info("example.com", insecure=False)
    assert out["status"] == "Success"
    assert len(seen_contexts) == 1
    ctx = seen_contexts[0]
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.cert_store_stats()["x509_ca"] > 0
