"""Tests for amass CWE-20, path traversal, URL quoting, and scope-inversion hardening."""

from __future__ import annotations

import pytest

from auxiliaries import amass


@pytest.mark.parametrize(
    "bad_target",
    [
        "-df",
        "example.com;id",
        "https://example.com",
        "example.com/path",
        "example.com,evil.com",
        "example.com\nevil.com",
        "example.com\x00",
        "not_a_domain",
    ],
)
def test_amass_rejects_invalid_target_domain(bad_target, monkeypatch):
    monkeypatch.setattr("utils.scope_gate.check_scan", lambda t: (True, "ok"))
    with pytest.raises(ValueError):
        amass.run_amass(bad_target)


@pytest.mark.parametrize(
    "bad_opts,hint",
    [
        ("-df /tmp/oos.txt", "-df"),
        ("--df=/tmp/oos.txt", "-df"),
        ("-d evil.example", "target"),
        ("--d=evil.example", "target"),
        ("-dir /tmp/dir", "home db"),
        ("-oA /tmp/out", "output"),
        ("-log /tmp/evil.log", "log"),
        ("--config=/tmp/amass.yaml", "config"),
        ("-config /tmp/amass.yaml", "config"),
        ("-rf /tmp/resolvers.txt", "resolver file"),
        ("-blf /tmp/bl.txt", "blacklist file"),
        ("-nf /tmp/known.txt", "known-subdomains"),
        ("-r not-an-ip", "resolver ip"),
        ("-tr 999.999.999.999", "resolver ip"),
        ("-p 99999", "port"),
        ("-p 100-50", "port"),
        ("-timeout 0", ">= 1"),
        ("-max-depth 99", "<= 10"),
        ("-iface -h", "start with '-'"),
        ("-w /nonexistent/wordlist-xyz.txt", "does not exist"),
        ("-active -- -d evil.example", "disallowed '--'"),
        ("-active evil.example", "unexpected positional"),
        ("-include 'unclosed", "malformed"),
    ],
)
def test_amass_rejects_subversive_options(bad_opts, hint, monkeypatch):
    monkeypatch.setattr("utils.scope_gate.check_scan", lambda t: (True, "ok"))
    launched = []
    monkeypatch.setattr(amass, "launch_job", lambda *a, **k: launched.append(a))
    with pytest.raises(ValueError) as exc:
        amass.run_amass("example.com", options=bad_opts)
    assert hint in str(exc.value).lower()
    assert launched == []


@pytest.mark.parametrize(
    "platform,handle",
    [
        ("../etc", "passwd"),
        ("h1", "../../secret"),
        ("h1/evil", "acme"),
        ("h1", "acme\x00"),
    ],
)
def test_amass_rejects_scope_path_traversal(platform, handle, monkeypatch):
    monkeypatch.setattr("utils.scope_gate.check_scan", lambda t: (True, "ok"))
    with pytest.raises(ValueError):
        amass.run_amass("example.com", scope_platform=platform, scope_handle=handle)
    with pytest.raises(ValueError):
        amass._load_scope(platform, handle)


def test_amass_accepts_legitimate_options(monkeypatch, tmp_path):
    wl = tmp_path / "subs.txt"
    wl.write_text("api\nwww\n")
    monkeypatch.setattr("utils.scope_gate.check_scan", lambda t: (True, "ok"))
    monkeypatch.setattr(amass, "_store_amass_meta", lambda *a, **k: None)
    captured = {}

    def fake_launch(cmd, **kwargs):
        captured["cmd"] = cmd
        return {"job_id": "a1", "status": "running"}

    monkeypatch.setattr(amass, "launch_job", fake_launch)
    res = amass.run_amass(
        "example.com",
        options=f"-active -brute -w {wl} -r 1.1.1.1,8.8.8.8 -tr 9.9.9.9 -timeout 30 -max-depth 2 -p 80,443",
        scope_platform="bugcrowd",
        scope_handle="acme",
    )
    assert res["status"] == "running"
    cmd = captured["cmd"]
    assert cmd[:5] == ["amass", "enum", "-d", "example.com", "-nocolor"]
    assert "-active" in cmd and "-brute" in cmd and "-rigid" in cmd
    # Caller supplied -tr, so default resolvers must NOT be injected.
    assert cmd.count("-tr") == 1


def test_crtsh_fallback_url_encodes_domain(monkeypatch):
    seen_urls = []

    class DummyResp:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def read(self): return b"[]"

    def fake_urlopen(req, timeout=None):
        seen_urls.append(req.full_url)
        return DummyResp()

    monkeypatch.setattr(amass.urllib.request, "urlopen", fake_urlopen)
    amass._crtsh_fallback("a&b=1.example.com")
    assert seen_urls
    assert "%26" in seen_urls[0] and "&b=" not in seen_urls[0]
