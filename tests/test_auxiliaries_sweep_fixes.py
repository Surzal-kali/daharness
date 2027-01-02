"""Regression tests for the auxiliaries/ BUG/HACK/TODO sweep fixes."""

from __future__ import annotations

import struct
import zipfile
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from auxiliaries import (
    _burp_mcp_response,
    _jadx_preflight,
    _jadx_verbs,
    _program_scope_feeds,
    _zap_api,
    _zap_scope_sync,
    archived_urls,
    cors_probe,
    dns_lookup,
    framework_status,
    impacket_suite,
    ldap_search,
    nmap,
    program_scope,
    smb_scanner,
    ssrf_probe,
    web_login_brute,
    web_probe,
    web_session,
    zap,
)


# --- Cluster 1: Web, Session, and Auth ------------------------------------

def test_cors_verdict_exact_case_insensitive_match():
    assert cors_probe._cors_verdict("https://nullable.example.com", "true", "null")[0] == "static_allow_origin"
    assert cors_probe._cors_verdict("https://evil.example.com.attacker.test", "true", "https://evil.example.com")[0] == "static_allow_origin"
    assert cors_probe._cors_verdict("https://a.example/*", None, "https://evil.example.com")[0] == "static_allow_origin"
    assert cors_probe._cors_verdict("NULL", "true", "null")[0] == "reflects_arbitrary_origin_with_credentials"
    assert cors_probe._cors_verdict("HTTPS://EVIL.EXAMPLE.COM", None, "https://evil.example.com")[0] == "reflects_arbitrary_origin"
    assert cors_probe._cors_verdict("*", None, "https://evil.example.com")[0] == "wildcard_origin"


def test_web_session_normalize_header_pairs_preserves_commas_and_semicolons():
    raw = (
        "Host: earth.local\n"
        "Cookie: a=1; b=2; c=3\n"
        "Accept: text/html, application/xhtml+xml;q=0.9\n"
        "User-Agent: Mozilla/5.0 (X11; Linux x86_64)"
    )
    assert web_session._normalize_header_pairs(raw) == {
        "Host": "earth.local",
        "Cookie": "a=1; b=2; c=3",
        "Accept": "text/html, application/xhtml+xml;q=0.9",
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64)",
    }
    assert web_session._normalize_header_pairs("Host: earth.local, X-A: 1") == {
        "Host": "earth.local",
        "X-A": "1",
    }


def test_web_session_csrf_inject_skips_form_field_for_empty_json_dict(monkeypatch):
    fake_jar = SimpleNamespace(
        csrf_for=lambda _host: {
            "header_value": "tok123",
            "form_name": "csrfmiddlewaretoken",
            "form_value": "formtok",
        }
    )
    monkeypatch.setattr(web_session, "get_jar", lambda: fake_jar)
    headers: dict[str, str] = {}
    out = web_session._csrf_inject("example.com", None, {}, headers)
    assert out is not None
    assert out["form_field"] is None
    assert out["data"] is None
    assert headers == {"X-CSRFToken": "tok123"}


def test_ssrf_inject_encodes_fuzz_in_query_and_tightens_metadata_regexes():
    url, _data, _json = ssrf_probe._inject(
        "https://target.test/fetch?url=FUZZ&mode=raw",
        "http://oob.test/r/abc?to=http://169.254.169.254/",
        None,
        "GET",
        None,
    )
    assert "mode=raw" in url
    assert "http%3A%2F%2Foob.test%2Fr%2Fabc%3Fto%3Dhttp%3A%2F%2F169.254.169.254%2F" in url
    assert ssrf_probe._detect_reflection("Your auth Token is ready to compute.") == []
    hits = ssrf_probe._detect_reflection('{"AccessKeyId": "ASIA123"}')
    assert [h["kind"] for h in hits] == ["aws_security_credentials"]


def test_web_login_brute_redirect_failure_and_origin_override():
    assert web_login_brute._origin("http://10.0.0.1/login", "earth.local") == "http://earth.local"
    assert web_login_brute._is_login_redirect_failure("/login?err=1", "http://x/login", "http://x/login")
    assert web_login_brute._is_login_redirect_failure("/login/", "http://x/login", "http://x/login")
    assert not web_login_brute._is_login_redirect_failure("/dashboard", "http://x/login", "http://x/login")


def test_web_login_brute_empty_wordlist_no_unbound_local(monkeypatch, tmp_path):
    wl = tmp_path / "empty.txt"
    wl.write_text("\n\n", encoding="latin-1")

    monkeypatch.setattr(web_login_brute, "_gate", lambda _url: None)
    fake_get = SimpleNamespace(
        url="http://10.0.0.1/login",
        status_code=200,
        text='<form action="/login"><input type="hidden" name="csrf" value="t"><input type="password" name="pw"></form>',
    )
    monkeypatch.setattr(web_login_brute, "gated_request", lambda *a, **kw: (fake_get, []))
    out = web_login_brute.web_login_brute("http://10.0.0.1/login", "admin", wordlist=str(wl))
    assert "no hit for 'admin' after 0 attempt(s)" in out


def test_web_probe_validates_each_target_entry(monkeypatch):
    checked: list[str] = []

    def fake_check(target: str):
        checked.append(target)
        return (target != "https://evil.test", "out of scope")

    monkeypatch.setattr("utils.scope_gate.check_scan", fake_check)
    with pytest.raises(Exception, match="out of scope"):
        web_probe.probe_web("https://ok.test https://evil.test")
    assert checked == ["https://ok.test", "https://evil.test"]


# --- Cluster 2: ZAP and Burp MCP ------------------------------------------

def test_zap_configure_scan_config_clears_stale_rules_when_cfg_none(monkeypatch):
    client = zap.ZAPClient.__new__(zap.ZAPClient)
    calls: list[str] = []
    client.clear_ri_rules = lambda: (calls.append("cleared") or [])
    monkeypatch.setattr("auxiliaries.program_scope.get_scan_config", lambda *a: None)
    assert client.configure_scan_config("http://x", "acme", "h1") is None
    assert calls == ["cleared"]


def test_zap_spider_always_sets_max_depth(monkeypatch):
    client = zap.ZAPClient.__new__(zap.ZAPClient)
    calls: list[tuple[str, dict]] = []
    client._get = lambda ep, **kw: (calls.append((ep, kw)) or {"scan": "1"})
    monkeypatch.setattr(zap, "_zap_scope_drift_guard", lambda: None)
    assert client.spider("http://x", max_depth=5) == "1"
    assert ("spider/action/setOptionMaxDepth", {"Integer": "5"}) in calls


def test_zap_canonical_from_envelope_host_header_fallback():
    env = {"requestHeader": "GET /app HTTP/1.1\r\nHost: Example.COM\r\n\r\n"}
    assert _zap_api._canonical_from_envelope(env) == "example.com/app"
    assert _zap_api._canonical("http://example.com/app") != _zap_api._canonical("http://example.com/application")
    assert _zap_api._canonical("http://example.com/app") != _zap_api._canonical("http://example.com/app?x=1")


def test_zap_send_raw_preserves_lf_in_body(monkeypatch):
    captured: dict[str, str] = {}
    fake_zap = SimpleNamespace(
        send_raw=lambda wire, **_kw: (captured.setdefault("wire", wire) and {"id": "1", "responseHeader": "HTTP/1.1 200 OK"})
    )
    monkeypatch.setattr(zap, "_zap", lambda: fake_zap)
    monkeypatch.setattr("utils.scope_gate.check_scan", lambda _t: (True, "ok"))
    zap.zap_send_raw("POST /u HTTP/1.1\nHost: example.com\n\nline1\nline2\n")
    assert captured["wire"] == "POST /u HTTP/1.1\r\nHost: example.com\r\n\r\nline1\nline2\n"


def test_zap_drift_guard_atomic_sidecar_and_manifest_change(tmp_path, monkeypatch):
    scope_dir = tmp_path / "scope"
    scope_dir.mkdir()
    state_p = scope_dir / ".armed_packet_scope.json"
    manifest_p = scope_dir / "lab_acme.json"
    state_p.write_text('{"handle": "acme", "platform": "lab"}')
    manifest_p.write_text('{"in_scope": []}')

    syncs = 0

    def fake_sync(_zap):
        nonlocal syncs
        syncs += 1
        return {"status": "Success", "mode": "protect", "context": "ctx"}

    monkeypatch.setattr("utils.scope_gate._state_path", lambda: state_p)
    monkeypatch.setattr(_zap_scope_sync, "sync_protect_scope", fake_sync)

    fake_zap = MagicMock()
    assert _zap_scope_sync.drift_guard(fake_zap)["drift"] == "re-synced"
    sidecar = scope_dir / ".zap_protect_sync.json"
    assert (sidecar.stat().st_mode & 0o777) == 0o600
    assert _zap_scope_sync.drift_guard(fake_zap) is None
    assert syncs == 1

    # Editing manifest without touching armed state must trigger re-sync.
    manifest_p.write_text('{"in_scope": [{"asset_identifier": "a.example"}]}')
    assert _zap_scope_sync.drift_guard(fake_zap)["drift"] == "re-synced"
    assert syncs == 2


def test_burp_response_parser_literal_marker_and_duplicate_headers():
    raw = (
        "HttpRequestResponse{httpRequest=GET / HTTP/1.1\r\nHost: x\r\n\r\n, "
        "httpResponse=HTTP/1.1 200 OK\r\n"
        "Set-Cookie: a=1\r\n"
        "Set-Cookie: b=2\r\n"
        "Content-Type: text/plain\r\n\r\n"
        'hello, messageAnnotations=inside body, '
        "messageAnnotations=Annotations{comment='', highlightColor=NONE}}"
    )
    parsed = _burp_mcp_response._parse_burp_response(raw)
    assert "inside body" in parsed["body_text"]
    assert parsed["response_headers"]["Set-Cookie"] == ["a=1", "b=2"]


# --- Cluster 3: Scope, Amass, and Recon -----------------------------------

def test_inti_map_domain_ipv6_gets_128():
    mapped = _program_scope_feeds._inti_map_domain(
        {"type": {"value": "IP range"}, "endpoint": "2001:db8::1", "tier": {"value": "Tier 1"}}
    )
    assert mapped["asset_identifier"] == "2001:db8::1/128"


def test_program_scope_build_manifest_fails_on_exclusion_error(monkeypatch):
    monkeypatch.setattr(_program_scope_feeds, "_h1_auth", lambda: (("u", "t"), True))

    def fake_pages(path, **_kw):
        if "structured_scopes" in path:
            return (200, [], None)
        if "scope_exclusions" in path:
            return (429, [], "rate limited")
        return (200, [], None)

    monkeypatch.setattr(_program_scope_feeds, "_fetch_all_pages", fake_pages)
    manifest, err = _program_scope_feeds._build_manifest("acme")
    assert manifest == {}
    assert "scope_exclusions" in (err or "")


def test_check_reportable_normalizes_platform_and_rejects_empty_needle(monkeypatch):
    res = program_scope.check_reportable("", "acme", platform="Intigriti")
    assert res["status"] == "unsupported"
    monkeypatch.setattr(
        program_scope,
        "_load_cache",
        lambda _h, p: {"excluded_categories": [{"category": "Missing headers"}], "weaknesses": []} if p == "h1" else None,
    )
    res2 = program_scope.check_reportable("", "acme", platform="H1")
    assert res2["reportable"] is None
    assert res2["exclusion_hit"] is None


def test_archived_urls_parse_rows_keeps_full_all_list():
    rows = [["original", "timestamp"]] + [[f"https://a.test/{i}", "20240101"] for i in range(600)]
    parsed = archived_urls._parse_rows(rows)
    assert len(parsed["all"]) == 600


def test_dns_lookup_ptr_fallback_uses_hostname_not_ip(monkeypatch):
    monkeypatch.setitem(__import__("sys").modules, "dns.reversename", None)
    monkeypatch.setitem(__import__("sys").modules, "dns.resolver", None)
    monkeypatch.setattr(dns_lookup.socket, "gethostbyaddr", lambda _ip: ("host.example.", ["alias.example."], ["1.2.3.4"]))
    res = dns_lookup.ptr_lookup("1.2.3.4")
    assert res["results"] == [{"ip": "1.2.3.4", "ptr": ["host.example", "alias.example"]}]


# --- Cluster 4: DB, AD, SMB, LDAP, FTP ------------------------------------

def test_ldap_ldif_does_not_misparse_colon_lt_in_value():
    text = "dn: cn=test,dc=example,dc=com\ninfo: key:<value>\n"
    entries = ldap_search._parse_ldif(text)
    assert entries == [{"dn": "cn=test,dc=example,dc=com", "attributes": {"info": ["key:<value>"]}}]


def test_impacket_kerberoast_rejects_error_banner_lines(monkeypatch):
    monkeypatch.setattr("utils.scope_gate.check_scan", lambda _t: (True, "ok"))
    monkeypatch.setattr(impacket_suite, "_getuserspns_argv", lambda *a, **kw: ["GetUserSPNs.py"])
    monkeypatch.setattr(
        impacket_suite,
        "_run_impacket",
        lambda *a, **kw: "Impacket v0.12.0\nKerberos SessionError: KDC_ERR_PREAUTH_FAILED\nTraceback (most recent call last):\n",
    )
    res = impacket_suite.kerberoast("10.0.0.1", "user", "pass", "EXAMPLE.LOCAL")
    assert res["status"] == "Failed"
    assert res["spn_accounts"] == []


@pytest.mark.anyio
async def test_smb_scanner_handles_string_target_and_returns_dict(monkeypatch):
    seen: list[str] = []

    def fake_check(self, target, remoteName=False):
        seen.append(target)
        return target == "10.0.0.2"

    monkeypatch.setattr(smb_scanner.SMBScanner, "check_null_session", fake_check)
    res = await smb_scanner.run_smb_recon("10.0.0.1, 10.0.0.2")
    assert seen == ["10.0.0.1", "10.0.0.2"]
    assert res["status"] == "Success"
    assert res["vulnerable"] == ["10.0.0.2"]


# --- Cluster 5: Scanners --------------------------------------------------

def test_nmap_verdict_filters_open_ports_and_parses_host_state():
    log = (
        "Nmap scan report for 10.0.0.1 is up\n"
        "22/tcp open ssh\n"
        "53/udp open|filtered domain\n"
        "80/tcp closed http\n"
        "443/tcp filtered https\n"
    )
    v = nmap._parse_nmap_verdict(log)
    assert v["host_state"] == "up"
    assert v["open_ports"] == ["22/tcp/open/ssh", "53/udp/open|filtered/domain"]


# --- Cluster 6: JADX, Radare2, and Doctor ---------------------------------

def test_jadx_class_re_rejects_leading_dash():
    assert _jadx_preflight._CLASS_RE.match("com.example.Main$1")
    assert not _jadx_preflight._CLASS_RE.match("--output-dir=/tmp")
    assert not _jadx_preflight._CLASS_RE.match("-x")


def test_jadx_digest_uses_text_for_grep_and_handles_tree_dirs():
    g = _jadx_verbs._run_jadx_digest({
        "status": "ok",
        "verb": "grep",
        "matches": [{"file": "A.java", "line": 3, "text": "secret_token = 1"}],
        "total_matches": 1,
    })
    assert "secret_token = 1" in g["summary"]
    t = _jadx_verbs._run_jadx_digest({
        "status": "ok",
        "verb": "tree",
        "tree_mode": "dirs",
        "total_dirs": 2,
        "dirs": [{"dir": "a", "files": 1, "total_files": 3}],
    })
    assert "total_dirs=2" in t["summary"]
    assert "a (3 files)" in t["summary"]


def test_parse_cap_xattr_decodes_permitted_hi_and_checks_size():
    # rev 2 (20 bytes): magic_etc = (2 << 24) | 1, perm_lo = 1<<13 (net_raw), perm_hi = 1<<6 (bit 38 cap_perfmon)
    blob = struct.pack("<5I", (2 << 24) | 1, 1 << 13, 0, 1 << 6, 0)
    parsed = framework_status._parse_cap_xattr(blob)
    assert parsed["cap_net_raw"] is True
    assert "cap_net_raw" in parsed["permitted"]
    assert "cap_perfmon" in parsed["permitted"]
    bad = framework_status._parse_cap_xattr(struct.pack("<4I", (2 << 24) | 1, 0, 0, 0))
    assert "decode_error" in bad


def test_masscan_fallback_verdict_uses_persisted_command(tmp_path):
    from auxiliaries import masscan
    from utils.job_store import _invoke_verdict_parser

    out_file = tmp_path / "scan.json"
    out_file.write_text('[{"ip": "10.0.0.5", "ports": [{"port": 80, "proto": "tcp", "status": "open"}]}]')

    verdict = _invoke_verdict_parser(
        masscan._masscan_fallback_verdict,
        "",  # log_text contains no -oJ path
        ["masscan", "10.0.0.5", "-p", "80", "-oJ", str(out_file)],
    )
    assert verdict["open_port_count"] == 1
    assert verdict["hosts"][0]["ip"] == "10.0.0.5"

    # Per-launch closure prefers the polled job's own command over closed-over path.
    closure = masscan._parse_masscan_verdict(str(tmp_path / "other.json"))
    v2 = _invoke_verdict_parser(closure, "", ["masscan", "-oJ", str(out_file)])
    assert v2["open_port_count"] == 1

    # Attached -oJ form works too.
    assert masscan._extract_oj_path(["masscan", f"-oJ{out_file}"]) == str(out_file)

    # Legacy 1-arg parsers still receive only log_text.
    assert _invoke_verdict_parser(lambda text: {"seen": text}, "hi", ["ignored"]) == {"seen": "hi"}
