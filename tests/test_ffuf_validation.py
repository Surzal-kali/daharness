"""Tests for strict CLI option parsing and ffuf CWE-20 / scope-inversion hardening."""

from __future__ import annotations

import pytest

from payloads import ffuf as ffuf_mod
from utils.cli_options import FlagSpec, parse_allowed_flags
from utils.scope_gate import ScopeGateError


# --- utils/cli_options.py ---------------------------------------------------


def test_parse_allowed_flags_go_normalization_and_bounds():
    specs = {
        "-t": FlagSpec(kind="int", min_value=1, max_value=100),
        "-ac": FlagSpec(kind="bool"),
        "-H": FlagSpec(kind="header", repeatable=True),
        "-d": FlagSpec(kind="str", allow_leading_dash=True),
        "-mode": FlagSpec(kind="enum", choices=frozenset({"sniper", "pitchfork"})),
    }
    parsed = parse_allowed_flags(
        '--t=40 -ac=true -H "A: 1" --H "B: 2" -d -rawbody -mode sniper',
        specs,
        style="go",
        tool_name="ffuf",
    )
    assert parsed.has("-t") and parsed.get_last("-t") == "40"
    assert parsed.get_all("-H") == ["A: 1", "B: 2"]
    assert parsed.get_last("-d") == "-rawbody"
    # Leading-dash values are emitted with '=' so no CLI parser confuses them for flags.
    assert "-d=-rawbody" in parsed.argv
    assert "-ac=true" in parsed.argv


@pytest.mark.parametrize(
    "raw,match",
    [
        ("-t 0", ">= 1"),
        ("-t 101", "<= 100"),
        ("-t abc", "integer"),
        ("-t 10 -t 20", "duplicate"),
        ("-t", "requires a value"),
        ("-ac=maybe", "true/false"),
        ("-H no_colon", "Name: Value"),
        ("-H 'Bad Name: 1'", "invalid HTTP header name"),
        ("-H 'X-A: 1\r\nX-B: 2'", "CR/LF"),
        ("-d 'unclosed", "malformed"),
        ("-- -t 5", "disallowed '--'"),
        ("http://evil.example", "unexpected positional"),
        ("-unknown 1", "disallowed"),
        ("-d 'a\x00b'", "NUL"),
        ("-mode bogus", "one of"),
    ],
)
def test_parse_allowed_flags_rejects_malformed(raw, match):
    specs = {
        "-t": FlagSpec(kind="int", min_value=1, max_value=100),
        "-ac": FlagSpec(kind="bool"),
        "-H": FlagSpec(kind="header", repeatable=True),
        "-d": FlagSpec(kind="str", allow_leading_dash=True),
        "-mode": FlagSpec(kind="enum", choices=frozenset({"sniper"})),
    }
    with pytest.raises(ValueError, match=match):
        parse_allowed_flags(raw, specs, style="go", tool_name="ffuf")


def test_parse_allowed_flags_float_rejects_nan_inf():
    specs = {"-x": FlagSpec(kind="float", min_value=0.0, max_value=10.0)}
    with pytest.raises(ValueError, match="finite"):
        parse_allowed_flags("-x nan", specs)
    with pytest.raises(ValueError, match="finite"):
        parse_allowed_flags("-x inf", specs)


# --- ffuf URL validation ----------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "-u http://target/FUZZ",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "ftp://target/FUZZ",
        "http:///FUZZ",
        "http://target/FUZZ\r\nX-Evil: 1",
        "http://target/FUZZ\x00",
    ],
)
def test_ffuf_rejects_bad_urls(bad_url):
    with pytest.raises(ValueError):
        ffuf_mod.run_ffuf(bad_url)


# --- ffuf scope-inversion / RCE / file-IO flags rejected fail-closed --------


@pytest.mark.parametrize(
    "bad_opts,reason_hint",
    [
        ("-r", "follow-redirects"),
        ("-r=true", "follow-redirects"),
        ("-r=1", "follow-redirects"),
        ("-r=false", "follow-redirects"),
        ("--follow-redirects", "follow-redirects"),
        ("--follow-redirects=true", "follow-redirects"),
        ("-follow-redirects=true", "follow-redirects"),
        ("-input-cmd id", "command execution"),
        ("--input-cmd=whoami", "command execution"),
        ("-input-shell /bin/sh", "command execution"),
        ("-input-num 10", "-input-cmd"),
        ("-u http://oos.example/FUZZ", "url"),
        ("--u=http://oos.example/FUZZ", "url"),
        ("-request /tmp/req.txt", "scope"),
        ("-request-proto http", "scope"),
        ("-preflight /tmp/pre.txt", "scope"),
        ("-preflight-anyhost", "scope"),
        ("-preflight-anyhost=true", "scope"),
        ("-postflight /tmp/post.txt", "scope"),
        ("-x http://127.0.0.1:8080", "proxy"),
        ("-replay-proxy http://127.0.0.1:8080", "proxy"),
        ("-config /tmp/ffuf.toml", "config"),
        ("--config=/tmp/ffuf.toml", "config"),
        ("-w /etc/passwd", "wordlist"),
        ("-cc /tmp/cert.pem", "certificate"),
        ("-ck /tmp/key.pem", "key"),
        ("-scraperfile /tmp/s.json", "scraper"),
        ("-o /tmp/evil.json", "output"),
        ("-of html", "output format"),
        ("-od /tmp/dump", "output directory"),
        ("-audit-log /tmp/audit.log", "audit log"),
        ("-debug-log /tmp/debug.log", "debug log"),
        ("-V", "version"),
        ("-search abc", "history"),
        ("-mc 200 -- -u http://oos.example", "disallowed '--'"),
        ("-mc 200 extra-positional", "unexpected positional"),
    ],
)
def test_ffuf_rejects_subversive_flags(bad_opts, reason_hint, monkeypatch):
    launched = []
    monkeypatch.setattr(ffuf_mod, "launch_job", lambda *a, **k: launched.append(a))
    with pytest.raises(ValueError) as exc:
        ffuf_mod.run_ffuf("http://192.168.56.106/FUZZ", options=bad_opts)
    assert reason_hint in str(exc.value).lower()
    assert launched == []


def test_ffuf_rejects_bad_options_before_fleet_peek(monkeypatch):
    """Subversive options must fail immediately without leaking a duplicate job_id."""
    class BoomScheduler:
        def peek_unit(self, *a, **k):
            raise AssertionError("peek_unit must not run for invalid options")

    monkeypatch.setattr("utils.fleet_scheduler.get_scheduler", lambda: BoomScheduler())
    with pytest.raises(ValueError):
        ffuf_mod.run_ffuf("http://192.168.56.106/FUZZ", options="-input-cmd id")


# --- legitimate options still work cleanly ----------------------------------


def test_ffuf_accepts_legitimate_options_and_builds_argv(tmp_path, monkeypatch):
    wl = tmp_path / "wl.txt"
    wl.write_text("admin\nlogin\n")
    monkeypatch.setenv("WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setenv("FLEET_STORE_DIR", str(tmp_path / "fleet"))
    monkeypatch.setattr(ffuf_mod, "resolve_workspace_root", lambda: tmp_path)
    monkeypatch.setattr("utils.scope_gate.check_scan", lambda t: (True, "ok"))

    class NoDupSched:
        def peek_unit(self, *a, **k):
            return None

    monkeypatch.setattr("utils.fleet_scheduler.get_scheduler", lambda: NoDupSched())
    captured = {}

    def fake_launch(cmd, **kwargs):
        captured["cmd"] = cmd
        return {"job_id": "j1", "status": "running", "log_file": str(tmp_path / "l.log")}

    monkeypatch.setattr(ffuf_mod, "launch_job", fake_launch)
    monkeypatch.setattr(ffuf_mod, "_ffuf_supports_noninteractive", lambda: True)

    res = ffuf_mod.run_ffuf(
        "http://192.168.56.106/FUZZ",
        wordlist=str(wl),
        options=(
            '-mc 200-299,301,403 -fc 404 -t 80 -recursion -recursion-depth 2 '
            '-recursion-strategy greedy -X POST -d \'{"k":"FUZZ"}\' '
            '-H "X-Test: 1" -H "Authorization: Bearer tok" -p 0.1-0.5 -e .php,.bak '
            '-ac -mr "-error" -rate 5'
        ),
    )
    assert res["status"] == "running"
    cmd = captured["cmd"]
    assert cmd[:6] == ["ffuf", "-s", "-u", "http://192.168.56.106/FUZZ", "-w", str(wl)]
    assert cmd[-4:-1] == ["-of", "json", "-o"]
    assert "-recursion" in cmd
    assert "-mr=-error" in cmd
    assert "-ic" in cmd
    assert "-noninteractive" in cmd


# --- exact scan-config injection (no substring bypass) ----------------------


def test_inject_scan_config_uses_parsed_flags_not_substrings(monkeypatch):
    cfg = {
        "headers": {"X-Intigriti-Username": "alice"},
        "max_requests_per_second": 3,
    }
    monkeypatch.setattr("auxiliaries.program_scope.get_scan_config", lambda h, p: cfg)

    # Header containing "rate" and the header name inside its VALUE must NOT
    # suppress either mandatory injection.
    parsed = ffuf_mod._validate_ffuf_options(
        '-H "X-Rate-Limit: 1" -H "X-Note: X-Intigriti-Username"'
    )
    out, applied = ffuf_mod._inject_scan_config(
        parsed.argv, "https://example.com/FUZZ", "prog", "intigriti", parsed=parsed
    )
    assert applied == cfg
    assert "-H" in out and "X-Intigriti-Username: alice" in out
    assert "-rate" in out and "3" in out

    # Explicit matching header and -rate flag DO win over defaults.
    parsed2 = ffuf_mod._validate_ffuf_options(
        '-H "x-intigriti-username: bob" -rate 2'
    )
    out2, _ = ffuf_mod._inject_scan_config(
        parsed2.argv, "https://example.com/FUZZ", "prog", "intigriti", parsed=parsed2
    )
    assert "X-Intigriti-Username: alice" not in out2
    assert out2.count("-rate") == 1


# --- static Host header scope gating ----------------------------------------


def test_host_header_is_scope_gated(monkeypatch):
    calls = []

    def fake_check_scan(target):
        calls.append(target)
        if target == "evil.example.com":
            return False, "out of scope"
        return True, "ok"

    monkeypatch.setattr("utils.scope_gate.check_scan", fake_check_scan)

    with pytest.raises(ScopeGateError, match="Host header"):
        ffuf_mod.run_ffuf(
            "http://192.168.56.106/",
            options='-H "Host: evil.example.com"',
        )
    assert calls == ["http://192.168.56.106/", "evil.example.com"]

    # Vhost fuzz template containing FUZZ is permitted (url itself passed check_scan).
    calls.clear()
    parsed = ffuf_mod._validate_ffuf_options('-H "Host: FUZZ.example.com"')
    ffuf_mod._check_host_headers_scope(parsed)
    assert calls == []


def test_ffuf_rejects_bad_explicit_wordlist(monkeypatch):
    monkeypatch.setattr("utils.scope_gate.check_scan", lambda t: (True, "ok"))
    class NoDupSched:
        def peek_unit(self, *a, **k):
            return None
    monkeypatch.setattr("utils.fleet_scheduler.get_scheduler", lambda: NoDupSched())

    res = ffuf_mod.run_ffuf("http://192.168.56.106/FUZZ", wordlist="-w")
    assert res["status"] == "error"
    assert "Invalid wordlist path" in res["error"]
