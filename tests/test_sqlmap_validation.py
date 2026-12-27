"""Tests for sqlmap CWE-20, open-redirect, and scope-inversion hardening."""

from __future__ import annotations

import pytest

from payloads import sqlmap as sm
from utils.scope_gate import ScopeGateError


# --- URL validation ---------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "-u http://target/x?id=1",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "http:///x?id=1",
        "http://target/x?id=1\r\nX-Evil: 1",
        "http://target/x?id=1\x00",
    ],
)
def test_sqlmap_rejects_bad_urls(bad_url):
    with pytest.raises(ValueError):
        sm.run_sqlmap(bad_url)


# --- default open-redirect protection ---------------------------------------


def test_sqlmap_forces_batch_and_ignore_redirects():
    cmd = sm._build_sqlmap_command("http://h.example/x?id=1", "")
    assert cmd[:3] == ["sqlmap", "-u", "http://h.example/x?id=1"]
    assert "--batch" in cmd
    assert "--ignore-redirects" in cmd
    assert "--threads=1" in cmd


def test_sqlmap_rejects_inline_bool_overrides():
    for opt in ("--ignore-redirects=false", "--ignore-redirects=0", "--batch=false"):
        with pytest.raises(ValueError, match="inline value"):
            sm._build_sqlmap_command("http://h.example/x?id=1", opt)


# --- subversive / scope-inversion / RCE / file-IO flags rejected ------------


@pytest.mark.parametrize(
    "bad_opts,hint",
    [
        # Target overrides & scope bypasses
        ("-u http://oos.example/x?id=1", "target_url"),
        ("--url=http://oos.example/x?id=1", "target_url"),
        ("-r /tmp/req.txt", "scope"),
        ("--requestfile=/tmp/req.txt", "scope"),
        ("-m /tmp/urls.txt", "scope"),
        ("--bulkfile=/tmp/urls.txt", "scope"),
        ("-l /tmp/burp.log", "scope"),
        ("-g inurl:php?id=", "scope"),
        ("-c /tmp/sqlmap.conf", "config"),
        ("--config=/tmp/sqlmap.conf", "config"),
        ("-x http://oos.example/sitemap.xml", "scope"),
        ("--crawl=2", "crawling"),
        ("--forms", "forms"),
        ("--second-req=/tmp/req.txt", "scope"),
        ("--safe-req=/tmp/req.txt", "scope"),
        # Redirect / prompt overrides
        ('--answers="follow=Y,redirect=Y"', "--batch"),
        ("--follow-redirects", "redirect"),
        ("--redirect", "redirect"),
        # Proxies / Tor
        ("--proxy=http://127.0.0.1:8080", "proxy"),
        ("--proxy-file=/tmp/p.txt", "proxy"),
        ("--tor", "tor"),
        # Code exec / OS takeover / arbitrary SQL / alert hook
        ('--eval="import os; os.system(\'id\')"', "python"),
        ("--os-cmd=id", "command"),
        ("--os-shell", "shell"),
        ("--os-pwn", "takeover"),
        ("--sql-shell", "sql shell"),
        ('--sql-query="SELECT 1"', "sql query"),
        ("--sql-file=/tmp/q.sql", "sql file"),
        ("--udf-inject", "udf"),
        ("--shared-lib=/tmp/evil.so", "shared library"),
        ("--alert=id", "shell command"),
        # File read/write / owned flags / exfil / state wipe
        ("--file-read=/etc/passwd", "file read"),
        ("--file-write=/tmp/shell.php", "file"),
        ("--file-dest=/var/www/html/s.php", "file write"),
        ("--output-dir=/tmp/evil", "output directory"),
        ("-t /tmp/evil.log", "traffic log"),
        ("--traffic-file=/tmp/evil.log", "traffic log"),
        ("--save=/tmp/evil.conf", "config file write"),
        ("--har=/tmp/evil.har", "har"),
        ("--load-cookies=/tmp/c.txt", "cookie file"),
        ("--dns-domain=attacker.example", "dns"),
        ("--purge", "--purge"),
        ("--api", "api"),
        # Python optparse abbreviations must NOT sneak past closed allowlist
        ("--eva=1+1", "disallowed"),
        ("--outpu=/tmp/x", "disallowed"),
        ("--answe=follow=Y", "disallowed"),
        ("--purg", "disallowed"),
        ("--follo", "disallowed"),
        # Tamper path traversal / arbitrary script path
        ("--tamper=/tmp/evil.py", "tamper"),
        ("--tamper=../evil", "tamper"),
        # Value bounds / smuggling
        ("--level=6", "<= 5"),
        ("--risk=4", "<= 3"),
        ("--threads=99", "<= 10"),
        ("--technique=XYZ", "invalid"),
        ("--method=GET;id", "invalid"),
        ("--referer=file:///etc/passwd", "http or https"),
        ('--headers="BadHeaderNoColon"', "name: value"),
        ("--level=3 -- -u http://oos.example", "disallowed '--'"),
        ("--level=3 http://oos.example", "unexpected positional"),
        ("--level=3 'unclosed", "malformed"),
    ],
)
def test_sqlmap_rejects_subversive_options(bad_opts, hint, monkeypatch):
    launched = []
    monkeypatch.setattr(sm, "launch_job", lambda *a, **k: launched.append(a))
    with pytest.raises(ValueError) as exc:
        sm.run_sqlmap("http://h.example/x?id=1", options=bad_opts)
    assert hint in str(exc.value).lower()
    assert launched == []


# --- legitimate options still work ------------------------------------------


def test_sqlmap_accepts_legitimate_options():
    cmd = sm._build_sqlmap_command(
        "http://h.example/x?id=1",
        (
            "--data='user=admin&pass=x' --level=3 --risk=2 --threads=4 "
            "-p user --tamper=space2comment,between --technique=BEUST "
            "-H 'X-Test: 1' --headers='Accept-Language: en\\nX-Foo: bar' "
            "--dbs --flush-session --ignore-redirects"
        ),
    )
    assert cmd[:3] == ["sqlmap", "-u", "http://h.example/x?id=1"]
    assert "--threads=4" in cmd
    assert "--threads=1" not in cmd
    assert cmd.count("--ignore-redirects") == 1
    assert "--batch" in cmd
    assert "--dbs" in cmd
    assert "--flush-session" in cmd


# --- secondary URL / Host scope gating --------------------------------------


@pytest.mark.parametrize(
    "opts,expected_flag",
    [
        ("--host=evil.example", "--host"),
        ("--csrf-url=http://evil.example/csrf", "--csrf-url"),
        ("--second-url=http://evil.example/result", "--second-url"),
        ("--safe-url=http://evil.example/ping", "--safe-url"),
        ('-H "Host: evil.example"', "Host header"),
        ('--headers="X-A: 1\\nHost: evil.example"', "Host header"),
    ],
)
def test_sqlmap_secondary_targets_are_scope_gated(opts, expected_flag, monkeypatch):
    def fake_check_scan(target):
        if "evil.example" in target:
            return False, "out of scope"
        return True, "ok"

    monkeypatch.setattr("utils.scope_gate.check_scan", fake_check_scan)
    with pytest.raises(ScopeGateError, match=expected_flag):
        sm.run_sqlmap("http://h.example/x?id=1", options=opts)


def test_sqlmap_fleet_rejects_bad_options_up_front(monkeypatch):
    called = []
    monkeypatch.setattr(sm, "launch_job", lambda *a, **k: called.append(a))
    with pytest.raises(ValueError, match="--eval"):
        sm.run_sqlmap_fleet(
            ["http://h.example/a?id=1", "http://h.example/b?id=2"],
            options='--eval="1+1"',
        )
    assert called == []


def test_sqlmap_fleet_blocks_invalid_target_url(tmp_path, monkeypatch):
    monkeypatch.setenv("WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setattr("constants.resolve_workspace_root", lambda: tmp_path)
    monkeypatch.setattr("utils.scope_gate.check_scan", lambda t: (True, "ok"))
    launched = []

    def fake_launch(cmd, **kwargs):
        launched.append(cmd)
        return {
            "job_id": "j1",
            "status": "running",
            "log_file": str(tmp_path / "l.log"),
            "unit_key": "sqlmap:h.example:/a",
        }

    class FakeSched:
        def create_batch(self, tool, agent_id, rows):
            return "fleet:test"

    monkeypatch.setattr(sm, "launch_job", fake_launch)
    monkeypatch.setattr("utils.fleet_scheduler.get_scheduler", lambda: FakeSched())
    out = sm.run_sqlmap_fleet(["file:///etc/passwd", "http://h.example/a?id=1"])
    assert out["acquired"] == 1
    assert any("file:///etc/passwd" in b for b in out["scope_blocked"])
    assert len(launched) == 1
