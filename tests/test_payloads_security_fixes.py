"""Regression tests for payloads/ security and broken-artifact fixes."""

from __future__ import annotations

import asyncio
import subprocess
from types import SimpleNamespace

import pytest


# --- hydra option allowlist ---------------------------------------------------


@pytest.mark.parametrize(
    "bad_opts,match",
    [
        ("-M /etc/hosts", "-M"),
        ("-R", "-R"),
        ("-o /tmp/out.txt", "-o"),
        ("-b json", "-b"),
        ("-T 32", "-T"),
        ("-U", "-U"),
        ("-h", "-h"),
        ("--unknown-flag", "disallowed hydra flag"),
        ("ssh://other.example", "positional"),
        ("-- -M /tmp/hosts", "'--'"),
        ("-l admin 'unclosed", "malformed"),
    ],
)
def test_hydra_rejects_disallowed_options(bad_opts, match):
    import payloads.hydra as hy

    with pytest.raises(ValueError, match=match):
        hy.run_hydra("ssh://127.0.0.1", options=bad_opts)


@pytest.mark.parametrize("bad_target", ["", "-M", "ssh://host\nfoo"])
def test_hydra_rejects_bad_target(bad_target):
    import payloads.hydra as hy

    with pytest.raises(ValueError):
        hy.run_hydra(bad_target, options="-l admin -p secret")


def test_hydra_allows_valid_options_and_passes_argv(monkeypatch):
    import payloads.hydra as hy

    captured = {}

    def fake_launch(cmd, **kwargs):
        captured["cmd"] = cmd
        return {"job_id": "j1", "status": "running", "log_file": "/tmp/j1.log"}

    monkeypatch.setattr(hy, "launch_job", fake_launch)
    monkeypatch.setattr("utils.scope_gate.check_scan", lambda _t: (True, "ok"))
    monkeypatch.setattr(
        "utils.fleet_scheduler.get_scheduler",
        lambda: SimpleNamespace(peek_unit=lambda *_a: None),
    )

    res = hy.run_hydra(
        "ssh://10.0.0.5",
        options="-l admin -p secret -t 4 -s 2222 -e nsr -f -V -I",
    )
    assert res["status"] == "running"
    assert captured["cmd"] == [
        "hydra",
        "-l", "admin",
        "-p", "secret",
        "-t", "4",
        "-s", "2222",
        "-e", "nsr",
        "-f",
        "-V",
        "-I",
        "ssh://10.0.0.5",
    ]


# --- searchsploit flag injection & timeout ------------------------------------


@pytest.mark.parametrize(
    "query",
    [
        "--nmap /etc/passwd",
        "-m 12345",
        "apache -x 123",
        "-u",
        "apache\n--nmap x",
    ],
)
def test_search_exploit_blocks_flag_injection(query, monkeypatch):
    import payloads.searchsploiting as ss

    called = False

    def fake_run(*_a, **_kw):
        nonlocal called
        called = True
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(ss.subprocess, "run", fake_run)
    out = ss.search_exploit(query)
    assert out.startswith("Error: disallowed")
    assert not called


def test_search_exploit_allows_hyphenated_keywords_and_sets_timeout(monkeypatch):
    import payloads.searchsploiting as ss

    captured = {}

    def fake_run(argv, **kwargs):
        captured["argv"] = argv
        captured["timeout"] = kwargs.get("timeout")
        return SimpleNamespace(returncode=0, stdout="ok\n", stderr="")

    monkeypatch.setattr(ss, "_resolve_searchsploit", lambda: "/usr/bin/searchsploit")
    monkeypatch.setattr(ss.subprocess, "run", fake_run)
    assert ss.search_exploit("apache-2.4 e-commerce") == "ok\n"
    assert captured["argv"] == [
        "/usr/bin/searchsploit",
        "--disable-colour",
        "apache-2.4",
        "e-commerce",
    ]
    assert captured["timeout"] == ss._SEARCHSPLOIT_TIMEOUT


def test_search_exploit_handles_timeout(monkeypatch):
    import payloads.searchsploiting as ss

    def fake_run(argv, **_kwargs):
        raise subprocess.TimeoutExpired(cmd=argv, timeout=30)

    monkeypatch.setattr(ss, "_resolve_searchsploit", lambda: "/usr/bin/searchsploit")
    monkeypatch.setattr(ss.subprocess, "run", fake_run)
    out = ss.search_exploit("vsftpd")
    assert "timed out" in out


def test_search_exploit_handles_malformed_quotes():
    import payloads.searchsploiting as ss

    assert "malformed" in ss.search_exploit("apache 'unclosed")


# --- msfvenom fixes -----------------------------------------------------------


def test_msfvenom_menu_supports_encrypt(monkeypatch):
    import payloads.msfvenom_tools as mv

    captured = {}

    def fake_run(argv, **_kwargs):
        captured["argv"] = argv
        return SimpleNamespace(returncode=0, stdout="aes256\nrc4\n", stderr="")

    monkeypatch.setattr(mv, "_locate_msfvenom", lambda: "/usr/bin/msfvenom")
    monkeypatch.setattr(mv.subprocess, "run", fake_run)

    res = asyncio.run(mv.msfvenom_menu(kind="encrypt", query="aes"))
    assert res["status"] == "Success"
    assert captured["argv"] == ["/usr/bin/msfvenom", "--list", "encrypt"]
    assert res["rows"] == ["aes256"]


def test_msfvenom_bind_payload_no_lhost_and_next_uses_out_path(tmp_path, monkeypatch):
    import payloads.msfvenom_tools as mv

    captured = {}

    def fake_run(argv, **_kwargs):
        captured["argv"] = argv
        out_idx = argv.index("-o") + 1
        with open(argv[out_idx], "wb") as fh:
            fh.write(b"<?php ?>")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(mv, "DROPBOX_DIR", tmp_path)
    monkeypatch.setattr(mv, "_locate_msfvenom", lambda: "/usr/bin/msfvenom")
    monkeypatch.setattr(mv.subprocess, "run", fake_run)

    res = asyncio.run(
        mv.generate_payload(preset="php_bind", lport=4444, start_handler=True)
    )
    assert res["status"] == "Success"
    assert not any(tok.startswith("LHOST=") for tok in captured["argv"])
    assert "LPORT=4444" in captured["argv"]
    assert res["out_path"] in res["next"][0]
    assert res["handler"]["started"] is False
    assert "bind payload" in res["handler"]["error"]


def test_msfvenom_reverse_payload_still_requires_lhost():
    import payloads.msfvenom_tools as mv

    res = asyncio.run(mv.generate_payload(preset="php", lport=4444))
    assert res["status"] == "Failed"
    assert "lhost is required" in res["error"]


def test_msfvenom_rejects_bad_iterations():
    import payloads.msfvenom_tools as mv

    res = asyncio.run(
        mv.generate_payload(preset="php", lhost="10.0.0.1", lport=4444, iterations="abc")  # type: ignore[arg-type]
    )
    assert res["status"] == "Failed"
    assert "iterations must be an integer" in res["error"]


# --- js_recon fixes -----------------------------------------------------------


def test_js_recon_no_duplicate_js_files_and_handles_js_query(monkeypatch):
    import payloads.js_recon as jr

    pages = {
        "http://target.test/": (
            '<html><script src="/app.js?v=1"></script>'
            '<script>fetch("/api/inline")</script></html>',
            200,
            "",
        ),
        "http://target.test/app.js?v=1": ('fetch("/api/users")', 201, ""),
    }
    monkeypatch.setattr("utils.scope_gate.check_scan", lambda _u: (True, "ok"))
    monkeypatch.setattr(jr, "_fetch", lambda url, _t, _i: pages[url])

    res = jr.extract_js_routes("http://target.test/")
    assert res["status"] == "Success"
    urls = [f["url"] for f in res["js_files"]]
    assert urls == ["http://target.test/", "http://target.test/app.js?v=1"]
    assert res["js_files"][1]["status"] == 201

    res_js = jr.extract_js_routes("http://target.test/app.js?v=1")
    assert res_js["page"]["scripts_found"] == 0
    assert [f["url"] for f in res_js["js_files"]] == ["http://target.test/app.js?v=1"]


# --- hash_crack fixes ---------------------------------------------------------


def test_hashcat_split_keeps_custom_charset_with_flag():
    import payloads.hash_crack as hc

    opts, pos = hc._split_hashcat_positionals(["-a", "3", "-1", "?l?d", "?1?1?1"])
    assert opts == ["-a", "3", "-1", "?l?d"]
    assert pos == ["?1?1?1"]


def test_hashcat_glued_attack_mode_skips_wordlist(monkeypatch):
    import payloads.hash_crack as hc

    captured = {}
    monkeypatch.setattr(hc, "_preflight", lambda *_a: "/usr/bin/hashcat")
    monkeypatch.setattr(hc, "_probe_hashcat_backends", lambda: {"available": True})
    monkeypatch.setattr(hc, "_default_wordlist", lambda: "/tmp/should-not-append.txt")

    def fake_launch(cmd, hashfile, **_kw):
        captured["cmd"] = cmd
        hc._drop_hashfile(hashfile)
        return {"job_id": "hc1", "status": "running"}

    monkeypatch.setattr(hc, "_launch_hash_crack", fake_launch)
    res = hc.run_hashcat("5d41402abc4b2a76b9719d911017c592", 0, options="--attack-mode=3 ?l?l?l")
    assert res["status"] == "running"
    assert "-a" not in captured["cmd"]
    assert "/tmp/should-not-append.txt" not in captured["cmd"]
    assert captured["cmd"][-1] == "?l?l?l"


def test_hashcat_bad_mode_does_not_leak_hashfile(monkeypatch):
    import payloads.hash_crack as hc

    monkeypatch.setattr(hc, "_preflight", lambda *_a: "/usr/bin/hashcat")
    monkeypatch.setattr(hc, "_probe_hashcat_backends", lambda: {"available": True})
    created = []
    orig_write = hc._write_hashfile

    def tracking_write(h):
        p = orig_write(h)
        created.append(p)
        return p

    monkeypatch.setattr(hc, "_write_hashfile", tracking_write)
    res = hc.run_hashcat("5d41402abc4b2a76b9719d911017c592", "not-a-mode")  # type: ignore[arg-type]
    assert res["status"] == "Failed"
    assert created == []


def test_show_commands_report_nonzero_exit(monkeypatch):
    import payloads.hash_crack as hc

    monkeypatch.setattr(hc, "_preflight", lambda *_a: "/usr/bin/fake")
    monkeypatch.setattr(
        hc.subprocess,
        "run",
        lambda *_a, **_kw: SimpleNamespace(returncode=2, stdout="", stderr="bad format"),
    )
    assert hc.john_show("5d41402abc4b2a76b9719d911017c592")["status"] == "Failed"
    assert hc.hashcat_show("5d41402abc4b2a76b9719d911017c592", 0)["status"] == "Failed"


# --- fastcgi fixes ------------------------------------------------------------


def test_fastcgi_document_root_no_double_slash():
    import payloads.fastcgi as fc

    assert fc._default_params("/var/www/html/index.php")["DOCUMENT_ROOT"] == "/var/www/html"
    assert fc._default_params("/index.php")["DOCUMENT_ROOT"] == "/"


def test_fastcgi_read_record_handles_truncated_header():
    import payloads.fastcgi as fc

    class _ShortSock:
        def recv(self, _n):
            return b"\x01\x06"  # only 2 bytes, then EOF

    orig = fc._recv_exact
    try:
        fc._recv_exact = lambda _s, _n: b"\x01\x06"
        assert fc._read_record(_ShortSock()) == (0, 0, b"")
    finally:
        fc._recv_exact = orig


def test_fastcgi_validates_port_and_extra_params(monkeypatch):
    import payloads.fastcgi as fc

    monkeypatch.setattr("utils.scope_gate.check_scan", lambda _t: (True, "ok"))
    assert fc.fastcgi_request("127.0.0.1", port=99999)["status"] == "Failed"
    assert fc.fastcgi_request("127.0.0.1", extra_params="{bad json")["status"] == "Failed"
    assert fc.fastcgi_php_exec("127.0.0.1", port=0)["status"] == "Failed"


def test_fastcgi_php_exec_omits_forced_closing_tag(monkeypatch):
    import payloads.fastcgi as fc

    captured = {}
    monkeypatch.setattr("utils.scope_gate.check_scan", lambda _t: (True, "ok"))

    def fake_send(_h, _p, _params, body=b"", timeout=10.0):
        captured["body"] = body
        return {"stdout": "Content-type: text/html\r\n\r\nok", "stderr": "", "app_status": 0, "elapsed": 0.01}

    monkeypatch.setattr(fc, "_fastcgi_send", fake_send)
    res = fc.fastcgi_php_exec("127.0.0.1", php_code="echo 1; // trailing comment")
    assert res["response_body"] == "ok"
    assert captured["body"].startswith(b"<?php ")
    assert not captured["body"].endswith(b"?>")


# --- burp / tube / untrusted_target fixes -------------------------------------


def test_burp_env_helpers_handle_invalid_values(monkeypatch):
    import payloads.burp_fleet as bf

    monkeypatch.setenv("BURP_FLEET_UNIT_TTL_HOURS", "oops")
    monkeypatch.setenv("BURP_FLEET_UNIT_GC_INTERVAL_S", "oops")
    assert bf._unit_ttl_hours() == bf._BURP_UNIT_TTL_HOURS_DEFAULT
    assert bf._unit_gc_interval() == bf._BURP_UNIT_GC_INTERVAL_DEFAULT


def test_untrusted_target_stamps_present():
    import payloads.fastcgi as fc
    import payloads.hydra as hy
    import payloads.sqlmap as sm

    for fn in (
        fc.fastcgi_request,
        fc.fastcgi_php_exec,
        hy.hydra_status,
        sm.sqlmap_status,
        sm.sqlmap_fleet_status,
        sm.sqlmap_fleet_results,
    ):
        assert getattr(fn, "_untrusted_target", False) is True, fn.__name__
