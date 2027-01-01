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
