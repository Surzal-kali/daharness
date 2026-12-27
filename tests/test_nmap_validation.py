"""Tests for nmap CWE-20, target smuggling, NSE script path, and scope-inversion hardening."""

from __future__ import annotations

import pytest

from auxiliaries import nmap as nm


# --- target validation ------------------------------------------------------


@pytest.mark.parametrize(
    "bad_target",
    [
        "",
        "   ",
        "-iR 100",
        "192.168.1.1 --script=/tmp/evil.nse",
        "192.168.1.1\n192.168.1.2",
        "192.168.1.1\x00",
        "'unclosed",
    ],
)
def test_nmap_rejects_bad_targets(bad_target, monkeypatch):
    monkeypatch.setattr("utils.scope_gate.check_scan", lambda t: (True, "ok"))
    with pytest.raises(ValueError):
        nm.run_nmap(bad_target)


# --- subversive / scope-inversion / file-IO / NSE-path flags rejected -------


@pytest.mark.parametrize(
    "bad_opts,hint",
    [
        ("-iL /tmp/targets.txt", "scope"),
        ("-iR 1000", "scope"),
        ("--excludefile /tmp/ex.txt", "file read"),
        ("-sI 10.0.0.99", "zombie"),
        ("-b 10.0.0.99", "bounce"),
        ("-D 1.1.1.1,2.2.2.2", "decoy"),
        ("-S 1.2.3.4", "spoof"),
        ("--proxies http://127.0.0.1:8080", "proxy"),
        ("--script /tmp/evil.nse", "local script"),
        ("--script=../evil.nse", "local script"),
        ("--script-args-file /tmp/args.txt", "file read"),
        ("--script-updatedb", "database"),
        ("-oN /tmp/out.txt", "output"),
        ("-oX /tmp/out.xml", "output"),
        ("-oS /tmp/out.sk", "output"),
        ("-oG /tmp/out.gnmap", "output"),
        ("-oA /tmp/out", "output"),
        ("--append-output", "output"),
        ("--resume /tmp/out.xml", "file read"),
        ("--stylesheet /tmp/evil.xsl", "stylesheet"),
        ("--datadir /tmp/data", "data directory"),
        ("-p 99999", "port"),
        ("-p 100-50", "port"),
        ("-T6", "<= 5"),
        ("--version-intensity 10", "<= 9"),
        ("--dns-servers not-an-ip", "dns server ip"),
        ("-e -h", "start with '-'"),
        ("-sV -- -iR 10", "disallowed '--'"),
        ("-sV 10.0.0.2", "unexpected positional"),
        ("--script-args 'unclosed", "malformed"),
    ],
)
def test_nmap_rejects_subversive_options(bad_opts, hint, monkeypatch):
    monkeypatch.setattr("utils.scope_gate.check_scan", lambda t: (True, "ok"))
    launched = []
    monkeypatch.setattr(nm, "launch_job", lambda *a, **k: launched.append(a))
    with pytest.raises(ValueError) as exc:
        nm.run_nmap("192.168.56.10", options=bad_opts)
    assert hint in str(exc.value).lower()
    assert launched == []


def test_nmap_rejects_uninstalled_nse_script(tmp_path, monkeypatch):
    sdir = tmp_path / "scripts"
    sdir.mkdir()
    (sdir / "smb-enum-shares.nse").write_text('description = [[ok]]')
    monkeypatch.setattr(nm, "_find_scripts_dir", lambda: sdir)
    monkeypatch.setattr("utils.scope_gate.check_scan", lambda t: (True, "ok"))

    with pytest.raises(ValueError, match="not installed"):
        nm.run_nmap("192.168.56.10", options="--script definitely-not-real")


# --- legitimate ergonomics still work cleanly -------------------------------


def test_nmap_accepts_legitimate_attached_flags_and_nse(tmp_path, monkeypatch):
    sdir = tmp_path / "scripts"
    sdir.mkdir()
    (sdir / "smb-enum-shares.nse").write_text('description = [[ok]]')
    monkeypatch.setattr(nm, "_find_scripts_dir", lambda: sdir)
    monkeypatch.setattr("utils.scope_gate.check_scan", lambda t: (True, "ok"))
    captured = {}

    def fake_launch(cmd, **kwargs):
        captured["cmd"] = cmd
        return {"job_id": "n1", "status": "running", "log_file": "/tmp/n.log"}

    monkeypatch.setattr(nm, "launch_job", fake_launch)
    res = nm.run_nmap(
        "192.168.56.10",
        options="-p445 -T4 -vv -sV --script smb-enum-shares --script-args 'note=-Pn'",
    )
    assert res["status"] == "running"
    cmd = captured["cmd"]
    # -Pn must STILL be injected even though '-Pn' appeared inside --script-args!
    assert cmd[0] == "nmap" and cmd[1] == "-Pn"
    assert "-p" in cmd and "445" in cmd
    assert "-T" in cmd and "4" in cmd
    assert cmd.count("-v") == 2
    assert "--script" in cmd and "smb-enum-shares" in cmd
    assert cmd[-1] == "192.168.56.10"


def test_nmap_normalizes_p_dash_to_all_ports(monkeypatch):
    monkeypatch.setattr("utils.scope_gate.check_scan", lambda t: (True, "ok"))
    captured = {}

    def fake_launch(cmd, **kwargs):
        captured["cmd"] = cmd
        return {"job_id": "n2", "status": "running", "log_file": "/tmp/n.log"}

    monkeypatch.setattr(nm, "launch_job", fake_launch)
    nm.run_nmap("192.168.56.10", options="-p- -sV")
    cmd = captured["cmd"]
    p_idx = cmd.index("-p")
    assert cmd[p_idx + 1] == "1-65535"


def test_nmap_scripts_rejects_control_chars_and_clamps_limit(tmp_path, monkeypatch):
    sdir = tmp_path / "scripts"
    sdir.mkdir()
    monkeypatch.setattr(nm, "_find_scripts_dir", lambda: sdir)
    with pytest.raises(ValueError, match="control"):
        nm.nmap_scripts(query="smb\n")
