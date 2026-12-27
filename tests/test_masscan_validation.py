"""Tests for masscan CWE-20 and scope-inversion hardening."""

from __future__ import annotations

import pytest

from auxiliaries import masscan as mc
from utils.scope_gate import ScopeGateError


# --- target / ports / exclude / rate / adapter validation -------------------


@pytest.mark.parametrize(
    "good_target",
    [
        "10.0.0.1",
        "10.0.0.0/24",
        "192.168.1.1-50",
        "192.168.1.1-192.168.1.50",
        "10.0.0.0/24,192.168.0.1",
        "2001:db8::/32",
    ],
)
def test_validate_masscan_target_accepts_valid_specs(good_target):
    assert mc._validate_masscan_ip_spec(good_target) == good_target


@pytest.mark.parametrize(
    "bad_target",
    [
        "-iL",
        "10.0.0.1 -iL",
        "10.0.0.1,--conf=/tmp/x",
        "10.0.0.1/99",
        "10.0.0.1-2001:db8::1",
        "10.0.0.1\n10.0.0.2",
        "10.0.0.1\x00",
        "not-an-ip.example",
    ],
)
def test_validate_masscan_target_rejects_bad_specs(bad_target):
    with pytest.raises(ValueError):
        mc._validate_masscan_ip_spec(bad_target)


@pytest.mark.parametrize(
    "bad_ports",
    [
        "-oJ /tmp/x",
        "80,99999",
        "100-50",
        "X:80",
        "80\n443",
        "80;id",
    ],
)
def test_validate_masscan_ports_rejects_bad_specs(bad_ports):
    with pytest.raises(ValueError):
        mc._validate_masscan_ports(bad_ports)


def test_validate_masscan_ports_accepts_valid_specs():
    assert mc._validate_masscan_ports("80,443,20-25,U:161,U:1024-1100") == "80,443,20-25,U:161,U:1024-1100"


@pytest.mark.parametrize("bad_rate", [0, -10, True, False, "fast"])
def test_masscan_rejects_invalid_rate(bad_rate, monkeypatch):
    monkeypatch.setattr("utils.scope_gate.check_scan", lambda t: (True, "ok"))
    res = mc.run_masscan("192.168.56.1", rate=bad_rate)
    assert res["status"] == "error"
    assert "rate" in res["error"].lower()


def test_masscan_rejects_bad_adapter(monkeypatch):
    monkeypatch.setattr("utils.scope_gate.check_scan", lambda t: (True, "ok"))
    with pytest.raises(ValueError, match="adapter"):
        mc.run_masscan("192.168.56.1", adapter="-h")


def test_masscan_rejects_bad_exclude(monkeypatch):
    monkeypatch.setattr("utils.scope_gate.check_scan", lambda t: (True, "ok"))
    with pytest.raises(ValueError, match="exclude"):
        mc.run_masscan("192.168.56.1", exclude="-iL")


# --- subversive flags / options rejected fail-closed ------------------------


@pytest.mark.parametrize(
    "flags,options,hint",
    [
        ("-iL /tmp/targets.txt", "", "scope"),
        ("--includefile=/tmp/targets.txt", "", "scope"),
        ("", "--range 10.0.0.0/8", "target"),
        ("--readscan /tmp/scan.bin", "", "file read"),
        ("-c /tmp/masscan.conf", "", "config"),
        ("", "--conf=/tmp/masscan.conf", "config"),
        ("--resume", "", "disallowed"),
        ("--shards 1/4", "", "disallowed"),
        ("-oJ/tmp/evil.json", "", "disallowed"),
        ("-oJ /tmp/evil.json", "", "-oJ"),
        ("--output-filename=/tmp/evil.json", "", "-oJ"),
        ("-p 22", "", "ports"),
        ("--rate 1000000", "", "rate"),
        ("--excludefile /tmp/ex.txt", "", "exclude"),
        ("--adapter-ip 1.2.3.4", "", "adapter-ip"),
        ("-e eth0", "", "adapter"),
        ("--nmap", "", "disallowed"),
        ("--banners", "--banners", "duplicate"),
        ("--ttl 300", "", "<= 255"),
        ("--http-url no-leading-slash", "", "'/'"),
        ("--banners extra-positional", "", "unexpected positional"),
        ("--banners -- -iL /tmp/x", "", "disallowed '--'"),
        ("--http-header 'unclosed", "", "malformed"),
    ],
)
def test_masscan_rejects_subversive_flags(flags, options, hint, monkeypatch):
    launched = []
    monkeypatch.setattr(mc, "launch_job", lambda *a, **k: launched.append(a))
    with pytest.raises(ValueError) as exc:
        mc.run_masscan("192.168.56.1", flags=flags, options=options)
    assert hint.lower() in str(exc.value).lower()
    assert launched == []


# --- legitimate flags + secondary Host scope gating -------------------------


def test_masscan_accepts_legitimate_flags(monkeypatch):
    monkeypatch.setattr("utils.scope_gate.check_scan", lambda t: (True, "ok"))
    monkeypatch.setattr(mc, "_detect_local_ip", lambda: "192.168.56.1")
    captured = {}

    def fake_launch(cmd, **kwargs):
        captured["cmd"] = cmd
        return {"job_id": "m1", "status": "running", "log_file": "/tmp/m.log"}

    monkeypatch.setattr(mc, "launch_job", fake_launch)
    res = mc.run_masscan(
        "192.168.56.0/24",
        ports="80,443,U:161",
        rate=50,
        flags="--banners --open-only --ttl 64",
        options='--http-method GET --http-url /status --http-header "X-Test: 1"',
    )
    assert res["status"] == "running"
    cmd = captured["cmd"]
    assert cmd[:4] == ["masscan", "192.168.56.0/24", "-p", "80,443,U:161"]
    assert "--rate" in cmd and "50" in cmd
    assert "--banners" in cmd and "--open-only" in cmd
    assert cmd[-2] == "-oJ"


@pytest.mark.parametrize(
    "opts,hint",
    [
        ("--http-host evil.example", "--http-host"),
        ('--http-header "Host: evil.example"', "Host header"),
        ('--http-field "Host: evil.example"', "Host header"),
    ],
)
def test_masscan_secondary_host_scope_gated(opts, hint, monkeypatch):
    def fake_check_scan(target):
        if "evil.example" in target:
            return False, "out of scope"
        return True, "ok"

    monkeypatch.setattr("utils.scope_gate.check_scan", fake_check_scan)
    with pytest.raises(ScopeGateError, match=hint):
        mc.run_masscan("192.168.56.10", options=opts)
