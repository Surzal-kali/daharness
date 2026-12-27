"""Tests for scope-gate enforcement in auxiliaries/amass.py launchers."""

from __future__ import annotations

import json
from typing import Any

import pytest

from auxiliaries import amass
from utils import scope_gate
from utils.scope_gate import ScopeGateError


@pytest.fixture
def armed_acme(state_root):
    scope_dir = state_root / "scope"
    scope_dir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "handle": "acme",
        "platform": "lab",
        "in_scope": [{"asset_type": "WILDCARD", "asset_identifier": "*.example.com"}],
        "out_of_scope_assets": [
            {"asset_type": "DOMAIN", "asset_identifier": "blocked.example.com"}
        ],
    }
    (scope_dir / "lab_acme.json").write_text(json.dumps(manifest))
    scope_gate._CACHE.clear()
    res = scope_gate.arm("acme", platform="lab")
    assert res["ok"], res
    yield state_root
    scope_gate.disarm()
    scope_gate._CACHE.clear()


@pytest.mark.parametrize("launcher", [amass.run_amass, amass.subdomain_enum])
@pytest.mark.parametrize(
    "target,options",
    [
        ("evil.test", "-active"),
        ("evil.test", ""),
        ("blocked.example.com", "-active"),
        ("   ", "-active"),
    ],
)
def test_amass_launchers_block_out_of_scope_targets(
    armed_acme, monkeypatch, launcher, target, options
):
    def _boom(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("launch_job must not be called when scope rejects")

    monkeypatch.setattr(amass, "launch_job", _boom)

    with pytest.raises(ScopeGateError):
        launcher(target, options=options)


@pytest.mark.parametrize("launcher", [amass.run_amass, amass.subdomain_enum])
def test_amass_launchers_reject_df_flag(armed_acme, monkeypatch, launcher):
    def _boom(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("launch_job must not be called when -df is passed")

    monkeypatch.setattr(amass, "launch_job", _boom)

    with pytest.raises(ValueError, match="-df"):
        launcher("example.com", options="-active -df /tmp/oos.txt")


@pytest.mark.parametrize("launcher", [amass.run_amass, amass.subdomain_enum])
def test_amass_launchers_allow_in_scope_target(armed_acme, monkeypatch, launcher):
    seen: dict[str, Any] = {}

    def _fake_launch(cmd, **kwargs):
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        return {"job_id": "j1", "status": "running"}

    monkeypatch.setattr(amass, "launch_job", _fake_launch)
    monkeypatch.setattr(amass, "_store_amass_meta", lambda *a, **kw: None)

    res = launcher("  api.example.com  ", options="-active")
    assert res["status"] == "running"
    assert seen["kwargs"]["target"] == "api.example.com"
    assert "-d" in seen["cmd"] and "api.example.com" in seen["cmd"]
