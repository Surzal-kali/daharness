"""Hermetic security regression tests for auxiliaries/ Cluster 2 hardening."""

from __future__ import annotations

from pathlib import Path

import pytest

from auxiliaries import _program_scope_match, _program_scope_store, impacket_suite, ldap_search


@pytest.mark.parametrize(
    "bad_opts",
    [
        "-H ldap://evil.test",
        "-f /etc/passwd",
        "-y /tmp/secret",
        "-t /tmp",
        "-tt /tmp",
        "-T /tmp",
        "-o ldif-wrap=no",
        "-D cn=admin",
        "-w secret",
        "-b dc=evil,dc=com",
        "-s sub",
        "-z 0",
        "-l 999",
        "-x",
        "-Hldap://evil.test",
        "unbalanced 'quote",
    ],
)
def test_ldap_build_argv_rejects_disallowed_extra_options(bad_opts: str):
    with pytest.raises(ValueError):
        ldap_search._build_argv(
            host="10.0.0.5",
            port=389,
            base_dn="dc=lab,dc=local",
            scope="sub",
            filter_str="(objectClass=*)",
            attributes=[],
            bind_dn="",
            bind_password="",
            size_limit=50,
            timeout=10.0,
            extra_options=bad_opts,
        )


def test_ldap_build_argv_allows_safe_flags():
    argv = ldap_search._build_argv(
        host="10.0.0.5",
        port=389,
        base_dn="dc=lab,dc=local",
        scope="sub",
        filter_str="(objectClass=*)",
        attributes=[],
        bind_dn="",
        bind_password="",
        size_limit=50,
        timeout=10.0,
        extra_options="-ZZ -L -P 3",
    )
    assert "-ZZ" in argv
    assert "-L" in argv
    assert argv[argv.index("-P") + 1] == "3"


@pytest.mark.parametrize(
    "bad_opts",
    [
        "-dc-ip 198.51.100.9",
        "--dc-ip=198.51.100.9",
        "-target-ip 198.51.100.9",
        "--target-ip=198.51.100.9",
        "-kdcHost dc.evil.test",
        "-outputfile /tmp/evil.txt",
        "--",
        "unbalanced 'quote",
    ],
)
def test_impacket_validate_extra_options_rejects_overrides(bad_opts: str):
    with pytest.raises(ValueError):
        impacket_suite._validate_extra_options(bad_opts)


def test_impacket_validate_extra_options_allows_auth_flags():
    assert impacket_suite._validate_extra_options("-hashes :deadbeef -k") == [
        "-hashes",
        ":deadbeef",
        "-k",
    ]


def test_impacket_validate_output_file_containment(tmp_path: Path, monkeypatch):
    monkeypatch.setattr("constants.resolve_workspace_root", lambda: tmp_path)
    inside = impacket_suite._validate_output_file("loot/hashes.txt")
    assert Path(inside).resolve() == (tmp_path / "loot" / "hashes.txt").resolve()
    with pytest.raises(ValueError):
        impacket_suite._validate_output_file("../../etc/passwd")


def test_write_scope_file_blocks_path_traversal(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(_program_scope_store, "resolve_workspace_root", lambda: tmp_path)
    manifest = {
        "platform": "../../tmp",
        "handle": "../../evil",
        "in_scope": [{"asset_type": "DOMAIN", "asset_identifier": "example.com"}],
        "out_of_scope_assets": [],
    }
    written = _program_scope_store._write_scope_file(manifest)
    assert written
    written_path = Path(written).resolve()
    assert written_path.is_relative_to(tmp_path.resolve())
    assert written_path.exists()
    assert _program_scope_store._sanitize_scope_id("..") == "_"


def test_program_scope_match_trailing_dot_ipv6_wildcard_blockchain():
    assert _program_scope_match._match_asset(
        "https://evil.example.com./",
        {"asset_type": "DOMAIN", "asset_identifier": "example.com"},
    )
    assert _program_scope_match._match_asset(
        "evil.example.com.",
        {"asset_type": "WILDCARD", "asset_identifier": "*.example.com"},
    )
    assert _program_scope_match._match_asset(
        "https://evil.example.com./admin",
        {"asset_type": "URL", "asset_identifier": "https://evil.example.com/admin"},
    )
    assert not _program_scope_match._match_asset(
        "a.com",
        {"asset_type": "WILDCARD", "asset_identifier": "*.*.a.com"},
    )
    assert _program_scope_match._match_asset(
        "[2001:db8::1]:8080",
        {"asset_type": "IP", "asset_identifier": "2001:db8::1"},
    )
    assert _program_scope_match._match_asset(
        "2001:db8::1",
        {"asset_type": "CIDR", "asset_identifier": "2001:db8::/32"},
    )
    assert not _program_scope_match._match_asset(
        "",
        {"asset_type": "BLOCKCHAIN", "asset_identifier": "0x1234567890"},
    )
    assert not _program_scope_match._match_asset(
        "a",
        {"asset_type": "BLOCKCHAIN", "asset_identifier": "0xabc1234567"},
    )
    # OTHER must not preempt DOMAIN in _find_match.
    domain_asset = {"asset_type": "DOMAIN", "asset_identifier": "example.com"}
    other_asset = {"asset_type": "OTHER", "asset_identifier": "example.com"}
    assert _program_scope_match._find_match("api.example.com", [other_asset, domain_asset]) is domain_asset
