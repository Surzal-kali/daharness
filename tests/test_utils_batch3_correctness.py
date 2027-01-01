"""Regression tests for utils/ Batch 3 correctness fixes."""

from __future__ import annotations

import base64
import hashlib
import http.cookiejar
import json
import time
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from utils import (
    agent_identity,
    cli_options,
    cookie_jar,
    crypto_kit,
    evidence,
    findings,
    memory_tools,
    packetcraft,
    result_projection,
    tool_budget,
    wordlists,
)


class TestResultProjection:
    def test_extract_with_regex_stops_at_first_closing_form(self):
        html = (
            '<form action="/login"><input name="user"><input name="pass"></form>'
            '<form action="/search"><input name="q"></form>'
        )
        out = result_projection._extract_with_regex(html)
        forms = out["forms"]
        assert len(forms) == 2
        assert [i["name"] for i in forms[0]["inputs"]] == ["user", "pass"]
        assert [i["name"] for i in forms[1]["inputs"]] == ["q"]

    def test_cap_result_fields_enforces_total_byte_cap(self):
        big = {
            "rows": [
                {"a": "x" * 4000, "b": "y" * 4000, "c": "z" * 4000}
                for _ in range(64)
            ],
            "raw": b"hello" * 2000,
            "tup": ("t" * 500, "u" * 500),
            "tags": {"k1", "k2"},
        }
        capped = result_projection._cap_result_fields(big, byte_cap=16384)
        size = len(json.dumps(capped, default=str).encode("utf-8"))
        assert size <= 16384

    def test_build_page_clamps_offset_limit_and_caps_items(self):
        big_rows = [{"blob": "A" * 10000} for _ in range(5)]
        res = {"rows": big_rows}
        env = result_projection._build_page(
            res, "t", "scratch:0123456789abcdef", {}, offset=-5, limit=0
        )
        assert env["offset"] == 0
        assert env["limit"] == 50
        assert len(json.dumps(env["rows"], default=str).encode("utf-8")) <= result_projection._LARGE_MODE_BYTE_CAP

    def test_project_result_keeps_outer_provenance_on_early_returns(self):
        prov = {"untrusted_target": True, "source": "analysis_target"}
        err_env = {
            "status": "Failed",
            "_provenance": prov,
            "result": {"status": "error", "msg": "boom"},
        }
        out = result_projection.project_result(
            err_env, agent_id="agent-a", tool_id="t", result_mode="digest"
        )
        assert out["_provenance"] == prov

        small_env = {
            "status": "Success",
            "_provenance": prov,
            "result": {"ok": True},
        }
        out2 = result_projection.project_result(
            small_env, agent_id="agent-a", tool_id="t", result_mode="digest"
        )
        assert out2["_provenance"] == prov


class TestToolBudget:
    def test_wrap_result_cannot_be_suppressed_by_tool_dict(self):
        res = {"data": "ok", "tool_budget": {}}
        out = tool_budget.wrap_result(res, "STOP NOW", {"status": "last_call"})
        assert out["tool_budget"]["directive"] == "STOP NOW"
        assert out["_tool_budget_from_tool"] == {}

        non_dict = tool_budget.wrap_result([1, 2], "STOP NOW", {"status": "last_call"})
        assert non_dict["tool_budget"]["directive"] == "STOP NOW"

    def test_refund_releases_cell_limit_slot(self):
        tb = tool_budget.ToolBudget(limit=10, cell_limit=1, inner_cell_limit=5)
        dec1, _ = tb.pre_dispatch("agent-a", "turn-1", "payloads.nmap.scan", cell_id="cell-1")
        assert dec1 == tool_budget.BUDGET_OK
        assert tb.refund("agent-a", "turn-1", "payloads.nmap.scan", cell_id="cell-1") is True
        dec2, _ = tb.pre_dispatch("agent-a", "turn-1", "payloads.nmap.scan", cell_id="cell-2")
        assert dec2 == tool_budget.BUDGET_OK

    def test_scratch_byte_exhaustion_uses_byte_wording(self):
        msg = tool_budget.terminal_directive(
            tool_budget.BUDGET_EXHAUSTED, 50000, 32768, scope="scratch_bytes"
        )
        assert "bytes used" in msg
        assert "read calls used" not in msg


class TestCookieJar:
    def test_host_of_handles_ipv6_userinfo_backslash_and_trailing_dot(self):
        assert cookie_jar._host_of("http://[::1]:8080/foo") == "::1"
        assert cookie_jar._host_of("http://[2001:db8::1]:8080/bar") == "2001:db8::1"
        assert cookie_jar._host_of("http://user:pass@example.com:8080/x") == "example.com"
        assert cookie_jar._host_of(r"http://evil.com\@good.com/") == ""
        assert cookie_jar._host_of("http://example.com./foo") == "example.com"

    def test_httponly_case_insensitive_secure_filter_crlf_and_none_value(self, tmp_path):
        jar = cookie_jar.CookieJarStore(db_path=tmp_path / "cj.db")
        c = http.cookiejar.Cookie(
            version=0, name="sid", value=None, port=None, port_specified=False,
            domain="app.example", domain_specified=False, domain_initial_dot=False,
            path="/", path_specified=True, secure=True, expires=None,
            discard=True, comment=None, comment_url=None, rest={"httponly": None},
        )
        jar.store_response_cookies([c], origin="https://app.example/")
        rows = jar.cookies_for("https://app.example/")
        assert len(rows) == 1
        assert rows[0].value == ""
        assert "HttpOnly" in rows[0]._rest

        # Secure cookie must NOT emit on http://, MUST emit on https://
        assert jar.cookie_header("http://app.example/") is None
        assert jar.cookie_header("https://app.example/") == "sid="

        # CRLF rejected
        bad = jar.store_cookie("app.example", "evil", "1\r\nX-Injected: 1")
        assert bad["stored"] is False


class TestPacketcraftCorrectness:
    def test_craft_http_response_dns_multi_and_dhcp_chaddr(self):
        pc = packetcraft.PacketCraft()
        resp = pc.craft_http_response("10.0.0.1", "10.0.0.2", status_code=200, payload=b"ok")
        assert bytes(resp)

        dns = pc.craft_dns_response_multi("10.0.0.1", "10.0.0.2", "example.com", ["1.2.3.4", "5.6.7.8"])
        assert dns["DNS"].ancount == 2
        with pytest.raises(ValueError):
            pc.craft_dns_response_multi("10.0.0.1", "10.0.0.2", "example.com", [])

        dhcp = pc.dhcp_discover("aa:bb:cc:dd:ee:ff")
        assert bytes(dhcp["BOOTP"])[28:34] == bytes.fromhex("aabbccddeeff")

    def test_modify_packet_targets_tcp_flags_and_recomputes_checksum(self):
        from scapy.all import IP, TCP
        pkt = IP(src="10.0.0.1", dst="10.0.0.2", ttl=64) / TCP(sport=1234, dport=80, flags="S")
        wire = packetcraft._packet_from_hex(packetcraft._packet_to_hex(pkt))
        orig_chksum = wire[IP].chksum
        mod = packetcraft.PacketUtils().modify_packet(wire, ttl=1, flags="RA")
        assert str(mod[TCP].flags) == "RA"
        assert mod[IP].chksum is None
        rebuilt = packetcraft._packet_from_hex(packetcraft._packet_to_hex(mod))
        assert rebuilt[IP].chksum != orig_chksum
        with pytest.raises(ValueError):
            packetcraft.PacketUtils().modify_packet(wire, bogus_field=1)

    def test_list_pcaps_streams_with_pcap_reader(self, tmp_path, monkeypatch):
        from scapy.all import IP, ICMP, wrpcap
        monkeypatch.setenv("PCAP_DIR", str(tmp_path))
        wrpcap(str(tmp_path / "sample.pcap"), [IP(src="1.1.1.1", dst="2.2.2.2") / ICMP()])
        out = packetcraft.list_pcaps()
        assert "sample.pcap" in out and "1 pkts" in out


class TestCryptoKit:
    def test_decode_blob_does_not_rot13_plaintext(self):
        out = crypto_kit.decode_blob("hello world!")
        assert out["final"] == "hello world!"
        assert out["steps"] == []

    def test_jwt_decode_handles_alg_none_nondict_huge_ts_and_trailing_dot(self):
        def _b64(obj):
            return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

        tok_none = f"{_b64({'alg': 'none', 'typ': 'JWT'})}.{_b64({'sub': 'u', 'exp': 10**20})}."
        out = crypto_kit.jwt_decode(tok_none)
        assert out["status"] == "Success"
        assert out["signature_present"] is False
        assert not any("HMAC" in f for f in out["suspicious"])
        assert any("alg=none" in f for f in out["suspicious"])

        tok_arr = f"{_b64([1, 2])}.{_b64({'sub': 'u'})}.sig"
        assert crypto_kit.jwt_decode(tok_arr)["status"] == "Failed"

    def test_check_hash_wordlist_handles_latin1(self, tmp_path):
        wl = tmp_path / "wl.txt"
        pw = "caf\xe9".encode("latin-1")
        wl.write_bytes(b"nope\n" + pw + b"\n")
        target = hashlib.md5(pw).hexdigest()
        res = crypto_kit.check_hash_wordlist(target, wordlist=str(wl))
        assert res["status"] == "Success" and res["found"] is True


class TestMiscBatch3:
    def test_preflight_wordlists_finds_stock_kali_rockyou(self, tmp_path):
        (tmp_path / "rockyou.txt").write_text("password\n", encoding="utf-8")
        rep = wordlists.preflight_wordlists(root=str(tmp_path))
        assert "rockyou.txt" in rep["common_present"]

    def test_cli_options_rejects_triple_dash_go_flag(self):
        specs = {"--foo": cli_options.FlagSpec(kind="int")}
        assert cli_options._normalize_go_key("---foo", specs) is None
        with pytest.raises(ValueError):
            cli_options.parse_allowed_flags("---foo=1", specs, style="go")

    def test_resolve_mcp_call_identity_blank_announced_and_dict_header(self):
        aid, prov = agent_identity.resolve_mcp_call_identity(
            announced="",
            http_headers={"X-Daharness-Agent-Id": "agent-hdr"},
        )
        assert aid == "agent-hdr" and prov == "declared"

    def test_rank_recall_hits_edge_cases(self):
        hits = [
            {"document": "a", "metadata": {"created_at": "bad"}, "distance": None},
            {"document": "b", "metadata": {"created_at": time.time()}, "distance": 0.1},
        ]
        assert memory_tools.rank_recall_hits(hits, limit=0) == []
        assert memory_tools.rank_recall_hits(hits, limit=-1) == []
        out = memory_tools.rank_recall_hits(hits, limit=5)
        assert len(out) == 2

    def test_evidence_ttl_zero_and_resolve_terminal_guard(self, tmp_path, monkeypatch):
        ev_db = tmp_path / "ev.db"
        monkeypatch.setenv("EVIDENCE_DB", str(ev_db))
        store = evidence.EvidenceStore(db_path=str(ev_db))
        monkeypatch.setattr(evidence, "_STORE", store)
        monkeypatch.setattr("utils.engagement.current_slug", lambda: "eng-t")

        msg = evidence.record_evidence("credential", "u:p", ttl_hours=0)
        assert "24h" in msg
        eid = store.list_open()[0]["entry_id"]
        with pytest.raises(evidence.EvidenceError):
            store.resolve(eid, "promoted", resolved_by="   ")
        store.resolve(eid, "promoted", resolved_by="F-001")
        with pytest.raises(evidence.EvidenceError, match="already"):
            store.resolve(eid, "wontfix")
        store.close()

    def test_report_finding_writes_db_before_memory_and_render_once(self, tmp_path, monkeypatch):
        monkeypatch.setenv("WORKSPACE_ROOT", str(tmp_path))
        calls: list[str] = []

        fake_finding = MagicMock(id="F-001")
        fake_store = MagicMock()
        fake_store.add.side_effect = lambda **kw: (calls.append("db"), fake_finding)[1]
        fake_store.render_markdown.side_effect = lambda **kw: (calls.append("render"), "# md")[1]
        fake_store.write_markdown.side_effect = lambda **kw: (calls.append(f"write:{kw.get('content')}"), tmp_path / "out.md")[1]
        monkeypatch.setattr(findings, "FindingStore", lambda: fake_store)
        monkeypatch.setattr(findings, "remember_text", lambda **kw: calls.append("mem"))

        findings.report_finding(title="t", severity="high", asset="a")
        assert calls[:2] == ["db", "mem"]

        calls.clear()
        findings.render_findings()
        assert calls == ["render", "write:# md"]
