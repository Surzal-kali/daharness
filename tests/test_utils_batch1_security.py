"""Regression tests for utils/ Batch 1 security & fail-closed fixes."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from utils import gated_http, log_reader, runtime_config, scope_gate, state_perms
from utils.job_store import JobStore
from utils.scratch_store import ScratchStore


def _write_scope(tmp_path: Path, monkeypatch, state: dict, manifest: dict | None = None) -> Path:
    ws = tmp_path / "ws"
    scope_dir = ws / "scope"
    scope_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("WORKSPACE_ROOT", str(ws))
    scope_gate._CACHE.clear()
    p = scope_dir / ".armed_packet_scope.json"
    p.write_text(json.dumps(state), encoding="utf-8")
    if manifest is not None:
        monkeypatch.setattr(scope_gate, "_load_manifest", lambda h, pl: manifest)
    else:
        monkeypatch.setattr(scope_gate, "_load_manifest", lambda h, pl: None)
    return p


class TestScopeGateFailClosed:
    def test_corrupt_json_fails_closed_everywhere(self, tmp_path, monkeypatch):
        ws = tmp_path / "ws"
        scope_dir = ws / "scope"
        scope_dir.mkdir(parents=True)
        monkeypatch.setenv("WORKSPACE_ROOT", str(ws))
        scope_gate._CACHE.clear()
        (scope_dir / ".armed_packet_scope.json").write_text("{truncated", encoding="utf-8")

        assert scope_gate.is_armed() is True
        ok_scan, msg_scan = scope_gate.check_scan("10.0.0.1")
        assert ok_scan is False and "invalid JSON" in msg_scan
        ok_send, msg_send = scope_gate.check_send("10.0.0.1")
        assert ok_send is False and "invalid JSON" in msg_send
        dis, reason = scope_gate.is_disabled("payloads.nmap.scan")
        assert dis is True and reason == "<corrupt_scope_state>"
        assert scope_gate.status()["ok"] is False
        assert scope_gate.list_ips()["ok"] is False
        assert scope_gate.list_disabled()["ok"] is False
        assert scope_gate.add_ip("10.0.0.2")["ok"] is False

    def test_non_object_json_fails_closed(self, tmp_path, monkeypatch):
        ws = tmp_path / "ws"
        scope_dir = ws / "scope"
        scope_dir.mkdir(parents=True)
        monkeypatch.setenv("WORKSPACE_ROOT", str(ws))
        scope_gate._CACHE.clear()
        (scope_dir / ".armed_packet_scope.json").write_text('["not", "a", "dict"]', encoding="utf-8")

        ok, msg = scope_gate.check_scan("example.com")
        assert ok is False and "JSON object" in msg

    def test_ipv6_allowlist_cannot_bless_ipv4_hyphen_range(self, tmp_path, monkeypatch):
        _write_scope(
            tmp_path,
            monkeypatch,
            {"handle": "t", "platform": "lab", "strict": True, "allowlist": {"::/64": "v6"}},
            manifest={"in_scope": [], "out_of_scope_assets": []},
        )
        ok, _ = scope_gate.check_scan("203.0.113.1-255")
        assert ok is False

    def test_malformed_cidr_does_not_skip_valid_cidr(self, tmp_path, monkeypatch):
        _write_scope(
            tmp_path,
            monkeypatch,
            {
                "handle": "t",
                "platform": "lab",
                "strict": True,
                "allowlist": {"not/a/cidr": "bad", "10.0.0.0/24": "good"},
            },
            manifest={"in_scope": [], "out_of_scope_assets": []},
        )
        ok, reason = scope_gate.check_send("10.0.0.5")
        assert ok is True and "10.0.0.0/24" in reason

    def test_ip_boundary_honors_cidr_blessing(self, tmp_path, monkeypatch):
        _write_scope(
            tmp_path,
            monkeypatch,
            {
                "handle": "t",
                "platform": "lab",
                "strict": True,
                "ip_boundary": True,
                "allowlist": {"10.0.0.0/24": "lab"},
            },
            manifest={
                "in_scope": [{"asset_type": "DOMAIN", "asset_identifier": "app.lab"}],
                "out_of_scope_assets": [],
            },
        )
        monkeypatch.setattr(scope_gate, "_resolved_ips", lambda host: ["10.0.0.5"])
        ok, _ = scope_gate.check_scan("app.lab")
        assert ok is True

    def test_broad_cidr_refuses_overlapping_oos_subcidr_and_missing_manifest(self, tmp_path, monkeypatch):
        _write_scope(
            tmp_path,
            monkeypatch,
            {"handle": "t", "platform": "lab", "strict": True, "allowlist": {}},
            manifest={
                "in_scope": [{"asset_type": "CIDR", "asset_identifier": "10.0.0.0/16"}],
                "out_of_scope_assets": [{"asset_type": "IP_ADDRESS", "asset_identifier": "10.0.1.5"}],
            },
        )
        ok, msg = scope_gate.check_scan("10.0.0.0/22")
        assert ok is False and "out-of-scope" in msg

        # Missing manifest must refuse even with strict=False.
        _write_scope(
            tmp_path,
            monkeypatch,
            {"handle": "t", "platform": "lab", "strict": False, "allowlist": {}},
            manifest=None,
        )
        ok2, msg2 = scope_gate.check_scan("10.0.0.0/24")
        assert ok2 is False and "manifest not loadable" in msg2

    def test_multi_url_and_mixed_list_split_and_refuse_evil_target(self, tmp_path, monkeypatch):
        _write_scope(
            tmp_path,
            monkeypatch,
            {"handle": "t", "platform": "h1", "strict": True, "allowlist": {}},
            manifest={
                "in_scope": [{"asset_type": "OTHER", "asset_identifier": "https://good.example"}],
                "out_of_scope_assets": [],
            },
        )
        ok1, _ = scope_gate.check_scan("https://good.example https://evil.example")
        assert ok1 is False
        ok2, _ = scope_gate.check_scan("10.0.0.1 https://evil.example")
        assert ok2 is False

    def test_backslash_in_url_authority_fails_closed(self, tmp_path, monkeypatch):
        _write_scope(
            tmp_path,
            monkeypatch,
            {"handle": "t", "platform": "h1", "strict": True, "allowlist": {}},
            manifest={
                "in_scope": [{"asset_type": "DOMAIN", "asset_identifier": "in-scope.example"}],
                "out_of_scope_assets": [],
            },
        )
        ok, _ = scope_gate.check_scan(r"https://evil.com\@in-scope.example/")
        assert ok is False

    def test_ipv4_mapped_ipv6_unwrapped_and_add_remove_canonicalized(self, tmp_path, monkeypatch):
        _write_scope(
            tmp_path,
            monkeypatch,
            {"handle": "t", "platform": "h1", "strict": True, "allowlist": {}},
            manifest={
                "in_scope": [],
                "out_of_scope_assets": [{"asset_type": "IP_ADDRESS", "asset_identifier": "203.0.113.10"}],
            },
        )
        ok_oos, _ = scope_gate.check_send("::ffff:203.0.113.10")
        assert ok_oos is False

        assert scope_gate.add_ip("  2001:0db8::0001  ", "v6")["ip"] == "2001:db8::1"
        assert scope_gate.remove_ip("2001:0db8:0:0:0:0:0:1")["ok"] is True


class TestStatePermsAndSymlinkHardening:
    def test_reconcile_sqlite_modes_skips_symlink_and_heals_journal(self, tmp_path):
        db = tmp_path / "x.db"
        db.write_bytes(b"db")
        journal = tmp_path / "x.db-journal"
        journal.write_bytes(b"j")
        victim = tmp_path / "victim"
        victim.write_bytes(b"v")
        wal = tmp_path / "x.db-wal"
        wal.symlink_to(victim)

        os.chmod(db, 0o604)
        os.chmod(journal, 0o604)
        os.chmod(victim, 0o604)

        state_perms.reconcile_sqlite_modes(db)

        assert (db.stat().st_mode & 0o777) == 0o660
        assert (journal.stat().st_mode & 0o777) == 0o660
        assert (victim.stat().st_mode & 0o777) == 0o604

    def test_repair_root_owned_sqlite_does_not_hang_on_fifo(self, tmp_path):
        db = tmp_path / "fifo.db"
        os.mkfifo(db)
        repaired, failed = state_perms.repair_root_owned_sqlite(
            db, target_uid=os.getuid(), target_gid=os.getgid()
        )
        assert repaired == []
        assert failed == []

    def test_no_chown_subprocess_left_in_stores(self):
        for rel in ("utils/cookie_jar.py", "utils/snapshot_cache.py", "utils/scratch_store.py"):
            src = Path(rel).read_text(encoding="utf-8")
            assert '["chown"' not in src

    def test_log_reader_refuses_symlink(self, tmp_path, monkeypatch):
        secret = tmp_path / "secret.txt"
        secret.write_text("TOPSECRET\n", encoding="utf-8")
        link = tmp_path / "fake.log"
        link.symlink_to(secret)
        with pytest.raises(OSError):
            log_reader._tail_lines(str(link), 10)

    def test_job_store_gc_skips_symlinked_dir_and_file(self, tmp_path):
        jobs_dir = tmp_path / "jobs"
        store = JobStore(jobs_dir=jobs_dir)
        outside_dir = tmp_path / "outside"
        outside_dir.mkdir()
        victim = outside_dir / "keep.log"
        victim.write_text("keep", encoding="utf-8")
        old_ts = time.time() - 100 * 3600
        os.utime(victim, (old_ts, old_ts))

        (jobs_dir / "symlink_tool").symlink_to(outside_dir)
        real_tool = jobs_dir / "real_tool"
        real_tool.mkdir()
        (real_tool / "sym.log").symlink_to(victim)

        res = store._log_garbage_collect(force=True)
        assert res["deleted"] == 0
        assert victim.exists()


class TestScratchStoreHardening:
    def test_retrieve_and_delete_ignore_tampered_payload_path(self, tmp_path):
        store = ScratchStore(
            db_path=str(tmp_path / "scratch.db"),
            data_dir=str(tmp_path / "scratch-data"),
        )
        victim = tmp_path / "victim.json.gz"
        victim.write_bytes(gzip.compress(b'{"secret":"nope"}'))
        env = store.store({"ok": 1}, agent_id="agent-a", tool_id="t")
        sid = env["scratch_ref"].split(":", 1)[1]

        with store.conn:
            store.conn.execute(
                "UPDATE scratch_entries SET payload_path = ? WHERE id = ?",
                (str(victim), sid),
            )
        res = store.retrieve(env["scratch_ref"], agent_id="agent-a")
        assert res["status"] == "ok"
        assert res["result"] == {"ok": 1}

        row = store.conn.execute("SELECT * FROM scratch_entries WHERE id = ?", (sid,)).fetchone()
        store._delete_entry(row)
        assert victim.exists()

    def test_retrieve_rejects_symlink_and_sha_mismatch_and_gzip_bomb(self, tmp_path, monkeypatch):
        store = ScratchStore(
            db_path=str(tmp_path / "scratch.db"),
            data_dir=str(tmp_path / "scratch-data"),
        )
        # SHA-256 mismatch
        env = store.store({"hello": "world"}, agent_id="agent-a", tool_id="t")
        sid = env["scratch_ref"].split(":", 1)[1]
        p = store.data_dir / f"{sid}.json.gz"
        p.write_bytes(gzip.compress(b'{"hello":"tampered"}'))
        res = store.retrieve(env["scratch_ref"], agent_id="agent-a")
        assert res["status"] == "error" and "corrupted" in res["error"]

        # Symlink payload rejected
        victim = tmp_path / "victim2.json.gz"
        raw = gzip.compress(b'{"hello":"sym"}')
        victim.write_bytes(raw)
        p.unlink()
        p.symlink_to(victim)
        with store.conn:
            store.conn.execute(
                "UPDATE scratch_entries SET sha256 = ? WHERE id = ?",
                (hashlib.sha256(raw).hexdigest(), sid),
            )
        res_sym = store.retrieve(env["scratch_ref"], agent_id="agent-a")
        assert res_sym["status"] == "error" and "corrupted" in res_sym["error"]

        # Corrupt deflate stream does not raise uncaught zlib.error
        p.unlink()
        bad_gz = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03BAD"
        p.write_bytes(bad_gz)
        with store.conn:
            store.conn.execute(
                "UPDATE scratch_entries SET sha256 = ? WHERE id = ?",
                (hashlib.sha256(bad_gz).hexdigest(), sid),
            )
        res_bad = store.retrieve(env["scratch_ref"], agent_id="agent-a")
        assert res_bad["status"] == "error" and "corrupted" in res_bad["error"]

        # Gzip bomb exceeding _MAX_PAYLOAD_BYTES rejected
        import utils.scratch_store as ss_mod
        monkeypatch.setattr(ss_mod, "_MAX_PAYLOAD_BYTES", 64)
        bomb = gzip.compress(json.dumps({"pad": "A" * 512}).encode("utf-8"))
        p.write_bytes(bomb)
        with store.conn:
            store.conn.execute(
                "UPDATE scratch_entries SET sha256 = ? WHERE id = ?",
                (hashlib.sha256(bomb).hexdigest(), sid),
            )
        res_bomb = store.retrieve(env["scratch_ref"], agent_id="agent-a")
        assert res_bomb["status"] == "error" and "corrupted" in res_bomb["error"]


class TestPacketcraftL2L3:
    def test_bare_ipv4_colliding_ethertype_stays_ip(self):
        from scapy.all import IP, TCP
        from utils.packetcraft import _packet_dst, _packet_from_hex, _packet_to_hex

        for src in ("8.0.69.0", "8.6.1.1", "129.0.1.1", "134.221.1.1"):
            pkt = IP(src=src, dst="1.1.1.1") / TCP(sport=1234, dport=80)
            rt = _packet_from_hex(_packet_to_hex(pkt))
            assert isinstance(rt, IP), f"expected bare IP for src={src}, got {rt.summary()}"
            assert _packet_dst(rt) == "1.1.1.1"

    def test_real_ethernet_frames_still_parse_as_ether(self):
        from scapy.all import ARP, Dot1Q, Ether, IP, TCP
        from utils.packetcraft import _packet_dst, _packet_from_hex, _packet_to_hex

        # Apple OUI starting with 0x4c (same high nibble as IPv4 version 4)
        eth_ip = Ether(src="00:11:22:33:44:55", dst="4c:1f:cc:00:11:22") / IP(
            src="10.0.0.1", dst="10.0.0.2"
        ) / TCP(sport=12345, dport=443)
        rt1 = _packet_from_hex(_packet_to_hex(eth_ip))
        assert isinstance(rt1, Ether) and _packet_dst(rt1) == "10.0.0.2"

        eth_vlan = Ether(src="00:11:22:33:44:55", dst="4c:1f:cc:00:11:22") / Dot1Q(
            vlan=10
        ) / IP(src="10.0.0.1", dst="10.0.0.3") / TCP(sport=1234, dport=80)
        rt2 = _packet_from_hex(_packet_to_hex(eth_vlan))
        assert isinstance(rt2, Ether) and Dot1Q in rt2 and _packet_dst(rt2) == "10.0.0.3"

        eth_arp = Ether(dst="ff:ff:ff:ff:ff:ff", src="4c:1f:cc:00:11:22") / ARP(
            psrc="10.0.0.1", pdst="10.0.0.9"
        )
        rt3 = _packet_from_hex(_packet_to_hex(eth_arp))
        assert isinstance(rt3, Ether) and ARP in rt3 and _packet_dst(rt3) == "10.0.0.9"


class TestRuntimeConfigHardening:
    def test_update_rejects_userinfo_query_fragment_and_corrupt_json(self, tmp_path, monkeypatch):
        cfg = tmp_path / "runtime_config.json"
        monkeypatch.setenv("RUNTIME_CONFIG_PATH", str(cfg))

        for bad in (
            "http://user:pass@127.0.0.1:8080/v1",
            "https://example.com/v1?api_key=secret",
            "https://example.com/v1#frag",
        ):
            with pytest.raises(ValueError):
                runtime_config.update_overrides({"model_base_url": bad})
            with pytest.raises(ValueError):
                runtime_config.update_overrides({"embed_url": bad})

        # Hand-edited file with secret URL must still be redacted in masked_view.
        cfg.write_text(json.dumps({"model_base_url": "https://u:p@api.example/v1?k=secret"}))
        view = runtime_config.masked_view()
        assert view["model_base_url"] == "https://api.example/v1"

        # Corrupt JSON fails closed instead of wiping saved config.
        cfg.write_text("{corrupt", encoding="utf-8")
        with pytest.raises(ValueError, match="corrupt"):
            runtime_config.update_overrides({"model_name": "m"})

    def test_concurrent_updates_preserve_both_fields(self, tmp_path, monkeypatch):
        cfg = tmp_path / "runtime_config.json"
        monkeypatch.setenv("RUNTIME_CONFIG_PATH", str(cfg))
        errors: list[Exception] = []

        def worker(key: str, val: str):
            try:
                runtime_config.update_overrides({key: val})
            except Exception as exc:
                errors.append(exc)

        t1 = threading.Thread(target=worker, args=("model_name", "m1"))
        t2 = threading.Thread(target=worker, args=("system_prompt", "p1"))
        t1.start(); t2.start(); t1.join(); t2.join()
        assert not errors
        data = runtime_config.load_overrides()
        assert data["model_name"] == "m1"
        assert data["system_prompt"] == "p1"


class TestGatedHttpHardening:
    def _mk_resp(self, status: int, location: str | None = None):
        r = MagicMock()
        r.status_code = status
        r.headers = {"Location": location} if location is not None else {}
        return r

    def test_cross_origin_redirect_strips_sensitive_headers_and_clears_params(self, monkeypatch):
        monkeypatch.setattr(gated_http, "check_scan", lambda url: (True, "ok"))
        seen: list[dict] = []
        sess = MagicMock()

        def fake_request(method, url, **kw):
            seen.append({"method": method, "url": url, "headers": kw["headers"], "params": kw["params"]})
            if len(seen) == 1:
                return self._mk_resp(302, "https://other.example/dest")
            return self._mk_resp(200)

        sess.request.side_effect = fake_request
        resp, hops = gated_http.gated_request(
            "GET",
            "https://start.example/a",
            headers={"Authorization": "Bearer secret", "Cookie": "sid=1", "Host": "start.example", "User-Agent": "ua"},
            params={"token": "abc"},
            session=sess,
        )
        assert resp.status_code == 200 and len(hops) == 2
        assert seen[0]["params"] == {"token": "abc"}
        assert seen[1]["params"] is None
        assert seen[1]["headers"] == {"User-Agent": "ua"}

    def test_same_origin_redirect_keeps_auth_and_clears_params(self, monkeypatch):
        monkeypatch.setattr(gated_http, "check_scan", lambda url: (True, "ok"))
        seen: list[dict] = []
        sess = MagicMock()

        def fake_request(method, url, **kw):
            seen.append({"headers": kw["headers"], "params": kw["params"]})
            if len(seen) == 1:
                return self._mk_resp(307, "/step2")
            return self._mk_resp(200)

        sess.request.side_effect = fake_request
        gated_http.gated_request(
            "POST",
            "https://same.example/step1",
            headers={"Authorization": "Bearer keep"},
            params={"p": "1"},
            session=sess,
        )
        assert seen[1]["headers"] == {"Authorization": "Bearer keep"}
        assert seen[1]["params"] is None

    @pytest.mark.parametrize("bad_loc", [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https://ok.example/a\r\nX-Injected: 1",
    ])
    def test_bad_redirect_scheme_or_crlf_rejected(self, monkeypatch, bad_loc):
        monkeypatch.setattr(gated_http, "check_scan", lambda url: (True, "ok"))
        sess = MagicMock()
        sess.request.return_value = self._mk_resp(302, bad_loc)
        with pytest.raises(gated_http.ScopeGateError):
            gated_http.gated_request("GET", "https://ok.example/", session=sess)
