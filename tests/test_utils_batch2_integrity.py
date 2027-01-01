"""Regression tests for utils/ Batch 2 data-integrity & concurrency fixes."""

from __future__ import annotations

import json
import sqlite3
import sys
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from utils import background_job, brain_sessions, chat_sessions, engagement, fleet_scheduler, journal
from utils.console_lane import KernelSessionManager
from utils.evidence import EvidenceError, EvidenceStore
from utils.job_store import JobStore
from utils.session_manager import SessionManager
from utils.worker_queue import WorkerQueue


class TestEngagementAndJournal:
    def test_operator_connect_does_not_clobber_lane_conn_or_flush_spool(self, monkeypatch):
        lane_conn = MagicMock(closed=0)
        op_conn = MagicMock(closed=0)
        flushed: list = []

        monkeypatch.setitem(engagement._DB, "conn", lane_conn)
        monkeypatch.setitem(engagement._DB, "connected_as", engagement._lane_role())
        monkeypatch.setitem(engagement._DB, "down_until", 0.0)
        monkeypatch.setattr(engagement, "_open_pg_connection", lambda role: op_conn)
        monkeypatch.setattr(engagement, "_flush_spool", lambda c: flushed.append(c) or 0)

        got = engagement.connect(role="harness_operator", force=True)
        assert got is op_conn
        assert engagement._DB["conn"] is lane_conn
        assert flushed == []

        # Restore clean module state
        monkeypatch.setitem(engagement._DB, "conn", None)
        monkeypatch.setitem(engagement._DB, "connected_as", None)

    def test_spool_enforces_row_cap_and_ttl(self, tmp_path, monkeypatch):
        monkeypatch.setenv("WORKSPACE_ROOT", str(tmp_path))
        monkeypatch.setattr(engagement, "_SPOOL_CONN", None)
        monkeypatch.setattr(engagement, "_SPOOL_MAX_ROWS", 3)
        monkeypatch.setattr(engagement, "_SPOOL_TTL_HOURS", 1.0)

        # Seed one expired row
        conn = engagement._spool_conn()
        conn.execute(engagement._SPOOL_DDL)
        conn.execute(
            "INSERT INTO journal_spool (ts, payload) VALUES (?, ?)",
            (time.time() - 7200, json.dumps({"tool_id": "old"})),
        )
        conn.commit()

        for i in range(5):
            engagement._spool_dispatch_row({"tool_id": f"t{i}"})

        rows = conn.execute("SELECT payload FROM journal_spool ORDER BY spool_id").fetchall()
        assert [json.loads(r[0])["tool_id"] for r in rows] == ["t2", "t3", "t4"]
        conn.close()
        engagement._SPOOL_CONN = None

    def test_flush_spool_stops_on_dead_pg_conn(self, tmp_path, monkeypatch):
        monkeypatch.setenv("WORKSPACE_ROOT", str(tmp_path))
        monkeypatch.setattr(engagement, "_SPOOL_CONN", None)
        for i in range(4):
            engagement._spool_dispatch_row({"tool_id": f"t{i}"})
        conn = engagement._spool_conn()
        conn.execute("UPDATE journal_spool SET fail_count = 1")
        conn.commit()

        dead_pg = MagicMock()
        dead_pg.closed = 1
        cur = MagicMock()
        cur.execute.side_effect = RuntimeError("connection closed")
        dead_pg.cursor.return_value = cur

        assert engagement._flush_spool(dead_pg) == 0
        # Should stop after the first row fails on a closed connection (replay + park = 2 calls).
        assert cur.execute.call_count == 2
        conn.close()
        engagement._SPOOL_CONN = None

    def test_write_dispatch_spools_on_mid_session_pg_drop(self, monkeypatch):
        spooled: list[dict] = []
        invalidated: list = []

        dead_pg = MagicMock()
        dead_pg.closed = 1
        dead_pg.broken = False
        cur = MagicMock()
        cur.execute.side_effect = RuntimeError("lost connection")
        dead_pg.cursor.return_value.__enter__.return_value = cur

        monkeypatch.setattr(engagement, "connect", lambda: dead_pg)
        monkeypatch.setattr(engagement, "current_slug", lambda: "eng-1")
        monkeypatch.setattr(engagement, "_db_spool_eligible", lambda: True)
        monkeypatch.setattr(engagement, "_spool_dispatch_row", lambda r: spooled.append(r))
        monkeypatch.setattr(engagement, "_invalidate_conn", lambda c: invalidated.append(c))

        res = journal.write_dispatch(tool_id="demo.tool", status="ok", lane="repl")
        assert res is None
        assert invalidated == [dead_pg]
        assert len(spooled) == 1 and spooled[0]["tool_id"] == "demo.tool"

    def test_what_touched_escapes_like_clamps_limit_and_validates_since(self, monkeypatch):
        captured: list[tuple] = []
        conn = MagicMock()
        cur = MagicMock()
        cur.fetchall.return_value = []
        cur.execute.side_effect = lambda sql, params: captured.append((sql, list(params)))
        conn.cursor.return_value.__enter__.return_value = cur
        monkeypatch.setattr(engagement, "connect", lambda: conn)

        msg_bad = journal.what_touched("10.0.0.1", since_hours=-1)
        assert "Invalid since_hours" in msg_bad
        msg_nan = journal.what_touched("10.0.0.1", since_hours=float("nan"))
        assert "Invalid since_hours" in msg_nan

        journal.what_touched(r"100%_a\b", since_hours=2, limit=99999)
        sql, params = captured[0]
        assert "ESCAPE '\\'" in sql
        assert params[0] == r"%100\%\_a\\b%"
        assert params[-1] == 500

    def test_schema_and_insert_populate_journal_expires_at(self):
        assert "expires_at" in engagement._DISPATCH_INSERT_SQL
        sql = Path("packaging/postgres/init/002_schemas.sql").read_text(encoding="utf-8")
        assert "journal.default_ttl()" in sql
        assert "trg_journal_default_ttl" in sql


class TestFleetAndJobs:
    def test_sweep_stale_aba_guard(self, tmp_path, monkeypatch):
        sched = fleet_scheduler.FleetScheduler(store_dir=tmp_path / "fleet")
        # Insert an old running unit
        d = sched.request_unit("nmap", "10.0.0.1", agent_id="agent-a")
        uk = d["unit_key"]
        sched.bind_job(uk, "job-old")

        # Force old timestamp so suspects picks it up, then mutate row mid-sweep
        old_ts = time.time() - 10
        with sched.db_lock:
            sched.conn.execute(
                "UPDATE fleet_units SET started = ? WHERE unit_key = ?", (old_ts, uk)
            )
        new_ts = time.time()

        class FakeJobs:
            def observe(self, job_id):
                # Simulate race: unit released & re-acquired before sweep UPDATE
                with sched.db_lock:
                    sched.conn.execute(
                        "UPDATE fleet_units SET job_id = ?, started = ? WHERE unit_key = ?",
                        ("job-new", new_ts, uk),
                    )
                return {"exit_code": 0}

        import utils.job_store as js_mod
        monkeypatch.setattr(js_mod, "get_store", lambda: FakeJobs())
        res = sched.sweep_stale()
        assert res["count"] == 0
        row = sched.conn.execute(
            "SELECT status, job_id FROM fleet_units WHERE unit_key = ?", (uk,)
        ).fetchone()
        assert row["status"] == "running" and row["job_id"] == "job-new"

    def test_conflict_update_refreshes_auth_adjacent(self, tmp_path):
        sched = fleet_scheduler.FleetScheduler(store_dir=tmp_path / "fleet")
        d1 = sched.request_unit("http", "http://10.0.0.1/login", agent_id="agent-a", body="user=bob")
        assert d1["decision"] == "acquired"
        sched.release_unit(d1["unit_key"], force=True)

        d2 = sched.request_unit("http", "http://10.0.0.1/login", agent_id="agent-a", body="user=admin")
        assert d2["decision"] == "acquired"
        row = sched.conn.execute(
            "SELECT auth_adjacent FROM fleet_units WHERE unit_key = ?", (d2["unit_key"],)
        ).fetchone()
        assert row["auth_adjacent"] == 1

    def test_canonical_unit_key_does_not_hash_non_form_body(self):
        k1 = fleet_scheduler.canonical_unit_key("t", "http://h/x", body="secretA")
        k2 = fleet_scheduler.canonical_unit_key("t", "http://h/x", body="secretB")
        assert k1 == k2
        a1 = fleet_scheduler.canonical_unit_key("t", "http://h/x", body="[1,2,3]")
        a2 = fleet_scheduler.canonical_unit_key("t", "http://h/x", body="[4,5,6]")
        assert a1 == a2

    def test_numeric_span_handles_invalid_octets(self):
        assert fleet_scheduler._numeric_span("999.999.999.999") is None
        assert fleet_scheduler._numeric_span("http://999.999.999.999/x") is None

    def test_get_scheduler_caches_by_override_dir(self, tmp_path, monkeypatch):
        fleet_scheduler.reset_scheduler()
        monkeypatch.setenv("FLEET_STORE_DIR", str(tmp_path / "f1"))
        s1 = fleet_scheduler.get_scheduler()
        s2 = fleet_scheduler.get_scheduler()
        assert s1 is s2
        fleet_scheduler.reset_scheduler()

    def test_launch_job_rolls_down_force_when_bind_fails(self, tmp_path, monkeypatch):
        monkeypatch.setenv("FLEET_STORE_DIR", str(tmp_path / "fleet"))
        monkeypatch.setenv("BG_JOB_STORE_DIR", str(tmp_path / "jobs"))
        fleet_scheduler.reset_scheduler()
        killed: list[tuple[str, bool]] = []

        sched = fleet_scheduler.get_scheduler()
        monkeypatch.setattr(sched, "bind_job", lambda uk, jid: {"status": "no such unit"})
        monkeypatch.setattr(
            background_job,
            "terminate_job",
            lambda jid, force=False: killed.append((jid, force)) or {"status": "ok"},
        )

        with pytest.raises(RuntimeError, match="bind_job failed"):
            background_job.launch_job(
                [sys.executable, "-c", "import time; time.sleep(0.1)"],
                tool_name="t",
                target="10.0.0.1",
                agent_id="agent-a",
            )
        assert len(killed) == 1 and killed[0][1] is True
        fleet_scheduler.reset_scheduler()

    def test_job_store_stop_preserves_sigterm_and_short_circuits(self, tmp_path, monkeypatch):
        monkeypatch.setenv("BG_JOB_STORE_DIR", str(tmp_path / "jobs"))
        store = JobStore(jobs_dir=tmp_path / "jobs")
        res = store.launch(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            tool_name="sleepy",
            agent_id="agent-a",
            timeout=60,
        )
        jid = res["job_id"]
        stopped = store.stop(jid, force=True)
        assert stopped["status"] == "ok"
        assert store.get(jid)["exit_code"] == -15

        again = store.stop(jid, force=True)
        assert again["already_finished"] is True
        assert again["exit_code"] == -15

    def test_reaper_register_starts_single_thread(self, tmp_path):
        import utils._jobstore_reaper as reaper
        stores = [JobStore(jobs_dir=tmp_path / f"j{i}") for i in range(4)]
        threads = [threading.Thread(target=reaper.register, args=(s,)) for s in stores]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert reaper._REAPER_THREAD is not None and reaper._REAPER_THREAD.is_alive()


class TestWorkerQueueIntegrity:
    def test_advance_queue_uses_budget_requested_not_escalated_claim(self, tmp_path, monkeypatch):
        wq = WorkerQueue(store_dir=tmp_path / "wq")
        monkeypatch.setattr("utils.worker_queue.free_ram_mib", lambda: 10000)
        monkeypatch.setattr("utils.worker_queue._total_ram_mib", lambda: 12000)
        monkeypatch.setattr("utils.worker_queue._ram_floor_mib", lambda: 1000)

        from utils._workerqueue_keys import content_key
        uk = content_key("jadx", str(tmp_path / "a.apk"), argv=["echo", "ok"])
        now = time.time()
        # Past run had pin=2000, peak=3000 (overhead=1000).
        wq.conn.execute(
            "INSERT INTO worker_rss (unit_key, tool, peak_rss_mib, memory_budget, "
            "budget_requested, runs, finished_at, updated_at) "
            "VALUES (?, 'jadx', 3000, 2000, 2000, 1, ?, ?)",
            (uk, now, now),
        )
        # Queued request with pin=600 already stored escalated memory_budget=1600, budget_requested=600.
        wq.conn.execute(
            "INSERT INTO worker_units (unit_key, tool, target, agent_id, memory_budget, "
            "budget_requested, status, command, env, requested, queued_at) "
            "VALUES (?, 'jadx', 'a.apk', 'agent-a', 1600, 600, 'queued', ?, '{}', ?, ?)",
            (uk, json.dumps(["echo", "ok"]), now, now),
        )
        eff_calls: list[int] = []
        orig_eff = wq._effective_claim
        def spy_eff(k, budget):
            eff_calls.append(budget)
            return orig_eff(k, budget)
        monkeypatch.setattr(wq, "_effective_claim", spy_eff)
        monkeypatch.setattr(wq, "_launch_claim", lambda *a, **kw: {"status": "ok", "job_id": "j1"})

        wq.advance_queue()
        assert eff_calls and eff_calls[0] == 600

    def test_sample_unit_peak_respects_pid_reuse_fence(self, tmp_path, monkeypatch):
        wq = WorkerQueue(store_dir=tmp_path / "wq")
        called = False
        import utils._jobstore_procs as procs
        import utils.worker_queue as wq_mod
        monkeypatch.setattr(procs, "_pid_matches", lambda pid, ps, st: False)
        def fail_hwm(pid):
            nonlocal called
            called = True
            return 9999.0
        monkeypatch.setattr(wq_mod, "_rss_hwm_mib", fail_hwm)
        assert wq._sample_unit_peak("uk1", 12345, pid_start=100.0) is None
        assert called is False


class TestConsoleAndSessions:
    def test_kernel_interrupt_and_status_do_not_block_on_execute(self):
        mgr = KernelSessionManager()
        entered = threading.Event()
        release = threading.Event()

        class FakeKm:
            interrupted = False
            def is_alive(self):
                return True
            def interrupt_kernel(self):
                self.interrupted = True
                release.set()

        class FakeClient:
            def execute(self, *a, **kw):
                return "m1"
            def get_iopub_msg(self, timeout=1.0):
                entered.set()
                release.wait(timeout=5.0)
                return {"parent_header": {"msg_id": "m1"}, "msg_type": "status", "content": {"execution_state": "idle"}}

        km = FakeKm()
        mgr._km = km
        mgr._client = FakeClient()
        mgr._started_at = time.time()

        t = threading.Thread(target=mgr.execute, args=("time.sleep(99)", 10.0))
        t.start()
        assert entered.wait(timeout=2.0)

        st = mgr.status()
        assert st["running"] is True
        ir = mgr.interrupt()
        assert ir["ok"] is True and km.interrupted is True
        t.join(timeout=2.0)
        assert not t.is_alive()

    def test_brain_session_map_cached_by_override(self, tmp_path, monkeypatch):
        monkeypatch.setenv("BRAIN_SESSIONS_DB", str(tmp_path / "bs.db"))
        brain_sessions._map = None
        brain_sessions._map_key = None
        m1 = brain_sessions.get_brain_session_map()
        m2 = brain_sessions.get_brain_session_map()
        assert m1 is m2
        m1.close()
        brain_sessions._map = None
        brain_sessions._map_key = None

    def test_brain_sessions_concurrent_resolve(self, tmp_path):
        bs = brain_sessions.BrainSessionMap(db_path=str(tmp_path / "bs.db"))
        results: dict[str, int] = {}
        errors: list[Exception] = []
        def work(aid: str):
            try:
                results[aid] = bs.resolve(aid)
            except Exception as exc:
                errors.append(exc)
        threads = [threading.Thread(target=work, args=(f"agent-{i}",)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert not errors
        assert len(set(results.values())) == 8
        bs.close()

    def test_chat_sessions_concurrent_append_unique_seq(self, tmp_path):
        cs = chat_sessions.ChatSessionStore(db_path=tmp_path / "cs.db")
        sess = cs.create_session(title="t", agent_id="agent-a")
        sid = sess["session_id"]
        seqs: list[int] = []
        lock = threading.Lock()
        def work(i: int):
            msg = cs.append_message(sid, role="user", content=f"msg-{i}")
            with lock:
                seqs.append(msg["seq"])
        threads = [threading.Thread(target=work, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert sorted(seqs) == list(range(1, 11))
        cs.close()

    def test_session_manager_singleton_init_atomic(self):
        SessionManager._instance = None
        managers: list[SessionManager] = []
        def work():
            managers.append(SessionManager())
        threads = [threading.Thread(target=work) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert len({id(m) for m in managers}) == 1
        sid = managers[0].register("ssh", "10.0.0.1", object())
        assert SessionManager().get(sid) is not None

    def test_evidence_add_attempt_integrity_error_and_sweep_orphans(self, tmp_path):
        store = EvidenceStore(db_path=str(tmp_path / "ev.db"))
        e = store.record(
            kind="credential", summary="u:p", agent_id="agent-a",
            ttl_hours=1, engagement="test-eng",
        )
        eid = e["entry_id"]
        store.add_attempt(eid, "ssh", "10.0.0.1", "miss")
        with pytest.raises(EvidenceError, match="already attempted"):
            store.add_attempt(eid, "ssh", "10.0.0.1", "hit")

        # Expire entry and ensure _sweep removes orphaned attempts too
        with store.conn:
            store.conn.execute(
                "UPDATE evidence_entries SET expires_at = ? WHERE entry_id = ?",
                (time.time() - 10, eid),
            )
        assert store._sweep() == 1
        left = store.conn.execute(
            "SELECT COUNT(*) FROM evidence_attempts WHERE entry_id = ?", (eid,)
        ).fetchone()[0]
        assert left == 0
        store.close()


class TestParamikoCleanup:
    def test_run_ssh_command_closes_channel_on_normal_return(self):
        from utils import paramiko_client as pc

        chan = MagicMock()
        chan.recv_ready.return_value = False
        chan.recv_stderr_ready.return_value = False
        chan.exit_status_ready.return_value = True
        chan.recv_exit_status.return_value = 0

        transport = MagicMock()
        transport.is_active.return_value = True
        transport.open_session.return_value = chan
        client = MagicMock()
        client.get_transport.return_value = transport

        env = pc._run_ssh_command(client, "id")
        assert env["exit_code"] == 0
        chan.close.assert_called_once()

    def test_paramiko_client_closes_socket_on_timeout(self, monkeypatch):
        from utils import paramiko_client as pc

        fake_client = MagicMock()
        monkeypatch.setattr(pc.paramiko, "SSHClient", lambda: fake_client)
        monkeypatch.setattr("utils.scope_gate.check_scan", lambda h: (True, "ok"))

        def raise_to(*a, **kw):
            raise pc._SshExecTimeout()

        monkeypatch.setattr(pc, "_run_ssh_command", raise_to)
        out = pc.paramiko_client("10.0.0.1", "u", "p", "sleep 999")
        assert "exceeded" in out
        fake_client.close.assert_called_once()

    def test_ssh_shell_closes_channel_and_touches_session(self, monkeypatch):
        from utils import paramiko_client as pc

        chan = MagicMock()
        ready_seq = iter([False, True, False, False])
        chan.recv_ready.side_effect = lambda: next(ready_seq, False)
        chan.recv.return_value = b"uid=0\n"
        chan.closed = False
        chan.exit_status_ready.return_value = True

        transport = MagicMock()
        transport.is_active.return_value = True
        transport.open_session.return_value = chan

        sess = MagicMock()
        sess.client.get_transport.return_value = transport
        sess.metadata = {"hostname": "10.0.0.1"}

        monkeypatch.setattr(pc._sm, "get", lambda sid: sess)
        monkeypatch.setattr("utils.scope_gate.check_scan", lambda h: (True, "ok"))
        out = pc.ssh_shell("ssh:sess-0001", "id", timeout=2.0)
        assert "uid=0" in out
        chan.close.assert_called_once()
        sess.touch.assert_called_once()
