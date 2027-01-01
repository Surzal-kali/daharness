"""Regression tests for SQLite and scope-cache permission hardening."""

import os
import sqlite3
import tempfile
from pathlib import Path

from auxiliaries import _program_scope_store
from daharness.vector_store import VectorStore
from utils import scope_gate
from utils.sessions import DatabaseManager
from utils.state_perms import reconcile_sqlite_modes
from utils.web_auth import WebSessionStore


def test_reconcile_sqlite_modes_strips_world_bits_and_skips_symlinks(tmp_path):
    db = tmp_path / "store.db"
    wal = tmp_path / "store.db-wal"
    shm = tmp_path / "store.db-shm"
    target = tmp_path / "victim.txt"

    db.write_bytes(b"")
    wal.write_bytes(b"")
    target.write_bytes(b"")
    os.chmod(db, 0o644)
    os.chmod(wal, 0o666)
    os.chmod(target, 0o644)
    shm.symlink_to(target)

    reconcile_sqlite_modes(db)

    assert (db.stat().st_mode & 0o777) == 0o660
    assert (wal.stat().st_mode & 0o777) == 0o660
    # Symlink target must never be chmodded through the link.
    assert (target.stat().st_mode & 0o777) == 0o644


def test_vector_store_reconcile_does_not_set_world_bits_and_skips_symlinks(tmp_path):
    db = tmp_path / "vectors.db"
    conn = sqlite3.connect(str(db))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.commit()
    conn.close()
    os.chmod(db, 0o644)

    wal = tmp_path / "vectors.db-wal"
    wal.write_bytes(b"")
    os.chmod(wal, 0o666)

    target = tmp_path / "outside.txt"
    target.write_bytes(b"")
    os.chmod(target, 0o644)
    shm = tmp_path / "vectors.db-shm"
    if shm.exists() or shm.is_symlink():
        shm.unlink()
    shm.symlink_to(target)

    # Invoke the reconciler directly on a minimal stub with .path set so we
    # test exact mode logic without pulling in embedding/model setup.
    stub = object.__new__(VectorStore)
    stub.path = str(db)
    stub._reconcile_db_modes()

    assert (db.stat().st_mode & 0o777) == 0o660
    assert (wal.stat().st_mode & 0o777) == 0o660
    assert (target.stat().st_mode & 0o777) == 0o644


def test_web_session_store_sets_group_rw_without_world_bits(tmp_path):
    db = tmp_path / "daweb_sessions.db"
    conn = sqlite3.connect(str(db))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.commit()
    conn.close()
    os.chmod(db, 0o644)

    store = WebSessionStore(db)
    try:
        assert (db.stat().st_mode & 0o777) == 0o660
        for suffix in ("-wal", "-shm"):
            sidecar = Path(str(db) + suffix)
            if sidecar.exists():
                assert (sidecar.stat().st_mode & 0o007) == 0
                assert (sidecar.stat().st_mode & 0o060) == 0o060
    finally:
        store.close()


def test_database_manager_reconciles_ids_db_modes(tmp_path):
    db = tmp_path / "ids.db"
    db.write_bytes(b"")
    os.chmod(db, 0o644)

    with DatabaseManager(str(db)):
        pass

    assert (db.stat().st_mode & 0o777) == 0o660


def test_scope_cache_dir_and_files_strip_world_bits(tmp_path, monkeypatch):
    monkeypatch.setattr(_program_scope_store, "resolve_workspace_root", lambda: tmp_path)
    scope_dir = tmp_path / "scope"
    scope_dir.mkdir(mode=0o755)
    os.chmod(scope_dir, 0o755)

    manifest = {
        "handle": "acme",
        "platform": "h1",
        "in_scope": [{"asset_type": "WILDCARD", "asset_identifier": "*.example.com"}],
        "out_of_scope_assets": [],
    }
    cache_path = Path(_program_scope_store._save_cache("acme", manifest, "h1"))
    scope_file = Path(_program_scope_store._write_scope_file(manifest))

    assert (scope_dir.stat().st_mode & 0o777) == 0o770
    assert (cache_path.stat().st_mode & 0o777) == 0o660
    assert (scope_file.stat().st_mode & 0o777) == 0o660


def test_scope_cache_fallback_is_per_uid_and_private(tmp_path, monkeypatch):
    # Force WORKSPACE_ROOT/scope mkdir to fail with PermissionError by placing
    # a regular file where the workspace root directory would be.
    blocker = tmp_path / "not_a_dir"
    blocker.write_text("blocker")
    fake_tmp = tmp_path / "tmp"
    fake_tmp.mkdir()

    monkeypatch.setattr(_program_scope_store, "resolve_workspace_root", lambda: blocker)
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(fake_tmp))

    manifest = {"handle": "priv", "platform": "h1", "in_scope": []}
    cache_path = Path(_program_scope_store._save_cache("priv", manifest, "h1"))

    expected_dir = fake_tmp / f"framework-scope-cache-{os.geteuid()}"
    assert cache_path.parent == expected_dir
    assert (expected_dir.stat().st_mode & 0o777) == 0o700
    assert (cache_path.stat().st_mode & 0o777) == 0o600


def test_scope_gate_write_state_is_0660_with_no_leftover_tmp(tmp_path, monkeypatch):
    state_file = tmp_path / "scope" / ".armed_packet_scope.json"
    monkeypatch.setattr(scope_gate, "_state_path", lambda: state_file)
    scope_gate._CACHE.clear()

    scope_gate._write_state({"handle": "local-lab", "platform": "lab"})

    assert state_file.is_file()
    assert (state_file.stat().st_mode & 0o777) == 0o660
    assert list(state_file.parent.glob("*.tmp")) == []


def _probe_fcntl_lock(path, q):
    import fcntl

    fd = os.open(path, os.O_RDWR)
    try:
        fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        q.put("lost")
    except BlockingIOError:
        q.put("held")
    finally:
        os.close(fd)


def test_reconcile_sqlite_modes_preserves_posix_fcntl_locks(tmp_path):
    """Opening and closing a db/sidecar with O_RDONLY drops ALL POSIX fcntl
    locks held by the process on that inode (including WAL's -shm DMS lock),
    which caused SIGBUS crashes under multiprocess contention."""
    import fcntl
    import multiprocessing as mp

    db = tmp_path / "locked.db"
    db.write_bytes(b"data")
    os.chmod(db, 0o644)

    lock_fd = os.open(db, os.O_RDWR)
    try:
        fcntl.lockf(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        reconcile_sqlite_modes(db)
        assert (db.stat().st_mode & 0o777) == 0o660

        q = mp.Queue()
        p = mp.Process(target=_probe_fcntl_lock, args=(str(db), q))
        p.start()
        p.join(timeout=10)
        assert p.exitcode == 0
        assert q.get(timeout=5) == "held"
    finally:
        os.close(lock_fd)


