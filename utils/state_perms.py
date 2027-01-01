"""Cross-lane SQLite state-file mode reconcile (setgid-state-root convention).

Deb/state-root lanes share SQLite stores between processes under DIFFERENT
identities: the ``daharness`` service user owns
``/var/lib/daharness`` (2770 setgid, ``StateDirectoryMode``), operator
shells reach the same files through ``daharness``-group membership. The
service units carry ``UMask=0007``, but any file minted under a tighter
umask (a 022-umask wrapper, WSL's default, a legacy first boot) lands
group-read-only FOREVER — SQLite never re-chmods an existing database,
and the first cross-lane WAL write then dies with

    OperationalError: attempt to write a readonly database

Live 2026-10-31: ``run/brain_sessions.db`` minted 0640 degraded every
operator-lane dispatch (the durable agent→Brain-session ints silently
fell back to per-process mints); ``run/fleet/fleet.db`` and
``run/analysis_snapshots.db`` minted in the same batch carried the same
defect (the latter degraded the snapshot cache silently, by design).

Established defenses, by layer — this helper is the middle ones:

- Units' ``UMask=0007`` shapes files minted by the service lane onward.
- In-process backstop ON EVERY STORE OPEN (this module; the caller runs
  it after its WAL pragma so the ``-wal``/``-shm`` sidecars exist — they
  inherit the main db's mode, including its group-read-only defect).
  Precedent: ``daharness/vector_store.py:VectorStore._reconcile_db_modes``
  (the 2026-10-24 tool_registry.db WSL heal — kept self-contained there;
  do not refactor into this module in the same change).
- Offline backstop in the deb postinst (top-level + ``run/`` g+rw sweep
  on every install/upgrade).

Semantics: a no-op on a healthy tree (bit present), a silent heal where
the caller owns or can chmod the file, and a silent no-op where it
cannot (a non-owner lane's chmod raises PermissionError — the owner
lane or the postinst heals it instead). Never raises: caching and
resolution must degrade, not break, on a mode they cannot fix.
"""

from __future__ import annotations

import logging
import os
import sqlite3
import stat
import time
from pathlib import Path

logger = logging.getLogger(__name__)


def set_wal(conn: sqlite3.Connection) -> None:
    """Convert a SQLite connection to WAL mode, tolerating the first-converter race.

    The delete→WAL conversion can return ``SQLITE_BUSY`` immediately (not
    covered by ``busy_timeout``). Losing that race means another process
    already converted the db, so a readback of ``wal`` confirms success; only
    surface the error if the db is genuinely not WAL after retries.
    """
    for attempt in range(5):
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            return
        except sqlite3.OperationalError:
            try:
                row = conn.execute("PRAGMA journal_mode").fetchone()
                if row is not None and (row[0] or "").lower() == "wal":
                    return
            except sqlite3.OperationalError:
                pass  # winner still holds exclusive lock; retry after backoff
            time.sleep(0.05 * (attempt + 1))
    row = conn.execute("PRAGMA journal_mode").fetchone()
    if row is None or (row[0] or "").lower() != "wal":
        conn.execute("PRAGMA journal_mode=WAL")  # surface the real error


def _proc_fd_chmod(path: Path, target: int, fd: int) -> None:
    os.chmod(f"/proc/self/fd/{fd}", target)


def _use_opath_proc_fd() -> bool:
    """True when Linux O_PATH + /proc/self/fd is available.

    CRITICAL: opening a SQLite DB or ``-shm`` sidecar with ``O_RDONLY`` and
    closing that descriptor releases ALL POSIX ``fcntl`` advisory locks held
    by this process on that inode — including WAL's dead-man-switch lock on
    ``-shm``, letting a peer process reset/truncate ``-shm`` and triggering
    ``SIGBUS`` in ``libsqlite3``. An ``O_PATH`` descriptor carries no record
    locks, does not follow symlinks with ``O_NOFOLLOW``, and never blocks on
    FIFOs; ``/proc/self/fd/<fd>`` keeps the chmod/chown pinned to that inode.
    """
    return bool(getattr(os, "O_PATH", 0)) and os.path.isdir("/proc/self/fd")


def reconcile_sqlite_modes(db_path: str | os.PathLike[str], *, group_rw: int = 0o060) -> None:
    """Ensure ``db_path`` (+ its WAL sidecars, if present) is group-rw and
    not world-accessible.

    Best-effort and exception-free: every stat/chmod failure is a silent
    no-op (missing file, read-only mount, non-owner caller — the file was
    already readable or someone else owns the heal). Skips symlinks, sets
    group read/write bits, and strips world bits (``0o007``) left by a
    ``022`` umask; never widens owner bits. Never drops POSIX ``fcntl``
    locks held by open SQLite connections in this process.
    """
    _group_read = 0o040
    p = Path(db_path)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    o_path = getattr(os, "O_PATH", 0)
    use_opath = _use_opath_proc_fd()
    for suffix in ("", "-wal", "-shm", "-journal"):
        f = p.with_name(p.name + suffix)
        fd: int | None = None
        try:
            if use_opath:
                fd = os.open(f, o_path | o_nofollow)
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    continue
                mode = st.st_mode & 0o777
                target = (mode | group_rw | _group_read) & ~0o007
                if target != mode:
                    _proc_fd_chmod(f, target, fd)
            else:
                # Non-Linux fallback: avoid opening (and dropping locks on)
                # healthy regular files or following symlinks/FIFOs.
                lst = os.lstat(f)
                if not stat.S_ISREG(lst.st_mode):
                    continue
                mode = lst.st_mode & 0o777
                target = (mode | group_rw | _group_read) & ~0o007
                if target == mode:
                    continue
                fd = os.open(f, os.O_RDONLY | o_nofollow | o_nonblock)
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    continue
                mode = st.st_mode & 0o777
                target = (mode | group_rw | _group_read) & ~0o007
                if target != mode:
                    os.fchmod(fd, target)
        except FileNotFoundError:
            continue
        except OSError:
            # Non-owner lane (deb: operator vs daharness service user),
            # read-only mount, vanished sidecar, symlink (ELOOP) — the owner
            # lane's open or the postinst sweep is the layer that heals those;
            # this call must never break the store it is hardening.
            logger.debug(
                "state_perms: could not reconcile modes on %s", f, exc_info=True
            )
        finally:
            if fd is not None:
                os.close(fd)


def repair_root_owned_sqlite(
    db_path: str | os.PathLike[str],
    *,
    target_uid: int,
    target_gid: int,
) -> tuple[list[Path], list[Path]]:
    """Chown root-owned regular SQLite DB files (``-wal``/``-shm``/``-journal``)
    back to ``target_uid:target_gid`` without following symlinks.

    Uses ``O_PATH | O_NOFOLLOW`` + ``fstat`` + ``/proc/self/fd/<fd>`` ``chown``
    on Linux (falling back to ``O_RDONLY | O_NOFOLLOW | O_NONBLOCK`` +
    ``fchown`` elsewhere) so group members in a shared setgid state directory
    cannot redirect a root ``chown`` via a symlink, TOCTOU swap, or named
    pipe, and without releasing SQLite's POSIX ``fcntl`` locks.  Returns
    ``(repaired, failed)`` lists of paths.
    """
    repaired: list[Path] = []
    failed: list[Path] = []
    p = Path(db_path)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    o_path = getattr(os, "O_PATH", 0)
    use_opath = _use_opath_proc_fd()
    for suffix in ("", "-wal", "-shm", "-journal"):
        f = p.with_name(p.name + suffix)
        fd: int | None = None
        try:
            if use_opath:
                fd = os.open(f, o_path | o_nofollow)
                st = os.fstat(fd)
                if stat.S_ISLNK(st.st_mode):
                    failed.append(f)
                    continue
                if not stat.S_ISREG(st.st_mode) or st.st_uid != 0:
                    continue
                os.chown(f"/proc/self/fd/{fd}", target_uid, target_gid)
                repaired.append(f)
            else:
                fd = os.open(f, os.O_RDONLY | o_nofollow | o_nonblock)
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_uid != 0:
                    continue
                os.fchown(fd, target_uid, target_gid)
                repaired.append(f)
        except FileNotFoundError:
            continue
        except OSError:
            # Includes ELOOP (symlink rejected by O_NOFOLLOW) and EPERM.
            logger.debug(
                "state_perms: could not repair ownership on %s", f, exc_info=True
            )
            failed.append(f)
        finally:
            if fd is not None:
                os.close(fd)
    return repaired, failed