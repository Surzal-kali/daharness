//! The Brain's start-up OS dance — ported from listeners/thebrain.py
//! start_brain().
//!
//! This is the "how does Rust talk to the OS" milestone. The Python os/fcntl
//! calls split two ways in Rust:
//!   * portable file ops -> `std::fs` (create_dir_all, remove_file, metadata/ino,
//!     set_permissions);
//!   * Unix-only syscalls -> the `nix` crate (umask, flock). nix does the
//!     `unsafe { libc::... }` internally and hands back safe functions, so the
//!     unsafe stays confined to the crate — same philosophy as the FFI seam.
//!
//! What it reproduces from start_brain():
//!   * an exclusive advisory flock singleton guard (catches a reparented orphan
//!     still listening on an unlinked socket, which a connect-probe can't see);
//!   * a connect-probe before unlinking a leftover socket, so a LIVE sidecar is
//!     never clobbered;
//!   * per-lane socket permissions via a umask swap around bind (atomic — no
//!     bind-then-chmod race);
//!   * unlink-on-exit, but only if the socket on disk is still the inode WE
//!     bound.

use nix::fcntl::{Flock, FlockArg, OFlag};
use nix::sys::stat::{umask, Mode};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tokio::net::UnixListener;

/// Serializes the process-global `umask()` swap around `UnixListener::bind`.
static UMASK_LOCK: Mutex<()> = Mutex::new(());

/// (umask, socket_perm, lock_perm) for a socket dir, chosen from its mode bits.
/// Faithful to socket_lane_perms() in thebrain.py:
///   group-writable -> 0o007 / 0o770 / 0o660  (system profile, daharness group)
///   world-writable -> 0o000 / 0o777 / 0o666  (legacy container lanes)
///   owner-only     -> 0o077 / 0o700 / 0o600  (single-user dev checkout)
pub fn socket_lane_perms(dir_mode: u32) -> (u32, u32, u32) {
    if dir_mode & 0o020 != 0 {
        (0o007, 0o770, 0o660)
    } else if dir_mode & 0o002 != 0 {
        (0o000, 0o777, 0o666)
    } else {
        (0o077, 0o700, 0o600)
    }
}

/// Held for the Brain's whole life. Dropping it releases the advisory lock (the
/// fd closes) and unlinks the socket — but ONLY if the socket on disk is still
/// the inode we bound, so a newer sidecar's socket is never clobbered. Mirrors
/// the finally-block cleanup in start_brain().
pub struct SingletonGuard {
    _lock: Flock<File>, // advisory lock, released when this fd closes
    socket_path: PathBuf,
    bound_ino: u64,
}

impl Drop for SingletonGuard {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.socket_path) {
            if !meta.file_type().is_symlink() && meta.ino() == self.bound_ino {
                let _ = fs::remove_file(&self.socket_path);
                eprintln!("[rust-brain] cleaned up {}", self.socket_path.display());
            }
        }
    }
}

/// Acquire the singleton lock, clear a stale socket, and bind at the lane's
/// trust level. Returns the bound listener plus the guard to keep alive for the
/// process's lifetime.
pub fn acquire_and_bind(socket_path: &Path) -> io::Result<(UnixListener, SingletonGuard)> {
    let sock_dir = socket_path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(sock_dir)?;

    let dir_mode = fs::metadata(sock_dir)?.permissions().mode();
    let (lane_umask, _sock_perm, lock_perm) = socket_lane_perms(dir_mode);

    // --- singleton guard: exclusive advisory lock ---------------------------
    // The connect-probe below only catches a second Brain while the first's
    // socket FILE still exists. A reparented orphan listening on an unlinked
    // inode is invisible to that — but it still holds this flock, which the
    // kernel releases on death (even SIGKILL), so it never goes stale.
    let lock_file = open_lockfile(sock_dir, lock_perm)?;
    let lock = match Flock::lock(lock_file, FlockArg::LockExclusiveNonblock) {
        Ok(guard) => guard,
        Err((_file, errno)) => {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!(
                    "another Brain holds the lock ({errno}); refusing to start a \
                     second Brain (orphan on an unlinked socket?)"
                ),
            ));
        }
    };

    // --- stale socket: probe before unlinking -------------------------------
    match fs::symlink_metadata(socket_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "socket path {} is a symlink; refusing to probe or unlink it",
                    socket_path.display()
                ),
            ));
        }
        Ok(_) => {
            if StdUnixStream::connect(socket_path).is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!(
                        "{} already has a live listener; refusing to start a second Brain",
                        socket_path.display()
                    ),
                ));
            }
            // Not live -> stale file; remove it (may fail if a different uid owns it).
            fs::remove_file(socket_path).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "stale socket {} could not be removed ({e}); remove it manually",
                        socket_path.display()
                    ),
                )
            })?;
        }
    }

    // --- bind at the lane's trust level -------------------------------------
    // A Unix socket is created with mode 0o777 & ~umask, so swapping the umask
    // around bind lands the final mode atomically — no bind-then-chmod race
    // window (e.g. umask 0o007 -> a 0o770 socket). Serialize with UMASK_LOCK
    // and restore the umask either way.
    let bound = {
        let _umask_guard = UMASK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let previous = umask(Mode::from_bits_truncate(lane_umask as _));
        let res = UnixListener::bind(socket_path);
        umask(previous);
        res
    };
    let listener = bound?;

    let bound_ino = fs::symlink_metadata(socket_path)?.ino();

    Ok((
        listener,
        SingletonGuard {
            _lock: lock,
            socket_path: socket_path.to_path_buf(),
            bound_ino,
        },
    ))
}

/// Open a lockfile with O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC (no O_TRUNC),
/// matching listeners/thebrain.py `_open_lock_nofollow`. Rejects symlinks and
/// applies permissions on the open fd (`fchmod`) to avoid path-based TOCTOU.
fn open_lock_nofollow(path: &Path, perm: u32) -> io::Result<File> {
    let flags = OFlag::O_NOFOLLOW.bits() | OFlag::O_CLOEXEC.bits();
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(perm)
        .custom_flags(flags)
        .open(path)?;
    // Best-effort fchmod so existing lockfiles match the lane's trust level.
    let _ = file.set_permissions(fs::Permissions::from_mode(perm));
    Ok(file)
}

/// Open the lockfile in the socket dir; fall back to a uid-scoped /tmp lock
/// (always 0o600 — never widened to the shared dir's perm) if the shared dir
/// is unwritable (poisoned ownership / immutable bit / MAC / symlink), so a bad
/// shared lock can't wedge the sidecar — the singleton then applies per-uid.
fn open_lockfile(sock_dir: &Path, lock_perm: u32) -> io::Result<File> {
    let shared = sock_dir.join("brain.lock");
    match open_lock_nofollow(&shared, lock_perm) {
        Ok(f) => Ok(f),
        Err(_) => {
            let uid = nix::unistd::geteuid().as_raw();
            let fallback = PathBuf::from(format!("/tmp/brain.lock-{uid}"));
            open_lock_nofollow(&fallback, 0o600)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("daharness-brain-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn open_lock_nofollow_rejects_symlink_and_preserves_target() {
        let dir = unique_tmp_dir("nofollow");
        let target = dir.join("target.txt");
        fs::write(&target, b"keep-me").unwrap();
        let link = dir.join("brain.lock");
        symlink(&target, &link).unwrap();

        let res = open_lock_nofollow(&link, 0o600);
        assert!(res.is_err(), "expected symlink lockfile to be rejected");
        assert_eq!(fs::read(&target).unwrap(), b"keep-me");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_lock_nofollow_sets_mode_without_truncating() {
        let dir = unique_tmp_dir("notrunc");
        let path = dir.join("brain.lock");
        fs::write(&path, b"existing").unwrap();

        let f = open_lock_nofollow(&path, 0o600).unwrap();
        let meta = f.metadata().unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        drop(f);
        assert_eq!(fs::read(&path).unwrap(), b"existing");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_lockfile_fallback_uses_0600_even_for_world_writable_perm() {
        let dir = unique_tmp_dir("fallback");
        let target = dir.join("victim");
        fs::write(&target, b"untouched").unwrap();
        // Force shared brain.lock to fail with ELOOP via a symlink.
        let link = dir.join("brain.lock");
        symlink(&target, &link).unwrap();

        let uid = nix::unistd::geteuid().as_raw();
        let fallback = PathBuf::from(format!("/tmp/brain.lock-{uid}"));
        let existed = fallback.exists();
        if let Ok(f) = open_lockfile(&dir, 0o666) {
            let mode = f.metadata().unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            drop(f);
            if !existed {
                let _ = fs::remove_file(&fallback);
            }
        }
        assert_eq!(fs::read(&target).unwrap(), b"untouched");
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn acquire_and_bind_refuses_symlinks_without_unlinking() {
        let dir = unique_tmp_dir("symlink-sock");
        // Dangling symlink
        let dangling = dir.join("dangling.sock");
        symlink(dir.join("does-not-exist"), &dangling).unwrap();
        let Err(err) = acquire_and_bind(&dangling) else {
            panic!("expected dangling symlink socket to be rejected");
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(fs::symlink_metadata(&dangling)
            .unwrap()
            .file_type()
            .is_symlink());

        // Symlink to an existing regular file
        let target = dir.join("keep-target");
        fs::write(&target, b"untouched").unwrap();
        let live_link = dir.join("live.sock");
        symlink(&target, &live_link).unwrap();
        let Err(err) = acquire_and_bind(&live_link) else {
            panic!("expected live symlink socket to be rejected");
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(fs::read(&target).unwrap(), b"untouched");
        assert!(fs::symlink_metadata(&live_link)
            .unwrap()
            .file_type()
            .is_symlink());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn singleton_guard_drop_ignores_swapped_symlink() {
        let dir = unique_tmp_dir("drop-symlink");
        let sock = dir.join("brain.sock");
        let (listener, guard) = acquire_and_bind(&sock).unwrap();
        drop(listener);
        // Move the bound socket aside and swap a symlink to it at `sock`.
        let moved = dir.join("moved.sock");
        fs::rename(&sock, &moved).unwrap();
        symlink(&moved, &sock).unwrap();

        drop(guard);
        // The symlink must NOT have been removed even though its target matches bound_ino.
        assert!(fs::symlink_metadata(&sock)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(fs::symlink_metadata(&moved).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }
}
