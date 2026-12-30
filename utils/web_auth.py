"""Server-side auth & HttpOnly session store for the daweb frontend.

Two independent cookie-backed session tiers keep browser secrets out of JS and
``localStorage`` while preserving the repository's operator-key boundary:

1. **Site login** (``daweb_session``) — gates access to ``daweb`` and the
   proxied ``/bridge/*`` routes (chat, sessions, memories, settings).
   Configured via ``DAWEB_PASSWORD_HASH`` (preferred, ``scrypt$<salt>$<dk>``)
   or ``DAWEB_PASSWORD``, with optional ``DAWEB_USERNAME`` (default
   ``"operator"``). Fails closed when neither password env var is configured.
2. **Operator unlock** (``daweb_operator``) — separately unlocks elevated
   ``/operator/*`` routes (protected memory edits/deletes, future scope/tool/
   REPL controls). Verified against ``OPERATOR_API_KEY`` (which must differ
   from ``GATEWAY_API_KEY``) via ``POST /operator/unlock`` and optionally
   linked to the parent site session so logging out revokes both.

Only SHA-256 digests of opaque session tokens are persisted in SQLite
(``run/daweb_sessions.db``, ``DAWEB_SESSIONS_DB`` overrides), never raw tokens
or API keys.
"""

from __future__ import annotations

import hashlib
import logging
import os
import secrets
import sqlite3
import threading
import time
from collections import deque
from pathlib import Path
from typing import Literal

from constants import resolve_workspace_root
from utils.state_perms import reconcile_sqlite_modes

logger = logging.getLogger(__name__)

SessionKind = Literal["site", "operator"]
AuthMode = Literal["tiered", "unified"]

SITE_COOKIE_NAME = "daweb_session"
OPERATOR_COOKIE_NAME = "daweb_operator"
DEFAULT_USERNAME = "operator"
DEFAULT_SITE_TTL_SECONDS = 12 * 3600
DEFAULT_OPERATOR_TTL_SECONDS = 2 * 3600


def auth_mode() -> AuthMode:
    """Return configured daweb auth mode: ``'tiered'`` (default) or ``'unified'``.

    - ``tiered``: separate ``DAWEB_PASSWORD``/``DAWEB_PASSWORD_HASH`` site login
      and ``OPERATOR_API_KEY`` unlock (highest separation of privilege).
    - ``unified``: single login verified constant-time against ``OPERATOR_API_KEY``
      (never ``GATEWAY_API_KEY``) minting linked short-TTL ``HttpOnly`` site and
      operator cookies in one step for solo local operator workflows.
    """
    raw = os.getenv("DAWEB_AUTH_MODE", "").strip().lower()
    if raw == "unified":
        return "unified"
    return "tiered"
_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_RATE_WINDOW_SECONDS = 60.0
_RATE_MAX_FAILURES = 10


def default_db_path() -> Path:
    """Resolve the daweb-sessions SQLite path at call time."""
    env = os.getenv("DAWEB_SESSIONS_DB", "").strip()
    if env:
        return Path(env)
    return resolve_workspace_root() / "run" / "daweb_sessions.db"


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def session_ttl_seconds(kind: SessionKind) -> int:
    """Resolve the configured TTL (in seconds) for ``site`` or ``operator`` sessions."""
    if kind == "operator":
        raw = os.getenv("DAWEB_OPERATOR_TTL_SECONDS", "").strip()
        default = DEFAULT_OPERATOR_TTL_SECONDS
    else:
        raw = os.getenv("DAWEB_SESSION_TTL_SECONDS", "").strip()
        default = DEFAULT_SITE_TTL_SECONDS
    if raw:
        try:
            val = int(raw)
            if val >= 60:
                return val
        except ValueError:
            logger.debug("invalid TTL env value %r for %s; using default", raw, kind)
    return default


_ttl_seconds = session_ttl_seconds


def site_username() -> str:
    """Configured web login username (default: ``operator``)."""
    return os.getenv("DAWEB_USERNAME", "").strip() or DEFAULT_USERNAME


def site_auth_configured() -> bool:
    """True when ``DAWEB_PASSWORD_HASH`` or ``DAWEB_PASSWORD`` is configured."""
    return bool(
        os.getenv("DAWEB_PASSWORD_HASH", "").strip()
        or os.getenv("DAWEB_PASSWORD", "").strip()
    )


def operator_key_config(
    operator_api_key: str | None = None,
) -> tuple[str | None, str | None]:
    """Resolve ``OPERATOR_API_KEY`` and reject missing or gateway-key reuse."""
    expected = (
        operator_api_key.strip()
        if operator_api_key is not None
        else os.getenv("OPERATOR_API_KEY", "").strip()
    )
    if not expected:
        return None, "Operator routes disabled: OPERATOR_API_KEY is not configured."
    gateway_key = os.getenv("GATEWAY_API_KEY", "").strip()
    if gateway_key and secrets.compare_digest(expected, gateway_key):
        return None, "Misconfiguration: OPERATOR_API_KEY must differ from GATEWAY_API_KEY."
    return expected, None


def check_site_session(
    site_cookie: str | None,
    *,
    store: WebSessionStore | None = None,
    operator_api_key: str | None = None,
) -> tuple[int, str] | None:
    """Validate a proxied daweb site session cookie for the active auth mode.

    Returns ``(status_code, detail)`` when rejected, or ``None`` when valid.
    """
    if auth_mode() == "unified":
        op_key, op_err = operator_key_config(operator_api_key)
        if op_key is None:
            return 503, op_err or "Operator routes disabled: OPERATOR_API_KEY is not configured."
    elif not site_auth_configured():
        return (
            503,
            "Web login is not configured: set DAWEB_PASSWORD or DAWEB_PASSWORD_HASH.",
        )
    sess_store = store or get_session_store()
    if not site_cookie or sess_store.validate(site_cookie, "site") is None:
        return 401, "Authentication required. Sign in to access daweb."
    return None


def check_operator_auth(
    operator_header: str | None,
    operator_cookie: str | None,
    *,
    store: WebSessionStore | None = None,
    operator_api_key: str | None = None,
) -> tuple[int, str] | None:
    """Fail-closed operator check via ``X-Operator-Key`` or ``daweb_operator`` cookie.

    Returns ``(status_code, detail)`` when rejected, or ``None`` when authorized.
    """
    expected, err = operator_key_config(operator_api_key)
    if expected is None:
        return 503, err or "Operator routes disabled: OPERATOR_API_KEY is not configured."
    provided_hdr = (operator_header or "").strip()
    if provided_hdr:
        if not secrets.compare_digest(provided_hdr, expected):
            return 403, "Invalid or missing X-Operator-Key header."
        return None
    sess_store = store or get_session_store()
    if operator_cookie and sess_store.validate(operator_cookie, "operator") is not None:
        return None
    return 403, "Operator session locked: unlock with OPERATOR_API_KEY."


def hash_password(password: str) -> str:
    """Generate a ``scrypt$<salt_hex>$<dk_hex>`` hash for ``DAWEB_PASSWORD_HASH``."""
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    return f"scrypt${salt.hex()}${dk.hex()}"


def verify_site_credentials(username: str, password: str) -> bool:
    """Constant-time check of ``(username, password)`` against env config."""
    pw_hash = os.getenv("DAWEB_PASSWORD_HASH", "").strip()
    pw_plain = os.getenv("DAWEB_PASSWORD", "").strip()
    if not pw_hash and not pw_plain:
        return False

    expected_user = site_username()
    user_ok = secrets.compare_digest((username or "").strip(), expected_user)

    pw_candidate = password or ""
    if pw_hash:
        pw_ok = _verify_scrypt(pw_candidate, pw_hash)
    else:
        pw_ok = secrets.compare_digest(pw_candidate, pw_plain)

    return bool(user_ok and pw_ok)


def _verify_scrypt(password: str, encoded: str) -> bool:
    parts = encoded.split("$")
    if len(parts) != 3 or parts[0] != "scrypt":
        logger.warning("[web_auth] invalid DAWEB_PASSWORD_HASH format (expected scrypt$<salt>$<hash>)")
        return False
    try:
        salt = bytes.fromhex(parts[1])
        expected = bytes.fromhex(parts[2])
    except ValueError:
        logger.warning("[web_auth] invalid hex in DAWEB_PASSWORD_HASH")
        return False
    try:
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=_SCRYPT_N,
            r=_SCRYPT_R,
            p=_SCRYPT_P,
            dklen=len(expected),
        )
    except ValueError:
        logger.warning("[web_auth] scrypt verification error", exc_info=True)
        return False
    return secrets.compare_digest(derived, expected)


def _set_wal(conn: sqlite3.Connection) -> None:
    for attempt in range(3):
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            return
        except sqlite3.OperationalError:
            row = conn.execute("PRAGMA journal_mode").fetchone()
            if row is not None and (row[0] or "").lower() == "wal":
                return
            time.sleep(0.05 * (attempt + 1))
    row = conn.execute("PRAGMA journal_mode").fetchone()
    if row is None or (row[0] or "").lower() != "wal":
        conn.execute("PRAGMA journal_mode=WAL")


class WebSessionStore:
    """SQLite-backed store of SHA-256-hashed opaque browser session tokens."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        _set_wal(self._conn)
        self._init_schema()
        self._harden_permissions()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS web_sessions (
                    token_hash TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    username TEXT,
                    parent_hash TEXT,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_web_sessions_expires ON web_sessions(expires_at)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_web_sessions_parent ON web_sessions(parent_hash)"
            )

    def _harden_permissions(self) -> None:
        # run/daweb_sessions.db follows the state-root group-shared convention
        # (postinst sweeps run/*.db g+rw); reconcile_sqlite_modes ensures g+rw
        # and strips world bits (0o007) on the DB and its WAL/SHM sidecars.
        try:
            reconcile_sqlite_modes(self.db_path)
        except Exception:
            logger.debug("reconcile_sqlite_modes failed for %s", self.db_path, exc_info=True)

    def _sweep_expired(self, now: float) -> None:
        self._conn.execute("DELETE FROM web_sessions WHERE expires_at <= ?", (now,))

    def create_session(
        self,
        kind: SessionKind,
        *,
        username: str | None = None,
        parent_token: str | None = None,
        ttl_seconds: int | None = None,
    ) -> tuple[str, int]:
        """Mint a new random session token, persist its hash, return ``(token, ttl)``."""
        raw_token = secrets.token_urlsafe(32)
        ttl = int(ttl_seconds if ttl_seconds is not None else _ttl_seconds(kind))
        now = time.time()
        expires_at = now + ttl
        parent_hash = _hash_token(parent_token) if parent_token else None
        with self._lock, self._conn:
            self._sweep_expired(now)
            self._conn.execute(
                """
                INSERT INTO web_sessions (token_hash, kind, username, parent_hash, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (_hash_token(raw_token), kind, username, parent_hash, now, expires_at),
            )
        return raw_token, ttl

    def validate(self, raw_token: str | None, kind: SessionKind) -> dict | None:
        """Return session metadata if ``raw_token`` is live and matches ``kind``."""
        if not raw_token:
            return None
        token_hash = _hash_token(raw_token)
        now = time.time()
        with self._lock, self._conn:
            row = self._conn.execute(
                """
                SELECT token_hash, kind, username, parent_hash, created_at, expires_at
                FROM web_sessions
                WHERE token_hash = ? AND kind = ?
                """,
                (token_hash, kind),
            ).fetchone()
            if row is None:
                return None
            if float(row["expires_at"]) <= now:
                self._conn.execute(
                    "DELETE FROM web_sessions WHERE token_hash = ?", (token_hash,)
                )
                return None
            if row["parent_hash"]:
                parent = self._conn.execute(
                    "SELECT expires_at FROM web_sessions WHERE token_hash = ? AND kind = 'site'",
                    (row["parent_hash"],),
                ).fetchone()
                if parent is None or float(parent["expires_at"]) <= now:
                    self._conn.execute(
                        "DELETE FROM web_sessions WHERE token_hash = ?", (token_hash,)
                    )
                    return None
            return {
                "kind": row["kind"],
                "username": row["username"],
                "created_at": float(row["created_at"]),
                "expires_at": float(row["expires_at"]),
            }

    def revoke(self, raw_token: str | None) -> bool:
        """Revoke ``raw_token`` and any child operator sessions linked to it."""
        if not raw_token:
            return False
        token_hash = _hash_token(raw_token)
        with self._lock, self._conn:
            self._conn.execute(
                "DELETE FROM web_sessions WHERE parent_hash = ?", (token_hash,)
            )
            cur = self._conn.execute(
                "DELETE FROM web_sessions WHERE token_hash = ?", (token_hash,)
            )
            return cur.rowcount > 0

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class LoginRateLimiter:
    """Bounded in-memory sliding-window failure limiter for login/unlock routes."""

    def __init__(
        self,
        max_failures: int = _RATE_MAX_FAILURES,
        window_seconds: float = _RATE_WINDOW_SECONDS,
    ) -> None:
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._failures: dict[tuple[str, str], deque[float]] = {}

    def check(self, scope: str, client_ip: str) -> int | None:
        """Return retry-after seconds if blocked, else ``None``."""
        now = time.monotonic()
        key = (scope, client_ip or "unknown")
        with self._lock:
            bucket = self._failures.get(key)
            if not bucket:
                return None
            cutoff = now - self.window_seconds
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_failures:
                retry = int(self.window_seconds - (now - bucket[0])) + 1
                return max(1, retry)
            if not bucket:
                self._failures.pop(key, None)
            return None

    def record_failure(self, scope: str, client_ip: str) -> None:
        now = time.monotonic()
        key = (scope, client_ip or "unknown")
        with self._lock:
            bucket = self._failures.setdefault(key, deque())
            cutoff = now - self.window_seconds
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            bucket.append(now)

    def clear(self, scope: str, client_ip: str) -> None:
        with self._lock:
            self._failures.pop((scope, client_ip or "unknown"), None)


_default_store_lock = threading.Lock()
_default_store: WebSessionStore | None = None
_default_store_path: Path | None = None


def get_session_store() -> WebSessionStore:
    """Process-wide singleton (re-opens automatically if ``DAWEB_SESSIONS_DB`` changes)."""
    global _default_store, _default_store_path
    target = default_db_path()
    with _default_store_lock:
        if _default_store is None or _default_store_path != target:
            if _default_store is not None:
                _default_store.close()
            _default_store = WebSessionStore(target)
            _default_store_path = target
        return _default_store
