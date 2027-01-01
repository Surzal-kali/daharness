"""SQLite-backed conversation/session store for web frontends (daweb, etc.).

Distinct from ``utils.session_manager.SessionManager`` (which holds live
in-memory SSH/MSF connection objects inside the Brain process) and from
``utils.brain_sessions.BrainSessionMap`` (which maps ``agent_id`` -> int for
the Brain wire protocol). This store persists browser/operator chat sessions
and their ordered message transcripts across restarts.

Storage follows house conventions:
- Located under ``resolve_workspace_root()`` (never CWD or /usr/share/daharness):
  ``run/chat_sessions.db`` (``CHAT_SESSIONS_DB`` env overrides).
- WAL journal mode with retry-safe conversion + ``reconcile_sqlite_modes()``
  so service and operator lanes share the file cleanly.
"""

from __future__ import annotations

import json
import logging
import os
import re
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from constants import resolve_workspace_root
from utils.agent_identity import ANON_PREFIX, SHARED_AGENT_ID
from utils.state_perms import reconcile_sqlite_modes

logger = logging.getLogger(__name__)

VALID_ROLES = ("system", "user", "assistant", "tool")
_DEFAULT_TITLE = "New conversation"
_MAX_AUTO_TITLE = 64
_NON_AGENT_CHARS_RE = re.compile(r"[^a-z0-9_.:\-]+")
_DASH_RUN_RE = re.compile(r"-{2,}")


def normalize_model_agent_id(raw: str | None) -> str | None:
    """Normalize a model tag (e.g. ``Qwen2.5:14b`` or ``openai/gpt-4o``) into a
    harness-safe ``agent_id`` matching ``utils.agent_identity``'s charset.

    Returns ``None`` when empty or reserved (``anon-`` / ``"0"``) so callers
    omit ownership instead of writing a bogus or spoofed id.
    """
    if raw is None:
        return None
    candidate = str(raw).strip().lower()
    if not candidate:
        return None
    candidate = _NON_AGENT_CHARS_RE.sub("-", candidate)
    candidate = _DASH_RUN_RE.sub("-", candidate).strip("-.")
    candidate = candidate[:64].rstrip("-.")
    if len(candidate) < 3 or candidate == SHARED_AGENT_ID or candidate.startswith(ANON_PREFIX):
        return None
    return candidate


def default_db_path() -> Path:
    """Resolve the chat-sessions SQLite path at call time."""
    env = os.getenv("CHAT_SESSIONS_DB", "").strip()
    if env:
        return Path(env)
    return resolve_workspace_root() / "run" / "chat_sessions.db"


def _set_wal(conn: sqlite3.Connection) -> None:
    """Tolerate the first-converter WAL race (same pattern as brain_sessions)."""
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


def _auto_title(content: str) -> str:
    collapsed = " ".join(content.strip().split())
    if not collapsed:
        return _DEFAULT_TITLE
    if len(collapsed) <= _MAX_AUTO_TITLE:
        return collapsed
    return collapsed[: _MAX_AUTO_TITLE - 1].rstrip() + "…"


def _parse_metadata(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


class ChatSessionStore:
    """Thread-safe SQLite store for web chat sessions and message transcripts."""

    def __init__(self, db_path: str | os.PathLike[str] | None = None):
        self.db_path = str(Path(db_path) if db_path is not None else default_db_path())
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            self.db_path,
            timeout=10.0,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA busy_timeout=10000")
        self._conn.execute("PRAGMA foreign_keys=ON")
        _set_wal(self._conn)
        self._init_schema()
        reconcile_sqlite_modes(self.db_path)

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS chat_sessions (
                    session_id  TEXT PRIMARY KEY,
                    title       TEXT NOT NULL DEFAULT 'New conversation',
                    agent_id    TEXT NOT NULL,
                    metadata    TEXT NOT NULL DEFAULT '{}',
                    archived    INTEGER NOT NULL DEFAULT 0,
                    created_at  REAL NOT NULL,
                    updated_at  REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS chat_messages (
                    message_id  TEXT PRIMARY KEY,
                    session_id  TEXT NOT NULL
                                REFERENCES chat_sessions(session_id) ON DELETE CASCADE,
                    role        TEXT NOT NULL
                                CHECK (role IN ('system', 'user', 'assistant', 'tool')),
                    content     TEXT NOT NULL,
                    metadata    TEXT NOT NULL DEFAULT '{}',
                    created_at  REAL NOT NULL,
                    seq         INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_chat_messages_session_seq
                    ON chat_messages (session_id, seq);
                CREATE INDEX IF NOT EXISTS idx_chat_sessions_updated
                    ON chat_sessions (archived, updated_at DESC);
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def _row_to_session(row: sqlite3.Row) -> dict[str, Any]:
        out: dict[str, Any] = {
            "session_id": row["session_id"],
            "title": row["title"],
            "agent_id": row["agent_id"],
            "metadata": _parse_metadata(row["metadata"]),
            "archived": bool(row["archived"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
        if "message_count" in row.keys():
            out["message_count"] = int(row["message_count"])
        return out

    @staticmethod
    def _row_to_message(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "message_id": row["message_id"],
            "session_id": row["session_id"],
            "role": row["role"],
            "content": row["content"],
            "metadata": _parse_metadata(row["metadata"]),
            "created_at": row["created_at"],
            "seq": int(row["seq"]),
        }

    def create_session(
        self,
        *,
        title: str | None = None,
        agent_id: str | None = None,
        model: str | None = None,
        metadata: dict[str, Any] | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        sid = (session_id or "").strip() or f"chat-{secrets.token_hex(6)}"
        clean_title = (title or "").strip() or _DEFAULT_TITLE
        resolved_agent = (
            (agent_id or "").strip()
            or normalize_model_agent_id(model)
            or SHARED_AGENT_ID
        )
        meta = dict(metadata or {})
        if model and str(model).strip():
            meta.setdefault("model", str(model).strip())
        meta_json = json.dumps(meta, default=str)
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO chat_sessions
                    (session_id, title, agent_id, metadata, archived, created_at, updated_at)
                VALUES (?, ?, ?, ?, 0, ?, ?)
                """,
                (sid, clean_title, resolved_agent, meta_json, now, now),
            )
            self._conn.commit()
        return {
            "session_id": sid,
            "title": clean_title,
            "agent_id": resolved_agent,
            "metadata": meta,
            "archived": False,
            "created_at": now,
            "updated_at": now,
            "message_count": 0,
        }

    def list_sessions(
        self,
        *,
        include_archived: bool = False,
        agent_id: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        clauses: list[str] = []
        params: list[Any] = []
        if not include_archived:
            clauses.append("s.archived = 0")
        if agent_id and agent_id.strip():
            clauses.append("s.agent_id = ?")
            params.append(agent_id.strip())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT s.session_id, s.title, s.agent_id, s.metadata,
                   s.archived, s.created_at, s.updated_at,
                   COUNT(m.message_id) AS message_count
            FROM chat_sessions s
            LEFT JOIN chat_messages m ON m.session_id = s.session_id
            {where}
            GROUP BY s.session_id
            ORDER BY s.updated_at DESC
            LIMIT ?
        """
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [self._row_to_session(row) for row in rows]

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT s.session_id, s.title, s.agent_id, s.metadata,
                       s.archived, s.created_at, s.updated_at,
                       COUNT(m.message_id) AS message_count
                FROM chat_sessions s
                LEFT JOIN chat_messages m ON m.session_id = s.session_id
                WHERE s.session_id = ?
                GROUP BY s.session_id
                """,
                (session_id,),
            ).fetchone()
        return self._row_to_session(row) if row is not None else None

    def update_session(
        self,
        session_id: str,
        *,
        title: str | None = None,
        archived: bool | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        updates: list[str] = []
        params: list[Any] = []
        if title is not None:
            clean_title = title.strip()
            if not clean_title:
                raise ValueError("title must not be empty")
            updates.append("title = ?")
            params.append(clean_title)
        if archived is not None:
            updates.append("archived = ?")
            params.append(1 if archived else 0)
        if metadata is not None:
            updates.append("metadata = ?")
            params.append(json.dumps(metadata, default=str))
        if not updates:
            return self.get_session(session_id)
        updates.append("updated_at = ?")
        params.append(time.time())
        params.append(session_id)
        with self._lock:
            cur = self._conn.execute(
                f"UPDATE chat_sessions SET {', '.join(updates)} WHERE session_id = ?",
                params,
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
        return self.get_session(session_id)

    def delete_session(self, session_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM chat_sessions WHERE session_id = ?",
                (session_id,),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def append_message(
        self,
        session_id: str,
        *,
        role: str,
        content: str,
        model: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        clean_role = role.strip().lower()
        if clean_role not in VALID_ROLES:
            raise ValueError(f"role must be one of {VALID_ROLES}")
        msg_id = f"msg-{secrets.token_hex(6)}"
        meta = dict(metadata or {})
        clean_model = str(model).strip() if model and str(model).strip() else ""
        if clean_model:
            meta.setdefault("model", clean_model)
        meta_json = json.dumps(meta, default=str)
        model_agent = normalize_model_agent_id(clean_model) if clean_model else None
        now = time.time()
        with self._lock:
            try:
                if not self._conn.in_transaction:
                    self._conn.execute("BEGIN IMMEDIATE")
                sess = self._conn.execute(
                    "SELECT title, agent_id FROM chat_sessions WHERE session_id = ?",
                    (session_id,),
                ).fetchone()
                if sess is None:
                    self._conn.rollback()
                    return None
                seq_row = self._conn.execute(
                    "SELECT COALESCE(MAX(seq), 0) + 1 AS next_seq "
                    "FROM chat_messages WHERE session_id = ?",
                    (session_id,),
                ).fetchone()
                seq = int(seq_row["next_seq"])
                self._conn.execute(
                    """
                    INSERT INTO chat_messages
                        (message_id, session_id, role, content, metadata, created_at, seq)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (msg_id, session_id, clean_role, content, meta_json, now, seq),
                )
                set_clauses = ["updated_at = ?"]
                params: list[Any] = [now]
                if clean_role == "user" and sess["title"] == _DEFAULT_TITLE:
                    set_clauses.append("title = ?")
                    params.append(_auto_title(content))
                if model_agent and sess["agent_id"] == SHARED_AGENT_ID:
                    set_clauses.append("agent_id = ?")
                    params.append(model_agent)
                params.append(session_id)
                self._conn.execute(
                    f"UPDATE chat_sessions SET {', '.join(set_clauses)} WHERE session_id = ?",
                    params,
                )
                self._conn.commit()
            except Exception:
                try:
                    self._conn.rollback()
                except sqlite3.Error:
                    pass
                raise
        return {
            "message_id": msg_id,
            "session_id": session_id,
            "role": clean_role,
            "content": content,
            "metadata": meta,
            "created_at": now,
            "seq": seq,
        }

    def list_messages(
        self,
        session_id: str,
        *,
        limit: int = 500,
        after_seq: int = 0,
        tail: bool = False,
    ) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 2000))
        order = "DESC" if tail else "ASC"
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT message_id, session_id, role, content, metadata, created_at, seq
                FROM chat_messages
                WHERE session_id = ? AND seq > ?
                ORDER BY seq {order}
                LIMIT ?
                """,
                (session_id, int(after_seq), limit),
            ).fetchall()
        if tail:
            rows = list(reversed(rows))
        return [self._row_to_message(row) for row in rows]


_STORE: ChatSessionStore | None = None
_STORE_LOCK = threading.Lock()


def get_store() -> ChatSessionStore:
    """Lazy process-wide singleton for the chat-sessions SQLite store."""
    global _STORE
    target = str(default_db_path())
    with _STORE_LOCK:
        if _STORE is None or _STORE.db_path != target:
            if _STORE is not None:
                try:
                    _STORE.close()
                except Exception:
                    logger.debug("swallowed exception closing old chat store", exc_info=True)
            _STORE = ChatSessionStore(target)
        return _STORE
