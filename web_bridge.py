"""Reusable FastAPI bridge router for web frontends (``/sessions/...``).

Designed as a standalone ``APIRouter`` so it can be mounted inside
``api_gateway.py`` (consolidation: one port, shared auth middleware, shared
``MemoryService``) or mounted in its own mini-server later without changing
any frontend URLs.

Every browser client (``daweb``, dashboards, notebooks, custom pages) points a
Vite dev proxy (or reverse proxy in prod) at this prefix and calls:

- ``GET    /sessions``                             list sessions
- ``POST   /sessions``                             create session
- ``GET    /sessions/{session_id}``                get session metadata
- ``PATCH  /sessions/{session_id}``                update title/archived/metadata
- ``DELETE /sessions/{session_id}``                delete session + messages
- ``GET    /sessions/{session_id}/chat``           list ordered chat messages
- ``POST   /sessions/{session_id}/chat``           append one message
- ``GET    /sessions/{session_id}/memories``       list/search/recall memories
- ``POST   /sessions/{session_id}/memories``       store + embed memory text
- ``DELETE /sessions/{session_id}/memories/{id}``  forget memory (owner-guarded)

Note: ``/sessions`` here is persistent browser/chat sessions backed by
``utils.chat_sessions.ChatSessionStore`` (SQLite ``run/chat_sessions.db``) and
``memories.MemoryService`` (SQLite ``.memory/vectors.db``). It is NOT
``utils.session_manager.SessionManager`` (in-memory SSH/MSF handles).
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from typing import Any, Literal
from uuid import uuid4

import httpx
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from daharness.embedding import embed_request, parse_embed_response
from utils.chat_sessions import ChatSessionStore, VALID_ROLES, get_store

logger = logging.getLogger(__name__)

DEFAULT_MEMORY_NAMESPACE = "chat"


# ── Request models ────────────────────────────────────────────────────────────


class CreateSessionRequest(BaseModel):
    title: str | None = None
    agent_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class UpdateSessionRequest(BaseModel):
    title: str | None = None
    archived: bool | None = None
    metadata: dict[str, Any] | None = None


class AppendMessageRequest(BaseModel):
    role: Literal["system", "user", "assistant", "tool"]
    content: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class CreateMemoryRequest(BaseModel):
    text: str
    namespace: str = DEFAULT_MEMORY_NAMESPACE
    memory_id: str = ""
    important: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


# ── Helpers ───────────────────────────────────────────────────────────────────


def _compute_embedding(text: str) -> list[float]:
    """Synchronously embed ``text`` through the shared harness embed lane."""
    url, headers, body = embed_request([text])
    resp = httpx.post(url, headers=headers, json=body, timeout=30.0)
    resp.raise_for_status()
    return parse_embed_response(resp.json())[0]


def _list_collection_memories(
    memory_service: Any,
    *,
    namespace: str,
    session_id: str | None,
    limit: int,
) -> list[dict[str, Any]]:
    collection = memory_service._get_collection(namespace)
    where = memory_service._build_filters(session_id=session_id)
    raw = collection.get(where=where, include=["documents", "metadatas"])
    ids = raw.get("ids") or []
    docs = raw.get("documents") or []
    metas = raw.get("metadatas") or []

    items: list[dict[str, Any]] = []
    for idx, mem_id in enumerate(ids):
        items.append(
            {
                "id": mem_id,
                "document": docs[idx] if idx < len(docs) else "",
                "metadata": metas[idx] if idx < len(metas) else {},
            }
        )
    items.sort(
        key=lambda item: float((item.get("metadata") or {}).get("created_at") or 0),
        reverse=True,
    )
    return items[:limit]


# ── Router factory ────────────────────────────────────────────────────────────


def create_bridge_router(
    memory_service_provider: Callable[[], Any],
    store_provider: Callable[[], ChatSessionStore] | None = None,
    *,
    embed_fn: Callable[[str], list[float]] | None = None,
    prefix: str = "",
) -> APIRouter:
    """Build the reusable ``/sessions/...`` router.

    Providers are resolved lazily per request so constructing the router never
    opens SQLite files or instantiates ``MemoryService`` at import/boot time.
    """
    router = APIRouter(prefix=prefix, tags=["web-bridge"])
    _get_store = store_provider or get_store
    _embed = embed_fn or _compute_embedding

    def _require_session(session_id: str) -> dict[str, Any]:
        session = _get_store().get_session(session_id)
        if session is None:
            raise HTTPException(status_code=404, detail=f"Session '{session_id}' not found.")
        return session

    def _require_memory_service() -> Any:
        svc = memory_service_provider()
        if svc is None:
            raise HTTPException(status_code=503, detail="Memory service unavailable.")
        return svc

    # ── Sessions ──────────────────────────────────────────────────────────────

    @router.get("/sessions")
    async def list_sessions(
        include_archived: bool = False,
        agent_id: str | None = None,
        limit: int = Query(default=50, ge=1, le=200),
    ):
        sessions = await asyncio.to_thread(
            _get_store().list_sessions,
            include_archived=include_archived,
            agent_id=agent_id,
            limit=limit,
        )
        return {"sessions": sessions}

    @router.post("/sessions", status_code=201)
    async def create_session(req: CreateSessionRequest | None = None):
        body = req or CreateSessionRequest()
        try:
            session = await asyncio.to_thread(
                _get_store().create_session,
                title=body.title,
                agent_id=body.agent_id,
                metadata=body.metadata,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return session

    @router.get("/sessions/{session_id}")
    async def get_session(session_id: str):
        return await asyncio.to_thread(_require_session, session_id)

    @router.patch("/sessions/{session_id}")
    async def update_session(session_id: str, req: UpdateSessionRequest):
        try:
            updated = await asyncio.to_thread(
                _get_store().update_session,
                session_id,
                title=req.title,
                archived=req.archived,
                metadata=req.metadata,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if updated is None:
            raise HTTPException(status_code=404, detail=f"Session '{session_id}' not found.")
        return updated

    @router.delete("/sessions/{session_id}")
    async def delete_session(session_id: str):
        deleted = await asyncio.to_thread(_get_store().delete_session, session_id)
        if not deleted:
            raise HTTPException(status_code=404, detail=f"Session '{session_id}' not found.")
        return {"deleted": True, "session_id": session_id}

    # ── Chat transcript (store & retrieve) ────────────────────────────────────

    @router.get("/sessions/{session_id}/chat")
    async def get_chat(
        session_id: str,
        limit: int = Query(default=500, ge=1, le=2000),
        after_seq: int = Query(default=0, ge=0),
    ):
        session = await asyncio.to_thread(_require_session, session_id)
        messages = await asyncio.to_thread(
            _get_store().list_messages,
            session_id,
            limit=limit,
            after_seq=after_seq,
        )
        return {"session": session, "messages": messages}

    @router.post("/sessions/{session_id}/chat", status_code=201)
    async def append_chat_message(session_id: str, req: AppendMessageRequest):
        if req.role not in VALID_ROLES:
            raise HTTPException(status_code=400, detail=f"role must be one of {VALID_ROLES}")
        if not req.content.strip():
            raise HTTPException(status_code=400, detail="content must not be empty")
        try:
            msg = await asyncio.to_thread(
                _get_store().append_message,
                session_id,
                role=req.role,
                content=req.content,
                metadata=req.metadata,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if msg is None:
            raise HTTPException(status_code=404, detail=f"Session '{session_id}' not found.")
        session = await asyncio.to_thread(_get_store().get_session, session_id)
        return {"message": msg, "session": session}

    # ── Session memories (SQLite vector store + shared embed lane) ────────────

    @router.get("/sessions/{session_id}/memories")
    async def list_or_search_memories(
        session_id: str,
        namespace: str = DEFAULT_MEMORY_NAMESPACE,
        q: str = "",
        mode: Literal["auto", "keyword", "semantic"] = "auto",
        include_shared: bool = False,
        limit: int = Query(default=20, ge=1, le=100),
    ):
        await asyncio.to_thread(_require_session, session_id)
        svc = _require_memory_service()
        scope_session = None if include_shared else session_id
        query = q.strip()

        try:
            if not query:
                hits = await asyncio.to_thread(
                    _list_collection_memories,
                    svc,
                    namespace=namespace,
                    session_id=scope_session,
                    limit=limit,
                )
                return {
                    "session_id": session_id,
                    "namespace": namespace,
                    "search_mode": "list",
                    "memories": hits,
                }

            if mode == "keyword":
                hits = await asyncio.to_thread(
                    svc.search,
                    namespace=namespace,
                    query_text=query,
                    limit=limit,
                    session_id=scope_session,
                )
                return {
                    "session_id": session_id,
                    "namespace": namespace,
                    "search_mode": "keyword",
                    "memories": hits,
                }

            try:
                embedding = await asyncio.to_thread(_embed, query)
            except (httpx.HTTPError, ValueError) as exc:
                if mode == "semantic":
                    raise HTTPException(
                        status_code=503,
                        detail=f"Embedding endpoint unavailable for semantic recall: {exc}",
                    ) from exc
                logger.debug(
                    "[web_bridge] embed unavailable, falling back to keyword search",
                    exc_info=True,
                )
                hits = await asyncio.to_thread(
                    svc.search,
                    namespace=namespace,
                    query_text=query,
                    limit=limit,
                    session_id=scope_session,
                )
                return {
                    "session_id": session_id,
                    "namespace": namespace,
                    "search_mode": "keyword_fallback",
                    "warning": f"Embedding endpoint unavailable ({exc}); used keyword search.",
                    "memories": hits,
                }

            hits = await asyncio.to_thread(
                svc.recall,
                namespace=namespace,
                query_embedding=embedding,
                limit=limit,
                session_id=scope_session,
            )
            return {
                "session_id": session_id,
                "namespace": namespace,
                "search_mode": "semantic",
                "memories": hits,
            }
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/sessions/{session_id}/memories", status_code=201)
    async def store_memory(session_id: str, req: CreateMemoryRequest):
        session = await asyncio.to_thread(_require_session, session_id)
        svc = _require_memory_service()
        text = req.text.strip()
        if not text:
            raise HTTPException(status_code=400, detail="text must not be empty")

        mem_id = req.memory_id.strip() or f"mem-{int(time.time())}-{uuid4().hex[:6]}"
        extra_meta = dict(req.metadata or {})
        extra_meta.setdefault("created_at", time.time())
        extra_meta["important"] = bool(req.important)

        try:
            embedding = await asyncio.to_thread(_embed, text)
        except (httpx.HTTPError, ValueError) as exc:
            raise HTTPException(
                status_code=503,
                detail=f"Embedding endpoint unavailable: {exc}",
            ) from exc

        try:
            stored_id = await asyncio.to_thread(
                svc.remember,
                namespace=req.namespace,
                memory_id=mem_id,
                text=text,
                embedding=embedding,
                session_id=session_id,
                agent_id=session["agent_id"],
                **extra_meta,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return {
            "id": stored_id,
            "session_id": session_id,
            "namespace": req.namespace,
            "document": text,
            "metadata": {
                **extra_meta,
                "session_id": session_id,
                "agent_id": session["agent_id"],
            },
        }

    @router.delete("/sessions/{session_id}/memories/{memory_id}")
    async def delete_memory(
        session_id: str,
        memory_id: str,
        namespace: str = DEFAULT_MEMORY_NAMESPACE,
    ):
        session = await asyncio.to_thread(_require_session, session_id)
        svc = _require_memory_service()
        try:
            existing = await asyncio.to_thread(
                svc.get,
                namespace=namespace,
                memory_id=memory_id,
                session_id=session_id,
            )
            if existing is None:
                raise HTTPException(
                    status_code=404,
                    detail=f"Memory '{memory_id}' not found in session '{session_id}'.",
                )
            result = await asyncio.to_thread(
                svc.forget,
                namespace=namespace,
                memory_id=memory_id,
                agent_id=session["agent_id"],
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return {"deleted": True, "id": memory_id, "namespace": namespace, "message": result}

    return router
