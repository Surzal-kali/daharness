"""Reusable FastAPI bridge router for web frontends.

Designed as a standalone ``APIRouter`` so it can be mounted inside
``api_gateway.py`` (consolidation: one port, shared auth middleware, shared
``MemoryService``) or mounted in its own mini-server later without changing
any frontend URLs.

Ownership policy:
- Default memory namespace is ``"engagement"`` (matching
  ``utils.memory_tools`` so web UIs share the exact same pool as the REPL,
  MCP, and Brain tools — ``engagement``, ``findings``, ``responder``, ...).
- **User-included** memories (no ``model`` / ``agent_id`` provided) stay
  **pool-based** with ``agent_id`` and ``session_id`` omitted.
- **Model-authored** memories (when a ``model`` tag is supplied, e.g. saving
  an assistant reply) auto-populate ``agent_id`` via
  ``utils.chat_sessions.normalize_model_agent_id(model)``.
- Chat sessions similarly auto-populate ``chat_sessions.agent_id`` from the
  model tag when provided (defaulting to ``"0"`` for REPL/unscoped callers).

Routes:
- ``GET    /sessions``                             list sessions
- ``POST   /sessions``                             create session
- ``GET    /sessions/{session_id}``                get session metadata
- ``PATCH  /sessions/{session_id}``                update title/archived/metadata
- ``DELETE /sessions/{session_id}``                delete session + messages
- ``GET    /sessions/{session_id}/chat``           list ordered chat messages
- ``POST   /sessions/{session_id}/chat``           append one message
- ``GET    /memories/namespaces``                  list existing namespaces
- ``GET    /memories``                             list/search/recall shared pool
- ``POST   /memories``                             store + embed memory (pool or model-owned)
- ``DELETE /memories/{memory_id}``                 forget memory (owner-guarded)
- ``GET    /sessions/{session_id}/memories``       same pool view (optional ``session_only``)
- ``POST   /sessions/{session_id}/memories``       store memory (pool by default, or model-owned)
- ``DELETE /sessions/{session_id}/memories/{id}``  forget memory (owner-guarded)

Note: ``/sessions`` here is persistent browser/chat sessions backed by
``utils.chat_sessions.ChatSessionStore`` (SQLite ``run/chat_sessions.db``) and
``memories.MemoryService`` (SQLite ``.memory/vectors.db``). It is NOT
``utils.session_manager.SessionManager`` (in-memory SSH/MSF handles).
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import secrets
import time
from collections.abc import Callable
from typing import Any, Literal
from uuid import uuid4

import httpx
from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

from daharness.embedding import embed_request, parse_embed_response
from utils.chat_sessions import (
    ChatSessionStore,
    VALID_ROLES,
    get_store,
    normalize_model_agent_id,
)

logger = logging.getLogger(__name__)

DEFAULT_MEMORY_NAMESPACE = "engagement"
_VALID_NAMESPACE_RE = re.compile(r"^[A-Za-z0-9_]+$")


# ── Request models ────────────────────────────────────────────────────────────


class CreateSessionRequest(BaseModel):
    title: str | None = None
    agent_id: str | None = None
    model: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class UpdateSessionRequest(BaseModel):
    title: str | None = None
    archived: bool | None = None
    metadata: dict[str, Any] | None = None


class AppendMessageRequest(BaseModel):
    role: Literal["system", "user", "assistant", "tool"]
    content: str
    model: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class CreateMemoryRequest(BaseModel):
    text: str
    namespace: str = DEFAULT_MEMORY_NAMESPACE
    memory_id: str = ""
    model: str | None = None
    agent_id: str | None = None
    source: Literal["user", "assistant", "tool", "operator"] = "user"
    scope_to_session: bool = False
    important: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


class OperatorUpdateMemoryRequest(BaseModel):
    namespace: str = DEFAULT_MEMORY_NAMESPACE
    text: str | None = None
    important: bool | None = None
    force: bool = False


# ── Helpers ───────────────────────────────────────────────────────────────────


def _compute_embedding(text: str) -> list[float]:
    """Synchronously embed ``text`` through the shared harness embed lane."""
    url, headers, body = embed_request([text])
    resp = httpx.post(url, headers=headers, json=body, timeout=30.0)
    resp.raise_for_status()
    return parse_embed_response(resp.json())[0]


def _resolve_owner_agent_id(
    *,
    model: str | None = None,
    agent_id: str | None = None,
) -> str | None:
    """Resolve an explicit ``agent_id`` or normalized ``model`` tag, or None."""
    if agent_id and agent_id.strip():
        return normalize_model_agent_id(agent_id) or agent_id.strip().lower()
    if model and model.strip():
        return normalize_model_agent_id(model)
    return None


def _list_collection_memories(
    memory_service: Any,
    *,
    namespace: str,
    session_id: str | None,
    agent_id: str | None,
    limit: int,
) -> list[dict[str, Any]]:
    collection = memory_service._get_collection(namespace)
    where = memory_service._build_filters(session_id=session_id, agent_id=agent_id)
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
    operator_api_key: str | None = None,
    prefix: str = "",
) -> APIRouter:
    """Build the reusable ``/sessions/...``, ``/memories/...``, and
    fail-closed ``/operator/memories/...`` router.

    Providers are resolved lazily per request so constructing the router never
    opens SQLite files or instantiates ``MemoryService`` at import/boot time.
    """
    router = APIRouter(prefix=prefix, tags=["web-bridge"])
    _get_store = store_provider or get_store
    _embed = embed_fn or _compute_embedding

    def _require_operator(request: Request) -> None:
        """Fail-closed operator auth via ``X-Operator-Key`` (distinct from
        ``GATEWAY_API_KEY`` so models/MCP clients cannot self-promote)."""
        expected = (
            operator_api_key.strip()
            if operator_api_key is not None
            else os.getenv("OPERATOR_API_KEY", "").strip()
        )
        if not expected:
            raise HTTPException(
                status_code=503,
                detail="Operator memory routes disabled: OPERATOR_API_KEY is not configured.",
            )
        gateway_key = os.getenv("GATEWAY_API_KEY", "").strip()
        if gateway_key and secrets.compare_digest(expected, gateway_key):
            raise HTTPException(
                status_code=503,
                detail="Misconfiguration: OPERATOR_API_KEY must differ from GATEWAY_API_KEY.",
            )
        provided = request.headers.get("X-Operator-Key", "").strip()
        if not provided or not secrets.compare_digest(provided, expected):
            raise HTTPException(
                status_code=403,
                detail="Invalid or missing X-Operator-Key header.",
            )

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

    async def _query_memories(
        *,
        namespace: str,
        q: str,
        mode: Literal["auto", "keyword", "semantic"],
        session_id: str | None,
        agent_id: str | None,
        limit: int,
    ) -> dict[str, Any]:
        svc = _require_memory_service()
        if not _VALID_NAMESPACE_RE.match(namespace):
            raise HTTPException(
                status_code=400,
                detail=f"Invalid namespace {namespace!r}: must be alphanumeric + underscore only.",
            )
        # Never auto-create a SQLite table on a read/search of a typo'd or
        # nonexistent namespace — only explicit POST writes may create one.
        existing_namespaces = await asyncio.to_thread(svc.list_namespaces)
        if namespace not in existing_namespaces:
            return {
                "namespace": namespace,
                "session_id": session_id,
                "agent_id": agent_id,
                "search_mode": "list" if not q.strip() else mode,
                "memories": [],
            }
        query = q.strip()
        try:
            if not query:
                hits = await asyncio.to_thread(
                    _list_collection_memories,
                    svc,
                    namespace=namespace,
                    session_id=session_id,
                    agent_id=agent_id,
                    limit=limit,
                )
                return {
                    "namespace": namespace,
                    "session_id": session_id,
                    "agent_id": agent_id,
                    "search_mode": "list",
                    "memories": hits,
                }

            if mode == "keyword":
                hits = await asyncio.to_thread(
                    svc.search,
                    namespace=namespace,
                    query_text=query,
                    limit=limit,
                    session_id=session_id,
                    agent_id=agent_id,
                )
                return {
                    "namespace": namespace,
                    "session_id": session_id,
                    "agent_id": agent_id,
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
                    session_id=session_id,
                    agent_id=agent_id,
                )
                return {
                    "namespace": namespace,
                    "session_id": session_id,
                    "agent_id": agent_id,
                    "search_mode": "keyword_fallback",
                    "warning": f"Embedding endpoint unavailable ({exc}); used keyword search.",
                    "memories": hits,
                }

            hits = await asyncio.to_thread(
                svc.recall,
                namespace=namespace,
                query_embedding=embedding,
                limit=limit,
                session_id=session_id,
                agent_id=agent_id,
            )
            return {
                "namespace": namespace,
                "session_id": session_id,
                "agent_id": agent_id,
                "search_mode": "semantic",
                "memories": hits,
            }
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    async def _store_memory(
        *,
        req: CreateMemoryRequest,
        session_id: str | None,
    ) -> dict[str, Any]:
        svc = _require_memory_service()
        text = req.text.strip()
        if not text:
            raise HTTPException(status_code=400, detail="text must not be empty")

        mem_id = req.memory_id.strip() or f"mem-{int(time.time())}-{uuid4().hex[:6]}"
        owner_agent_id = _resolve_owner_agent_id(model=req.model, agent_id=req.agent_id)
        effective_session_id = session_id if req.scope_to_session else None

        extra_meta = dict(req.metadata or {})
        extra_meta.setdefault("created_at", time.time())
        extra_meta["important"] = bool(req.important)
        extra_meta.setdefault("source", req.source)
        if req.model and req.model.strip():
            extra_meta["model"] = req.model.strip()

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
                session_id=effective_session_id,
                agent_id=owner_agent_id,
                **extra_meta,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        result_meta = dict(extra_meta)
        if effective_session_id is not None:
            result_meta["session_id"] = effective_session_id
        if owner_agent_id is not None:
            result_meta["agent_id"] = owner_agent_id

        return {
            "id": stored_id,
            "namespace": req.namespace,
            "session_id": effective_session_id,
            "agent_id": owner_agent_id,
            "document": text,
            "metadata": result_meta,
        }

    async def _delete_memory(
        *,
        memory_id: str,
        namespace: str,
        model: str | None,
        agent_id: str | None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        svc = _require_memory_service()
        caller = _resolve_owner_agent_id(model=model, agent_id=agent_id)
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
                    detail=f"Memory '{memory_id}' not found in namespace '{namespace}'.",
                )
            result = await asyncio.to_thread(
                svc.forget,
                namespace=namespace,
                memory_id=memory_id,
                agent_id=caller,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return {"deleted": True, "id": memory_id, "namespace": namespace, "message": result}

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
                model=body.model,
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
                model=req.model,
                metadata=req.metadata,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if msg is None:
            raise HTTPException(status_code=404, detail=f"Session '{session_id}' not found.")
        session = await asyncio.to_thread(_get_store().get_session, session_id)
        return {"message": msg, "session": session}

    # ── Shared memory pool (existing harness namespaces) ──────────────────────

    @router.get("/memories/namespaces")
    async def list_namespaces():
        svc = _require_memory_service()
        namespaces = await asyncio.to_thread(svc.list_namespaces)
        return {"namespaces": namespaces}

    @router.get("/memories")
    async def list_pool_memories(
        namespace: str = DEFAULT_MEMORY_NAMESPACE,
        q: str = "",
        mode: Literal["auto", "keyword", "semantic"] = "auto",
        agent_id: str | None = None,
        session_id: str | None = None,
        limit: int = Query(default=20, ge=1, le=100),
    ):
        return await _query_memories(
            namespace=namespace,
            q=q,
            mode=mode,
            session_id=session_id,
            agent_id=agent_id,
            limit=limit,
        )

    @router.post("/memories", status_code=201)
    async def store_pool_memory(req: CreateMemoryRequest):
        return await _store_memory(req=req, session_id=None)

    @router.delete("/memories/{memory_id}")
    async def delete_pool_memory(
        memory_id: str,
        namespace: str = DEFAULT_MEMORY_NAMESPACE,
        model: str | None = None,
        agent_id: str | None = None,
    ):
        return await _delete_memory(
            memory_id=memory_id,
            namespace=namespace,
            model=model,
            agent_id=agent_id,
        )

    # ── Session-scoped aliases (default to shared pool unless session_only) ───

    @router.get("/sessions/{session_id}/memories")
    async def list_session_memories(
        session_id: str,
        namespace: str = DEFAULT_MEMORY_NAMESPACE,
        q: str = "",
        mode: Literal["auto", "keyword", "semantic"] = "auto",
        agent_id: str | None = None,
        session_only: bool = False,
        limit: int = Query(default=20, ge=1, le=100),
    ):
        await asyncio.to_thread(_require_session, session_id)
        return await _query_memories(
            namespace=namespace,
            q=q,
            mode=mode,
            session_id=session_id if session_only else None,
            agent_id=agent_id,
            limit=limit,
        )

    @router.post("/sessions/{session_id}/memories", status_code=201)
    async def store_session_memory(session_id: str, req: CreateMemoryRequest):
        await asyncio.to_thread(_require_session, session_id)
        return await _store_memory(req=req, session_id=session_id)

    @router.delete("/sessions/{session_id}/memories/{memory_id}")
    async def delete_session_memory(
        session_id: str,
        memory_id: str,
        namespace: str = DEFAULT_MEMORY_NAMESPACE,
        model: str | None = None,
        agent_id: str | None = None,
        session_only: bool = False,
    ):
        await asyncio.to_thread(_require_session, session_id)
        return await _delete_memory(
            memory_id=memory_id,
            namespace=namespace,
            model=model,
            agent_id=agent_id,
            session_id=session_id if session_only else None,
        )

    # ── Operator memory controls (fail-closed, X-Operator-Key required) ───────
    # Separate from the agent-facing forget() @framework_tool: never touches
    # strike counters, allows editing/protecting/deleting any entry, and still
    # requires explicit force=true to mutate important=true entries.

    @router.get("/operator/memories/status")
    async def operator_memory_status(request: Request):
        _require_operator(request)
        return {"enabled": True}

    @router.patch("/operator/memories/{memory_id}")
    async def operator_update_memory(
        memory_id: str,
        req: OperatorUpdateMemoryRequest,
        request: Request,
    ):
        _require_operator(request)
        svc = _require_memory_service()
        if req.text is None and req.important is None:
            raise HTTPException(
                status_code=400,
                detail="Provide 'text' and/or 'important' to update a memory.",
            )

        try:
            if req.text is None:
                return await asyncio.to_thread(
                    svc.operator_set_important,
                    req.namespace,
                    memory_id,
                    bool(req.important),
                )

            text = req.text.strip()
            if not text:
                raise HTTPException(status_code=400, detail="text must not be empty")
            try:
                embedding = await asyncio.to_thread(_embed, text)
            except (httpx.HTTPError, ValueError) as exc:
                raise HTTPException(
                    status_code=503,
                    detail=f"Embedding endpoint unavailable: {exc}",
                ) from exc

            return await asyncio.to_thread(
                svc.operator_update,
                req.namespace,
                memory_id,
                text=text,
                embedding=embedding,
                important=req.important,
                force=req.force,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.delete("/operator/memories/{memory_id}")
    async def operator_delete_memory(
        memory_id: str,
        request: Request,
        namespace: str = DEFAULT_MEMORY_NAMESPACE,
        force: bool = False,
    ):
        _require_operator(request)
        svc = _require_memory_service()
        try:
            message = await asyncio.to_thread(
                svc.operator_delete,
                namespace,
                memory_id,
                force=force,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return {"deleted": True, "id": memory_id, "namespace": namespace, "message": message}

    return router
