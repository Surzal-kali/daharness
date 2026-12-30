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
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from daharness.chat_proxy import DispatchFn, format_sse, run_chat_tool_loop
from daharness.embedding import embed_request, parse_embed_response
from utils import runtime_config
from utils.chat_sessions import (
    ChatSessionStore,
    VALID_ROLES,
    get_store,
    normalize_model_agent_id,
)
from utils.web_auth import (
    LoginRateLimiter,
    OPERATOR_COOKIE_NAME,
    SITE_COOKIE_NAME,
    WebSessionStore,
    auth_mode,
    check_operator_auth,
    check_site_session,
    get_session_store,
    operator_key_config,
    session_ttl_seconds,
    site_auth_configured,
    verify_site_credentials,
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


class LoginRequest(BaseModel):
    username: str = "operator"
    password: str


class OperatorUnlockRequest(BaseModel):
    key: str


class CompleteRequest(BaseModel):
    text: str
    base_url: str | None = None
    model: str | None = None
    api_key: str | None = None
    use_tools: bool = True
    max_iterations: int = Field(default=12, ge=1, le=20)


class RuntimeConfigPatchRequest(BaseModel):
    embed_url: str | None = None
    embed_model: str | None = None
    embed_api_key: str | None = None
    model_base_url: str | None = None
    model_name: str | None = None
    model_api_key: str | None = None
    system_prompt: str | None = None


class ScopeArmRequest(BaseModel):
    handle: str
    platform: str = "h1"
    strict: bool = True
    ip_boundary: bool = False
    refresh: bool = False


class ScopeIpRequest(BaseModel):
    ip: str
    hostname: str = ""


class ScopeToolsRequest(BaseModel):
    prefixes: list[str]
    force: bool = False


class ConsoleCliRequest(BaseModel):
    line: str


class ConsoleCompleteRequest(BaseModel):
    text: str
    cursor: int | None = None


class KernelExecuteRequest(BaseModel):
    code: str
    timeout: float = Field(default=120.0, ge=1.0, le=600.0)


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


def _is_secure_request(request: Request) -> bool:
    proto = request.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower()
    if proto:
        return proto == "https"
    return request.url.scheme == "https"


def _client_ip(request: Request) -> str:
    fwd = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    if fwd:
        return fwd
    return request.client.host if request.client else "unknown"


def _set_auth_cookie(
    response: Response,
    *,
    name: str,
    value: str,
    max_age: int,
    secure: bool,
) -> None:
    response.set_cookie(
        key=name,
        value=value,
        max_age=max_age,
        path="/",
        httponly=True,
        samesite="strict",
        secure=secure,
    )


def _clear_auth_cookie(response: Response, name: str) -> None:
    response.delete_cookie(key=name, path="/", httponly=True, samesite="strict")


def create_bridge_router(
    memory_service_provider: Callable[[], Any],
    store_provider: Callable[[], ChatSessionStore] | None = None,
    *,
    embed_fn: Callable[[str], list[float]] | None = None,
    operator_api_key: str | None = None,
    auth_store_provider: Callable[[], WebSessionStore] | None = None,
    tool_registry_provider: Callable[[], Any] | None = None,
    meta_tool_dispatcher: DispatchFn | None = None,
    codemode_service_provider: Callable[[], Any] | None = None,
    kernel_manager_provider: Callable[[], Any] | None = None,
    prefix: str = "",
) -> APIRouter:
    """Build the reusable ``/auth/...``, ``/sessions/...``, ``/memories/...``,
    and fail-closed ``/operator/...`` router.

    Providers are resolved lazily per request so constructing the router never
    opens SQLite files or instantiates ``MemoryService`` at import/boot time.
    """
    router = APIRouter(prefix=prefix, tags=["web-bridge"])
    _get_store = store_provider or get_store
    _get_auth_store = auth_store_provider or get_session_store
    _embed = embed_fn or _compute_embedding
    _rate_limiter = LoginRateLimiter()

    def _operator_key_config() -> tuple[str | None, str | None]:
        return operator_key_config(operator_api_key)

    def _require_site_session(request: Request) -> None:
        """Gate proxied browser requests behind a verified ``daweb_session`` cookie.

        Headless/direct API callers authenticated with ``GATEWAY_API_KEY`` do
        not send ``X-Daweb-Proxy`` and retain direct API access. The daweb
        proxy unconditionally sets ``X-Daweb-Proxy: 1`` and strips any
        client-supplied ``X-Operator-Key``.
        """
        if request.headers.get("X-Daweb-Proxy", "").strip() != "1":
            return
        rejection = check_site_session(
            request.cookies.get(SITE_COOKIE_NAME),
            store=_get_auth_store(),
            operator_api_key=operator_api_key,
        )
        if rejection is not None:
            status_code, detail = rejection
            raise HTTPException(status_code=status_code, detail=detail)

    def _require_operator(request: Request) -> None:
        """Fail-closed operator auth via ``X-Operator-Key`` header or
        ``daweb_operator`` HttpOnly session cookie (distinct from
        ``GATEWAY_API_KEY`` so models/MCP clients cannot self-promote)."""
        rejection = check_operator_auth(
            request.headers.get("X-Operator-Key"),
            request.cookies.get(OPERATOR_COOKIE_NAME),
            store=_get_auth_store(),
            operator_api_key=operator_api_key,
        )
        if rejection is not None:
            status_code, detail = rejection
            raise HTTPException(status_code=status_code, detail=detail)

    protected = APIRouter(dependencies=[Depends(_require_site_session)])

    # ── Web login & operator cookie session routes ────────────────────────────

    @router.get("/auth/status")
    async def auth_status(request: Request):
        mode = auth_mode()
        op_key, op_err = _operator_key_config()
        auth_enabled = (op_key is not None) if mode == "unified" else site_auth_configured()
        site_cookie = request.cookies.get(SITE_COOKIE_NAME)
        site_sess = (
            _get_auth_store().validate(site_cookie, "site")
            if auth_enabled and site_cookie
            else None
        )
        op_unlocked = False
        op_cookie = request.cookies.get(OPERATOR_COOKIE_NAME)
        if (
            op_key is not None
            and op_cookie
            and (site_sess is not None or request.headers.get("X-Daweb-Proxy", "").strip() != "1")
        ):
            op_unlocked = _get_auth_store().validate(op_cookie, "operator") is not None
        return {
            "auth_mode": mode,
            "auth_enabled": auth_enabled,
            "authenticated": site_sess is not None,
            "username": site_sess["username"] if site_sess else None,
            "operator_enabled": op_key is not None,
            "operator_error": op_err,
            "operator_unlocked": op_unlocked,
        }

    @router.post("/auth/login")
    async def auth_login(req: LoginRequest, request: Request, response: Response):
        mode = auth_mode()
        client_ip = _client_ip(request)
        retry_after = _rate_limiter.check("login", client_ip)
        if retry_after is not None:
            raise HTTPException(
                status_code=429,
                detail=f"Too many failed login attempts. Retry in {retry_after}s.",
                headers={"Retry-After": str(retry_after)},
            )
        secure = _is_secure_request(request)

        if mode == "unified":
            op_key, op_err = _operator_key_config()
            if op_key is None:
                raise HTTPException(status_code=503, detail=op_err)
            provided = (req.password or "").strip()
            if not provided or not secrets.compare_digest(provided, op_key):
                _rate_limiter.record_failure("login", client_ip)
                raise HTTPException(status_code=401, detail="Invalid OPERATOR_API_KEY.")
            _rate_limiter.clear("login", client_ip)

            clean_user = (req.username or "").strip() or "operator"
            # Unified mode persists both linked rows with the shorter effective TTL
            # so the server-side site session expires together with operator access.
            store = _get_auth_store()
            effective_ttl = min(
                session_ttl_seconds("site"),
                session_ttl_seconds("operator"),
            )
            site_token, ttl = store.create_session(
                "site",
                username=clean_user,
                ttl_seconds=effective_ttl,
            )
            op_token, op_ttl = store.create_session(
                "operator",
                parent_token=site_token,
                ttl_seconds=effective_ttl,
            )
            _set_auth_cookie(
                response,
                name=SITE_COOKIE_NAME,
                value=site_token,
                max_age=ttl,
                secure=secure,
            )
            _set_auth_cookie(
                response,
                name=OPERATOR_COOKIE_NAME,
                value=op_token,
                max_age=op_ttl,
                secure=secure,
            )
            return {
                "authenticated": True,
                "username": clean_user,
                "expires_in": effective_ttl,
                "auth_mode": "unified",
                "operator_unlocked": True,
            }

        if not site_auth_configured():
            raise HTTPException(
                status_code=503,
                detail="Web login is not configured: set DAWEB_PASSWORD or DAWEB_PASSWORD_HASH.",
            )
        if not verify_site_credentials(req.username, req.password):
            _rate_limiter.record_failure("login", client_ip)
            raise HTTPException(status_code=401, detail="Invalid username or password.")
        _rate_limiter.clear("login", client_ip)

        clean_user = (req.username or "").strip()
        token, ttl = _get_auth_store().create_session("site", username=clean_user)
        _set_auth_cookie(
            response,
            name=SITE_COOKIE_NAME,
            value=token,
            max_age=ttl,
            secure=secure,
        )
        # Clear any stale operator cookie on a fresh site login.
        _clear_auth_cookie(response, OPERATOR_COOKIE_NAME)
        return {
            "authenticated": True,
            "username": clean_user,
            "expires_in": ttl,
            "auth_mode": "tiered",
            "operator_unlocked": False,
        }

    @router.post("/auth/logout")
    async def auth_logout(request: Request, response: Response):
        store = _get_auth_store()
        site_token = request.cookies.get(SITE_COOKIE_NAME)
        op_token = request.cookies.get(OPERATOR_COOKIE_NAME)
        store.revoke(op_token)
        store.revoke(site_token)
        _clear_auth_cookie(response, OPERATOR_COOKIE_NAME)
        _clear_auth_cookie(response, SITE_COOKIE_NAME)
        return {"authenticated": False}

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

    @protected.get("/sessions")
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

    @protected.post("/sessions", status_code=201)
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

    @protected.get("/sessions/{session_id}")
    async def get_session(session_id: str):
        return await asyncio.to_thread(_require_session, session_id)

    @protected.patch("/sessions/{session_id}")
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

    @protected.delete("/sessions/{session_id}")
    async def delete_session(session_id: str):
        deleted = await asyncio.to_thread(_get_store().delete_session, session_id)
        if not deleted:
            raise HTTPException(status_code=404, detail=f"Session '{session_id}' not found.")
        return {"deleted": True, "session_id": session_id}

    # ── Chat transcript (store & retrieve) ────────────────────────────────────

    @protected.get("/sessions/{session_id}/chat")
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

    @protected.post("/sessions/{session_id}/chat", status_code=201)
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

    @protected.post("/sessions/{session_id}/complete")
    async def complete_chat_turn(session_id: str, req: CompleteRequest):
        """Stream one assistant turn (SSE) with optional in-process meta-tools."""
        await asyncio.to_thread(_require_session, session_id)
        if not req.text or not req.text.strip():
            raise HTTPException(status_code=400, detail="text must not be empty")
        try:
            base_url, model, api_key = runtime_config.resolve_model_connection(
                base_url=req.base_url,
                model=req.model,
                api_key=req.api_key,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not base_url or not model:
            raise HTTPException(
                status_code=400,
                detail="Configure model base URL and model name in Settings before sending.",
            )

        codemode_svc = codemode_service_provider() if codemode_service_provider else None

        async def _event_stream():
            async for event in run_chat_tool_loop(
                store=_get_store(),
                session_id=session_id,
                user_text=req.text,
                base_url=base_url,
                model=model,
                api_key=api_key,
                system_prompt=runtime_config.get_override("system_prompt"),
                use_tools=req.use_tools,
                max_iterations=req.max_iterations,
                dispatch_fn=meta_tool_dispatcher,
                codemode_service=codemode_svc,
            ):
                yield format_sse(event)

        return StreamingResponse(
            _event_stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    # ── Shared memory pool (existing harness namespaces) ──────────────────────

    @protected.get("/memories/namespaces")
    async def list_namespaces():
        svc = _require_memory_service()
        namespaces = await asyncio.to_thread(svc.list_namespaces)
        return {"namespaces": namespaces}

    @protected.get("/memories")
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

    @protected.post("/memories", status_code=201)
    async def store_pool_memory(req: CreateMemoryRequest):
        return await _store_memory(req=req, session_id=None)

    @protected.delete("/memories/{memory_id}")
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

    @protected.get("/sessions/{session_id}/memories")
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

    @protected.post("/sessions/{session_id}/memories", status_code=201)
    async def store_session_memory(session_id: str, req: CreateMemoryRequest):
        await asyncio.to_thread(_require_session, session_id)
        return await _store_memory(req=req, session_id=session_id)

    @protected.delete("/sessions/{session_id}/memories/{memory_id}")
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

    @protected.get("/operator/status")
    async def operator_status(request: Request):
        _require_operator(request)
        return {"enabled": True, "unlocked": True}

    @protected.post("/operator/unlock")
    async def operator_unlock(
        req: OperatorUnlockRequest,
        request: Request,
        response: Response,
    ):
        expected, err = _operator_key_config()
        if expected is None:
            raise HTTPException(status_code=503, detail=err)
        client_ip = _client_ip(request)
        retry_after = _rate_limiter.check("operator_unlock", client_ip)
        if retry_after is not None:
            raise HTTPException(
                status_code=429,
                detail=f"Too many failed unlock attempts. Retry in {retry_after}s.",
                headers={"Retry-After": str(retry_after)},
            )
        provided = (req.key or "").strip()
        if not provided or not secrets.compare_digest(provided, expected):
            _rate_limiter.record_failure("operator_unlock", client_ip)
            raise HTTPException(status_code=403, detail="Invalid OPERATOR_API_KEY.")
        _rate_limiter.clear("operator_unlock", client_ip)

        parent_token = request.cookies.get(SITE_COOKIE_NAME)
        if parent_token and _get_auth_store().validate(parent_token, "site") is None:
            parent_token = None
        token, ttl = _get_auth_store().create_session(
            "operator",
            parent_token=parent_token,
        )
        _set_auth_cookie(
            response,
            name=OPERATOR_COOKIE_NAME,
            value=token,
            max_age=ttl,
            secure=_is_secure_request(request),
        )
        return {"unlocked": True, "expires_in": ttl}

    @protected.post("/operator/lock")
    async def operator_lock(request: Request, response: Response):
        _get_auth_store().revoke(request.cookies.get(OPERATOR_COOKIE_NAME))
        _clear_auth_cookie(response, OPERATOR_COOKIE_NAME)
        return {"unlocked": False}

    @protected.get("/operator/memories/status")
    async def operator_memory_status(request: Request):
        _require_operator(request)
        return {"enabled": True}

    @protected.patch("/operator/memories/{memory_id}")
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

    @protected.delete("/operator/memories/{memory_id}")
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

    # ── Operator runtime configuration, registry & scope controls ─────────────
    # All strictly gated by _require_operator() (X-Operator-Key or HttpOnly
    # daweb_operator cookie) AND the site login cookie when proxied.

    @protected.get("/operator/config")
    async def operator_get_config(request: Request):
        _require_operator(request)
        return runtime_config.masked_view()

    @protected.patch("/operator/config")
    async def operator_patch_config(req: RuntimeConfigPatchRequest, request: Request):
        _require_operator(request)
        patch = req.model_dump(exclude_unset=True)
        try:
            _updated, embed_changed = runtime_config.update_overrides(patch)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        view = runtime_config.masked_view()
        view["reindex_recommended"] = embed_changed
        return view

    @protected.post("/operator/registry/reindex")
    async def operator_reindex_registry(
        request: Request,
        force: bool = Query(default=True),
    ):
        _require_operator(request)
        registry = tool_registry_provider() if tool_registry_provider else None
        if registry is None:
            raise HTTPException(status_code=503, detail="Tool registry unavailable.")

        # Pre-flight probe the active embed endpoint BEFORE touching any vectors
        # so an unreachable or misconfigured embed server fails loudly with 502
        # instead of silently skipping unchanged tools or wiping good vectors.
        embed_url, embed_headers, embed_body = embed_request(["daharness reindex probe"])
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                probe_resp = await client.post(
                    embed_url, headers=embed_headers, json=embed_body
                )
                probe_resp.raise_for_status()
                parse_embed_response(probe_resp.json())
        except (httpx.HTTPError, ValueError) as exc:
            logger.warning(
                "[web_bridge] reindex embed probe failed (%s): %s", embed_url, exc
            )
            raise HTTPException(
                status_code=502,
                detail=f"Embedding endpoint probe failed ({embed_url}): {exc}",
            ) from exc

        try:
            manifests = await asyncio.to_thread(registry.discover_local_tools)
            try:
                reindexed = await registry.register_tool(manifests, force=force)
            except TypeError:
                # Backwards-compat for simple registry test doubles without force=.
                reindexed = await registry.register_tool(manifests)
        except Exception as exc:
            logger.error("[web_bridge] registry reindex failed: %s", exc, exc_info=True)
            raise HTTPException(status_code=502, detail=f"Re-index failed: {exc}") from exc

        reindexed_count = len(reindexed) if isinstance(reindexed, list) else len(manifests)
        return {
            "ok": True,
            "discovered": len(manifests),
            "reindexed": reindexed_count,
            "skipped": max(0, len(manifests) - reindexed_count),
            "embed_url": embed_url,
            "embed_model": embed_body.get("model", ""),
        }

    @protected.get("/operator/tools")
    async def operator_list_tools(request: Request):
        _require_operator(request)
        registry = tool_registry_provider() if tool_registry_provider else None
        if registry is None:
            raise HTTPException(status_code=503, detail="Tool registry unavailable.")
        from utils.scope_gate import is_disabled

        def _read_tools() -> list[dict[str, Any]]:
            raw = registry.collection.get(include=["metadatas", "documents"]) or {}
            ids = raw.get("ids") or []
            metas = raw.get("metadatas") or []
            items: list[dict[str, Any]] = []
            for idx, tool_id in enumerate(ids):
                meta = metas[idx] if idx < len(metas) and isinstance(metas[idx], dict) else {}
                disabled, prefix_match = is_disabled(tool_id)
                desc = (
                    meta.get("external_description")
                    or meta.get("external_sanitized_description")
                    or meta.get("description")
                    or ""
                )
                items.append(
                    {
                        "tool_id": tool_id,
                        "description": str(desc)[:180],
                        "transport": meta.get("transport", ""),
                        "disabled": disabled,
                        "matched_prefix": prefix_match,
                    }
                )
            items.sort(key=lambda t: t["tool_id"])
            return items

        tools = await asyncio.to_thread(_read_tools)
        return {"tools": tools, "count": len(tools)}

    @protected.get("/operator/scope")
    async def operator_scope_status(request: Request):
        _require_operator(request)
        from utils import scope_gate
        from utils._scope_gate_disabled import list_disabled

        def _snapshot() -> dict[str, Any]:
            st = dict(scope_gate.status())
            dis = list_disabled()
            st["disabled_tools"] = dis.get("disabled_tools", [])
            st["disabled_count"] = len(st["disabled_tools"])
            if st.get("armed"):
                ips = scope_gate.list_ips()
                st["allowlist"] = dict(ips.get("allowlist") or {})
                state = scope_gate._load_state() or {}
                raw_hosts = state.get("blessed_hosts")
                st["blessed_hosts"] = dict(raw_hosts) if isinstance(raw_hosts, dict) else {}
            else:
                st["allowlist"] = {}
                st["blessed_hosts"] = {}
            return st

        return await asyncio.to_thread(_snapshot)

    @protected.post("/operator/scope/arm")
    async def operator_scope_arm(req: ScopeArmRequest, request: Request):
        _require_operator(request)
        from utils import scope_gate

        result = await asyncio.to_thread(
            scope_gate.arm,
            req.handle,
            platform=req.platform,
            strict=req.strict,
            ip_boundary=req.ip_boundary,
            refresh=req.refresh,
        )
        if not result.get("ok"):
            raise HTTPException(status_code=400, detail=result.get("error", "Failed to arm scope."))
        return result

    @protected.post("/operator/scope/disarm")
    async def operator_scope_disarm(request: Request):
        _require_operator(request)
        from utils import scope_gate

        return await asyncio.to_thread(scope_gate.disarm)

    @protected.post("/operator/scope/ip")
    async def operator_scope_add_ip(req: ScopeIpRequest, request: Request):
        _require_operator(request)
        from utils import scope_gate

        result = await asyncio.to_thread(scope_gate.add_ip, req.ip, req.hostname)
        if not result.get("ok"):
            raise HTTPException(status_code=400, detail=result.get("error", "Failed to add IP."))
        return result

    @protected.delete("/operator/scope/ip")
    async def operator_scope_remove_ip(request: Request, ip: str = Query(...)):
        _require_operator(request)
        from utils import scope_gate

        result = await asyncio.to_thread(scope_gate.remove_ip, ip)
        if not result.get("ok"):
            raise HTTPException(status_code=400, detail=result.get("error", "Failed to remove IP."))
        return result

    @protected.post("/operator/scope/disable")
    async def operator_scope_disable(req: ScopeToolsRequest, request: Request):
        _require_operator(request)
        from utils._scope_gate_disabled import disable_tools

        result = await asyncio.to_thread(disable_tools, req.prefixes, force=req.force)
        if not result.get("ok"):
            raise HTTPException(status_code=400, detail=result.get("error", "Failed to disable tools."))
        return result

    @protected.post("/operator/scope/enable")
    async def operator_scope_enable(req: ScopeToolsRequest, request: Request):
        _require_operator(request)
        from utils._scope_gate_disabled import enable_tools

        result = await asyncio.to_thread(enable_tools, req.prefixes)
        if not result.get("ok"):
            raise HTTPException(status_code=400, detail=result.get("error", "Failed to enable tools."))
        return result

    # ── Operator engagement status & history (read-only) ──────────────────────

    @protected.get("/operator/engagement")
    async def operator_engagement_status(
        request: Request,
        slug: str | None = Query(default=None),
        all: bool = Query(default=False),
        limit: int = Query(default=50, ge=1, le=500),
    ):
        _require_operator(request)
        from utils import engagement, journal

        def _snapshot() -> dict[str, Any]:
            current_state = engagement.current()
            armed_slug = (
                str(current_state.get("slug") or "").strip() or None
                if isinstance(current_state, dict)
                else None
            )
            db = engagement.db_status()
            requested_slug = slug.strip() if isinstance(slug, str) and slug.strip() else None
            filter_slug = requested_slug if requested_slug is not None else (None if all else armed_slug)
            if not db.get("connected"):
                history: list[dict[str, Any]] = []
                history_error: str | None = db.get("reason") or "Postgres unavailable."
            else:
                history, history_error = journal.recent_entries(
                    engagement_slug=filter_slug,
                    limit=limit,
                )
            return {
                "armed": current_state is not None,
                "current": current_state,
                "db": db,
                "filter_slug": filter_slug,
                "history": history,
                "history_error": history_error,
            }

        return await asyncio.to_thread(_snapshot)

    # ── Operator hunt-state ledgers (read-only: findings, unknowns, jobs) ─────

    @protected.get("/operator/findings")
    async def operator_list_findings(
        request: Request,
        status: str | None = Query(default=None),
        severity: str | None = Query(default=None),
        asset: str | None = Query(default=None),
        include_closed: bool = Query(default=True),
        limit: int = Query(default=100, ge=1, le=500),
    ):
        _require_operator(request)
        from daharness.findings import FindingStore

        def _load() -> dict[str, Any]:
            store = FindingStore()
            try:
                rows = store.all()
            finally:
                store.close()
            total = len(rows)
            open_count = sum(1 for f in rows if f.status == "open")
            if not include_closed:
                rows = [f for f in rows if f.status == "open"]
            elif status and status.strip():
                st = status.strip().lower()
                rows = [f for f in rows if f.status.lower() == st]
            if severity and severity.strip():
                sev = severity.strip().upper()
                rows = [f for f in rows if f.severity.upper() == sev]
            if asset and asset.strip():
                needle = asset.strip().lower()
                rows = [f for f in rows if needle in (f.asset or "").lower()]
            rows = list(reversed(rows))[:limit]
            return {
                "findings": [f.model_dump() for f in rows],
                "total": total,
                "open_count": open_count,
                "returned": len(rows),
            }

        try:
            return await asyncio.to_thread(_load)
        except Exception as exc:
            logger.error("[web_bridge] operator_list_findings failed: %s", exc, exc_info=True)
            return {
                "findings": [],
                "total": 0,
                "open_count": 0,
                "returned": 0,
                "error": "Failed to load findings.",
            }

    @protected.get("/operator/unknowns")
    async def operator_list_unknowns(
        request: Request,
        status: str | None = Query(default="open"),
        domain: str | None = Query(default=None),
        asset: str | None = Query(default=None),
        include_closed: bool = Query(default=False),
        limit: int = Query(default=100, ge=1, le=500),
    ):
        _require_operator(request)
        from daharness.findings import FindingStore

        def _load() -> dict[str, Any]:
            store = FindingStore()
            try:
                all_items = store.unknowns(include_closed=True)
                items = store.unknowns(
                    status=None if include_closed else (status.strip() if status and status.strip() else None),
                    domain=domain.strip() if domain and domain.strip() else None,
                    asset=asset.strip() if asset and asset.strip() else None,
                    include_closed=include_closed,
                )
            finally:
                store.close()
            open_count = sum(1 for u in all_items if u.status == "open")
            sliced = list(reversed(items))[:limit]
            return {
                "unknowns": [u.model_dump() for u in sliced],
                "total": len(all_items),
                "open_count": open_count,
                "returned": len(sliced),
            }

        try:
            return await asyncio.to_thread(_load)
        except Exception as exc:
            logger.error("[web_bridge] operator_list_unknowns failed: %s", exc, exc_info=True)
            return {
                "unknowns": [],
                "total": 0,
                "open_count": 0,
                "returned": 0,
                "error": "Failed to load unknowns.",
            }

    @protected.get("/operator/jobs")
    async def operator_list_jobs(
        request: Request,
        agent_id: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
    ):
        _require_operator(request)
        from utils.job_store import get_store as get_job_store

        def _load() -> dict[str, Any]:
            store = get_job_store()
            jobs = store.list_jobs(
                agent_id=agent_id.strip() if agent_id and agent_id.strip() else None,
                limit=limit,
            )
            stats = store.stats()
            return {"jobs": jobs, "stats": stats, "returned": len(jobs)}

        try:
            return await asyncio.to_thread(_load)
        except Exception as exc:
            logger.error("[web_bridge] operator_list_jobs failed: %s", exc, exc_info=True)
            return {
                "jobs": [],
                "stats": {"total": 0, "running": 0},
                "returned": 0,
                "error": "Failed to load jobs.",
            }

    # ── Operator console lane: allowlisted CLI verbs + IPython kernel ─────────

    def _kernel_mgr():
        if kernel_manager_provider is not None:
            return kernel_manager_provider()
        from utils.console_lane import get_kernel_manager

        return get_kernel_manager()

    @protected.post("/operator/console/cli")
    async def operator_console_cli(req: ConsoleCliRequest, request: Request):
        _require_operator(request)
        from utils.console_lane import run_cli_command

        registry = tool_registry_provider() if tool_registry_provider else None
        return await run_cli_command(req.line, registry=registry)

    @protected.post("/operator/console/complete")
    async def operator_console_complete(req: ConsoleCompleteRequest, request: Request):
        _require_operator(request)
        from utils.console_lane import get_completions

        items = await asyncio.to_thread(get_completions, req.text, req.cursor)
        return {"completions": items}

    @protected.get("/operator/console/kernel/status")
    async def operator_kernel_status(request: Request):
        _require_operator(request)
        return await asyncio.to_thread(lambda: _kernel_mgr().status())

    @protected.post("/operator/console/kernel/start")
    async def operator_kernel_start(request: Request):
        _require_operator(request)
        try:
            return await asyncio.to_thread(lambda: _kernel_mgr().start())
        except Exception as exc:
            logger.error("[web_bridge] kernel start failed: %s", exc, exc_info=True)
            raise HTTPException(status_code=503, detail=f"Kernel failed to start: {exc}") from exc

    @protected.post("/operator/console/kernel/execute")
    async def operator_kernel_execute(req: KernelExecuteRequest, request: Request):
        _require_operator(request)
        try:
            return await asyncio.to_thread(
                lambda: _kernel_mgr().execute(req.code, timeout=req.timeout)
            )
        except TimeoutError as exc:
            raise HTTPException(status_code=504, detail=str(exc)) from exc
        except Exception as exc:
            logger.error("[web_bridge] kernel execute failed: %s", exc, exc_info=True)
            raise HTTPException(status_code=500, detail=f"Kernel execution failed: {exc}") from exc

    @protected.post("/operator/console/kernel/interrupt")
    async def operator_kernel_interrupt(request: Request):
        _require_operator(request)
        return await asyncio.to_thread(lambda: _kernel_mgr().interrupt())

    @protected.post("/operator/console/kernel/restart")
    async def operator_kernel_restart(request: Request):
        _require_operator(request)
        try:
            return await asyncio.to_thread(lambda: _kernel_mgr().restart())
        except Exception as exc:
            logger.error("[web_bridge] kernel restart failed: %s", exc, exc_info=True)
            raise HTTPException(status_code=503, detail=f"Kernel restart failed: {exc}") from exc

    @protected.post("/operator/console/kernel/stop")
    async def operator_kernel_stop(request: Request):
        _require_operator(request)
        return await asyncio.to_thread(lambda: _kernel_mgr().stop())

    router.include_router(protected)
    return router
