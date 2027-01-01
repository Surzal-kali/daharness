"""Secretary-friendly memory tools that hide embedding computation.

``MemoryService.remember`` / ``recall`` require a precomputed embedding
vector, which a chat-model secretary cannot produce (it has no embedding
model and no way to call one).  That made the memory tools effectively
uncallable through the secretary loop, so ``memories.py`` was skip-listed
during tool discovery and turns 13/14 of the e2e runner were silently
SKIPPED -- a false green.

These thin wrappers take plain text, compute the embedding via the
configured embed endpoint (EMBED_URL — provider-agnostic; see
``daharness/embedding.py``), and delegate to the shared :class:`MemoryService`.
They are plain Python helpers (no longer ``@framework_tool``-indexed):
model-facing memory operations live as gateway/MCP/DaWeb meta-commands
(``memory_remember``, ``memory_recall``, ``memory_search``,
``memory_list_namespaces``), while internal callers (``utils/findings.py``,
``listeners/responder_analog.py``) import these helpers directly.

NOTE on scope: the framework does not auto-persist tool results to memory,
so recall can only surface items that were explicitly stored via
``remember_text``.  Auto-persisting every finding is a separate (larger)
framework feature; these tools make the explicit store/recall path work.
"""

from __future__ import annotations

import os
import time
from typing import Any
from uuid import uuid4

import httpx
from memories import get_default_service as _svc
from daharness.embedding import embed_request, parse_embed_response

# ── Recency-weighted recall tuning ───────────────────────────────────────────
# Memory entries decay in priority as they age, so old engagement summaries
# from completed boxes stop crowding out fresh context about the current
# target.  The decay is a half-life formula: after ``MEMORY_HALF_LIFE_HOURS``
# (default 48h), a memory's recency score drops to 0.5.  The final rank
# blends cosine similarity (1 - distance) with the recency score, weighted
# by ``MEMORY_RECENCY_WEIGHT`` (default 0.35 — similarity still dominates).
_HALF_LIFE_HOURS = float(os.getenv("MEMORY_HALF_LIFE_HOURS", "48"))
_RECENCY_WEIGHT = float(os.getenv("MEMORY_RECENCY_WEIGHT", "0.35"))

# Embed lane knobs (EMBED_URL / EMBED_MODEL / EMBED_API_KEY) resolve via the
# shared daharness.embedding helpers — same lane as the tool registry, so the
# two can't drift (the pre-normalization code derived the endpoint from
# OLLAMA_BASE_URL here independently of registry.py).


def _embed(text: str) -> list[float]:
    """Synchronously embed a single text via the configured embed endpoint.

    Runs in a worker thread (the executor dispatches sync tools via
    ``asyncio.to_thread``), so the blocking HTTP call never pins the loop.
    Provider-agnostic: EMBED_URL / EMBED_MODEL / EMBED_API_KEY resolve in
    :mod:`daharness.embedding` (same lane as the tool registry).
    """
    url, headers, body = embed_request([text])
    resp = httpx.post(url, headers=headers, json=body, timeout=60.0)
    resp.raise_for_status()
    return parse_embed_response(resp.json())[0]


def remember_text(text: str, namespace: str = "engagement", memory_id: str = "", agent_id: str = "", important: bool = False):
    """Remember a piece of text under a namespace.

    The embedding is computed automatically from ``text``; the caller never
    supplies a vector. ``agent_id`` (when non-empty) tags the entry to the
    running model so concurrent agents keep disjoint memory banks. ``important``
    marks the entry as protected — ``forget`` will refuse to delete it and
    counts any attempt as a strike against the caller.

    Args:
        text: The fact/finding to store. Write it self-contained (ids, hosts,
            severity, dates) — it is stored verbatim as the document.
        namespace: Flat namespace to store under (default 'engagement').
            Must already exist or it is silently AUTO-CREATED on write —
            verify with list_text_namespaces first when unsure.
        memory_id: Optional stable id (e.g. 'eng_crtsh_recon_recipe'). A
            unique generated id is used when empty; reusing an id UPSERTS.
        agent_id: Optional owner tag (the running model/agent). Empty =
            shared pool, recallable by every agent.
        important: Mark protected: forget refuses to delete it and counts
            any deletion attempt as a strike (3 strikes = lockout).
    """
    if not memory_id:
        memory_id = f"mem-{int(time.time())}-{uuid4().hex[:6]}"
    now = time.time()
    embedding = _embed(text)
    _svc().remember(
        namespace=namespace,
        memory_id=memory_id,
        text=text,
        embedding=embedding,
        agent_id=(agent_id or None),
        important=bool(important),
        created_at=now,
    )
    return f"Memory stored in namespace '{namespace}': {memory_id} = {text}"


def rank_recall_hits(
    raw: list[dict[str, Any]],
    *,
    limit: int = 5,
    target: str = "",
    since_hours: float = 0.0,
) -> list[dict[str, Any]]:
    """Filter and blend cosine similarity with recency decay on recall hits."""
    if limit <= 0:
        return []
    now = time.time()
    since_epoch = now - (since_hours * 3600) if since_hours else 0
    half_life = _HALF_LIFE_HOURS if _HALF_LIFE_HOURS > 0 else 168.0
    scored: list[dict[str, Any]] = []
    for hit in raw:
        doc = hit.get("document") or ""
        meta = hit.get("metadata") or {}
        if target and target.lower() not in doc.lower():
            continue
        raw_created = meta.get("created_at")
        try:
            created_at = float(raw_created) if raw_created is not None else 0.0
        except (TypeError, ValueError):
            created_at = 0.0
        if since_hours and created_at < since_epoch:
            continue
        raw_dist = hit.get("distance")
        try:
            distance = float(raw_dist) if raw_dist is not None else 0.5
        except (TypeError, ValueError):
            distance = 0.5
        similarity = max(0.0, 1.0 - distance)
        age_hours = max(0.0, (now - created_at) / 3600.0)
        recency = 0.5 ** (age_hours / half_life)
        score = (1.0 - _RECENCY_WEIGHT) * similarity + _RECENCY_WEIGHT * recency
        scored.append({**hit, "_score": score, "_similarity": similarity, "_recency": recency})
    scored.sort(key=lambda h: h["_score"], reverse=True)
    return scored[:limit]


def recall_text(
    query: str,
    namespace: str = "engagement",
    limit: int = 5,
    agent_id: str = "",
    target: str = "",
    since_hours: float = 0,
):
    """Recall stored memories by semantic similarity + recency to the query.

    Ranking blends cosine similarity (1 − distance) with a time-decay score
    so recent memories surface above old ones at similar distance.  The
    half-life is ``MEMORY_HALF_LIFE_HOURS`` (default 48h); the blend weight
    is ``MEMORY_RECENCY_WEIGHT`` (default 0.35 — similarity still dominates).

    Args:
        query: Natural-language phrase describing what you want back; it is
            embedded (nomic-embed-text) and matched by cosine similarity.
        namespace: Flat namespace to recall from (default 'engagement').
        limit: Max hits to return (default 5).
        agent_id: Optional owner filter. Leave EMPTY to search the shared
            pool across all agents (recommended — most entries are untagged
            or written by other sessions).
        target: Optional host/IP substring to filter by — only memories
            whose text contains this string (case-insensitive) are returned.
            Use this to scope to the current target so old engagements don't
            crowd the results.
        since_hours: Optional recency window — only return memories newer
            than this many hours. 0 = no time filter (all ages).
    """
    query_embedding = _embed(query)
    # Over-fetch so post-ranking + filtering still yield ``limit`` results.
    fetch_n = min(limit * 4, 50) if (target or since_hours) else limit
    raw = _svc().recall(
        namespace=namespace,
        query_embedding=query_embedding,
        limit=fetch_n,
        agent_id=(agent_id or None),
    )
    return rank_recall_hits(raw, limit=limit, target=target, since_hours=since_hours)


def list_text_namespaces() -> list[str]:
    """List all memory namespaces that exist in the vector store."""
    return _svc().list_namespaces()

