"""HTTP GET with per-hop scope-gate validation (redirect-bypass blocker).

The bypass this module closes (flagged by the operator 2026-09-19): a
tool validates its entry URL through the scope gate, fires the request,
the target answers 302 — and ``requests`` happily follows to a host the
gate never saw.  Redirects are attacker-controlled routing: a lab host
can 302 the client to an out-of-scope machine and the traffic fires
ungated.

:func:`gated_get` re-runs ``utils.scope_gate.check_scan`` on EVERY hop —
initial URL included — and raises :class:`ScopeGateError` the moment any
hop fails.  Callers that batch many URLs catch the error per-item (a
blocked probe is reported, never fired); single-URL tools let it
propagate as a hard failure.  Fail-closed in both shapes: no hop is ever
taken before its verdict.

All framework HTTP tools route through this helper (cors_probe, web_probe,
js_recon); archived_urls locks its endpoint by NOT following redirects at
all.  Since 2026-10-02 both helpers accept an optional caller-managed
``requests.Session`` — the hook the stateful web lane
(auxiliaries/web_session.py + utils/cookie_jar.py) uses to carry cookie-jar
state through the SAME per-hop gating without a second redirect loop.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
import time
from typing import Any
from urllib.parse import urljoin, urlparse

import requests

from utils.scope_gate import ScopeGateError, check_scan

_REDIRECT_CODES = {301, 302, 303, 307, 308}
_CROSS_ORIGIN_DROP_HEADERS = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "host",
})


def _origin_of(url: str) -> tuple[str, str, int | None]:
    """Return normalized ``(scheme, hostname, effective_port)`` for origin checks."""
    p = urlparse(url)
    scheme = p.scheme.lower()
    host = (p.hostname or "").lower()
    port = p.port
    if port is None:
        if scheme == "http":
            port = 80
        elif scheme == "https":
            port = 443
    return scheme, host, port


def _next_redirect_url(current: str, location: str, hop_num: int) -> str:
    """Resolve and validate a redirect ``Location`` header fail-closed."""
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in location):
        raise ScopeGateError(
            f"scope gate: redirect Location contains control characters (redirect hop {hop_num})"
        )
    nxt = urljoin(current, location)
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in nxt):
        raise ScopeGateError(
            f"scope gate: resolved redirect URL contains control characters (redirect hop {hop_num})"
        )
    parsed = urlparse(nxt)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ScopeGateError(
            f"scope gate: unsupported redirect scheme {parsed.scheme!r} (redirect hop {hop_num})"
        )
    return nxt


def _strip_cross_origin_headers(
    headers: dict[str, str] | None, current: str, nxt: str
) -> dict[str, str] | None:
    """Drop credential/routing headers when redirecting to a different origin."""
    if not headers or _origin_of(current) == _origin_of(nxt):
        return headers
    return {
        k: v for k, v in headers.items()
        if k.lower() not in _CROSS_ORIGIN_DROP_HEADERS
    }

@contextmanager
def gated_get_stream(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    verify: bool = True,
    timeout: tuple[float, float] = (5.0, 10.0),
    max_hops: int = 5,
    session: requests.Session | None = None,
) -> Iterator[tuple[requests.Response, list[dict[str, Any]]]]:
    """Streaming GET with per-hop scope-gate validation and deterministic cleanup.

    Yields ``(response, hops)`` with ``stream=True``.  Intermediate 3xx
    responses are closed before following the next hop, and the final
    response (plus any internally created session) is closed on exit from
    the ``with`` block — including when the caller breaks out early or an
    exception is raised.

    A caller-supplied ``session`` is used as-is and NOT closed on exit.
    """
    hops: list[dict[str, Any]] = []
    current = (url or "").strip()
    if not current:
        raise ScopeGateError("scope gate: empty URL")
    cur_headers = headers
    own_session = session is None
    if own_session:
        session = requests.Session()
    resp: requests.Response | None = None
    try:
        for _ in range(max_hops + 1):
            ok, reason = check_scan(current)
            if not ok:
                where = "initial URL" if not hops else f"redirect hop {len(hops)}"
                raise ScopeGateError(f"scope gate: {reason} ({where})")
            resp = session.get(
                current,
                headers=cur_headers,
                verify=verify,
                timeout=timeout,
                allow_redirects=False,
                stream=True,
            )
            hops.append({"url": current, "status": resp.status_code})
            if resp.status_code not in _REDIRECT_CODES:
                yield resp, hops
                return
            location = resp.headers.get("Location")
            if not location:
                yield resp, hops
                return
            nxt = _next_redirect_url(current, location, len(hops))
            if nxt == current:
                yield resp, hops
                return
            cur_headers = _strip_cross_origin_headers(cur_headers, current, nxt)
            # Close the intermediate 3xx response before taking the next hop.
            resp.close()
            resp = None
            current = nxt
        raise ScopeGateError(
            f"scope gate: redirect chain exceeded {max_hops} hops; "
            "stopped (all hops so far were in-scope)"
        )
    finally:
        if resp is not None:
            resp.close()
        if own_session:
            session.close()
        
def gated_get(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    verify: bool = True,
    timeout: tuple[float, float] = (5.0, 10.0),
    max_hops: int = 5,
    session: requests.Session | None = None,
) -> tuple[requests.Response, list[dict[str, Any]]]:
    """GET ``url`` manually following redirects, gate-checking every hop.

    Returns ``(response, hops)`` — ``hops`` is the ordered list of
    ``{"url", "status"}`` visited (first entry is the original URL).  The
    returned Response is the FINAL one.

    ``session`` (optional): a caller-managed ``requests.Session`` — used
    as-is and NOT closed on return (the caller owns its lifecycle).  This
    is how the stateful web lane (auxiliaries/web_session.py) carries
    jar-seeded cookies through the gated hop loop: redirect handling and
    per-hop gating stay in exactly one place while Set-Cookie accumulation
    lands on the caller's session.  ``None`` (every pre-existing caller)
    keeps the create-per-call + close behaviour unchanged.

    Raises:
        ScopeGateError: if the starting URL or ANY redirect target fails
            the armed scope gate, or if the chain exceeds ``max_hops``
            (stopped while still in scope — never fired past the cap).
    """
    hops: list[dict[str, Any]] = []
    current = (url or "").strip()
    if not current:
        raise ScopeGateError("scope gate: empty URL")
    cur_headers = headers
    own_session = session is None
    if own_session:
        session = requests.Session()
    try:
        for _ in range(max_hops + 1):
            ok, reason = check_scan(current)
            if not ok:
                where = "initial URL" if not hops else f"redirect hop {len(hops)}"
                raise ScopeGateError(f"scope gate: {reason} ({where})")
            resp = session.get(
                current,
                headers=cur_headers,
                verify=verify,
                timeout=timeout,
                allow_redirects=False,
            )
            hops.append({"url": current, "status": resp.status_code})
            if resp.status_code not in _REDIRECT_CODES:
                return resp, hops
            location = resp.headers.get("Location")
            if not location:
                return resp, hops
            nxt = _next_redirect_url(current, location, len(hops))
            if nxt == current:  # self-redirect guard
                return resp, hops
            cur_headers = _strip_cross_origin_headers(cur_headers, current, nxt)
            current = nxt
        # Hops exhausted while still in scope — stop, never fire past the cap.
        raise ScopeGateError(
            f"scope gate: redirect chain exceeded {max_hops} hops; "
            "stopped (all hops so far were in-scope)"
        )
    finally:
        if own_session:
            session.close()

def read_bounded(
    resp: requests.Response,
    *,
    chunk_size: int = 8192,
    max_bytes: int = 65536,
    max_seconds: float | None = 15.0,
) -> tuple[bytes, bool]:
    """Read at most ``max_bytes`` decoded bytes from a streaming ``Response``.

    Returns ``(data, truncated)``.  ``truncated`` is ``True`` only when the
    response yields at least one byte past ``max_bytes`` (an exact-size body
    returns ``False``).  Raises :class:`requests.exceptions.ReadTimeout` if
    ``max_seconds`` elapses before reading completes.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    if max_bytes < 0:
        raise ValueError("max_bytes must be non-negative")
    deadline = time.monotonic() + max_seconds if max_seconds is not None else None
    buf = bytearray()
    truncated = False
    for chunk in resp.iter_content(chunk_size=chunk_size):
        if not chunk:
            continue
        if deadline is not None and time.monotonic() > deadline:
            raise requests.exceptions.ReadTimeout(
                f"stream read exceeded wall deadline ({max_seconds}s)"
            )
        remaining = max_bytes - len(buf)
        if remaining <= 0:
            truncated = True
            break
        if len(chunk) > remaining:
            buf.extend(chunk[:remaining])
            truncated = True
            break
        buf.extend(chunk)
    return bytes(buf), truncated


def stream_to_file(
    resp: requests.Response,
    dest: str | Path,
    *,
    chunk_size: int = 8192,
    max_bytes: int = 5 * 1024 * 1024,  # 5 MiB default cap
    max_seconds: float = 30.0,
) -> dict[str, Any]:
    """Stream ``resp`` to ``dest`` in bounded chunks."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    if max_bytes < 0:
        raise ValueError("max_bytes must be non-negative")
    out_path = Path(dest)
    deadline = time.monotonic() + max_seconds
    written = 0
    truncated = False
    timed_out = False
    with out_path.open("wb") as fh:
        for chunk in resp.iter_content(chunk_size=chunk_size):
            if not chunk:  # keep-alive chunk
                continue
            if time.monotonic() > deadline:
                truncated = True
                timed_out = True
                break
            remaining = max_bytes - written
            if remaining <= 0:
                truncated = True
                break
            if len(chunk) > remaining:
                fh.write(chunk[:remaining])
                written += remaining
                truncated = True
                break
            fh.write(chunk)
            written += len(chunk)
    return {
        "path": str(out_path),
        "bytes_written": written,
        "truncated": truncated,
        "timed_out": timed_out,
        "content_length": resp.headers.get("Content-Length"),
    }


def gated_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    data: Any = None,
    json: Any = None,
    files: Any = None,
    verify: bool = True,
    timeout: tuple[float, float] = (5.0, 15.0),
    max_hops: int = 5,
    allow_redirects: bool = True,
    session: requests.Session | None = None,
) -> tuple[requests.Response, list[dict[str, Any]]]:
    """Arbitrary-method HTTP request with per-hop scope-gate validation.

    Generalises :func:`gated_get` to POST/PUT/PATCH/DELETE with a body.
    Same redirect-bypass guarantee: every hop (initial URL + each 3xx
    target) is ``check_scan``-validated before the request fires; a
    cross-scope redirect raises :class:`ScopeGateError` (fail-closed).

    Redirect method handling follows common practice: 303 See Other always
    becomes GET with the body dropped; 307/308 preserve the original method
    and body; 301/302 preserve the method (servers vary; preserving avoids
    silently re-POSTing a payload to a redirect target the operator didn't
    bless — when in doubt, the gate catches an out-of-scope hop anyway).

    Set ``allow_redirects=False`` to send exactly one request and return the
    3xx response (no hop-following) — useful for SSRF probes that want to
    inspect a redirect body without following.

    ``files`` (optional): a requests-shaped multipart files mapping — with it,
    ``requests`` sends a ``multipart/form-data`` body (file-upload endpoints);
    paired with a dict ``data``, both travel as multipart form fields.  Dropped
    on a 303 redirect exactly like the body.

    ``session`` (optional): a caller-managed ``requests.Session`` — used
    as-is and NOT closed on return (caller owns the lifecycle; Set-Cookie
    from every hop accumulates on it).  This is the stateful hook the
    web-session lane uses to keep per-hop gating in one place while
    carrying cookie-jar state.  ``None`` (default) preserves the original
    create-per-call + close behaviour exactly.

    Returns ``(response, hops)``; ``hops`` is the ordered list of
    ``{"url", "status", "method"}`` visited.
    """
    hops: list[dict[str, Any]] = []
    current = (url or "").strip()
    if not current:
        raise ScopeGateError("scope gate: empty URL")
    cur_method = (method or "GET").upper()
    cur_headers = headers
    cur_data, cur_json, cur_params, cur_files = data, json, params, files
    own_session = session is None
    if own_session:
        session = requests.Session()
    try:
        for _ in range(max_hops + 1):
            ok, reason = check_scan(current)
            if not ok:
                where = "initial URL" if not hops else f"redirect hop {len(hops)}"
                raise ScopeGateError(f"scope gate: {reason} ({where})")
            resp = session.request(
                cur_method,
                current,
                headers=cur_headers,
                params=cur_params,
                data=cur_data,
                json=cur_json,
                files=cur_files,
                verify=verify,
                timeout=timeout,
                allow_redirects=False,
            )
            hops.append({"url": current, "status": resp.status_code, "method": cur_method})
            if not allow_redirects or resp.status_code not in _REDIRECT_CODES:
                return resp, hops
            location = resp.headers.get("Location")
            if not location:
                return resp, hops
            nxt = _next_redirect_url(current, location, len(hops))
            if nxt == current:
                return resp, hops
            cur_headers = _strip_cross_origin_headers(cur_headers, current, nxt)
            current = nxt
            # Original query params belong only to the request that carried them.
            cur_params = None
            # 303 -> GET + drop body (and files); 307/308 -> preserve; 301/302 -> preserve.
            if resp.status_code == 303:
                cur_method = "GET"
                cur_data, cur_json, cur_files = None, None, None
        raise ScopeGateError(
            f"scope gate: redirect chain exceeded {max_hops} hops; "
            "stopped (all hops so far were in-scope)"
        )
    finally:
        if own_session:
            session.close()


__all__ = [
    "gated_get",
    "gated_get_stream",
    "gated_request",
    "read_bounded",
    "stream_to_file",
]