"""Playwright sidecar: a scope-enforcing rendered-DOM recon API server.

A loopback HTTP API (like the ZAP daemon pattern) that drives a real
Chromium via Playwright and ENFORCES THE OPERATOR-ARMED SCOPE GATE at the
browser's request-routing layer — not as ad-hoc MCP, but as the same
file-backed authority every other traffic tool honours.

Scope enforcement (the point of this module)
--------------------------------------------
Every request the browser attempts is intercepted via ``context.route`` (HTTP)
and ``context.route_web_socket`` (WebSocket), and classified by Playwright
resource type:

  - **Navigations + programmatic requests** (document, xhr, fetch, websocket)
    are run through ``utils.scope_gate.check_scan`` on the request host and
    ABORTED when out-of-scope. This is the active surface: top-level
    navigations (page.goto, in-page location changes, window.open, form
    submits, link clicks), JS fetch/XHR, and websockets. Out-of-scope hops
    here are real traffic to a host the operator didn't bless — blocked,
    logged in ``blocked_requests``.
  - **Passive subresources** (image, stylesheet, font, media, script,
    manifest, favicon) are ALLOWED from anywhere. Per operator policy: most
    real pages load critical JS/fonts from CDNs that aren't in-scope assets,
    and strictly aborting them breaks rendering for no security gain (the
    dangerous surface — data exfil, internal fetch — is the programmatic
    request lane, which IS gated). A blocked passive resource would just
    blank the page.

The armed scope is read LIVE from ``scope/.armed_packet_scope.json`` (the
same mtime-cached read the gate itself uses), so a REPL-side scope change
takes effect on the very next browser request. When DISARMED (lab mode),
nothing is gated — the browser behaves vanilla.

Program identification headers (compliance)
-------------------------------------------
The sidecar resolves the ARMED program's testing requirements (zero-arg
``program_scope.get_armed_scan_config`` backstop) and injects the mandated
identification headers (e.g. HackerOne's ``X-HackerOne-Research``) into
every gated in-scope request (navigations/fetch/XHR/websocket) via the
route handler — NEVER onto passive subresources (tracker CDNs don't get
your handle). A program-mandated max-requests-per-second paces the crawl
loop (per-page sleep); one-shot fetches are serial by construction.
Re-resolved on every /fetch and /crawl/start call, so re-arming the scope
updates the headers without a sidecar restart. Honest limit: a
prose-mandated custom User-Agent is applied at the HTTP-header level per
request, but the browser-context ``navigator.userAgent`` stays
``PLAYWRIGHT_UA`` — UA-strict programs would need a sidecar restart with
``PLAYWRIGHT_UA`` set.

API (loopback only, JSON)
-------------------------
  GET  /health            -> {"ok": true, "browser": "..."}
  POST /fetch             -> one-shot rendered-DOM envelope
  POST /crawl/start       -> {"job_id": "..."}
  GET  /crawl/status?id=  -> progress + partial results
  POST /crawl/stop?id=    -> stop a crawl

Auth: a persisted Playwright ``storageState`` JSON path may be set via
``PLAYWRIGHT_STORAGE_STATE`` (env, deploy-time injection only — never a tool
arg) and is loaded into the browser context for auth'd crawling.

Honest limits
-------------
- ``challenge_detected`` flags Cloudflare-class interstitials (title/body
  markers, cf-chl headers) but cannot solve them — vanilla only, no stealth
  patches (arms race; honest negatives over faked successes).
- Passive subresource allowance means a page CAN load a tracker CDN; the
  programmatic lane (fetch/xhr/ws) is where the boundary lives.
- No sandboxed-phone support (desktop/framework host only — Sept 13 rule).
- The framework runs as root, so Chromium is launched with
  ``--no-sandbox`` (the setuid sandbox cannot run as root and would hang
  the launch).  Sandbox isolation is kept when running non-root (lab/dev).
  Reduced process isolation under root is the accepted trade-off — the
  sidecar only navigates operator-blessed in-scope targets and gates
  navigations + fetch/XHR/ws at the request layer.
- The sidecar is launched by ``bootstrap`` (env-gated, like ZAP); if it is
  not running, the client tools return a clear error instead of faking.
"""

from __future__ import annotations
import logging

import asyncio
import inspect
import json
import os
import re
import time
from typing import Any
from urllib.parse import urljoin, urlparse

from constants import resolve_workspace_root

try:
    from playwright.async_api import async_playwright, Error as PWError
    _HAS_PW = True
except Exception:  # noqa: BLE001
    _HAS_PW = False

    class PWError(Exception):  # type: ignore[no-redef]
        """Placeholder when playwright is not installed."""

_HOST = os.getenv("PLAYWRIGHT_SIDECAR_HOST", "127.0.0.1")
_PORT = int(os.getenv("PLAYWRIGHT_SIDECAR_PORT", "8484"))
_UA = os.getenv("PLAYWRIGHT_UA", "framework-pwrecon/1.0")
_STORAGE_STATE = os.getenv("PLAYWRIGHT_STORAGE_STATE", "") or None
_NAV_TIMEOUT_MS = int(os.getenv("PLAYWRIGHT_NAV_TIMEOUT_MS", "25000"))
# Browser cache lives IN THE REPO (gitignored at .pw-browsers/) so the path
# is workspace-relative, not hardcoded to an installer user's home.  The
# framework runs as root (HOME=/root) where ~/.cache/ms-playwright is empty;
# resolving relative to WORKSPACE_ROOT (same convention as utils.scope_gate)
# lets root find a browser placed under <repo>/.pw-browsers regardless of
# which user launched the framework or installed the browser.
_BROWSER_DIR = ".pw-browsers"


def _workspace_root() -> str:
    """Resolve the framework root via the shared lane-safe resolver
    (constants.resolve_workspace_root): $WORKSPACE_ROOT when it exists,
    else this checkout."""
    return str(resolve_workspace_root())


def _resolve_browsers_path() -> None:
    """Point PLAYWRIGHT_BROWSERS_PATH at the repo-local browser cache.

    Resolution order (first that contains a ``chromium*`` browser wins):
      1. an already-set, valid ``PLAYWRIGHT_BROWSERS_PATH`` (operator override)
      2. ``<WORKSPACE_ROOT>/.pw-browsers`` (the repo-local default)
    Must run BEFORE ``async_playwright().start()`` (the driver subprocess
    inherits env then), so it's called at module import.
    """
    import glob

    def _has_chromium(parent: str) -> bool:
        try:
            return bool(
                glob.glob(os.path.join(parent, "chromium*"))
                or glob.glob(os.path.join(parent, "chromium_headless_shell*"))
            )
        except Exception:
            return False

    cur = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "")
    if cur and _has_chromium(cur):
        return
    cand = os.path.join(_workspace_root(), _BROWSER_DIR)
    if _has_chromium(cand):
        os.environ["PLAYWRIGHT_BROWSERS_PATH"] = cand


if _HAS_PW:
    _resolve_browsers_path()


# Resource types we GATE (active surface). Everything else is allowed.
_GATED_RESOURCE_TYPES = frozenset(
    {"document", "xhr", "fetch", "websocket", "eventsource", "ping"}
)
_MAX_REDIRECTS = 10
_MAX_HEADERS = 100
_HEADER_TIMEOUT_S = 5.0
_TOKEN_HEADER = "x-playwright-token"
_ALLOWED_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_REASON_PHRASES = {
    200: "OK",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    413: "Payload Too Large",
    415: "Unsupported Media Type",
    500: "Internal Server Error",
}
_WS_URL_RE = re.compile(r"^wss?://", re.IGNORECASE)

_CHALLENGE_MARKERS = (
    "just a moment", "attention required", "cf-chl", "cloudflare",
    "cf-please-wait", "verify you are human", "challenge-platform",
    "ddos protection by", "checking your browser",
)


# ---------------------------------------------------------------------------
# Scope-gated route handler
# ---------------------------------------------------------------------------

def _is_http_url(url: str) -> bool:
    """Only http:// and https:// URLs with a hostname are allowed entry targets."""
    try:
        parsed = urlparse((url or "").strip())
        return parsed.scheme.lower() in ("http", "https") and bool(parsed.hostname)
    except ValueError:
        return False


def _token_file_path() -> str:
    env_path = (os.getenv("PLAYWRIGHT_SIDECAR_TOKEN_FILE") or "").strip()
    if env_path:
        return env_path
    try:
        from constants import resolve_workspace_root
        return str(resolve_workspace_root() / "run" / "playwright_sidecar.token")
    except Exception:
        logging.getLogger(__name__).debug("swallowed exception in _token_file_path", exc_info=True)
        return "/tmp/playwright_sidecar.token"


_AUTH_TOKEN: str = (os.getenv("PLAYWRIGHT_SIDECAR_TOKEN") or "").strip()


def _init_auth_token() -> str:
    """Return configured token or mint + persist a 0o600 per-launch token."""
    import secrets

    global _AUTH_TOKEN
    if not _AUTH_TOKEN:
        _AUTH_TOKEN = secrets.token_hex(32)
    tpath = _token_file_path()
    try:
        parent = os.path.dirname(tpath)
        if parent:
            os.makedirs(parent, mode=0o700, exist_ok=True)
        fd = os.open(tpath, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, _AUTH_TOKEN.encode("ascii"))
        finally:
            os.close(fd)
        os.chmod(tpath, 0o600)
    except OSError:
        logging.getLogger(__name__).debug("swallowed exception in _init_auth_token", exc_info=True)
    return _AUTH_TOKEN


def _is_allowed_host_header(host_header: str) -> bool:
    h = (host_header or "").strip()
    if not h:
        return False
    if h.startswith("[") and "]" in h:
        name = h[1:h.index("]")].lower()
    elif h.count(":") == 1:
        name = h.rsplit(":", 1)[0].lower()
    else:
        name = h.lower()
    return name in _ALLOWED_HOSTS


def _token_ok(headers: dict[str, str]) -> bool:
    import hmac

    if not _AUTH_TOKEN:
        return False
    supplied = (headers.get(_TOKEN_HEADER) or "").strip()
    return bool(supplied) and hmac.compare_digest(supplied, _AUTH_TOKEN)


def _scope_ok(url: str) -> tuple[bool, str]:
    """Live scope verdict for a browser request URL (fail-closed)."""
    scheme = urlparse((url or "").strip()).scheme.lower()
    if scheme not in ("http", "https", "ws", "wss"):
        return False, f"disallowed scheme {scheme!r}"
    try:
        from utils.scope_gate import check_scan
        return check_scan(url)
    except Exception as e:  # noqa: BLE001 - fail closed on gate errors
        logging.getLogger(__name__).debug("swallowed exception in _scope_ok", exc_info=True)
        return False, f"gate-check-error ({type(e).__name__})"


def _scan_extra_headers() -> dict[str, str]:
    """Program-mandated identification headers for the ARMED scope (no args).

    Zero-arg backstop via ``program_scope.get_armed_scan_config`` — same
    class as ssrf_probe._scan_config. Empty dict = nothing injected (disarmed
    or a program with no header requirements).
    """
    try:
        from auxiliaries.program_scope import get_armed_scan_config
        cfg = get_armed_scan_config() or {}
        return dict(cfg.get("headers") or {})
    except Exception:  # noqa: BLE001 — never crash the browser on config hiccups
        return {}


_ACTIVE_SCAN_HEADERS: dict[str, str] = {}  # snapshot refreshed per /fetch + /crawl/start


def _refresh_scan_headers() -> dict[str, str]:
    global _ACTIVE_SCAN_HEADERS
    _ACTIVE_SCAN_HEADERS = _scan_extra_headers()
    return _ACTIVE_SCAN_HEADERS


def _scan_rps() -> float | None:
    """Program-mandated max-requests-per-second from the ARMED scope, if any."""
    try:
        from auxiliaries.program_scope import get_armed_scan_config
        raw = (get_armed_scan_config() or {}).get("max_requests_per_second")
        r = float(raw) if raw else 0.0
        return r if r > 0 else None
    except Exception:  # noqa: BLE001
        return None


async def _route_handler(route, request) -> None:
    """Playwright route interception: gate active requests, pass passive."""
    rtype = request.resource_type
    url = request.url
    if rtype in _GATED_RESOURCE_TYPES:
        ok, reason = _scope_ok(url)
        if not ok:
            # Record the block in a process-global list keyed by page URL is
            # hard from a route handler; instead stash on the route's request
            # via a side dict the fetch/crawl job reads. Simpler: keep a
            # module-level ring buffer the job snapshots.
            _BLOCKED.append({"url": url, "type": rtype, "reason": reason,
                             "ts": time.time()})
            try:
                await route.abort("blockedbyclient")
                return
            except PWError:
                return
        # Program identification headers (e.g. X-HackerOne-Research) go on
        # gated IN-SCOPE requests only — passive subresources stay clean.
        req_headers = {**request.headers, **_ACTIVE_SCAN_HEADERS} if _ACTIVE_SCAN_HEADERS else None
        # Check redirect hops explicitly when Playwright's route.fetch is
        # available — context.route does not intercept 3xx Location targets.
        if hasattr(route, "fetch"):
            from urllib.parse import urljoin
            cur_url = url
            try:
                for _hop in range(_MAX_REDIRECTS + 1):
                    fetch_kwargs: dict[str, Any] = {"max_redirects": 0}
                    if _hop == 0 and req_headers is not None:
                        fetch_kwargs["headers"] = req_headers
                    elif _hop > 0:
                        fetch_kwargs["url"] = cur_url
                        fetch_kwargs["method"] = "GET"
                        if _ACTIVE_SCAN_HEADERS:
                            fetch_kwargs["headers"] = dict(_ACTIVE_SCAN_HEADERS)
                    resp = await route.fetch(**fetch_kwargs)
                    if resp.status in (301, 302, 303, 307, 308):
                        loc = (resp.headers.get("location") or "").strip()
                        if not loc:
                            await route.fulfill(response=resp)
                            return
                        next_url = urljoin(cur_url, loc)
                        hop_ok, hop_reason = _scope_ok(next_url)
                        if not hop_ok:
                            _BLOCKED.append({
                                "url": next_url, "type": rtype,
                                "reason": f"redirect: {hop_reason}",
                                "ts": time.time(),
                            })
                            await route.abort("blockedbyclient")
                            return
                        cur_url = next_url
                        continue
                    await route.fulfill(response=resp)
                    return
                await route.abort("blockedbyclient")
                return
            except PWError:
                return
        if req_headers is not None:
            try:
                await route.continue_(headers=req_headers)
                return
            except PWError:
                return
    try:
        await route.continue_()
    except PWError:
        pass  # request already gone (navigation cancelled, etc.)


_BLOCKED: list[dict[str, Any]] = []  # ring buffer; jobs snapshot+trim


async def _ws_route_handler(ws) -> None:
    """Playwright WebSocket route interception: enforce scope before connect.

    ``context.route`` does not intercept WebSocket handshakes; without
    ``context.route_web_socket``, page scripts can open ``ws://`` / ``wss://``
    connections to out-of-scope hosts.  When denied, ``ws.close`` is called
    WITHOUT ``ws.connect_to_server()`` so no outbound connection is opened.
    """
    url = ws.url
    ok, reason = _scope_ok(url)
    if not ok:
        _BLOCKED.append({
            "url": url,
            "type": "websocket",
            "reason": reason,
            "ts": time.time(),
        })
        try:
            res = ws.close(code=1008, reason="Blocked by scope gate")
            if inspect.isawaitable(res):
                await res
        except PWError:
            return
        return
    try:
        ws.connect_to_server()
    except PWError:
        pass


def _snapshot_blocked(since: float) -> list[dict[str, Any]]:
    out = [b for b in _BLOCKED if b["ts"] >= since]
    # trim to last 500 to bound memory
    if len(_BLOCKED) > 500:
        del _BLOCKED[: len(_BLOCKED) - 500]
    return out


# ---------------------------------------------------------------------------
# DOM extraction
# ---------------------------------------------------------------------------

_LINK_RE = re.compile(r'<a[^>]+href\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE)
_FORM_RE = re.compile(
    r'<form[^>]*\baction\s*=\s*["\']([^"\']*)["\'][^>]*>(.*?)</form>',
    re.IGNORECASE | re.DOTALL,
)
_INPUT_RE = re.compile(
    r'<input[^>]*\b(?:name|type|value)\s*=\s*["\']([^"\']*)["\']',
    re.IGNORECASE,
)
_ROUTE_RE = re.compile(
    r"(?:fetch|axios|\.open)\s*\(\s*[\"'`][^\"'`]*[\"'`]\s*,?\s*[\"'`](/[^\"'`\s]{1,200})[\"'`]",
    re.IGNORECASE,
)


def _challenge_detected(title: str, body: str, headers: dict[str, str]) -> bool:
    blob = (title + " " + body[:4000]).lower()
    if any(m in blob for m in _CHALLENGE_MARKERS):
        return True
    return any("cf-chl" in k.lower() or "challenge" in k.lower()
               for k in headers)


async def _extract_envelope(page, since: float) -> dict[str, Any]:
    url = page.url
    status = await _last_status(page)
    title = await page.title()
    html = await page.content()
    text = await page.inner_text("body") if await _has_body(page) else html
    links = sorted({urljoin(url, m) for m in _LINK_RE.findall(html)
                    if m and not m.startswith(("javascript:", "mailto:", "tel:"))})
    forms: list[dict[str, Any]] = []
    for action, inner in _FORM_RE.findall(html):
        inputs = _INPUT_RE.findall(inner)
        forms.append({"action": urljoin(url, action) or url,
                      "inputs": inputs[:20]})
    routes = sorted(set(_ROUTE_RE.findall(html)))[:100]
    blocked = _snapshot_blocked(since)
    challenge = _challenge_detected(title, html, {})
    return {
        "url": url,
        "status": status,
        "title": title[:200],
        "text": text[:8000],
        "links": links[:200],
        "forms": forms[:30],
        "js_routes": routes,
        "blocked_requests": blocked,
        "challenge_detected": challenge,
        "html_bytes": len(html),
    }


async def _last_status(page) -> int | None:
    try:
        resp = await page.evaluate(
            "() => (performance && performance.getEntriesByType "
            "&& performance.getEntriesByType('navigation')[0] || {}).responseStatus"
        )
        return int(resp) if resp is not None else None
    except Exception:
        return None


async def _has_body(page) -> bool:
    try:
        return await page.query_selector("body") is not None
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Sidecar server
# ---------------------------------------------------------------------------

class Sidecar:
    def __init__(self) -> None:
        self.pw = None
        self.browser = None
        self.context = None
        self.jobs: dict[str, dict[str, Any]] = {}
        self._job_counter = 0

    async def start(self) -> None:
        if not _HAS_PW:
            raise RuntimeError("playwright not installed")
        self.pw = await async_playwright().start()
        # The framework is intentionally started as root (token-safety behind
        # file perms + tools that need it).  Chromium's setuid sandbox CANNOT
        # run as root -- without --no-sandbox the browser launch HANGS (it
        # doesn't error cleanly; it stalls bringing up the renderer process),
        # which is what froze the launch.  So when we're root we MUST pass
        # --no-sandbox.  When non-root (lab/dev), keep the sandbox for the
        # stronger process isolation.  --disable-dev-shm-usage avoids /dev/shm
        # exhaustion in containers/limited-shm hosts; --disable-gpu is a
        # headless no-op that skips a pointless GPU init.
        launch_args = ["--disable-dev-shm-usage", "--disable-gpu"]
        if os.geteuid() == 0:
            launch_args.append("--no-sandbox")
        self.browser = await self.pw.chromium.launch(
            headless=True, args=launch_args
        )
        ctx_kwargs: dict[str, Any] = {
            "user_agent": _UA,
            "service_workers": "block",
        }
        if _STORAGE_STATE and os.path.isfile(_STORAGE_STATE):
            ctx_kwargs["storage_state"] = _STORAGE_STATE
        self.context = await self.browser.new_context(**ctx_kwargs)
        # Context-level route catches all pages/frames in the context.
        await self.context.route("**/*", _route_handler)
        # WebSockets bypass context.route in Playwright; gate them explicitly.
        if not hasattr(self.context, "route_web_socket"):
            raise RuntimeError(
                "playwright >= 1.48 required for WebSocket scope gating "
                "(BrowserContext.route_web_socket unavailable)"
            )
        await self.context.route_web_socket(_WS_URL_RE, _ws_route_handler)

    async def stop(self) -> None:
        for j in self.jobs.values():
            j["cancel"] = True
        try:
            if self.context:
                await self.context.close()
            if self.browser:
                await self.browser.close()
            if self.pw:
                await self.pw.stop()
        except Exception:
            logging.getLogger(__name__).debug("swallowed exception in stop", exc_info=True)

    async def new_page(self):
        page = await self.context.new_page()
        page.set_default_navigation_timeout(_NAV_TIMEOUT_MS)
        return page

    # -- /fetch ------------------------------------------------------------
    async def fetch(self, url: str, wait_until: str = "networkidle",
                    timeout_ms: int = _NAV_TIMEOUT_MS) -> dict[str, Any]:
        since = time.time()
        scan_headers = _refresh_scan_headers()
        page = await self.new_page()
        try:
            try:
                await page.goto(url, wait_until=wait_until, timeout=timeout_ms)
            except PWError as e:
                # goto errors (neterr, timeout) still yield a page with a
                # partial/blank DOM; surface the error but extract what we have.
                env = await _extract_envelope(page, since)
                env["goto_error"] = str(e)
                env["status"] = env.get("status")
                env["scan_headers_applied"] = sorted(scan_headers)
                return env
            env = await _extract_envelope(page, since)
            env["scan_headers_applied"] = sorted(scan_headers)
            return env
        finally:
            await page.close()
      
# Argument of type "str" cannot be assigned to parameter "wait_until" of type "Literal['commit', 'domcontentloaded', 'load', 'networkidle'] | None" in function "goto"
#   Type "str" is not assignable to type "Literal['commit', 'domcontentloaded', 'load', 'networkidle'] | None"
#     "str" is not assignable to "None"
#     "str" is not assignable to type "Literal['commit']"
#     "str" is not assignable to type "Literal['domcontentloaded']"
#     "str" is not assignable to type "Literal['load']"
#     "str" is not assignable to type "Literal['networkidle']"
    # -- /crawl ------------------------------------------------------------
    async def crawl_start(self, url: str, max_pages: int = 25,
                          max_depth: int = 3, wall_cap: float = 120.0,
                          same_origin: bool = True) -> str:
        self._job_counter += 1
        jid = f"crawl-{self._job_counter}"
        rps = _scan_rps()
        self.jobs[jid] = {
            "url": url, "max_pages": max_pages, "max_depth": max_depth,
            "wall_cap": wall_cap, "same_origin": same_origin,
            "status": "running", "progress": 0,
            "visited": [], "results": [], "blocked": [],
            "started": time.time(), "cancel": False,
            "pace_s": (1.0 / rps) if rps else 0.0,
            "scan_headers": sorted(_refresh_scan_headers()),
        }
        asyncio.create_task(self._crawl(jid))
        return jid

    async def _crawl(self, jid: str) -> None:
        job = self.jobs[jid]
        root = job["url"]
        root_host = urlparse(root).netloc
        queue: list[tuple[str, int]] = [(root, 0)]
        seen = set()
        deadline = job["started"] + job["wall_cap"]
        try:
            while queue and not job["cancel"]:
                if time.time() > deadline:
                    job["status"] = "deadline"
                    break
                url, depth = queue.pop(0)
                if url in seen or len(seen) >= job["max_pages"]:
                    continue
                # gate each link before visiting (defense-in-depth; the
                # route handler would abort the navigation anyway).
                ok, reason = _scope_ok(url)
                if not ok:
                    job["blocked"].append({"url": url, "reason": reason})
                    continue
                seen.add(url)
                page = await self.new_page()
                try:
                    try:
                        await page.goto(url, wait_until="domcontentloaded",
                                        timeout=_NAV_TIMEOUT_MS)
                    except PWError as e:
                        env = await _extract_envelope(page, time.time())
                        env["goto_error"] = str(e)
                        job["results"].append(env)
                        continue
                    env = await _extract_envelope(page, time.time())
                    job["visited"].append(url)
                    job["results"].append(env)
                    job["progress"] = int(100 * len(seen) / job["max_pages"])
                    if depth < job["max_depth"]:
                        for link in env["links"]:
                            ph = urlparse(link).netloc
                            if job["same_origin"] and ph != root_host:
                                continue
                            if link not in seen:
                                queue.append((link, depth + 1))
                finally:
                    await page.close()
                # Program-mandated pacing (armed scope max-requests-per-
                # second); no-op when the program is silent (serial crawl).
                if job["pace_s"]:
                    await asyncio.sleep(job["pace_s"])
            if job["status"] == "running":
                job["status"] = "done"
        except Exception as e:  # noqa: BLE001
            job["status"] = f"error: {type(e).__name__}: {e}"
        finally:
            job["progress"] = 100

    def crawl_status(self, jid: str) -> dict[str, Any]:
        j = self.jobs.get(jid)
        if not j:
            return {"ok": False, "error": "unknown job_id"}
        return {
            "ok": True,
            "status": j["status"],
            "progress": j["progress"],
            "visited": len(j["visited"]),
            "pages": len(j["results"]),
            "blocked_count": len(j["blocked"]),
            "scan_headers_applied": j.get("scan_headers", []),
            "pace_s": j.get("pace_s", 0.0),
            "results": j["results"] if j["status"] in ("done", "deadline") \
                or j["status"].startswith("error") else [],
            "blocked": j["blocked"],
            "elapsed_s": round(time.time() - j["started"], 2),
        }

    def crawl_stop(self, jid: str) -> dict[str, Any]:
        j = self.jobs.get(jid)
        if not j:
            return {"ok": False, "error": "unknown job_id"}
        j["cancel"] = True
        return {"ok": True, "status": "cancelling"}


# ---------------------------------------------------------------------------
# HTTP wire (asyncio.start_server, JSON line protocol)
# ---------------------------------------------------------------------------

_sidecar: Sidecar | None = None


def _json_resp(code: int, obj: Any) -> bytes:
    body = json.dumps(obj).encode()
    reason = _REASON_PHRASES.get(code, "Error")
    return (f"HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body


async def _read_headers(reader: asyncio.StreamReader) -> dict[str, str]:
    """Read HTTP headers under a timeout with a strict header count cap."""
    headers: dict[str, str] = {}
    for _ in range(_MAX_HEADERS):
        h = await asyncio.wait_for(reader.readline(), timeout=_HEADER_TIMEOUT_S)
        if h in (b"\r\n", b"\n", b""):
            return headers
        decoded = h.decode(errors="replace")
        if ":" in decoded:
            k, v = decoded.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    raise ValueError("too many headers")


async def _read_json(
    reader: asyncio.StreamReader,
    headers: dict[str, str],
    max_bytes: int = 1 << 20,
) -> dict[str, Any]:
    """Read exact Content-Length bytes under a timeout and decode JSON."""
    cl_raw = (headers.get("content-length") or "").strip()
    if not cl_raw:
        return {}
    if not cl_raw.isdigit():
        raise ValueError("invalid Content-Length")
    content_length = int(cl_raw)
    if content_length > max_bytes:
        raise OverflowError("request body too large")
    if content_length == 0:
        return {}
    body = await asyncio.wait_for(
        reader.readexactly(content_length), timeout=_HEADER_TIMEOUT_S
    )
    parsed = json.loads(body.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("JSON body must be an object")
    return parsed


async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        line = await asyncio.wait_for(reader.readline(), timeout=_HEADER_TIMEOUT_S)
        if not line:
            return
        parts = line.decode(errors="replace").split()
        if len(parts) < 2:
            writer.write(_json_resp(400, {"error": "bad request"}))
            await writer.drain()
            return
        method, path = parts[0], parts[1]
        try:
            headers = await _read_headers(reader)
        except ValueError as e:
            writer.write(_json_resp(400, {"error": str(e)}))
            await writer.drain()
            return
        # Reject DNS rebinding / cross-origin browser requests.
        if not _is_allowed_host_header(headers.get("host", "")):
            writer.write(_json_resp(403, {"error": "forbidden host"}))
            await writer.drain()
            return
        if "origin" in headers:
            writer.write(_json_resp(403, {"error": "cross-origin requests forbidden"}))
            await writer.drain()
            return
        if path != "/health" and not _token_ok(headers):
            writer.write(_json_resp(401, {"error": "unauthorized"}))
            await writer.drain()
            return
        if path == "/health":
            writer.write(_json_resp(200, {"ok": True,
                                          "browser": "chromium" if _sidecar else "down"}))
        elif path == "/fetch" and method == "POST":
            ctype = (headers.get("content-type") or "").split(";", 1)[0].strip().lower()
            if ctype != "application/json":
                writer.write(_json_resp(415, {"error": "Content-Type must be application/json"}))
                await writer.drain()
                return
            try:
                data = await _read_json(reader, headers)
            except OverflowError as e:
                writer.write(_json_resp(413, {"error": str(e)}))
                await writer.drain()
                return
            except (ValueError, asyncio.IncompleteReadError, json.JSONDecodeError) as e:
                writer.write(_json_resp(400, {"error": f"invalid JSON body: {e}"}))
                await writer.drain()
                return
            url = (data.get("url") or "").strip()
            if not url or not _is_http_url(url) or not _sidecar:
                err = ("missing url" if not url else
                       "only http:// and https:// URLs are allowed" if not _is_http_url(url) else
                       "sidecar not ready")
                writer.write(_json_resp(400, {"error": err}))
                await writer.drain()
                return
            try:
                env = await _sidecar.fetch(
                    url, wait_until=data.get("wait_until", "networkidle"),
                    timeout_ms=int(data.get("timeout_ms", _NAV_TIMEOUT_MS)),
                )
                writer.write(_json_resp(200, env))
            except Exception as e:  # noqa: BLE001
                writer.write(_json_resp(500, {"error": f"{type(e).__name__}: {e}"}))
        elif path == "/crawl/start" and method == "POST":
            ctype = (headers.get("content-type") or "").split(";", 1)[0].strip().lower()
            if ctype != "application/json":
                writer.write(_json_resp(415, {"error": "Content-Type must be application/json"}))
                await writer.drain()
                return
            try:
                data = await _read_json(reader, headers)
            except OverflowError as e:
                writer.write(_json_resp(413, {"error": str(e)}))
                await writer.drain()
                return
            except (ValueError, asyncio.IncompleteReadError, json.JSONDecodeError) as e:
                writer.write(_json_resp(400, {"error": f"invalid JSON body: {e}"}))
                await writer.drain()
                return
            url = (data.get("url") or "").strip()
            if not url or not _is_http_url(url) or not _sidecar:
                err = ("missing url" if not url else
                       "only http:// and https:// URLs are allowed" if not _is_http_url(url) else
                       "sidecar not ready")
                writer.write(_json_resp(400, {"error": err}))
                await writer.drain()
                return
            jid = await _sidecar.crawl_start(
                url, max_pages=int(data.get("max_pages", 25)),
                max_depth=int(data.get("max_depth", 3)),
                wall_cap=float(data.get("wall_cap", 120.0)),
                same_origin=bool(data.get("same_origin", True)),
            )
            writer.write(_json_resp(200, {"job_id": jid}))
        elif path.startswith("/crawl/status") and method == "GET":
            from urllib.parse import parse_qs
            qs = parse_qs(urlparse(path).query)
            jid = (qs.get("id", [""])[0])
            writer.write(_json_resp(200, _sidecar.crawl_status(jid) if _sidecar
                                    else {"ok": False, "error": "sidecar not ready"}))
        elif path.startswith("/crawl/stop") and method == "POST":
            from urllib.parse import parse_qs
            qs = parse_qs(urlparse(path).query)
            jid = (qs.get("id", [""])[0])
            writer.write(_json_resp(200, _sidecar.crawl_stop(jid) if _sidecar
                                    else {"ok": False, "error": "sidecar not ready"}))
        else:
            writer.write(_json_resp(404, {"error": "not found"}))
        await writer.drain()
    except Exception as e:  # noqa: BLE001
        try:
            writer.write(_json_resp(500, {"error": f"{type(e).__name__}: {e}"}))
            await writer.drain()
        except Exception:
            logging.getLogger(__name__).debug("swallowed exception in _handle", exc_info=True)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            logging.getLogger(__name__).debug("swallowed exception in _handle", exc_info=True)


async def main() -> None:
    global _sidecar
    if not _HAS_PW:
        print("playwright not installed; sidecar cannot start", flush=True)
        return
    _init_auth_token()
    _sidecar = Sidecar()
    await _sidecar.start()
    try:
        server = await asyncio.start_server(_handle, _HOST, _PORT)
        print(f"[+] playwright sidecar on http://{_HOST}:{_PORT}", flush=True)
        async with server:
            await server.serve_forever()
    finally:
        await _sidecar.stop()


def run() -> None:
    """Entry point for bootstrap to launch the sidecar as a subprocess."""
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    run()
