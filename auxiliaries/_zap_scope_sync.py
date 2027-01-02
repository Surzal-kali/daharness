"""ZAP protect-mode scope mirror: context sync + drift guard.

Carved guts of ``auxiliaries/zap.py`` (2026-10-30): ``sync_protect_scope``
and its drift guard — the layer-2 architectural control that mirrors the
operator-armed scope into a ZAP context and flips the daemon to
mode=protect.  Client-injected: every function here takes the live
``ZAPClient`` as an argument; the facade (``auxiliaries/zap.py``) injects
its ``_zap()`` singleton, and this module holds no facade imports at
runtime.  The armed manifest is read, never written.  Plain guts only —
no ``@framework_tool`` members, no argparse, so discovery never mints
it; ``auxiliaries/zap.py`` keeps the decorated ``zap_sync_scope`` tool."""
from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover - annotations only, never imported at runtime
    from auxiliaries.zap import ZAPClient


# ---- protect-mode scope sync (2026-09-19) -----------------------------------
# ZAP has no API-level redirect off; mode=protect + a context mirroring the
# operator-armed scope is the architectural control: ZAP itself refuses every
# out-of-scope request (redirect hops, spider crawls, scan traffic, proxied
# manual browsing). The armed manifest is read here — never written.

def sync_protect_scope(zap: ZAPClient) -> dict[str, Any]:
    """Mirror the armed scope into a ZAP context and set mode=protect.

    Reads ``scope/.armed_packet_scope.json`` + the cached manifest (the
    operator-armed scope is the single source of truth; this function NEVER
    writes scope state). Allowlist IPs, blessed hostnames, and web-surface
    manifest assets become context includes; out-of-scope assets become
    excludes. CIDR assets are skipped (not URL-regex expressible — bless
    individual IPs with ``scope add-ip`` instead). Sets ``mode=protect``
    last, so ZAP enforces the boundary itself.
    """
    import re

    from utils.scope_gate import _load_manifest, _load_state

    state = _load_state()
    if state is None:
        return {
            "status": "Failed",
            "error": (
                "no scope armed (lab mode) — nothing to protect; arm with "
                "'scope on <handle>' (or add-ips) and re-run"
            ),
        }
    handle = state.get("handle", "") or "scope"
    platform = state.get("platform", "h1")
    manifest = _load_manifest(state.get("handle", ""), platform)
    if manifest is None:
        from auxiliaries.program_scope import _load_cache

        manifest = _load_cache(state.get("handle", ""), platform)

    context_name = f"framework-armed-{handle}"

    includes: list[str] = []
    excludes: list[str] = []
    skipped: list[dict[str, str]] = []

    import ipaddress
    from urllib.parse import urlparse

    def _is_ip_literal(value: str) -> bool:
        bare = value[1:-1] if value.startswith("[") and value.endswith("]") else value
        try:
            ipaddress.ip_address(bare)
            return True
        except ValueError:
            return False

    def _host_patterns(host: str) -> list[str]:
        cleaned = host.strip().rstrip(".").lower()
        if not cleaned:
            return []
        if _is_ip_literal(cleaned):
            bare = cleaned[1:-1] if cleaned.startswith("[") and cleaned.endswith("]") else cleaned
            host_rx = rf"\[{re.escape(bare)}\]" if ":" in bare else re.escape(bare)
            return [rf"(?i)https?://{host_rx}(:\d+)?([/?#].*)?"]
        h = re.escape(cleaned)
        # Allow zero or more valid DNS labels so multi-level subdomains
        # (a.b.example.com) match both includes and OOS excludes, while
        # rejecting '/', '@', and other authority-confusion characters.
        return [rf"(?i)https?://([a-z0-9-]+\.)*{h}\.?(:\d+)?([/?#].*)?"]

    def _url_pattern(ident: str) -> str:
        raw = ident.rstrip("/")
        if "://" not in raw:
            return rf"(?i)^{re.escape(raw)}([/?#].*)?$"
        parsed = urlparse(raw)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").rstrip(".").lower()
        if not host:
            return rf"(?i)^{re.escape(raw)}([/?#].*)?$"
        host_rx = rf"\[{re.escape(host)}\]" if ":" in host else re.escape(host)
        if parsed.port is not None:
            port_rx = f":{parsed.port}"
        else:
            default_port = 443 if scheme == "https" else 80 if scheme == "http" else None
            port_rx = f"(:{default_port})?" if default_port else ""
        path_rx = re.escape(parsed.path.rstrip("/"))
        query_rx = re.escape(f"?{parsed.query}") if parsed.query else ""
        return rf"(?i)^{re.escape(scheme)}://{host_rx}\.?{port_rx}{path_rx}{query_rx}([/?#].*)?$"

    def _asset_patterns(
        asset: dict[str, Any], out: list[str], skip: list[dict[str, str]]
    ) -> None:
        atype = str(asset.get("asset_type", "")).upper()
        ident = str(asset.get("asset_identifier", "")).strip()
        if not ident:
            return
        if atype == "DOMAIN":
            out.extend(_host_patterns(ident))
        elif atype == "WILDCARD":
            base = ident[2:] if ident.startswith("*.") else ident
            out.extend(_host_patterns(base))
        elif atype in ("IP", "IP_ADDRESS"):
            out.extend(_host_patterns(ident))
        elif atype == "URL":
            out.append(_url_pattern(ident))
        elif atype in ("ANDROID", "IOS", "BLOCKCHAIN"):
            skip.append({"asset": ident, "reason": f"{atype}: not a web surface"})
        elif atype == "CIDR":
            skip.append(
                {
                    "asset": ident,
                    "reason": "CIDR not URL-regex expressible — bless "
                    "individual IPs via 'scope add-ip'",
                }
            )
        else:
            skip.append({"asset": ident, "reason": f"unmapped asset_type {atype}"})

    for ip, host in (state.get("allowlist") or {}).items():
        if ip:
            includes.extend(_host_patterns(ip))
        if host:
            includes.extend(_host_patterns(host))
    # Blessed hostnames (tier 1b, 'scope add-host'): operator-asserted
    # hostname->blessed-IP mappings.  ZAP's sender connects to the Host
    # header's host, so protect mode must accept the same NAMES the L1 gate
    # accepts — without these, a gate-blessed vhost still hits
    # "mode_violation" (mirror lagging the gate, observed live 2026-09-20).
    for hostname in (state.get("blessed_hosts") or {}):
        if hostname:
            includes.extend(_host_patterns(hostname))
    for asset in manifest.get("out_of_scope_assets") or []:
        _asset_patterns(asset, excludes, skipped)
    for asset in manifest.get("in_scope") or []:
        _asset_patterns(asset, includes, skipped)

    includes = list(dict.fromkeys(includes))
    excludes = list(dict.fromkeys(excludes))
    try:
        zap.context_new(context_name)
    except Exception as e:  # noqa: BLE001 - tolerate already_exists; refuse real failures
        if not zap._context_exists(context_name):
            return {
                "status": "Failed",
                "error": f"context setup failed: {type(e).__name__}: {e}",
            }
    # Replace the full include/exclude regex sets atomically so removed
    # allowlist IPs, blessed hosts, or manifest assets never remain in the
    # ZAP context after a re-sync.
    zap.context_set_regexs(context_name, includes, excludes)
    zap.set_mode("protect")

    return {
        "status": "Success",
        "mode": zap.get_mode(),
        "context": context_name,
        "include_count": len(includes),
        "exclude_count": len(excludes),
        "skipped": skipped[:20],
        "handle": handle,
        "note": (
            "ZAP now refuses out-of-scope requests itself (mode=protect): "
            "redirect hops, spider crawls, scan traffic, and proxied manual "
            "browsing to non-scope hosts. Manual recon beyond scope happens "
            "OUTSIDE ZAP by design."
        ),
    }


def _split_raw_request_headers(raw_request: str) -> list[str]:
    """Return only the request line + header lines (stop at first blank line)."""
    lines: list[str] = []
    for ln in (raw_request or "").lstrip().splitlines():
        if not ln.strip():
            break
        lines.append(ln)
    return lines


def _split_authority(raw_host: str) -> tuple[str | None, int | None]:
    """Split a Host/authority value into (bare_host, optional_port)."""
    host = (raw_host or "").strip()
    if not host:
        return None, None
    if host.startswith("[") and "]" in host:
        end = host.index("]")
        bare = host[1:end].rstrip(".").lower()
        rest = host[end + 1:]
        port = None
        if rest.startswith(":") and rest[1:].isdigit():
            port = int(rest[1:])
        return bare or None, port
    if host.count(":") == 1:
        name, port_s = host.rsplit(":", 1)
        bare = name.rstrip(".").lower() or None
        port = int(port_s) if port_s.isdigit() else None
        return bare, port
    return host.rstrip(".").lower() or None, None


def _format_authority(host: str, port: int | None) -> str:
    base = f"[{host}]" if ":" in host else host
    return f"{base}:{port}" if port is not None else base


def raw_request_gate_targets(raw_request: str, *, default_scheme: str = "https") -> list[str]:
    """Extract every target URL that must pass the scope gate for a raw request.

    Parses ONLY the header block (never the HTTP body after the blank line).
    If the request line carries an absolute-form URI (``GET http://host/path``),
    it takes priority and includes the full path so path-scoped OOS rules run.
    When a ``Host:`` header disagrees with an absolute-form URI, BOTH targets
    are returned so callers fail closed if either is out of scope.
    """
    from urllib.parse import urlparse

    header_lines = _split_raw_request_headers(raw_request)
    if not header_lines:
        return []

    first = header_lines[0].split()
    req_target = first[1] if len(first) >= 2 else ""
    req_path = req_target if req_target.startswith("/") else "/"

    uri_target = ""
    uri_host = None
    if "://" in req_target:
        parsed = urlparse(req_target)
        if parsed.hostname:
            uri_host = parsed.hostname.rstrip(".").lower()
            scheme = parsed.scheme.lower() or default_scheme
            req_path = parsed.path or "/"
            if parsed.query:
                req_path = f"{req_path}?{parsed.query}"
            uri_target = f"{scheme}://{_format_authority(uri_host, parsed.port)}{req_path}"

    hdr_host = None
    hdr_port = None
    for ln in header_lines[1:]:
        if ln.lower().startswith("host:"):
            hdr_host, hdr_port = _split_authority(ln.split(":", 1)[1])
            break

    targets: list[str] = []
    if uri_target:
        targets.append(uri_target)
    if hdr_host and (not uri_host or hdr_host != uri_host):
        targets.append(f"{default_scheme}://{_format_authority(hdr_host, hdr_port)}{req_path}")
    return targets


def _host_from_raw_request(raw_request: str) -> str | None:
    """Extract the primary target host from a raw HTTP request header block.

    Never scans the HTTP body.  Prioritizes an absolute-form request target
    authority over the ``Host:`` header when present.
    """
    from urllib.parse import urlparse

    targets = raw_request_gate_targets(raw_request)
    if not targets:
        return None
    return urlparse(targets[0]).hostname


def _scope_fingerprint(state_p: Any) -> dict[str, Any] | None:
    """Return a fingerprint covering both the armed state file and its manifest."""
    import json as _json
    from pathlib import Path

    p = Path(state_p)
    try:
        st = p.stat()
    except OSError:
        return None
    fp: dict[str, Any] = {
        "armed_mtime_ns": st.st_mtime_ns,
        "armed_size": st.st_size,
        "manifest_mtime_ns": None,
        "manifest_size": None,
        "manifest_path": None,
    }
    try:
        state = _json.loads(p.read_text(encoding="utf-8"))
        handle = (state.get("handle") or "").strip()
        platform = (state.get("platform") or "h1").strip().lower()
        if handle:
            candidates = [p.parent / f"{platform}_{handle}.json"]
            try:
                from auxiliaries.program_scope import _scope_cache_path

                candidates.append(Path(_scope_cache_path(handle, platform)))
            except Exception:  # noqa: BLE001 - optional manifest cache lookup
                import logging
                logging.getLogger(__name__).debug(
                    "swallowed exception in _scope_fingerprint cache lookup", exc_info=True
                )
            for cand in candidates:
                try:
                    mst = cand.stat()
                    fp["manifest_path"] = str(cand)
                    fp["manifest_mtime_ns"] = mst.st_mtime_ns
                    fp["manifest_size"] = mst.st_size
                    break
                except OSError:
                    continue
    except Exception:  # noqa: BLE001 - unreadable state still tracked via armed stat
        import logging
        logging.getLogger(__name__).debug(
            "swallowed exception in _scope_fingerprint state read", exc_info=True
        )
    return fp


def _write_sidecar_atomic(sidecar: Any, payload: dict[str, Any]) -> None:
    """Write the drift-guard sidecar atomically with 0o600 permissions."""
    import json as _json
    import os
    import tempfile
    from pathlib import Path

    target = Path(sidecar)
    # tempfile.mkstemp creates the file with 0o600 on POSIX.
    fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=".zap_protect_sync.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(_json.dumps(payload))
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def drift_guard(zap: ZAPClient) -> dict[str, Any] | None:
    """Detect armed-scope drift and auto-repair the ZAP mirror.

    Compares the armed state file and active manifest fingerprints against
    the last-synced sidecar (``.zap_protect_sync.json`` next to the state
    file). Called at the top of every traffic-bearing ZAP client method
    (open_url, spider, active_scan, ajax_spider, send_raw) so a scope change
    the operator made without a re-sync is picked up BEFORE the next request
    fires:

    - scope CHANGED -> sync_protect_scope() re-mirrors the context and keeps
      mode=protect (layer-1 gate already reads live state at entry; this
      closes the layer-2 mirror-drift window: internal redirect hops and
      spider/scan crawling that the per-call locks cannot see).
    - scope DISARMED -> mode=standard restored and sidecar cleared (lab
      mode is the operator's chosen state; ZAP must not keep a stale
      boundary).
    - fresh mirror -> None, no side effects.

    Repair failures are reported but never block the tool call: the
    tool-entry gate (check_scan) remains authoritative for the requested
    target; the drift only ever affects ZAP-internal hops.
    """
    import json as _json
    from pathlib import Path

    from utils.scope_gate import _state_path

    state_p = Path(_state_path())
    sidecar = state_p.parent / ".zap_protect_sync.json"
    current_fp = _scope_fingerprint(state_p)

    last_fp: dict[str, Any] | None = None
    if sidecar.is_file():
        try:
            raw_last = _json.loads(sidecar.read_text(encoding="utf-8"))
            if isinstance(raw_last, dict):
                last_fp = raw_last
        except Exception:  # noqa: BLE001 - unreadable sidecar = treat as stale
            last_fp = None

    if current_fp is None:
        if last_fp is None:
            return None  # never synced, nothing to restore
        try:
            zap.set_mode("standard")
            sidecar.unlink()
            return {"drift": "scope disarmed — ZAP mode restored to standard"}
        except Exception as e:  # noqa: BLE001
            return {"drift": f"scope disarmed, but ZAP restore failed: {e}"}

    if last_fp == current_fp:
        return None  # mirror is fresh
    try:
        result = sync_protect_scope(zap)
        if result.get("status") == "Success":
            _write_sidecar_atomic(sidecar, current_fp)
            return {
                "drift": "re-synced",
                "mode": result.get("mode"),
                "context": result.get("context"),
            }
        return {"drift": f"re-sync failed: {result.get('error')}"}
    except Exception as e:  # noqa: BLE001 - never block the tool call on the guard
        return {"drift": f"re-sync failed: {type(e).__name__}: {e}"}