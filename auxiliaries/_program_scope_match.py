"""Scope-asset matching (pure) for program scope.

Carved guts of ``auxiliaries/program_scope.py`` (2026-10-30): the
WILDCARD/DOMAIN/URL/CIDR/IP/app-id/blockchain matcher and the
specific-over-broad two-pass finder. Pure functions — no imports beyond
stdlib, no state; both the facade tool and the scope gate consume it."""
from __future__ import annotations

import ipaddress
import posixpath
import re
from typing import Any
from urllib.parse import unquote, urlparse

# --- scope matching ---------------------------------------------------------

def _host_of(target: str) -> str:
    """Extract a bare lowercase hostname (no trailing dot) from a URL/host string."""
    t = target.strip()
    if "://" in t:
        h = urlparse(t).hostname
        return (h or "").rstrip(".").lower()
    if t.startswith("[") and "]" in t:
        return t[1:t.index("]")].rstrip(".").lower()
    if t.count(":") > 1:
        # Bare IPv6 literal (possibly with /path).
        return t.split("/", 1)[0].lower()
    # strip any :port or /path
    return t.split("/", 1)[0].split(":", 1)[0].rstrip(".").lower()


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s.strip())
        return True
    except ValueError:
        return False


def _norm_url_path(path: str) -> str:
    """Decode, collapse repeated slashes, resolve dot-segments, drop trailing '/'."""
    decoded = unquote(path or "/")
    collapsed = re.sub(r"/+", "/", decoded)
    if not collapsed.startswith("/"):
        collapsed = "/" + collapsed
    normed = posixpath.normpath(collapsed)
    # posixpath.normpath("//foo") preserves two leading slashes per POSIX.
    if normed.startswith("//"):
        normed = "/" + normed.lstrip("/")
    return normed.rstrip("/") or "/"


def _match_asset(target: str, asset: dict[str, Any]) -> bool:
    """Test whether ``target`` falls under one in-scope asset."""
    atype = (asset.get("asset_type") or "").upper()
    ident = (asset.get("asset_identifier") or "").strip()
    if not ident:
        return False
    t = target.strip()

    if atype == "WILDCARD":
        # *.crypto.com  ->  matches crypto.com and any subdomain
        root = ident[2:] if ident.startswith("*.") else ident
        root = root.rstrip(".").lower()
        host = _host_of(t)
        return bool(root) and (host == root or host.endswith("." + root))
    if atype == "DOMAIN":
        root = ident.rstrip(".").lower()
        host = _host_of(t)
        return bool(root) and (host == root or host.endswith("." + root))
    if atype == "URL":
        host = _host_of(t)
        ahost = _host_of(ident)
        if host != ahost:
            return False
        # if the asset has a path, a URL target under that path is in scope
        apath = _norm_url_path(
            urlparse(ident if "://" in ident else f"http://{ident}").path
        )
        tpath = _norm_url_path(
            urlparse(t if "://" in t else f"http://{t}").path
        )
        if apath == "/":
            return True
        return tpath == apath or tpath.startswith(apath + "/")
    if atype == "CIDR":
        try:
            net = ipaddress.ip_network(ident, strict=False)
            ip = ipaddress.ip_address(_host_of(t) if _is_ip(_host_of(t)) else t)
            return ip in net
        except ValueError:
            return False
    if atype in ("IP", "IP_ADDRESS"):
        try:
            target_ip = ipaddress.ip_address(t.strip())
        except ValueError:
            try:
                target_ip = ipaddress.ip_address(_host_of(t))
            except ValueError:
                return False
        try:
            return target_ip == ipaddress.ip_address(ident)
        except ValueError:
            return False
    if atype in ("ANDROID", "IOS"):
        return t.strip().lower() == ident.lower()
    if atype == "BLOCKCHAIN":
        tl = t.lower()
        il = ident.lower()
        if not tl:
            return False
        return tl == il or (len(tl) >= 6 and tl in il) or il in tl
    # OTHER / unknown: substring match as a last resort
    return bool(t) and ident.lower() in t.lower()


def _find_match(target: str, assets: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Find the best-matching asset for ``target``.

    Two passes so a specific asset (URL with a path, IP, CIDR, app id,
    blockchain token) wins over a broad WILDCARD/DOMAIN that would also
    match the same host — e.g. ``https://crypto.com/exchange/BTC`` should
    bind to the ``https://crypto.com/exchange`` URL asset (with its own
    max_severity / CIA requirements) rather than to ``*.crypto.com``.
    """
    specific = {"URL", "IP", "IP_ADDRESS", "CIDR", "ANDROID", "IOS", "BLOCKCHAIN"}
    host_types = {"DOMAIN", "WILDCARD"}
    for a in assets:
        if (a.get("asset_type") or "").upper() in specific and _match_asset(target, a):
            return a
    for a in assets:
        if (a.get("asset_type") or "").upper() in host_types and _match_asset(target, a):
            return a
    for a in assets:
        if _match_asset(target, a):
            return a
    return None
