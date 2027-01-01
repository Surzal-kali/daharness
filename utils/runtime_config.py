"""Operator-managed runtime overrides for model and embedding endpoints.

Persisted as a ``0600`` JSON file under ``resolve_workspace_root()``:
``run/runtime_config.json`` (``RUNTIME_CONFIG_PATH`` env overrides).

Design rules:
- Env vars remain the bootstrap fallback; saving an override here lets the
  operator reconfigure ``EMBED_URL`` / ``EMBED_MODEL`` / ``EMBED_API_KEY`` and
  the driving-LLM endpoint from the UI without restarting the gateway.
- Empty string / ``None`` on update clears that override back to the env
  fallback.
- ``masked_view()`` NEVER returns raw API keys — only boolean ``*_set`` flags
  so secrets are strictly write-only over HTTP.
- All URLs are validated to ``http://`` or ``https://`` schemes only.
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
import threading
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

from constants import resolve_workspace_root

logger = logging.getLogger(__name__)

_ALLOWED_FIELDS = (
    "embed_url",
    "embed_model",
    "embed_api_key",
    "model_base_url",
    "model_name",
    "model_api_key",
    "system_prompt",
)

_URL_FIELDS = ("embed_url", "model_base_url")
_SECRET_FIELDS = ("embed_api_key", "model_api_key")

_cache_lock = threading.Lock()
_write_lock = threading.Lock()
_cache_path: Path | None = None
_cache_mtime_ns: int = -1
_cache_data: dict[str, str] = {}


def config_path() -> Path:
    """Resolve the runtime-config JSON path at call time."""
    env = os.getenv("RUNTIME_CONFIG_PATH", "").strip()
    if env:
        return Path(env)
    return resolve_workspace_root() / "run" / "runtime_config.json"


def validate_http_url(
    raw: str, *, field_name: str = "url", for_base_url: bool = False
) -> str:
    """Normalize and validate an HTTP(S) URL (rejects file://, gopher://, etc.).

    When ``for_base_url=True``, also rejects userinfo, query strings, and
    fragments so suffix concatenation (``f"{base}/chat/completions"``) cannot
    be corrupted or smuggle credentials.
    """
    clean = (raw or "").strip().rstrip("/")
    if not clean:
        return ""
    parsed = urlparse(clean)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(
            f"Invalid {field_name}: must be an http:// or https:// URL with a host."
        )
    if for_base_url:
        if parsed.username is not None or parsed.password is not None:
            raise ValueError(
                f"Invalid {field_name}: userinfo (user:pass@) is not allowed."
            )
        if parsed.query or parsed.fragment:
            raise ValueError(
                f"Invalid {field_name}: query strings and fragments are not allowed."
            )
    return clean


def load_overrides() -> dict[str, str]:
    """Return mtime-cached runtime config overrides (best-effort, never raises)."""
    global _cache_path, _cache_mtime_ns, _cache_data
    path = config_path()
    try:
        st = path.stat()
    except OSError:
        with _cache_lock:
            _cache_path = path
            _cache_mtime_ns = -1
            _cache_data = {}
        return {}

    with _cache_lock:
        if _cache_path == path and _cache_mtime_ns == st.st_mtime_ns:
            return dict(_cache_data)

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        logger.debug("failed reading runtime_config.json at %s", path, exc_info=True)
        return {}

    cleaned: dict[str, str] = {}
    if isinstance(raw, dict):
        for key in _ALLOWED_FIELDS:
            val = raw.get(key)
            if isinstance(val, str) and val.strip():
                cleaned[key] = val.strip()

    with _cache_lock:
        _cache_path = path
        _cache_mtime_ns = st.st_mtime_ns
        _cache_data = cleaned
    return dict(cleaned)


def get_override(key: str) -> str:
    """Read one override value, or ``""`` when unset."""
    return load_overrides().get(key, "")


def _read_overrides_strict(path: Path) -> dict[str, str]:
    """Read overrides from disk; raises ``ValueError`` if an existing file is corrupt."""
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(
            f"Refusing to update corrupt runtime config at {path}: {exc}"
        ) from exc
    if not isinstance(raw, dict):
        raise ValueError(
            f"Refusing to update runtime config at {path}: expected JSON object"
        )
    cleaned: dict[str, str] = {}
    for key in _ALLOWED_FIELDS:
        val = raw.get(key)
        if isinstance(val, str) and val.strip():
            cleaned[key] = val.strip()
    return cleaned


def _redact_url_for_view(raw: str) -> str:
    """Strip any userinfo/query/fragment from URLs returned in HTTP views."""
    if not raw:
        return ""
    parsed = urlparse(raw)
    if parsed.username is None and parsed.password is None and not parsed.query and not parsed.fragment:
        return raw
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parsed.port}" if parsed.port is not None else host
    return urlunparse((parsed.scheme, netloc, parsed.path, "", "", ""))


def update_overrides(patch: dict[str, Any]) -> tuple[dict[str, str], bool]:
    """Atomically apply ``patch`` to runtime overrides.

    Returns ``(new_overrides, embed_changed)`` so callers can tell the operator
    to re-index when ``embed_url`` or ``embed_model`` changed.
    """
    global _cache_path, _cache_mtime_ns, _cache_data
    with _write_lock:
        path = config_path()
        current = _read_overrides_strict(path)
        before_embed = (current.get("embed_url", ""), current.get("embed_model", ""))

        for key, value in patch.items():
            if key not in _ALLOWED_FIELDS:
                raise ValueError(f"Unsupported runtime config field: {key!r}")
            if value is None:
                current.pop(key, None)
                continue
            if not isinstance(value, str):
                raise ValueError(f"Runtime config field {key!r} must be a string or null")
            clean = value.strip()
            if not clean:
                current.pop(key, None)
                continue
            if key in _URL_FIELDS:
                clean = validate_http_url(
                    clean, field_name=key, for_base_url=True
                )
            current[key] = clean

        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                os.fchmod(fh.fileno(), 0o600)
                json.dump(current, fh, indent=2, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, path)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

        try:
            mtime_ns = path.stat().st_mtime_ns
        except OSError:
            mtime_ns = -1

        with _cache_lock:
            _cache_path = path
            _cache_mtime_ns = mtime_ns
            _cache_data = dict(current)

        after_embed = (current.get("embed_url", ""), current.get("embed_model", ""))
        return dict(current), before_embed != after_embed


def masked_view() -> dict[str, Any]:
    """Safe HTTP view of current runtime settings + env fallback presence."""
    data = load_overrides()
    embed_url_env = os.getenv("EMBED_URL", "").strip()
    embed_model_env = os.getenv("EMBED_MODEL", "").strip()
    embed_key_env = bool(os.getenv("EMBED_API_KEY", "").strip())
    embed_url = _redact_url_for_view(data.get("embed_url", ""))
    model_base_url = _redact_url_for_view(data.get("model_base_url", ""))

    return {
        "embed_url": embed_url,
        "embed_model": data.get("embed_model", ""),
        "embed_api_key_set": "embed_api_key" in data,
        "embed_url_effective": embed_url or _redact_url_for_view(embed_url_env) or "http://localhost:11434/api/embed",
        "embed_model_effective": data.get("embed_model") or embed_model_env or "nomic-embed-text",
        "embed_api_key_effective": ("embed_api_key" in data) or embed_key_env,
        "embed_from_override": any(k in data for k in ("embed_url", "embed_model", "embed_api_key")),
        "model_base_url": model_base_url,
        "model_name": data.get("model_name", ""),
        "model_api_key_set": "model_api_key" in data,
        "system_prompt": data.get("system_prompt", ""),
        "env_defaults": {
            "embed_url": _redact_url_for_view(embed_url_env),
            "embed_model": embed_model_env,
            "embed_api_key_set": embed_key_env,
        },
    }


def _url_origin(url: str) -> tuple[str, str]:
    parsed = urlparse(url)
    return parsed.scheme.lower(), parsed.netloc.lower()


def resolve_model_connection(
    *,
    base_url: str | None = None,
    model: str | None = None,
    api_key: str | None = None,
) -> tuple[str, str, str]:
    """Resolve ``(base_url, model, api_key)`` with request > override precedence.

    Never forward the stored operator ``model_api_key`` to a caller-supplied
    ``base_url`` whose origin differs from the stored ``model_base_url``.
    """
    data = load_overrides()
    stored_url_raw = data.get("model_base_url", "")
    stored_url = (
        validate_http_url(stored_url_raw, field_name="model_base_url", for_base_url=True)
        if stored_url_raw
        else ""
    )
    req_url_raw = (base_url or "").strip()
    if req_url_raw:
        resolved_url = validate_http_url(req_url_raw, field_name="base_url", for_base_url=True)
    else:
        resolved_url = stored_url
    resolved_model = (model or "").strip() or data.get("model_name", "")
    explicit_key = (api_key or "").strip()
    if explicit_key:
        resolved_key = explicit_key
    elif (
        resolved_url
        and stored_url
        and _url_origin(resolved_url) == _url_origin(stored_url)
    ):
        resolved_key = data.get("model_api_key", "")
    else:
        resolved_key = ""
    return resolved_url, resolved_model, resolved_key
