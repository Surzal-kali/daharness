"""ffuf web fuzzer — background launch + poll pattern.

Long fuzzing runs are launched detached via :mod:`utils.background_job` so
the secretary turn is not held open.  ``run_ffuf`` returns a ``job_id``
immediately; ``ffuf_status`` polls until ``status: "done"``.
``-noninteractive`` and ``-ic`` are auto-injected as defensive defaults.
"""

from __future__ import annotations

import json as _json
import logging
import os
import re
import subprocess
import uuid
from typing import Any

from urllib.parse import urlsplit

from constants import framework_tool, resolve_workspace_root
from utils.background_job import launch_job, poll_job, register_verdict_parser, terminate_job
from utils.cli_options import FlagSpec, ParsedOptions, parse_allowed_flags
from utils.wordlists import resolve_default_wordlist, resolve_wordlist

logger = logging.getLogger(__name__)


_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

# Real ffuf table rows print the path BEFORE the bracket block:
#   admin                   [Status: 301, Size: 0, Words: 1, Lines: 1]
# (verified against ffuf 1.1.0 on Debian Trixie; the "[Status: ...]: /path"
# format ffuf does not emit would silently never match).
_FFUF_ROW_RE = re.compile(
    r"^(?P<path>\S+)\s+\[Status:\s*(?P<status>\d+),\s*"
    r"Size:\s*(?P<size>\d+),\s*"
    r"Words:\s*(?P<words>\d+),\s*Lines:\s*(?P<lines>\d+)"
    r"(?:,\s*Duration:\s*(?P<duration>[\d.]+s))?\]"
)

# -noninteractive first appears in ffuf 2.0.0; Debian Trixie ships 1.1.0
# where the flag is fatal ("flag provided but not defined", exit 2).
_FFUF_NONINTERACTIVE_MIN = (2, 0)
_noninteractive_supported: bool | None = None


def _ffuf_supports_noninteractive() -> bool:
    """Check (once) whether the installed ffuf knows -noninteractive."""
    global _noninteractive_supported
    if _noninteractive_supported is None:
        supported = False  # conservative default: don't inject
        try:
            out = subprocess.run(
                ["ffuf", "-V"], capture_output=True, text=True, timeout=10
            ).stdout
            m = re.search(r"v?(\d+)\.(\d+)", out)
            if m:
                ver = (int(m.group(1)), int(m.group(2)))
                supported = ver >= _FFUF_NONINTERACTIVE_MIN
        except Exception:
            logger.debug("swallowed exception in _ffuf_supports_noninteractive", exc_info=True)
            supported = False
        _noninteractive_supported = supported
    return _noninteractive_supported


def _inject_noninteractive(extra: list[str], seen_flags: frozenset[str] = frozenset()) -> list[str]:
    """Append ``-noninteractive`` when the installed ffuf supports it.

    The detached launcher already sets stdin=/dev/null, which keeps ffuf
    non-interactive on versions without the flag (e.g. Trixie's 1.1.0).
    """
    if "-noninteractive" in seen_flags or any(
        a.split("=", 1)[0] in ("-noninteractive", "--noninteractive") for a in extra
    ):
        return extra
    if _ffuf_supports_noninteractive():
        return extra + ["-noninteractive"]
    return extra


def _inject_scan_config(extra: list[str], url: str,
                        scope_handle: str | None,
                        scope_platform: str | None,
                        parsed: ParsedOptions | None = None,
                        ) -> tuple[list[str], dict[str, Any] | None]:
    """Auto-inject mandatory testing requirements from the program manifest.

    When ``scope_handle`` / ``scope_platform`` point to an Intigriti program
    whose RoE mandates a custom User-Agent, request header, or req/sec cap,
    those are injected as ``-H`` and ``-rate`` flags — unless the caller
    already set the same header name or ``-rate`` flag in ``options``
    (caller wins).  Uses the parsed flag structure (never raw substring
    matching) so headers like ``X-Rate-Limit: 1`` cannot suppress ``-rate``.

    Returns the (possibly extended) arg list and the resolved scan config
    (or None) so the caller can surface it in the job envelope.
    """
    if not scope_handle or not scope_platform:
        return extra, None
    try:
        from auxiliaries.program_scope import get_scan_config
        cfg = get_scan_config(scope_handle, scope_platform)
    except Exception:
        logger.debug("swallowed exception in _inject_scan_config", exc_info=True)
        return extra, None
    if not cfg:
        return extra, cfg

    if parsed is not None:
        has_rate = parsed.has("-rate")
        existing_headers = {
            h.split(":", 1)[0].strip().lower()
            for h in parsed.get_all("-H")
            if ":" in h
        }
    else:
        has_rate = any(a.split("=", 1)[0] in ("-rate", "--rate") for a in extra)
        existing_headers = set()
        for idx, tok in enumerate(extra):
            base = tok.split("=", 1)[0]
            if base in ("-H", "--H"):
                hval = tok.split("=", 1)[1] if "=" in tok else (
                    extra[idx + 1] if idx + 1 < len(extra) else ""
                )
                if ":" in hval:
                    existing_headers.add(hval.split(":", 1)[0].strip().lower())

    injected = list(extra)

    # Inject headers if any are mandated (rate-only configs have no headers).
    for hname, hval in (cfg.get("headers") or {}).items():
        if hname.strip().lower() in existing_headers:
            continue
        injected += ["-H", f"{hname}: {hval}"]

    # Inject rate independently of headers so rate-only programs are enforced.
    rate = cfg.get("max_requests_per_second")
    if rate and not has_rate:
        injected += ["-rate", str(rate)]

    return injected, cfg


def _inject_ignore_comments(extra: list[str], seen_flags: frozenset[str] = frozenset()) -> list[str]:
    """Append ``-ic`` unless the caller already set it.

    141 of 6 042 SecLists wordlists contain ``#``-prefixed comment lines
    (DirBuster headers, license text, etc.); without ``-ic`` ffuf fuzzes
    them as literal paths, wasting requests and generating noise.  No
    SecLists Web-Content wordlist uses ``#`` as a legitimate path prefix,
    so this is safe for the URL/FUZZ use case.
    """
    if "-ic" in seen_flags or any(
        a.split("=", 1)[0] in ("-ic", "--ic") for a in extra
    ):
        return extra
    return extra + ["-ic"]


# --- strict option allowlist (CWE-20 / scope-inversion fix) ------------------
#
# Closed allowlist verified against ``ffuf -h`` (Go ``flag`` syntax: both
# ``-flag`` and ``--flag`` and ``-flag=value`` are normalized before lookup).
# Anything outside this map is rejected fail-closed.
_STATUS_CODES_RE = re.compile(r"^(?:all|\d{3}(?:-\d{3})?(?:,\d{3}(?:-\d{3})?)*)$")
_FILTER_CODES_RE = re.compile(r"^(?:none|all|\d{3}(?:-\d{3})?(?:,\d{3}(?:-\d{3})?)*)$")
_NUM_RANGES_RE = re.compile(r"^\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*$")
_TIME_RANGES_RE = re.compile(r"^[<>]?\d+(?:-\d+)?(?:,[<>]?\d+(?:-\d+)?)*$")
_DELAY_RE = re.compile(r"^\d+(?:\.\d+)?(?:-\d+(?:\.\d+)?)?$")
_EXT_RE = re.compile(r"^\.?[A-Za-z0-9_-]+(?:,\.?[A-Za-z0-9_-]+)*$")
_ENC_RE = re.compile(r"^[A-Za-z0-9_]+:[A-Za-z0-9_ ]+(?:,[A-Za-z0-9_]+:[A-Za-z0-9_ ]+)*$")
_KEYWORD_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
_SCRAPERS_RE = re.compile(r"^[A-Za-z0-9_-]+(?:,[A-Za-z0-9_-]+)*$")
_METHOD_RE = re.compile(r"^[A-Za-z]{3,16}$")
_SNI_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")

_FFUF_ALLOWED_FLAGS: dict[str, FlagSpec] = {
    # HTTP request shaping
    "-http2": FlagSpec(kind="bool"),
    "-ignore-body": FlagSpec(kind="bool"),
    "-raw": FlagSpec(kind="bool"),
    "-recursion": FlagSpec(kind="bool"),
    "-recursion-depth": FlagSpec(kind="int", min_value=0, max_value=10),
    "-recursion-strategy": FlagSpec(kind="enum", choices=frozenset({"default", "greedy"})),
    "-X": FlagSpec(kind="regex", pattern=_METHOD_RE),
    "-H": FlagSpec(kind="header", repeatable=True),
    "-b": FlagSpec(kind="str", allow_leading_dash=True),
    "-d": FlagSpec(kind="str", allow_leading_dash=True, allow_newlines=True),
    "-sni": FlagSpec(kind="regex", pattern=_SNI_RE),
    "-timeout": FlagSpec(kind="int", min_value=1, max_value=300),
    # General / calibration / pacing
    "-ac": FlagSpec(kind="bool"),
    "-ach": FlagSpec(kind="bool"),
    "-acc": FlagSpec(kind="str", repeatable=True, allow_leading_dash=True),
    "-ack": FlagSpec(kind="regex", pattern=_KEYWORD_RE),
    "-acs": FlagSpec(kind="str", repeatable=True, allow_leading_dash=True),
    "-c": FlagSpec(kind="bool"),
    "-json": FlagSpec(kind="bool"),
    "-maxtime": FlagSpec(kind="int", min_value=0, max_value=86400),
    "-maxtime-job": FlagSpec(kind="int", min_value=0, max_value=86400),
    "-noninteractive": FlagSpec(kind="bool"),
    "-or": FlagSpec(kind="bool"),
    "-p": FlagSpec(kind="regex", pattern=_DELAY_RE),
    "-rate": FlagSpec(kind="int", min_value=0, max_value=10000),
    "-s": FlagSpec(kind="bool"),
    "-sa": FlagSpec(kind="bool"),
    "-scrapers": FlagSpec(kind="regex", pattern=_SCRAPERS_RE),
    "-se": FlagSpec(kind="bool"),
    "-sf": FlagSpec(kind="bool"),
    "-t": FlagSpec(kind="int", min_value=1, max_value=500),
    "-v": FlagSpec(kind="bool"),
    # Matchers
    "-mc": FlagSpec(kind="regex", pattern=_STATUS_CODES_RE),
    "-ml": FlagSpec(kind="regex", pattern=_NUM_RANGES_RE),
    "-mmode": FlagSpec(kind="enum", choices=frozenset({"and", "or"})),
    "-mr": FlagSpec(kind="str", allow_leading_dash=True),
    "-ms": FlagSpec(kind="regex", pattern=_NUM_RANGES_RE),
    "-mt": FlagSpec(kind="regex", pattern=_TIME_RANGES_RE),
    "-mw": FlagSpec(kind="regex", pattern=_NUM_RANGES_RE),
    # Filters
    "-fc": FlagSpec(kind="regex", pattern=_FILTER_CODES_RE),
    "-fl": FlagSpec(kind="regex", pattern=_NUM_RANGES_RE),
    "-fmode": FlagSpec(kind="enum", choices=frozenset({"and", "or"})),
    "-fr": FlagSpec(kind="str", allow_leading_dash=True),
    "-fs": FlagSpec(kind="regex", pattern=_NUM_RANGES_RE),
    "-ft": FlagSpec(kind="regex", pattern=_TIME_RANGES_RE),
    "-fw": FlagSpec(kind="regex", pattern=_NUM_RANGES_RE),
    # Input shaping
    "-D": FlagSpec(kind="bool"),
    "-ic": FlagSpec(kind="bool"),
    "-e": FlagSpec(kind="regex", pattern=_EXT_RE),
    "-enc": FlagSpec(kind="regex", pattern=_ENC_RE),
    "-mode": FlagSpec(kind="enum", choices=frozenset({"clusterbomb", "pitchfork", "sniper"})),
}

_FFUF_REJECTED_REASONS: dict[str, str] = {
    "-r": "follow-redirects hops inside ffuf bypass the scope gate (even as -r=true)",
    "-follow-redirects": "follow-redirects hops inside ffuf bypass the scope gate",
    "-u": "target URL is managed via the 'url' parameter (scope-gated)",
    "-request": "raw request files bypass target scope gating",
    "-request-proto": "raw request mode bypasses target scope gating",
    "-preflight": "raw preflight request files bypass target scope gating",
    "-preflight-anyhost": "allows preflight vars to change scheme/host/port (scope bypass)",
    "-preflight-var": "preflight request scripts are disabled",
    "-preflight-var-auto": "preflight request scripts are disabled",
    "-preflight-mode": "preflight request scripts are disabled",
    "-preflight-error": "preflight request scripts are disabled",
    "-postflight": "raw postflight request files bypass target scope gating",
    "-postflight-var": "postflight request scripts are disabled",
    "-postflight-var-auto": "postflight request scripts are disabled",
    "-input-cmd": "arbitrary command execution is forbidden",
    "-input-shell": "arbitrary command execution is forbidden",
    "-input-num": "only used with forbidden -input-cmd",
    "-x": "arbitrary proxy redirection bypasses scope gating",
    "-replay-proxy": "arbitrary proxy redirection bypasses scope gating",
    "-config": "config files can override url, follow-redirects, input-cmd, and output paths",
    "-w": "pass the wordlist via the 'wordlist' parameter so resolve_wordlist() validates it",
    "-cc": "arbitrary client certificate file read is forbidden",
    "-ck": "arbitrary client key file read is forbidden",
    "-scraperfile": "custom scraper files are forbidden",
    "-o": "output file path is managed internally by the wrapper",
    "-of": "output format is managed internally by the wrapper (json)",
    "-od": "arbitrary output directory write is forbidden",
    "-audit-log": "arbitrary audit log file write is forbidden",
    "-debug-log": "arbitrary debug log file write is forbidden",
    "-V": "version flag is not a scan option",
    "-search": "history lookup is not a scan option",
}


def _validate_ffuf_url(url: str) -> str:
    """Validate ``url`` shape before scope gating or launching ffuf."""
    if not isinstance(url, str):
        raise ValueError(f"url must be a string, got {type(url).__name__}")
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("url is required (e.g. http://target/FUZZ)")
    if "\x00" in cleaned or "\r" in cleaned or "\n" in cleaned:
        raise ValueError("url must not contain control characters")
    if cleaned.startswith("-"):
        raise ValueError(f"url must not start with '-': {cleaned!r}")
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(
            f"url scheme must be http or https, got {parsed.scheme!r}"
        )
    if not parsed.hostname:
        raise ValueError(f"url must include a valid host: {cleaned!r}")
    return cleaned


def _validate_ffuf_options(options: str) -> ParsedOptions:
    """Parse and strictly validate ffuf ``options`` against the closed allowlist."""
    return parse_allowed_flags(
        options,
        _FFUF_ALLOWED_FLAGS,
        style="go",
        rejected_reasons=_FFUF_REJECTED_REASONS,
        tool_name="ffuf",
    )


def _check_host_headers_scope(parsed: ParsedOptions) -> None:
    """Scope-gate static ``Host:`` headers (skipping vhost fuzz templates with FUZZ)."""
    from utils.scope_gate import ScopeGateError, check_scan

    for header in parsed.get_all("-H"):
        hname, _, hval = header.partition(":")
        if hname.strip().lower() != "host":
            continue
        host_val = hval.strip()
        if not host_val or "FUZZ" in host_val:
            continue
        ok, reason = check_scan(host_val)
        if not ok:
            raise ScopeGateError(f"scope gate (Host header): {reason}")


def _path_from_record(rec: dict[str, Any]) -> str:
    """Extract the fuzzed value from a ffuf result record.

    JSON records carry it in ``input`` — a dict like ``{"FUZZ": "admin"}``.
    ffuf 2.x adds an internal ``FFUFHASH`` key (e.g. ``"7b0bd1"``) that
    sorts before ``FUZZ``, so we must prefer ``FUZZ`` over ``next(iter())``.
    Falls back to URL when no keyword is found.
    """
    raw = rec.get("input")
    if isinstance(raw, dict) and raw:
        # Prefer FUZZ keyword; exclude ffuf-internal keys like FFUFHASH.
        for k in ("FUZZ", *raw):
            if k != "FFUFHASH":
                return str(raw[k])
        return str(next(iter(raw.values())))
    if isinstance(raw, list) and raw:
        return "/".join(str(p) for p in raw)
    return str(rec.get("url", ""))


# Bound on parsed findings returned by the ffuf verdict parsers. ffuf result
# cardinality is unbounded: against a catch-all target (an app that 302s
# every path to a login page, so every wordlist word "hits") a recursive
# directory-list-2.3-medium run produced 151k findings — a 29 MB poll reply
# that the Brain wire guard (MAX_MESSAGE_SIZE, 10 MiB, listeners/thebrain.py)
# rejected on the socket read. The cap keeps the serialized verdict far under
# the wire limit; the full result set always remains in the per-job -o JSON
# output file (surfaced in meta.output_file), so nothing is lost.
_MAX_FINDINGS = int(os.getenv("FFUF_MAX_FINDINGS", "10000"))


def _interest_rank(f: dict[str, Any]) -> int:
    """Interest ordering: 200s first, then 3xx redirects, then 403s, 500s."""
    code = f.get("status") or 0
    if code == 200:
        return 0
    elif 300 <= code < 400:
        return 1
    elif code == 403:
        return 2
    elif code == 500:
        return 3
    return 4


def _cap_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Bound the findings list so the poll verdict stays wire-safe.

    When truncating, keep the most interesting findings first
    (``_interest_rank``; ``sorted`` is stable, so original ffuf order is
    preserved within a rank) and report the true total via
    ``findings_total`` / ``findings_truncated`` so the caller knows the
    list was cut and where the rest lives.
    """
    total = len(findings)
    if total <= _MAX_FINDINGS:
        return {
            "findings": findings,
            "findings_count": total,
            "findings_total": total,
            "findings_truncated": False,
        }
    return {
        "findings": sorted(findings, key=_interest_rank)[:_MAX_FINDINGS],
        "findings_count": _MAX_FINDINGS,
        "findings_total": total,
        "findings_truncated": True,
    }


def _parse_ffuf_output_file(out_path: str) -> dict[str, Any] | None:
    """Parse ffuf's ``-of json -o <file>`` output (one JSON object per file).

    Real file shape (ffuf 1.1.0, captured live): ``{"commandline": ...,
    "time": ..., "results": [{"input": {...}, "status": ..., "length":
    ..., ...}]}`` — results at a top-level ``"results"`` key.
    """
    try:
        with open(out_path, encoding="utf-8", errors="replace") as fh:
            data = _json.load(fh)
    except (OSError, ValueError):
        return None
    results = data.get("results")
    if not isinstance(results, list):
        return None
    findings = []
    for rec in results:
        if not isinstance(rec, dict):
            continue
        findings.append(
            {
                "path": _path_from_record(rec),
                "status": rec.get("status"),
                "size": rec.get("length"),
                "words": rec.get("words"),
                "lines": rec.get("lines"),
                "redirect": rec.get("redirectlocation"),
                "url": rec.get("url"),
                "duration": rec.get("duration"),
            }
        )
    capped = _cap_findings(findings)
    capped["meta"] = {"source": "json", "output_file": out_path}
    return capped


def _parse_ffuf_verdict(log_text: str) -> dict[str, Any]:
    """Best-effort summary from ffuf's stdout (human table mode).

    Strips the ANSI ``\x1b[2K`` prefixes ffuf writes into redirected
    output, then parses path-first result rows.  Also accepts NDJSON
    records on stdout (some ffuf builds/modes emit those).  The
    ``-of json -o <file>`` output is parsed separately by
    ``_parse_ffuf_output_file`` and preferred by ``run_ffuf``'s verdict.
    """
    findings: list[dict[str, Any]] = []
    seen = set()
    meta: dict[str, Any] = {}

    for raw_line in log_text.splitlines():
        s = _ANSI_RE.sub("", raw_line).strip()
        if s.startswith("::"):
            kv = s.lstrip(":").strip()
            if ":" in kv:
                key, _, val = kv.partition(":")
                meta[key.strip()] = val.strip()
            continue

        if s.startswith("{"):
            try:
                rec = _json.loads(s)
            except _json.JSONDecodeError:
                rec = None
            if isinstance(rec, dict) and ("status" in rec or "url" in rec):
                path = _path_from_record(rec)
                key = (rec.get("status"), str(path))
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    {
                        "path": path,
                        "status": rec.get("status"),
                        "size": rec.get("length"),
                        "words": rec.get("words"),
                        "lines": rec.get("lines"),
                        "duration": rec.get("duration"),
                    }
                )
                continue

        m = _FFUF_ROW_RE.search(s)
        if m:
            status = int(m.group("status"))
            path = m.group("path")
            key = (status, path)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                {
                    "path": path,
                    "status": status,
                    "size": int(m.group("size")),
                    "words": int(m.group("words")),
                    "lines": int(m.group("lines")),
                    "duration": m.group("duration"),
                }
            )

    capped = _cap_findings(findings)
    capped["meta"] = meta
    return capped


register_verdict_parser("ffuf", _parse_ffuf_verdict)


@framework_tool(
    "Launch and start a new ffuf web fuzzing run against a target URL: "
    "discovers hidden directories, files, vhosts, or parameters by "
    "brute-forcing a wordlist against the FUZZ keyword. Non-blocking and "
    "detached — starts the run in the background and returns immediately "
    "with a job ID for later retrieval. When scope_handle+scope_platform "
    "are given for an Intigriti program, mandatory testing requirements "
    "(custom User-Agent, X-Intigriti-Username header, req/sec cap) are "
    "auto-injected from the program manifest — you never need to pass them "
    "manually and can't accidentally fire raw traffic that violates the RoE. "
    "Options are validated against a closed allowlist: redirect-following "
    "('-r'/'--follow-redirects'), target/request overrides ('-u', '-request', "
    "'-preflight*', '-postflight*'), proxies ('-x', '-replay-proxy'), config/"
    "file flags ('-config', '-w', '-o', '-od', '-cc', '-ck', '-audit-log', "
    "'-debug-log'), and command execution ('-input-cmd', '-input-shell') are "
    "rejected fail-closed. Static Host headers are also scope-gated.",
    next_hints=["ffuf_status"],
    untrusted_target=True,
)
def run_ffuf(url: str, wordlist: str = "", options: str = "",
             scope_handle: str | None = None,
             scope_platform: str | None = None) -> dict[str, Any]:
    """Launch ffuf against ``url`` and return immediately.

    The URL must contain the ``FUZZ`` keyword where wordlist entries are
    substituted (e.g. ``http://10.10.10.50/FUZZ``).  Machine-readable JSON
    output is always captured to a per-job file; ``ffuf_status`` prefers
    that file's findings over the human-table parse.

    If ``wordlist`` is empty/unset, a short pre-existing SecLists default
    (``SecLists/Discovery/Web-Content/common.txt`` — the canonical quick
    ffuf list, overridable via ``DEFAULT_FFUF_WORDLIST``) is used as a
    "just in case" fallback so a forgotten argument runs a quick sane pass
    instead of failing with "could not read wordlist".  Call
    ``list_wordlists`` first for a targeted run.

    Args:
        url: Target URL containing the ``FUZZ`` keyword, e.g.
            ``http://10.10.10.50/FUZZ``.
        wordlist: Path to the wordlist file (passed to ``-w``).  Empty
            string falls back to the framework default wordlist.
        options: Additional ffuf command-line options as a single string
            (e.g. ``"-mc 200,301,401 -t 80 -recursion -recursion-depth 2"``).
            Validated against a closed allowlist (Go flag syntax normalized,
            including ``-flag=value``). ``-noninteractive`` (if supported) and
            ``-ic`` are auto-injected unless already present. Redirect, proxy,
            config, target-override, file-write, and ``-input-cmd`` flags are
            rejected with ``ValueError``; ``-recursion`` is allowed.
        scope_handle: Program handle for auto-injection of mandatory testing
            requirements (Intigriti RoE: custom UA, request header, req/sec
            cap). Pair with ``scope_platform``. When set, the program
            manifest is consulted and ``-H`` / ``-rate`` flags are injected
            automatically — caller-provided headers/rate always win.
        scope_platform: Platform key (``"intigriti"``, ``"h1"``, etc.)
            paired with ``scope_handle``. Only ``"intigriti"`` has
            structured testing requirements; other platforms are a no-op.
    """
    # Fail-fast input validation BEFORE scope gating or fleet peek so
    # malformed/subversive payloads are always rejected immediately.
    url = _validate_ffuf_url(url)
    parsed_opts = _validate_ffuf_options(options)

    # Scope gate (operator-armed from the Tool REPL; no-op in lab mode).
    from utils.scope_gate import check_scan, ScopeGateError
    _sc_ok, _sc_reason = check_scan(url)
    if not _sc_ok:
        raise ScopeGateError(f"scope gate: {_sc_reason}")
    _check_host_headers_scope(parsed_opts)

    # Fleet duplicate check BEFORE the wordlist preflight (2026-11-26 CI
    # lesson): a duplicate answer is a no-launch decision that must win
    # over a missing-wordlist error — one identical unit already fuzzing
    # means "poll its job_id", regardless of whether THIS lane could have
    # resolved a wordlist (CI runners and deb lanes without the Kali
    # metapackage often can't). Read-only peek; never conjures fleet.db.
    from utils.fleet_scheduler import get_scheduler

    live_dup = get_scheduler().peek_unit("ffuf", url)
    if live_dup is not None:
        return {
            "status": "duplicate",
            "job_id": live_dup["job_id"],
            "unit_key": live_dup["unit_key"],
            "started_by": live_dup["agent_id"],
            "started": live_dup["started"],
            "message": live_dup["message"],
        }

    wordlist = (wordlist or "").strip()
    default_used = False
    if not wordlist:
        default_wl = resolve_default_wordlist("ffuf")
        if not default_wl:
            return {
                "job_id": None,
                "tool": "ffuf",
                "status": "error",
                "error": (
                    "No wordlist supplied and the framework default "
                    "(DEFAULT_FFUF_WORDLIST) is not present under "
                    "/usr/share/wordlists. Call list_wordlists to discover "
                    "an available wordlist, or pass an explicit wordlist path."
                ),
            }
        wordlist = default_wl
        default_used = True

    # An explicit (non-empty) wordlist must resolve to an existing file —
    # fail fast before the launch+poll cycle burns time on a path ffuf will
    # reject with "could not read wordlist".
    if not default_used:
        if "\x00" in wordlist or "\r" in wordlist or "\n" in wordlist or wordlist.startswith("-"):
            return {
                "job_id": None,
                "tool": "ffuf",
                "status": "error",
                "error": f"Invalid wordlist path: {wordlist!r}.",
            }
        resolved = resolve_wordlist(wordlist)
        if not resolved:
            return {
                "job_id": None,
                "tool": "ffuf",
                "status": "error",
                "error": (
                    f"Wordlist path does not exist: {wordlist!r}. "
                    "Call list_wordlists to discover an available wordlist."
                ),
            }
        wordlist = resolved


    # The -o json path lives under the harness jobs dir (§4: results never
    # default to /tmp) — ffuf only writes it on a clean exit, so the verdict
    # parser reads it at poll time. Falls back to BG_JOB_LOG_DIR if the
    # workspace is unreadable.
    try:
        out_dir = os.path.join(resolve_workspace_root(), "run", "jobs", "ffuf")
        os.makedirs(out_dir, exist_ok=True)
    except OSError:
        logger.debug("ffuf output dir fell back to BG_JOB_LOG_DIR",
                     exc_info=True)
        out_dir = os.getenv("BG_JOB_LOG_DIR", "/tmp")
    out_path = os.path.join(out_dir, f"ffuf_out_{uuid.uuid4().hex[:8]}.json")

    opt_list = list(parsed_opts.argv)
    opt_list = _inject_noninteractive(opt_list, parsed_opts.flags)
    opt_list = _inject_ignore_comments(opt_list, parsed_opts.flags)
    opt_list, scan_cfg = _inject_scan_config(
        opt_list, url, scope_handle, scope_platform, parsed=parsed_opts)

    # ``-u``, ``-w``, ``-of json``, and ``-o`` are wrapper-owned and rejected
    # from ``options``; ``-u``/``-w`` use ``=`` if ever needed (already
    # guaranteed non-dash-leading above), and ``-of json -o`` stay last.
    # ``-s`` (silent) strips the live progress bar so the job log is just
    # clean result lines — easier to read and lighter on the verdict parser.
    command = [
        "ffuf", "-s", "-u", url, "-w", wordlist,
        *opt_list, "-of", "json", "-o", out_path,
    ]

    def _verdict(log_text: str) -> dict[str, Any]:
        verdict = _parse_ffuf_verdict(log_text)
        file_verdict = _parse_ffuf_output_file(out_path)
        if file_verdict and file_verdict.get("findings_count"):
            for key in (
                "findings",
                "findings_count",
                "findings_total",
                "findings_truncated",
            ):
                verdict[key] = file_verdict[key]
            verdict["meta"]["output_file"] = out_path
        return verdict

    job = launch_job(
        command,
        tool_name="ffuf",
        timeout=float(os.getenv("FFUF_TIMEOUT", "1800")),
        target=url,
        verdict_parser=_verdict,
    )
    # launch_job(target=...) routes through the fleet scheduler; a
    # duplicate/refused decision envelope carries NO launched job — return
    # it verbatim instead of decorating launch-side metadata over it.
    if job.get("status") in ("duplicate", "refused"):
        return job
    # Surface which wordlist actually ran (and whether it was the fallback
    # default) so the secretary model knows to swap in a targeted list.
    job["wordlist"] = wordlist
    job["default_wordlist_used"] = default_used
    if scan_cfg:
        job["scan_config_applied"] = scan_cfg
    return job


def _ffuf_status_digest(result: dict[str, Any]) -> dict[str, Any]:
    """Digest adapter for ``ffuf_status`` — hit summary + status distribution.

    The full ffuf output (hundreds/thousands of path rows) is stored in
    scratch; the model gets:
    - job status (running/done) + elapsed
    - hit count + status code distribution (200, 301, 403, 500, ...)
    - top hits by interest (200s first, then 3xx redirects, then 403s)
    - job_id (needed for re-polling)
    - run meta (URL, method, wordlist)

    The model rarely needs the raw fuzz log to decide the next action — the
    status distribution + interesting paths ARE the triage signal.  When it
    needs the full hit list (e.g. to feed specific paths to sqlmap or ZAP),
    it retrieves from scratch.

    Findings arrive pre-capped (``_cap_findings`` / ``FFUF_MAX_FINDINGS``)
    when a target matched everything; ``findings_total`` carries the true
    count and the truncation note points at the full ``-o`` output file.
    """
    parts: list = []

    status = result.get("status", "unknown")
    parts.append(f"status={status}")

    if result.get("elapsed") is not None:
        parts.append(f"elapsed={result['elapsed']}s")

    findings = result.get("findings", [])
    findings_count = result.get("findings_count", len(findings))
    findings_total = result.get("findings_total", findings_count)
    parts.append(f"hits={findings_total}")

    # Status code distribution — the primary triage signal.
    if findings:
        status_counts: dict[int, int] = {}
        for f in findings:
            code = f.get("status")
            if code is not None:
                status_counts[code] = status_counts.get(code, 0) + 1
        if status_counts:
            dist = ", ".join(
                f"{code}:{count}" for code, count
                in sorted(status_counts.items())
            )
            dist_label = "status_dist(kept)" if result.get("findings_truncated") else "status_dist"
            parts.append(f"{dist_label}={dist}")

        # Top hits: 200s first, then 3xx, then 403s — capped at 15.
        top = sorted(findings, key=_interest_rank)[:15]
        hit_lines = "\n  ".join(
            f"{f.get('status', '?')} {f.get('path', '?')} "
            f"(size={f.get('size', '?')}, words={f.get('words', '?')})"
            for f in top
        )
        parts.append(f"top_hits:\n  {hit_lines}")
        if findings_count > 15:
            parts.append(f"  ... +{findings_count - 15} more (retrieve full list from scratch)")
        if result.get("findings_truncated"):
            out_file = (result.get("meta") or {}).get("output_file", "?")
            parts.append(
                f"truncated: kept top {findings_count} of {findings_total} by "
                f"interest (FFUF_MAX_FINDINGS); full results in {out_file}"
            )

    job_id = result.get("job_id")
    if job_id:
        parts.append(f"job_id={job_id}")

    exit_code = result.get("exit_code")
    if exit_code is not None:
        parts.append(f"exit_code={exit_code}")

    timed_out = result.get("timed_out")
    if timed_out:
        parts.append("timed_out=True")

    # Run meta (compact — URL + method only).
    meta = result.get("meta", {})
    if meta.get("URL"):
        parts.append(f"url={meta['URL'][:120]}")
    if meta.get("Method"):
        parts.append(f"method={meta['Method']}")

    summary = " | ".join(parts)

    row_hint = (
        "scratch_search scratch:<id> --filter '200' "
        "# pull specific status-code hits from the full output"
    )

    return {"summary": summary, "row_hint_format": row_hint}


@framework_tool(
    "Poll, check, or monitor the progress and results of an existing, "
    "already-launched ffuf fuzzing job: returns running/done, a parsed list "
    "of discovered paths with HTTP status / size / words / lines, run meta "
    "(URL, method, threads, wordlist), and recent log lines. The findings "
    "list is capped at FFUF_MAX_FINDINGS with the most interesting status "
    "codes kept; findings_total/findings_truncated report the true hit "
    "count and the full results stay in the run's JSON output file. "
    "Call once only when the user requests an update; never poll repeatedly until done.",
    next_hints=["ffuf_status", "report_finding"],
    result_digest=lambda r: _ffuf_status_digest(r),
    untrusted_target=True,
)
def ffuf_status(job_id: str) -> dict[str, Any]:
    """Poll the progress of a run launched by ``run_ffuf``.

    Reads the job's log file, checks whether the subprocess is still alive,
    and parses ffuf's output for discovered paths/responses.  Returns
    ``status: "running"`` while the run is in progress and ``status:
    "done"`` once the process has exited.  The parsed findings list is
    capped at ``FFUF_MAX_FINDINGS`` (default 10000) so the reply stays under
    the Brain's 10 MiB wire-frame limit; the complete result set always
    remains in the run's ``-o`` JSON output file (``meta.output_file``).

    Args:
        job_id: The ``job_id`` returned by ``run_ffuf``.
    """
    return poll_job(job_id, tool_name="ffuf")


@framework_tool(
    "Cancel, stop, and terminate an existing, already-launched ffuf "
    "fuzzing job by its job ID: sends SIGTERM (then SIGKILL if needed) "
    "to the background subprocess and frees the job. Use this when a run is "
    "taking too long, is no longer needed, or was launched by mistake.",
    next_hints=["ffuf_status"],
)
def ffuf_cancel(job_id: str) -> dict[str, Any]:
    """Terminate an ffuf run launched by ``run_ffuf``.

    Sends SIGTERM to the background subprocess (escalating to SIGKILL if it
    doesn't exit within a few seconds) and marks the job terminated.  The
    job's log file is preserved so any partial findings captured so far can
    still be read via ``ffuf_status(job_id)``.

    Args:
        job_id: The ``job_id`` returned by ``run_ffuf``.
    """
    terminated = terminate_job(job_id)
    return {
        "job_id": job_id,
        "tool": "ffuf",
        "cancelled": terminated,
        "message": (
            f"ffuf job {job_id} terminated"
            if terminated
            else f"no live ffuf job with id {job_id!r} (already finished or evicted)"),
        # Honesty (§4 P0): ffuf writes the -o json summary only on a clean
        # exit — a cancelled run's summary file may never exist. Partial
        # result lines survive in the job log (verbatim, no -o), readable
        # via ffuf_status; treat them as the ground truth after a cancel.
        "results_note": (
            "cancel semantics: the -o json summary is written only on a "
            "clean exit and may never exist for this run; the job log's "
            "partial result rows remain readable via ffuf_status"),
    }
