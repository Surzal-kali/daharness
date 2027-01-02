"""Masscan fast port scanner — background launch + poll pattern.

masscan is an asynchronous (stateless) TCP/UDP port scanner that can sweep
entire /8 networks at millions of packets/sec.  Like nmap/ffuf it can run
long enough to hold a dispatch open past the Brain timeout, so it uses the
shared :mod:`utils.background_job` helper: ``run_masscan`` launches a detached
subprocess and returns a ``job_id`` immediately; ``masscan_status`` polls
until ``status: "done"``; ``masscan_cancel`` terminates early.

Design decisions baked into the wrapper (see the schema hand-off notes):

* **JSON-only output** — ``-oJ <job-file>`` is fixed and non-user-facing,
  consistent with how every other tool returns parseable structured output.
* **Truncated-JSON tolerance** — masscan streams JSON array records and only
  appends the closing ``]`` on a clean exit.  Any killed/interrupted job
  (framework timeout, the reaper, a gateway restart that kills children)
  leaves a truncated file.  The parser scans for balanced ``{ ... }``
  objects and tolerates a missing closing bracket and a trailing partial
  record; it never ``json.load``s blind.
* **Adapter pinning** — masscan's "first iface with a default gateway"
  auto-pick is exactly the silent-wrong-source-path behaviour that has
  burned callback routing before (LAN vs Tailscale vs a lab vnic).  The
  wrapper pins ``--adapter-ip`` explicitly: from ``$MASSCAN_ADAPTER_IP``
  if set, otherwise auto-detected via the default-route UDP-connect trick
  and logged so the chosen source is visible.  ``$MASSCAN_ADAPTER`` pins
  the interface name (``-e``); without it, ``$PACKET_CRAFT`` (the shared
  packet-tools default read by ``utils/packetcraft.py``) is honoured next,
  then masscan auto-picks.
* **Self-exclude by default** — the wrapper's own host IP is added to
  ``--exclude`` by default (overridable) so a broad CIDR sweep never scans
  the scanning box itself, matching the rule already used for nmap.
* **Rate safety** — ``rate=None`` means "do not pass ``--rate``" so masscan
  uses its binary default of 100 pps, which is safe on a shared lab vnic.
  ``$MASSCAN_MAX_RATE`` clamps any caller-supplied rate and warns.
* **Closed flag allowlist (CWE-20 fix)** — ``flags`` and ``options`` are
  validated against a closed allowlist via :mod:`utils.cli_options`. Target
  indirection (``-iL``/``--includefile``), config files (``-c``/``--conf``),
  file readers (``--readscan``/``--excludefile``), operational plumbing
  (``--resume*``, ``--shards``, ``--rotate*``, ``--echo``, ``--regress``,
  ``-sL``, ``--pfring``, ``--pcap-payloads``, ``--nmap-payloads``,
  ``--nmap``), and wrapper-owned flags (``-p``, ``--rate``, ``--exclude``,
  ``-o*``, ``--adapter*``, ``-e``) are rejected fail-closed with
  ``ValueError``. ``target``, ``ports``, ``rate``, ``adapter``, and
  ``exclude`` are validated directly.
"""

from __future__ import annotations

import ipaddress
import json as _json
import os
import re
import socket
import uuid
from typing import Any
from constants import framework_tool
from utils.background_job import launch_job, poll_job, terminate_job, register_verdict_parser
from utils.cli_options import FlagSpec, ParsedOptions, parse_allowed_flags


# --- strict input & option validation (CWE-20 / scope-inversion fix) ---------

_PORT_PART_RE = re.compile(r"^(?:[TU]:)?(\d{1,5})(?:-(\d{1,5}))?$", re.IGNORECASE)
_IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9.\[\]-]+(?::\d{1,5})?$")
_SRC_PORT_RE = re.compile(r"^(\d{1,5})(?:-(\d{1,5}))?$")
_METHOD_RE = re.compile(r"^[A-Za-z]{3,16}$")


def _validate_masscan_ip_spec(raw: str, label: str = "target") -> str:
    """Validate an IP, CIDR, hyphen-range, or comma/whitespace-merged list."""
    if not isinstance(raw, str):
        raise ValueError(f"{label} must be a string, got {type(raw).__name__}")
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError(f"{label} is required (IP, range, or CIDR)")
    if "\x00" in cleaned or "\r" in cleaned or "\n" in cleaned:
        raise ValueError(f"{label} must not contain control characters")
    specs = [s for s in re.split(r"[\s,]+", cleaned) if s]
    if not specs:
        raise ValueError(f"{label} is required (IP, range, or CIDR)")
    for spec in specs:
        if spec.startswith("-"):
            raise ValueError(f"{label} token must not start with '-': {spec!r}")
        if "/" in spec:
            try:
                ipaddress.ip_network(spec, strict=False)
            except ValueError as exc:
                raise ValueError(f"invalid CIDR in {label}: {spec!r}") from exc
            continue
        if "-" in spec:
            left, _, right = spec.rpartition("-")
            try:
                lo = ipaddress.ip_address(left)
            except ValueError as exc:
                raise ValueError(f"invalid range start in {label}: {spec!r}") from exc
            if right.isdigit() and lo.version == 4 and 0 <= int(right) <= 255:
                continue
            try:
                hi = ipaddress.ip_address(right)
            except ValueError as exc:
                raise ValueError(f"invalid range end in {label}: {spec!r}") from exc
            if lo.version != hi.version:
                raise ValueError(f"mixed IPv4/IPv6 range in {label}: {spec!r}")
            continue
        try:
            ipaddress.ip_address(spec)
        except ValueError as exc:
            raise ValueError(
                f"invalid IP/CIDR/range in {label}: {spec!r}"
            ) from exc
    return cleaned


def _validate_masscan_ports(ports: str) -> str:
    """Validate masscan ``-p`` port spec (e.g. ``80,443,20-25,U:161``)."""
    if not isinstance(ports, str):
        raise ValueError(f"ports must be a string, got {type(ports).__name__}")
    cleaned = ports.strip()
    if not cleaned:
        return "80"
    if "\x00" in cleaned or "\r" in cleaned or "\n" in cleaned or cleaned.startswith("-"):
        raise ValueError(f"invalid ports spec: {ports!r}")
    for part in cleaned.split(","):
        tok = part.strip()
        m = _PORT_PART_RE.fullmatch(tok)
        if not m:
            raise ValueError(f"invalid port spec token: {tok!r}")
        lo = int(m.group(1))
        hi = int(m.group(2)) if m.group(2) is not None else lo
        if lo > 65535 or hi > 65535 or lo > hi:
            raise ValueError(f"port range out of bounds (0-65535): {tok!r}")
    return cleaned


def _validate_ports_err(value: str) -> str | None:
    try:
        _validate_masscan_ports(value)
    except ValueError as exc:
        return str(exc)
    return None


def _validate_src_port_err(value: str) -> str | None:
    m = _SRC_PORT_RE.fullmatch(value)
    if not m:
        return f"invalid source port spec: {value!r}"
    lo = int(m.group(1))
    hi = int(m.group(2)) if m.group(2) is not None else lo
    if lo < 1 or hi > 65535 or lo > hi:
        return f"source port range out of bounds (1-65535): {value!r}"
    return None


def _validate_http_path_err(value: str) -> str | None:
    if not value.startswith("/"):
        return f"expected URL path starting with '/', got {value!r}"
    return None


_MASSCAN_ALLOWED_FLAGS: dict[str, FlagSpec] = {
    "--banners": FlagSpec(kind="bool"),
    "--open": FlagSpec(kind="bool"),
    "--open-only": FlagSpec(kind="bool"),
    "--ping": FlagSpec(kind="bool"),
    "--randomize-hosts": FlagSpec(kind="bool"),
    "-Pn": FlagSpec(kind="bool"),
    "-n": FlagSpec(kind="bool"),
    "-v": FlagSpec(kind="bool"),
    "--verbose": FlagSpec(kind="bool"),
    "-d": FlagSpec(kind="bool"),
    "--debug": FlagSpec(kind="bool"),
    "-sS": FlagSpec(kind="bool"),
    "--nocapture": FlagSpec(kind="str"),
    "--capture": FlagSpec(
        kind="enum", choices=frozenset({"cert", "html", "heartbleed", "ticketbleed"})
    ),
    "--exclude-ports": FlagSpec(kind="str", validator=_validate_ports_err),
    "--source-port": FlagSpec(kind="str", validator=_validate_src_port_err),
    "--ttl": FlagSpec(kind="int", min_value=1, max_value=255),
    "--retries": FlagSpec(kind="int", min_value=0, max_value=10),
    "--connection-timeout": FlagSpec(kind="int", min_value=1, max_value=300),
    "--seed": FlagSpec(kind="int", min_value=0, max_value=(1 << 63) - 1),
    "--hello-string": FlagSpec(kind="str"),
    "--http-method": FlagSpec(kind="regex", pattern=_METHOD_RE),
    "--http-url": FlagSpec(kind="str", validator=_validate_http_path_err),
    "--http-host": FlagSpec(kind="regex", pattern=_HOST_RE),
    "--http-version": FlagSpec(kind="enum", choices=frozenset({"1.0", "1.1"})),
    "--http-header": FlagSpec(kind="header", repeatable=True),
    "--http-field": FlagSpec(kind="header", repeatable=True),
}

_MASSCAN_REJECTED_REASONS: dict[str, str] = {
    "-iL": "target include files bypass scope gating",
    "--includefile": "target include files bypass scope gating",
    "--range": "pass targets via the 'target' parameter (scope-gated)",
    "--readscan": "arbitrary file read is forbidden",
    "-c": "config files bypass scope gating and flag validation",
    "--conf": "config files bypass scope gating and flag validation",
    "--excludefile": "pass excludes via the 'exclude' parameter",
    "-p": "use the 'ports' parameter on run_masscan",
    "--ports": "use the 'ports' parameter on run_masscan",
    "--rate": "use the 'rate' parameter on run_masscan",
    "--exclude": "use the 'exclude' parameter on run_masscan",
    "-e": "use the 'adapter' parameter on run_masscan",
    "--adapter": "use the 'adapter' parameter on run_masscan",
    "--adapter-ip": "adapter-ip is managed internally by the wrapper",
    "--output-format": "output is managed internally (-oJ)",
    "--output-filename": "output is managed internally (-oJ)",
    "-oJ": "output is managed internally (-oJ)",
    "-oX": "output is managed internally (-oJ)",
    "-oB": "output is managed internally (-oJ)",
    "-oG": "output is managed internally (-oJ)",
    "-oL": "output is managed internally (-oJ)",
}


def _validate_masscan_options(flags: str | None, options: str | None) -> ParsedOptions:
    """Validate merged ``flags`` + ``options`` against the closed allowlist."""
    combined = " ".join(s.strip() for s in (flags or "", options or "") if s and s.strip())
    return parse_allowed_flags(
        combined,
        _MASSCAN_ALLOWED_FLAGS,
        style="gnu",
        rejected_reasons=_MASSCAN_REJECTED_REASONS,
        tool_name="masscan",
    )


def _check_masscan_secondary_scope(parsed: ParsedOptions) -> None:
    """Scope-gate ``--http-host`` and static ``Host:`` HTTP probe headers."""
    from utils.scope_gate import ScopeGateError, check_scan

    for host in parsed.get_all("--http-host"):
        ok, reason = check_scan(host)
        if not ok:
            raise ScopeGateError(f"scope gate (--http-host): {reason}")
    for flag in ("--http-header", "--http-field"):
        for header in parsed.get_all(flag):
            hname, _, hval = header.partition(":")
            if hname.strip().lower() != "host":
                continue
            host_val = hval.strip()
            if not host_val:
                continue
            ok, reason = check_scan(host_val)
            if not ok:
                raise ScopeGateError(f"scope gate (Host header): {reason}")


# --- adapter / self-exclude detection ---------------------------------------

def _detect_local_ip() -> str | None:
    """Best-effort local IP via a UDP connect to the default route.

    Mirrors the trick used in :mod:`listeners.collaborator`.  Returns the
    source IP the kernel would use to reach the internet (i.e. the default-
    route interface), which is the right source for scanning an external
    bug-bounty target.  Returns ``None`` on failure.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def _get_iface_ip(iface: str) -> str | None:
    """Resolve the primary IPv4 address bound to a named interface.

    Uses ``ip -o -4 addr show <iface>`` and parses the first ``inet`` token.
    This matters because :func:`_detect_local_ip` returns the *default-route*
    source IP, which may belong to a different interface than the one the
    caller pinned via ``adapter=``.  Without this, masscan gets ``-e eth0``
    (correct interface) but ``--adapter-ip <default-route-IP>`` (wrong NIC's
    IP), and the stale ``--adapter-ip`` wins — exactly the silent-wrong-source
    bug the adapter pinning was meant to prevent.

    Returns ``None`` if the interface doesn't exist or has no IPv4 address.
    """
    import subprocess
    try:
        r = subprocess.run(
            ["ip", "-o", "-4", "addr", "show", iface],
            capture_output=True, text=True, timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0 or not r.stdout.strip():
        return None
    # Output format: "wlp0s20f3    inet 10.10.10.1/24 brd ..."
    parts = r.stdout.split()
    for i, p in enumerate(parts):
        if p == "inet" and i + 1 < len(parts):
            return parts[i + 1].split("/")[0]
    return None


def _resolve_adapter(adapter: str | None) -> str | None:
    """Resolve the masscan adapter/interface (``-e``) at call time.

    Precedence: ``adapter`` parameter > ``$MASSCAN_ADAPTER`` (masscan-
    specific) > ``$PACKET_CRAFT`` (shared packet-tools default, same var
    ``utils/packetcraft.py`` reads) > ``None`` (masscan auto-picks the
    first iface with a default gateway).  Read per-call so loaddotenv
    /.env edits apply without re-import.
    """
    return (
        adapter
        or os.getenv("MASSCAN_ADAPTER")
        or os.getenv("PACKET_CRAFT")
        or None
    )


def _default_self_exclude() -> str | None:
    """The IP/CIDR to ``--exclude`` by default (the scanner's own host)."""
    return os.getenv("MASSCAN_SELF_EXCLUDE") or _detect_local_ip()


# --- truncated-JSON-tolerant parser -----------------------------------------

def _scan_json_objects(text: str) -> list[dict[str, Any]]:
    """Extract complete ``{ ... }`` JSON objects from (possibly truncated) text.

    masscan's ``-oJ`` writes a JSON array: a leading ``[``, one object per
    host separated by ``,\\n``, and a closing ``]`` on clean exit.  On kill
    the file ends mid-object with no closing bracket.  This scanner walks
    the text with brace-depth tracking (respecting strings and escapes) and
    ``json.loads`` each balanced object, silently skipping a trailing
    incomplete record.  It therefore yields every host whose record was
    fully written, regardless of how the process ended.
    """
    objects: list[dict[str, Any]] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "{":
            depth = 0
            start = i
            in_str = False
            esc = False
            j = i
            while j < n:
                c = text[j]
                if in_str:
                    if esc:
                        esc = False
                    elif c == "\\":
                        esc = True
                    elif c == '"':
                        in_str = False
                else:
                    if c == '"':
                        in_str = True
                    elif c == "{":
                        depth += 1
                    elif c == "}":
                        depth -= 1
                        if depth == 0:
                            blob = text[start:j + 1]
                            try:
                                obj = _json.loads(blob)
                                if isinstance(obj, dict):
                                    objects.append(obj)
                            except _json.JSONDecodeError:
                                pass
                            i = j + 1
                            break
                j += 1
            else:
                # Ran off the end without closing -> truncated final record.
                break
        else:
            i += 1
    return objects


def _parse_masscan_json(out_path: str) -> dict[str, Any] | None:
    """Parse masscan's ``-oJ`` output file with truncation tolerance.

    Returns ``{"hosts": [...], "open_port_count": N, "hosts_with_open": N,
    "meta": {...}}`` or ``None`` if the file is missing/empty.  ``truncated``
    is True when the file lacks a closing ``]`` (i.e. the job was
    interrupted before clean exit).
    """
    try:
        with open(out_path, errors="replace") as fh:
            text = fh.read()
    except OSError:
        return None
    if not text.strip():
        return None

    truncated = not text.rstrip().endswith("]")
    records = _scan_json_objects(text)

    hosts: list[dict[str, Any]] = []
    open_port_count = 0
    for rec in records:
        ip = rec.get("ip")
        ts = rec.get("timestamp")
        ports = rec.get("ports") or []
        port_entries: list[dict[str, Any]] = []
        for p in ports:
            if not isinstance(p, dict):
                continue
            entry = {
                "port": p.get("port"),
                "proto": p.get("proto"),
                "state": p.get("status") or "open",
                "reason": p.get("reason"),
                "ttl": p.get("ttl"),
            }
            if p.get("banner"):
                entry["banner"] = p["banner"]
            port_entries.append(entry)
            if entry["state"] == "open":
                open_port_count += 1
        hosts.append({
            "ip": ip,
            "timestamp": ts,
            "ports": port_entries,
            "open_count": sum(1 for e in port_entries if e["state"] == "open"),
        })

    return {
        "hosts": hosts,
        "open_port_count": open_port_count,
        "hosts_with_open": sum(1 for h in hosts if h["open_count"]),
        "meta": {
            "source": "json",
            "truncated": truncated,
            "records": len(records),
            "output_file": out_path,
        },
    }


def _extract_oj_path(command: list[str] | None) -> str | None:
    """Return the path following ``-oJ`` in a persisted masscan argv list."""
    if not command:
        return None
    for i, tok in enumerate(command):
        if tok == "-oJ" and i + 1 < len(command):
            return command[i + 1]
        if tok.startswith("-oJ") and len(tok) > 3:
            return tok[3:]
    return None


def _parse_masscan_verdict(out_path: str):
    """Build a verdict_parser closure bound to the job's JSON output file.

    Prefers the polled job's own persisted ``command`` argv when ``job_store``
    supplies it, so concurrent or reconstructed jobs always read their own file.
    """
    def _parser(_log_text: str, command: list[str] | None = None) -> dict[str, Any]:
        target_path = _extract_oj_path(command) or out_path
        parsed = _parse_masscan_json(target_path)
        if parsed:
            return parsed
        return {
            "hosts": [],
            "open_port_count": 0,
            "hosts_with_open": 0,
            "meta": {"source": "json", "truncated": False, "note": "no output yet"},
        }
    return _parser


# Fallback parser for reconstructed jobs (closure is gone): recover the JSON
# output path from the persisted ``command`` argv passed by job_store.poll(),
# falling back to scanning log_text if command is unavailable.
def _masscan_fallback_verdict(
    log_text: str,
    command: list[str] | None = None,
) -> dict[str, Any]:
    out_path = _extract_oj_path(command)
    if out_path:
        parsed = _parse_masscan_json(out_path)
        if parsed:
            return parsed
    import re as _re
    m = _re.search(r"-oJ\s+(\S+\.json)", log_text)
    if m:
        parsed = _parse_masscan_json(m.group(1))
        if parsed:
            return parsed
    return {
        "hosts": [],
        "open_port_count": 0,
        "hosts_with_open": 0,
        "meta": {"source": "json", "truncated": False, "note": "output file not found after reconstruction"},
    }


register_verdict_parser("masscan", _masscan_fallback_verdict)


# --- tool surface -----------------------------------------------------------

@framework_tool(
    "Launch a fast Masscan asynchronous port scan against a target IP, "
    "range, or CIDR (e.g. 10.0.0.0/24, 192.168.0.1-50, or a comma-merged "
    "list). Discovers open TCP/UDP ports at high speed. Non-blocking and "
    "detached — starts the scan in the background and returns immediately "
    "with a job ID. Confirm the launch with one status poll, then hand off to "
    "the user; poll again only when the user requests an update. "
    "JSON output is captured to a per-job file and parsed into a structured "
    "list of open ports per host; results survive interruption (truncated "
    "JSON is tolerated). Default rate is masscan's safe 100 pps; pass a "
    "higher rate only when appropriate. The scanner's own IP is excluded by "
    "default. Pass adapter='eth0' (or tun0, etc.) to pin the source "
    "interface — this overrides $MASSCAN_ADAPTER and $PACKET_CRAFT and "
    "prevents masscan's default auto-pick from selecting the wrong NIC on "
    "multi-interface hosts.",
    next_hints=["masscan_status", "run_nmap"],
    untrusted_target=True,
)
def run_masscan(
    target: str,
    ports: str | None = None,
    rate: int | None = None,
    adapter: str | None = None,
    flags: str | None = None,
    exclude: str | None = None,
    options: str | None = None,
) -> dict[str, Any]:
    """Launch masscan against ``target`` and return immediately.

    masscan runs as a detached background subprocess writing JSON to a
    per-job file; this call does NOT block.  Perform one status poll to confirm
    it is running, then hand off to the user.  Poll again only when the user
    requests an update.

    Args:
        target: Required. IP, hyphen-range (``a.b.c.d-a.b.c.e``), CIDR
            (``10.0.0.0/8``), or comma-merged list
            (``10.0.0.0/8,192.168.0.1``).  Passed positionally to masscan.
        ports: Ports to scan, e.g. ``"80"``, ``"20-25"``, ``"80,443,8080"``,
            or ``"U:161,U:1024-1100"`` for UDP.  Defaults to ``"80"`` if
            unset (masscan requires at least one port).
        rate: Packets/sec.  ``None`` (default) = do not pass ``--rate``, so
            masscan uses its binary default of 100 pps (safe for shared
            networks).  Clamped by ``$MASSCAN_MAX_RATE`` if set.
        adapter: Source network interface name (e.g. ``"eth0"``, ``"tun0"``).
            Overrides ``$MASSCAN_ADAPTER`` and the shared ``$PACKET_CRAFT``
            default (same var ``utils/packetcraft.py`` reads).  When none of
            parameter / ``$MASSCAN_ADAPTER`` / ``$PACKET_CRAFT`` is set,
            masscan auto-picks the first interface with a default gateway —
            which can break scans on multi-interface hosts.  Pass this
            explicitly whenever the host has more than one NIC.
        flags: Free-form extra masscan flags as a single string
            (e.g. ``"--banners --open-only"``).  Validated against a closed
            allowlist — ``-iL``/``--includefile``, ``-c``/``--conf``,
            ``--readscan``, owned flags, and operational plumbing raise
            ``ValueError`` fail-closed.
        exclude: IP/range to ``--exclude``.  ``None`` (default) = exclude the
            scanner's own host IP automatically.  A non-empty string =
            explicit exclude list (replaces the default).  ``""`` = opt out
            of any exclude.
        options: Additional masscan options string (merged with ``flags`` and
            validated against the same closed allowlist).
    """
    if not target or not str(target).strip():
        return {
            "job_id": None,
            "tool": "masscan",
            "status": "error",
            "error": "target is required (IP, range, or CIDR)",
        }

    # Fail-fast input & option validation BEFORE scope gating or launch.
    target = _validate_masscan_ip_spec(target, label="target")
    ports = _validate_masscan_ports(ports or "80")
    parsed_opts = _validate_masscan_options(flags, options)

    # Scope gate (operator-armed from the Tool REPL; no-op in lab mode).
    from utils.scope_gate import check_scan, ScopeGateError
    _sc_ok, _sc_reason = check_scan(target)
    if not _sc_ok:
        raise ScopeGateError(f"scope gate: {_sc_reason}")
    _check_masscan_secondary_scope(parsed_opts)

    # --- rate ------------------------------------------------------------
    rate_warn: str | None = None
    if rate is not None:
        if isinstance(rate, bool):
            return {
                "job_id": None,
                "tool": "masscan",
                "status": "error",
                "error": f"rate must be an integer > 0, got {rate!r}",
            }
        try:
            rate = int(rate)
        except (TypeError, ValueError):
            return {
                "job_id": None,
                "tool": "masscan",
                "status": "error",
                "error": f"rate must be an integer, got {rate!r}",
            }
        if rate <= 0:
            return {
                "job_id": None,
                "tool": "masscan",
                "status": "error",
                "error": f"rate must be > 0, got {rate}",
            }
        max_rate = os.getenv("MASSCAN_MAX_RATE")
        if max_rate:
            try:
                cap = int(max_rate)
                if rate > cap:
                    rate_warn = (
                        f"requested rate {rate} clamped to MASSCAN_MAX_RATE={cap}"
                    )
                    rate = cap
            except ValueError:
                cap = 100
                rate_warn = (
                    f"invalid MASSCAN_MAX_RATE={max_rate!r}; clamped to safe "
                    f"default cap {cap}"
                )
                if rate > cap:
                    rate = cap

    # --- exclude ---------------------------------------------------------
    if exclude is None:
        exclude = _default_self_exclude()  # may be None if detection failed
    exclude = (exclude or "").strip()
    if exclude:
        exclude = _validate_masscan_ip_spec(exclude, label="exclude")

    # --- adapter pinning -------------------------------------------------
    # See _resolve_adapter: parameter > $MASSCAN_ADAPTER > $PACKET_CRAFT >
    # None (masscan auto-pick).
    adapter_iface = _resolve_adapter(adapter)
    if adapter_iface:
        adapter_iface = adapter_iface.strip()
        if not _IFACE_RE.fullmatch(adapter_iface):
            raise ValueError(f"invalid adapter interface name: {adapter_iface!r}")

    # Resolve --adapter-ip from the SPECIFIED interface when possible, so
    # the source IP matches the pinned NIC.  Fall back to $MASSCAN_ADAPTER_IP,
    # then to the default-route IP.  Without this, --adapter-ip always
    # reflected the default-route interface (e.g. 10.10.10.1 on enp92s0)
    # regardless of the -e <iface> flag — masscan then used the wrong NIC's
    # IP as source, silently breaking scans on multi-interface hosts.
    adapter_ip: str | None = None
    adapter_warn: str | None = None
    if adapter_iface:
        adapter_ip = _get_iface_ip(adapter_iface)
        if adapter_ip:
            adapter_warn = (
                f"adapter-ip {adapter_ip} resolved from interface "
                f"{adapter_iface!r}"
            )
        else:
            adapter_warn = (
                f"could not resolve IPv4 for interface {adapter_iface!r}; "
                f"falling back to default-route or MASSCAN_ADAPTER_IP"
            )
    if not adapter_ip:
        adapter_ip = os.getenv("MASSCAN_ADAPTER_IP") or _detect_local_ip()
        if not os.getenv("MASSCAN_ADAPTER_IP") and adapter_ip:
            adapter_warn = (
                (adapter_warn + "; " if adapter_warn else "")
                + f"adapter-ip auto-detected as {adapter_ip} via default route; "
                "set MASSCAN_ADAPTER_IP to pin explicitly"
            )
    if not adapter_iface:
        adapter_warn = (
            (adapter_warn + "; " if adapter_warn else "")
            + "no adapter/interface specified (parameter, MASSCAN_ADAPTER, "
            "or PACKET_CRAFT); masscan will auto-pick the first iface with "
            "a default gateway — pass adapter='eth0' to pin explicitly"
        )

    # --- build argv (allowlist-validated options + owned flags last) -----
    command: list[str] = ["masscan", target, "-p", ports]

    if rate is not None:
        command += ["--rate", str(rate)]
    if exclude:
        command += ["--exclude", exclude]
    if adapter_ip:
        command += ["--adapter-ip", adapter_ip]
    if adapter_iface:
        command += ["-e", adapter_iface]

    command += parsed_opts.argv

    # fixed, non-user-facing output + wait go LAST (belt + suspenders)
    import tempfile

    wait = os.getenv("MASSCAN_WAIT", "10")
    out_dir = os.getenv("BG_JOB_LOG_DIR", "/tmp")
    # tempfile.mkstemp creates the file with 0o600 on POSIX.
    out_fd, out_path = tempfile.mkstemp(
        prefix="masscan_out_", suffix=".json", dir=out_dir
    )
    os.close(out_fd)
    command += ["--wait", str(wait), "-oJ", out_path]

    # --- launch ----------------------------------------------------------
    try:
        job = launch_job(
            command,
            tool_name="masscan",
            timeout=float(os.getenv("MASSCAN_TIMEOUT", "1800")),
            target=target,
            verdict_parser=_parse_masscan_verdict(out_path),
        )
    except Exception:
        try:
            os.unlink(out_path)
        except OSError:
            pass
        raise
    # launch_job(target=...) routes through the fleet scheduler; a
    # duplicate/refused decision envelope carries NO launched job — return
    # it verbatim instead of stamping THIS call's resolved config over it
    # (that config describes a launch that did not happen).
    if job.get("status") in ("duplicate", "refused"):
        try:
            os.unlink(out_path)
        except OSError:
            pass
        return job

    # Surface the resolved config so the secretary model can audit it.
    job["ports"] = ports
    job["rate"] = rate
    job["exclude"] = exclude or None
    job["adapter_ip"] = adapter_ip
    job["adapter_iface"] = adapter_iface
    job["output_file"] = out_path
    notes: list[str] = []
    if rate_warn:
        notes.append(rate_warn)
    if adapter_warn:
        notes.append(adapter_warn)
    if notes:
        job["notes"] = notes
    return job


@framework_tool(
    "Poll, check, or monitor the progress and results of an existing, "
    "already-launched Masscan port scan: returns running/done, a parsed "
    "list of hosts with open ports (port/proto/state/reason/ttl, plus "
    "banner if --banners was used), open-port totals, whether the JSON "
    "output was truncated (interrupted), and recent log lines. Call once only "
    "when the user requests an update; never poll repeatedly until done. "
    "Partial results are returned even if the job "
    "was interrupted.",
    next_hints=["masscan_status", "run_nmap", "report_finding"],
    untrusted_target=True,
)
def masscan_status(job_id: str) -> dict[str, Any]:
    """Poll the progress of a scan launched by ``run_masscan``.

    Reads the job's JSON output file (tolerant of truncation) and log,
    checks whether the subprocess is still alive, and returns a structured
    list of open ports per host.  Returns ``status: "running"`` while the
    scan is in progress and ``status: "done"`` once the process has exited.

    Args:
        job_id: The ``job_id`` returned by ``run_masscan``.
    """
    return poll_job(job_id, tool_name="masscan")


@framework_tool(
    "Cancel, stop, and terminate an existing, already-launched Masscan "
    "scan job by its job ID: sends SIGTERM (then SIGKILL if needed) to the "
    "background subprocess and frees the job. Any partial JSON results "
    "captured so far can still be read via masscan_status(job_id).",
    next_hints=["masscan_status"],
)
def masscan_cancel(job_id: str) -> dict[str, Any]:
    """Terminate a masscan scan launched by ``run_masscan``.

    Args:
        job_id: The ``job_id`` returned by ``run_masscan``.
    """
    terminated = terminate_job(job_id)
    return {
        "job_id": job_id,
        "tool": "masscan",
        "cancelled": terminated,
        "message": (
            f"masscan job {job_id} terminated"
            if terminated
            else f"no live masscan job with id {job_id!r} (already finished or evicted)"
        ),
    }
