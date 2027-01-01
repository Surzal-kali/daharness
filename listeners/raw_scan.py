import ctypes
import socket
from pathlib import Path

from constants import framework_tool

LIB_PATH = Path(__file__).resolve().parent / "plugins" / "raw_scan.so"


def _detect_source_ip(target_ip: str) -> str:
    """Resolve the local IPv4 route address toward ``target_ip``."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((target_ip, 80))
        return s.getsockname()[0]
    finally:
        s.close()


def load_lib():
    lib = ctypes.CDLL(str(LIB_PATH))
    lib.raw_syn_scan.argtypes = [
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_uint16,
        ctypes.c_int,
    ]
    lib.raw_syn_scan.restype = ctypes.c_int
    return lib


@framework_tool("Perform a raw SYN scan on a target IP and port.")
def syn_scan(target_ip: str, port: int, source_ip: str | None = None, timeout_ms: int = 250):
    from utils.scope_gate import check_scan, ScopeGateError
    _sc_ok, _sc_reason = check_scan(target_ip)
    if not _sc_ok:
        raise ScopeGateError(f"scope gate: {_sc_reason}")
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"port must be an integer in 1..65535, got {port!r}")
    if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int) or timeout_ms <= 0:
        raise ValueError(f"timeout_ms must be a positive integer, got {timeout_ms!r}")
    try:
        lib = load_lib()
    except OSError as exc:
        return {
            "status": "error",
            "reason": (
                f"raw_scan.so not loadable ({exc}); build with: "
                "g++ -shared -fPIC -o listeners/plugins/raw_scan.so "
                "listeners/plugins/raw_scan.cpp"
            ),
            "target": target_ip,
            "port": port,
        }
    try:
        resolved_source = source_ip or _detect_source_ip(target_ip)
    except OSError as exc:
        return {
            "status": "error",
            "reason": f"could not determine source IP for {target_ip}: {exc}",
            "target": target_ip,
            "port": port,
        }
    code = lib.raw_syn_scan(resolved_source.encode(), target_ip.encode(), port, timeout_ms)
    if code == 1:
        return {"status": "open", "target": target_ip, "port": port}
    if code == 0:
        return {"status": "closed_or_filtered", "target": target_ip, "port": port}
    if code == -2:
        return {
            "status": "error",
            "reason": "raw socket access requires root or CAP_NET_RAW",
            "target": target_ip,
            "port": port,
        }
    return {"status": "error", "target": target_ip, "port": port}