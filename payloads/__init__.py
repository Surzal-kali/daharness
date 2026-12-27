import importlib
import subprocess
from pathlib import Path

listener = Path(__file__).parent / "plugins" / "listen.cpp"

# Lazy package exports (PEP 562): keep ``from payloads import ...`` working
# without eagerly importing optional-dependency lanes (e.g. pymetasploit3 via
# ``metasploiting``) whenever any unrelated submodule under ``payloads/`` is
# imported or discovered.
_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "MetasploitClient": (".metasploiting", "MetasploitClient"),
    "run_hydra": (".hydra", "run_hydra"),
    "hydra_status": (".hydra", "hydra_status"),
    "hydra_cancel": (".hydra", "hydra_cancel"),
    "run_ffuf": (".ffuf", "run_ffuf"),
    "ffuf_status": (".ffuf", "ffuf_status"),
    "ffuf_cancel": (".ffuf", "ffuf_cancel"),
}


def __getattr__(name: str):
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    value = getattr(importlib.import_module(module_name, __name__), attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(_LAZY_EXPORTS))

def compile_tcp():
    if not listener.exists():
        print(f"[!] Listener source not found at {listener}")
        return

    output_binary = listener.with_suffix('')
    try:
        subprocess.run(["g++", str(listener), "-o", str(output_binary)], check=True)
        print(f"[+] Successfully compiled {listener} to {output_binary}")
    except subprocess.CalledProcessError as e:
        print(f"[-] Compilation failed: {e}")


def execute_tcp(ip="127.0.0.1", port=4444):
    binary_path = listener.with_suffix('')
    if not binary_path.exists():
        print(f"[!] Listener binary not found at {binary_path}. Please compile it first.")
        return
    try:
        subprocess.run([str(binary_path), ip, str(port)], check=True)
        print(f"[+] Successfully executed {binary_path} with IP: {ip} and Port: {port}")
    except subprocess.CalledProcessError as e:
        print(f"[-] Execution failed: {e}")

__all__ = [
    "MetasploitClient",
    "compile_tcp",
    "execute_tcp",
    "run_hydra",
    "hydra_status",
    "hydra_cancel",
    "run_ffuf",
    "ffuf_status",
    "ffuf_cancel",
]