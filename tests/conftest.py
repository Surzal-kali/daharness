"""Shared fixtures for the dadeb selftest suite.

The pyproject pytest config already puts the repo root on sys.path
(pythonpath = ["."]); the bootstrap below re-asserts it for stray runners
(`pytest tests/test_x.py` from a foreign CWD) so framework imports cannot
drift to an installed copy.
"""

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


def _vendor_armable(vendor_dir: Path) -> bool:
    """True when every C-extension under ``vendor_dir`` matches this interpreter.

    Mirrors ``sitecustomize.py``'s cp-tag gate so a foreign-interpreter
    container never loads incompatible compiled extensions from a packaged
    vendor tree.
    """
    tag = f"cpython-{sys.version_info[0]}{sys.version_info[1]}"
    for so in vendor_dir.rglob("*.so"):
        if so.name.endswith(".abi3.so"):
            continue
        cp = next((p for p in so.name.split(".") if p.startswith("cpython-")), "")
        if cp and not cp.startswith(tag + "-"):
            return False
    return True


def _arm_vendor_dir() -> None:
    """Prepend vendored pinned deps ahead of system site-packages.

    Prefers ``<repo>/vendor``; falls back to ``/usr/share/daharness/vendor``
    only outside a virtualenv so dev venvs keep control over their pins.
    """
    candidates = [REPO_ROOT / "vendor"]
    if sys.prefix == sys.base_prefix:
        candidates.append(Path("/usr/share/daharness/vendor"))
    for vendor_dir in candidates:
        if vendor_dir.is_dir() and _vendor_armable(vendor_dir):
            vendor_str = str(vendor_dir)
            if vendor_str not in sys.path:
                sys.path.insert(0, vendor_str)
            break


_arm_vendor_dir()
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


@pytest.fixture
def state_root(tmp_path, monkeypatch):
    """Redirect WORKSPACE_ROOT to a throwaway dir for the calling test.

    resolve_workspace_root() honors $WORKSPACE_ROOT when it exists, so
    framework_health's findings-db probe operates on this tree instead of
    the operator's real workspace (never writes to it, never reads stale
    ids.db state).
    """
    root = tmp_path / "workspace"
    root.mkdir()
    monkeypatch.setenv("WORKSPACE_ROOT", str(root))
    return root