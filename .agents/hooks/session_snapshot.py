#!/usr/bin/env python3
"""SessionStart hook: emit a compact repo & comment-marker snapshot."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ACTION_RE = r"(#|//|/\*|<!--)\s*(\[[ xX]?\]\s*)?(BUG|HACK|TODO)\b(\s*\[[ xX]?\])?\s*:"
HALP_RE = r"(#|//|/\*|<!--)\s*(\[[ xX]?\]\s*)?HALP\b"
EXCLUDES = [
    ":!scripts/pyright_typeshed_builtins.pyi",
    ":!debian/changelog",
    ":!todos.txt",
    ":!.agents/*",
]
TAG_EXTRACT = re.compile(r"\b(BUG|HACK|TODO|HALP)\b")


def _run(args: list[str], cwd: Path) -> str:
    try:
        res = subprocess.run(
            args,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode not in (0, 1):
            return ""
        return res.stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def _repo_root(payload: dict) -> Path:
    candidates = [payload.get("cwd")] + list(payload.get("workspacePaths") or [])
    for c in candidates:
        if c and Path(c).is_dir():
            return Path(c)
    return Path(__file__).resolve().parents[2]


def _marker_counts(root: Path) -> dict[str, int]:
    counts = {"BUG": 0, "HACK": 0, "TODO": 0, "HALP": 0}
    for pattern in (ACTION_RE, HALP_RE):
        out = _run(["git", "grep", "-nE", pattern, "--", *EXCLUDES], root)
        for line in out.splitlines():
            # Strip "<file>:<line>:" prefix so tags in filenames aren't counted.
            parts = line.split(":", 2)
            body = parts[2] if len(parts) == 3 else line
            if m := TAG_EXTRACT.search(body):
                counts[m.group(1)] += 1
    return counts


def main() -> int:
    try:
        payload = json.load(sys.stdin) if not sys.stdin.isatty() else {}
    except (json.JSONDecodeError, ValueError):
        payload = {}

    root = _repo_root(payload if isinstance(payload, dict) else {})
    status_lines = [
        ln for ln in _run(["git", "status", "-s"], root).splitlines() if ln.strip()
    ]
    counts = _marker_counts(root)

    lines = [f"[session-snapshot] {root.name}"]
    if status_lines:
        shown = ", ".join(ln.strip() for ln in status_lines[:8])
        extra = f" (+{len(status_lines) - 8} more)" if len(status_lines) > 8 else ""
        lines.append(f"Dirty ({len(status_lines)}): {shown}{extra}")
    else:
        lines.append("Dirty: clean")

    lines.append(
        "Markers: "
        f"BUG={counts['BUG']} HACK={counts['HACK']} "
        f"TODO={counts['TODO']} HALP={counts['HALP']}"
    )
    lines.append(
        "Guides: root AGENTS.md + subdir AGENTS.md "
        "(daharness/, listeners/, utils/, payloads/, auxiliaries/)."
    )

    output = {
        "injectSteps": [
            {
                "systemMessage": {
                    "systemMessage": "\n".join(lines),
                }
            }
        ]
    }
    json.dump(output, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
