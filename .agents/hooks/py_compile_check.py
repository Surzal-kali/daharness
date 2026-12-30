#!/usr/bin/env python3
"""PostToolUse hook: py_compile edited/written .py files.

Silent ({}) when the file is not Python, the tool itself errored, or syntax is
valid. Emits overwriteResult only when compilation fails so the syntax error is
caught immediately before spinning up pytest.
"""

from __future__ import annotations

import json
import os
import py_compile
import sys
import tempfile
from pathlib import Path


def _emit(obj: dict) -> int:
    json.dump(obj, sys.stdout)
    return 0


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        return _emit({})

    if not isinstance(payload, dict):
        return _emit({})

    # Leave real edit_file/write_file errors untouched.
    if payload.get("error"):
        return _emit({})

    tool_call = payload.get("toolCall") or {}
    args = tool_call.get("args") or {}
    raw_path = args.get("Path") or args.get("path")
    if not raw_path or not isinstance(raw_path, str):
        return _emit({})

    target = Path(raw_path)
    if target.suffix != ".py" or not target.is_file():
        return _emit({})

    tmp_pyc = None
    try:
        fd, tmp_pyc = tempfile.mkstemp(prefix="ag_pyc_", suffix=".pyc")
        os.close(fd)
        py_compile.compile(str(target), cfile=tmp_pyc, doraise=True)
    except py_compile.PyCompileError as exc:
        return _emit(
            {
                "overwriteResult": (
                    f"File saved, but py_compile failed for {target}:\n{exc.msg}"
                )
            }
        )
    except OSError:
        return _emit({})
    finally:
        if tmp_pyc and os.path.exists(tmp_pyc):
            try:
                os.unlink(tmp_pyc)
            except OSError:
                pass

    return _emit({})


if __name__ == "__main__":
    raise SystemExit(main())
