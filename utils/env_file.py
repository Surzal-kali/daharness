"""Helpers for loading generated environment files without losing overrides."""

import os
from pathlib import Path


def load_missing_env(path: str | Path) -> None:
    """Load non-empty values only where the process environment is unset or blank."""
    from dotenv import dotenv_values

    for key, value in dotenv_values(path).items():
        if value is not None and not os.getenv(key, "").strip():
            os.environ[key] = value
