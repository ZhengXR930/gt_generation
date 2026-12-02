"""Shared execution-budget defaults for every generation namespace.

Model, harness, endpoint, and skill packet remain namespace-specific.  The
agent execution budget is intentionally loaded from one repository-level file
so issue-generation and reward-framework runs cannot silently drift apart.
Environment variables override the file for an explicit experiment.
"""

from __future__ import annotations

import os
import re
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULTS_FILE = REPO_ROOT / "configs" / "agent_runtime.env"


def _load_file() -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        lines = DEFAULTS_FILE.read_text(encoding="utf-8").splitlines()
    except OSError:
        return values
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        shell_match = re.fullmatch(r':\s*"\$\{([A-Z0-9_]+):=([^}]*)\}"', line)
        if shell_match:
            key, value = shell_match.groups()
        elif "=" in line:
            key, value = line.split("=", 1)
        else:
            continue
        key, value = key.strip(), value.strip()
        if key:
            values[key] = value
    return values


_FILE_VALUES = _load_file()


def runtime_value(name: str, fallback: str) -> str:
    return str(os.environ.get(name) or _FILE_VALUES.get(name) or fallback)


def runtime_int(name: str, fallback: int) -> int:
    raw = runtime_value(name, str(fallback))
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from exc


OPENHANDS_MAX_ITER = runtime_int("OPENHANDS_MAX_ITER", 100)
OPENHANDS_MAX_OUTPUT_TOKENS = runtime_int("OPENHANDS_MAX_OUTPUT_TOKENS", 8192)
OPENHANDS_REASONING_EFFORT = runtime_value("OPENHANDS_REASONING_EFFORT", "max")
OPENHANDS_TIMEOUT_SECONDS = runtime_int("OPENHANDS_TIMEOUT_SECONDS", 10800)


__all__ = [
    "DEFAULTS_FILE",
    "OPENHANDS_MAX_ITER",
    "OPENHANDS_MAX_OUTPUT_TOKENS",
    "OPENHANDS_REASONING_EFFORT",
    "OPENHANDS_TIMEOUT_SECONDS",
    "runtime_int",
    "runtime_value",
]
