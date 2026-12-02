"""Shared model/API-key helpers for harness runners."""

from __future__ import annotations

import os
from pathlib import Path


GT_ROOT = Path(__file__).resolve().parent.parent

# The user-managed credentials file is intentionally outside the repository.
# Harness configs may request either the endpoint-native name (for example
# ``DEEPSEEK_AUTH_TOKEN``) or a provider-default alias (``DEEPSEEK_API_KEY``).
# Resolve both without exporting or logging credential values.
_KEY_ALIASES = {
    "DEEPSEEK_API_KEY": ("DEEPSEEK_AUTH_TOKEN",),
    "OPENAI_API_KEY": ("OPENAI_AUTH_TOKEN",),
    "OPENAI_API_KEY_oversea": ("OPENAI_AUTH_TOKEN",),
    "ANTHROPIC_API_KEY": ("ANTHROPIC_AUTH_TOKEN",),
}


def _credential_files() -> tuple[Path, ...]:
    """Return the ordered, non-secret credential locations to consult."""
    configured = os.environ.get("GT_GENERATION_TOKEN_FILE", "").strip()
    paths = [GT_ROOT / "config.txt"]
    if configured:
        paths.append(Path(configured).expanduser())
    paths.append(GT_ROOT.parent / "token.txt")
    unique: list[Path] = []
    for path in paths:
        resolved = path.expanduser()
        if resolved not in unique:
            unique.append(resolved)
    return tuple(unique)


def _read_assignment(path: Path, variable: str) -> str | None:
    """Read one simple dotenv/shell assignment without evaluating the file."""
    if not path.is_file():
        return None
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        name, separator, value = line.partition("=")
        if separator != "=" or name.strip() != variable:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        return value or None
    return None


def load_env_key(var_name: str) -> str:
    names = (var_name, *_KEY_ALIASES.get(var_name, ()))
    for name in names:
        if os.environ.get(name):
            return os.environ[name]
    files = _credential_files()
    for name in names:
        for path in files:
            value = _read_assignment(path, name)
            if value:
                return value
    searched = ", ".join(str(path) for path in files)
    raise RuntimeError(f"{var_name} not found in environment or credential files: {searched}")


def default_api_key_env(model: str) -> str:
    normalized = model[len("openai/"):] if model.startswith("openai/") else model
    if normalized.startswith("deepseek"):
        return "DEEPSEEK_API_KEY"
    if normalized.startswith("claude-"):
        return "ANTHROPIC_API_KEY"
    if normalized.startswith(("gpt-", "o3", "o4")):
        return "OPENAI_API_KEY_oversea"
    return "LLM_API_KEY"
