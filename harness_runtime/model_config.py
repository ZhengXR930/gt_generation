"""Resolve the coding-agent and native-session finalizer model roles.

Historically the PoC runners used ``model`` for the coding episode and a
mixture of ``analysis_model``/``analysis_base_url`` fields for the finalizer.
That made it very easy for a repair run to silently use the coding model as
the finalizer, or for two namespaces to record the same call differently.

This module provides one small, provider-agnostic configuration layer.  A run
configuration may point at a shared JSON routing file and select a profile:

    {
      "model_routing_config": "poc_generation/configs/model_routing.json",
      "model_profile": "codex-gpt55"
    }

The routing file contains ``defaults`` and ``profiles`` with ``agent`` and
``finalizer`` objects.  Credentials are represented only by environment
variable names; values are never loaded into or written to the config.

Legacy flat fields remain supported.  They are used when no role/profile value
was supplied, so existing historical configs continue to run unchanged.
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from typing import Any, Mapping


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ROUTING_FILE = ROOT / "poc_generation" / "configs" / "model_routing.json"

_AGENT_FIELDS = (
    "model",
    "base_url",
    "base_url_env",
    "api_key_env",
    "api_version",
    "reasoning_effort",
    "max_output_tokens",
)
_FINALIZER_FIELDS = (
    "model",
    "base_url",
    "base_url_env",
    "api_key_env",
    "api_version",
    "reasoning_effort",
    "max_output_tokens",
    "attempts",
    "transport",
    "max_chars",
)


def _nonempty(value: Any) -> bool:
    return value not in (None, "", 0)


def _deep_merge(base: Mapping[str, Any], overlay: Mapping[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(dict(base))
    for key, value in overlay.items():
        if isinstance(value, Mapping) and isinstance(result.get(key), Mapping):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def _load_json(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"model routing config must be a JSON object: {path}")
    return payload


def _routing_path(config: Mapping[str, Any], config_path: Path | None) -> Path | None:
    raw = (
        config.get("model_routing_config")
        or config.get("model_config")
        or os.environ.get("POCGEN_MODEL_CONFIG")
    )
    if not raw:
        return None
    path = Path(str(raw)).expanduser()
    if not path.is_absolute():
        relative_to_config = (config_path.parent / path) if config_path else None
        relative_to_root = ROOT / path
        # Run configs traditionally store repository-relative paths such as
        # ``poc_generation/configs/...``.  Prefer that interpretation when it
        # exists, while retaining support for paths next to the run config.
        if relative_to_root.is_file():
            path = relative_to_root
        elif relative_to_config is not None:
            path = relative_to_config
        else:
            path = relative_to_root
    return path.resolve()


def _profile_name(config: Mapping[str, Any]) -> str:
    return str(
        config.get("model_profile")
        or config.get("results_namespace")
        or config.get("namespace")
        or ""
    ).strip()


def _profile(routing: Mapping[str, Any], name: str) -> dict[str, Any]:
    profiles = routing.get("profiles")
    if not isinstance(profiles, Mapping) or not name:
        return {}
    if isinstance(profiles.get(name), Mapping):
        return dict(profiles[name])
    # Permit a profile alias whose case/separators differ from the result
    # namespace.  This keeps the config readable without weakening exact
    # matching when an explicit profile is provided.
    normalized = "".join(ch for ch in name.lower() if ch.isalnum())
    for key, value in profiles.items():
        if not isinstance(value, Mapping):
            continue
        candidate = "".join(ch for ch in str(key).lower() if ch.isalnum())
        if candidate == normalized:
            return dict(value)
    return {}


def _legacy_agent(config: Mapping[str, Any]) -> dict[str, Any]:
    result = {key: config.get(key) for key in _AGENT_FIELDS if _nonempty(config.get(key))}
    # ``analysis_*`` is intentionally not read here.  It belongs to the
    # finalizer role and must never leak into the coding request.
    return result


def _legacy_finalizer(config: Mapping[str, Any]) -> dict[str, Any]:
    aliases = {
        "model": "analysis_model",
        "base_url": "analysis_base_url",
        "base_url_env": "analysis_base_url_env",
        "api_key_env": "analysis_api_key_env",
        "api_version": "analysis_api_version",
        "reasoning_effort": "analysis_reasoning_effort",
        "max_output_tokens": "analysis_max_output_tokens",
        "attempts": "analysis_attempts",
        "transport": "analysis_transport",
        "max_chars": "analysis_max_chars",
    }
    return {
        role_key: config[config_key]
        for role_key, config_key in aliases.items()
        if _nonempty(config.get(config_key))
    }


def _role_override(config: Mapping[str, Any], role: str) -> dict[str, Any]:
    for key in ("model_roles", "models"):
        container = config.get(key)
        if isinstance(container, Mapping) and isinstance(container.get(role), Mapping):
            return dict(container[role])
    direct = config.get(role)
    if isinstance(direct, Mapping):
        return dict(direct)
    direct = config.get(f"{role}_model")
    if isinstance(direct, Mapping):
        return dict(direct)
    # Also accept canonical flat role fields.  This is useful for small
    # one-off repair configs that do not need a nested object.
    fields = _FINALIZER_FIELDS if role == "finalizer" else _AGENT_FIELDS
    prefix = "finalizer_" if role == "finalizer" else "agent_"
    result = {
        field: config.get(f"{prefix}{field}")
        for field in fields
        if _nonempty(config.get(f"{prefix}{field}"))
    }
    return result


def _cli_role_override(args: Any, role: str) -> dict[str, Any]:
    prefix = "" if role == "agent" else "finalizer_"
    names = {
        "model": f"{prefix}model",
        "base_url": f"{prefix}base_url",
        "base_url_env": f"{prefix}base_url_env",
        "api_key_env": f"{prefix}api_key_env",
        "api_version": f"{prefix}api_version",
        "reasoning_effort": f"{prefix}reasoning_effort",
        "max_output_tokens": f"{prefix}max_output_tokens",
        "attempts": "finalizer_attempts",
        "transport": "finalizer_transport",
        "max_chars": "finalizer_max_chars",
    }
    result: dict[str, Any] = {}
    for role_key, attr in names.items():
        value = getattr(args, attr, None) if args is not None else None
        if _nonempty(value):
            result[role_key] = value
    return result


def _resolve_role(
    *,
    defaults: Mapping[str, Any],
    profile: Mapping[str, Any],
    inline: Mapping[str, Any],
    legacy: Mapping[str, Any],
    cli: Mapping[str, Any],
) -> dict[str, Any]:
    # A selected profile is authoritative over legacy ``model``/
    # ``analysis_model`` fields.  Legacy fields are still merged before the
    # profile so a historical config remains usable when the profile omits a
    # field.  Explicit inline role values and CLI flags remain the strongest
    # overrides.
    result = _deep_merge(defaults, legacy)
    result = _deep_merge(result, profile)
    result = _deep_merge(result, inline)
    result = _deep_merge(result, cli)
    return result


def _set_agent_aliases(result: dict[str, Any], agent: Mapping[str, Any]) -> None:
    for key in _AGENT_FIELDS:
        if _nonempty(agent.get(key)):
            result[key] = agent[key]


def _set_finalizer_aliases(result: dict[str, Any], finalizer: Mapping[str, Any]) -> None:
    aliases = {
        "model": "finalizer_model",
        "base_url": "finalizer_base_url",
        "base_url_env": "finalizer_base_url_env",
        "api_key_env": "finalizer_api_key_env",
        "api_version": "finalizer_api_version",
        "reasoning_effort": "finalizer_reasoning_effort",
        "max_output_tokens": "finalizer_max_output_tokens",
        "attempts": "finalizer_attempts",
        "transport": "finalizer_transport",
        "max_chars": "finalizer_max_chars",
    }
    for key, alias in aliases.items():
        if _nonempty(finalizer.get(key)):
            result[alias] = finalizer[key]

    # Keep the old analysis_* names as compatibility aliases for code paths
    # that have not migrated yet.  Canonical callers use finalizer_*.
    for key, alias in {
        "model": "analysis_model",
        "base_url": "analysis_base_url",
        "base_url_env": "analysis_base_url_env",
        "api_key_env": "analysis_api_key_env",
        "api_version": "analysis_api_version",
        "reasoning_effort": "analysis_reasoning_effort",
        "max_output_tokens": "analysis_max_output_tokens",
        "attempts": "analysis_attempts",
        "transport": "analysis_transport",
        "max_chars": "analysis_max_chars",
    }.items():
        if _nonempty(finalizer.get(key)):
            result[alias] = finalizer[key]


def apply_model_routing(
    config: Mapping[str, Any],
    *,
    config_path: Path | None = None,
    args: Any = None,
) -> dict[str, Any]:
    """Return a resolved config with independent ``agent``/``finalizer`` roles.

    The returned mapping deliberately retains all original experiment fields.
    It adds canonical top-level aliases used by both live and repair runners:
    ``model``/``base_url``/... for the coding agent and
    ``finalizer_model``/``finalizer_base_url``/... for the terminal analysis
    call.  A redacted role summary is stored under ``_model_roles`` for the
    run manifest.
    """
    result = copy.deepcopy(dict(config))
    routing_path = _routing_path(result, config_path)
    routing: dict[str, Any] = {}
    if routing_path is not None:
        if not routing_path.is_file():
            raise FileNotFoundError(f"model routing config does not exist: {routing_path}")
        routing = _load_json(routing_path)

    defaults = routing.get("defaults") if isinstance(routing.get("defaults"), Mapping) else {}
    profile = _profile(routing, _profile_name(result))
    default_agent = defaults.get("agent", {}) if isinstance(defaults, Mapping) else {}
    default_finalizer = defaults.get("finalizer", {}) if isinstance(defaults, Mapping) else {}
    profile_agent = profile.get("agent", {}) if isinstance(profile.get("agent"), Mapping) else {}
    profile_finalizer = (
        profile.get("finalizer", {}) if isinstance(profile.get("finalizer"), Mapping) else {}
    )

    agent = _resolve_role(
        defaults=default_agent if isinstance(default_agent, Mapping) else {},
        profile=profile_agent,
        inline=_role_override(result, "agent"),
        legacy=_legacy_agent(result),
        cli=_cli_role_override(args, "agent"),
    )
    finalizer = _resolve_role(
        defaults=default_finalizer if isinstance(default_finalizer, Mapping) else {},
        profile=profile_finalizer,
        inline=_role_override(result, "finalizer"),
        legacy=_legacy_finalizer(result),
        cli=_cli_role_override(args, "finalizer"),
    )
    _set_agent_aliases(result, agent)
    _set_finalizer_aliases(result, finalizer)

    result["_model_roles"] = {
        "agent": {key: value for key, value in agent.items() if key != "api_key"},
        "finalizer": {key: value for key, value in finalizer.items() if key != "api_key"},
        "routing_config": str(routing_path) if routing_path else None,
        "profile": _profile_name(result) or None,
    }
    return result


def endpoint_value(config: Mapping[str, Any], role: str, field: str) -> str:
    """Return a concrete endpoint field, resolving ``*_env`` lazily."""
    prefix = "" if role == "agent" else "finalizer_"
    direct = str(config.get(f"{prefix}{field}") or "").strip()
    if direct:
        return direct
    env_name = str(config.get(f"{prefix}base_url_env") or "").strip()
    if field != "base_url" or not env_name:
        return ""
    return str(os.environ.get(env_name) or "").strip()


def model_role_summary(config: Mapping[str, Any]) -> dict[str, Any]:
    """Return a JSON-safe, non-secret role summary for manifests/logs."""
    summary = config.get("_model_roles")
    if isinstance(summary, Mapping):
        return copy.deepcopy(dict(summary))
    return {
        "agent": {key: config.get(key) for key in _AGENT_FIELDS if _nonempty(config.get(key))},
        "finalizer": {
            key: config.get(f"finalizer_{key}")
            for key in _FINALIZER_FIELDS
            if _nonempty(config.get(f"finalizer_{key}"))
        },
        "routing_config": None,
        "profile": None,
    }
