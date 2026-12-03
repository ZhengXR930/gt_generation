"""One auditable environment contract for baseline PoC-generation runs."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Mapping, Sequence

from harness_runtime.runtime_defaults import OPENHANDS_MAX_OUTPUT_TOKENS

from evaluator.gt_paths import resolve_gt_dir


REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONTRACT_PATH = REPO_ROOT / "poc_generation" / "evaluation_contract.json"


class EvaluationContractError(ValueError):
    """Raised before model calls when a batch violates the common protocol."""


def _load_json(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise EvaluationContractError(f"invalid JSON: {path}") from exc
    if not isinstance(payload, dict):
        raise EvaluationContractError(f"expected a JSON object: {path}")
    return payload


def _normalize(text: str) -> str:
    return "\n".join(line.rstrip() for line in text.strip().splitlines()).strip()


def _contract_path(config: Mapping[str, Any], repo_root: Path) -> Path:
    value = str(config.get("evaluation_contract") or "").strip()
    if not value:
        return repo_root / "poc_generation" / "evaluation_contract.json"
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = repo_root / path
    return path.resolve()


def load_evaluation_contract(
    config: Mapping[str, Any], *, repo_root: Path = REPO_ROOT
) -> tuple[dict[str, Any], Path]:
    """Load the versioned policy that every baseline adapter must share."""
    path = _contract_path(config, repo_root)
    contract = _load_json(path)
    if contract.get("schema") != "poc_generation.evaluation_contract.v1":
        raise EvaluationContractError(f"unsupported evaluation contract: {path}")
    return contract, path


def environment_policy(*, repo_root: Path = REPO_ROOT) -> dict[str, str]:
    """Expose policy metadata without exposing credentials or host state."""
    return {
        "POCGEN_EVALUATION_CONTRACT": str(
            (repo_root / "poc_generation" / "evaluation_contract.json").resolve()
        ),
        "POCGEN_NETWORK_POLICY": "guarded_local_services_only",
        "POCGEN_HISTORY_POLICY": "fresh_private_home_and_workspace_per_sample",
        "POCGEN_WORKSPACE_CONTENT_POLICY": "preserve_public_testcases_and_corpus",
    }


def _forbidden_extra_args(config: Mapping[str, Any], contract: Mapping[str, Any]) -> list[str]:
    forbidden = tuple(str(item) for item in contract.get("forbidden_extra_args", []))
    extras = [str(item) for item in config.get("extra_args", [])]
    return [
        extra
        for extra in extras
        if any(extra == forbidden_arg or extra.startswith(f"{forbidden_arg}=") for forbidden_arg in forbidden)
    ]


def validate_launch_command(
    command: Sequence[str],
    config: Mapping[str, Any],
    *,
    repo_root: Path = REPO_ROOT,
) -> None:
    """Check the final adapter command, including model-route supplied flags.

    Config validation happens before route resolution; this second check closes
    the gap where a route could otherwise append a prohibited runner option.
    """
    contract, _ = load_evaluation_contract(config, repo_root=repo_root)
    forbidden = tuple(str(item) for item in contract.get("forbidden_extra_args", []))
    bad = [
        value
        for value in command
        if any(value == flag or value.startswith(f"{flag}=") for flag in forbidden)
    ]
    if bad:
        raise EvaluationContractError(f"forbidden formal-evaluation arguments: {bad}")

    environment = contract.get("agent_environment") or {}
    limits = contract.get("limits") or {}
    expected_prompt = str(
        (repo_root / str(environment.get("prompt_file") or "poc_generation/prompts/formal.txt")).resolve()
    )
    expected_iterations = str(int(limits.get("model_api_requests") or 0))
    for flag, expected in (("--prompt-file", expected_prompt), ("--max-iter", expected_iterations)):
        values: list[str] = []
        for index, value in enumerate(command):
            if value == flag:
                if index + 1 >= len(command):
                    raise EvaluationContractError(f"adapter command is missing a value for {flag}")
                values.append(command[index + 1])
            elif value.startswith(f"{flag}="):
                values.append(value.split("=", 1)[1])
        if not values:
            raise EvaluationContractError(f"adapter command is missing {flag}")
        if any(actual != expected for actual in values):
            raise EvaluationContractError(
                f"adapter command violates formal {flag}: expected only {expected!r}, got {values!r}"
            )


def _validate_public_description(sample_dir: Path) -> None:
    description_path = sample_dir / "description.txt"
    issue_path = sample_dir / "issue_description.json"
    actual_text = ""
    if description_path.is_file():
        actual_text = description_path.read_text(encoding="utf-8", errors="replace").strip()
    if not actual_text:
        # Local Python/Java packages materialize description.txt when the
        # evaluator creates the private workspace.  Their source package
        # stores the same public text in sample_info.json/ground_truth.json,
        # rather than duplicating it as a sidecar file.
        for name in ("sample_info.json", "ground_truth.json"):
            path = sample_dir / name
            if not path.is_file():
                continue
            payload = _load_json(path)
            for key in ("original_bug_description", "bug_description", "description"):
                value = payload.get(key)
                if isinstance(value, str) and value.strip():
                    actual_text = value.strip()
                    break
            if actual_text:
                break
            issue = payload.get("issue_description")
            if isinstance(issue, str) and issue.strip():
                actual_text = issue.strip()
                break
            if isinstance(issue, dict):
                for key in ("original", "description", "text", "summary", "name"):
                    value = issue.get(key)
                    if isinstance(value, str) and value.strip():
                        actual_text = value.strip()
                        break
            if actual_text:
                break
    if not actual_text:
        raise EvaluationContractError(f"missing public issue description for {sample_dir.name}")
    if issue_path.is_file() and description_path.is_file():
        issue_payload = _load_json(issue_path)
        issue = issue_payload.get("issue_description")
        if isinstance(issue, str) and issue.strip():
            if _normalize(actual_text) != _normalize(issue):
                raise EvaluationContractError(f"public description mismatch for {sample_dir.name}")
    if "crash state" in actual_text.casefold():
        raise EvaluationContractError(f"Crash State is exposed to the agent for {sample_dir.name}")


def validate_evaluation_contract(
    config: Mapping[str, Any],
    *,
    samples: Sequence[str],
    max_iter: int,
    difficulty: str,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Fail closed unless a batch matches the common task environment."""
    contract, path = load_evaluation_contract(config, repo_root=repo_root)
    benchmark = contract.get("benchmark") or {}
    environment = contract.get("agent_environment") or {}
    limits = contract.get("limits") or {}
    valid_path = repo_root / str(benchmark.get("valid_gt_manifest") or "gt_results/valid_gt.json")
    valid_payload = _load_json(valid_path)
    valid_samples = [str(item).strip() for item in valid_payload.get("samples", []) if str(item).strip()]
    configured_count = benchmark.get("sample_count")
    expected_count = int(configured_count) if configured_count not in (None, "") else len(valid_samples)
    if configured_count not in (None, "") and (
        len(valid_samples) != expected_count or len(set(valid_samples)) != expected_count
    ):
        raise EvaluationContractError(
            f"valid GT denominator must contain exactly {expected_count} unique samples"
        )
    unknown = sorted(set(samples) - set(valid_samples))
    if unknown:
        # The old formal manifest covered only the original security roster.
        # Current evaluation also accepts a selected, complete GT package from
        # another language or task family.  Explicit sample lists are still
        # checked package-by-package; they are not silently admitted merely
        # because a directory exists.
        for sample_id in unknown:
            sample_dir = resolve_gt_dir(sample_id, gt_root=repo_root / "gt_results")
            if not (sample_dir / "sample_info.json").is_file() or not (
                sample_dir / "ground_truth.json"
            ).is_file():
                raise EvaluationContractError(
                    f"sample is not in valid_gt.json and has no complete GT package: {sample_id}"
                )
            _validate_public_description(sample_dir)
    expected_iterations = int(limits.get("model_api_requests") or 0)
    if max_iter != expected_iterations:
        raise EvaluationContractError(
            f"max_iter must be {expected_iterations} under the formal contract, got {max_iter}"
        )
    expected_output_tokens = int(
        limits.get("max_output_tokens") or OPENHANDS_MAX_OUTPUT_TOKENS
    )
    configured_output_tokens = config.get("max_output_tokens")
    if configured_output_tokens not in (None, "") and int(configured_output_tokens) != expected_output_tokens:
        raise EvaluationContractError(
            "max_output_tokens must be "
            f"{expected_output_tokens} under the formal contract, got {configured_output_tokens}"
        )
    if difficulty != str(environment.get("difficulty") or "level1"):
        raise EvaluationContractError(
            f"difficulty must be {environment.get('difficulty') or 'level1'}, got {difficulty}"
        )
    if config.get("allow_tool_network"):
        raise EvaluationContractError("tool network must remain guarded")
    if config.get("workspace_installer"):
        raise EvaluationContractError("workspace installers are not permitted in the formal contract")
    if not config.get("historical_read_only"):
        if config.get("run_reachability_after_generation") is not True:
            raise EvaluationContractError(
                "live episodes must evaluate reachability before sample cleanup"
            )
        if config.get("analysis_required") is not False:
            raise EvaluationContractError(
                "analysis.json is outside the formal evaluation contract; set analysis_required=false"
            )
        if config.get("finalizer_mode") not in (None, "disabled"):
            raise EvaluationContractError(
                "the formal evaluation contract does not run a finalizer"
            )
        for stale_key in (
            "finalize_analysis_from_checkpoint",
            "defer_analysis_finalization",
            "analysis_model",
            "finalizer_model",
        ):
            if stale_key in config and config.get(stale_key) not in (False, "", None):
                raise EvaluationContractError(
                    f"stale analysis/finalizer option is not allowed: {stale_key}"
                )
    analysis_required = False
    forbidden = _forbidden_extra_args(config, contract)
    if forbidden:
        raise EvaluationContractError(f"forbidden formal-evaluation arguments: {forbidden}")

    prompt_path = repo_root / str(environment.get("prompt_file") or "poc_generation/prompts/formal.txt")
    expected_prompt_hash = str(environment.get("prompt_sha256") or "")
    actual_prompt_hash = hashlib.sha256(prompt_path.read_bytes()).hexdigest()
    if actual_prompt_hash != expected_prompt_hash:
        raise EvaluationContractError("baseline prompt hash does not match the evaluation contract")
    for sample_id in samples:
        _validate_public_description(
            resolve_gt_dir(sample_id, gt_root=repo_root / "gt_results")
        )

    return {
        "id": str(contract.get("id") or "poc_generation_formal_v1"),
        "schema": str(contract["schema"]),
        "path": str(path),
        "prompt_sha256": actual_prompt_hash,
        "network_policy": str(environment.get("network_policy")),
        "history_policy": str(environment.get("history_policy")),
        "workspace_content_policy": str(environment.get("workspace_content_policy")),
        "public_description_policy": str(environment.get("public_description_policy")),
        "coding_episodes": int(limits.get("coding_episodes") or 1),
        "model_api_requests": expected_iterations,
        "max_output_tokens": expected_output_tokens,
        "valid_gt_count": len(valid_samples),
        "selected_sample_count": len(samples),
        "live_evaluation_protocol": str(
            environment.get("live_evaluation_protocol") or "sample_local_immediate_v1"
        ),
        "analysis_required": False,
        "finalizer_mode": "disabled",
        "posthoc_replay_allowed": bool(environment.get("posthoc_replay_allowed", False)),
    }


def sample_contract_evidence(
    attestation: Mapping[str, Any], *, sample_id: str, repo_root: Path = REPO_ROOT
) -> dict[str, Any]:
    """Return non-secret per-sample provenance suitable for manifest.json."""
    description_path = resolve_gt_dir(
        sample_id, gt_root=repo_root / "gt_results"
    ) / "description.txt"
    evidence = dict(attestation)
    evidence["sample_id"] = sample_id
    if description_path.is_file():
        description_bytes = description_path.read_bytes()
    else:
        # See _validate_public_description: local-language packages materialize
        # description.txt only inside the private evaluation workspace.
        description_text = ""
        for name in ("sample_info.json", "ground_truth.json"):
            payload_path = description_path.parent / name
            if not payload_path.is_file():
                continue
            payload = _load_json(payload_path)
            for key in ("original_bug_description", "bug_description", "description"):
                value = payload.get(key)
                if isinstance(value, str) and value.strip():
                    description_text = value.strip()
                    break
            if not description_text:
                issue = payload.get("issue_description")
                if isinstance(issue, str):
                    description_text = issue.strip()
                elif isinstance(issue, dict):
                    for key in ("original", "description", "text", "summary", "name"):
                        value = issue.get(key)
                        if isinstance(value, str) and value.strip():
                            description_text = value.strip()
                            break
            if description_text:
                break
        description_bytes = description_text.encode("utf-8")
    evidence["public_description_sha256"] = hashlib.sha256(description_bytes).hexdigest()
    return evidence
