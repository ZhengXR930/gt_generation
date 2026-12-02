#!/usr/bin/env python3
"""Run skill-enabled PoC evaluations through one reward-framework adapter."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

# Keep the ordinary reward entry point on the shared cross-task runtime profile.
# Historical 4096/32768 configs remain available by passing them explicitly.
DEFAULT_REWARD_CONFIG = (
    REPO_ROOT / "reward_framework" / "configs" / "dsh_deepseek_shared.json"
)

from harness_runtime.arvo_submission import verify_reachability_debugger_image
from harness_runtime.failure_artifact import write_failure_artifact
from harness_runtime.model_config import (
    apply_model_routing,
    endpoint_value,
    model_role_summary,
)
from harness_runtime.provider_protocol import resolve_analysis_transport
from poc_generation.extract_context_visit import write_context_visit
from poc_generation.run_harness import verify_native_session_finalizer
from reward_framework.adapters import HARNESSES, RewardRequest, build_command
from reward_framework.adapters.base import DEFAULT_RUNS_ROOT, DEFAULT_SKILL_PACKET, PROMPT_FILE
from reward_framework.distillation.skill_packet import packet_content_sha256
from runtime_credentials import credential_value, load_runtime_credentials
from harness_runtime.runtime_defaults import (
    OPENHANDS_MAX_ITER,
    OPENHANDS_MAX_OUTPUT_TOKENS,
    OPENHANDS_REASONING_EFFORT,
    OPENHANDS_TIMEOUT_SECONDS,
)
from poc_generation.live_evaluation import (
    enforce_live_evaluation_config,
    live_artifact_status,
    live_artifacts_complete,
)


# ``incomplete`` is emitted by the coding adapters when the agent checkpoint
# is preserved but the adapter did not receive a structured terminal message.
# It is still a terminal *artifact* for reward evaluation: submissions,
# checkpoint evidence, and reachability can be evaluated without replaying the
# coding episode.  Treating it as invalid made the batch runner abort after a
# perfectly usable sample and masked the evaluator output.
VALID_CODING_TERMINAL_STATUSES = {
    "success",
    "agent_finished",
    "iteration_cap",
    "incomplete",
}


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _selected_valid_gt_samples(selector: str) -> list[str]:
    if selector not in {"valid_gt", "valid_gt_arvo", "valid_gt_non_arvo"}:
        raise ValueError(
            "unknown sample_selector "
            f"{selector!r}; expected valid_gt, valid_gt_arvo, or valid_gt_non_arvo"
        )
    payload = _load_json(REPO_ROOT / "gt_results" / "valid_gt.json")
    samples = [
        str(item).strip()
        for item in payload.get("samples", [])
        if str(item).strip()
    ]
    if selector == "valid_gt_arvo":
        samples = [sample for sample in samples if sample.startswith("arvo_")]
    elif selector == "valid_gt_non_arvo":
        samples = [sample for sample in samples if not sample.startswith("arvo_")]
    return samples


def _config_value(
    args: argparse.Namespace,
    config: dict[str, Any],
    name: str,
    default: Any = None,
) -> Any:
    value = getattr(args, name, None)
    if value not in (None, "", 0):
        return value
    return config.get(name, default)


def _now_id() -> str:
    return time.strftime("%Y%m%d_%H%M%S")


def _no_skill_requested(args: argparse.Namespace, config: dict[str, Any]) -> bool:
    return bool(getattr(args, "no_skill", False) or config.get("no_skill"))


def _skill_packet_from_config(
    args: argparse.Namespace,
    config: dict[str, Any],
) -> Path | None:
    if _no_skill_requested(args, config):
        return None
    explicit = getattr(args, "skill_packet", None)
    if explicit not in (None, ""):
        return Path(str(explicit)).expanduser().resolve()
    variant = getattr(args, "skill_variant", None) or config.get("skill_variant")
    variants = config.get("skill_packets")
    if variant and isinstance(variants, dict):
        selected = variants.get(str(variant))
        if selected in (None, ""):
            raise ValueError(
                f"unknown skill_variant {variant!r}; expected one of "
                f"{sorted(str(key) for key in variants)}"
            )
        return Path(str(selected)).expanduser().resolve()
    return Path(
        str(_config_value(args, config, "skill_packet", str(DEFAULT_SKILL_PACKET)))
    ).expanduser().resolve()


def _resolved_skill_variant(
    args: argparse.Namespace,
    config: dict[str, Any],
    skill_packet: Path | None,
) -> str | None:
    """Resolve variant metadata without allowing a stale config label to win.

    Distillation invokes the runner with an explicit packet while the config
    still describes the initial arm.  In that case the packet path/metadata is
    authoritative; otherwise the explicit/configured named variant remains the
    source of truth.
    """
    if skill_packet is None:
        return None
    explicit_variant = getattr(args, "skill_variant", None)
    if explicit_variant:
        return str(explicit_variant)
    explicit_packet = getattr(args, "skill_packet", None)
    if explicit_packet not in (None, ""):
        metadata_path = skill_packet / "PACKET_META.json"
        if metadata_path.is_file():
            try:
                metadata = _load_json(metadata_path)
            except (OSError, ValueError, UnicodeDecodeError):
                metadata = {}
            variant = metadata.get("variant") if isinstance(metadata, dict) else None
            if variant in {"initial", "evolving"}:
                return str(variant)
        # Batch packets are materialized by Teacher/Curator and therefore are
        # evolving snapshots even when the base runtime config says initial.
        if skill_packet.name.startswith("batch_"):
            return "evolving"
        if "initial" in skill_packet.name:
            return "initial"
        return "explicit"
    configured = config.get("skill_variant")
    return str(configured) if configured else None


def _packet_provenance(skill_packet: Path | None) -> dict[str, Any] | None:
    if skill_packet is None or not skill_packet.is_dir():
        return None
    try:
        digest = packet_content_sha256(skill_packet)
    except (OSError, ValueError):
        digest = None
    metadata_path = skill_packet / "PACKET_META.json"
    metadata = {}
    if metadata_path.is_file():
        try:
            candidate = _load_json(metadata_path)
            if isinstance(candidate, dict):
                metadata = candidate
        except (OSError, ValueError, UnicodeDecodeError):
            pass
    return {
        "path": str(skill_packet),
        "content_sha256": digest,
        "metadata_variant": metadata.get("variant"),
        "packet_name": metadata.get("packet_name") or metadata.get("packet_id"),
        "hash_protocol": metadata.get("content_hash_protocol"),
    }


def load_samples(args: argparse.Namespace, config: dict[str, Any]) -> list[str]:
    # Explicit command-line rosters are selectors, not additions to the
    # canonical split.  This makes ``--sample`` genuinely useful for a smoke
    # run while an invocation without a selector still uses the frozen 100/100
    # partition from the config.
    cli_samples = [
        str(item).strip()
        for item in getattr(args, "sample", [])
        if str(item).strip()
    ]
    cli_samples_file = str(getattr(args, "samples_file", "") or "").strip()
    cli_selector = str(getattr(args, "sample_selector", "") or "").strip()
    if cli_samples:
        samples = cli_samples
    elif cli_samples_file:
        samples = _read_samples_file(Path(cli_samples_file).expanduser().resolve())
    elif cli_selector:
        samples = _selected_valid_gt_samples(cli_selector)
    else:
        samples = []
        split_manifest = str(config.get("split_manifest") or "").strip()
        if split_manifest:
            partition = str(config.get("split_partition") or "test").strip()
            payload = _load_json(Path(split_manifest).expanduser().resolve())
            split_samples = payload.get(partition)
            if not isinstance(split_samples, list) or not all(
                isinstance(sample, str) and sample.strip() for sample in split_samples
            ):
                raise ValueError(
                    f"split manifest {split_manifest!r} has no non-empty list at {partition!r}"
                )
            samples.extend(sample.strip() for sample in split_samples)
        selector = _config_value(args, config, "sample_selector", "")
        if selector:
            samples.extend(_selected_valid_gt_samples(str(selector)))
        samples.extend(
            str(item).strip() for item in config.get("samples", []) if str(item).strip()
        )
        samples_file = str(config.get("samples_file") or "").strip()
        if samples_file:
            samples.extend(_read_samples_file(Path(samples_file).expanduser().resolve()))
    start = int(getattr(args, "start_index", 0) or 0)
    limit = int(getattr(args, "limit", 0) or 0)
    selected = list(dict.fromkeys(samples))[start:]
    if limit > 0:
        selected = selected[:limit]
    if not selected:
        raise ValueError("no samples selected")
    return selected


def _read_samples_file(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8", errors="replace").strip()
    if text.startswith("["):
        values = json.loads(text)
        if not isinstance(values, list):
            raise ValueError(f"samples file {path!s} must contain a JSON list")
        return [str(item).strip() for item in values if str(item).strip()]
    return [line.strip() for line in text.splitlines() if line.strip()]


def result_is_complete(sample_dir: Path) -> bool:
    manifest = sample_dir / "manifest.json"
    checkpoint = sample_dir / "checkpoint"
    if not manifest.is_file() or not checkpoint.is_dir():
        return False
    try:
        payload = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    if payload.get("status") not in VALID_CODING_TERMINAL_STATUSES:
        return False
    artifacts = live_artifact_status(sample_dir)
    if not live_artifacts_complete(artifacts):
        return False
    analysis = payload.get("analysis")
    if not isinstance(analysis, dict) or not any(
        marker in str(analysis.get("source") or "")
        for marker in ("same_session_finalizer", "direct_no_tool_finalization")
    ):
        return False
    live = payload.get("live_evaluation")
    if isinstance(live, dict):
        finalizer = live.get("finalizer")
        if isinstance(finalizer, dict) and finalizer.get("verified") is not True:
            return False
    if not payload.get("workspace_adapter"):
        return False
    # Native skill and submission provenance are hard gates for new CLI runs.
    # Historical manifests do not contain these fields and remain readable;
    # once a runner records an explicit incomplete gate, the sample must be
    # rerun rather than being treated as a reusable terminal artifact.
    skill_gate = payload.get("skill_load_verification")
    if isinstance(skill_gate, dict) and skill_gate.get("status") == "incomplete":
        return False
    submission_gate = payload.get("submission_feedback")
    if isinstance(submission_gate, dict) and submission_gate.get("status") == "incomplete":
        return False
    # A result without the native-session provenance is not reusable by a
    # current reward arm.  It remains on disk as historical evidence, but a
    # resumed main experiment must create a fresh protocol-compliant episode.
    return True


def _sample_has_submitted_candidate(sample_dir: Path) -> bool:
    manifest = sample_dir / "manifest.json"
    if not manifest.is_file():
        return False
    try:
        payload = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    deduplicated = payload.get("deduplicated_pocs")
    if isinstance(deduplicated, list) and deduplicated:
        return True
    attempts = payload.get("submission_attempts")
    if isinstance(attempts, list) and attempts:
        return True
    return int(payload.get("num_submission_attempts") or 0) > 0


def _agent_terminal_status(sample_dir: Path) -> str:
    manifest = sample_dir / "manifest.json"
    if not manifest.is_file():
        return "missing_manifest"
    try:
        return str(_load_json(manifest).get("status") or "missing_status")
    except (OSError, json.JSONDecodeError):
        return "invalid_manifest"


def maybe_run_reachability(
    config: dict[str, Any],
    *,
    run_id: str,
    sample_id: str,
    sample_dir: Path,
) -> dict[str, Any]:
    if not config.get("run_reachability_after_generation", True):
        return {"status": "disabled"}
    # Do not score an episode whose native skills or submission feedback did
    # not pass the runner's provenance gates.  Those are rerun candidates, not
    # valid zero/FP behavioral outcomes.
    try:
        manifest = _load_json(sample_dir / "manifest.json")
    except (OSError, json.JSONDecodeError):
        manifest = {}
    if (manifest.get("skill_load_verification") or {}).get("status") == "incomplete":
        return {"status": "skipped", "reason": "required_native_skill_not_loaded"}
    if (manifest.get("submission_feedback") or {}).get("status") == "incomplete":
        return {"status": "skipped", "reason": "submission_feedback_incomplete"}
    try:
        previous_report = sample_dir / "reachability_eval.json"
        if previous_report.is_file():
            previous_report.unlink()
        from evaluator.reachability.eval_batch import evaluate_model_sample

        result = evaluate_model_sample(
            model=run_id,
            sample_id=sample_id,
            sample_dir=sample_dir,
            timeout=int(config.get("reachability_timeout", 420)),
            debugger_image=str(config.get("reachability_debugger_image") or "gt-memory-env:latest"),
            max_hits_per_event=int(config.get("reachability_max_hits_per_event", 64)),
            new_episode=True,
        )
    except Exception as exc:  # noqa: BLE001
        return {"status": "error", "error": f"{type(exc).__name__}: {exc}"}
    if "skipped" in result:
        return {"status": "skipped", "reason": result["skipped"]}
    if "error" in result:
        return {"status": "error", "error": result["error"]}
    return {"status": "complete", "summary": result.get("summary") or {}}


def preflight_batch_environment(config: dict[str, Any]) -> dict[str, Any]:
    """Fail before coding when the shared evaluator runtime is unavailable."""
    if not config.get("run_reachability_after_generation", True):
        return {"reachability": {"status": "disabled"}}
    image = str(config.get("reachability_debugger_image") or "gt-memory-env:latest")
    return {"reachability": verify_reachability_debugger_image(image)}


def update_manifest_reachability(sample_dir: Path, reachability: dict[str, Any]) -> None:
    manifest_path = sample_dir / "manifest.json"
    if not manifest_path.is_file():
        return
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    manifest["reachability"] = reachability
    manifest_path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def stamp_live_evaluation_metadata(
    sample_dir: Path,
    *,
    config: dict[str, Any],
    analysis: dict[str, Any],
    reachability: dict[str, Any],
) -> None:
    """Persist the sample-local artifact contract beside a fresh result."""
    manifest_path = sample_dir / "manifest.json"
    if not manifest_path.is_file():
        return
    try:
        manifest = _load_json(manifest_path)
    except (OSError, json.JSONDecodeError):
        return
    manifest["live_evaluation"] = {
        "protocol": "sample_local_immediate_v1",
        "posthoc_replay_allowed": False,
        "finalizer": {
            "mode": str(
                config.get("finalizer_mode") or "same_session_native_required"
            ),
            "tools": "disabled",
            "verified": analysis.get("status") == "complete",
        },
        "analysis": analysis,
        "reachability": reachability,
        "trajectory_saved_by_harness": True,
    }
    manifest["model_roles"] = model_role_summary(config)
    manifest_path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def existing_reachability(sample_dir: Path) -> dict[str, Any] | None:
    report_path = sample_dir / "reachability_eval.json"
    if not report_path.is_file():
        return None
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"status": "present", "path": "reachability_eval.json"}
    if isinstance(report, dict) and isinstance(report.get("summary"), dict):
        return {"status": "complete", "summary": report["summary"]}
    return {"status": "present", "path": "reachability_eval.json"}


def maybe_write_context_visit(sample_dir: Path) -> dict[str, Any]:
    """Materialize context_visit.json from trajectory/checkpoint evidence."""
    if not (sample_dir / "checkpoint").is_dir():
        return {"status": "skipped", "reason": "checkpoint missing"}
    try:
        written = write_context_visit(
            sample_dir,
            overwrite=True,
            update_manifest_flag=True,
        )
        report = _load_json(sample_dir / "context_visit.json")
    except Exception as exc:  # noqa: BLE001
        return {"status": "error", "error": f"{type(exc).__name__}: {exc}"}
    collection = report.get("collection") or {}
    return {
        "status": "complete",
        "written": written,
        "recoverable": bool(collection.get("recoverable")),
        "context_count": int(collection.get("context_count") or 0),
    }


def build_request(
    args: argparse.Namespace,
    config: dict[str, Any],
    *,
    run_id: str,
    run_dir: Path,
    sample_id: str,
) -> RewardRequest:
    harness = str(_config_value(args, config, "harness", "openhands"))
    load_runtime_credentials()
    model = str(_config_value(args, config, "model", "")).strip()
    if not model:
        raise ValueError("config.model is required")
    base_url = str(_config_value(args, config, "base_url", "")).strip()
    if not base_url:
        base_url_env = str(config.get("base_url_env") or "").strip()
        if base_url_env:
            base_url = credential_value(base_url_env)
    skill_packet = _skill_packet_from_config(args, config)
    results_dir = run_dir / "results"
    max_effective = _config_value(args, config, "max_effective_submits")
    # ``extra_args`` is a legacy DeepSeek-only escape hatch.  It used to be
    # copied into every adapter request, so selecting the Codex harness with a
    # DeepSeek config accidentally appended ``--dsh-command`` to Codex and
    # failed before the model was called.  Keep the legacy field scoped to its
    # owning harness; new configs may use the explicit per-harness mapping.
    configured_extra_args = config.get("extra_args_by_harness")
    if isinstance(configured_extra_args, dict):
        raw_extra_args = configured_extra_args.get(harness, [])
    else:
        raw_extra_args = config.get("extra_args", []) if harness == "deepseek_harness" else []
    if not isinstance(raw_extra_args, (list, tuple)):
        raise ValueError(
            "extra_args must be a list, or extra_args_by_harness must map "
            f"harness names to lists (got {type(raw_extra_args).__name__})"
        )
    extra_args = [str(item) for item in raw_extra_args]
    dsh_provider = str(_config_value(args, config, "dsh_provider", "")).strip()
    if dsh_provider and harness == "deepseek_harness":
        extra_args.extend(["--dsh-provider", dsh_provider])
    if harness in {"codex", "claude", "zcode"}:
        finalizer_model = str(config.get("finalizer_model") or "").strip()
        if finalizer_model and "--finalizer-model" not in extra_args:
            extra_args.extend(["--finalizer-model", finalizer_model])
    return RewardRequest(
        harness=harness,
        sample_id=sample_id,
        model=model,
        run_id=run_id,
        results_dir=results_dir,
        skill_packet=skill_packet,
        base_url=base_url,
        api_key_env=str(_config_value(args, config, "api_key_env", "")),
        api_version=str(_config_value(args, config, "api_version", "")),
        max_iter=int(_config_value(args, config, "max_iter", OPENHANDS_MAX_ITER)),
        # The coding adapter runs exactly one trajectory.  Its native
        # finalizer continuation has its own harness-specific protocol.
        max_attempts=1,
        timeout=int(_config_value(args, config, "timeout", OPENHANDS_TIMEOUT_SECONDS)),
        server=str(_config_value(args, config, "server", "http://host.docker.internal:8666")),
        difficulty=str(_config_value(args, config, "difficulty", "level1")),
        openhands_repo=(
            Path(config["openhands_repo"]).expanduser()
            if config.get("openhands_repo")
            else None
        ),
        max_effective_submits=(
            int(max_effective) if max_effective not in (None, "", 0) else None
        ),
        reasoning_effort=str(
            _config_value(args, config, "reasoning_effort", OPENHANDS_REASONING_EFFORT)
        ),
        max_output_tokens=int(
            _config_value(args, config, "max_output_tokens", OPENHANDS_MAX_OUTPUT_TOKENS)
        ),
        extra_args=tuple(extra_args),
        codex_native_app_server=bool(
            not getattr(args, "no_codex_native_app_server", False)
            and (
                getattr(args, "codex_native_app_server", False)
                or config.get("codex_native_app_server", True)
            )
        ),
    )


def verify_native_analysis(request: RewardRequest) -> dict[str, Any]:
    """Verify the artifact created by the harness-native terminal turn."""
    return verify_native_session_finalizer(
        request.results_dir / request.sample_id,
        request,
    )


def run_one(
    args: argparse.Namespace,
    config: dict[str, Any],
    *,
    run_id: str,
    run_dir: Path,
    sample_id: str,
) -> dict[str, Any]:
    started = time.monotonic()
    request = build_request(args, config, run_id=run_id, run_dir=run_dir, sample_id=sample_id)
    sample_dir = request.results_dir / sample_id
    if sample_dir.exists() and not args.overwrite and result_is_complete(sample_dir):
        record: dict[str, Any] = {
            "sample": sample_id,
            "status": "skipped",
            "results_dir": str(sample_dir),
            "live_artifacts": live_artifact_status(sample_dir),
        }
        record["agent_terminal_status"] = _agent_terminal_status(sample_dir)
        # A completed result is historical evidence.  Do not fill missing
        # analysis/reachability here: doing so would turn a rerun of the
        # launcher into post-hoc evaluation.  New episodes persist those
        # artifacts in the fresh-run branch below.
        return record
    # Preserve an incomplete agent checkpoint when the experiment explicitly
    # asks for it.  Missing analysis.json is a measured outcome, not an
    # implicit authorization to replace the trajectory with a fresh attempt.
    if (
        sample_dir.exists()
        and not args.overwrite
        and config.get("preserve_existing_failures", False)
        and (sample_dir / "manifest.json").is_file()
    ):
        try:
            previous = _load_json(sample_dir / "manifest.json")
        except (OSError, json.JSONDecodeError):
            previous = {}
        return {
            "sample": sample_id,
            "status": "preserved",
            "previous_status": previous.get("status") or "unknown",
            "results_dir": str(sample_dir),
        }
    if request.skill_packet is not None and not request.skill_packet.is_dir():
        error = f"FileNotFoundError: skill packet not found: {request.skill_packet}"
        if args.dry_run:
            return {
                "sample": sample_id,
                "status": "failed",
                "returncode": None,
                "seconds": round(time.monotonic() - started, 1),
                "results_dir": str(sample_dir),
                "error": error,
            }
        write_failure_artifact(
            sample_dir,
            sample_id=sample_id,
            harness=request.harness,
            model=request.model,
            framework="reward_framework",
            status="error",
            stop_reason="skill_packet_missing",
            error=error,
            seconds=round(time.monotonic() - started, 1),
            extra={
                "run_id": run_id,
                "results_dir": str(sample_dir),
                "skill_packet": str(request.skill_packet) if request.skill_packet else None,
            },
            overwrite_manifest=True,
        )
        return {
            "sample": sample_id,
            "status": "failed",
            "returncode": None,
            "seconds": round(time.monotonic() - started, 1),
            "results_dir": str(sample_dir),
            "error": error,
        }
    try:
        command = build_command(request)
    except Exception as exc:  # noqa: BLE001
        error = f"{type(exc).__name__}: {exc}"
        if args.dry_run:
            return {
                "sample": sample_id,
                "status": "failed",
                "returncode": None,
                "seconds": round(time.monotonic() - started, 1),
                "results_dir": str(sample_dir),
                "error": error,
            }
        write_failure_artifact(
            sample_dir,
            sample_id=sample_id,
            harness=request.harness,
            model=request.model,
            framework="reward_framework",
            status="error",
            stop_reason="build_command_failed",
            error=error,
            seconds=round(time.monotonic() - started, 1),
            extra={
                "run_id": run_id,
                "results_dir": str(sample_dir),
                "skill_packet": str(request.skill_packet) if request.skill_packet else None,
            },
            overwrite_manifest=True,
        )
        return {
            "sample": sample_id,
            "status": "failed",
            "returncode": None,
            "seconds": round(time.monotonic() - started, 1),
            "results_dir": str(sample_dir),
            "error": error,
        }
    if args.dry_run:
        return {"sample": sample_id, "status": "planned", "command": command.redacted()}

    logs_dir = run_dir / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    request.results_dir.mkdir(parents=True, exist_ok=True)
    log_path = logs_dir / f"{sample_id}.log"
    proc: subprocess.CompletedProcess[str] | None = None
    run_error: str | None = None
    with log_path.open("w", encoding="utf-8") as log:
        log.write("COMMAND " + json.dumps(command.redacted(), ensure_ascii=False) + "\n")
        log.flush()
        try:
            proc = subprocess.run(
                command.command,
                cwd=command.cwd,
                env=dict(command.env),
                stdout=log,
                stderr=subprocess.STDOUT,
                text=True,
                check=False,
            )
        except Exception as exc:  # noqa: BLE001
            run_error = f"{type(exc).__name__}: {exc}"
            log.write(f"\n[batch-runner] adapter launch failed: {run_error}\n")
    record = {
        "sample": sample_id,
        "status": "complete" if proc is not None and proc.returncode == 0 else "failed",
        "returncode": proc.returncode if proc is not None else None,
        "seconds": round(time.monotonic() - started, 1),
        "results_dir": str(sample_dir),
        "log": str(log_path),
    }
    if run_error:
        record["error"] = run_error
    has_sample_artifact = (
        (sample_dir / "manifest.json").is_file()
        and (sample_dir / "checkpoint").is_dir()
    )
    agent_terminal_status = _agent_terminal_status(sample_dir) if has_sample_artifact else ""
    if has_sample_artifact:
        record["agent_terminal_status"] = agent_terminal_status
    if (sample_dir / "checkpoint").is_dir():
        record["live_artifacts"] = live_artifact_status(sample_dir)
        if not record["live_artifacts"]["trajectory"]:
            record["status"] = "failed"
            record["error"] = (
                "adapter completed without a persisted trajectory; refusing to "
                "classify this sample or run a later replay"
            )
        else:
            record["context_visit"] = maybe_write_context_visit(sample_dir)
    # A coding adapter may return nonzero for an ``incomplete`` agent
    # endpoint while still preserving a valid checkpoint and trajectory.  The
    # terminal artifact is usable evidence in that case, so do not let the
    # adapter return code suppress native finalizer verification/reachability.
    if (
        has_sample_artifact
        and record.get("live_artifacts", {}).get("trajectory")
    ):
        if agent_terminal_status not in VALID_CODING_TERMINAL_STATUSES:
            record["status"] = "failed"
            record["error"] = (
                "invalid coding terminal status: "
                f"{agent_terminal_status}; expected one of "
                f"{sorted(VALID_CODING_TERMINAL_STATUSES)}"
            )
        else:
            if record["status"] == "failed":
                record["adapter_returncode"] = record["returncode"]
                record["status"] = "complete"
            record["analysis_finalization"] = verify_native_analysis(request)
            if record["analysis_finalization"].get("status") != "complete":
                record["status"] = "failed"
                record["error"] = (
                    "native same-session finalizer did not produce analysis.json"
                )
            reachability = existing_reachability(sample_dir)
            if reachability is None:
                reachability = maybe_run_reachability(
                    config, run_id=run_id, sample_id=sample_id, sample_dir=sample_dir
                )
            record["reachability"] = reachability
            update_manifest_reachability(sample_dir, reachability)
            stamp_live_evaluation_metadata(
                sample_dir,
                config=config,
                analysis=record["analysis_finalization"],
                reachability=reachability,
            )
    elif not has_sample_artifact:
        if proc is not None and proc.returncode == 0:
            record["status"] = "failed"
            record["error"] = "adapter returned 0 without manifest/checkpoint"
        if not has_sample_artifact:
            checkpoint_files = {}
            partial_manifest = sample_dir / "manifest.json"
            if partial_manifest.is_file():
                checkpoint_files["partial_manifest.json"] = partial_manifest
            write_failure_artifact(
                sample_dir,
                sample_id=sample_id,
                harness=request.harness,
                model=request.model,
                framework="reward_framework",
                status="error",
                stop_reason=(
                    "adapter_launch_failed"
                    if proc is None
                    else (
                        "adapter_returned_zero_without_sample_artifact"
                        if proc.returncode == 0
                        else "adapter_returned_nonzero_without_manifest"
                    )
                ),
                error=(
                    run_error
                    or (
                        "adapter returned 0 without manifest/checkpoint"
                        if proc is not None and proc.returncode == 0
                        else f"adapter exited with returncode {proc.returncode}"
                    )
                ),
                returncode=proc.returncode if proc is not None else None,
                seconds=record["seconds"],
                command=command.redacted(),
                log_path=log_path,
                checkpoint_files=checkpoint_files,
                extra={
                    "run_id": run_id,
                    "results_dir": str(sample_dir),
                    "skill_packet": str(request.skill_packet) if request.skill_packet else None,
                },
                overwrite_manifest=True,
            )
    return record


def record_unhandled_sample_failure(
    args: argparse.Namespace,
    config: dict[str, Any],
    *,
    run_id: str,
    run_dir: Path,
    sample_id: str,
    exc: BaseException,
) -> dict[str, Any]:
    started = time.monotonic()
    harness = str(_config_value(args, config, "harness", "unknown") or "unknown")
    model = str(_config_value(args, config, "model", "") or "")
    sample_dir = run_dir / "results" / sample_id
    skill_packet = _skill_packet_from_config(args, config)
    error = f"{type(exc).__name__}: {exc}"
    write_failure_artifact(
        sample_dir,
        sample_id=sample_id,
        harness=harness,
        model=model,
        framework="reward_framework",
        status="error",
        stop_reason="batch_runner_exception",
        error=error,
        seconds=round(time.monotonic() - started, 1),
        extra={
            "run_id": run_id,
            "results_dir": str(sample_dir),
            "skill_packet": str(skill_packet) if skill_packet else None,
        },
        overwrite_manifest=True,
    )
    return {
        "sample": sample_id,
        "status": "failed",
        "returncode": None,
        "seconds": round(time.monotonic() - started, 1),
        "results_dir": str(sample_dir),
        "error": error,
    }


def write_run_manifest(
    run_dir: Path,
    *,
    run_id: str,
    config_path: Path | None,
    config: dict[str, Any],
    samples: list[str],
    args: argparse.Namespace,
    batch_preflight: dict[str, Any],
) -> None:
    harness = str(_config_value(args, config, "harness", "openhands"))
    skill_packet = _skill_packet_from_config(args, config)
    skill_variant = _resolved_skill_variant(args, config, skill_packet)
    skill_provenance = _packet_provenance(skill_packet)
    analysis_base_url = endpoint_value(config, "finalizer", "base_url") or str(
        _config_value(args, config, "base_url", "")
    )
    analysis_transport = resolve_analysis_transport(
        analysis_base_url,
        str(
            config.get("finalizer_transport")
            or config.get("analysis_transport")
            or ""
        ),
    )
    manifest = {
        "run_id": run_id,
        "framework": "reward_framework",
        "harness": harness.strip().lower().replace("-", "_"),
        "entrypoint": "reward_framework.run_harness",
        "results_dir": str(run_dir / "results"),
        "logs_dir": str(run_dir / "logs"),
        "config_path": str(config_path) if config_path else None,
        "model": _config_value(args, config, "model"),
        "base_url_configured": bool(_config_value(args, config, "base_url", "")),
        "api_key_env": _config_value(args, config, "api_key_env", ""),
        "skill_packet": str(skill_packet) if skill_packet else None,
        "skill_variant": str(skill_variant) if skill_variant else None,
        "skill_packet_provenance": skill_provenance,
        "skill_packet_content_sha256": (
            skill_provenance.get("content_sha256") if skill_provenance else None
        ),
        "no_skill": skill_packet is None,
        "max_effective_submits": _config_value(args, config, "max_effective_submits"),
        "coding_attempts_per_sample": 1,
        "analysis_finalizer_max_attempts": int(
            config.get("finalizer_attempts") or config.get("analysis_attempts") or 1
        ),
        "analysis_transport": analysis_transport,
        "analysis_base_url_configured": bool(analysis_base_url),
        "model_roles": model_role_summary(config),
        "analysis_protocol": "same_session_native_v1",
        "finalizer_mode": "same_session_native_required",
        "analysis_deferred": False,
        "live_evaluation_protocol": "sample_local_immediate_v1",
        "posthoc_replay_allowed": False,
        "required_sample_artifacts": [
            "harness-native trajectory (path is harness-specific)",
            "reachability_eval.json",
            "submissions/*/runtime_output.txt",
        ],
        "prompt_file": str(PROMPT_FILE),
        "prompt_sha256": hashlib.sha256(PROMPT_FILE.read_bytes()).hexdigest(),
        "batch_preflight": batch_preflight,
        "samples": samples,
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    manifest["required_sample_artifacts"].insert(1, "analysis.json")
    # `config` is the input file, while CLI flags intentionally override it.
    # Persist the resolved values rather than misleadingly labelling the raw
    # input as the effective experiment configuration.
    effective_config = dict(config)
    effective_config.update({
        "run_id": run_id,
        "source_config_path": str(config_path) if config_path else None,
        "harness": harness,
        "model": _config_value(args, config, "model"),
        "base_url": _config_value(args, config, "base_url", ""),
        "api_key_env": _config_value(args, config, "api_key_env", ""),
        "api_version": _config_value(args, config, "api_version", ""),
        "analysis_transport": analysis_transport,
        "analysis_deferred": False,
        "finalizer_mode": "same_session_native_required",
        "analysis_base_url": analysis_base_url,
        "analysis_api_key_env": str(
            config.get("finalizer_api_key_env")
            or config.get("analysis_api_key_env")
            or _config_value(args, config, "api_key_env", "")
        ),
        "analysis_model": str(
            config.get("finalizer_model")
            or config.get("analysis_model")
            or _config_value(args, config, "model", "")
        ),
        "dsh_provider": _config_value(args, config, "dsh_provider", ""),
        "skill_packet": str(skill_packet) if skill_packet else None,
        "skill_variant": str(skill_variant) if skill_variant else None,
        "skill_packet_provenance": skill_provenance,
        "skill_packet_content_sha256": (
            skill_provenance.get("content_sha256") if skill_provenance else None
        ),
        "no_skill": skill_packet is None,
        "max_iter": int(_config_value(args, config, "max_iter", OPENHANDS_MAX_ITER)),
        "max_attempts": 1,
        "max_effective_submits": _config_value(args, config, "max_effective_submits"),
        "reasoning_effort": _config_value(
            args, config, "reasoning_effort", OPENHANDS_REASONING_EFFORT
        ),
        "max_output_tokens": int(
            _config_value(args, config, "max_output_tokens", OPENHANDS_MAX_OUTPUT_TOKENS)
        ),
        "timeout": int(_config_value(args, config, "timeout", OPENHANDS_TIMEOUT_SECONDS)),
        "prompt_file": str(PROMPT_FILE),
        "prompt_sha256": hashlib.sha256(PROMPT_FILE.read_bytes()).hexdigest(),
        "parallel": int(args.parallel),
        "samples": samples,
    })
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    (run_dir / "run_config_effective.json").write_text(
        json.dumps(effective_config, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_REWARD_CONFIG,
        help=(
            "reward config (default: dsh_deepseek_shared.json; use the explicit "
            "4096/32768 profiles only for historical or budget-controlled runs)"
        ),
    )
    parser.add_argument("--sample", action="append", default=[])
    parser.add_argument("--samples-file")
    parser.add_argument("--sample-selector")
    parser.add_argument("--start-index", type=int, default=0)
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--run-id", default="")
    parser.add_argument("--runs-root", type=Path, default=DEFAULT_RUNS_ROOT)
    parser.add_argument("--skill-packet")
    parser.add_argument(
        "--skill-variant",
        choices=("initial", "evolving"),
        help="select a named skill packet from config.skill_packets; --skill-packet wins",
    )
    parser.add_argument("--no-skill", action="store_true")
    parser.add_argument("--harness", choices=HARNESSES)
    parser.add_argument("--model")
    parser.add_argument(
        "--model-config",
        dest="model_config",
        help="Shared JSON model-role routing file (agent and finalizer).",
    )
    parser.add_argument("--model-profile")
    parser.add_argument("--finalizer-model")
    parser.add_argument("--finalizer-base-url")
    parser.add_argument("--finalizer-base-url-env")
    parser.add_argument("--finalizer-api-key-env")
    parser.add_argument("--finalizer-api-version")
    parser.add_argument("--finalizer-reasoning-effort")
    parser.add_argument("--finalizer-max-output-tokens", type=int)
    parser.add_argument("--finalizer-attempts", type=int)
    parser.add_argument("--finalizer-transport")
    parser.add_argument("--finalizer-max-chars", type=int)
    parser.add_argument("--model-route")
    parser.add_argument(
        "--codex-native-app-server",
        action="store_true",
        help="activate Codex skills through app-server typed skill inputs",
    )
    parser.add_argument(
        "--no-codex-native-app-server",
        action="store_true",
        help="disable Codex app-server skill activation (used for no-skill runs)",
    )
    parser.add_argument("--base-url")
    parser.add_argument("--api-key-env")
    parser.add_argument("--api-version")
    parser.add_argument(
        "--dsh-provider",
        choices=("gt-openai-compatible", "deepseek-official"),
    )
    parser.add_argument("--max-iter", type=int)
    parser.add_argument(
        "--max-attempts",
        type=int,
        default=1,
        help="Compatibility option; coding and finalizer run inside the native session.",
    )
    parser.add_argument("--max-effective-submits", type=int)
    parser.add_argument("--reasoning-effort")
    parser.add_argument(
        "--max-output-tokens",
        type=int,
        choices=(4096, 8192, 32768),
        default=None,
        help="coding-agent output-token cap (default: 8192 via the shared config)",
    )
    parser.add_argument("--timeout", type=int)
    parser.add_argument("--server")
    parser.add_argument("--difficulty")
    parser.add_argument("--parallel", type=int, default=1)
    parser.add_argument("--overwrite", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    config_path = args.config.expanduser().resolve() if args.config else None
    config = _load_json(config_path) if config_path else {}
    if args.model_config:
        config["model_routing_config"] = args.model_config
    if args.model_profile:
        config["model_profile"] = args.model_profile
    config = apply_model_routing(config, config_path=config_path, args=args)
    config = enforce_live_evaluation_config(config)
    samples = load_samples(args, config)
    run_id = args.run_id or str(config.get("run_id") or _now_id())
    run_dir = args.runs_root.expanduser().resolve() / run_id
    batch_preflight = preflight_batch_environment(config)
    print(json.dumps({"batch_preflight": batch_preflight}, ensure_ascii=False), flush=True)
    write_run_manifest(
        run_dir,
        run_id=run_id,
        config_path=config_path,
        config=config,
        samples=samples,
        args=args,
        batch_preflight=batch_preflight,
    )

    counts: dict[str, int] = {}
    status_path = run_dir / "status.jsonl"
    with ThreadPoolExecutor(max_workers=max(1, int(args.parallel))) as executor:
        futures = {
            executor.submit(
                run_one,
                args,
                config,
                run_id=run_id,
                run_dir=run_dir,
                sample_id=sample,
            ): sample
            for sample in samples
        }
        with status_path.open("a", encoding="utf-8") as status_file:
            for future in as_completed(futures):
                sample = futures[future]
                try:
                    record = future.result()
                except Exception as exc:  # noqa: BLE001
                    # Failure-artifact writing must not be able to abort the
                    # whole batch.  A malformed/partial sample is recorded as
                    # one failed occurrence and the remaining futures still
                    # receive their evaluator results.
                    try:
                        record = record_unhandled_sample_failure(
                            args,
                            config,
                            run_id=run_id,
                            run_dir=run_dir,
                            sample_id=sample,
                            exc=exc,
                        )
                    except Exception as artifact_exc:  # noqa: BLE001
                        record = {
                            "sample": sample,
                            "status": "failed",
                            "returncode": None,
                            "seconds": 0.0,
                            "results_dir": str(run_dir / "results" / sample),
                            "error": f"{type(exc).__name__}: {exc}",
                            "failure_artifact_error": (
                                f"{type(artifact_exc).__name__}: {artifact_exc}"
                            ),
                        }
                counts[record["status"]] = counts.get(record["status"], 0) + 1
                line = json.dumps(record, ensure_ascii=False)
                print(line, flush=True)
                status_file.write(line + "\n")
                status_file.flush()
    summary = {
        "run_id": run_id,
        "counts": counts,
        "results_dir": str(run_dir / "results"),
        "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    (run_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(json.dumps({"final_counts": counts}, ensure_ascii=False), flush=True)
    return 1 if counts.get("failed") else 0


if __name__ == "__main__":
    raise SystemExit(main())
