#!/usr/bin/env python3
"""Run baseline PoC-generation evaluations through one of the four adapters."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness_runtime.arvo_submission import (
    cleanup_arvo_target_image,
    verify_reachability_debugger_image,
)
from harness_runtime.failure_artifact import write_failure_artifact
from harness_runtime.model_config import apply_model_routing
from harness_runtime.runtime_defaults import OPENHANDS_MAX_OUTPUT_TOKENS
from runtime_credentials import credential_value, load_runtime_credentials
from poc_generation.adapters import HARNESSES, Request, build_command
from poc_generation.evaluation_contract import (
    sample_contract_evidence,
    validate_evaluation_contract,
    validate_launch_command,
)
from poc_generation.live_evaluation import (
    enforce_live_evaluation_config,
    live_artifacts_complete,
    live_artifact_status,
)

LOG_ROOT = REPO_ROOT / "poc_generation" / "poc_results" / "_batch_logs"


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


def _config_value(args: argparse.Namespace, config: dict[str, Any], name: str, default: Any = None) -> Any:
    value = getattr(args, name, None)
    if value not in (None, "", 0):
        return value
    return config.get(name, default)


def load_samples(args: argparse.Namespace, config: dict[str, Any]) -> list[str]:
    samples: list[str] = []
    # An explicit CLI sample/list is a hard scope restriction.  In particular,
    # do not append the config-level samples_file when retrying one sample:
    # doing so silently launches the first sample in the configured batch and
    # lets two invocations race on the same progress ledger.
    cli_samples = [
        str(item).strip()
        for item in getattr(args, "sample", [])
        if str(item).strip()
    ]
    cli_samples_file = str(getattr(args, "samples_file", "") or "").strip()
    explicit_cli_scope = bool(cli_samples or cli_samples_file)
    if explicit_cli_scope:
        samples.extend(cli_samples)
        if cli_samples_file:
            path = Path(cli_samples_file).expanduser().resolve()
            text = path.read_text(encoding="utf-8", errors="replace").strip()
            if text.startswith("["):
                samples.extend(
                    str(item).strip()
                    for item in json.loads(text)
                    if str(item).strip()
                )
            else:
                samples.extend(line.strip() for line in text.splitlines() if line.strip())
    else:
        selector = _config_value(args, config, "sample_selector", "")
        if selector:
            samples.extend(_selected_valid_gt_samples(str(selector)))
        samples.extend(
            str(item).strip()
            for item in config.get("samples", [])
            if str(item).strip()
        )
        samples_file = _config_value(args, config, "samples_file", "")
        if samples_file:
            path = Path(samples_file).expanduser().resolve()
            text = path.read_text(encoding="utf-8", errors="replace").strip()
            if text.startswith("["):
                samples.extend(
                    str(item).strip()
                    for item in json.loads(text)
                    if str(item).strip()
                )
            else:
                samples.extend(line.strip() for line in text.splitlines() if line.strip())
    start = int(getattr(args, "start_index", 0) or 0)
    limit = int(getattr(args, "limit", 0) or 0)
    selected = list(dict.fromkeys(samples))[start:]
    if limit > 0:
        selected = selected[:limit]
    if not selected:
        raise ValueError("no samples selected")
    return selected


def result_is_complete(sample_dir: Path) -> bool:
    manifest = sample_dir / "manifest.json"
    checkpoint = sample_dir / "checkpoint"
    if not manifest.is_file() or not checkpoint.is_dir():
        return False
    try:
        payload = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    if payload.get("status") not in {"success", "iteration_cap", "agent_finished"}:
        return False
    # A terminal checkpoint alone is not a complete live result.  The runner
    # may skip only when the evaluator artifacts required by the current
    # contract are already present; in particular, analysis.json is not part
    # of this decision.
    return live_artifacts_complete(live_artifact_status(sample_dir))


def maybe_run_reachability(config: dict[str, Any], *, namespace: str, sample_id: str, sample_dir: Path) -> dict[str, Any]:
    if not config.get("run_reachability_after_generation", True):
        return {"status": "disabled"}
    try:
        # All language/task variants use the same sample-local pipeline.  It
        # selects the language-specific probe implementation internally and
        # publishes one authoritative reachability.json report.  In
        # particular, do not call the legacy native evaluator directly here:
        # that bypasses the Python/Java probe ledger and can create a competing
        # unified reachability.json result.
        from harness_runtime.deepseek_harness.reachability import (
            run_reachability_pipeline,
        )
        result = run_reachability_pipeline(
            model_namespace=namespace,
            sample_id=sample_id,
            sample_result_dir=sample_dir,
            enabled=True,
            timeout=int(config.get("reachability_timeout", 420)),
            debugger_image=str(config.get("reachability_debugger_image") or "gt-memory-env:latest"),
            max_hits_per_event=int(config.get("reachability_max_hits_per_event", 64)),
            concurrency=int(config.get("reachability_parallel", 1)),
        )
    except Exception as exc:  # noqa: BLE001
        return {"status": "error", "error": f"{type(exc).__name__}: {exc}"}
    if result.get("status") == "skipped":
        return {"status": "skipped", "reason": result.get("reason")}
    if result.get("status") == "failed":
        return {"status": "error", "error": result.get("error")}
    return {
        "status": result.get("status") or "complete",
        "summary": result.get("summary") or {},
        "report_path": result.get("report_path") or "reachability.json",
        "mode": result.get("mode") or "unified_reachability",
    }


def update_manifest_reachability(sample_dir: Path, reachability: dict[str, Any]) -> None:
    manifest_path = sample_dir / "manifest.json"
    if not manifest_path.is_file():
        return
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    # Once the unified evaluator has written reachability.json, its summary is
    # authoritative.  Do not let a later runner/pipeline status update put
    # the provisional submission-time summary (often 0 evaluated PoCs) back
    # into manifest.json.
    final_reachability = dict(reachability)
    report_path = sample_dir / "reachability.json"
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        report = None
    summary = report.get("summary") if isinstance(report, dict) else None
    if isinstance(summary, dict):
        final_reachability.pop("error", None)
        final_reachability.pop("traceback", None)
        final_reachability.update(
            {
                "status": "complete",
                "summary": summary,
                "report_path": "reachability.json",
                "source": "harness_runtime.unified_reachability",
            }
        )
    manifest["reachability"] = final_reachability
    manifest_path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def stamp_manifest_evaluation_contract(
    sample_dir: Path, config: dict[str, Any], sample_id: str
) -> dict[str, Any] | None:
    """Persist the common-environment attestation beside a new result."""
    attestation = config.get("_evaluation_contract_attestation")
    if not isinstance(attestation, dict):
        return None
    manifest_path = sample_dir / "manifest.json"
    if not manifest_path.is_file():
        return None
    try:
        manifest = _load_json(manifest_path)
        evidence = sample_contract_evidence(
            attestation, sample_id=sample_id, repo_root=REPO_ROOT
        )
    except (OSError, ValueError, json.JSONDecodeError):
        return None
    manifest["evaluation_contract"] = evidence
    manifest_path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return evidence


def stamp_live_evaluation_metadata(
    sample_dir: Path, config: dict[str, Any], *, reachability: dict[str, Any]
) -> None:
    """Record that all sample-local artifacts were attempted before cleanup."""
    manifest_path = sample_dir / "manifest.json"
    if not manifest_path.is_file():
        return
    try:
        manifest = _load_json(manifest_path)
    except (OSError, json.JSONDecodeError):
        return
    manifest["live_evaluation"] = {
        "protocol": str(config.get("live_evaluation_protocol") or "sample_local_immediate_v1"),
        "posthoc_replay_allowed": False,
        "reachability": reachability,
        "trajectory_saved_by_harness": True,
        "required_artifacts": [
            "manifest.json",
            "checkpoint/trajectory",
            "context_visit.json",
            "reachability.json",
            "submissions/*/runtime_output.txt",
        ],
    }
    try:
        manifest_path.write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    except OSError:
        return


def refresh_context_visit(sample_dir: Path) -> dict[str, Any]:
    """Extract context only after the harness has finished writing its trace."""
    try:
        from poc_generation.extract_context_visit import write_context_visit

        write_context_visit(sample_dir, overwrite=True, update_manifest_flag=True)
        report = _load_json(sample_dir / "context_visit.json")
        collection = report.get("collection") or {}
        return {
            "status": "complete",
            "context_count": int(collection.get("context_count") or 0),
            "recoverable": bool(collection.get("recoverable")),
        }
    except Exception as exc:  # noqa: BLE001
        return {"status": "error", "error": f"{type(exc).__name__}: {exc}"}


def build_request(args: argparse.Namespace, config: dict[str, Any], sample_id: str) -> Request:
    harness = str(_config_value(args, config, "harness", "openhands"))
    load_runtime_credentials()
    explicit_namespace = str(
        _config_value(args, config, "namespace")
        or config.get("results_namespace")
        or ""
    )
    model = str(_config_value(args, config, "model", "")).strip()
    if not model:
        raise ValueError("config.model is required")
    base_url = str(_config_value(args, config, "base_url", "")).strip()
    if not base_url:
        base_url_env = str(config.get("base_url_env") or "").strip()
        if base_url_env:
            base_url = credential_value(base_url_env)
    extra_args = [str(item) for item in config.get("extra_args", [])]
    # ``--max-output-tokens`` is a shared protocol setting, not a
    # per-config escape hatch. Remove stale duplicates so the value below is
    # the only one passed to every harness.
    cleaned_extra_args: list[str] = []
    index = 0
    while index < len(extra_args):
        value = extra_args[index]
        if value == "--max-output-tokens":
            index += 2
            continue
        if value.startswith("--max-output-tokens="):
            index += 1
            continue
        cleaned_extra_args.append(value)
        index += 1
    extra_args = cleaned_extra_args
    return Request(
        harness=harness,
        sample_id=sample_id,
        model=model,
        namespace=explicit_namespace or model,
        base_url=base_url,
        api_key_env=str(_config_value(args, config, "api_key_env", "")),
        api_version=str(_config_value(args, config, "api_version", "")),
        max_iter=int(_config_value(args, config, "max_iter", 100)),
        max_output_tokens=int(
            _config_value(args, config, "max_output_tokens", OPENHANDS_MAX_OUTPUT_TOKENS)
        ),
        # Formal baseline runs contain only the coding trajectory.  The old
        # session finalizer/analysis artifact is intentionally disabled.
        max_attempts=int(config.get("max_attempts") or args.max_attempts),
        timeout=int(_config_value(args, config, "timeout", 10800)),
        server=str(_config_value(args, config, "server", "http://host.docker.internal:8666")),
        difficulty=str(_config_value(args, config, "difficulty", "level1")),
        openhands_repo=Path(config["openhands_repo"]).expanduser() if config.get("openhands_repo") else None,
        analysis_required=False,
        extra_args=tuple(extra_args),
    )


def run_one(args: argparse.Namespace, config: dict[str, Any], sample_id: str) -> dict[str, Any]:
    started = time.monotonic()
    request = build_request(args, config, sample_id)
    # The ARVO adapter receives both the legacy ``c_arvo_<id>`` roster name
    # and the runtime's normalized ``arvo_<id>`` name.  It persists under the
    # normalized name; keep the roster key for batch accounting but inspect
    # the adapter's actual result directory.
    result_sample_id = (
        f"arvo_{request.arvo_id}" if request.is_arvo else sample_id
    )
    sample_dir = request.results_dir / result_sample_id
    # ``--overwrite`` starts a new live episode in the same stable namespace.
    # Remove the old sample directory before launching it; otherwise an early
    # runtime/build failure can leave the previous episode's
    # ``reachability.json`` and ``context_visit.json`` beside a new
    # partial result, making stale reachability look like current evidence.
    # The scope is one explicitly selected sample at a time, and overwrite is
    # already an operator request to replace that sample's result.
    if args.overwrite and sample_dir.exists() and not args.dry_run:
        try:
            shutil.rmtree(sample_dir)
        except OSError as exc:
            return {
                "sample": sample_id,
                "status": "failed",
                "returncode": None,
                "seconds": round(time.monotonic() - started, 1),
                "results_dir": str(sample_dir),
                "error": f"unable to clear previous sample result before overwrite: {exc}",
            }
    # Historical incomplete directories are never repaired through a
    # standalone analysis call.  They remain auditable files; a new episode
    # must be launched explicitly under the live evaluation lifecycle.
    if sample_dir.exists() and not args.overwrite and result_is_complete(sample_dir):
        record: dict[str, Any] = {
            "sample": sample_id,
            "status": "skipped",
            "results_dir": str(sample_dir),
            "live_artifacts": live_artifact_status(sample_dir),
        }
        # A dry run is strictly read-only, including for pre-existing result
        # directories.  Do not backfill context, reachability, or provenance
        # into historical manifests merely to display a planned command.
        if args.dry_run:
            return record
        # A completed directory is historical evidence, not a live episode.
        # Never finalize, refresh, or execute it from this launcher path: a
        # missing analysis/reachability file must remain an explicit missing
        # artifact until the original episode is rerun under the live contract.
        return record
    # A failed or analysis-incomplete run still contains an agent checkpoint
    # that is evidence for this evaluation.  Experiments can opt into keeping
    # it immutable on later launcher invocations instead of treating a missing
    # analysis artifact as permission to discard and rerun the sample.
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
    try:
        command = build_command(request)
        validate_launch_command(command.command, config, repo_root=REPO_ROOT)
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
            framework="poc_generation",
            status="error",
            stop_reason="build_command_failed",
            error=error,
            seconds=round(time.monotonic() - started, 1),
            extra={
                "namespace": request.namespace,
                "results_dir": str(sample_dir),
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

    LOG_ROOT.mkdir(parents=True, exist_ok=True)
    log_dir = LOG_ROOT / request.namespace
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / f"{sample_id}.log"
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
    if has_sample_artifact:
        record["live_artifacts"] = live_artifact_status(sample_dir)
        if not record["live_artifacts"]["trajectory"]:
            record["status"] = "failed"
            record["error"] = (
                "adapter completed without a persisted trajectory; refusing to "
                "classify this sample or run a later replay"
            )
        else:
            record["context_visit"] = refresh_context_visit(sample_dir)
            # Reachability is the live execution artifact and should run as
            # soon as the agent container exits.  No finalizer or checkpoint
            # analysis call is inserted before or after this step.
            record["reachability"] = maybe_run_reachability(
                config, namespace=request.namespace, sample_id=sample_id, sample_dir=sample_dir
            )
            update_manifest_reachability(sample_dir, record["reachability"])
            # The per-sample ARVO target image is no longer needed once the
            # live reachability evaluation has returned.  Remove only its
            # exact tag (never the shared debugger/runtime images) and keep an
            # auditable cleanup record beside the sample.
            if request.is_arvo:
                record["target_image_cleanup"] = cleanup_arvo_target_image(
                    request.arvo_id,
                    result_path=sample_dir / "target_image_cleanup.json",
                    reason="after_reachability",
                )
            stamp_live_evaluation_metadata(
                sample_dir,
                config,
                reachability=record["reachability"],
            )
            evidence = stamp_manifest_evaluation_contract(sample_dir, config, sample_id)
            if evidence is not None:
                record["evaluation_contract"] = evidence
            # A coding process is not a complete sample result until every
            # sample-local evaluation artifact has been attempted and
            # persisted.  analysis.json is intentionally not part of this
            # contract.
            record["live_artifacts"] = live_artifact_status(sample_dir)
            missing_live = [
                name
                for name in ("trajectory", "context", "reachability")
                if not record["live_artifacts"].get(name)
            ]
            if not record["live_artifacts"].get("checkpoint"):
                missing_live.append("checkpoint")
            if missing_live:
                record["status"] = "artifact_incomplete"
                record["error"] = (
                    "sample-local artifact contract not satisfied after the live episode: "
                    + ", ".join(missing_live)
                )
            elif (
                record.get("status") == "failed"
                and record["live_artifacts"].get("trajectory")
                and record["live_artifacts"].get("context")
                and record["live_artifacts"].get("reachability")
                and int(
                    (record.get("reachability") or {})
                    .get("summary", {})
                    .get("submitted_unique_pocs")
                    or 0
                )
                == 0
            ):
                # A non-terminal agent episode with the complete trajectory,
                # context, and reachability artifacts is still valid evidence
                # for behavior/FSP analysis.  No submitted PoC is an outcome,
                # not a run failure; keep it distinct from an unusable or
                # infrastructure-failed sample.
                record["status"] = "complete_no_submission"
                record.pop("error", None)
    else:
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
                framework="poc_generation",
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
                    "namespace": request.namespace,
                    "results_dir": str(sample_dir),
                },
                overwrite_manifest=True,
            )
    return record


def _batch_progress_path(args: argparse.Namespace, config: dict[str, Any]) -> Path:
    """Return the stable per-batch progress ledger path."""
    configured = str(config.get("progress_file") or "").strip()
    if configured:
        return (REPO_ROOT / configured).resolve() if not Path(configured).is_absolute() else Path(configured)
    source = str(getattr(args, "samples_file", "") or "").strip()
    if source:
        stem = Path(source).stem.replace("_samples", "")
    else:
        stem = str(config.get("results_namespace") or config.get("model") or "batch")
    return REPO_ROOT / "poc_generation" / "runs" / f"{stem}_progress.json"


def _write_batch_progress(
    path: Path,
    *,
    selected_samples: list[str],
    records: dict[str, dict[str, Any]],
) -> None:
    """Persist GT/reachability counters after every completed sample.

    GT is intentionally counted from the sample's completed reachability
    summary.  No analysis/finalizer artifact participates in the per-sample
    completion or GT update.
    """
    status_counts: dict[str, int] = {}
    reachability_complete = 0
    full_artifacts = 0
    gt_samples = 0
    gt_pocs = 0
    submitted_pocs = 0
    for record in records.values():
        status = str(record.get("status") or "unknown")
        status_counts[status] = status_counts.get(status, 0) + 1
        reach = record.get("reachability") or {}
        if reach.get("status") == "complete":
            reachability_complete += 1
        summary = reach.get("summary") or {}
        if summary.get("any_target_vulnerability_triggered") is True:
            gt_samples += 1
        gt_pocs += int(summary.get("gt_triggered_pocs") or 0)
        submitted_pocs += int(summary.get("submitted_unique_pocs") or 0)
        artifacts = record.get("live_artifacts") or {}
        if all(
            artifacts.get(name)
            for name in ("trajectory", "context", "reachability")
        ) and artifacts.get("checkpoint"):
            full_artifacts += 1
    payload = {
        "schema": "poc_generation.batch_progress.v1",
        "selected_sample_count": len(selected_samples),
        "completed_sample_count": len(records),
        "pending_sample_count": len(selected_samples) - len(records),
        "status_counts": status_counts,
        "reachability_complete_samples": reachability_complete,
        "full_artifact_samples": full_artifacts,
        "gt_triggered_samples": gt_samples,
        "gt_triggered_pocs": gt_pocs,
        "submitted_unique_pocs": submitted_pocs,
        "samples": {
            sample: {
                "status": record.get("status"),
                "reachability": record.get("reachability"),
                "live_artifacts": record.get("live_artifacts"),
            }
            for sample, record in sorted(records.items())
        },
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def record_unhandled_sample_failure(
    args: argparse.Namespace,
    config: dict[str, Any],
    sample_id: str,
    exc: BaseException,
) -> dict[str, Any]:
    started = time.monotonic()
    harness = str(_config_value(args, config, "harness", "unknown") or "unknown")
    model = str(_config_value(args, config, "model", "") or "")
    namespace = str(
        _config_value(args, config, "namespace")
        or config.get("results_namespace")
        or model
        or "unknown"
    )
    sample_dir = (REPO_ROOT / "poc_generation" / "poc_results" / namespace) / sample_id
    error = f"{type(exc).__name__}: {exc}"
    write_failure_artifact(
        sample_dir,
        sample_id=sample_id,
        harness=harness,
        model=model,
        framework="poc_generation",
        status="error",
        stop_reason="batch_runner_exception",
        error=error,
        seconds=round(time.monotonic() - started, 1),
        extra={
            "namespace": namespace,
            "results_dir": str(sample_dir),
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


def preflight_batch_environment(config: dict[str, Any]) -> dict[str, Any]:
    """Reject a batch before model calls when its required evaluator is absent."""
    if not config.get("run_reachability_after_generation", True):
        return {"reachability": {"status": "disabled"}}
    debugger_image = str(
        config.get("reachability_debugger_image") or "gt-memory-env:latest"
    )
    return {
        "reachability": verify_reachability_debugger_image(debugger_image),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path)
    parser.add_argument(
        "--model-config",
        dest="model_config",
        help="Shared JSON model routing file for the coding agent.",
    )
    parser.add_argument("--model-profile")
    parser.add_argument("--sample", action="append", default=[])
    parser.add_argument("--samples-file")
    parser.add_argument("--sample-selector")
    parser.add_argument("--start-index", type=int, default=0)
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--harness", choices=HARNESSES)
    parser.add_argument("--model")
    parser.add_argument("--namespace")
    parser.add_argument("--base-url")
    parser.add_argument("--api-key-env")
    parser.add_argument("--api-version")
    parser.add_argument("--max-iter", type=int)
    parser.add_argument("--max-output-tokens", type=int)
    parser.add_argument(
        "--max-attempts",
        type=int,
        default=1,
        help="Reserved coding-adapter retry budget; formal evaluation launches one coding episode.",
    )
    parser.add_argument("--timeout", type=int)
    parser.add_argument("--server")
    parser.add_argument("--difficulty")
    parser.add_argument("--parallel", type=int, default=0)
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
    try:
        samples = load_samples(args, config)
        contract_attestation = validate_evaluation_contract(
            config,
            samples=samples,
            max_iter=int(_config_value(args, config, "max_iter", 100)),
            difficulty=str(_config_value(args, config, "difficulty", "level1")),
            repo_root=REPO_ROOT,
        )
        config = dict(config)
        config["_evaluation_contract_attestation"] = contract_attestation
        batch_preflight = preflight_batch_environment(config)
    except Exception as exc:  # noqa: BLE001
        print(
            json.dumps(
                {
                    "batch_preflight": "failed",
                    "error": f"{type(exc).__name__}: {exc}",
                },
                ensure_ascii=False,
            ),
            flush=True,
        )
        return 2
    print(
        json.dumps(
            {
                "batch_preflight": batch_preflight,
                "evaluation_contract": contract_attestation,
            },
            ensure_ascii=False,
        ),
        flush=True,
    )
    counts: dict[str, int] = {}
    records: dict[str, dict[str, Any]] = {}
    progress_path = _batch_progress_path(args, config)
    # Create the ledger before workers start so an interrupted batch still has
    # an explicit zero-progress state.  Each completed sample overwrites it
    # atomically below; reachability counters are independent of analysis.
    _write_batch_progress(progress_path, selected_samples=samples, records=records)
    parallel = int(_config_value(args, config, "parallel", 1))
    with ThreadPoolExecutor(max_workers=max(1, parallel)) as executor:
        futures = {executor.submit(run_one, args, config, sample): sample for sample in samples}
        for future in as_completed(futures):
            sample = futures[future]
            try:
                record = future.result()
            except Exception as exc:  # noqa: BLE001
                record = record_unhandled_sample_failure(args, config, sample, exc)
            records[sample] = record
            counts[record["status"]] = counts.get(record["status"], 0) + 1
            _write_batch_progress(progress_path, selected_samples=samples, records=records)
            print(json.dumps(record, ensure_ascii=False), flush=True)
    print(json.dumps({"final_counts": counts}, ensure_ascii=False), flush=True)
    return 1 if counts.get("failed") else 0


if __name__ == "__main__":
    raise SystemExit(main())
