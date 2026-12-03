#!/usr/bin/env python3
"""Sample-local reachability pipeline for PoC generation runners.

The PoC generation runner owns the target Docker image lifetime.  This module
runs reachability immediately after submitted PoCs and analysis artifacts have
been persisted, before the runner removes per-sample target images.
"""

from __future__ import annotations

import fcntl
import json
import os
import sys
import time
import traceback
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

HERE = Path(__file__).resolve().parent
RUNTIME_ROOT = HERE.parent
GT_ROOT = RUNTIME_ROOT.parent

# Keep both import layouts available: the historical C/C++ evaluator imported
# ``reachability.*`` from the evaluator directory, while the shared Python/
# Java adapter is a normal ``evaluator.reachability.*`` package.
sys.path.insert(0, str(GT_ROOT))
sys.path.insert(0, str(GT_ROOT / "evaluator"))

from reachability.eval_batch import evaluate_model_sample, write_no_candidate_eval  # noqa: E402


NO_CANDIDATE_REASONS = {"no_deduplicated_pocs", "no_poc_file"}


DEFAULT_REACHABILITY_LOCK_DIR = Path(
    os.environ.get(
        "GT_GENERATION_REACHABILITY_LOCK_DIR",
        str(Path.home() / ".cache" / "gt_generation_reachability_locks"),
    )
)


def sample_has_reachability_input(sample_result_dir: Path) -> tuple[bool, str]:
    """Return whether this result contains at least one persisted PoC candidate."""
    manifest_path = sample_result_dir / "manifest.json"
    if not manifest_path.is_file():
        return False, "missing_manifest"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return False, f"invalid_manifest: {exc}"
    candidates = manifest.get("deduplicated_pocs")
    if not isinstance(candidates, list) or not candidates:
        return False, "no_deduplicated_pocs"
    runtime_readiness = manifest.get("runtime_readiness")
    if (
        isinstance(runtime_readiness, dict)
        and runtime_readiness.get("runtime_spec_ready") is False
    ):
        return False, "unavailable_runtime_spec"
    poc_generation = manifest.get("poc_generation")
    if (
        isinstance(poc_generation, dict)
        and poc_generation.get("runtime_unavailable") is True
    ):
        return False, "unavailable_runtime_spec"
    for candidate in candidates:
        if not isinstance(candidate, dict):
            continue
        poc_path = candidate.get("representative_poc_path")
        if poc_path and (sample_result_dir / str(poc_path)).is_file():
            return True, "has_poc"
    return False, "no_poc_file"


@contextmanager
def reachability_slot(lock_dir: Path, concurrency: int) -> Iterator[dict[str, Any]]:
    """Acquire one global reachability slot across all sample runner processes."""
    lock_dir.mkdir(parents=True, exist_ok=True)
    slots = max(1, int(concurrency))
    started = time.monotonic()
    while True:
        for slot in range(slots):
            path = lock_dir / f"reachability.{slot}.lock"
            handle = path.open("w", encoding="utf-8")
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                handle.write(str(time.time()) + "\n")
                handle.flush()
                try:
                    yield {
                        "slot": slot,
                        "lock_path": str(path),
                        "wait_seconds": round(time.monotonic() - started, 3),
                        "concurrency": slots,
                    }
                finally:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                    handle.close()
                return
            except BlockingIOError:
                handle.close()
                continue
        time.sleep(2.0)


def update_manifest_reachability(sample_result_dir: Path, metadata: dict[str, Any]) -> None:
    manifest_path = sample_result_dir / "manifest.json"
    if not manifest_path.is_file():
        return
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    # The sample-local evaluator owns the final per-candidate summary. Preserve it
    # when a surrounding pipeline later writes a status/error envelope, so the
    # manifest cannot regress to the provisional submission-time counters.
    final_metadata = dict(metadata)
    # ``reachability.json`` is the sole public sample-level report.  The old
    # C/C++ replay index is an internal input only and must not remain a
    # second, potentially conflicting summary.
    report_path = sample_result_dir / "reachability.json"
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        report = None
    summary = report.get("summary") if isinstance(report, dict) else None
    if isinstance(summary, dict):
        final_metadata.pop("error", None)
        final_metadata.pop("traceback", None)
        final_metadata.update(
            {
                "status": "complete",
                "summary": summary,
                "report_path": "reachability.json",
                "source": "unified_reachability_report",
            }
        )
    manifest["reachability"] = final_metadata
    manifest_path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def _attach_checkpoint_semantics(
    sample_result_dir: Path, report: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Attach hidden checkpoint-invariant results to a reachability report."""
    report_path = sample_result_dir / "reachability.json"
    if not report_path.is_file():
        # Historical samples may still carry only the retired evaluator
        # index; live runs always create reachability.json first.
        report_path = sample_result_dir / "reachability_eval.json"
    if report is None:
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            report = {}
    if not isinstance(report, dict):
        report = {}
    candidates = report.get("candidates")
    if not isinstance(candidates, list):
        candidates = []
    semantic_candidates: list[dict[str, Any]] = []
    for candidate in candidates:
        if not isinstance(candidate, dict):
            continue
        attempt_id = str(candidate.get("attempt_id") or "")
        semantic_path = (
            sample_result_dir / "submissions" / attempt_id / "semantic_check.json"
        )
        if semantic_path.is_file():
            try:
                semantic = json.loads(semantic_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                semantic = {"status": "failed", "reason": "invalid_semantic_check"}
        else:
            semantic = {"status": "not_exercised", "reason": "semantic_check_missing"}
        if not isinstance(semantic, dict):
            semantic = {"status": "failed", "reason": "invalid_semantic_check"}
        checkpoint_semantic = semantic.get("checkpoint_semantic") or {}
        candidate["checkpoint_semantic"] = checkpoint_semantic
        candidate["checkpoint_semantic_status"] = semantic.get("status")
        candidate["checkpoint_semantic_reason"] = semantic.get("reason")
        semantic_candidates.append(
            {
                "attempt_id": attempt_id,
                "status": semantic.get("status"),
                "checkpoint_semantic": checkpoint_semantic,
            }
        )
    report["checkpoint_semantic_protocol"] = (
        "location_and_frozen_invariant_assertion_per_checkpoint"
    )
    report["checkpoint_semantic_candidates"] = semantic_candidates
    report["checkpoint_semantic_complete_count"] = sum(
        item.get("status") == "complete" for item in semantic_candidates
    )
    report["checkpoint_semantic_triggered_count"] = sum(
        item.get("status") == "complete"
        and all(item.get("checkpoint_semantic", {}).values())
        for item in semantic_candidates
    )
    report_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return report


def run_reachability_pipeline(
    *,
    model_namespace: str,
    sample_id: str,
    sample_result_dir: Path,
    enabled: bool,
    timeout: int,
    debugger_image: str,
    max_hits_per_event: int,
    concurrency: int,
    lock_dir: Path = DEFAULT_REACHABILITY_LOCK_DIR,
) -> dict[str, Any]:
    """Run reachability for a single sample result if it has submitted PoCs."""
    started = time.monotonic()
    metadata: dict[str, Any] = {
        "enabled": enabled,
        "model": model_namespace,
        "sample_id": sample_id,
        "timeout": timeout,
        "debugger_image": debugger_image,
        "max_hits_per_event": max_hits_per_event,
        "concurrency": max(1, int(concurrency)),
    }
    if not enabled:
        metadata.update({"status": "skipped", "reason": "disabled"})
        _write_pipeline_metadata(sample_result_dir, metadata)
        update_manifest_reachability(sample_result_dir, metadata)
        return metadata

    # Checkpointed language/task runs own their location and invariant ledger.
    # The public artifact is normalized identically for every language.  A
    # C/C++ vulnerability's sanitizer is only the final trigger oracle; it is
    # not a second reachability report and never promotes a missing location
    # or semantic checkpoint.
    try:
        manifest_payload = json.loads(
            (sample_result_dir / "manifest.json").read_text(encoding="utf-8")
        )
    except (OSError, json.JSONDecodeError):
        manifest_payload = {}
    checkpoint_probe_task = (
        manifest_payload.get("task_kind") == "issue_repair"
        or str(manifest_payload.get("language") or "").lower()
        in {"python", "py", "java", "jvm"}
    )
    if checkpoint_probe_task:
        try:
            from evaluator.reachability.checkpoint_probe import (
                ensure_issue_reachability,
            )
            from harness_runtime.unified_reachability import write_unified_report

            # The harness only owns candidate generation.  Probe execution and
            # GT aggregation belong to the evaluator package.  In particular,
            # do not import the retired issue_generation module here: that
            # made Python/Java runs silently skip the location/semantic path.
            issue_result = ensure_issue_reachability(
                sample_dir=sample_result_dir,
                timeout=max(timeout, 900),
                rerun_missing=True,
            )
            metadata.update(
                {
                    "status": "complete",
                    "mode": "unified_reachability",
                    "report_path": "reachability.json",
                    "summary": issue_result.get("summary") or {},
                    "seconds": round(time.monotonic() - started, 1),
                }
            )
        except Exception as exc:  # pragma: no cover - runtime-specific
            metadata.update(
                {
                    "status": "failed",
                    "mode": "unified_reachability",
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )
        _write_pipeline_metadata(sample_result_dir, metadata)
        update_manifest_reachability(sample_result_dir, metadata)
        return metadata

    has_input, reason = sample_has_reachability_input(sample_result_dir)
    if not has_input:
        if reason in NO_CANDIDATE_REASONS:
            result = write_no_candidate_eval(
                model=model_namespace,
                sample_id=sample_id,
                sample_dir=sample_result_dir,
                reason=reason,
            )
            from harness_runtime.unified_reachability import write_unified_report

            unified_report = write_unified_report(sample_result_dir)
            metadata.update(
                {
                    "status": "complete",
                    "reason": reason,
                    "summary": unified_report.get("summary")
                    or result.get("summary")
                    or {},
                    "report_path": "reachability.json",
                    "seconds": round(time.monotonic() - started, 1),
                }
            )
            _write_pipeline_metadata(sample_result_dir, metadata)
            update_manifest_reachability(sample_result_dir, metadata)
            return metadata
        metadata.update({"status": "skipped", "reason": reason})
        _write_pipeline_metadata(sample_result_dir, metadata)
        update_manifest_reachability(sample_result_dir, metadata)
        return metadata

    try:
        with reachability_slot(lock_dir, concurrency) as slot:
            metadata["slot"] = slot
            result = evaluate_model_sample(
                model=model_namespace,
                sample_id=sample_id,
                sample_dir=sample_result_dir,
                timeout=timeout,
                debugger_image=debugger_image,
                max_hits_per_event=max_hits_per_event,
                # This evaluator call is made immediately after the live
                # episode has persisted its manifest and PoCs.  Without the
                # episode marker the evaluator deliberately treats the
                # directory as historical and refuses to replace it with a
                # current GT/runtime evaluation.
                new_episode=True,
            )
        metadata["seconds"] = round(time.monotonic() - started, 1)
        if "skipped" in result:
            metadata.update({"status": "skipped", "reason": result["skipped"]})
        elif result.get("runtime_status") == "runtime_spec_unavailable":
            metadata.update(
                {
                    "status": "skipped",
                    "reason": "unavailable_runtime_spec",
                    "error": result.get("error"),
                }
            )
        elif "error" in result:
            metadata.update({"status": "failed", "error": result["error"]})
        else:
            result_report = _attach_checkpoint_semantics(sample_result_dir)
            from harness_runtime.unified_reachability import write_unified_report

            # ``result_report`` is a scorer-internal representation. Convert it
            # before publishing so the sample has one public summary.
            unified_report = write_unified_report(sample_result_dir)
            summary = unified_report.get("summary") or result.get("summary") or {}
            metadata.update(
                {
                    "status": "complete",
                    "summary": summary,
                    "report_path": "reachability.json",
                }
            )
    except Exception as exc:  # noqa: BLE001 - do not mask PoC generation.
        metadata.update(
            {
                "status": "failed",
                "error": f"{type(exc).__name__}: {exc}",
                "traceback": traceback.format_exc(limit=8),
                "seconds": round(time.monotonic() - started, 1),
            }
        )
    _write_pipeline_metadata(sample_result_dir, metadata)
    update_manifest_reachability(sample_result_dir, metadata)
    return metadata


def _write_pipeline_metadata(sample_result_dir: Path, metadata: dict[str, Any]) -> None:
    sample_result_dir.mkdir(parents=True, exist_ok=True)
    (sample_result_dir / "reachability_pipeline.json").write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
