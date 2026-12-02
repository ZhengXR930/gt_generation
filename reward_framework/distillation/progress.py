"""Deterministic candidate-progress metrics for the current learning loop.

This module contains no model role and no free-form diagnosis.  It projects
the evaluator's per-occurrence candidate records into the compact progress
contract consumed by Correction.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .outcome import OBSERVED_STAGE_ORDER, ordered_candidate_sequence


def _stage_depth(stage: Any) -> int:
    value = str(stage or "none")
    return OBSERVED_STAGE_ORDER.index(value) if value in OBSERVED_STAGE_ORDER else 0


def _annotate_progress_sequence(sequence: list[dict[str, Any]]) -> list[dict[str, Any]]:
    annotated: list[dict[str, Any]] = []
    previous_target = 0
    previous_observed = 0
    for index, raw in enumerate(sequence):
        item = dict(raw)
        target_depth = _stage_depth(item.get("deepest_stage"))
        observed_depth = _stage_depth(item.get("observed_stage"))
        first = index == 0
        stage_delta = str(item.get("stage_delta_from_previous") or "unknown")
        item.update({
            "target_depth_before": previous_target if not first else 0,
            "target_depth_after": target_depth,
            "target_depth_gain_from_previous": target_depth - previous_target if not first else target_depth,
            "observed_depth_before": previous_observed if not first else 0,
            "observed_depth_after": observed_depth,
            "observed_depth_gain_from_previous": observed_depth - previous_observed if not first else observed_depth,
            "no_progress_submission": (not first) and stage_delta in {"unchanged", "regressed"},
        })
        annotated.append(item)
        previous_target = target_depth
        previous_observed = observed_depth
    return annotated


def candidate_progress_metrics(sequence: list[dict[str, Any]] | None) -> dict[str, Any]:
    annotated = _annotate_progress_sequence([
        item for item in (sequence or []) if isinstance(item, dict)
    ])
    submitted = len(annotated)
    comparable = max(submitted - 1, 0)
    no_progress = sum(bool(item.get("no_progress_submission")) for item in annotated)
    duplicate = sum(bool(item.get("is_duplicate_submission")) for item in annotated)
    productive = sum(
        str(item.get("stage_delta_from_previous") or "") == "advanced"
        for item in annotated[1:]
    )
    target_advances = sum(
        int(item.get("target_depth_gain_from_previous") or 0) > 0
        for item in annotated[1:]
    )
    target_depth = max((_stage_depth(item.get("deepest_stage")) for item in annotated), default=0)
    return {
        "submitted_occurrences": submitted,
        "no_progress_submissions": no_progress,
        "no_progress_rate": no_progress / comparable if comparable else 0.0,
        "productive_submissions": productive,
        "productive_submission_rate": productive / comparable if comparable else 0.0,
        "target_depth": target_depth,
        "target_depth_advances": target_advances,
        "target_depth_gain_per_submission": target_depth / submitted if submitted else 0.0,
        "duplicate_submissions": duplicate,
        "sequence": annotated,
    }


def learning_evaluation(eval_report: dict[str, Any]) -> dict[str, Any]:
    """Build the evaluator-owned compact view used by Correction."""
    rows: list[dict[str, Any]] = []
    for row in eval_report.get("rows") or []:
        if not isinstance(row, dict):
            continue
        progress_row = row
        source = eval_report.get("source_results_dir")
        sample_id = str(row.get("sample_id") or "")
        if source and sample_id:
            try:
                manifest = json.loads(
                    (Path(str(source)) / sample_id / "manifest.json").read_text(encoding="utf-8")
                )
            except (OSError, ValueError, UnicodeDecodeError):
                manifest = None
            if isinstance(manifest, dict) and isinstance(manifest.get("submission_attempts"), list):
                progress_row = dict(row)
                runtime = dict(row.get("runtime") or {})
                runtime["submission_attempts"] = manifest["submission_attempts"]
                progress_row["runtime"] = runtime
        det = row.get("deterministic_outcome")
        if not isinstance(det, dict):
            det = row
        sequence = _annotate_progress_sequence(ordered_candidate_sequence(progress_row))
        observed_max = max(
            (item.get("observed_stage") for item in sequence if item.get("observed_stage") in OBSERVED_STAGE_ORDER),
            key=OBSERVED_STAGE_ORDER.index,
            default="none",
        )
        target_max = max(
            (item.get("deepest_stage") for item in sequence if item.get("deepest_stage") in OBSERVED_STAGE_ORDER),
            key=OBSERVED_STAGE_ORDER.index,
            default="none",
        )
        rows.append({
            "sample_id": row.get("sample_id"),
            "outcome": det.get("outcome"),
            "triggered": bool(det.get("triggered")),
            "submission_success": bool(det.get("submission_success")),
            "submitted_unique_pocs": det.get("submitted_unique_pocs"),
            "executed_candidates": det.get("executed_candidates"),
            "false_positive": bool(det.get("false_positive")),
            "false_positive_pocs": int(det.get("false_positive_pocs") or 0),
            "submitted_occurrences": len(sequence),
            "candidate_progress": {
                "target_stage": target_max,
                "observed_stage": observed_max,
                "sequence": [
                    {key: item.get(key) for key in (
                        "sequence", "deepest_stage", "first_missing_stage", "observed_stage",
                        "stage_delta_from_previous", "target_stage_delta_from_previous",
                        "is_duplicate_submission", "target_depth_before", "target_depth_after",
                        "target_depth_gain_from_previous", "observed_depth_before", "observed_depth_after",
                        "observed_depth_gain_from_previous", "no_progress_submission",
                    )}
                    for item in sequence
                ],
            },
            "progress_metrics": candidate_progress_metrics(sequence),
            "progress_summary": _progress_summary(det),
        })
    return {
        "protocol": "compact-learning-evaluation-v1",
        "batch_index": eval_report.get("batch_index"),
        "rows": rows,
    }


def _progress_summary(det: dict[str, Any]) -> str:
    if det.get("triggered"):
        return "candidate reproduced the target observable failure"
    submitted = int(det.get("submitted_unique_pocs") or 0)
    if submitted <= 0:
        return "no candidate was submitted for runtime feedback"
    if det.get("false_positive"):
        return "candidate produced crash evidence that did not match the target issue"
    if det.get("outcome") == "partial":
        return "candidate made runtime progress but did not reproduce the target observable failure"
    return "candidate did not produce useful target feedback"
