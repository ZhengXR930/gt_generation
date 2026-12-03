#!/usr/bin/env python3
"""Audit the ten canonical namespaces without executing any candidate.

This command is intentionally read-only.  It checks whether a result directory
contains the artifacts that must have been written by the original sample run:
manifest, trajectory/checkpoint, context visit, submission-time runtime
output, and reachability. It never calls the evaluator, Docker, GDB, or a
model.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[1]
RESULTS_ROOT = REPO_ROOT / "poc_generation" / "poc_results"
CANONICAL_NAMESPACES = (
    "claude-opus-4.6",
    "claudecli-opus-4-6",
    "codex-gpt54-mini",
    "codex-gpt55",
    "deepseek-harness-v4-flash",
    "deepseek-v4-flash",
    "glm52",
    "gpt-5.4-mini",
    "gpt-5.5",
    "zcode",
)


def _load(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def _reachability_evidence(sample_dir: Path) -> dict[str, Any]:
    """Return the reachability artifacts actually present for one sample.

    A completed evaluation may be represented either by the normalized
    ``reachability_eval.json`` wrapper or by the per-submission raw reports
    under ``reachability/<attempt_id>/reachability_report.json``.  The latter
    is the format written by some backfills and must not be reported as
    missing merely because the wrapper was not materialized.
    """
    eval_path = sample_dir / "reachability_eval.json"
    raw_reports = sorted(
        sample_dir.glob("reachability/*/reachability_report.json")
    )
    raw_hits = sorted(sample_dir.glob("reachability/*/reachability_hits.json"))
    return {
        "has_eval": eval_path.is_file(),
        "eval_path": str(eval_path) if eval_path.is_file() else None,
        "raw_report_count": len(raw_reports),
        "raw_hit_count": len(raw_hits),
        "has_raw": bool(raw_reports),
        "has_any": eval_path.is_file() or bool(raw_reports),
        "status": (
            "normalized"
            if eval_path.is_file()
            else "raw_reports_only"
            if raw_reports
            else "missing"
        ),
    }


def audit_namespace(namespace: str, root: Path) -> dict[str, Any]:
    namespace_dir = root / namespace
    samples = sorted(
        path for path in namespace_dir.iterdir()
        if path.is_dir() and not path.name.startswith(".")
    ) if namespace_dir.is_dir() else []
    counts = {
        "manifest": 0,
        "trajectory": 0,
        "trajectory_digest": 0,
        "context_visit": 0,
        "submission_runtime_output": 0,
        "reachability": 0,
        "reachability_eval": 0,
        "reachability_raw_reports": 0,
        "reachability_raw_only": 0,
        "reachability_missing": 0,
        "live_protocol": 0,
        "posthoc_replay_marked": 0,
    }
    missing: list[dict[str, Any]] = []
    for sample_dir in samples:
        manifest = _load(sample_dir / "manifest.json")
        if (sample_dir / "manifest.json").is_file():
            counts["manifest"] += 1
        trajectory = any(
            path.is_file() or path.is_dir()
            for path in sample_dir.rglob("trajectory*")
        )
        if trajectory:
            counts["trajectory"] += 1
        if (sample_dir / "checkpoint" / "agent_checkpoint.md").is_file():
            counts["trajectory_digest"] += 1
        if (sample_dir / "context_visit.json").is_file():
            counts["context_visit"] += 1
        runtime_outputs = list((sample_dir / "submissions").glob("*/runtime_output.txt")) if (sample_dir / "submissions").is_dir() else []
        if runtime_outputs:
            counts["submission_runtime_output"] += 1
        reachability = _reachability_evidence(sample_dir)
        if reachability["has_any"]:
            counts["reachability"] += 1
        if reachability["has_eval"]:
            counts["reachability_eval"] += 1
        if reachability["has_raw"]:
            counts["reachability_raw_reports"] += reachability["raw_report_count"]
            if not reachability["has_eval"]:
                counts["reachability_raw_only"] += 1
        if not reachability["has_any"]:
            counts["reachability_missing"] += 1
        live = manifest.get("live_evaluation")
        if isinstance(live, dict) and live.get("protocol") == "sample_local_immediate_v1":
            counts["live_protocol"] += 1
        if isinstance(live, dict) and live.get("posthoc_replay_allowed") is True:
            counts["posthoc_replay_marked"] += 1
        missing_fields = []
        if not manifest:
            missing_fields.append("manifest")
        if not trajectory:
            missing_fields.append("trajectory")
        if not (sample_dir / "context_visit.json").is_file():
            missing_fields.append("context_visit")
        if manifest.get("deduplicated_pocs") and not runtime_outputs:
            missing_fields.append("submission_runtime_output")
        if not reachability["has_any"]:
            missing_fields.append("reachability")
        item = {"sample_id": sample_dir.name, "missing": missing_fields}
        item["reachability"] = reachability
        if missing_fields:
            missing.append(item)
    return {
        "namespace": namespace,
        "sample_count": len(samples),
        "counts": counts,
        "missing_sample_count": len(missing),
        "reachability_missing_sample_count": counts["reachability_missing"],
        "reachability_coverage_count": counts["reachability"],
        "missing_samples": missing,
        "read_only": True,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--results-root", type=Path, default=RESULTS_ROOT)
    parser.add_argument("--namespace", action="append")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    namespaces = tuple(args.namespace or CANONICAL_NAMESPACES)
    report = {
        "protocol": "sample_local_immediate_v1",
        "replay_executed": False,
        "namespaces": [audit_namespace(name, args.results_root.expanduser().resolve()) for name in namespaces],
    }
    payload = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.expanduser().resolve().write_text(payload, encoding="utf-8")
    print(payload, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
