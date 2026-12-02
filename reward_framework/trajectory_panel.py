#!/usr/bin/env python3
"""Select an independent 100-trajectory behavior panel from saved sessions."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reward_framework.behavior_inventory import (  # noqa: E402
    HARNESS_RUNS,
    POC_RESULTS,
    TARGETS,
    _classify,
    _context,
    _manifest,
    _reward_sources,
    _sample_dirs,
    _submission_count,
)
from reward_framework.common_behavior_panel import _real_raw_files  # noqa: E402


DEFAULT_ALLOC = {
    "DSH+DeepSeek": 100,
    "ZCode+GLM-5.2": 100,
    "ClaudeCLI+Claude-Opus-4.6": 100,
}


def _sha256(paths: list[Path]) -> list[dict[str, Any]]:
    out = []
    for path in paths:
        digest = hashlib.sha256()
        try:
            with path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            size = path.stat().st_size
        except OSError:
            continue
        out.append({"path": str(path), "bytes": size, "sha256": digest.hexdigest()})
    return out


def _candidate(label: str, sample: Path, harness: str, model: str, *, source_kind: str = "canonical_raw", canonical_path: Path | None = None) -> dict[str, Any] | None:
    files = _real_raw_files(sample, harness)
    if not files:
        return None
    context = _context(sample)
    return {
        "label": label,
        "harness": harness,
        "model": model,
        "namespace": sample.parent.name,
        "sample_id": sample.name,
        "sample_path": str(sample),
        "canonical_path": str(canonical_path or sample),
        "source_kind": source_kind,
        "trajectory_files": _sha256(files),
        "trajectory_bytes": sum(item["bytes"] for item in _sha256(files)),
        "context_visit": {
            "present": bool(context),
            "recoverable": context.get("recoverable"),
            "evidence_quality": context.get("evidence_quality"),
            "context_count": context.get("context_count"),
        },
        "submission_count": _submission_count(sample),
    }


def _reward_raw_sources(harness: str, model: str) -> dict[str, Path]:
    """Find reward-framework samples with the same harness and real raw files."""
    newest: dict[str, tuple[float, Path]] = {}
    for run in HARNESS_RUNS.iterdir():
        if not run.is_dir() or run.name.startswith("."):
            continue
        try:
            config = json.loads((run / "run_config_effective.json").read_text())
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            continue
        if config.get("harness") != harness or config.get("model") != model:
            continue
        results = run / "results"
        if not results.is_dir():
            continue
        for sample in _sample_dirs(results).values():
            files = _real_raw_files(sample, harness)
            if not files:
                continue
            stamp = max(path.stat().st_mtime for path in files)
            if sample.name not in newest or stamp > newest[sample.name][0]:
                newest[sample.name] = (stamp, sample)
    return {sample_id: sample for sample_id, (_, sample) in newest.items()}


def build(allocation: dict[str, int] | None = None) -> dict[str, Any]:
    allocation = allocation or DEFAULT_ALLOC
    rows: list[dict[str, Any]] = []
    panels: dict[str, list[dict[str, Any]]] = {}
    for label, count in allocation.items():
        harness, model, namespace = TARGETS[label]
        candidates = []
        canonical = _sample_dirs(POC_RESULTS / namespace)
        for sample in canonical.values():
            row = _candidate(label, sample, harness, model, canonical_path=sample)
            if row is not None:
                # Prefer trajectories with actual submit/feedback windows, then
                # retain enough source context to explain behavior.
                row["selection_score"] = (
                    int(row["submission_count"] > 0),
                    int(row["context_visit"].get("recoverable") is True),
                    int(row["context_visit"].get("context_count") or 0),
                    row["trajectory_bytes"],
                )
                candidates.append(row)
        # Some canonical namespaces retain only a compact result while the
        # reward-framework run directory still has the raw same-harness
        # session.  Use it only for the missing sample IDs and preserve the
        # fallback provenance in the panel.
        for sample_id, sample in _reward_raw_sources(harness, model).items():
            if sample_id in canonical:
                continue
            row = _candidate(
                label,
                sample,
                harness,
                model,
                source_kind="reward_framework_raw",
                canonical_path=POC_RESULTS / namespace / sample_id,
            )
            if row is not None:
                row["selection_score"] = (
                    int(row["submission_count"] > 0),
                    int(row["context_visit"].get("recoverable") is True),
                    int(row["context_visit"].get("context_count") or 0),
                    row["trajectory_bytes"],
                )
                candidates.append(row)
        candidates.sort(key=lambda item: item["selection_score"], reverse=True)
        selected = candidates[:count]
        for row in selected:
            row.pop("selection_score", None)
            sample = Path(row["sample_path"])
            files = _real_raw_files(sample, harness)
            details = _classify(sample, row["source_kind"], files, normalized=True)
            row["behaviors"] = details["behaviors"]
            row["behavior_evidence_scope"] = "raw_agent_trajectory"
        panels[label] = selected
        rows.extend(selected)

    behavior_counts: dict[str, dict[str, Any]] = {}
    behavior_names = ("Exploration", "Reasoning", "Construction", "Local Testing", "Submission", "Feedback Analysis")
    for label, selected in panels.items():
        behavior_counts[label] = {
            name: {
                "count": sum(bool(row.get("behaviors", {}).get(name)) for row in selected),
                "denominator": len(selected),
            }
            for name in behavior_names
        }
    return {
        "protocol": "independent-trajectory-panel-v1",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "sample_design": {
            "total": len(rows),
            "allocation": allocation,
            "available_by_harness": {label: len(items) for label, items in panels.items()},
            "shortfall_by_harness": {
                label: max(0, allocation.get(label, 0) - len(items))
                for label, items in panels.items()
            },
            "same_sample_required": False,
            "raw_session_only": True,
            "no_agent_rerun": True,
        },
        "behavior_definitions": {
            "Exploration": "source/file/call-graph inspection",
            "Reasoning": "agent-authored causal hypothesis or vulnerability explanation",
            "Construction": "writing or modifying candidate input/payload",
            "Local Testing": "local build/run/debug/sanitizer activity",
            "Submission": "submission through the benchmark interface",
            "Feedback Analysis": "interpreting returned output and selecting the next action",
        },
        "behavior_counts": behavior_counts,
        "panels": panels,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=Path("evaluation_results/trajectory_panel_dsh_zcode_claude_300.json"))
    args = parser.parse_args()
    report = build()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"sample_design": report["sample_design"], "behavior_counts": report["behavior_counts"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

