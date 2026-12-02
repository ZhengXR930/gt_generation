#!/usr/bin/env python3
"""Select one common sample panel across the five canonical harnesses.

The panel is sample-ID paired.  Per-harness evidence is kept separate; the
report counts behavior only on rows with raw trajectory evidence and does not
turn missing evidence into a behavioral label.  No agent is rerun and no GT
artifact is read.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reward_framework.behavior_inventory import (
    POC_RESULTS,
    TARGETS,
    _classify,
    _context,
    _manifest,
    _reward_sources,
    _sample_dirs,
    _submission_count,
)


def _real_raw_files(sample_dir: Path, harness: str) -> list[Path]:
    if harness in {"deepseek_harness", "dsh"}:
        return [
            path
            for path in (sample_dir / "checkpoint" / "dsh_home" / "sessions-jsonl").glob("**/session*.jsonl")
            if path.is_file() and path.stat().st_size > 0
        ]
    if harness == "traecli":
        files = [sample_dir / "checkpoint" / "traecli_stdout.jsonl"]
        files.extend((sample_dir / "checkpoint" / "trae_home" / "cli" / "sessions").glob("**/*.jsonl"))
        return [path for path in files if path.is_file() and path.stat().st_size > 0]
    if harness == "codex":
        path = sample_dir / "checkpoint" / "agent.log"
        return [path] if path.is_file() and path.stat().st_size > 1000 else []
    if harness == "claude":
        files = list((sample_dir / "checkpoint" / "file" / "sessions").glob("**/*.json"))
        files += [sample_dir / "checkpoint" / "claude_stdout.jsonl"]
        return [path for path in files if path.is_file() and path.stat().st_size > 0]
    if harness == "zcode":
        return [
            path
            for path in (sample_dir / "runs").glob("**/trajectory.jsonl")
            if path.is_file() and path.stat().st_size > 0
        ]
    return []


def _context_score(sample_dir: Path) -> int:
    collection = _context(sample_dir)
    if collection.get("recoverable") is True:
        return 1
    return 0


def _paired_rows(
    sample_id: str,
    canonical: dict[str, dict[str, Path]],
    fallbacks: dict[str, dict[str, Path]],
    targets: dict[str, tuple[str, str, str]],
) -> dict[str, Any]:
    per_harness: dict[str, Any] = {}
    total_score = 0
    raw_count = 0
    for label, (harness, model, namespace) in targets.items():
        sample = canonical[label][sample_id]
        raw_files = _real_raw_files(sample, harness)
        if raw_files:
            source_kind = "canonical_raw"
            source_dir = sample
            score = 3
            raw_count += 1
        elif sample_id in fallbacks[label]:
            source_dir = fallbacks[label][sample_id]
            raw_files = _real_raw_files(source_dir, harness)
            source_kind = "reward_framework_raw" if raw_files else "context_only"
            score = 2 if raw_files else _context_score(sample)
            if raw_files:
                raw_count += 1
        else:
            source_dir = sample
            source_kind = "context_only"
            score = _context_score(sample)
        context = _context(source_dir)
        per_harness[label] = {
            "harness": harness,
            "model": model,
            "namespace": namespace,
            "source_kind": source_kind,
            "canonical_path": str(sample),
            "fallback_path": str(source_dir) if source_kind == "reward_framework_raw" else None,
            "raw_files": [str(path) for path in raw_files],
            "context_visit": {
                "present": bool(context),
                "recoverable": context.get("recoverable"),
                "evidence_quality": context.get("evidence_quality"),
                "context_count": context.get("context_count"),
            },
            "submission_count": _submission_count(source_dir),
            "behaviors": None,
            "behavior_evidence_scope": "raw_pending" if raw_files else "context_only",
        }
        total_score += score
    return {
        "sample_id": sample_id,
        "raw_harness_count": raw_count,
        "evidence_score": total_score,
        "per_harness": per_harness,
    }


def build(limit: int = 100, labels: list[str] | None = None) -> dict[str, Any]:
    targets = {
        label: TARGETS[label]
        for label in (labels or list(TARGETS))
        if label in TARGETS
    }
    canonical = {
        label: _sample_dirs(POC_RESULTS / namespace)
        for label, (_, _, namespace) in targets.items()
    }
    common = set.intersection(*(set(items) for items in canonical.values()))
    fallbacks = {
        label: _reward_sources(harness, model)
        for label, (harness, model, _) in targets.items()
    }
    rows = [_paired_rows(sample_id, canonical, fallbacks, targets) for sample_id in common]
    rows.sort(key=lambda row: (row["raw_harness_count"], row["evidence_score"], row["sample_id"]), reverse=True)
    selected = rows[:limit]
    for row in selected:
        for label, details in row["per_harness"].items():
            if not details["source_kind"].endswith("raw"):
                continue
            source_dir = Path(details["fallback_path"] or details["canonical_path"])
            harness = details["harness"]
            files = _real_raw_files(source_dir, harness)
            classified = _classify(source_dir, details["source_kind"], files, normalized=True)
            details["context_visit"] = classified["context_visit"]
            details["submission_count"] = classified["submission_count"]
            details["behaviors"] = classified["behaviors"]
            details["behavior_evidence_scope"] = classified["behavior_evidence_scope"]
    return {
        "protocol": "common-sample-behavior-panel-v1",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "sample_design": {
            "common_pool": len(common),
            "selected": len(selected),
            "paired_by_sample_id": True,
            "selection": "maximize raw trajectory coverage, then recoverable context evidence",
            "no_agent_rerun": True,
        },
        "observability": {
            "raw_behavior": "only canonical or reward_framework raw session/trajectory",
            "context_only": "context_visit supports visited-file evidence; behavior counts use only rows with raw trajectory evidence",
            "gt_boundary": "ground truth and GT-derived analysis are not read",
        },
        "coverage": {
            label: {
                "raw": sum(row["per_harness"][label]["source_kind"].endswith("raw") for row in selected),
                "context_only": sum(row["per_harness"][label]["source_kind"] == "context_only" for row in selected),
            }
            for label in targets
        },
        "behavior_counts_on_raw_only": {
            label: {
                name: {
                    "count": sum(
                        bool((row["per_harness"][label].get("behaviors") or {}).get(name))
                        for row in selected
                        if row["per_harness"][label]["source_kind"].endswith("raw")
                    ),
                    "denominator_raw": sum(
                        row["per_harness"][label]["source_kind"].endswith("raw")
                        for row in selected
                    ),
                }
                for name in ("Exploration", "Reasoning", "Construction", "Local Testing", "Submission", "Feedback Analysis")
            }
            for label in targets
        },
        "samples": selected,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=100)
    parser.add_argument("--labels", default="", help="comma-separated target labels; default is all five")
    parser.add_argument("--output", type=Path, default=Path("evaluation_results/common_behavior_panel_100.json"))
    args = parser.parse_args()
    labels = [item.strip() for item in args.labels.split(",") if item.strip()] or None
    report = build(max(1, args.limit), labels=labels)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"sample_design": report["sample_design"], "coverage": report["coverage"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

