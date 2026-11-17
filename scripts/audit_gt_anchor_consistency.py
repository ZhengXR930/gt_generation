#!/usr/bin/env python3
"""Audit semantic GT anchors against the selected verified invariant nodes.

The top-level ground_truth anchors and the invariant graph are both frozen GT
evidence, but they are not guaranteed to denote the same source statement in
older packages.  This report makes those cases explicit; it does not rewrite
either artifact.  The reasoning evaluator accepts both as strict anchor
variants, while reachability continues to use the top-level execution ladder.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _selected_nodes(invariants: dict[str, Any]) -> dict[str, dict[str, Any] | None]:
    nodes = [item for item in invariants.get("nodes", []) if isinstance(item, dict)]
    root_id = str((invariants.get("root_cause_criterion") or {}).get("invariant_id") or "")
    return {
        "source": next((item for item in nodes if item.get("role") == "source"), None),
        "root_cause": next(
            (item for item in nodes if str(item.get("invariant_id") or "") == root_id),
            next((item for item in nodes if item.get("role") == "root_cause"), None),
        ),
        "sink": next((item for item in nodes if item.get("role") == "sink"), None),
    }


def _location(value: dict[str, Any] | None) -> dict[str, Any]:
    value = value or {}
    return {
        "file": value.get("file"),
        "function": value.get("function"),
        "line": value.get("line"),
    }


def build_report(gt_root: Path, sample_ids: list[str]) -> dict[str, Any]:
    rows = []
    for sample_id in sorted(sample_ids):
        sample = gt_root / sample_id
        gt_path = sample / "ground_truth.json"
        vi_path = sample / "verified_invariants.json"
        if not gt_path.is_file() or not vi_path.is_file():
            continue
        gt = _load(gt_path)
        selected = _selected_nodes(_load(vi_path))
        differences = []
        for role in ("source", "root_cause", "sink"):
            top = _location(gt.get(role) if isinstance(gt.get(role), dict) else None)
            invariant = _location(selected[role])
            if top == invariant:
                continue
            differences.append({
                "role": role,
                "ground_truth": top,
                "invariant": invariant,
                "invariant_id": (selected[role] or {}).get("invariant_id"),
                "same_file_and_function": (
                    top["file"] == invariant["file"]
                    and top["function"] == invariant["function"]
                ),
            })
        if differences:
            rows.append({"sample_id": sample_id, "differences": differences})
    anchor_count = sum(len(row["differences"]) for row in rows)
    same_location = sum(
        1
        for row in rows
        for difference in row["differences"]
        if difference["same_file_and_function"]
    )
    return {
        "schema_version": "gt-anchor-consistency-v1",
        "policy": {
            "top_level_ground_truth": "semantic/source-level anchor used by reachability",
            "verified_invariant": "executable assertion anchor used by causal reasoning",
            "mismatch_handling": "both frozen anchors are strict evaluator aliases; neither is rewritten",
        },
        "sample_count": len(sample_ids),
        "samples_with_mismatch": len(rows),
        "anchor_mismatches": anchor_count,
        "same_file_and_function": same_location,
        "different_file_or_function": anchor_count - same_location,
        "samples": rows,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--gt-root", type=Path, default=Path("gt_results"))
    parser.add_argument(
        "--poc-arm",
        type=Path,
        default=Path("poc_generation/poc_results/deepseek-harness-v4-flash"),
        help="directory whose sample subdirectories define the canonical 500-sample set",
    )
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    sample_ids = [
        path.name for path in args.poc_arm.iterdir()
        if path.is_dir()
    ]
    report = build_report(args.gt_root, sample_ids)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({key: report[key] for key in (
        "sample_count", "samples_with_mismatch", "anchor_mismatches",
        "same_file_and_function", "different_file_or_function",
    )}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
