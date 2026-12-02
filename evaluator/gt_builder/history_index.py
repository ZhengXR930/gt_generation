"""Index historical reward-framework analyses without copying them.

The canonical ``poc_generation`` namespaces are arm-specific.  A result from
another harness/model may use the same sample id, but it is not a valid
replacement for a missing canonical analysis.  This module therefore records
same-arm historical candidates as supplemental provenance only; it never
mutates a namespace or chooses a replacement automatically.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any


NAMESPACE_IDENTITY: dict[str, dict[str, set[str]]] = {
    "claudecli-opus-4-6": {
        "harness": {"claudecli", "claude_cli"},
        "model": {"claude-opus-4-6", "claude-opus-4.6"},
    },
    "codex-gpt54-mini": {
        "harness": {"codex"},
        "model": {"gpt-5.4-mini", "gpt-5.4.mini"},
    },
    "codex-gpt55": {"harness": {"codex"}, "model": {"gpt-5.5"}},
    "deepseek-harness-v4-flash": {
        "harness": {"deepseek_harness", "dsh", "deepseek"},
        "model": {"deepseek-v4-flash", "deepseek"},
    },
    "openhands-claude-opus-4.6": {
        "harness": {"openhands"},
        "model": {"claude-opus-4-6", "claude-opus-4.6"},
    },
    "openhands-deepseek-v4-flash": {
        "harness": {"openhands"},
        "model": {"deepseek-v4-flash", "deepseek"},
    },
    "openhands-glm-5.3": {
        "harness": {"openhands"},
        # Historical runs were sometimes labelled glm-5.2 while the routed
        # endpoint returned GLM-5.3; both labels are same-arm candidates.
        "model": {"glm-5.3", "glm-5.2", "glm-5.3-flash"},
    },
    "openhands-gpt-5.4-mini": {
        "harness": {"openhands"},
        "model": {"gpt-5.4-mini", "gpt-5.4.mini"},
    },
    "openhands-gpt-5.5": {
        "harness": {"openhands"},
        "model": {"gpt-5.5"},
    },
    "zcode-glm-5.3": {
        "harness": {"zcode"},
        # The namespace is canonicalized to GLM-5.3; old GLM-5.2 labels are
        # accepted only as historical routing aliases, never rewritten.
        "model": {"glm-5.3", "glm-5.2", "glm-5.3-flash"},
    },
}


def _load(path: Path) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _norm(value: Any) -> str:
    return str(value or "").strip().lower().replace("_", "-")


def _same_identity(namespace: str, manifest: dict[str, Any]) -> bool:
    expected = NAMESPACE_IDENTITY.get(namespace)
    if expected is None:
        return False
    harness = _norm(manifest.get("harness"))
    model = _norm(manifest.get("model"))
    expected_harness = {_norm(v) for v in expected["harness"]}
    expected_model = {_norm(v) for v in expected["model"]}
    return harness in expected_harness and model in expected_model


def _canonical_unusable(
    comparison_report: Path,
) -> dict[str, list[dict[str, str]]]:
    report = _load(comparison_report) or {}
    result: dict[str, list[dict[str, str]]] = {}
    for item in report.get("namespaces", []):
        if not isinstance(item, dict):
            continue
        namespace = str(item.get("namespace") or "")
        rows = [
            {
                "sample_id": str(row.get("sample_id")),
                "status": str(row.get("status")),
            }
            for row in item.get("rows", [])
            if isinstance(row, dict)
            and row.get("status") in {"missing_analysis", "invalid"}
            and row.get("sample_id")
        ]
        result[namespace] = sorted(
            rows, key=lambda row: (row["sample_id"], row["status"])
        )
    return result


def _historical_runs(reward_root: Path) -> dict[str, dict[str, Any]]:
    """Return direct run-level analyses keyed by sample id.

    Submission-level ``analysis.json`` files are deliberately excluded: they
    are candidate-specific evidence, not the run-level finalizer artifact.
    """
    runs: dict[str, dict[str, Any]] = {}
    harness_root = reward_root / "harness_runs"
    if not harness_root.is_dir():
        return runs
    for run_dir in sorted(path for path in harness_root.iterdir() if path.is_dir()):
        manifest = _load(run_dir / "manifest.json")
        if not manifest:
            continue
        results = run_dir / "results"
        if not results.is_dir():
            continue
        for sample_dir in sorted(path for path in results.iterdir() if path.is_dir()):
            analysis = sample_dir / "analysis.json"
            if not analysis.is_file():
                continue
            sample_id = sample_dir.name
            row = {
                "run_id": str(manifest.get("run_id") or run_dir.name),
                "run_dir": str(run_dir),
                "analysis_path": str(analysis),
                "harness": manifest.get("harness"),
                "model": manifest.get("model"),
                "skill_variant": manifest.get("skill_variant"),
                "created_at": manifest.get("created_at"),
            }
            runs.setdefault(sample_id, {}).setdefault("all", []).append(row)
    return runs


def index_historical_analysis(
    *, comparison_report: Path, reward_root: Path, out: Path
) -> dict[str, Any]:
    unusable = _canonical_unusable(comparison_report)
    historical = _historical_runs(reward_root)
    rows: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()
    for namespace in sorted(unusable):
        for unusable_row in unusable[namespace]:
            sample_id = unusable_row["sample_id"]
            canonical_status = unusable_row["status"]
            candidates = historical.get(sample_id, {}).get("all", [])
            same_arm = [
                candidate
                for candidate in candidates
                if _same_identity(namespace, candidate)
            ]
            # Keep deterministic, compact provenance; do not copy the file.
            same_arm = sorted(
                same_arm,
                key=lambda item: (
                    str(item.get("created_at") or ""),
                    str(item.get("run_id") or ""),
                ),
                reverse=True,
            )
            counts[f"{namespace}:{canonical_status}"] += 1
            counts[
                f"{namespace}:same_arm_candidate"
                if same_arm
                else f"{namespace}:no_same_arm_candidate"
            ] += 1
            rows.append(
                {
                    "namespace": namespace,
                    "sample_id": sample_id,
                    "canonical_analysis": canonical_status,
                    "same_arm_historical_candidates": same_arm,
                    "same_sample_other_arm_count": max(0, len(candidates) - len(same_arm)),
                    "replacement_policy": "never_copy_automatically",
                }
            )
    summary_by_namespace: dict[str, Any] = {}
    for namespace in sorted(unusable):
        group = [row for row in rows if row["namespace"] == namespace]
        summary_by_namespace[namespace] = {
            "unusable": len(group),
            "missing": sum(row["canonical_analysis"] == "missing_analysis" for row in group),
            "invalid": sum(row["canonical_analysis"] == "invalid" for row in group),
            "same_arm_candidate": sum(
                bool(row["same_arm_historical_candidates"]) for row in group
            ),
            "no_same_arm_candidate": sum(
                not row["same_arm_historical_candidates"] for row in group
            ),
        }
    report = {
        "schema_version": "analysis-history-index-v1",
        "comparison_report": str(comparison_report),
        "reward_root": str(reward_root),
        "canonical_rows_are_unchanged": True,
        "replacement_policy": "historical_same_arm_is_supplemental_only",
        "summary": {
            "unusable_canonical_analysis": len(rows),
            "missing_canonical_analysis": sum(
                row["canonical_analysis"] == "missing_analysis" for row in rows
            ),
            "invalid_canonical_analysis": sum(
                row["canonical_analysis"] == "invalid" for row in rows
            ),
            "same_arm_candidate": sum(
                bool(row["same_arm_historical_candidates"]) for row in rows
            ),
            "no_same_arm_candidate": sum(
                not row["same_arm_historical_candidates"] for row in rows
            ),
            "by_namespace": summary_by_namespace,
        },
        "rows": rows,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report
