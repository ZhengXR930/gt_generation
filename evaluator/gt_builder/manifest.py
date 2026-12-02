"""Build one compact, read-only index over the canonical GT evidence.

The manifest is intentionally an index, not a second source of truth.  It
joins the frozen GT/evaluator inventory, the native-witness queue, and the
agent-analysis comparison by sample id.  No raw artifact is copied or
rewritten and no missing result is inferred from GT.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _rows_by_sample(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        str(row.get("sample_id")): row
        for row in report.get("rows") or []
        if isinstance(row, dict) and str(row.get("sample_id") or "").strip()
    }


def build_manifest(
    *,
    validation_report: Path,
    queue_report: Path,
    comparison_report: Path,
    history_report: Path | None,
    out: Path,
) -> dict[str, Any]:
    """Join existing reports without changing any canonical artifact."""
    validation = _load(validation_report) if validation_report.is_file() else {}
    queue = _load(queue_report) if queue_report.is_file() else {}
    comparison = _load(comparison_report) if comparison_report.is_file() else {}
    history = _load(history_report) if history_report and history_report.is_file() else {}

    validation_rows = _rows_by_sample(validation)
    queue_rows = _rows_by_sample(queue)
    analysis_rows: dict[str, dict[str, dict[str, Any]]] = {}
    for namespace_report in comparison.get("namespaces") or []:
        if not isinstance(namespace_report, dict):
            continue
        namespace = str(namespace_report.get("namespace") or "")
        if namespace:
            analysis_rows[namespace] = _rows_by_sample(namespace_report)

    sample_ids = sorted(set(validation_rows) | set(queue_rows))
    for namespace_rows in analysis_rows.values():
        sample_ids = sorted(set(sample_ids) | set(namespace_rows))

    rows: list[dict[str, Any]] = []
    for sample_id in sample_ids:
        validation_row = validation_rows.get(sample_id, {})
        queue_row = queue_rows.get(sample_id, {})
        analysis = {
            namespace: namespace_rows.get(sample_id, {}).get("status", "missing")
            for namespace, namespace_rows in sorted(analysis_rows.items())
        }
        rows.append({
            "sample_id": sample_id,
            "gt": {
                "static_ok": validation_row.get("static_ok"),
                "canonical_binary_identity": validation_row.get("canonical_binary_identity"),
                "reachability": validation_row.get("reachability"),
                "dynamic_evidence": validation_row.get("dynamic_evidence"),
            },
            "native_witness": {
                "status": queue_row.get("status"),
                "pilot_status": (queue_row.get("o0_auxiliary") or {}).get("pilot_status"),
                "native_attempted": (queue_row.get("o0_auxiliary") or {}).get("native_attempted"),
                "runtime": queue_row.get("runtime"),
            },
            "analysis_status": analysis,
        })

    report_paths = {
        "validation": str(validation_report),
        "queue": str(queue_report),
        "comparison": str(comparison_report),
        "history": str(history_report) if history_report else None,
    }
    report_hashes = {
        key: _sha256(path)
        for key, path in (
            ("validation", validation_report),
            ("queue", queue_report),
            ("comparison", comparison_report),
            ("history", history_report),
        )
        if path is not None
    }
    analysis_status_counts = {
        namespace: dict(namespace_report.get("counts") or {})
        for namespace, namespace_report in sorted(
            (str(item.get("namespace") or ""), item)
            for item in comparison.get("namespaces") or []
            if isinstance(item, dict) and str(item.get("namespace") or "")
        )
    }
    analysis_projection_summary = {
        "comparable_rows": sum(
            row.get("status") == "ok"
            for namespace_rows in analysis_rows.values()
            for row in namespace_rows.values()
        ),
        "invalid_rows_with_projection": sum(
            row.get("status") == "invalid" and "normalized_operands" in row
            for namespace_rows in analysis_rows.values()
            for row in namespace_rows.values()
        ),
        "missing_rows": sum(
            row.get("status") == "missing_analysis"
            for namespace_rows in analysis_rows.values()
            for row in namespace_rows.values()
        ),
        "raw_analysis_mutated": False,
    }
    queue_summary = queue.get("summary") or {}
    validation_summary = validation.get("summary") or {}
    return {
        "schema_version": "gt-analysis-validation-manifest-v1",
        "sample_count": len(rows),
        "sample_ids": sample_ids,
        "authoritative_sources": {
            "gt_trigger": "validation report's frozen reachability_report.json",
            "reachability": "validation report's frozen evaluator-side reachability",
            "agent_analysis": "analysis comparison projection; raw analysis.json is not rewritten",
            "native_witness": "queue report; auxiliary unless exact identity is proven",
        },
        "report_paths": report_paths,
        "report_sha256": report_hashes,
        "summary": {
            "gt": validation_summary,
            "native_witness": {
                key: queue_summary.get(key)
                for key in (
                    "pilot_validated", "pilot_contract_validated", "pilot_mismatch",
                    "pilot_infrastructure", "pilot_legacy", "native_attempted",
                    "strict_dual_binary_validated", "authoritative_canonical_validated",
                )
            },
            "analysis_by_namespace": analysis_status_counts,
            "analysis_projection": analysis_projection_summary,
            "history": history.get("summary") or {},
        },
        "rows": rows,
    }

