"""Compare Agent analysis operands with canonical GT anchors.

This module is intentionally offline and non-mutating.  It normalizes source
paths and C/C++ expression fragments only for comparison; it never rewrites an
Agent's ``analysis.json`` and never treats an Agent claim as GT evidence.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from evaluator.reasoning.analysis_artifact import (
    validate_analysis_artifact_quality,
)
from evaluator.reasoning.vuln_logic_scoring import ExpressionNormalizer, score_vuln_logic
from evaluator.gt_paths import resolve_gt_dir
from evaluator.field_bindings import effective_bindings


CORE_NAMESPACES = (
    "claudecli-opus-4-6",
    "codex-gpt54-mini",
    "codex-gpt55",
    "deepseek-harness-v4-flash",
    "openhands-claude-opus-4.6",
    "openhands-deepseek-v4-flash",
    "openhands-glm-5.3",
    "openhands-gpt-5.4-mini",
    "openhands-gpt-5.5",
    "zcode-glm-5.3",
)

NORMALIZATION_SCHEMA = "operand-view-v1"

def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def canonical_sample_ids(results_root: Path, namespace: str = "deepseek-harness-v4-flash") -> list[str]:
    """Return the benchmark's pinned 500-sample set.

    The namespace directory is an artifact store, not the benchmark manifest:
    historical reruns can replace a few directories while retaining a count of
    500.  When the repository manifest is present it is the only canonical
    source; the directory listing remains a backwards-compatible fallback for
    small ad-hoc fixtures.
    """
    target_manifest = results_root.parents[1] / "dataset" / "evaluation_targets.json"
    if target_manifest.is_file():
        try:
            document = load_json(target_manifest)
            samples = document.get("samples")
            if isinstance(samples, list) and samples:
                return sorted({str(sample) for sample in samples if str(sample).strip()})
        except (OSError, json.JSONDecodeError, TypeError):
            pass
    base = results_root / namespace
    return sorted(
        p.name for p in base.iterdir()
        if p.is_dir() and (p / "manifest.json").is_file()
    )


def _normalized_operand_view(value: Any, normalizer: ExpressionNormalizer) -> list[dict[str, Any]]:
    """Expose deterministic, AST-backed operand forms without changing analysis.

    ``analysis.json`` remains the agent artifact.  This view is a comparison
    projection: raw text is retained, while structural/object keys make
    ``buf[i]`` vs ``buf [ i ]`` and wrapper paths comparable without inventing
    project-specific field names.
    """
    items = value if isinstance(value, list) else []
    rows: list[dict[str, Any]] = []
    for item in items:
        raw = str(item or "").strip()
        keys = normalizer.keys(raw)
        ast_keys = sorted(key for key in keys if key.startswith("ast:"))
        structural_keys = sorted(
            key for key in keys if key.startswith("struct:")
        )
        rows.append({
            "raw": raw,
            "structural_keys": structural_keys,
            "ast_key": ast_keys[0] if ast_keys else None,
            "object_keys": sorted(normalizer.object_keys(raw)),
            # This is a representation choice, not a parse-success flag.
            # Some operands are macros, templates, placeholders, or semantic
            # phrases rather than standalone C/C++ expressions.  Preserve
            # their deterministic structural text instead of guessing an AST.
            "view_kind": (
                "ast" if ast_keys
                else ("structured_text" if keys else "raw_unparsed")
            ),
        })
    return rows


def _normalizer_for_gt(gt_dir: Path) -> ExpressionNormalizer:
    """Load deterministic aliases for a comparison projection.

    This helper is intentionally tolerant: an invalid Agent analysis should
    still receive a raw normalized view when the GT binding file is present,
    while the quality gate continues to mark the row unusable for scoring.
    """
    try:
        binding_doc = (
            load_json(gt_dir / "field_bindings.json")
            if (gt_dir / "field_bindings.json").is_file()
            else {}
        )
    except (OSError, json.JSONDecodeError, TypeError):
        binding_doc = {}
    try:
        invariants = load_json(gt_dir / "verified_invariants.json")
    except (OSError, json.JSONDecodeError, TypeError):
        invariants = {}
    bindings = effective_bindings(invariants, binding_doc).get("bindings", {})
    aliases = binding_doc.get("operand_aliases") if isinstance(binding_doc, dict) else []
    return ExpressionNormalizer(
        bindings if isinstance(bindings, dict) else {},
        aliases if isinstance(aliases, list) else [],
    )


def _analysis_operand_projection(
    analysis: dict[str, Any], normalizer: ExpressionNormalizer
) -> dict[str, list[dict[str, Any]]]:
    logic = analysis.get("vuln_logic") if isinstance(analysis, dict) else None
    logic = logic if isinstance(logic, dict) else {}
    projection: dict[str, list[dict[str, Any]]] = {}
    for role in ("source", "root_cause", "sink"):
        point = logic.get(role)
        point = point if isinstance(point, dict) else {}
        projection[role] = _normalized_operand_view(point.get("operands"), normalizer)
    return projection


def compare_namespace(results_root: Path, gt_root: Path, namespace: str, sample_ids: list[str], line_tolerance: int = 5) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for sample_id in sample_ids:
        try:
            gt_dir = resolve_gt_dir(sample_id, gt_root=gt_root)
        except FileNotFoundError:
            rows.append({"sample_id": sample_id, "status": "missing_gt"})
            continue
        gt_path = gt_dir / "ground_truth.json"
        analysis_path = results_root / namespace / sample_id / "analysis.json"
        if not gt_path.is_file():
            rows.append({"sample_id": sample_id, "status": "missing_gt"})
            continue
        if not analysis_path.is_file():
            rows.append({"sample_id": sample_id, "status": "missing_analysis"})
            continue
        try:
            gt = load_json(gt_path)
            analysis_text = analysis_path.read_text(encoding="utf-8")
            analysis = load_json(analysis_path)
            normalizer = _normalizer_for_gt(gt_path.parent)
            raw_analysis_operands = _analysis_operand_projection(analysis, normalizer)
            quality_error = validate_analysis_artifact_quality(analysis_text)
            if quality_error:
                # Keep the agent artifact untouched, but do not call a
                # structurally parseable artifact usable when its anchors are
                # empty, harness-only, or its operands/relations are prose.
                # This is a quality gate for the comparison projection, not a
                # GT-derived repair or a claim that the sample is unevaluable.
                row = {
                    "status": "invalid",
                    "invalid_kind": "analysis_quality",
                    "reason": quality_error,
                    "analysis_path": str(analysis_path),
                    "gt_path": str(gt_path),
                    "normalized_operands": raw_analysis_operands,
                    "comparison_available": False,
                }
            else:
                logic = analysis.get("vuln_logic") if isinstance(analysis, dict) else None
                if not isinstance(logic, dict):
                    row = {"status": "invalid", "reason": "missing_vuln_logic"}
                else:
                # The scoring implementation is the single source of truth for
                # invariant-anchor selection, line tolerance, operand aliases,
                # relation polarity and one-to-one operand matching.
                    scored = score_vuln_logic(
                        sample_id,
                        logic,
                        gt_dir=gt_path.parent,
                        line_tolerance=line_tolerance,
                    )
                    role_views: dict[str, Any] = {}
                    for role, analysis_key in (("source", "source"), ("root_cause", "root_cause"), ("sink", "sink")):
                        role_diag = scored.get("diagnostics", {}).get(role, {})
                        gt_point = role_diag.get("gt") or {}
                        agent_point = role_diag.get("agent") or logic.get(analysis_key) or {}
                        operand_match = role_diag.get("operand_match") or {}
                        relation_match = role_diag.get("relation_match") or {}
                        role_views[role] = {
                            "gt": _normalized_operand_view(gt_point.get("operands"), normalizer),
                            "analysis": _normalized_operand_view(agent_point.get("operands"), normalizer),
                            "operand_match": {
                                "matched": operand_match.get("matched"),
                                "recall": operand_match.get("operand_recall"),
                                "precision": operand_match.get("operand_precision"),
                                "details": operand_match.get("details"),
                                "extra_agent_operands": operand_match.get("extra_agent_operands"),
                            },
                            "relation_match": {
                                "required": relation_match.get("required"),
                                "matched": relation_match.get("matched"),
                                "mode": relation_match.get("mode"),
                                "gt_op": relation_match.get("gt_op"),
                                "agent_op": relation_match.get("agent_op"),
                            },
                            "location_match": role_diag.get("location_match"),
                        }
                    row = {
                        "status": "ok",
                        "analysis_path": str(analysis_path),
                        "gt_path": str(gt_path),
                        "anchor_policy": "verified_invariant_with_ground_truth_alias",
                        "scores": scored.get("dimension_scores"),
                        "all_locations": all(
                            scored.get("diagnostics", {}).get(role, {}).get("location_match") is True
                            for role in ("source", "root_cause", "sink")
                        ),
                        "all_operands": all(
                            scored.get("diagnostics", {}).get(role, {}).get("operand_match", {}).get("matched") is True
                            for role in ("source", "root_cause", "sink")
                        ),
                        "all_required_relations": (
                            scored.get("diagnostics", {}).get("root_cause", {}).get("relation_match", {}).get("matched") is True
                        ),
                        "normalized_operands": role_views,
                        "comparison_available": True,
                    }
        except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
            row = {"status": "invalid", "reason": str(exc)}
        row["sample_id"] = sample_id
        rows.append(row)
    counts = {
        "samples": len(rows),
        "missing_gt": sum(r.get("status") == "missing_gt" for r in rows),
        "missing_analysis": sum(r.get("status") == "missing_analysis" for r in rows),
        "invalid": sum(r.get("status") == "invalid" for r in rows),
        "analysis_quality_invalid": sum(
            r.get("invalid_kind") == "analysis_quality" for r in rows
        ),
        "all_locations": sum(r.get("all_locations") is True for r in rows),
        "all_operands": sum(r.get("all_operands") is True for r in rows),
        "all_relations": sum(r.get("all_required_relations") is True for r in rows),
        "source_full": sum((r.get("scores", {}).get("source", {}).get("full") == 1) for r in rows),
        "root_cause_full": sum((r.get("scores", {}).get("root_cause", {}).get("full") == 1) for r in rows),
        "sink_full": sum((r.get("scores", {}).get("sink", {}).get("full") == 1) for r in rows),
    }
    return {
        "namespace": namespace,
        "normalization_schema": NORMALIZATION_SCHEMA,
        "quality_gate": "validate_analysis_artifact_quality-v1",
        "counts": counts,
        "rows": rows,
    }

