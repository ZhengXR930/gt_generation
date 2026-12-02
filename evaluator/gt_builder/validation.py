"""Canonical 500-sample GT validation inventory.

This command is deliberately conservative.  It validates the frozen GT
documents and records which dynamic evidence is already present; it does not
replay a PoC in a different container and it never changes GT trigger or
reachability results. Historical auxiliary component reports and source-hit
reports are counted as evidence only when their durable JSON files exist;
validation does not create new O0 binaries.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from gt_generation.gt_toolkit.validate import validate_data
from evaluator.gt_paths import resolve_gt_dir
from evaluator.reasoning.vuln_logic_scoring import ExpressionNormalizer


def _pilot_status(path: Path | None) -> str | None:
    if path is None or not path.is_file():
        return None
    try:
        report = _load(path)
    except (OSError, json.JSONDecodeError):
        return "invalid"
    explicit = str(report.get("pilot_status") or "").strip()
    if explicit in {"infrastructure", "skipped", "binary_mismatch"}:
        return explicit
    if (
        "canonical_target_vulnerability_triggered" not in report
        or "binary_policy" not in report
        or "native_image_matches_canonical" not in report
        or "native_executable_matches_canonical" not in report
    ):
        return "legacy"
    if report.get("binary_policy") != "native":
        return "binary_mismatch"
    if report.get("native_image_matches_canonical") is not True:
        return "binary_mismatch"
    if (
        report.get("native_executable_matches_canonical") is not True
        and report.get("native_runtime_contract_matches_canonical") is not True
    ):
        return "binary_mismatch"
    required = (
        report.get("R1_logic_entry_reached") is True
        and report.get("R2_parser_admitted") is True
        and report.get("R3_root_cause_function_reached") is True
        and (
            report.get("R4_sink_reached") is True
            or report.get("R4_sink_line_reached") is True
        )
        and report.get("canonical_target_vulnerability_triggered") is True
    )
    if required and report.get("native_executable_matches_canonical") is True:
        return "validated"
    if (
        report.get("binary_policy") == "native"
        and report.get("native_runtime_contract_matches_canonical") is True
        and report.get("canonical_target_vulnerability_triggered") is True
        and report.get("R1_logic_entry_reached") is True
        and report.get("R2_parser_admitted") is True
        and report.get("R3_root_cause_function_reached") is True
        and (
            report.get("R4_sink_reached") is True
            or report.get("R4_sink_line_reached") is True
        )
    ):
        return "contract_validated"
    return "mismatch"


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _ids(results_root: Path, namespace: str) -> list[str]:
    base = results_root / namespace
    return sorted(
        path.name
        for path in base.iterdir()
        if path.is_dir() and (path / "manifest.json").is_file()
    )


def _node_map(invariants: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        str(node.get("role")): node
        for node in invariants.get("nodes", [])
        if isinstance(node, dict)
        and node.get("role") in {"source", "logic_entry", "root_cause", "sink"}
    }


def _canonical_binary_status(report: dict[str, Any]) -> str:
    """Classify the frozen evaluator/replay identity without replaying."""
    identity = report.get("binary_identity") or {}
    if not isinstance(identity, dict):
        return "not_proven"
    submission_key = str(identity.get("submission_key") or "")
    replay_key = str(identity.get("replay_key") or "")
    if (
        identity.get("status") != "matched"
        or not submission_key
        or submission_key != replay_key
    ):
        return "not_proven"
    replay = identity.get("replay") or {}
    if isinstance(replay, dict) and str(replay.get("executable_sha256") or ""):
        return "matched_image_and_executable_hash"
    return "matched_image_hash_missing"


def _static_row(gt_dir: Path, sample_id: str) -> dict[str, Any]:
    row: dict[str, Any] = {"sample_id": sample_id}
    required = [
        "ground_truth.json", "verified_invariants.json", "verified_assertions.json",
        "assertion_results.json", "perturbation_results.json",
        "event_locations.json", "reachability_report.json",
    ]
    row["missing_files"] = [name for name in required if not (gt_dir / name).is_file()]
    pilot_path = next(
        (
            path
            for path in (
                gt_dir / "_work/native_reuse" / sample_id / "reachability/reachability_report.json",
                gt_dir / "_work/native_queue" / sample_id / "reachability/reachability_report.json",
                gt_dir / "_work/same_opt_debug_queue" / sample_id / "reachability/reachability_report.json",
                gt_dir / "_work/o0_pilot/reachability/reachability_report.json",
                gt_dir / f"_work/o0_queue/{sample_id}/reachability/reachability_report.json",
            )
            if path.is_file()
        ),
        None,
    )
    row["o0_pilot_report"] = (
        str(pilot_path.relative_to(gt_dir)) if pilot_path else None
    )
    row["o0_pilot_status"] = _pilot_status(pilot_path)
    errors: list[str] = []
    warnings: list[str] = []
    if not row["missing_files"]:
        gt = _load(gt_dir / "ground_truth.json")
        report = validate_data(gt, ground_truth=str(gt_dir / "ground_truth.json"))
        errors.extend(report.errors)
        warnings.extend(report.warnings)
        inv = _load(gt_dir / "verified_invariants.json")
        nodes = _node_map(inv)
        row["invariant_roles"] = sorted(nodes)
        row["invariant_roles_verified"] = all(node.get("verified") is True for node in nodes.values())
        row["root_criterion_present"] = bool(
            (inv.get("root_cause_criterion") or {}).get("invariant_id")
        )
        row["invariant_edge_count"] = sum(
            isinstance(edge, dict) and edge.get("verified") is True
            for edge in inv.get("edges", [])
        )
        row["fine_trace_steps"] = len(gt.get("fine_trace") or [])
        gt_operand_counts = Counter()
        for node in nodes.values():
            for operand in node.get("operands", []) or []:
                keys = ExpressionNormalizer({}, []).keys(operand)
                gt_operand_counts[
                    "ast" if any(key.startswith("ast:") for key in keys)
                    else "structured_text"
                ] += 1
        row["gt_operand_parse"] = dict(gt_operand_counts)
        assertions = _load(gt_dir / "assertion_results.json")
        row["assertions_verified"] = bool(
            assertions.get("required_verified") is True
            or assertions.get("all_verified") is True
        )
        row["assertion_differential_status"] = assertions.get("differential_status")
        row["assertion_count"] = sum(
            isinstance(item, dict) and item.get("verified") is True
            for item in assertions.get("assertions", [])
        )
        perturbations = _load(gt_dir / "perturbation_results.json")
        row["perturbation_verified"] = bool(
            perturbations.get("all_needed_witnessed") is True
            or perturbations.get("accepted_after_single_attempt") is True
        )
        reach = _load(gt_dir / "reachability_report.json")
        row["canonical_binary_identity"] = _canonical_binary_status(reach)
        row["reachability_checked"] = reach.get("reachability_checked") is True
        row["reachability"] = {
            key: reach.get(key)
            for key in (
                "R1_logic_entry_reached", "R2_parser_admitted",
                "traditional_source_reached",
                "R3_root_cause_function_reached", "R4_sink_line_reached",
                "R5_vulnerability_triggered", "target_vulnerability_triggered",
            )
        }
    row["static_ok"] = not errors and not row["missing_files"]
    row["errors"] = errors
    row["warnings"] = warnings
    return row


def validate_inventory(
    *,
    results_root: Path,
    gt_root: Path,
    sample_namespace: str,
    sample_ids: list[str] | None = None,
) -> dict[str, Any]:
    ids = sample_ids or _ids(results_root, sample_namespace)
    target_manifest = gt_root.parent / "dataset" / "evaluation_targets.json"
    target_ids: list[str] = []
    if target_manifest.is_file():
        try:
            target_doc = _load(target_manifest)
            target_ids = [str(item) for item in target_doc.get("samples", [])]
        except (OSError, json.JSONDecodeError):
            target_ids = []
    rows: list[dict[str, Any]] = []
    for sample_id in ids:
        gt_dir = resolve_gt_dir(sample_id, gt_root=gt_root, require=False)
        row = _static_row(gt_dir, sample_id) if gt_dir.is_dir() else {
            "sample_id": sample_id,
            "static_ok": False,
            "missing_files": ["sample_directory"],
            "errors": ["missing GT directory"],
            "warnings": [],
        }
        evidence_dir = gt_dir / "runtime_evidence"
        component_path = evidence_dir / "component_validation_o0.json"
        source_path = evidence_dir / "source_hit.json"
        row["dynamic_evidence"] = {
            "component_validation_o0": "present_auxiliary" if component_path.is_file() else "not_present",
            "source_hit": "present_auxiliary" if source_path.is_file() else "not_present",
            "reachability_calibration_v5": "present" if (gt_dir / "reachability_calibration_v5" / "reachability_hits.json").is_file() else "not_present",
        }
        calibration_path = gt_dir / "reachability_calibration_v5" / "reachability_hits.json"
        if calibration_path.is_file():
            try:
                calibration = _load(calibration_path)
                row["calibration_kinds"] = sorted({
                    str(hit.get("kind"))
                    for hit in calibration.get("hits", [])
                    if isinstance(hit, dict) and hit.get("kind")
                })
            except (OSError, json.JSONDecodeError) as exc:
                row["dynamic_evidence"]["reachability_calibration_v5"] = "invalid"
                row["errors"].append(f"invalid reachability_calibration_v5/reachability_hits.json: {exc}")
        if component_path.is_file():
            try:
                component = _load(component_path)
                row["dynamic_component_overall"] = component.get("overall")
            except (OSError, json.JSONDecodeError) as exc:
                row["dynamic_evidence"]["component_validation_o0"] = "invalid"
                row["errors"].append(f"invalid component_validation_o0.json: {exc}")
        rows.append(row)

    static_counts = Counter(
        "ok" if row.get("static_ok") else "failed" for row in rows
    )
    component_counts = Counter(
        row["dynamic_evidence"]["component_validation_o0"] for row in rows
    )
    pilot_counts = Counter(row.get("o0_pilot_status") or "not_present" for row in rows)
    source_counts = Counter(
        row["dynamic_evidence"]["source_hit"] for row in rows
    )
    calibration_counts = Counter(
        row["dynamic_evidence"]["reachability_calibration_v5"] for row in rows
    )
    calibration_kind_counts = Counter(
        kind
        for row in rows
        for kind in (row.get("calibration_kinds") or [])
    )
    binary_identity_counts = Counter(
        row.get("canonical_binary_identity", "not_proven") for row in rows
    )
    assertion_counts = Counter(
        "verified" if row.get("assertions_verified") else "not_verified" for row in rows
    )
    differential_counts = Counter(str(row.get("assertion_differential_status")) for row in rows)
    gt_operand_parse = Counter()
    for row in rows:
        gt_operand_parse.update(row.get("gt_operand_parse") or {})
    reachability_counts: dict[str, Counter[str]] = {}
    for key in (
        "R1_logic_entry_reached", "R2_parser_admitted",
        "traditional_source_reached",
        "R3_root_cause_function_reached", "R4_sink_line_reached",
        "R5_vulnerability_triggered", "target_vulnerability_triggered",
    ):
        reachability_counts[key] = Counter(str((row.get("reachability") or {}).get(key)) for row in rows)
    return {
        "schema_version": "gt-component-validation-v1",
        "sample_namespace": sample_namespace,
        "sample_count": len(ids),
        "sample_set": {
            "source": f"poc_generation/poc_results/{sample_namespace}",
            "target_manifest": str(target_manifest) if target_ids else None,
            "target_manifest_count": len(target_ids) if target_ids else None,
            "target_only": sorted(set(target_ids) - set(ids)) if target_ids else [],
            "results_only": sorted(set(ids) - set(target_ids)) if target_ids else [],
        },
        "policy": {
            "gt_trigger_source": "existing reachability_report.R5/target_vulnerability_triggered; not recomputed from auxiliary witnesses",
            "component_binary": "native evaluator binary identity is required; same-opt debug is auxiliary only",
            "evaluator_binary": "pinned vulnerable image/evaluator artifacts remain authoritative for sanitizer, reachability, and GT trigger",
            "storage_bound": {
                "max_active_images": 1,
                "max_active_containers": 1,
                "temporary_build_workspaces": 1,
                "image_retention": "none_after_sample",
                "compact_evidence_only": True,
                "runner_lock": "gt_results/.o0_pilot.lock",
            },
            "mutation": "none; raw GT and analysis artifacts are unchanged",
        },
        "summary": {
            "static": dict(static_counts),
            "component_validation_o0": dict(component_counts),
            "o0_pilot": dict(pilot_counts),
            "source_hit": dict(source_counts),
            "reachability_calibration_v5": dict(calibration_counts),
            "reachability_calibration_kinds": dict(calibration_kind_counts),
            "canonical_binary_identity": dict(binary_identity_counts),
            "assertions": dict(assertion_counts),
            "assertion_differential_status": dict(differential_counts),
            "gt_operand_parse": dict(gt_operand_parse),
            "reachability": {key: dict(value) for key, value in reachability_counts.items()},
        },
        "rows": rows,
    }
