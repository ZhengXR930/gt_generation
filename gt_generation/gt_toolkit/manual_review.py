"""Review one manually authored GT package without generating semantic claims.

This command is intentionally read-only. The source-level locations,
invariants, relations, and the choice of perturbation remain a human/agent
review responsibility. The toolkit only checks that the proposed package is
internally consistent, that its vulnerable/fixed evidence is present, and
that the derived probe contract agrees with the stored evidence.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from .package_audit import audit_package
from .probe_manifest import build_manifest
from .validate import validate_data


REQUIRED_FILES = (
    "sample_info.json",
    "ground_truth.json",
    "oracle/oracle.json",
    "verified_invariants.json",
    "verified_assertions.json",
    "assertion_results.json",
    "event_locations.json",
    "probe_manifest.json",
    "reproduction_report.json",
    "manual_validation_report.json",
    "manual_replay_validation.json",
)


def _read(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path} must contain one JSON object")
    return value


def _source_root(result_dir: Path) -> Path | None:
    candidates = sorted(result_dir.glob("runtime-vulnerable.*"))
    return candidates[0] if candidates else None


def _manual_evidence_errors(
    ground_truth: dict[str, Any],
    oracle: dict[str, Any],
    reproduction: dict[str, Any],
    invariants: dict[str, Any],
    assertions: dict[str, Any],
    assertion_results: dict[str, Any],
    manual_validation: dict[str, Any],
    manual_replay: dict[str, Any],
) -> list[str]:
    errors: list[str] = []
    sample_id = str(ground_truth.get("sample_id") or "")

    if str(oracle.get("status") or "").lower() != "ready":
        errors.append("oracle/oracle.json status is not ready")
    detector = oracle.get("detector")
    if not isinstance(detector, dict) or not detector.get("kind"):
        errors.append("oracle/oracle.json has no detector.kind")
    if reproduction.get("vulnerable_reproduced") is not True:
        errors.append("reproduction_report.json does not confirm vulnerable reproduction")
    if reproduction.get("matches_issue") is not True:
        errors.append("reproduction_report.json does not confirm issue matching")
    if reproduction.get("differential_status") != "confirmed":
        errors.append("reproduction_report.json differential_status is not confirmed")
    if reproduction.get("fixed_oracle_checked") is not True:
        errors.append("reproduction_report.json did not check the fixed oracle")

    if invariants.get("sample_id") != sample_id:
        errors.append("verified_invariants.json sample_id mismatch")
    nodes = invariants.get("nodes")
    edges = invariants.get("edges")
    if not isinstance(nodes, list) or not nodes:
        errors.append("verified_invariants.json has no invariant nodes")
    if not isinstance(edges, list) or not edges:
        errors.append("verified_invariants.json has no invariant edges")
    root_id = (invariants.get("root_cause_criterion") or {}).get("invariant_id")
    if not root_id:
        errors.append("verified_invariants.json has no root_cause_criterion")

    assertion_items = assertions.get("assertions")
    if not isinstance(assertion_items, list) or not assertion_items:
        errors.append("verified_assertions.json has no assertions")
    else:
        kinds = {str(item.get("kind")) for item in assertion_items if isinstance(item, dict)}
        if "required" not in kinds:
            errors.append("verified_assertions.json has no required root-obligation assertion")
        if "transition" not in kinds and edges:
            errors.append("invariant edges exist but no transition assertion exists")
    if assertion_results.get("all_verified") is not True:
        errors.append("assertion_results.json all_verified is not true")
    if assertion_results.get("differential_status") != "confirmed":
        errors.append("assertion_results.json differential_status is not confirmed")

    if manual_validation.get("sample_id") != sample_id:
        errors.append("manual_validation_report.json sample_id mismatch")
    if manual_validation.get("review_status") != "manual_semantic_verified":
        errors.append("manual_validation_report.json is not marked manual_semantic_verified")
    if manual_replay.get("sample_id") != sample_id:
        errors.append("manual_replay_validation.json sample_id mismatch")
    if manual_replay.get("verified") is not True:
        errors.append("manual_replay_validation.json is not verified")
    if manual_replay.get("differential_status") != "confirmed":
        errors.append("manual_replay_validation.json differential_status is not confirmed")

    return errors


def review_package(result_dir: Path) -> dict[str, Any]:
    result_dir = result_dir.resolve()
    errors: list[str] = []
    warnings: list[str] = []
    presence: dict[str, bool] = {}
    documents: dict[str, dict[str, Any]] = {}

    for relative in REQUIRED_FILES:
        path = result_dir / relative
        present = path.is_file()
        presence[relative] = present
        if not present:
            errors.append(f"missing manual-review artifact: {relative}")

    def load(relative: str) -> dict[str, Any]:
        path = result_dir / relative
        if not path.is_file():
            return {}
        try:
            value = _read(path)
        except Exception as exc:
            errors.append(f"unreadable {relative}: {exc}")
            return {}
        documents[relative] = value
        return value

    sample_info = load("sample_info.json")
    ground_truth = load("ground_truth.json")
    oracle = load("oracle/oracle.json")
    reproduction = load("reproduction_report.json")
    invariants = load("verified_invariants.json")
    assertions = load("verified_assertions.json")
    assertion_results = load("assertion_results.json")
    load("event_locations.json")
    probe_manifest = load("probe_manifest.json")
    manual_validation = load("manual_validation_report.json")
    manual_replay = load("manual_replay_validation.json")

    sample_id = str(ground_truth.get("sample_id") or sample_info.get("sample_id") or "")
    if not sample_id:
        errors.append("ground_truth.json has no sample_id")

    source_root = _source_root(result_dir)
    validation = validate_data(
        ground_truth,
        ground_truth=str(result_dir / "ground_truth.json"),
        source_root=source_root,
    )
    errors.extend(f"strict validation: {message}" for message in validation.errors)
    errors.extend(f"strict validation warning: {message}" for message in validation.warnings)

    audit = audit_package(result_dir)
    errors.extend(f"package audit: {message}" for message in audit.get("errors", []))
    warnings.extend(f"package audit: {message}" for message in audit.get("warnings", []))

    errors.extend(
        _manual_evidence_errors(
            ground_truth,
            oracle,
            reproduction,
            invariants,
            assertions,
            assertion_results,
            manual_validation,
            manual_replay,
        )
    )

    if probe_manifest:
        try:
            derived = build_manifest(result_dir)
            if probe_manifest != derived:
                errors.append("probe_manifest.json differs from the evidence-derived manifest")
        except Exception as exc:
            errors.append(f"probe manifest derivation failed: {exc}")

    parser = ground_truth.get("parser")
    parser_status = "declared"
    if isinstance(parser, dict) and str(parser.get("status") or "").lower() in {
        "n/a", "not_applicable", "not-applicable"
    }:
        parser_status = "not_applicable"
    elif not isinstance(parser, dict):
        warnings.append("parser is not declared; a new package should explicitly declare it or mark it not_applicable")

    node_count = len(invariants.get("nodes") or []) if isinstance(invariants.get("nodes"), list) else 0
    edge_count = len(invariants.get("edges") or []) if isinstance(invariants.get("edges"), list) else 0
    assertion_count = len(assertions.get("assertions") or []) if isinstance(assertions.get("assertions"), list) else 0

    report = {
        "schema_version": "gt-manual-review-v1",
        "sample_id": sample_id,
        "result_dir": str(result_dir),
        "mode": "manual_single_sample",
        "ok": not errors,
        "errors": errors,
        "warnings": warnings,
        "artifact_presence": presence,
        "semantic_summary": {
            "language": ground_truth.get("language"),
            "dataset": ground_truth.get("dataset"),
            "oracle_kind": (oracle.get("detector") or {}).get("kind") if isinstance(oracle.get("detector"), dict) else None,
            "parser": parser_status,
            "invariant_nodes": node_count,
            "invariant_edges": edge_count,
            "assertions": assertion_count,
            "root_cause_criterion": (invariants.get("root_cause_criterion") or {}).get("invariant_id"),
            "differential_status": assertion_results.get("differential_status"),
        },
        "checks": {
            "strict_schema": validation.as_dict(strict=True),
            "package_audit": audit,
            "evidence_derived_probe_manifest": bool(probe_manifest),
        },
    }
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--result-dir", required=True, type=Path)
    parser.add_argument("--out", type=Path, help="Optional report path; omitted means no file is written.")
    args = parser.parse_args(argv)
    report = review_package(args.result_dir)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
