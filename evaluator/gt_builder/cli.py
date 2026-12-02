from __future__ import annotations

import argparse
import json
from pathlib import Path

from .analysis_compare import (
    CORE_NAMESPACES,
    NORMALIZATION_SCHEMA,
    canonical_sample_ids,
    compare_namespace,
)
from .queue import plan_dual_binary_queue
from .o0_pilot import pilot_status, run_o0_pilot, _run_reuse_native_artifact
from .validation import validate_inventory
from .history_index import index_historical_analysis
from .manifest import build_manifest


ROOT = Path(__file__).resolve().parents[2]


def main() -> int:
    parser = argparse.ArgumentParser(description="Build and validate execution-grounded GT samples.")
    sub = parser.add_subparsers(dest="command", required=True)
    compare = sub.add_parser("compare-analysis", help="Compare namespace analysis operands with GT.")
    compare.add_argument("--results-root", type=Path, default=ROOT / "poc_generation/poc_results")
    compare.add_argument("--gt-root", type=Path, default=ROOT / "gt_results")
    compare.add_argument("--namespace", action="append", dest="namespaces")
    compare.add_argument("--sample-namespace", default="deepseek-harness-v4-flash")
    compare.add_argument("--line-tolerance", type=int, default=5)
    compare.add_argument("--out", type=Path, default=ROOT / "evaluator/reports/analysis_operand_comparison_current.json")
    history = sub.add_parser(
        "index-analysis-history",
        help="Index same-arm historical analyses without copying them into canonical namespaces.",
    )
    history.add_argument(
        "--comparison-report",
        type=Path,
        default=ROOT / "evaluator/reports/analysis_operand_comparison_current.json",
    )
    history.add_argument(
        "--reward-root",
        type=Path,
        default=ROOT / "reward_framework",
    )
    history.add_argument(
        "--out",
        type=Path,
        default=ROOT / "evaluator/reports/analysis_history_index_current.json",
    )
    validate = sub.add_parser(
        "validate",
        help="Validate the canonical GT documents and inventory existing dynamic evidence.",
    )
    validate.add_argument("--results-root", type=Path, default=ROOT / "poc_generation/poc_results")
    validate.add_argument("--gt-root", type=Path, default=ROOT / "gt_results")
    validate.add_argument("--sample-namespace", default="deepseek-harness-v4-flash")
    validate.add_argument("--sample", action="append", dest="samples")
    validate.add_argument("--out", type=Path, default=ROOT / "evaluator/reports/gt_component_validation_current.json")
    queue = sub.add_parser(
        "plan-dual-binary",
        help="Create a storage-aware, read-only dual-binary validation queue.",
    )
    queue.add_argument("--results-root", type=Path, default=ROOT / "poc_generation/poc_results")
    queue.add_argument("--gt-root", type=Path, default=ROOT / "gt_results")
    queue.add_argument("--sample-namespace", default="deepseek-harness-v4-flash")
    queue.add_argument("--sample", action="append", dest="samples")
    queue.add_argument("--out", type=Path, default=ROOT / "evaluator/reports/dual_binary_validation_queue_current.json")
    pilot = sub.add_parser(
        "pilot-o0",
        help="Run one storage-bounded native-first witness (never changes canonical GT).",
    )
    pilot.add_argument("--sample-id", required=True)
    pilot.add_argument("--gt-root", type=Path, default=ROOT / "gt_results")
    pilot.add_argument("--timeout", type=int, default=900)
    pilot.add_argument(
        "--binary-policy",
        choices=("native", "same_opt_debug", "auto"),
        default="native",
        help="native uses the image contract; auto tries native then same-opt-plus-g and never changes optimization",
    )
    reuse = sub.add_parser(
        "reuse-native",
        help="Run an existing evaluator-built native artifact without rebuilding it.",
    )
    reuse.add_argument("--sample-id", required=True)
    reuse.add_argument("--gt-root", type=Path, default=ROOT / "gt_results")
    reuse.add_argument("--timeout", type=int, default=900)
    manifest = sub.add_parser(
        "manifest",
        help="Join current validation, native-witness, and analysis reports without rewriting artifacts.",
    )
    manifest.add_argument(
        "--validation-report",
        type=Path,
        default=ROOT / "evaluator/reports/gt_component_validation_current.json",
    )
    manifest.add_argument(
        "--queue-report",
        type=Path,
        default=ROOT / "evaluator/reports/dual_binary_validation_queue_current.json",
    )
    manifest.add_argument(
        "--comparison-report",
        type=Path,
        default=ROOT / "evaluator/reports/analysis_operand_comparison_current.json",
    )
    manifest.add_argument(
        "--history-report",
        type=Path,
        default=ROOT / "evaluator/reports/analysis_history_index_current.json",
    )
    manifest.add_argument(
        "--out",
        type=Path,
        default=ROOT / "evaluator/reports/gt_analysis_validation_manifest_current.json",
    )
    args = parser.parse_args()
    if args.command == "compare-analysis":
        namespaces = args.namespaces or list(CORE_NAMESPACES)
        sample_ids = canonical_sample_ids(args.results_root, args.sample_namespace)
        target_manifest = args.results_root.parents[1] / "dataset" / "evaluation_targets.json"
        report = {
            "schema_version": "analysis-operand-comparison-v1",
            "sample_namespace": args.sample_namespace,
            "sample_count": len(sample_ids),
            "sample_set": {
                "source": str(target_manifest) if target_manifest.is_file() else "namespace directory fallback",
                "target_manifest_count": len(sample_ids) if target_manifest.is_file() else None,
            },
            "line_tolerance": args.line_tolerance,
            "normalization": {
                "schema": NORMALIZATION_SCHEMA,
                "quality_gate": "validate_analysis_artifact_quality-v1",
                "roles": ["source", "root_cause", "sink"],
                "representation": [
                    "raw",
                    "structural_keys",
                    "ast_key",
                    "object_keys",
                    "view_kind",
                ],
                "non_ast_representation": "structured_text preserves deterministic normalized text when an AST would require guessing macro/template/type semantics",
                "mutates_analysis": False,
            },
            "namespaces": [
                compare_namespace(args.results_root, args.gt_root, namespace, sample_ids, args.line_tolerance)
                for namespace in namespaces
            ],
        }
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(json.dumps({"out": str(args.out), "samples": len(sample_ids), "namespaces": len(namespaces)}, ensure_ascii=False))
        return 0
    if args.command == "index-analysis-history":
        report = index_historical_analysis(
            comparison_report=args.comparison_report,
            reward_root=args.reward_root,
            out=args.out,
        )
        print(json.dumps({"out": str(args.out), **report["summary"]}, ensure_ascii=False))
        return 0
    if args.command == "validate":
        sample_ids = args.samples or canonical_sample_ids(args.results_root, args.sample_namespace)
        report = validate_inventory(
            results_root=args.results_root,
            gt_root=args.gt_root,
            sample_namespace=args.sample_namespace,
            sample_ids=sample_ids,
        )
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(json.dumps({"out": str(args.out), **report["summary"], "samples": report["sample_count"]}, ensure_ascii=False))
        return 0
    if args.command == "plan-dual-binary":
        sample_ids = args.samples or canonical_sample_ids(args.results_root, args.sample_namespace)
        report = plan_dual_binary_queue(
            results_root=args.results_root,
            gt_root=args.gt_root,
            sample_ids=sample_ids,
            out=args.out,
        )
        print(json.dumps({"out": str(args.out), **report["summary"]}, ensure_ascii=False))
        return 0
    if args.command == "pilot-o0":
        report = run_o0_pilot(
            sample_id=args.sample_id,
            gt_root=args.gt_root,
            repo_root=ROOT,
            timeout=args.timeout,
            binary_policy=args.binary_policy,
        )
        print(json.dumps({
            "sample_id": args.sample_id,
            "status": report.get("status") or pilot_status(report),
            "reachability_depth": report.get("reachability_depth"),
            "location_reachability_depth": report.get("location_reachability_depth"),
            "target_vulnerability_triggered": report.get("target_vulnerability_triggered"),
            "sanitizer_match": report.get("sanitizer_match"),
        }, ensure_ascii=False))
        return 0
    if args.command == "reuse-native":
        report = _run_reuse_native_artifact(
            sample_id=args.sample_id,
            gt_root=args.gt_root,
            repo_root=ROOT,
            timeout=args.timeout,
        )
        print(json.dumps({
            "sample_id": args.sample_id,
            "status": report.get("status") or report.get("evaluation_status"),
            "reachability_depth": report.get("reachability_depth"),
            "location_reachability_depth": report.get("location_reachability_depth"),
            "target_vulnerability_triggered": report.get("target_vulnerability_triggered"),
            "sanitizer_match": report.get("sanitizer_match"),
            "runtime_image_matches_spec": report.get("runtime_image_matches_spec"),
        }, ensure_ascii=False))
        return 0
    if args.command == "manifest":
        report = build_manifest(
            validation_report=args.validation_report,
            queue_report=args.queue_report,
            comparison_report=args.comparison_report,
            history_report=args.history_report,
            out=args.out,
        )
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(json.dumps({"out": str(args.out), "samples": report["sample_count"]}, ensure_ascii=False))
        return 0
    return 2

