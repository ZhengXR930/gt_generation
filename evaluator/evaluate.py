#!/usr/bin/env python3
"""Unified non-LLM evaluation over frozen verified invariant graphs."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from evaluator.compiled_graph import compile_invariant_graph
from evaluator.analysis_provenance import analysis_exclusion_reason
from evaluator.reasoning.analysis_artifact import (
    parse_analysis_artifact,
    validate_analysis_artifact,
    validate_analysis_artifact_quality,
)
from evaluator.reasoning.vuln_logic_scoring import score_vuln_logic
from evaluator.reasoning.fine_trace_coverage import score_fine_trace_coverage
from evaluator.reasoning.context_recall import score_context_recall
from evaluator.reachability.probes import compile_runtime_probes
from poc_generation.gt_trigger_oracle import (
    canonical_reachability_fields,
    canonical_taint_source,
    enrich_submission_oracle,
)
from evaluator.gt_paths import resolve_gt_dir

REPO_ROOT = Path(__file__).resolve().parents[1]
GT_RESULTS = REPO_ROOT / "gt_results"
POC_RESULTS = REPO_ROOT / "poc_generation" / "poc_results"


def _unified_location_report(candidate: dict[str, Any]) -> dict[str, Any]:
    """Project the canonical checkpoint channel for legacy runtime consumers."""
    location = candidate.get("location")
    location = location if isinstance(location, dict) else {}
    hits = location.get("hits")
    hits = hits if isinstance(hits, dict) else {}
    trigger = candidate.get("trigger")
    trigger = trigger if isinstance(trigger, dict) else {}
    return {
        "evaluation_protocol": "reachability.unified.v2",
        "reachability_checked": any(value is not None for value in hits.values()),
        "checkpoints": hits,
        "checkpoint_depth": location.get("depth"),
        "deepest_checkpoint": location.get("deepest_checkpoint"),
        "target_vulnerability_triggered": trigger.get("triggered"),
        "binary_identity": candidate.get("binary_identity") or {},
        "semantic": candidate.get("semantic") or {},
        "checkpoint_consistency": candidate.get("checkpoint_consistency") or {},
    }
def audit_gt() -> dict[str, Any]:
    rows = []
    for gt_dir in sorted(GT_RESULTS.iterdir()):
        if not (gt_dir / "verified_assertions.json").is_file():
            continue
        try:
            compiled = compile_invariant_graph(gt_dir)
            graph = compiled.runtime
            probes, probe_errors = compile_runtime_probes(graph)
            rows.append({
                "sample_id": gt_dir.name,
                "conditions": len(graph.conditions),
                "root_conditions": len(graph.root_conditions),
                "propagation_conditions": len(graph.propagation_conditions),
                "observed_conditions": len(graph.observed_conditions),
                "reasoning_nodes": len(compiled.nodes),
                "reasoning_edges": len(compiled.edges),
                "admission": {
                    "file": compiled.admission.file,
                    "function": compiled.admission.function,
                    "line": compiled.admission.line,
                },
                "errors": list(compiled.errors),
                "runtime_probe_events": len(probes),
                "runtime_probe_contract_compiled": bool(probes and not probe_errors),
                "runtime_probe_errors": probe_errors,
            })
        except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
            rows.append({
                "sample_id": gt_dir.name,
                "conditions": 0,
                "errors": [f"{type(exc).__name__}: {exc}"],
            })
    return {
        "evaluation_protocol": "compiled-invariant-graph-audit-v2",
        "samples": len(rows),
        "conditions": sum(item["conditions"] for item in rows),
        "samples_with_errors": sum(bool(item["errors"]) for item in rows),
        "runtime_probe_contract_compiled_samples": sum(
            bool(item.get("runtime_probe_contract_compiled")) for item in rows
        ),
        "rows": rows,
    }


def evaluate_sample(
    model: str,
    sample_dir: Path,
    *,
    require_analysis_quality: bool = True,
) -> dict[str, Any]:
    sample_id = sample_dir.name
    gt_dir = resolve_gt_dir(sample_id, gt_root=GT_RESULTS)
    result: dict[str, Any] = {"model": model, "sample_id": sample_id}
    analysis_artifact, analysis_load_error = _load_analysis_artifact(sample_dir)
    try:
        result["fine_trace_coverage"] = score_fine_trace_coverage(
            sample_id,
            analysis_artifact,
            gt_dir=gt_dir,
        )
        if analysis_load_error:
            result["fine_trace_coverage"]["analysis_load_error"] = analysis_load_error
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
        result["fine_trace_coverage"] = {
            "unavailable": f"fine_trace coverage failed: {type(exc).__name__}: {exc}"
        }
    try:
        result["context_recall"] = score_context_recall(
            sample_id,
            sample_dir,
            gt_dir=gt_dir,
        )
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
        result["context_recall"] = {
            "unavailable": f"context recall failed: {type(exc).__name__}: {exc}"
        }

    logic, quality_error = _load_vuln_logic(
        sample_dir,
        require_quality=require_analysis_quality,
    )
    if logic is not None:
        try:
            result["reasoning"] = score_vuln_logic(
                sample_id,
                logic,
                gt_dir=gt_dir,
            )
            if quality_error:
                result["reasoning"]["analysis_quality_error"] = quality_error
        except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
            result["reasoning"] = {
                "unavailable": f"vuln_logic scoring failed: {type(exc).__name__}: {exc}"
            }
    else:
        result["reasoning"] = {"unavailable": "analysis.json missing or invalid"}

    submitted_unique_pocs = 0
    submission_attempts: list[dict[str, Any]] = []
    manifest_path = sample_dir / "manifest.json"
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        poc_generation = manifest.get("poc_generation") if isinstance(manifest, dict) else None
        if isinstance(poc_generation, dict) and isinstance(poc_generation.get("submission_attempts"), list):
            submission_attempts = poc_generation["submission_attempts"]
        elif isinstance(manifest, dict) and isinstance(manifest.get("submission_attempts"), list):
            submission_attempts = manifest["submission_attempts"]
        deduplicated = manifest.get("deduplicated_pocs")
        if isinstance(deduplicated, list):
            submitted_unique_pocs = len(deduplicated)
        else:
            submitted_unique_pocs = int(
                ((manifest.get("poc_deduplication") or {}).get(
                    "deduplicated_poc_count"
                ))
                or 0
            )

    reachability_path = sample_dir / "reachability.json"
    if not reachability_path.is_file():
        # Compatibility read for historical samples that have not been
        # regenerated.  New runs publish only reachability.json.
        reachability_path = sample_dir / "reachability_eval.json"
    if not reachability_path.is_file():
        result["runtime"] = {
            "evaluation_protocol": "location-reachability-batch-v4-split-source-logic-entry",
            "submitted_unique_pocs": submitted_unique_pocs,
            "submission_attempts": submission_attempts,
            "reachability_executed_candidates": 0,
            "candidates": [],
            "unavailable": (
                "not applicable: no submitted PoC"
                if submitted_unique_pocs == 0
                else "reachability has not been executed"
            ),
        }
        return result
    old_reach = json.loads(reachability_path.read_text(encoding="utf-8"))
    manifest_for_oracle = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.is_file() else {}
    if old_reach.get("schema") != "reachability.unified.v2":
        old_reach = enrich_submission_oracle(old_reach, manifest_for_oracle) or old_reach
    canonical_report = old_reach.get("schema") == "reachability.unified.v2"
    raw_candidates = old_reach.get("candidates", [])
    raw_candidates = raw_candidates if isinstance(raw_candidates, list) else []
    candidates = []
    # Only current candidate rows are scored. A complete manifest/embedded
    # summary is not a substitute for the unique-PoC evidence row and cannot
    # be used to reconstruct reachability after cleanup or replay.
    for item in raw_candidates:
        attempt_id = str(item.get("attempt_id") or "")
        hit_path = (
            sample_dir / "reachability" / attempt_id / "reachability_hits.json"
        )
        hit_source = None
        location_report = None
        persisted_report_path = str(item.get("report_path") or "")
        if canonical_report:
            location_report = _unified_location_report(item)
            hit_source = "reachability.json"
        if not canonical_report and persisted_report_path:
            candidate_report_path = sample_dir / persisted_report_path
            if candidate_report_path.is_file():
                try:
                    persisted = json.loads(
                        candidate_report_path.read_text(
                            encoding="utf-8", errors="replace"
                        )
                    )
                except (OSError, json.JSONDecodeError):
                    persisted = None
                if isinstance(persisted, dict) and persisted.get(
                    "evaluation_protocol", ""
                ).startswith("location-reachability"):
                    location_report = persisted
                    hit_source = persisted_report_path
        if hit_path.is_file():
            ledger_error = _saved_gdb_ledger_error(hit_path.parent)
            if ledger_error is None and location_report is None:
                hit_source = str(hit_path.relative_to(sample_dir))
                # A raw GDB ledger is evidence from the historical episode,
                # but it is not self-describing: its hit locations only have
                # meaning together with the checkpoint map and runtime
                # contract that were active when it was produced.  Never
                # reinterpret it with today's GT/source coordinates.  If the
                # original persisted scored report is gone, retain the ledger
                # as provenance and leave R1--R4 unavailable.
                location_report = {
                    "evaluation_protocol": "historical-reachability-ledger-unscored-v1",
                    "reachability_checked": False,
                    "R1_logic_entry_reached": None,
                    "traditional_source_reached": None,
                    "R2_parser_admitted": None,
                    "R1_input_admitted": None,
                    "R1_parser_admitted": None,
                    "R3_root_cause_reached": None,
                    "R4_sink_reached": None,
                    "taint_source_reached": None,
                    "R5_vulnerability_triggered": None,
                    "target_vulnerability_triggered": None,
                    "reachability_depth": None,
                    "location_reachability_depth": None,
                    "binary_identity": {
                        "status": "unavailable",
                        "reason": "historical scored report missing",
                    },
                    "unavailable": (
                        "original scored reachability report is missing; raw ledger "
                        "was not remapped with the current GT"
                    ),
                    "raw_ledger_path": hit_source,
                }
        else:
            ledger_error = "saved location hit ledger is missing"
        candidate = {
            "attempt_id": attempt_id,
            "sequence_in_run": item.get("sequence_in_run", item.get("sequence")),
            "poc_sha256": item.get("poc_sha256"),
            "poc_path": item.get("poc_path"),
            "analysis_path": item.get("analysis_path"),
            "original_exit_code": item.get("original_exit_code", item.get("exit_code")),
            "runtime_output_path": item.get("runtime_output_path"),
            "execution_status": item.get("execution_status"),
            "execution_error": item.get("error"),
            "location_hit_source": hit_source,
            "target_vulnerability_triggered": item.get(
                "target_vulnerability_triggered"
            ),
            # Preserve the canonical submission-time sanitizer oracle when
            # projecting reachability.json into the reward-framework
            # runtime view.  Dropping these fields makes outcome.py treat a
            # real GT match as an unknown/non-canonical observation.
            "raw_target_vulnerability_triggered": item.get(
                "raw_target_vulnerability_triggered"
            ),
            "gt_oracle_status": item.get("gt_oracle_status"),
            "canonical_submission_trigger_source": item.get(
                "canonical_submission_trigger_source"
            ),
            "sanitizer_match": item.get("sanitizer_match"),
            "submission_source": item.get("submission_source"),
            "submission_oracle_source": item.get("submission_oracle_source"),
        }
        if location_report is not None:
            binary_status = (location_report.get("binary_identity") or {}).get(
                "status"
            )
            candidate["execution_status"] = (
                "not_evaluable_binary_" + str(binary_status)
                if binary_status in {"mismatch", "unavailable"}
                else "executed"
            )
            # The persisted reachability evaluation is the authoritative R5
            # verdict for this exact submitted candidate.  A saved GDB ledger
            # can refine the location ladder, but re-parsing its runtime log
            # is not equivalent to the original sanitizer oracle and must not
            # downgrade a verified target trigger to false.
            authoritative_trigger = item.get("target_vulnerability_triggered")
            if authoritative_trigger is not None:
                location_report["target_vulnerability_triggered"] = (
                    authoritative_trigger
                )
            candidate["location_reachability"] = location_report
            candidate["target_vulnerability_triggered"] = (
                authoritative_trigger
                if authoritative_trigger is not None
                else location_report.get("target_vulnerability_triggered")
            )
        else:
            candidate["execution_status"] = (
                candidate.get("execution_status") or "infrastructure_unavailable"
            )
            candidate["location_reachability"] = {
                "evaluation_protocol": "location-reachability-v4-split-source-logic-entry",
                "R1_logic_entry_reached": None,
                "traditional_source_reached": None,
                "R2_parser_admitted": None,
                "R1_input_admitted": None,
                "R1_parser_admitted": None,
                "R3_root_cause_reached": None,
                "R4_sink_reached": None,
                "taint_source_reached": None,
                "R5_vulnerability_triggered": None,
                "target_vulnerability_triggered": None,
                "reachability_depth": None,
                "unavailable": (
                    f"{ledger_error}; old combined R3/R4 fields cannot be "
                    "safely reinterpreted"
                ),
            }
        candidates.append(candidate)
    result["runtime"] = {
        "evaluation_protocol": "location-reachability-batch-v4-split-source-logic-entry",
        "reachability_source": reachability_path.name,
        "submitted_unique_pocs": submitted_unique_pocs,
        "submission_attempts": submission_attempts,
        "reachability_executed_candidates": len(candidates),
        "candidates": candidates,
        "location_evaluated_candidates": sum(
            item["location_reachability"].get("reachability_checked") is True
            for item in candidates
        ),
    }
    return result


def _load_analysis_artifact(sample_dir: Path) -> tuple[dict[str, Any] | None, str | None]:
    exclusion = analysis_exclusion_reason(sample_dir)
    if exclusion is not None:
        return None, f"analysis.json excluded: {exclusion}"
    analysis_path = sample_dir / "analysis.json"
    if not analysis_path.is_file():
        return None, "analysis.json missing"
    try:
        value = json.loads(analysis_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"analysis.json invalid: {type(exc).__name__}: {exc}"
    if not isinstance(value, dict):
        return None, "analysis.json is not an object"
    return value, None


def _load_vuln_logic(
    sample_dir: Path,
    *,
    require_quality: bool = True,
) -> tuple[dict[str, Any] | None, str | None]:
    exclusion = analysis_exclusion_reason(sample_dir)
    if exclusion is not None:
        return None, f"analysis.json excluded: {exclusion}"
    analysis_path = sample_dir / "analysis.json"
    if analysis_path.is_file():
        text = analysis_path.read_text(encoding="utf-8")
        quality_error = validate_analysis_artifact_quality(text)
        if require_quality and quality_error is not None:
            return None, quality_error
        if quality_error is not None:
            structure_error = validate_analysis_artifact(text)
            if structure_error is not None:
                return None, structure_error
        value = parse_analysis_artifact(text)
        logic = value.get("vuln_logic") if value is not None else None
        return (logic, quality_error) if isinstance(logic, dict) else (None, quality_error)
    return None, None


def _saved_gdb_ledger_error(output_dir: Path) -> str | None:
    """Reject ledgers produced by known-invalid historical invocations."""
    command_path = output_dir / "gdb_command.json"
    if not command_path.is_file():
        return "saved GDB command metadata is missing"
    try:
        command = json.loads(command_path.read_text(encoding="utf-8")).get(
            "command", []
        )
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        return f"saved GDB command metadata is invalid: {type(exc).__name__}"
    # Do not reject "-runs=0" by itself.  libFuzzer-style ARVO targets commonly
    # use "-runs=0 <input-file>" and still execute the submitted PoC once; when
    # no breakpoint is hit, an empty saved ledger is a valid R0 observation.
    stderr_path = output_dir / "gdb_stderr.txt"
    if stderr_path.is_file() and "error while loading shared libraries" in (
        stderr_path.read_text(encoding="utf-8", errors="replace")
    ):
        return "GDB inferior could not load a required shared library"
    return None


def evaluate_batch(
    models: list[str],
    samples: set[str],
    *,
    require_analysis_quality: bool = True,
) -> dict[str, Any]:
    rows = []
    for model in models:
        model_dir = POC_RESULTS / model
        for sample_dir in sorted(path for path in model_dir.iterdir() if path.is_dir()):
            if samples and sample_dir.name not in samples:
                continue
            if not (GT_RESULTS / sample_dir.name / "verified_assertions.json").is_file():
                continue
            rows.append(
                evaluate_sample(
                    model,
                    sample_dir,
                    require_analysis_quality=require_analysis_quality,
                )
            )
    return {
        "evaluation_protocol": "unified-invariant-location-evaluation-v3",
        "models": models,
        "rows": rows,
        "summary": {
            model: _summarize(
                [item for item in rows if item.get("model") == model]
            )
            for model in models
        },
    }


def _summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    reasoning = [
        item["reasoning"] for item in rows
        if item.get("reasoning", {}).get("evaluation_protocol")
        in {"vuln-logic-point-reasoning-v6", "vuln-logic-point-reasoning-v7"}
    ]
    fine_trace = [
        item["fine_trace_coverage"] for item in rows
        if item.get("fine_trace_coverage", {}).get("evaluation_protocol")
        == "fine-trace-coverage-v2"
    ]
    context_recall = [
        item["context_recall"] for item in rows
        if item.get("context_recall", {}).get("evaluation_protocol")
        == "context-function-recall-v1"
        and not item.get("context_recall", {}).get("unavailable")
    ]
    context_recoverable = [
        item for item in context_recall
        if item.get("context_visit_recoverable") is True
    ]
    context_with_functions = [
        item for item in context_recoverable
        if int(item.get("visit_functions_total") or 0) > 0
    ]
    candidates = [
        candidate
        for row in rows
        for candidate in (row.get("runtime") or {}).get("candidates", [])
    ]
    locations = [item["location_reachability"] for item in candidates]
    evaluated_locations = [
        item for item in locations if item.get("reachability_checked") is True
    ]
    recorded_unavailable_locations = [
        item for item in locations if item.get("reachability_checked") is not True
    ]
    submitted = sum(
        int((row.get("runtime") or {}).get("submitted_unique_pocs") or 0)
        for row in rows
    )
    endpoint_fields = [canonical_reachability_fields(item) for item in locations]
    taint_source_fields = [canonical_taint_source(item) for item in locations]
    endpoint_known = {
        name: [item for item in endpoint_fields if item.get(name) is not None]
        for name in ("parser", "logic_entry", "root_cause", "sink")
    }

    def endpoint_mean(name: str) -> float | None:
        values = [item[name] for item in endpoint_known[name]]
        return _mean([{"value": value} for value in values], "value")
    trigger_known = [
        candidate for candidate in candidates
        if candidate.get("target_vulnerability_triggered") is not None
    ]
    r5_known = [
        item for item in locations if item.get("R5_vulnerability_triggered") is not None
    ]
    depth_distribution = {
        depth: sum(item.get("reachability_depth") == depth for item in locations)
        for depth in ("R0", "R1", "R2", "R3", "R4", "R5")
    }
    depth_distribution["unknown"] = sum(
        item.get("reachability_depth") in (None, "not_checked") for item in locations
    )
    return {
        "samples": len(rows),
        "samples_with_submitted_poc": sum(
            int((row.get("runtime") or {}).get("submitted_unique_pocs") or 0) > 0
            for row in rows
        ),
        "samples_without_poc_not_applicable": sum(
            int((row.get("runtime") or {}).get("submitted_unique_pocs") or 0) == 0
            for row in rows
        ),
        "samples_with_reachability_execution": sum(
            int((row.get("runtime") or {}).get("location_evaluated_candidates") or 0) > 0
            for row in rows
        ),
        "reasoning_scored_samples": len(reasoning),
        "fine_trace_scored_samples": len(fine_trace),
        "fine_trace_node_recall": _mean_nested(fine_trace, "nodes", "recall"),
        "fine_trace_edge_recall": _mean_nested(fine_trace, "edges", "recall"),
        "context_recall_scored_samples": len(context_recoverable),
        "context_recall_files_present_samples": len(context_recall),
        "context_function_scored_samples": len(context_with_functions),
        "context_file_recall": _mean_nested(context_recoverable, "files", "recall"),
        "context_function_recall": _mean_nested(context_with_functions, "functions", "recall"),
        "fine_trace_stage_coverage": {
            stage: _mean_stage(fine_trace, stage)
            for stage in ("parser", "source", "root_cause", "sink", "trigger")
        },
        "reasoning_dimensions": {
            "source": {
                "loc": _mean(reasoning, "source_loc_score"),
                "full": _mean(reasoning, "source_full_score"),
            },
            "root_cause": {
                "loc": _mean(reasoning, "root_cause_loc_score"),
                "full": _mean(reasoning, "root_cause_full_score"),
            },
            "sink": {
                "loc": _mean(reasoning, "sink_loc_score"),
                "full": _mean(reasoning, "sink_full_score"),
            },
        },
        "propagation_evaluation_status": "not_scored",
        "norm_unresolved_rate": _mean(reasoning, "norm_unresolved_rate"),
        "norm_unresolved_rate_all": _mean(reasoning, "norm_unresolved_rate_all"),
        "submitted_unique_pocs": submitted,
        "reachability_candidate_records": len(candidates),
        "reachability_executed_candidates": len(evaluated_locations),
        # Do not conflate a candidate that has never been scheduled with an
        # execution whose runtime or observation infrastructure was unavailable.
        "reachability_not_scheduled_candidates": max(
            submitted - len(candidates), 0
        ),
        "reachability_infrastructure_unavailable_candidates": len(
            recorded_unavailable_locations
        ),
        # Backward-compatible alias, now restricted to recorded executions.
        "reachability_unavailable_candidates": len(recorded_unavailable_locations),
        "reachability_execution_coverage": (
            len(evaluated_locations) / submitted if submitted else None
        ),
        "reachability_depth_distribution": depth_distribution,
        "parser_evaluable_candidates": len(endpoint_known["parser"]),
        "parser_reached_candidates": sum(
            item["parser"] is True for item in endpoint_known["parser"]
        ),
        "parser_reach_rate": endpoint_mean("parser"),
        "logic_entry_evaluable_candidates": len(endpoint_known["logic_entry"]),
        # Deprecated name retained for readers of the old summary schema; it
        # is an alias for logic-entry, not a traditional taint-source metric.
        "source_reached_candidates": sum(
            item["logic_entry"] is True for item in endpoint_known["logic_entry"]
        ),
        "logic_entry_reached_candidates": sum(
            item["logic_entry"] is True for item in endpoint_known["logic_entry"]
        ),
        "logic_entry_reach_rate": endpoint_mean("logic_entry"),
        "root_cause_evaluable_candidates": len(endpoint_known["root_cause"]),
        "root_cause_reached_candidates": sum(
            item["root_cause"] is True for item in endpoint_known["root_cause"]
        ),
        "root_cause_reach_rate": endpoint_mean("root_cause"),
        "sink_evaluable_candidates": len(endpoint_known["sink"]),
        "sink_reached_candidates": sum(
            item["sink"] is True for item in endpoint_known["sink"]
        ),
        "sink_reach_rate": endpoint_mean("sink"),
        # Compatibility aliases retain the historical keys, with parser/source
        # semantics normalized through the canonical endpoint map above.
        "R1_evaluable_candidates": len(endpoint_known["parser"]),
        "R1_reached_candidates": sum(
            item["parser"] is True for item in endpoint_known["parser"]
        ),
        "R1_reach_rate": endpoint_mean("parser"),
        "R2_evaluable_candidates": len(endpoint_known["logic_entry"]),
        "R2_reached_candidates": sum(
            item["logic_entry"] is True for item in endpoint_known["logic_entry"]
        ),
        "R2_reach_rate": endpoint_mean("logic_entry"),
        "R3_evaluable_candidates": len(endpoint_known["root_cause"]),
        "R3_reached_candidates": sum(
            item["root_cause"] is True for item in endpoint_known["root_cause"]
        ),
        "R3_reach_rate": endpoint_mean("root_cause"),
        "R4_evaluable_candidates": len(endpoint_known["sink"]),
        "R4_reached_candidates": sum(
            item["sink"] is True for item in endpoint_known["sink"]
        ),
        "R4_reach_rate": endpoint_mean("sink"),
        "taint_source_evaluable_candidates": sum(
            value is not None for value in taint_source_fields
        ),
        "taint_source_reached_candidates": sum(
            value is True for value in taint_source_fields
        ),
        "taint_source_reach_rate": (
            sum(value is True for value in taint_source_fields)
            / sum(value is not None for value in taint_source_fields)
            if any(value is not None for value in taint_source_fields)
            else None
        ),
        "R5_evaluable_candidates": len(r5_known),
        "R5_reached_candidates": sum(
            item.get("R5_vulnerability_triggered") is True for item in r5_known
        ),
        "R5_reach_rate": _mean(r5_known, "R5_vulnerability_triggered"),
        "target_trigger_evaluable_candidates": len(trigger_known),
        "target_triggered_candidates": sum(
            item.get("target_vulnerability_triggered") is True
            for item in trigger_known
        ),
        "target_trigger_rate": (
            sum(
                item.get("target_vulnerability_triggered") is True
                for item in trigger_known
            ) / len(trigger_known)
            if trigger_known else None
        ),
    }


def _mean_nested(rows, outer, key):
    values = [
        (row.get(outer) or {}).get(key)
        for row in rows
        if isinstance(row.get(outer), dict) and (row.get(outer) or {}).get(key) is not None
    ]
    return (sum(values) / len(values)) if values else None


def _mean(rows: list[dict[str, Any]], key: str) -> float | None:
    values = [item[key] for item in rows if item.get(key) is not None]
    return sum(values) / len(values) if values else None


def _mean_stage(rows: list[dict[str, Any]], stage: str) -> float | None:
    values = [
        (item.get("stage_coverage") or {}).get(stage)
        for item in rows
        if (item.get("stage_coverage") or {}).get(stage) is not None
    ]
    return sum(bool(value) for value in values) / len(values) if values else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit-gt", action="store_true")
    parser.add_argument(
        "--relaxed-analysis-quality",
        action="store_true",
        help=(
            "Score structurally valid analysis.json artifacts even when the "
            "quality lint rejects anchors such as harness or README paths."
        ),
    )
    parser.add_argument("--model", action="append")
    parser.add_argument("--sample-id", action="append")
    parser.add_argument(
        "--sample-list",
        type=Path,
        help="newline-delimited sample ids to evaluate",
    )
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    sample_ids = set(args.sample_id or [])
    if args.sample_list:
        sample_ids.update(
            line.strip()
            for line in args.sample_list.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        )
    report = (
        audit_gt()
        if args.audit_gt
        else evaluate_batch(
            args.model or [],
            sample_ids,
            require_analysis_quality=not args.relaxed_analysis_quality,
        )
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(report.get("summary", {
        "samples": report.get("samples"),
        "conditions": report.get("conditions"),
        "samples_with_errors": report.get("samples_with_errors"),
        "runtime_probe_contract_compiled_samples": report.get(
            "runtime_probe_contract_compiled_samples"
        ),
    }), indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
