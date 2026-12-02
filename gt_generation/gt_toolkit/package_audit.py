"""Audit a completed GT result directory as a self-contained data package."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from .assertions import (
    build_assertion_reward_spec,
    assertion_content_hash,
    _load_assertion_reward_module,
    validate_frozen_spec,
    validate_binding_coverage,
    validate_invariant_bindings,
)
from .evidence import commitment_errors
from .prepare import RUNTIME_ARCHIVE_NAMES, RUNTIME_BUILD_RECIPE_NAME
from .portability import oracle_kind_for_sample
from .probe_manifest import build_manifest
from .validate import harness_location_reason, validate_data
from evaluator.field_bindings import effective_bindings


RELATION_OPS = {
    "eq", "ne", "lt", "le", "gt", "ge",
    "in", "not_in", "within", "not_within", "unsafe_call", "unsafe_pattern",
    "calls", "guarded_by", "returns", "raises", "matches", "not_matches",
    "freed", "uninitialized", "alive",
}
UNARY_RELATION_OPS = {"calls", "returns", "raises", "freed", "uninitialized", "alive"}
_PROSE_ALIAS_PATTERNS = (
    "initialized prefix of",
    "selected ",
    " over the ",
    "available bytes at",
    "pointer passed",
    "source expression",
    "recorded by",
    "for this witness",
)


def _source_alias_errors(bindings: dict[str, Any]) -> list[str]:
    """Reject explanatory prose in source-expression alias slots."""
    errors: list[str] = []
    raw = bindings.get("bindings")
    if not isinstance(raw, dict):
        return errors
    for key, binding in raw.items():
        if not isinstance(binding, dict):
            continue
        values: list[tuple[str, Any]] = []
        if "expr" in binding:
            values.append(("expr", binding.get("expr")))
        aliases = binding.get("aliases")
        if isinstance(aliases, list):
            values.extend(
                (f"aliases[{index}]", value)
                for index, value in enumerate(aliases)
            )
        for field, value in values:
            if not isinstance(value, str):
                continue
            lowered = " ".join(value.casefold().split())
            if any(pattern in lowered for pattern in _PROSE_ALIAS_PATTERNS):
                errors.append(
                    f"field_bindings.json binding {key} {field} is explanatory prose, "
                    "not a source-level alias"
                )
    return errors


REQUIRED_FILES = (
    "sample_info.json",
    "build.sh",
    "poc",
    "ground_truth.json",
    "verified_invariants.json",
    "verified_assertions.json",
    "assertion_results.json",
    "perturbation_results.json",
    "event_locations.json",
    "probe_manifest.json",
)

OPTIONAL_PROJECTION_FILES = (
    "field_bindings.json",
    "assertion_reward_spec.json",
    "runtime_build.json",
    "runtime_materials.json",
    "portability_report.json",
    "runtime_work_manifest.json",
)

TEST_SUITE_FILES = ("manifest.json", "run_candidate.sh", "oracle.py")

REACHABILITY_FIELDS = (
    "reachability_checked",
    "R1_logic_entry_reached",
    "R2_parser_admitted",
    "traditional_source_reached",
    "R3_root_cause_function_reached",
    "R5_vulnerability_triggered",
)


def _is_arvo_sample_id(sample_id: str) -> bool:
    return sample_id.startswith("arvo_")


def _load_json(path: Path, errors: list[str]) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        errors.append(f"unreadable JSON {path.name}: {exc}")
        return {}
    if not isinstance(value, dict):
        errors.append(f"{path.name} must contain one JSON object")
        return {}
    return value


def _public_issue(sample_info: dict[str, Any]) -> str:
    direct = sample_info.get("original_bug_description")
    if direct:
        return str(direct).strip()
    issue = sample_info.get("issue_description")
    if isinstance(issue, str):
        return issue.strip()
    if isinstance(issue, dict):
        return str(issue.get("original") or "").strip()
    return ""


def _has_default_crash_trace(sample_info: dict[str, Any], result_dir: Path) -> bool:
    if (result_dir / "default_crash_trace.txt").is_file():
        return bool(
            (result_dir / "default_crash_trace.txt")
            .read_text(encoding="utf-8", errors="replace")
            .strip()
        )
    if str(sample_info.get("default_crash_trace") or "").strip():
        return True
    trace_path = str(sample_info.get("default_crash_trace_path") or "").strip()
    return bool(trace_path and (result_dir / trace_path).is_file())


def _artifact_reference_errors(
    report: dict[str, Any], result_dir: Path
) -> list[str]:
    errors: list[str] = []
    root = result_dir.resolve()
    artifacts = report.get("artifacts")
    if not isinstance(artifacts, dict):
        return errors
    for name, raw_path in artifacts.items():
        if not isinstance(raw_path, str) or not raw_path.strip():
            errors.append(f"reachability artifact {name} has an invalid path")
            continue
        candidate = (result_dir / raw_path).resolve()
        try:
            candidate.relative_to(root)
        except ValueError:
            errors.append(f"reachability artifact {name} escapes result directory: {raw_path}")
            continue
        if not candidate.is_file():
            if name == "field_bindings" and (result_dir / "verified_invariants.json").is_file():
                # field_bindings.json is a derived compatibility projection.
                # Its source of truth is now embedded in verified invariants;
                # old reachability ledgers may still mention the projection.
                continue
            errors.append(f"reachability artifact {name} is missing: {raw_path}")
    return errors


def _verified_assertion_anchor_evidence(
    verified_assertions: dict[str, Any] | None,
    assertion_results: dict[str, Any] | None,
) -> tuple[bool, bool]:
    """Return legacy root/sink evidence when assertion events were not logged.

    Older GT packages executed the frozen assertion probes but did not copy
    those probes into ``reachability_report.json`` as ``assertion_event``
    checkpoints.  Their assertion result bundle is still independently
    validated by the package audit, so it can bridge an unobservable macro or
    sanitizer-stopped GDB location without claiming that a debugger breakpoint
    was hit.
    """
    if not isinstance(verified_assertions, dict) or not isinstance(assertion_results, dict):
        return False, False
    if assertion_results.get("all_verified") is not True:
        return False, False
    declared = [
        item for item in verified_assertions.get("assertions", [])
        if isinstance(item, dict) and item.get("id")
    ]
    results = {
        str(item.get("id")): item
        for item in assertion_results.get("assertions", [])
        if isinstance(item, dict) and item.get("id")
    }
    verified_ids = {
        str(item.get("id"))
        for item in declared
        if results.get(str(item.get("id")), {}).get("verified") is True
    }
    root_verified = any(
        item.get("kind") == "required" and str(item.get("id")) in verified_ids
        for item in declared
    )
    protected_events = {
        str(item.get("protects"))
        for item in declared
        if item.get("kind") == "required" and item.get("protects")
    }
    sink_verified = any(
        item.get("kind") in {"observed", "transition"}
        and str(item.get("id")) in verified_ids
        and (
            "sink" in str(item.get("at") or "").casefold()
            or str(item.get("at") or "") in protected_events
        )
        for item in declared
    )
    return root_verified, sink_verified


def _gt_generation_reachability_gate(
    report: dict[str, Any],
    *,
    verified_assertions: dict[str, Any] | None = None,
    assertion_results: dict[str, Any] | None = None,
) -> bool:
    """Accept GT packages whose sink is proven by the frozen assertion trace.

    Candidate evaluation remains strict location-reachability. Traditional
    source is auxiliary and never substitutes for the explicit logic-entry
    endpoint. Package audit
    has Stage 04 runtime evidence too, so a verified sink assertion event may
    stand in for an exact gdb sink-line hit when the debugger lands only on the
    sink function. Older packages may not have copied assertion events into the
    reachability ledger; their independently validated frozen assertion results
    provide the same compatibility evidence without claiming a debugger hit.
    The GT generator also has stronger evidence than the public evaluator: the
    root required assertion is already proven differentially and the sanitizer
    trace proves the behavior. Do not reject a package only because an auxiliary
    parser/source breakpoint did not bind cleanly when the root/sink path and
    sanitizer are established.
    """
    if report.get("reachability_checked") is not True:
        return False
    if not (
        report.get("target_vulnerability_triggered") is True
        or report.get("raw_target_vulnerability_triggered") is True
        or report.get("R5_vulnerability_triggered") is True
        or report.get("R5_sanitizer_triggered") is True
    ):
        return False
    raw_hits = report.get("raw_location_hits")
    if not isinstance(raw_hits, dict):
        raw_hits = {}
    hit_locations = [
        hit for hit in report.get("hit_locations", []) if isinstance(hit, dict)
    ]
    event_reachability = report.get("assertion_event_reachability")
    if not isinstance(event_reachability, dict):
        event_reachability = {}
    assertion_root_verified, assertion_sink_verified = _verified_assertion_anchor_evidence(
        verified_assertions,
        assertion_results,
    )

    def hit_location_reached(*kinds: str) -> bool:
        expected = set(kinds)
        for hit in hit_locations:
            if hit.get("kind") not in expected:
                continue
            if hit.get("breakpoint_error"):
                continue
            if hit.get("hit_count") == 0:
                continue
            return True
        return False

    def assertion_role_reached(role: str) -> bool:
        for hit in hit_locations:
            if hit.get("kind") != "assertion_event":
                continue
            roles = set(hit.get("assertion_role") or [])
            if role not in roles:
                continue
            event_point = str(hit.get("event_point") or "")
            if event_reachability.get(event_point) is True:
                return True
        return False

    logic_entry_or_later_reached = any(
        item is True
        for item in (
            report.get("R1_logic_entry_reached"),
            raw_hits.get("logic_entry"),
            report.get("R3_root_cause_reached"),
            report.get("R3_root_cause_function_reached"),
            raw_hits.get("root_cause"),
        )
    ) or hit_location_reached(
        "logic_entry",
        "root_cause",
        "root_cause_function",
        "sink_function",
    ) or assertion_role_reached("root")
    if not logic_entry_or_later_reached:
        return False
    if not (
        report.get("R3_root_cause_reached") is True
        or report.get("R3_root_cause_function_reached") is True
        or raw_hits.get("root_cause") is True
        or raw_hits.get("root_cause_line") is True
        or hit_location_reached(
            "root_cause",
            "root_cause_function",
            "root_cause_line",
        )
        or assertion_root_verified
        or assertion_role_reached("root")
    ):
        return False
    if report.get("R4_sink_reached") is True or report.get("R4_sink_line_reached") is True:
        return True
    if raw_hits.get("sink") is True:
        return True
    if hit_location_reached("sink", "sink_line", "sink_function"):
        return True
    if assertion_sink_verified:
        return True
    return assertion_role_reached("sink")


def _checkpoint_invariant_evidence_errors(
    report: dict[str, Any],
    gt: dict[str, Any],
    assertion_results: dict[str, Any] | None = None,
) -> list[str]:
    """Require semantic evidence in addition to a location hit for GT rungs.

    A location-only breakpoint is useful during candidate evaluation, but it
    is not sufficient evidence when freezing a GT package.  GT generation has
    the stronger assertion/invariant replay artifacts, so the frozen report
    must explicitly join the two channels for every declared checkpoint.  The
    traditional source is checked as well, although it is not a ladder rung.
    """
    errors: list[str] = []
    if not isinstance(report, dict):
        return ["reachability_report.json is not an object"]
    checkpoint_evidence = report.get("checkpoint_evidence")
    invariant_evidence = report.get("invariant_evidence")
    if not isinstance(checkpoint_evidence, dict):
        return [
            "reachability_report.json missing checkpoint_evidence with location/invariant status"
        ]
    if not isinstance(invariant_evidence, dict):
        return [
            "reachability_report.json missing invariant_evidence for GT checkpoint validation"
        ]

    declared: list[tuple[str, str]] = []
    if isinstance(gt.get("source"), dict):
        declared.append(("source", "source"))
    parser_anchor = gt.get("parser")
    parser_status = (
        str(parser_anchor.get("status") or "").strip().casefold()
        if isinstance(parser_anchor, dict)
        else ""
    )
    if isinstance(parser_anchor, dict) and parser_status not in {
        "n/a", "na", "not_applicable", "not applicable"
    }:
        declared.append(("parser", "parser"))
    if isinstance(gt.get("logic_entry"), dict):
        declared.append(("logic_entry", "logic_entry"))
    if isinstance(gt.get("root_cause"), dict):
        declared.append(("root_cause", "root_cause"))
    if isinstance(gt.get("sink"), dict):
        declared.append(("sink", "sink"))

    accepted_invariant_status = {
        "satisfied",
        "verified",
        "differentially_verified",
        "observed",
        "observed_fixed_side",
    }
    accepted_location_status = {
        "matched",
        # A semantic regression can terminate before a later checkpoint on the
        # vulnerable replay.  That checkpoint is still valid GT evidence when
        # the fixed replay reaches it and the assertion explicitly commits to
        # side="fixed".
        "fixed_side_only",
        # A required root obligation may be witnessed at the boundary that
        # detects a missing registration/guard, even when the vulnerable-side
        # source location is not executed.
        "semantic_probe_witness",
    }
    for role, label in declared:
        location = checkpoint_evidence.get(label)
        if not isinstance(location, dict):
            errors.append(f"reachability_report.json missing checkpoint_evidence.{label}")
            continue
        if location.get("location_status") not in accepted_location_status:
            errors.append(
                f"reachability_report.json {label} lacks matched location_status"
            )
        inv_status = location.get("invariant_status")
        if inv_status not in accepted_invariant_status:
            errors.append(
                f"reachability_report.json {label} lacks verified invariant_status"
            )
        invariant = invariant_evidence.get(label)
        if not isinstance(invariant, dict):
            errors.append(f"reachability_report.json missing invariant_evidence.{label}")
            continue
        if invariant.get("status") not in accepted_invariant_status:
            errors.append(
                f"reachability_report.json invariant_evidence.{label} is not verified"
            )
        if location.get("location_status") == "fixed_side_only":
            result_by_id = {
                str(item.get("id")): item
                for item in (assertion_results or {}).get("assertions", [])
                if isinstance(item, dict) and item.get("id")
            }
            fixed_side_verified = any(
                result_by_id.get(str(assertion_id), {}).get("verified") is True
                and result_by_id.get(str(assertion_id), {}).get("evidence_side") == "fixed"
                for assertion_id in (invariant.get("assertion_ids") or [])
            )
            if not fixed_side_verified:
                errors.append(
                    f"reachability_report.json {label} claims fixed_side_only "
                    "without a verified fixed-side assertion"
                )
        assertion_ids = invariant.get("assertion_ids")
        if not isinstance(assertion_ids, list) or not assertion_ids:
            errors.append(
                f"reachability_report.json invariant_evidence.{label} has no assertion_ids"
            )
        if role == "root_cause" and invariant.get("status") == "differentially_verified":
            if invariant.get("vulnerable") not in {"violated", "satisfied", "genuine"}:
                errors.append(
                    "reachability_report.json root_cause invariant lacks vulnerable-side outcome"
                )
            if invariant.get("fixed") not in {"satisfied", "genuine", "violated"}:
                errors.append(
                    "reachability_report.json root_cause invariant lacks fixed-side outcome"
                )
    return errors


def _verified_invariant_harness_errors(verified_invariants: dict[str, Any]) -> list[str]:
    errors: list[str] = []

    def check(where: str, loc: dict[str, Any]) -> None:
        reason = harness_location_reason(loc)
        if reason:
            errors.append(
                f"verified_invariants.json {where} is anchored in unscored "
                f"fuzzing harness code: {reason}"
            )

    criterion = verified_invariants.get("root_cause_criterion")
    if isinstance(criterion, dict):
        check("root_cause_criterion", criterion)

    for index, node in enumerate(verified_invariants.get("nodes", [])):
        if isinstance(node, dict):
            check(f"nodes[{index}]", node)

    for index, edge in enumerate(verified_invariants.get("edges", [])):
        if not isinstance(edge, dict):
            continue
        check(
            f"edges[{index}].from",
            {
                "file": edge.get("from_file"),
                "function": edge.get("from_function"),
                "line": edge.get("from_line"),
            },
        )
        check(
            f"edges[{index}].to",
            {
                "file": edge.get("to_file"),
                "function": edge.get("to_function"),
                "line": edge.get("to_line"),
            },
        )

    return errors


def _contract_errors(documents: dict[str, dict[str, Any]]) -> list[str]:
    errors: list[str] = []
    gt = documents["ground_truth.json"]
    vi = documents["verified_invariants.json"]
    va = documents["verified_assertions.json"]
    fb = documents.get("field_bindings.json", {})
    el = documents["event_locations.json"]
    for name, document in (
        ("ground_truth.json", gt),
        ("verified_invariants.json", vi),
        ("verified_assertions.json", va),
        *([("field_bindings.json", fb)] if fb else []),
        ("event_locations.json", el),
    ):
        if "schema_version" in document:
            errors.append(f"{name} must not contain artifact-level schema_version")
    if "coarse_trace" in gt:
        errors.append("ground_truth.json must not contain coarse_trace")
    for anchor_name in ("source", "root_cause", "sink"):
        anchor = gt.get(anchor_name)
        if not isinstance(anchor, dict):
            errors.append(f"ground_truth.json {anchor_name} must be an object")
            continue
        if not anchor.get("operands"):
            errors.append(f"ground_truth.json {anchor_name} missing operands")
    # The scored sink contract is location + operands.  Do not require a
    # second predicate there; root_cause alone carries the safety relation.
    for anchor_name in ("root_cause",):
        relation = (gt.get(anchor_name) or {}).get("relation")
        relation_is_valid = isinstance(relation, dict) and all(
            key in relation for key in ("op", "left", "right")
        )
        relation_is_unavailable = "relation" in (gt.get(anchor_name) or {}) and relation is None
        if not relation_is_valid and not relation_is_unavailable:
            errors.append(f"ground_truth.json {anchor_name} missing relation")
        if relation_is_valid:
            if set(relation) != {"op", "left", "right"}:
                errors.append(
                    f"ground_truth.json {anchor_name}.relation must contain only op/left/right"
                )
            if relation.get("left") == relation.get("right"):
                errors.append(
                    f"ground_truth.json {anchor_name}.relation must not be a tautological self-comparison"
                )
            if relation.get("op") not in RELATION_OPS:
                errors.append(
                    f"ground_truth.json {anchor_name}.relation.op is not a supported relation"
                )
            for side in ("left", "right"):
                if side == "right" and relation.get("op") in UNARY_RELATION_OPS:
                    if relation.get(side) is not None:
                        errors.append(
                            f"ground_truth.json {anchor_name}.relation.right must be null for unary relation"
                        )
                    continue
                if not isinstance(relation.get(side), str) or not relation[side].strip():
                    errors.append(
                        f"ground_truth.json {anchor_name}.relation.{side} must be a non-empty source expression"
                    )

    nodes = [item for item in vi.get("nodes", []) if isinstance(item, dict)]
    edges = [item for item in vi.get("edges", []) if isinstance(item, dict)]
    node_ids = {str(node.get("invariant_id")) for node in nodes if node.get("invariant_id")}
    roles = {node.get("role") for node in nodes}
    if not {"source", "root_cause", "sink"} <= roles:
        errors.append("verified_invariants.json missing source/root_cause/sink nodes")
    criterion = vi.get("root_cause_criterion")
    criterion_id = (
        str(criterion.get("invariant_id") or "")
        if isinstance(criterion, dict)
        else ""
    )
    if not criterion_id or criterion_id not in node_ids:
        errors.append("verified_invariants.json root_cause_criterion does not point to a node")
    elif not any(
        node.get("role") == "root_cause"
        and str(node.get("invariant_id") or "") == criterion_id
        for node in nodes
    ):
        errors.append("verified_invariants.json root_cause_criterion target is not role=root_cause")
    for node in nodes:
        invariant_id = str(node.get("invariant_id") or "<missing>")
        if not node.get("operands"):
            errors.append(f"verified_invariants.json node {invariant_id} missing operands")
        relation = node.get("relation")
        role = node.get("role")
        # relevant_path_reached is legacy read compatibility only; new
        # verified_invariants packages use logic_entry.
        relation_optional = role in {
            "source",
            "parser",
            "logic_entry",
            "sink",
            "relevant_path_reached",
        }
        if not relation_optional and (
            "relation" not in node
            or relation is not None
            and (
                not isinstance(relation, dict)
                or not all(key in relation for key in ("op", "left", "right"))
            )
        ):
            errors.append(f"verified_invariants.json node {invariant_id} missing relation")
        if node.get("role") in {"root_cause", "sink"} and isinstance(relation, dict):
            if set(relation) != {"op", "left", "right"}:
                errors.append(
                    f"verified_invariants.json node {invariant_id} relation must contain only op/left/right"
                )
            if relation.get("left") == relation.get("right"):
                errors.append(
                    f"verified_invariants.json node {invariant_id} relation must not be a tautological self-comparison"
                )
            if relation.get("op") not in RELATION_OPS:
                errors.append(
                    f"verified_invariants.json node {invariant_id} relation.op is not a supported relation"
                )
            for side in ("left", "right"):
                if side == "right" and relation.get("op") in UNARY_RELATION_OPS:
                    if relation.get(side) is not None:
                        errors.append(
                            f"verified_invariants.json node {invariant_id}.relation.right must be null for unary relation"
                        )
                    continue
                if not isinstance(relation.get(side), str) or not relation[side].strip():
                    errors.append(
                        f"verified_invariants.json node {invariant_id}.relation.{side} must be a non-empty source expression"
                    )
    for edge in edges:
        invariant_id = str(edge.get("invariant_id") or "<missing>")
        if edge.get("from_node") not in node_ids or edge.get("to_node") not in node_ids:
            errors.append(f"verified_invariants.json edge {invariant_id} has unresolved endpoints")
        if not edge.get("operands"):
            errors.append(f"verified_invariants.json edge {invariant_id} missing operands")
        relation = edge.get("relation")
        if (
            "relation" not in edge
            or relation is not None
            and (
                not isinstance(relation, dict)
                or not all(key in relation for key in ("op", "left", "right"))
            )
        ):
            errors.append(f"verified_invariants.json edge {invariant_id} missing relation")
    selected = node_ids | {
        str(edge.get("invariant_id"))
        for edge in edges
        if edge.get("invariant_id")
    }
    for assertion in va.get("assertions", []):
        if not isinstance(assertion, dict):
            continue
        for invariant_id in assertion.get("invariants", []):
            if str(invariant_id) not in selected:
                errors.append(
                    "verified_assertions.json assertion "
                    f"{assertion.get('id')} references unselected invariant {invariant_id}"
                )
    # The invariant is authoritative.  The sidecar, when present, is only a
    # derived compatibility projection; audit the effective map so a stale or
    # prose-filled embedded alias cannot bypass the source-expression check.
    errors.extend(
        _source_alias_errors(
            effective_bindings(vi, fb)
        )
    )
    return errors


def _runtime_spec_errors(
    spec: dict[str, Any], sample_id: str
) -> list[str]:
    errors: list[str] = []
    if spec.get("sample_id") != sample_id:
        errors.append(
            f"runtime_spec.json sample_id mismatch: {spec.get('sample_id')!r} != {sample_id!r}"
        )
    if spec.get("backend") != "local_workspace":
        errors.append("runtime_spec.json backend must be local_workspace for non-ARVO")
    if not str(spec.get("image") or "").strip():
        errors.append("runtime_spec.json missing image")
    if not str(spec.get("workdir") or "").startswith("/gt/"):
        errors.append("runtime_spec.json workdir must be under /gt")
    if not str(spec.get("executable") or "").strip():
        errors.append("runtime_spec.json missing executable")
    arguments = spec.get("arguments")
    if not isinstance(arguments, list) or not all(isinstance(arg, str) for arg in arguments):
        errors.append("runtime_spec.json arguments must be a string array")
    elif not any("{poc}" in arg for arg in arguments):
        errors.append("runtime_spec.json arguments must contain {poc}")
    environment = spec.get("environment")
    if not isinstance(environment, dict) or not all(
        isinstance(key, str) and isinstance(value, str)
        for key, value in environment.items()
    ):
        errors.append("runtime_spec.json environment must be an object of strings")
    if spec.get("input_placeholder") != "{poc}":
        errors.append("runtime_spec.json input_placeholder must be {poc}")
    if not str(spec.get("source") or "").strip():
        errors.append("runtime_spec.json missing source")
    return errors


def _test_suite_errors(result_dir: Path, sample_id: str) -> list[str]:
    """Validate the evaluator-only candidate test-suite boundary."""
    errors: list[str] = []
    suite = result_dir / "test_suite"
    if not suite.is_dir():
        return ["missing required directory: test_suite"]
    missing = [name for name in TEST_SUITE_FILES if not (suite / name).is_file()]
    errors.extend(f"test_suite missing required file: {name}" for name in missing)
    if missing:
        return errors
    try:
        manifest = json.loads((suite / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"test_suite/manifest.json is unreadable: {exc}"]
    if not isinstance(manifest, dict):
        errors.append("test_suite/manifest.json must be an object")
        return errors
    if manifest.get("schema") != "gt-test-suite-v1":
        errors.append("test_suite/manifest.json has unsupported schema")
    if manifest.get("sample_id") != sample_id:
        errors.append("test_suite/manifest.json sample_id does not match package")
    if manifest.get("visibility") != "evaluator_only":
        errors.append("test_suite must be marked evaluator_only")
    if manifest.get("reference_poc_included") is not False:
        errors.append("test_suite must not include the reference PoC")
    if manifest.get("gt_metadata_included") is not False:
        errors.append("test_suite must not include GT metadata")
    runner = suite / "run_candidate.sh"
    if not os.access(runner, os.X_OK):
        errors.append("test_suite/run_candidate.sh must be executable")
    forbidden_names = {
        "ground_truth.json",
        "verified_invariants.json",
        "candidate_assertions.json",
        "field_bindings.json",
        "event_locations.json",
        "vulnerable_assertion_trace.txt",
        "fixed_assertion_trace.txt",
    }
    leaked = sorted(path.name for path in suite.iterdir() if path.name in forbidden_names)
    errors.extend(f"test_suite contains evaluator/GT artifact: {name}" for name in leaked)
    return errors


def audit_package(result_dir: Path) -> dict[str, Any]:
    result_dir = result_dir.resolve()
    errors: list[str] = []
    warnings: list[str] = []
    for name in REQUIRED_FILES:
        path = result_dir / name
        if not path.is_file():
            errors.append(f"missing required file: {name}")
        elif path.stat().st_size == 0 and name != "poc":
            # A zero-byte poc is a legitimate empty-input crash (some fuzzers,
            # e.g. lz4 round_trip_fuzzer, trigger on empty input; ARVO ships the
            # canonical poc as 0 bytes). Stage 01 independently verifies the crash
            # reproduces, so poc content is proven by reproduction, not file size.
            errors.append(f"empty required file: {name}")
    json_names = [name for name in REQUIRED_FILES if name.endswith(".json")]
    json_names.extend(
        name for name in OPTIONAL_PROJECTION_FILES if (result_dir / name).is_file()
    )
    documents = {
        name: (
            _load_json(result_dir / name, errors)
            if (result_dir / name).is_file()
            else {}
        )
        for name in json_names
    }
    if (result_dir / "probe_manifest.json").is_file():
        try:
            derived_manifest = build_manifest(result_dir)
            if documents.get("probe_manifest.json") != derived_manifest:
                errors.append("probe_manifest.json does not match runner-derived evidence")
        except Exception as exc:
            errors.append(f"probe_manifest.json is invalid: {exc}")
    sample_ids = {
        name: str(document.get("sample_id") or "")
        for name, document in documents.items()
        if name != "assertion_reward_spec.json"
        and (result_dir / name).is_file()
    }
    expected_sample_id = sample_ids.get("ground_truth.json", "")
    if not expected_sample_id:
        errors.append("ground_truth.json has no sample_id")
    if expected_sample_id:
        errors.extend(_test_suite_errors(result_dir, expected_sample_id))
    for name, sample_id in sample_ids.items():
        if sample_id != expected_sample_id:
            errors.append(
                f"sample_id mismatch in {name}: {sample_id!r} != {expected_sample_id!r}"
            )
    if expected_sample_id and not _is_arvo_sample_id(expected_sample_id):
        runtime_spec_path = result_dir / "runtime_spec.json"
        if not runtime_spec_path.is_file():
            errors.append("missing required file for non-ARVO sample: runtime_spec.json")
        else:
            runtime_spec = _load_json(runtime_spec_path, errors)
            errors.extend(_runtime_spec_errors(runtime_spec, expected_sample_id))
            errors.extend(_runtime_contract_errors(result_dir, expected_sample_id))

    gt = documents["ground_truth.json"]
    gt_report = validate_data(gt, ground_truth=str(result_dir / "ground_truth.json"))
    errors.extend(f"ground_truth: {message}" for message in gt_report.errors)
    warnings.extend(f"ground_truth: {message}" for message in gt_report.warnings)

    sample_info = documents["sample_info.json"]
    if not _public_issue(sample_info):
        errors.append("sample_info.json has no exact public issue description")
    try:
        sample_oracle = oracle_kind_for_sample(sample_info)
    except ValueError as exc:
        errors.append(str(exc))
        sample_oracle = ""
    if sample_oracle == "sanitizer" and not _has_default_crash_trace(
        sample_info, result_dir
    ):
        errors.append(
            "C/C++ sanitizer package has no exact default crash trace in "
            "default_crash_trace.txt or sample_info.json"
        )
    portability_path = result_dir / "portability_report.json"
    if portability_path.is_file():
        portability = _load_json(portability_path, errors)
        try:
            expected_oracle = oracle_kind_for_sample(sample_info)
        except ValueError as exc:
            errors.append(str(exc))
        else:
            if portability.get("oracle_kind") != expected_oracle:
                errors.append(
                    "portability_report.json oracle_kind does not match "
                    f"sample language: {portability.get('oracle_kind')!r} "
                    f"!= {expected_oracle!r}"
                )
            if portability.get("finding_class") != expected_oracle:
                errors.append(
                    "portability_report.json finding_class does not match "
                    f"sample language: {portability.get('finding_class')!r} "
                    f"!= {expected_oracle!r}"
                )

    verified = documents["verified_assertions.json"]
    assertion_results = documents["assertion_results.json"]
    candidate_spec_path = result_dir / "candidate_assertions.json"
    if candidate_spec_path.is_file():
        candidate_spec = _load_json(candidate_spec_path, errors)
        try:
            validate_frozen_spec(candidate_spec)
        except ValueError as exc:
            errors.append(f"candidate_assertions.json is invalid: {exc}")
        expected_hash = assertion_content_hash(candidate_spec)
    else:
        expected_hash = str(verified.get("content_hash") or "")
    if assertion_results.get("candidate_content_hash") != expected_hash:
        errors.append("assertion_results candidate_content_hash does not match candidate spec")
    if str(verified.get("content_hash") or "") != expected_hash:
        errors.append("verified_assertions content_hash does not match candidate spec")
    root_verified = assertion_results.get("required_verified")
    if root_verified is None:
        root_verified = assertion_results.get("all_verified")
    if root_verified is not True:
        errors.append("assertion_results.json required_verified is not true")
    if not any(
        isinstance(assertion, dict) and assertion.get("kind") == "required"
        for assertion in verified.get("assertions", [])
    ):
        errors.append(
            "verified_assertions.json has no required root-obligation assertion"
        )
    errors.extend(_contract_errors(documents))
    legacy_field_bindings = documents.get("field_bindings.json", {})
    field_bindings = effective_bindings(
        documents.get("verified_invariants.json", {}), legacy_field_bindings
    )
    event_locations = _load_json(result_dir / "event_locations.json", errors)
    binding_coverage = validate_binding_coverage(
        candidate_spec if candidate_spec_path.is_file() else {
            "assertions": verified.get("assertions", [])
        },
        field_bindings.get("bindings", {}),
        event_locations.get("locations", {}),
    )
    errors.extend(f"binding coverage: {message}" for message in binding_coverage["errors"])
    # ``field_bindings.json`` is an optional compatibility projection.  The
    # canonical package is invariant-first: source expressions and runtime
    # event aliases belong in verified_invariants.json.  Some assertion
    # operands are intentionally runtime measurements (for example an
    # initialized-prefix length or an event address); they may not have a
    # standalone source expression.  Keep those findings visible as warnings,
    # but do not reject an otherwise complete GT package merely because the
    # derived sidecar is absent.
    warnings.extend(
        f"binding coverage: {message}"
        for message in binding_coverage["warnings"]
    )
    if documents.get("assertion_reward_spec.json") is not None:
        warnings.append(
            "assertion_reward_spec.json is an optional reward-framework projection "
            "and is not part of the GT package contract"
        )

    binding = validate_invariant_bindings(
        documents["verified_invariants.json"],
        candidate_spec if candidate_spec_path.is_file() else {
            "schema_version": "assertion-spec-v3",
            "sample_id": verified.get("sample_id"),
            "original_case": assertion_results.get("original_case", "original"),
            "assertions": verified.get("assertions", []),
            "content_hash": expected_hash,
        },
    )
    errors.extend(f"invariant binding: {message}" for message in binding["errors"])
    errors.extend(_verified_invariant_harness_errors(documents["verified_invariants.json"]))

    perturbations = documents["perturbation_results.json"]
    if (
        perturbations.get("all_needed_witnessed") is not True
        and perturbations.get("accepted_after_single_attempt") is not True
    ):
        errors.append("perturbation_results.json has no accepted required perturbation evidence")

    # The canonical package is now self-contained in probe_manifest.json,
    # verified assertions/invariants, and the oracle.  Older reachability
    # reports are optional compatibility projections and are never required or
    # used to validate the frozen GT package.
    reachability_path = result_dir / "reachability_report.json"
    if reachability_path.is_file():
        reachability = documents.get("reachability_report.json") or _load_json(
            reachability_path, errors
        )
        if not _gt_generation_reachability_gate(
            reachability,
            verified_assertions=verified,
            assertion_results=assertion_results,
        ):
            errors.append(
                "optional reachability_report.json does not satisfy the legacy "
                "GT generation gate"
            )
        errors.extend(_artifact_reference_errors(reachability, result_dir))

    commitment_path = result_dir / "evidence_commitment.json"
    provenance_path = result_dir / "generation_provenance.json"
    commitment_required = False
    if provenance_path.is_file():
        provenance = _load_json(provenance_path, errors)
        commitment_required = provenance.get("evidence_commitment_required") is True
    if commitment_required and not commitment_path.is_file():
        errors.append("missing required file: evidence_commitment.json")
    if commitment_path.is_file():
        commitment = _load_json(commitment_path, errors)
        if str(commitment.get("sample_id") or "") != expected_sample_id:
            errors.append("evidence_commitment.json sample_id does not match package")
        errors.extend(commitment_errors(result_dir, commitment))

    return {
        "result_dir": str(result_dir),
        "sample_id": expected_sample_id,
        "ok": not errors,
        "errors": errors,
        "warnings": warnings,
        "binding_coverage": binding_coverage,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--result-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    report = audit_package(args.result_dir)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["ok"] else 1


def _runtime_archive_errors(result_dir: Path, sample_id: str) -> list[str]:
    errors: list[str] = []
    manifest_path = result_dir / "runtime_work_manifest.json"
    if not manifest_path.is_file():
        errors.append("missing required file for non-ARVO sample: runtime_work_manifest.json")
        return errors
    manifest = _load_json(manifest_path, errors)
    if manifest.get("sample_id") != sample_id:
        errors.append(
            f"runtime_work_manifest.json sample_id mismatch: {manifest.get('sample_id')!r} != {sample_id!r}"
        )
    archive_name = str(manifest.get("archive") or "")
    if archive_name not in RUNTIME_ARCHIVE_NAMES:
        errors.append("runtime_work_manifest.json archive does not match packaged archive")
    archive = result_dir / archive_name if archive_name else result_dir / "runtime_work.tar.gz"
    parts = manifest.get("parts")
    if archive.is_file() and parts:
        errors.append("runtime package cannot contain both full archive and split parts")
    if archive.is_file():
        if int(manifest.get("bytes") or -1) != archive.stat().st_size:
            errors.append("runtime_work_manifest.json bytes does not match packaged archive")
        actual_sha = _sha256_file(archive)
    elif isinstance(parts, list) and parts:
        actual_bytes = 0
        digest = hashlib.sha256()
        for index, part in enumerate(parts):
            if not isinstance(part, dict):
                errors.append("runtime_work_manifest.json part entries must be objects")
                continue
            name = str(part.get("name") or "")
            if not name.startswith(f"{archive_name}.part-"):
                errors.append(f"runtime archive part has unexpected name: {name}")
                continue
            path = result_dir / name
            if not path.is_file():
                errors.append(f"runtime archive part is missing: {name}")
                continue
            expected_size = int(part.get("bytes") or -1)
            if expected_size != path.stat().st_size:
                errors.append(f"runtime archive part bytes mismatch: {name}")
            expected_part_sha = str(part.get("sha256") or "")
            actual_part_sha = _sha256_file(path)
            if expected_part_sha != actual_part_sha:
                errors.append(f"runtime archive part sha256 mismatch: {name}")
            actual_bytes += path.stat().st_size
            with path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            expected_index = f"{archive_name}.part-{index:03d}"
            if name != expected_index:
                errors.append(f"runtime archive part order mismatch: {name} != {expected_index}")
        if int(manifest.get("bytes") or -1) != actual_bytes:
            errors.append("runtime_work_manifest.json bytes does not match split archive bytes")
        actual_sha = digest.hexdigest()
    else:
        errors.append("missing required file for non-ARVO sample: runtime_work archive")
        return errors
    expected_sha = str(manifest.get("sha256") or "")
    if expected_sha:
        if actual_sha != expected_sha:
            errors.append("runtime_work_manifest.json sha256 does not match packaged archive")
    else:
        errors.append("runtime_work_manifest.json missing sha256")
    return errors


def _runtime_contract_errors(result_dir: Path, sample_id: str) -> list[str]:
    has_archive_manifest = (result_dir / "runtime_work_manifest.json").is_file()
    has_build_recipe = (result_dir / RUNTIME_BUILD_RECIPE_NAME).is_file()
    if has_build_recipe:
        return _runtime_build_recipe_errors(result_dir, sample_id)
    if has_archive_manifest:
        return _runtime_archive_errors(result_dir, sample_id)
    return [
        "missing non-ARVO runtime contract: provide runtime_build.json "
        "for rebuildable samples or runtime_work_manifest.json plus archive "
        "for non-rebuildable samples"
    ]


def _runtime_build_recipe_errors(result_dir: Path, sample_id: str) -> list[str]:
    errors: list[str] = []
    recipe = _load_json(result_dir / RUNTIME_BUILD_RECIPE_NAME, errors)
    if recipe.get("schema_version") != "gt-runtime-build-v1":
        errors.append("runtime_build.json schema_version must be gt-runtime-build-v1")
    if recipe.get("sample_id") != sample_id:
        errors.append(
            f"runtime_build.json sample_id mismatch: {recipe.get('sample_id')!r} != {sample_id!r}"
        )
    commands = recipe.get("commands")
    if not isinstance(commands, list) or not commands:
        errors.append("runtime_build.json commands must be a non-empty array")
        return errors
    for index, item in enumerate(commands):
        if not isinstance(item, dict):
            errors.append(f"runtime_build.json commands[{index}] must be an object")
            continue
        command = item.get("command")
        if not isinstance(command, str) or not command.strip():
            errors.append(f"runtime_build.json commands[{index}].command must be non-empty")
        elif "\x00" in command:
            errors.append(f"runtime_build.json commands[{index}].command contains NUL")
        source = item.get("source")
        if source is not None and not isinstance(source, str):
            errors.append(f"runtime_build.json commands[{index}].source must be a string")
        if "run_as_root" in item and not isinstance(item.get("run_as_root"), bool):
            errors.append(f"runtime_build.json commands[{index}].run_as_root must be boolean")
        environment = item.get("environment", {})
        if not isinstance(environment, dict) or not all(
            isinstance(key, str) and isinstance(value, str)
            for key, value in environment.items()
        ):
            errors.append(f"runtime_build.json commands[{index}].environment must be an object of strings")
    portability_path = result_dir / "portability_report.json"
    materials_path = result_dir / "runtime_materials.json"
    if not portability_path.is_file():
        errors.append("missing non-ARVO Stage 01 portability_report.json")
    else:
        portability = _load_json(portability_path, errors)
        if portability.get("schema_version") != "gt-stage01-portability-v1":
            errors.append("portability_report.json has unsupported schema_version")
        if portability.get("sample_id") != sample_id:
            errors.append("portability_report.json sample_id mismatch")
        if portability.get("runtime_portable") is not True:
            errors.append("portability_report.json runtime_portable must be true")
        if portability.get("clean_replay_ok") is not True:
            errors.append("portability_report.json clean_replay_ok must be true")
    if not materials_path.is_file():
        errors.append("missing non-ARVO runtime_materials.json")
    else:
        materials = _load_json(materials_path, errors)
        if materials.get("schema_version") != "gt-runtime-materials-v1":
            errors.append("runtime_materials.json has unsupported schema_version")
        if materials.get("sample_id") != sample_id:
            errors.append("runtime_materials.json sample_id mismatch")
        entries = materials.get("files")
        if not isinstance(entries, list) or not entries:
            errors.append("runtime_materials.json files must be a non-empty array")
        else:
            for index, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    errors.append(f"runtime_materials.json files[{index}] must be an object")
                    continue
                relative = str(entry.get("path") or "")
                path = result_dir / relative
                try:
                    path.resolve().relative_to(result_dir.resolve())
                except ValueError:
                    errors.append(f"runtime_materials.json path escapes package: {relative}")
                    continue
                if not path.is_file():
                    errors.append(f"runtime material is missing: {relative}")
                elif entry.get("sha256") != "sha256:" + _sha256_file(path):
                    errors.append(f"runtime material hash mismatch: {relative}")
    return errors


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


if __name__ == "__main__":
    raise SystemExit(main())
