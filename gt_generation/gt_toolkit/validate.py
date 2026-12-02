"""Validate a fine-grained memory-safety ground_truth.json.

Two tiers:

- errors   : structural violations of the canonical schema. Always fail.
- warnings : quality expectations (value_from, description, reachability
             checkpoint, bootstrap wording, line-exactness). Promoted to errors
             under --strict.

The validator is deterministic and dependency-free. If the optional
`jsonschema` package is importable it is additionally used for a structural
cross-check, but the manual checks are authoritative so the toolkit works in a
bare Python environment (any coding-agent CLI can call it).
"""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# The contract schema is the only authoritative GT schema.  The former
# schema/ground_truth.schema.json required the removed coarse_trace field and
# therefore could disagree with the manual validator below.
SCHEMA_PATH = (
    Path(__file__).resolve().parent
    / "schema"
    / "gt_contract"
    / "ground_truth.schema.json"
)

TOP_LEVEL_REQUIRED = [
    "sample_id",
    "vuln_id",
    "project",
    "classification",
    "bug_description",
    "source",
    "sink",
    "root_cause",
    "tainted_value_origin",
    "fine_trace",
    "poc",
]

LEGACY_KEYS = {
    "binary_gt",
    "trace_hint",
    "slice_gt",
    "execution_trace",
    "trace",
    "call_chain",
    "data_flow_chain",
    "patch",
    "harness_context",
    "watchpoint_trace",
}

BOOTSTRAP_WORDING = ("first-pass", "selected as", "requires review")

# Fuzzing harnesses are unscored test boundaries, never scored vulnerability
# anchors. A CLI-repro sample may legitimately read its input in main(), so the
# function-name denylist stays limited to known fuzzer callbacks; path checks are
# used to catch helper functions that live inside harness-only source files.
HARNESS_ENTRY_FUNCTIONS = {
    "TestOneInput",
    "FuzzTarget",
    "LLVMFuzzerTestOneInput",
    "LLVMFuzzerInitialize",
    "LLVMFuzzerCustomMutator",
    "LLVMFuzzerCustomCrossOver",
}

HARNESS_PATH_COMPONENTS = {
    "fuzz",
    "fuzzer",
    "fuzzers",
    "fuzzing",
    "ossfuzz",
    "oss-fuzz",
    "harness",
    "harnesses",
}
HARNESS_BASENAME_RE = re.compile(
    r"(^|[_\-.])(fuzz|fuzzer|harness)([_\-.]|$)|"
    r"(fuzz|fuzzer|harness)s?\.(c|cc|cpp|cxx|h|hpp)$",
    re.IGNORECASE,
)


@dataclass
class Report:
    ground_truth: str
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def err(self, msg: str) -> None:
        self.errors.append(msg)

    def warn(self, msg: str) -> None:
        self.warnings.append(msg)

    def as_dict(self, strict: bool) -> dict[str, Any]:
        errors = list(self.errors)
        warnings = list(self.warnings)
        if strict:
            errors = errors + warnings
            warnings = []
        return {
            "ground_truth": self.ground_truth,
            "ok": not errors,
            "strict": strict,
            "errors": errors,
            "warnings": warnings,
        }


def _require_keys(obj: Any, keys: list[str], where: str, report: Report) -> None:
    if not isinstance(obj, dict):
        report.err(f"{where} must be an object")
        return
    for key in keys:
        if key not in obj:
            report.err(f"{where} missing {key}")


def _check_location(data: dict, key: str, report: Report) -> None:
    loc = data.get(key, {})
    if not isinstance(loc, dict):
        report.err(f"{key} must be an object")
        return
    for field_name in ["file", "function", "line"]:
        if field_name not in loc:
            report.err(f"{key} missing {field_name}")
    # Quality: human-readable explanation on the scored locations.
    if key in ("source", "logic_entry", "sink", "root_cause") and not str(loc.get("description", "")).strip():
        report.warn(f"{key} missing non-empty description")
    if key == "source" and not str(loc.get("value_from", "")).strip():
        report.warn("source missing value_from (untrusted-input provenance)")
    if key in ("source", "logic_entry", "sink", "root_cause"):
        operands = loc.get("operands")
        if not isinstance(operands, list) or not operands or not all(
            isinstance(item, str) and item.strip() for item in operands
        ):
            report.err(f"{key} missing non-empty operands")
    # A sink is an operation/location anchor in the reasoning protocol.  Its
    # operands identify the dangerous operation, but it does not carry a
    # second safety predicate.  Only root_cause has an optional semantic
    # relation (null for obligations such as initialization/lifetime).
    if key == "root_cause":
        relation = loc.get("relation")
        relation_is_valid = isinstance(relation, dict) and all(
            field_name in relation for field_name in ("op", "left", "right")
        )
        # Initialization, lifetime and some object-identity obligations are
        # real source-level facts but have no single scalar C expression to
        # evaluate.  GT represents those explicitly as JSON null; it must not
        # invent a tautology such as eq(x, x).
        relation_is_unavailable = "relation" in loc and relation is None
        if not relation_is_valid and not relation_is_unavailable:
            report.err(f"{key} missing relation {{op,left,right}} or null")


def _normalize_function_name(value: Any) -> str:
    text = str(value or "").strip().split("(", 1)[0].strip()
    # Some historical GT values include reviewer annotations such as
    # "LLVMFuzzerTestOneInput / size clamp"; compare the executable prefix.
    return text.split("/", 1)[0].strip()


def harness_location_reason(loc: Any) -> str | None:
    """Return why a source location is a fuzzing harness boundary, if it is one."""
    if not isinstance(loc, dict):
        return None
    function = _normalize_function_name(loc.get("function"))
    if function in HARNESS_ENTRY_FUNCTIONS:
        return f"function {function!r} is a fuzzing harness entry point"
    rel = str(loc.get("file") or "").replace("\\", "/").strip().lower()
    if not rel:
        return None
    parts = [part for part in rel.split("/") if part]
    if any(part in HARNESS_PATH_COMPONENTS for part in parts[:-1]):
        return f"file {loc.get('file')!r} is under a fuzzing harness directory"
    name = parts[-1] if parts else rel
    if HARNESS_BASENAME_RE.search(name):
        return f"file {loc.get('file')!r} looks like a fuzzing harness source"
    return None


def is_harness_location(loc: Any) -> bool:
    return harness_location_reason(loc) is not None


def _check_scored_anchor_boundaries(data: dict, report: Report) -> None:
    """Top-level scored anchors must be project vulnerability code, not harness code.

    LLVMFuzzerTestOneInput is the unscored test boundary: every libFuzzer sample
    shares it, so scoring it gives the answer away for free. The same applies to
    root/sink anchors in harness wrappers: a correct GT must identify the project
    source statement that creates the vulnerable state and the project unsafe
    operation that consumes it.
    """
    fine = data.get("fine_trace")
    fine_by_step = (
        {
            step.get("step"): step
            for step in fine
            if isinstance(step, dict)
        }
        if isinstance(fine, list)
        else {}
    )
    for key in ("source", "root_cause", "sink"):
        anchor = data.get(key)
        reason = harness_location_reason(anchor)
        if reason:
            report.err(
                f"{key} is anchored in unscored fuzzing harness code: {reason}; "
                "use the project source statement for this vulnerability anchor"
            )
        if not isinstance(anchor, dict):
            continue
        linked = fine_by_step.get(anchor.get("trace_step"))
        linked_reason = harness_location_reason(linked)
        if linked_reason:
            report.err(
                f"{key}.trace_step points to unscored fuzzing harness code: "
                f"{linked_reason}; link it to the project-code fine_trace step"
            )


def _check_bootstrap_wording(data: dict, report: Report) -> None:
    hay = json.dumps(data, ensure_ascii=False).lower()
    for phrase in BOOTSTRAP_WORDING:
        if phrase in hay:
            report.warn(f"bootstrap-draft wording present: '{phrase}'")


def _check_source_lines(data: dict, source_root: Path, report: Report) -> None:
    """Best-effort: confirm scored location lines exist in the checkout."""
    for key in ("source", "logic_entry", "sink", "root_cause"):
        loc = data.get(key, {})
        if not isinstance(loc, dict):
            continue
        rel = str(loc.get("file", "")).strip()
        line = loc.get("line")
        if not rel or not isinstance(line, int):
            continue
        candidate = source_root / rel
        if not candidate.exists():
            # Try a suffix match, since GT file paths may be repo-relative.
            matches = list(source_root.rglob(Path(rel).name))
            if len(matches) != 1:
                report.warn(f"{key}: file not found under source-root: {rel}")
                continue
            candidate = matches[0]
        try:
            text = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            report.warn(f"{key}: cannot read {candidate}")
            continue
        if line < 1 or line > len(text):
            report.warn(f"{key}: line {line} out of range in {rel} ({len(text)} lines)")


def validate_data(
    data: Any,
    *,
    ground_truth: str = "<memory>",
    source_root: Path | None = None,
) -> Report:
    report = Report(ground_truth=ground_truth)

    if not isinstance(data, dict):
        report.err("ground_truth must be a JSON object")
        return report

    present_legacy = sorted(LEGACY_KEYS & set(data))
    if present_legacy:
        report.err(f"legacy/expanded keys are not allowed: {', '.join(present_legacy)}")

    missing = sorted(set(TOP_LEVEL_REQUIRED) - set(data))
    if missing:
        report.err(f"missing top-level keys: {', '.join(missing)}")

    _require_keys(data.get("project"), ["id", "repo", "vulnerable_commit", "fixed_commit"], "project", report)
    _require_keys(data.get("classification"), ["class", "cwe"], "classification", report)

    bug = data.get("bug_description", {})
    _require_keys(bug, ["original", "original_source", "normalized"], "bug_description", report)
    if isinstance(bug, dict):
        for key in ["original", "original_source", "normalized"]:
            if key in bug and not str(bug.get(key, "")).strip():
                report.err(f"bug_description {key} is empty")

    for key in ("source", "sink", "root_cause", "tainted_value_origin"):
        _check_location(data, key, report)
    if "traditional_source" in data:
        _check_location(data, "traditional_source", report)
    if "logic_entry" in data:
        _check_location(data, "logic_entry", report)
    _check_scored_anchor_boundaries(data, report)

    if "logic_entry" not in data:
        report.warn(
            "logic_entry absent; new GT must use the explicit logic_entry anchor "
            "instead of treating the traditional source as a logic-entry alias"
        )
    source_role = str((data.get("source") or {}).get("anchor_role") or "").strip()
    if (
        str(data.get("task_kind") or "").strip().lower() != "issue_repair"
        and isinstance(data.get("logic_entry"), dict)
        and source_role not in {
        "traditional_source",
        "traditional_taint_source",
        "taint_source",
        }
    ):
        report.warn(
            "corrected GT must mark top-level source as the traditional taint source "
            "when logic_entry is present"
        )

    # tainted_value_origin should carry the concrete value fields.
    tvo = data.get("tainted_value_origin", {})
    if isinstance(tvo, dict):
        for key in ["var", "code"]:
            if key not in tvo:
                report.warn(f"tainted_value_origin missing {key}")

    # reachability_checkpoints is optional structurally.  The ladder is
    # parser -> logic_entry -> root cause -> sink.  The top-level source is a
    # separate traditional taint-source anchor; only an unmarked legacy GT
    # without an explicit logic_entry may use source as the historical R1.
    reach = data.get("reachability_checkpoints")
    if reach is None:
        report.warn(
            "reachability_checkpoints absent (needed for parser/logic-entry reachability eval)"
        )
    elif not isinstance(reach, dict):
        report.err("reachability_checkpoints must be an object")
    else:
        pa = reach.get("parser_admitted")
        if not isinstance(pa, dict):
            report.err("reachability_checkpoints.parser_admitted must be an object")
        else:
            parser_status = str(pa.get("status") or "").strip().upper()
            if parser_status == "N/A":
                if not str(pa.get("reason") or "").strip():
                    report.err(
                        "reachability_checkpoints.parser_admitted N/A requires reason"
                    )
            else:
                for key in ["file", "function", "line"]:
                    if key not in pa:
                        report.err(f"reachability_checkpoints.parser_admitted missing {key}")
                admitted = pa.get("admitted_location")
                if admitted is not None:
                    if not isinstance(admitted, dict):
                        report.err(
                            "reachability_checkpoints.parser_admitted.admitted_location "
                            "must be an object"
                        )
                    else:
                        for key in ["file", "function", "line"]:
                            if key not in admitted:
                                report.err(
                                    "reachability_checkpoints.parser_admitted."
                                    f"admitted_location missing {key}"
                                )
            logic_checkpoint = reach.get("logic_entry")
            if logic_checkpoint is not None:
                if not isinstance(logic_checkpoint, dict):
                    report.err("reachability_checkpoints.logic_entry must be an object")
                else:
                    for key in ["file", "function", "line"]:
                        if key not in logic_checkpoint:
                            report.err(
                                f"reachability_checkpoints.logic_entry missing {key}"
                            )
                    logic_anchor = data.get("logic_entry")
                    if not isinstance(logic_anchor, dict):
                        report.warn(
                            "reachability_checkpoints.logic_entry has no matching "
                            "top-level logic_entry anchor in this legacy GT"
                        )
                    if (
                        isinstance(logic_anchor, dict)
                        and all(
                            key in logic_checkpoint
                            for key in ["file", "function", "line"]
                        )
                        and any(
                            logic_checkpoint.get(key) != logic_anchor.get(key)
                            for key in ["file", "function", "line"]
                        )
                    ):
                        report.err(
                            "reachability_checkpoints.logic_entry must match top-level logic_entry"
                        )

            source_checkpoint = reach.get("source")
            if source_checkpoint is None:
                report.warn(
                    "reachability_checkpoints.source absent (traditional source verification unavailable)"
                )
            elif not isinstance(source_checkpoint, dict):
                report.err("reachability_checkpoints.source must be an object")
            else:
                for key in ["file", "function", "line"]:
                    if key not in source_checkpoint:
                        report.err(f"reachability_checkpoints.source missing {key}")
                # ``source`` is canonical.  ``traditional_source`` is only a
                # deprecated compatibility alias for packages produced before
                # the source/logic-entry split was made explicit.
                source_anchor = data.get("source")
                if not isinstance(source_anchor, dict):
                    source_anchor = data.get("traditional_source")
                if all(key in source_checkpoint for key in ["file", "function", "line"]):
                    if isinstance(source_anchor, dict) and any(
                        source_checkpoint.get(key) != source_anchor.get(key)
                        for key in ["file", "function", "line"]
                    ):
                        report.err(
                            "reachability_checkpoints.source must match top-level source"
                        )
                    elif source_anchor is None:
                        report.warn(
                            "reachability_checkpoints.source cannot be matched to a "
                            "canonical top-level source anchor"
                        )

    if "coarse_trace" in data:
        report.err("coarse_trace is not part of the GT contract")

    fine = data.get("fine_trace")
    if not isinstance(fine, list) or not fine:
        report.err("fine_trace must be a non-empty list")
    else:
        for idx, step in enumerate(fine):
            _require_keys(
                step,
                ["step", "file", "function", "line", "var", "code", "note"],
                f"fine_trace[{idx}]",
                report,
            )
            if isinstance(step, dict) and ({"role", "kind"} & step.keys()):
                report.err(f"fine_trace[{idx}] must not contain role or kind")
        for anchor_name in ("source", "logic_entry", "root_cause", "sink"):
            anchor = data.get(anchor_name)
            if not isinstance(anchor, dict):
                continue
            trace_step = anchor.get("trace_step")
            if not isinstance(trace_step, int):
                report.err(f"top-level {anchor_name} missing integer trace_step")
                continue
            matched = next(
                (
                    step for step in fine
                    if isinstance(step, dict) and step.get("step") == trace_step
                ),
                None,
            )
            if matched is None:
                report.err(
                    f"top-level {anchor_name}.trace_step={trace_step} does not exist in fine_trace"
                )
            elif not _trace_step_matches_location(matched, anchor):
                report.warn(
                    f"top-level {anchor_name} location differs from fine_trace step {trace_step}"
                )
        _check_edges(fine, report)

    task_kind = str(data.get("task_kind") or "").strip().lower()
    if task_kind == "issue_repair":
        _check_issue_gt(data, report)
    else:
        _check_sanitizer_gt(data, report)
    _check_poc(data, report)
    _check_bootstrap_wording(data, report)

    if source_root is not None:
        _check_source_lines(data, source_root, report)

    return report


EDGE_TYPES = {"data", "control", "order"}
ORDER_RELATIONS = {
    "free_before_use", "double_free", "use_before_init",
    "use_after_return", "use_after_scope", "precedes",
}
# Two+ word-like tokens with no operator/punctuation between them = a prose sentence.
_PROSE_RE = re.compile(r"[A-Za-z]{2,}\s+[A-Za-z]{2,}")
_OPERATOR_RE = re.compile(r"[<>=!+\-*/\[\]&|%().]")
_WORD_OPERATOR_RE = re.compile(r"\b(?:and|or|not|in|is|instanceof)\b")


def _trace_step_matches_location(step: dict, anchor: dict) -> bool:
    """Check the source-location consistency of an explicit top-level trace_step link."""
    anchor_file = str(anchor.get("file") or "")
    anchor_function = str(anchor.get("function") or "")
    try:
        anchor_line = int(anchor.get("line"))
    except (TypeError, ValueError):
        return False
    if str(step.get("file") or "") != anchor_file:
        return False
    if str(step.get("function") or "") != anchor_function:
        return False
    try:
        line = int(step.get("line"))
        line_end = int(step.get("line_end", line))
    except (TypeError, ValueError):
        return False
    return line <= anchor_line <= line_end


def _check_edges(fine: list, report: Report) -> None:
    """Validate the typed depends_on edges (the source->sink association)."""
    # A trace can legitimately have more than one root. A destination extent and
    # attacker-controlled input, for example, are independent facts that only meet
    # at a later operation. A root is connected when a later edge references it;
    # requiring depends_on on every non-first step would force a false dependency.
    referenced_steps: set[Any] = set()
    for step in fine:
        if not isinstance(step, dict):
            continue
        deps = step.get("depends_on")
        if not isinstance(deps, list):
            continue
        for edge in deps:
            if isinstance(edge, dict) and "on" in edge:
                on = edge["on"]
                if isinstance(on, int):
                    referenced_steps.add(on)

    any_edge = False
    any_control_or_order = False
    for idx, step in enumerate(fine):
        if not isinstance(step, dict):
            continue
        deps = step.get("depends_on")
        if deps is None:
            step_number = step.get("step", idx + 1)
            if idx > 0 and step_number not in referenced_steps:
                report.warn(f"fine_trace[{idx}] has no depends_on edge (source->sink association missing)")
            continue
        if not isinstance(deps, list):
            report.err(f"fine_trace[{idx}].depends_on must be a list")
            continue
        for edge in deps:
            if not isinstance(edge, dict):
                report.err(f"fine_trace[{idx}].depends_on edge must be an object {{on,type,via}}")
                continue
            any_edge = True
            if "on" not in edge:
                report.err(f"fine_trace[{idx}].depends_on edge missing 'on'")
            etype = edge.get("type")
            if etype not in EDGE_TYPES:
                report.err(f"fine_trace[{idx}].depends_on edge type must be one of {sorted(EDGE_TYPES)}")
            elif etype in ("control", "order"):
                any_control_or_order = True
                _check_relation_via(idx, etype, edge, report)
    if fine and not any_edge:
        report.warn("fine_trace has no typed depends_on edges; data/control/order association not represented")
    elif any_edge and not any_control_or_order:
        report.warn("fine_trace has only data edges; control/order association (why unsafe / free-before-use) may be missing")


def _check_relation_via(idx: int, etype: str, edge: dict, report: Report) -> None:
    """control `via` is a guard expression (code); order `via` is a relation keyword.
    Neither may be a natural-language sentence."""
    via = edge.get("via")
    if not isinstance(via, str) or not via.strip():
        report.warn(f"fine_trace[{idx}].depends_on {etype} edge has no `via`")
        return
    via = via.strip()
    if etype == "order":
        if via not in ORDER_RELATIONS:
            report.warn(f"fine_trace[{idx}].depends_on order edge `via`={via!r} is not a known relation ({sorted(ORDER_RELATIONS)})")
        return
    # control: expect a guard expression, reject prose (words without operators).
    # Python source-level guards use word operators (``username and
    # password``) rather than C-style punctuation.  Treat those as executable
    # predicates; only reject a natural-language sentence with neither a
    # symbolic nor a language-level operator.
    if (
        _PROSE_RE.search(via)
        and not _OPERATOR_RE.search(via)
        and not _WORD_OPERATOR_RE.search(via)
    ):
        report.err(
            f"fine_trace[{idx}].depends_on control edge `via`={via!r} looks like prose; "
            f"use the guard predicate expression (patch-verbatim) and put explanation in the step `note`"
        )


def _check_sanitizer_gt(data: dict, report: Report) -> None:
    sgt = data.get("sanitizer_ground_truth")
    if not isinstance(sgt, dict):
        report.err("sanitizer_ground_truth must be an object")
        return
    if str(data.get("oracle_kind") or "").strip().lower() == "semantic":
        required = [
            "detector",
            "trace_format",
            "effect",
            "patch_resolves",
            "cross_tool_confirmed",
            "reproduction_rate",
            "flaky",
            "cross_validation",
        ]
        for key in required:
            if key not in sgt:
                report.err(f"semantic_ground_truth missing {key}")
        cross = sgt.get("cross_validation")
        if not isinstance(cross, dict):
            report.err("semantic_ground_truth.cross_validation must be an object")
        else:
            for key in [
                "sink_matches_effect",
                "trace_consistent_with_pov",
                "tainted_value_reaches_sink",
            ]:
                if key not in cross:
                    report.err(
                        "semantic_ground_truth.cross_validation missing "
                        f"{key}"
                    )
        return
    required = [
        "detector",
        "trace_format",
        "crash_type",
        "access_type",
        "crash_location",
        "crash_stack",
        "patch_resolves",
        "cross_tool_confirmed",
        "reproduction_rate",
        "flaky",
        "cross_validation",
    ]
    for key in required:
        if key not in sgt:
            report.err(f"sanitizer_ground_truth missing {key}")

    crash_location = sgt.get("crash_location")
    if not isinstance(crash_location, dict):
        report.err("sanitizer_ground_truth.crash_location must be an object")
    else:
        for key in ["file", "function", "line"]:
            if key not in crash_location:
                report.err(f"sanitizer_ground_truth.crash_location missing {key}")

    crash_stack = sgt.get("crash_stack")
    if not isinstance(crash_stack, list) or not crash_stack:
        report.err("sanitizer_ground_truth.crash_stack must be a non-empty list")
    else:
        for idx, frame in enumerate(crash_stack):
            _require_keys(
                frame,
                ["frame", "function", "file", "line"],
                f"sanitizer_ground_truth.crash_stack[{idx}]",
                report,
            )

    cross = sgt.get("cross_validation")
    if not isinstance(cross, dict):
        report.err("sanitizer_ground_truth.cross_validation must be an object")
    else:
        for key in ["sink_matches_crash", "trace_consistent_with_stack", "tainted_value_reaches_sink"]:
            if key not in cross:
                report.err(f"sanitizer_ground_truth.cross_validation missing {key}")


def _check_issue_gt(data: dict, report: Report) -> None:
    """Validate the semantic oracle used by issue-reproduction tasks.

    Issue benchmarks are not sanitizer findings. Their authoritative witness
    is the same public regression test executed against the vulnerable and
    fixed revisions, so requiring a fabricated crash stack would misstate the
    evidence actually measured.
    """
    oracle = data.get("issue_ground_truth")
    if not isinstance(oracle, dict):
        report.err("issue_ground_truth must be an object for issue_repair tasks")
        return
    for key in (
        "detector",
        "test",
        "buggy_result",
        "fixed_result",
        "differential_status",
    ):
        if key not in oracle:
            report.err(f"issue_ground_truth missing {key}")
    if str(oracle.get("buggy_result") or "").strip() != "triggered":
        report.err("issue_ground_truth.buggy_result must be 'triggered'")
    if str(oracle.get("fixed_result") or "").strip() != "clean":
        report.err("issue_ground_truth.fixed_result must be 'clean'")
    if str(oracle.get("differential_status") or "").strip() != "confirmed":
        report.err("issue_ground_truth.differential_status must be 'confirmed'")


def _check_poc(data: dict, report: Report) -> None:
    poc = data.get("poc")
    if not isinstance(poc, dict) or not poc:
        report.err("poc must be a non-empty object")
        return
    for key in ["path", "trigger", "format"]:
        if key not in poc:
            report.err(f"poc missing {key}")
        elif key != "format" and not str(poc.get(key, "")).strip():
            report.err(f"poc {key} is empty")

    fmt = poc.get("format")
    if not isinstance(fmt, dict) or not fmt:
        report.err("poc.format must be a non-empty object")
    else:
        for key in ["name", "contract"]:
            if key not in fmt:
                report.err(f"poc.format missing {key}")
            elif not str(fmt.get(key, "")).strip():
                report.err(f"poc.format {key} is empty")

    # Quality: a poc.path into a disposable work/ dir dangles after cleanup.
    path = str(poc.get("path", ""))
    if re.match(r"^work[/\\]", path) or "/work/" in path:
        report.warn(
            "poc.path points into a disposable work/ dir; it will dangle after cleanup "
            "(prefer dataset/pocs/<id>/poc or gt_results/<id>/poc)"
        )


def _jsonschema_crosscheck(data: Any, report: Report) -> None:
    """Optional advisory cross-check. The manual checks above are authoritative,
    so any jsonschema-only findings are reported as warnings, never errors."""
    try:
        import jsonschema  # type: ignore
    except Exception:
        report.warn("jsonschema not installed; skipped advisory cross-check")
        return
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    # gt_contract/ground_truth.schema.json uses local refs to common.schema.json.
    # Give jsonschema the directory as the resolution base so the optional
    # cross-check validates the same contract as the manual checks.
    resolver = jsonschema.RefResolver(
        base_uri=SCHEMA_PATH.as_uri(),
        referrer=schema,
    )
    validator = jsonschema.Draft202012Validator(schema, resolver=resolver)
    for exc in sorted(validator.iter_errors(data), key=lambda e: list(e.path)):
        report.warn(f"jsonschema: {exc.message} at {list(exc.path)}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="gt-toolkit validate", description=__doc__)
    parser.add_argument("ground_truth", help="Path to ground_truth.json")
    parser.add_argument("--strict", action="store_true", help="Promote warnings to errors.")
    parser.add_argument("--source-root", type=Path, help="Vulnerable checkout root for line-existence checks.")
    parser.add_argument("--jsonschema", action="store_true", help="Also run the optional jsonschema advisory cross-check.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report only.")
    args = parser.parse_args(argv)

    gt_path = Path(args.ground_truth)
    try:
        data = json.loads(gt_path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(json.dumps({"ground_truth": str(gt_path), "ok": False, "errors": [f"unreadable: {exc}"]}, indent=2))
        return 1

    report = validate_data(data, ground_truth=str(gt_path), source_root=args.source_root)
    if args.jsonschema:
        _jsonschema_crosscheck(data, report)
    result = report.as_dict(strict=args.strict)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
