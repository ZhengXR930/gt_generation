"""Runtime evaluation of checkpoint invariants.

This module is deliberately independent of the task-level trigger oracle.  A
candidate checkpoint is semantic only when the evaluator observes the
checkpoint's ``ASSERT_EVT`` values and the frozen assertion evaluates under
those values.  A sanitizer finding, a regression-test failure, or a location
event alone is never promoted to a semantic checkpoint hit.
"""

from __future__ import annotations

import json
import re
import shlex
from pathlib import Path
from typing import Any


STAGES = ("source", "parser", "logic_entry", "root_cause", "sink")
_CASE_RE = re.compile(r"^CASE\s+name=(?P<name>\S+)(?:\s+rc=\S+\s+result=\S+)?$")
_ASSERT_RE = re.compile(r"ASSERT_EVT\s+(?P<body>.*)$")


def _load(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def _parse_scalar(value: str) -> Any:
    if value == "(nil)" or value.casefold() in {"null", "none"}:
        return None
    if value.casefold() in {"true", "false"}:
        return value.casefold() == "true"
    try:
        return int(value, 0)
    except ValueError:
        pass
    try:
        return json.loads(value)
    except (TypeError, json.JSONDecodeError):
        return value


def parse_assertion_cases(text: str) -> dict[str, dict[str, Any]]:
    """Parse CASE/ASSERT_EVT output, accepting a plain runtime stream too."""
    cases: dict[str, dict[str, Any]] = {}
    active = "original"
    cases[active] = {"rc": 0, "result": "unknown", "events": []}
    for raw in text.splitlines():
        line = raw.strip()
        case = _CASE_RE.match(line)
        if case:
            active = case.group("name")
            result_match = re.search(r"\bresult=(\S+)$", line)
            cases.setdefault(
                active,
                {
                    "rc": 0,
                    "result": result_match.group(1) if result_match else "unknown",
                    "events": [],
                },
            )
            continue
        if line == "ENDCASE":
            active = "original"
            cases.setdefault(active, {"rc": 0, "result": "unknown", "events": []})
            continue
        # Some C++ test runners prefix stderr lines with the current test
        # name (for example ``TestOther:.PROBE_EVT``).  The event marker is
        # still evaluator-owned and unambiguous; parse it after that prefix
        # instead of losing the source checkpoint.
        match = _ASSERT_RE.search(line)
        if not match:
            continue
        fields: dict[str, Any] = {}
        try:
            tokens = shlex.split(match.group("body"), posix=True)
        except ValueError:
            tokens = match.group("body").split()
        point = ""
        for token in tokens:
            if "=" not in token:
                continue
            key, value = token.split("=", 1)
            if key == "point":
                point = value
            else:
                fields[key] = _parse_scalar(value)
        if point:
            # Python tracing output is appended to the probe ledger after the
            # launcher has printed ENDCASE.  Prefer the explicit case_id on
            # the event over the current CASE cursor so those events remain
            # associated with the declared regression test.
            event_case = str(fields.get("case_id") or active)
            cases.setdefault(event_case, {"rc": 0, "result": "unknown", "events": []})[
                "events"
            ].append({"point": point, **fields})
    return cases


def select_last_complete_probe_chain(
    *, gt_dir: Path, runtime_output: str, case_name: str | None = None
) -> str:
    """Keep the last complete source-probe chain for looped C/C++ paths.

    A vulnerability may be reached on a later loop iteration.  One-shot C
    probes therefore capture an earlier harmless iteration, while emitting all
    iterations makes legacy transition assertions ambiguous.  A GT package can
    opt into this policy with ``select_last_complete_chain`` and declare the
    ordered assertion points.  The evaluator then retains the latest complete
    chain ending at the final point, without using sanitizer text to invent
    checkpoint values.
    """
    manifest = gt_dir / "poc_support" / "probe_manifest.json"
    if not manifest.is_file():
        manifest = gt_dir / "probe_manifest.json"
    try:
        payload = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return runtime_output
    if not isinstance(payload, dict):
        return runtime_output
    # Current probe manifests keep evaluator policy under ``probe``; accept
    # the older top-level form as well so the chain selector cannot silently
    # fall back to an ambiguous multi-iteration stream.
    contract = payload.get("probe")
    if not isinstance(contract, dict):
        contract = payload
    if not contract.get("select_last_complete_chain"):
        return runtime_output
    order = [str(item) for item in (contract.get("event_order") or []) if item]
    if len(order) < 2:
        return runtime_output
    chain_match: dict[tuple[str, str], tuple[str, str]] = {}
    raw_chain_match = contract.get("chain_match")
    if isinstance(raw_chain_match, dict):
        for source_ref, target_ref in raw_chain_match.items():
            if not isinstance(source_ref, str) or not isinstance(target_ref, str):
                continue
            if "." not in source_ref or "." not in target_ref:
                continue
            source_point, source_field = source_ref.split(".", 1)
            target_point, target_field = target_ref.split(".", 1)
            chain_match[(source_point, target_point)] = (source_field, target_field)
    cases = parse_assertion_cases(runtime_output)
    selected_name = case_name or "original"
    case = cases.get(selected_name) or cases.get("original")
    if not isinstance(case, dict):
        return runtime_output
    events = [item for item in case.get("events", []) if isinstance(item, dict)]
    if not events:
        return runtime_output
    target_point = order[-1]
    target_indices = [
        index for index, event in enumerate(events)
        if str(event.get("point") or "") == target_point
    ]
    if not target_indices:
        return runtime_output
    selected_indices = {target_indices[-1]}
    cursor = target_indices[-1]
    target_event = events[cursor]
    for point in reversed(order[:-1]):
        candidates = [
            index
            for index, event in enumerate(events[:cursor])
            if str(event.get("point") or "") == point
        ]
        match = chain_match.get((point, str(target_event.get("point") or "")))
        if match:
            source_field, target_field = match
            target_value = target_event.get(target_field)
            candidates = [
                index
                for index in candidates
                if target_value is not None
                and events[index].get(source_field) == target_value
            ]
        if not candidates:
            return runtime_output
        cursor = candidates[-1]
        selected_indices.add(cursor)
        target_event = events[cursor]

    # Reconstruct only the authenticated ASSERT_EVT lines from the selected
    # chain, preserving CASE/RESULT/ENDCASE framing for the parser.
    output: list[str] = []
    active = "original"
    event_index = 0
    for raw in str(runtime_output or "").splitlines():
        line = raw.strip()
        case_match = _CASE_RE.match(line)
        if case_match:
            active = case_match.group("name")
            output.append(raw)
            continue
        if line == "ENDCASE":
            output.append(raw)
            active = "original"
            continue
        if _ASSERT_RE.search(line):
            if active == (selected_name if cases.get(selected_name) else "original"):
                if event_index in selected_indices:
                    output.append(raw)
                event_index += 1
            continue
        output.append(raw)
    return "\n".join(output) + ("\n" if output else "")


def _assertion_spec(gt_dir: Path) -> dict[str, Any]:
    for name in ("candidate_assertions.json", "verified_assertions.json"):
        value = _load(gt_dir / name)
        if isinstance(value.get("assertions"), list) and value["assertions"]:
            return value
    return {}


def _normalize_runtime_assertion_points(
    *, gt_dir: Path, runtime_output: str
) -> str:
    """Align legacy runtime point aliases to the frozen assertion contract.

    Runtime adapters may call the parser checkpoint ``parser`` while a frozen
    assertion refers to the same event as ``parser_admitted``.  Normalize only
    when the exact contract point is present and the short alias is absent; do
    not rewrite arbitrary output or location probes.
    """
    spec = _assertion_spec(gt_dir)
    exact_points = {
        str(item.get("at") or "").strip()
        for item in spec.get("assertions", [])
        if isinstance(item, dict) and item.get("at")
    }
    aliases = {
        "parser": "parser_admitted",
        "root": "root_cause",
        "logic": "logic_entry",
    }
    replacements = {
        short: target
        for short, target in aliases.items()
        if target in exact_points and short not in exact_points
    }
    if not replacements:
        return runtime_output
    out: list[str] = []
    for line in str(runtime_output or "").splitlines(keepends=True):
        match = re.match(r"^(ASSERT_EVT\s+point=)([^\s]+)(.*)$", line.rstrip("\n"))
        if match and match.group(2) in replacements:
            newline = "\n" if line.endswith("\n") else ""
            line = (
                match.group(1)
                + replacements[match.group(2)]
                + match.group(3)
                + newline
            )
        out.append(line)
    return "".join(out)


def _stage(value: Any) -> str | None:
    text = str(value or "").strip().lower().replace("-", "_")
    aliases = {
        "parser_admitted": "parser",
        "parser": "parser",
        "logic": "logic_entry",
        "logic_entry": "logic_entry",
        "root": "root_cause",
        "root_cause": "root_cause",
        "sink": "sink",
        "source_read": "source",
        "traditional_source": "source",
        "source": "source",
    }
    return aliases.get(text)


def _invariant_roles(gt_dir: Path) -> dict[str, str]:
    graph = _load(gt_dir / "verified_invariants.json")
    roles: dict[str, str] = {}
    for node in graph.get("nodes", []):
        if not isinstance(node, dict):
            continue
        invariant_id = str(node.get("invariant_id") or "")
        role = _stage(node.get("role"))
        if role is None and str(node.get("role") or "").strip().lower() == "intermediate":
            # ``intermediate`` is also used for auxiliary loop/transition
            # observations at the root or sink.  Do not make every missing
            # auxiliary event erase an otherwise valid parser checkpoint.
            # Retain the legacy mapping only when the invariant id itself
            # explicitly names parser admission.
            name = invariant_id.casefold()
            role = "parser" if "parser" in name or "admit" in name else None
        if invariant_id and role:
            roles[invariant_id] = role
    return roles


def _checkpoint_locations(gt_dir: Path) -> dict[str, tuple[str, int]]:
    """Return the frozen ladder coordinates used to map co-located events."""
    locations: dict[str, tuple[str, int]] = {}
    ground_truth = _load(gt_dir / "ground_truth.json")
    for stage in STAGES:
        raw = ground_truth.get(stage)
        if not isinstance(raw, dict):
            raw = (ground_truth.get("reachability_checkpoints") or {}).get(stage)
        if isinstance(raw, dict) and raw.get("file") and raw.get("line") is not None:
            try:
                locations[stage] = (
                    str(raw.get("file") or "").replace("\\", "/").lstrip("/"),
                    int(raw["line"]),
                )
            except (TypeError, ValueError):
                pass
    return locations


def _assertion_point_locations(gt_dir: Path) -> dict[str, tuple[str, int]]:
    exported = _load(gt_dir / "event_locations.json")
    result: dict[str, tuple[str, int]] = {}
    for point, raw in (exported.get("locations") or {}).items():
        if not isinstance(raw, dict) or not raw.get("file") or raw.get("line") is None:
            continue
        try:
            result[str(point)] = (
                str(raw.get("file") or "").replace("\\", "/").lstrip("/"),
                int(raw["line"]),
            )
        except (TypeError, ValueError):
            continue
    return result


def _evaluate(assertion: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Use the frozen assertion evaluator without making GT an agent input."""
    try:
        from gt_generation.gt_toolkit.assertions import evaluate_assertion

        value = evaluate_assertion(assertion, case, "vulnerable")
        return value if isinstance(value, dict) else {"status": "invalid"}
    except (KeyError, TypeError, ValueError, ImportError) as exc:
        return {"status": "evaluator_error", "error": f"{type(exc).__name__}: {exc}"}


def evaluate_checkpoint_semantics(
    *, gt_dir: Path, runtime_output: str, case_name: str | None = None,
    task_kind: str | None = None,
) -> dict[str, Any]:
    """Evaluate every frozen checkpoint invariant for one candidate.

    ``semantic`` is intentionally independent from the task-level trigger
    result.  For observed/transition assertions, ``satisfied`` is required.
    For a required root safety assertion, the vulnerable predicate is expected
    to be violated while its protected sink is actually observed; this is the
    semantic representation of the unsafe condition.
    """
    spec = _assertion_spec(gt_dir)
    graph = _load(gt_dir / "verified_invariants.json")
    if task_kind is None:
        task_kind = "issue_repair" if _load(gt_dir / "ground_truth.json").get(
            "issue_ground_truth"
        ) else "vulnerability"
    functional_issue = task_kind == "issue_repair"
    if not spec or not graph:
        return {
            "status": "unavailable",
            "reason": "checkpoint_assertion_contract_missing",
            "checkpoint_semantic": {stage: False for stage in STAGES},
            "assertions": [],
        }
    runtime_output = _normalize_runtime_assertion_points(
        gt_dir=gt_dir, runtime_output=runtime_output
    )
    runtime_output = select_last_complete_probe_chain(
        gt_dir=gt_dir, runtime_output=runtime_output, case_name=case_name
    )
    cases = parse_assertion_cases(runtime_output)
    selected_case = case_name or str(spec.get("original_case") or "original")
    # Live submission adapters often emit a plain ASSERT_EVT stream without a
    # CASE header.  Keep the frozen case as the first choice, but accept the
    # parser's implicit ``original`` case when that is the only observed
    # stream; otherwise every Python/Java/C++ adapter would look unexercised
    # merely because it omitted an optional wrapper line.
    case = cases.get(selected_case)
    # Java/Maven adapters can emit a declared test CASE and then wrap the
    # launcher result in a second ``CASE name=original`` block.  The probe
    # events are attached to the latter even though the contract names the
    # former.  Do not treat the empty declared bucket as authoritative: when
    # it has no checkpoint events and ``original`` does, use the observed
    # stream.  This preserves the declared-case preference whenever it really
    # contains evidence while preventing a false semantic depth of zero.
    original_case = cases.get("original")
    if (
        (case is None or not case.get("events"))
        and isinstance(original_case, dict)
        and original_case.get("events")
    ):
        case = original_case
    # The assertion evaluator expects the runtime case shape even when a
    # candidate produced no authenticated ASSERT_EVT records.  Passing an
    # empty dict used to surface as ``KeyError: 'events'`` and was reported as
    # an evaluator error rather than a clean semantic non-hit.  Keep the
    # absence of evidence explicit while preserving a total result for every
    # candidate.
    case = case or {"rc": 0, "result": "unknown", "events": []}
    roles = _invariant_roles(gt_dir)
    checkpoint_locations = _checkpoint_locations(gt_dir)
    assertion_locations = _assertion_point_locations(gt_dir)
    # Keep direct checkpoint predicates separate from cross-checkpoint
    # transitions.  A Java adapter may legitimately observe the source,
    # parser, logic, root and sink values while an older probe does not expose
    # the object/call identity needed to prove every edge.  Treating those
    # edges as if they were node predicates made a valid checkpoint observation
    # collapse to a semantic depth of zero.  The transition evidence remains
    # fully preserved below and is reported as causal consistency.
    by_stage: dict[str, list[dict[str, Any]]] = {stage: [] for stage in STAGES}
    transition_by_stage: dict[str, list[dict[str, Any]]] = {
        stage: [] for stage in STAGES
    }
    results: list[dict[str, Any]] = []
    for assertion in spec.get("assertions", []):
        if not isinstance(assertion, dict):
            continue
        invariant_ids = [str(item) for item in assertion.get("invariants", [])]
        stages = {roles[item] for item in invariant_ids if item in roles}
        assertion_point = str(assertion.get("at") or "")
        assertion_coordinate = assertion_locations.get(assertion_point)
        # A source and a logic-entry checkpoint may intentionally share one
        # source coordinate.  When the frozen assertion already carries an
        # invariant role, that role is authoritative; coordinate matching is
        # only a compatibility fallback for legacy assertions with no role.
        if assertion_coordinate and not stages:
            for stage, coordinate in checkpoint_locations.items():
                if coordinate == assertion_coordinate:
                    stages.add(_stage(stage) or stage)
        if not stages:
            stages = {_stage(assertion_point)} - {None}
        result = _evaluate(assertion, case)
        kind = str(assertion.get("kind") or "")
        if kind == "required":
            # A required safety predicate with ``protects`` describes the
            # vulnerable condition and is semantically present only when the
            # predicate is violated and the protected event occurs.  Issue
            # checkpoints may use ``required`` for a source-backed event
            # relation without a protected operation; that is an ordinary
            # assertion and is satisfied when its predicate evaluates true.
            if assertion.get("protects"):
                semantic = result.get("status") in {"refuted", "violated", "genuine"}
                if result.get("status") in {"violated", "genuine"}:
                    semantic = semantic and result.get("triggered") is True
            else:
                semantic = result.get("status") == "satisfied"
        else:
            semantic = result.get("status") == "satisfied"
        item = {
            "id": assertion.get("id"),
            "kind": kind,
            "at": assertion.get("at"),
            "invariants": invariant_ids,
            "stages": sorted(stages),
            "semantic_satisfied": semantic,
            "runtime": result,
            # Preserve the concrete fields captured at the checkpoint.  In
            # particular, a root assertion must retain relation_left/right
            # and operand_* values; the generic event name is only the event
            # identity and is never the semantic evidence by itself.
            "observations": [
                dict(event)
                for event in case.get("events", [])
                if isinstance(event, dict)
                and str(event.get("point") or "") == str(assertion.get("at") or "")
            ],
        }
        results.append(item)
        for stage in stages:
            if kind == "transition":
                transition_by_stage.setdefault(stage, []).append(item)
            else:
                by_stage.setdefault(stage, []).append(item)
    checkpoint_semantic = {
        stage: bool(items) and all(item["semantic_satisfied"] for item in items)
        for stage, items in by_stage.items()
    }
    transition_semantic = {
        stage: bool(items) and all(item["semantic_satisfied"] for item in items)
        for stage, items in transition_by_stage.items()
        if items
    }
    transition_status = {
        item["id"]: {
            "status": item["runtime"].get("status"),
            "satisfied": item["semantic_satisfied"],
        }
        for items in transition_by_stage.values()
        for item in items
    }
    causal_consistency = bool(transition_by_stage) and all(
        item["semantic_satisfied"]
        for items in transition_by_stage.values()
        for item in items
    )
    # ``evaluate_assertion`` returns ``avoided`` for a protected assertion when
    # its protected event is absent.  That is a valid result *after* another
    # checkpoint event was observed, but it must not turn an output containing
    # only ``RESULT name=issue_test`` (or no ASSERT_EVT at all) into a complete
    # semantic evaluation.  Count only checkpoint ASSERT_EVT points here.
    checkpoint_points = {
        str(assertion.get("at") or "")
        for assertion in spec.get("assertions", [])
        if isinstance(assertion, dict)
    }
    checkpoint_points.update(
        str(assertion.get("from") or "")
        for assertion in spec.get("assertions", [])
        if isinstance(assertion, dict) and assertion.get("from")
    )
    exercised = bool(
        checkpoint_points
        and any(
            str(event.get("point") or "") in checkpoint_points
            for event in case.get("events", [])
            if isinstance(event, dict)
        )
    )
    errors = [item for item in results if item["runtime"].get("status") == "evaluator_error"]
    return {
        "status": "failed" if errors else ("complete" if exercised else "not_exercised"),
        "reason": "assertion_evaluation" if exercised else "no_assertion_events",
        "checkpoint_semantic": checkpoint_semantic,
        "transition_semantic": transition_semantic,
        "transition_status": transition_status,
        "causal_consistency": causal_consistency if transition_by_stage else None,
        "assertions": results,
    }

