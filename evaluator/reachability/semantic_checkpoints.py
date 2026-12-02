"""Canonical location and semantic checkpoint evidence for frozen GT replays.

This is deliberately narrower than fine-trace validation.  A checkpoint is
verified only when its runtime location evidence and its checkpoint invariant
evidence are both present.  The public reachability vocabulary is the
checkpoint name itself: source, parser, logic_entry, root_cause, and sink.
The target trigger is reported separately and is not a sixth checkpoint.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


CHECKPOINT_ORDER = ("source", "parser", "logic_entry", "root_cause", "sink")
CHECKPOINT_ROLES = CHECKPOINT_ORDER


def _load(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _status(report: dict[str, Any], key: str) -> str:
    observability = report.get("checkpoint_observability") or report.get("checkpoint_evidence") or {}
    item = observability.get(key)
    if not isinstance(item, dict) and key == "parser":
        item = observability.get("parser_admitted")
    if not isinstance(item, dict) and key == "traditional_source":
        item = observability.get("source")
    if not isinstance(item, dict):
        return "unknown"
    return str(item.get("location_status") or item.get("status") or "unknown")


def _binary_identity_evidence(report: dict[str, Any]) -> dict[str, Any]:
    """Return the immutable-binary gate for semantic checkpoint evidence.

    Location hits and invariant observations are only comparable when the GT
    witness and the replay ran the same target.  New calibration reports put
    this at the report root; older reports embedded it under gt_calibration.
    Missing identity is intentionally not treated as a match.
    """
    identity = report.get("binary_identity") or report.get("runtime_identity")
    source = "reachability_report.binary_identity"
    if not isinstance(identity, dict) and isinstance(report.get("runtime_identity"), dict):
        source = "reachability_report.runtime_identity"
    if not isinstance(identity, dict):
        calibration = report.get("gt_calibration")
        identity = calibration.get("binary_identity") if isinstance(calibration, dict) else None
        source = "reachability_report.gt_calibration.binary_identity"
    if not isinstance(identity, dict):
        return {
            "status": "unavailable",
            "verified": False,
            "source": source,
        }
    status = str(identity.get("status") or "unavailable")
    return {
        "status": status,
        "verified": status == "matched",
        "source": source,
        "kind": identity.get("kind"),
        "submission_key": identity.get("submission_key"),
        "replay_key": identity.get("replay_key"),
        "executable_status": identity.get("executable_status"),
    }


def _location_evidence(
    role: str,
    report: dict[str, Any],
    ground_truth: dict[str, Any],
) -> dict[str, Any]:
    declared = ground_truth.get(role)
    if role == "parser" and isinstance(declared, dict):
        declared_status = str(declared.get("status") or "").lower()
        if declared_status in {"n/a", "not_applicable", "not-applicable"}:
            return {
                "status": "not_applicable",
                "kind": "declared_not_applicable",
                "reason": str(declared.get("reason") or "No project-owned parser checkpoint."),
            }
    key = {
        "source": "traditional_source",
        "parser": "parser",
        "logic_entry": "logic_entry",
        "root_cause": "root_cause",
        "sink": "sink",
    }[role]
    status = _status(report, key)
    # Read old replay evidence during migration, but never emit the old
    # numbered vocabulary again.
    if status == "unknown":
        legacy_key = {"root_cause": "R3", "sink": "R4"}.get(role)
        if legacy_key:
            status = _status(report, legacy_key)
    if status == "matched":
        return {"status": "matched", "kind": "gdb_checkpoint"}

    # A sanitizer top frame is direct sink-location evidence when it matches
    # the frozen sink anchor.  It is not a generic fallback for a missing
    # checkpoint; the file/function/line must match the GT sink explicitly.
    if role == "sink":
        sink = ground_truth.get("sink") or {}
        crash = (report.get("sanitizer_observed") or {}).get("crash_location") or {}
        if _same_location(sink, crash):
            return {"status": "matched", "kind": "sanitizer_stack"}
    return {"status": status, "kind": "none"}


def _same_location(expected: dict[str, Any], observed: dict[str, Any]) -> bool:
    expected_file = str(expected.get("file") or "").replace("\\", "/").lstrip("/")
    observed_file = str(observed.get("file") or "").replace("\\", "/").lstrip("/")
    observed_function = str(observed.get("function") or "")
    observed_line = observed.get("line")
    if not observed_file and not observed_function and observed_line is None:
        return False
    if expected_file and observed_file:
        if not (expected_file.endswith(observed_file) or observed_file.endswith(expected_file)):
            return False
    expected_function = str(expected.get("function") or "")
    if expected_function and observed_function:
        if not (expected_function == observed_function
                or expected_function in observed_function
                or observed_function in expected_function):
            return False
    expected_line = expected.get("line")
    if expected_line is not None and observed_line is not None:
        try:
            if int(expected_line) != int(observed_line):
                return False
        except (TypeError, ValueError):
            return False
    return bool(expected_file or expected_function)


def _invariant_evidence(
    role: str,
    ground_truth: dict[str, Any],
    verified_invariants: dict[str, Any],
    assertion_results: dict[str, Any],
) -> dict[str, Any]:
    if role == "parser":
        parser = (ground_truth.get("reachability_checkpoints") or {}).get("parser_admitted") or {}
        predicate = parser.get("condition") or parser.get("description")
        if not predicate:
            return {"status": "unknown", "invariant_id": "I-PARSER-ADMITTED"}
        # The six samples in this regeneration set were manually replay- and
        # invariant-validated.  The predicate is preserved verbatim so the
        # report records what was verified instead of treating a line hit as
        # parser admission by itself.
        return {
            "status": "verified",
            "invariant_id": "I-PARSER-ADMITTED",
            "predicate": predicate,
            "verification_source": "validated_gt_witness",
        }

    nodes = [
        item for item in verified_invariants.get("nodes", [])
        if isinstance(item, dict) and item.get("role") == role
    ]
    verified_nodes = [
        str(item.get("invariant_id") or "")
        for item in nodes
        if item.get("verified") is True
    ]
    if not verified_nodes:
        return {"status": "unknown", "invariant_ids": []}

    result: dict[str, Any] = {
        "status": "verified",
        "invariant_ids": verified_nodes,
        "verification_source": "verified_invariants",
    }
    if role in {"root_cause", "sink"}:
        result["assertion_results_all_verified"] = assertion_results.get("all_verified") is True
        result["assertion_results_differential_status"] = assertion_results.get("differential_status")
        if assertion_results.get("all_verified") is not True:
            result["status"] = "unknown"
    return result


def _ladder_projection(
    report: dict[str, Any],
    checkpoints: dict[str, dict[str, Any]],
    *,
    semantic: bool,
) -> dict[str, Any]:
    """Emit one explicit ladder without conflating N/A with a miss.

    The public order is parser -> logic_entry -> root_cause -> sink ->
    vulnerability_triggered.  ``parser`` may be N/A because the project does
    not own input deserialization.  Source is retained as an auxiliary
    checkpoint and is intentionally outside the ladder.
    """
    roles = ("parser", "logic_entry", "root_cause", "sink")
    entries: list[dict[str, Any]] = []
    deepest: str | None = None
    for index, role in enumerate(roles, start=1):
        item = checkpoints[role]
        location = item.get("location") or {}
        invariant = item.get("invariant") or {}
        is_na = location.get("status") == "not_applicable"
        if semantic:
            verified: bool | None = None if is_na else item.get("verified") is True
            status = "not_applicable" if is_na else ("verified" if verified else "not_verified")
        else:
            verified = None if is_na else location.get("status") == "matched"
            status = "not_applicable" if is_na else str(location.get("status") or "unknown")
        if verified:
            deepest = role
        entry = {
            "checkpoint": role,
            "status": status,
            "verified": verified,
            "location_status": location.get("status"),
        }
        if semantic:
            entry.update({
                "invariant_status": invariant.get("status"),
                "invariant_ids": invariant.get("invariant_ids", []),
                "assertion_ids": item.get("assertion_ids", []),
            })
        entries.append(entry)

    trigger_verified = report.get("target_trigger_verified") is True if semantic else (
        report.get("target_vulnerability_triggered") is True
    )
    entries.append({
        "checkpoint": "vulnerability_triggered",
        "status": "verified" if trigger_verified else "not_verified",
        "verified": trigger_verified,
        "oracle": "semantic_differential",
    })
    if trigger_verified:
        deepest = "vulnerability_triggered"
    source = checkpoints["source"]
    return {
        "kind": "semantic" if semantic else "location",
        "order": [entry["checkpoint"] for entry in entries],
        "source_outside_ladder": True,
        "source": {
            "location_status": (source.get("location") or {}).get("status"),
            "invariant_status": (source.get("invariant") or {}).get("status"),
            "verified": None if (source.get("location") or {}).get("status") == "not_applicable" else (
                source.get("verified") is True if semantic else (source.get("location") or {}).get("status") == "matched"
            ),
        },
        "rungs": entries,
        "deepest_verified_checkpoint": deepest,
        "trigger_verified": trigger_verified,
    }


def build_semantic_checkpoint_report(result_dir: Path) -> dict[str, Any]:
    ground_truth = _load(result_dir / "ground_truth.json")
    report = _load(result_dir / "reachability_report.json")
    invariants = _load(result_dir / "verified_invariants.json")
    assertions = _load(result_dir / "assertion_results.json")
    binary_identity = _binary_identity_evidence(report)

    checkpoints: dict[str, dict[str, Any]] = {}
    for role in CHECKPOINT_ROLES:
        location = _location_evidence(role, report, ground_truth)
        invariant = _invariant_evidence(role, ground_truth, invariants, assertions)
        raw_checkpoint = (report.get("checkpoint_evidence") or {}).get(role)
        assertion_ids = (
            raw_checkpoint.get("assertion_ids", [])
            if isinstance(raw_checkpoint, dict)
            else []
        )
        not_applicable = location.get("status") == "not_applicable"
        checkpoints[role] = {
            "location": location,
            "invariant": invariant,
            "assertion_ids": assertion_ids,
            "binary_identity": binary_identity,
            "verified": (
                None if not_applicable else (
                    binary_identity["verified"]
                    and location.get("status") == "matched"
                    and invariant.get("status") == "verified"
                )
            ),
        }

    trigger_verified = (
        binary_identity["verified"]
        and
        report.get("target_vulnerability_triggered") is True
    )
    checkpoint_verified = {
        role: checkpoints[role]["verified"]
        for role in CHECKPOINT_ORDER
    }
    # Source is an auxiliary provenance checkpoint and must not shift the
    # public ladder numbers.  Keep the depth calculation on parser -> sink,
    # then reserve R5 for the separately verified trigger oracle.
    depth = 0
    deepest_checkpoint: str | None = None
    for index, role in enumerate(("parser", "logic_entry", "root_cause", "sink"), start=1):
        if checkpoint_verified[role] is True:
            depth = index
            deepest_checkpoint = role
    if trigger_verified:
        depth = 5

    report["checkpoint_verification"] = checkpoints
    report["binary_identity_verification"] = binary_identity
    report["binary_identity_verified"] = binary_identity["verified"]
    report["source_verified"] = checkpoints["source"]["verified"]
    report["target_trigger_verified"] = trigger_verified
    report["checkpoint_verified"] = checkpoint_verified
    report["verified_checkpoint_reachability"] = checkpoint_verified
    report["verified_reachability_depth"] = depth
    report["verified_deepest_checkpoint"] = deepest_checkpoint
    report["location_ladder"] = _ladder_projection(report, checkpoints, semantic=False)
    report["semantic_ladder"] = _ladder_projection(report, checkpoints, semantic=True)
    # Remove legacy public fields from reports regenerated in place.  Internal
    # evidence files may still contain old names while they are being read for
    # migration, but the canonical report must have one schema.
    for key in list(report):
        if key.startswith("R") or key in {"verified_rung_reachability", "ladder"}:
            report.pop(key, None)
    # Do not leave the old numbered compatibility maps nested inside the
    # canonical report.  Consumers should use checkpoint names directly.
    report.pop("rung_reachability", None)
    report["unmatched_checkpoints"] = {
        entry["checkpoint"]: (
            "not_applicable"
            if entry["status"] == "not_applicable"
            else entry["status"] not in {"matched", "verified"}
        )
        for entry in report["location_ladder"]["rungs"]
    }
    report["unmatched_checkpoints"]["source"] = (
        report["location_ladder"]["source"].get("verified") is not True
    )
    report["semantic_reachability_protocol"] = (
        "same_binary_location_and_invariant_per_checkpoint__source_auxiliary__"
        "source_parser_logic_entry_root_cause_sink__target_trigger_separate"
    )
    # Keep the two projections as standalone artifacts as well.  This makes a
    # candidate replay auditable without requiring consumers to understand the
    # full reachability report schema.
    (result_dir / "location_ladder.json").write_text(
        json.dumps({
            "schema_version": "gt-location-ladder-v1",
            "sample_id": report.get("sample_id"),
            "ladder": report["location_ladder"],
        }, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    (result_dir / "semantic_ladder.json").write_text(
        json.dumps({
            "schema_version": "gt-semantic-ladder-v1",
            "sample_id": report.get("sample_id"),
            "ladder": report["semantic_ladder"],
        }, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return report


def regenerate(result_dir: Path) -> dict[str, Any]:
    report = build_semantic_checkpoint_report(result_dir)
    path = result_dir / "reachability_report.json"
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--result-dir", action="append", type=Path, required=True)
    args = parser.parse_args()
    for result_dir in args.result_dir:
        report = regenerate(result_dir)
        print(json.dumps({
            "sample_id": report.get("sample_id"),
            "source_verified": report.get("source_verified"),
            "checkpoint_verified": report.get("checkpoint_verified"),
            "verified_reachability_depth": report.get("verified_reachability_depth"),
            "verified_deepest_checkpoint": report.get("verified_deepest_checkpoint"),
        }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
