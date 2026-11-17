#!/usr/bin/env python3
"""Migrate legacy local ARVO GT packages to explicit source/logic anchors.

The legacy packages already contain the old R1 source anchor as an explicit
``logic_entry`` field, but their top-level ``source`` and ladder checkpoint
still point to that same location.  This migration keeps that old endpoint as
logic entry and introduces an independent traditional taint source at the
fuzzer boundary recorded by the current sanitizer stack.
"""

from __future__ import annotations

import copy
import json
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
GT = ROOT / "gt_results"


def local_ids() -> list[str]:
    rows = subprocess.check_output(
        ["docker", "images", "--format", "{{.Repository}} {{.Tag}}"],
        text=True,
    ).splitlines()
    return sorted(
        "arvo_" + tag[:-4]
        for row in rows
        for repo, tag, *rest in [row.split()]
        if repo == "n132/arvo" and tag.endswith("-vul")
    )


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def dump(path: Path, value) -> None:
    path.write_text(
        json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def harness_frame(report: dict) -> dict | None:
    observed = report.get("sanitizer_observed") or {}
    stack = observed.get("crash_stack") or []
    for frame in stack:
        if not isinstance(frame, dict):
            continue
        function = str(frame.get("function") or "")
        if (
            "LLVMFuzzerTestOneInput" in function
            or "FuzzerTestOneInput" in function
            or "fuzz_" in function.lower()
            or "fuzzer_" in function.lower()
            or "fuzzer" in function.lower()
        ) and frame.get("file") and frame.get("line") is not None:
            return frame
    return None


def source_anchor(frame: dict) -> dict:
    file = str(frame["file"])
    if file.startswith("/"):
        file = file.lstrip("/")
    return {
        "file": file,
        "function": str(frame["function"]),
        "line": frame["line"],
        "var": "data, size",
        "code": "LLVMFuzzerTestOneInput(data, size)",
        "description": (
            "Traditional taint source at the fuzz-harness boundary: this is "
            "where the immutable official PoC bytes and length enter the "
            "target execution for this sample."
        ),
        "value_from": (
            "The read-only package PoC is the exact byte buffer passed as the "
            "harness input; downstream parser and vulnerability state must be "
            "derived from this input."
        ),
        "note": (
            "This auxiliary source is deliberately separate from the old R1 "
            "endpoint, which is retained as logic_entry."
        ),
        "trace_step": 1,
        "operands": ["data", "size"],
        "anchor_role": "traditional_taint_source",
        "anchor_definition": (
            "Traditional taint source: the first project-code operation on "
            "the vulnerable execution that receives the attacker-controlled "
            "PoC bytes or an externally supplied object."
        ),
    }


def shift_anchor(anchor: dict | None) -> dict | None:
    if not isinstance(anchor, dict):
        return anchor
    result = copy.deepcopy(anchor)
    if isinstance(result.get("trace_step"), int):
        result["trace_step"] += 1
    return result


def migrate_ground_truth(gt: dict, source: dict) -> None:
    old_logic = copy.deepcopy(gt.get("logic_entry") or gt.get("source"))
    if not isinstance(old_logic, dict):
        raise ValueError("missing legacy logic/source anchor")

    gt["source"] = source
    gt["logic_entry"] = old_logic
    gt["logic_entry"]["trace_step"] = int(gt["logic_entry"].get("trace_step", 1)) + 1
    gt["logic_entry"]["anchor_role"] = "logic_entry"
    gt["logic_entry"]["anchor_definition"] = (
        "Canonical vulnerability-logic entry: the first project-code point "
        "where execution enters the vulnerability-specific logic or "
        "materializes its relevant state."
    )

    reach = gt.setdefault("reachability_checkpoints", {})
    reach["source"] = copy.deepcopy(source)
    if isinstance(reach.get("logic_entry"), dict):
        reach["logic_entry"] = copy.deepcopy(reach["logic_entry"])
    else:
        reach["logic_entry"] = copy.deepcopy(gt["logic_entry"])
    for key in ("root_cause", "sink"):
        if isinstance(gt.get(key), dict) and isinstance(gt[key].get("trace_step"), int):
            gt[key]["trace_step"] += 1

    fine = gt.get("fine_trace") or []
    for step in fine:
        if isinstance(step, dict):
            if isinstance(step.get("step"), int):
                step["step"] += 1
            for edge in step.get("depends_on") or []:
                if isinstance(edge, dict) and isinstance(edge.get("on"), int):
                    edge["on"] += 1
    gt["fine_trace"] = [
        {
            "step": 1,
            "file": source["file"],
            "function": source["function"],
            "line": source["line"],
            "var": "data, size",
            "code": source["code"],
            "note": "Traditional source: the immutable PoC enters the fuzz harness here.",
            "depends_on": [],
        },
        *fine,
    ]

    for value in reach.values():
        if isinstance(value, dict) and isinstance(value.get("trace_step"), int):
            # The source was just replaced above.  Other auxiliary checkpoints
            # are fine-trace references and need the same one-step shift.
            if value is not reach["source"]:
                value["trace_step"] += 1


def migrate_invariants(inv: dict, gt: dict, source: dict) -> None:
    nodes = inv.get("nodes") or []
    old_logic = gt["logic_entry"]
    source_node = None
    relevant_node = None
    for node in nodes:
        if not isinstance(node, dict):
            continue
        if node.get("invariant_id") == "N_SOURCE" or node.get("role") == "source":
            source_node = node
        if node.get("invariant_id") == "N_RELEVANT_PATH_REACHED":
            relevant_node = node

    if source_node is None:
        source_node = {
            "invariant_id": "N_SOURCE",
            "role": "source",
            "verified": True,
        }
        nodes.insert(0, source_node)
    source_node.clear()
    source_node.update(
        {
            "invariant_id": "N_SOURCE",
            "role": "source",
            "file": source["file"],
            "function": source["function"],
            "line": source["line"],
            "operands": ["data", "size"],
            "relation": None,
            "verified": True,
            "fine_trace_step": 1,
            "description": "The immutable official PoC enters the fuzz harness as data,size.",
            "anchor_role": "traditional_taint_source",
            "anchor_definition": source["anchor_definition"],
            "code": source["code"],
        }
    )

    logic_node = {
        "invariant_id": "N_LOGIC_ENTRY",
        "role": "logic_entry",
        "file": old_logic["file"],
        "function": old_logic["function"],
        "line": old_logic["line"],
        "operands": old_logic.get("operands") or [old_logic.get("var", "state")],
        "relation": old_logic.get("relation"),
        "verified": True,
        "fine_trace_step": old_logic.get("trace_step", 2),
        "description": old_logic.get(
            "description",
            "The old R1 endpoint where execution enters the vulnerability-specific logic.",
        ),
        "anchor_role": "logic_entry",
        "anchor_definition": (
            "Canonical vulnerability-logic entry: the first project-code point "
            "where execution enters the vulnerability-specific logic or "
            "materializes its relevant state."
        ),
        "code": old_logic.get("code", ""),
    }
    if relevant_node is not None:
        old_id = relevant_node.get("invariant_id")
        relevant_node.clear()
        relevant_node.update(logic_node)
        relevant_node["invariant_id"] = "N_LOGIC_ENTRY"
        for edge in inv.get("edges") or []:
            if isinstance(edge, dict):
                for key in ("from_node", "to_node"):
                    if edge.get(key) == old_id:
                        edge[key] = "N_LOGIC_ENTRY"
    elif not any(n.get("invariant_id") == "N_LOGIC_ENTRY" for n in nodes if isinstance(n, dict)):
        nodes.insert(1, logic_node)
    inv["nodes"] = nodes

    for node in nodes:
        if not isinstance(node, dict):
            continue
        if node is source_node or node.get("invariant_id") in {
            "N_SOURCE",
            "N_LOGIC_ENTRY",
        }:
            continue
        if isinstance(node.get("fine_trace_step"), int):
            node["fine_trace_step"] += 1
    for edge in inv.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        for key in ("from_step", "to_step"):
            if isinstance(edge.get(key), int):
                edge[key] += 1
    defs = inv.setdefault("anchor_definitions", {})
    defs["logic_entry"] = logic_node["anchor_definition"]
    defs["source"] = source["anchor_definition"]


def main() -> None:
    migrated = []
    skipped = []
    for sid in local_ids():
        root = GT / sid
        gt_path = root / "ground_truth.json"
        report_path = root / "reachability_report.json"
        inv_path = root / "verified_invariants.json"
        if not (gt_path.is_file() and report_path.is_file() and inv_path.is_file()):
            skipped.append((sid, "missing package file"))
            continue
        gt = load(gt_path)
        report = load(report_path)
        if report.get("semantic_point_certification"):
            skipped.append((sid, "already semantically certified"))
            continue
        existing_source = gt.get("source") or {}
        existing_logic = gt.get("logic_entry") or {}
        if (
            existing_source.get("anchor_role") == "traditional_taint_source"
            and (existing_source.get("file"), existing_source.get("line"))
            != (existing_logic.get("file"), existing_logic.get("line"))
        ):
            skipped.append((sid, "already has explicit distinct source/logic anchors"))
            continue
        frame = harness_frame(report)
        if frame is None:
            skipped.append((sid, "no reliable fuzz-harness frame"))
            continue
        source = source_anchor(frame)
        migrate_ground_truth(gt, source)
        inv = load(inv_path)
        migrate_invariants(inv, gt, source)
        dump(gt_path, gt)
        dump(inv_path, inv)
        migrated.append(sid)
    print(json.dumps({"migrated": migrated, "skipped": skipped}, indent=2))


if __name__ == "__main__":
    main()
