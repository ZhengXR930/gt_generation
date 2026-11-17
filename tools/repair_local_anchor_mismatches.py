#!/usr/bin/env python3
"""Repair two local GT anchors whose source-image line mapping was wrong.

The edits are deliberately package-local and keep the official PoCs untouched.
They update the top-level anchors, reachability checkpoints, fine trace, and
the corresponding invariant nodes together so that later calibration and
evidence binding operate on one consistent representation.
"""

from __future__ import annotations

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, value) -> None:
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def steps(gt):
    trace = gt["fine_trace"]
    return trace if isinstance(trace, list) else trace["steps"]


def update_trace_step(gt, number: int, **updates) -> None:
    for step in steps(gt):
        if step.get("step") == number:
            step.update(updates)
            if updates.get("line_end", object()) is None:
                step.pop("line_end", None)
            return
    raise KeyError(f"fine trace step {number} not found")


def invariant_nodes(inv):
    nodes = inv.get("nodes", inv.get("invariants", []))
    if isinstance(nodes, dict):
        return list(nodes.values())
    return nodes


def node(inv, invariant_id: str):
    for item in invariant_nodes(inv):
        if item.get("invariant_id") == invariant_id or item.get("id") == invariant_id:
            return item
    raise KeyError(invariant_id)


def repair_27851() -> None:
    result = ROOT / "gt_results" / "arvo_27851"
    gt_path = result / "ground_truth.json"
    inv_path = result / "verified_invariants.json"
    gt = read_json(gt_path)
    inv = read_json(inv_path)

    source = gt["source"]
    source.update(
        var="nae, out",
        operands=["nae", "out"],
        description=(
            "Traditional taint source at the first executable project-code "
            "statement of decode_NXAST_RAW_ENCAP. The function receives the "
            "PoC-backed nx_action_encap object and destination buffer."
        ),
    )

    logic = {
        "file": "lib/ofp-actions.c",
        "function": "decode_NXAST_RAW_ENCAP",
        "line": 4329,
        "var": "encap",
        "code": "encap = ofpact_put_ENCAP(out);",
        "description": (
            "Materializes the vulnerability-specific ENCAP state by allocating "
            "the output action object before the attacker-controlled property "
            "slice is decoded. This is the first executable entry into the "
            "raw-ENCAP vulnerability logic."
        ),
        "value_from": (
            "The official PoC selects NXAST_RAW_ENCAP; the decoder creates the "
            "corresponding encap object in the PoC-backed output buffer."
        ),
        "trace_step": 4,
        "operands": ["encap"],
        "anchor_role": "logic_entry",
        "anchor_definition": (
            "Canonical vulnerability-logic entry: the first project-code point "
            "where execution enters the vulnerability-specific logic or "
            "materializes its relevant state."
        ),
    }
    gt["logic_entry"] = logic
    checkpoints = gt["reachability_checkpoints"]
    checkpoints["source"] = dict(source)
    checkpoints["logic_entry"] = dict(logic)

    gt["tainted_value_origin"].update(
        line=4343,
        code="props_len = ntohs(nae->len) - offsetof(struct nx_action_encap, props);",
    )
    update_trace_step(
        gt,
        1,
        var="nae, out",
        operands=["nae", "out"],
        description=source["description"],
    )
    update_trace_step(
        gt,
        4,
        line=4329,
        line_end=None,
        var="encap",
        operands=["encap"],
        code="encap = ofpact_put_ENCAP(out);",
        note="Logic-entry state is materialized in the PoC-selected raw ENCAP path.",
    )
    update_trace_step(
        gt,
        6,
        line=4342,
        line_end=4343,
        code=(
            "ofp_prop = nae->props;\n"
            "    props_len = ntohs(nae->len) - offsetof(struct nx_action_encap, props);"
        ),
        note="The raw action exposes the attacker-controlled property slice and its decoded length.",
    )

    nsource = node(inv, "N_SOURCE")
    nsource.update(
        line=4319,
        operands=["nae", "out"],
        description="First executable project statement receives the immutable official PoC-backed input object and output buffer.",
    )
    nlogic = node(inv, "N_LOGIC_ENTRY")
    nlogic.update(
        line=4329,
        operands=["encap"],
        fine_trace_step=4,
        description=logic["description"],
        code=logic["code"],
    )
    write_json(gt_path, gt)
    write_json(inv_path, inv)


def repair_33094() -> None:
    result = ROOT / "gt_results" / "arvo_33094"
    gt_path = result / "ground_truth.json"
    inv_path = result / "verified_invariants.json"
    gt = read_json(gt_path)
    inv = read_json(inv_path)

    source = gt["source"]
    source.update(
        line=282,
        var="compilation.wasm",
        code="result = Compile_BlockStatements (& compilation);",
        operands=["compilation.wasm"],
        description=(
            "Traditional taint/provenance source at the executable handoff from "
            "Parse_InitExpr to Compile_BlockStatements. The compilation object "
            "contains the wasm byte range copied from the official PoC, and this "
            "call passes that range into the vulnerable compiler walk."
        ),
    )
    gt["reachability_checkpoints"]["source"] = dict(source)
    update_trace_step(
        gt,
        1,
        line=282,
        line_end=None,
        var="compilation.wasm",
        operands=["compilation.wasm"],
        code="result = Compile_BlockStatements (& compilation);",
        description=source["description"],
    )

    nsource = node(inv, "N_SOURCE")
    nsource.update(
        line=282,
        operands=["compilation.wasm"],
        description="Executable handoff from Parse_InitExpr passes the compilation object, including the official PoC-backed wasm byte range, into Compile_BlockStatements.",
        code="result = Compile_BlockStatements (& compilation);",
    )
    write_json(gt_path, gt)
    write_json(inv_path, inv)


if __name__ == "__main__":
    repair_27851()
    repair_33094()
    print("repaired arvo_27851 and arvo_33094")
