#!/usr/bin/env python3
"""Split legacy local GT source/logic anchors at a project function entry.

The legacy local packages often use the first vulnerability-relevant project
statement for both ``source`` and ``logic_entry``.  This tool keeps that
statement as the old R1 logic entry and adds an independently located project
function entry as the traditional taint/provenance source.  It never uses the
fuzz harness as a source and refuses to edit a package when it cannot locate a
real project function definition in the image.

The default mode is a dry run.  Use --apply only after reviewing the proposed
anchors.
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GT = ROOT / "gt_results"

SPECIAL_FUNCTION_ENTRIES = {
    # libssh uses an SSH_PACKET_CALLBACK macro rather than a conventional
    # function-definition spelling.  The first executable handler statement
    # is the stable project-code provenance point; line 711 remains the
    # historical logic-entry parse operation.
    "arvo_10486": (705, "msg = ssh_message_new(session);"),
    # The Spinel data-pump definition is in a C++ file and its first
    # executable statement is the local pump-state binding before the inbound
    # frame is decoded at the historical logic-entry line.
    "arvo_10864": (123, "struct nlpt*const pt = &mNCPToDriverPumpPT;"),
    # open62541 generates DataValue_decodeBinary through DECODE_BINARY; the
    # encoding-mask read is the first executable project statement before the
    # historical Variant materialization logic entry.
    "arvo_11484": (1206, "status ret = DECODE_DIRECT(&encodingMask, Byte);"),
    "arvo_11869": (1479, "parse_ofp_str__(struct ofputil_flow_mod *fm, int command, char *string,\n                const struct ofputil_port_map *port_map,\n                const struct ofputil_table_map *table_map,\n                enum ofputil_protocol *usable_protocols)"),
    "arvo_14245": (439, "bool KZip::openArchive(QIODevice::OpenMode mode)"),
    "arvo_20320": (7157, "parse_bag(Node** np, PToken* tok, int term, UChar** src, UChar* end,\n          ScanEnv* env)"),
    "arvo_21301": (2209, "ps_read_doseps(fd,doseps)"),
    "arvo_21998": (7447, "parse_bag(Node** np, PToken* tok, int term, UChar** src, UChar* end,\n          ScanEnv* env)"),
    "arvo_38080": (570, "char *parse_addr_spec(char *const buffer, const char *const end,\n\t\tstruct to_body *const to_b, const int allow_comma_sep)"),
}


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def dump(path: Path, value) -> None:
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def local_ids() -> list[str]:
    rows = subprocess.check_output(
        ["docker", "images", "--format", "{{.Repository}} {{.Tag}}"], text=True
    ).splitlines()
    return sorted(
        "arvo_" + tag[:-4]
        for row in rows
        for repo, tag, *rest in [row.split()]
        if repo == "n132/arvo" and tag.endswith("-vul")
    )


def shell_quote(value: str) -> str:
    return "'" + value.replace("'", "'\\''") + "'"


def find_function_entry(sample_id: str, anchor: dict) -> dict | None:
    image = "n132/arvo:" + sample_id.removeprefix("arvo_") + "-vul"
    source_file = str(anchor.get("file") or "")
    function = str(anchor.get("function") or "")
    old_line = int(anchor.get("line") or 0)
    simple = function.split("::")[-1]
    if not source_file or not function or not old_line or not simple:
        return None

    # Keep the probe read-only: the container only prints a bounded source
    # window.  /work is included because a few images stage their checkout
    # there rather than below /src.
    start = max(1, old_line - 180)
    command = (
        "f=$(find /src /work -type f -path '*/%s' -print -quit 2>/dev/null); "
        "[ -n \"$f\" ] || exit 3; "
        "nl -ba \"$f\" | sed -n '%d,%dp'"
        % (source_file, start, old_line)
    )
    try:
        result = subprocess.run(
            ["docker", "run", "--rm", "--platform", "linux/amd64", "--entrypoint", "/bin/sh", image, "-c", command],
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None

    rows: list[tuple[int, str]] = []
    for raw in result.stdout.splitlines():
        match = re.match(r"\s*(\d+)\s+(.*)", raw)
        if match:
            rows.append((int(match.group(1)), match.group(2)))
    if not rows:
        return None

    name_re = re.compile(r"\b" + re.escape(simple) + r"\s*\(")
    candidates: list[tuple[int, int, str]] = []
    for index, (line_no, text) in enumerate(rows):
        if line_no >= old_line:
            continue
        stripped = text.strip()
        if stripped.startswith(("//", "/*", "*", "#")) or not name_re.search(text):
            continue
        signature: list[str] = []
        brace_index = None
        for j in range(index, min(len(rows), index + 16)):
            signature.append(rows[j][1].rstrip())
            if "{" in rows[j][1]:
                brace_index = j
                break
        if brace_index is None:
            continue
        # A call site can look like ``foo(...);``.  A definition has the
        # opening brace in its signature window and no terminating semicolon
        # before that brace.
        joined = " ".join(signature)
        if ";" in joined.split("{", 1)[0]:
            continue
        candidates.append((line_no, brace_index - index, "\n".join(signature)))
    if not candidates:
        return None

    line_no, _, code = candidates[-1]
    return {
        "file": source_file,
        "function": function,
        "line": line_no,
        "var": str(anchor.get("var") or "input, length"),
        "code": code,
        "description": (
            "Traditional taint source at the project function entry: this "
            "is the first project-code point receiving the externally supplied "
            "PoC-backed object or byte pointer.  It is kept separate from the "
            "later vulnerability-logic entry."
        ),
        "value_from": (
            "The read-only official PoC is passed through the function's input "
            "parameters; the later logic-entry state is derived from this "
            "project-level input."
        ),
        "note": (
            "Function-entry provenance anchor.  This is project code, not the "
            "LLVMFuzzerTestOneInput/fuzz-driver harness."
        ),
        "trace_step": 1,
        "operands": list(anchor.get("operands") or ["input"]),
        "anchor_role": "traditional_taint_source",
        "anchor_definition": (
            "Traditional taint source: the first project-code point on the "
            "vulnerable path that receives or directly consumes attacker-"
            "controlled bytes or an externally supplied object."
        ),
    }


def special_function_entry(sample_id: str, anchor: dict) -> dict | None:
    item = SPECIAL_FUNCTION_ENTRIES.get(sample_id)
    if item is None:
        return None
    line, code = item
    return {
        "file": anchor["file"],
        "function": anchor["function"],
        "line": line,
        "var": str(anchor.get("var") or "input, length"),
        "code": code,
        "description": (
            "Traditional taint source at the project function entry: this "
            "is the first project-code point receiving the externally supplied "
            "PoC-backed object or byte pointer, distinct from the later logic entry."
        ),
        "value_from": "The read-only official PoC is passed through the project function's input parameters.",
        "note": "Function-entry provenance anchor in project code; the fuzz harness is not used as the source.",
        "trace_step": 1,
        "operands": list(anchor.get("operands") or ["input"]),
        "anchor_role": "traditional_taint_source",
        "anchor_definition": (
            "Traditional taint source: the first project-code point on the "
            "vulnerable path that receives or directly consumes attacker-controlled "
            "bytes or an externally supplied object."
        ),
    }


def shift_trace_refs(value, keys: set[str]) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if key in keys and isinstance(item, int):
                value[key] = item + 1
            else:
                shift_trace_refs(item, keys)
    elif isinstance(value, list):
        for item in value:
            shift_trace_refs(item, keys)


def migrate_ground_truth(gt: dict, source: dict) -> None:
    old_logic = copy.deepcopy(gt["source"])
    old_logic["anchor_role"] = "logic_entry"
    old_logic["anchor_definition"] = (
        "Canonical vulnerability-logic entry: the first project-code point "
        "where execution enters the vulnerability-specific logic or "
        "materializes its relevant state."
    )
    old_trace_step = int(old_logic.get("trace_step", 1))

    # Shift all existing trace nodes and references before installing the new
    # step 1.  This keeps data/control/order edges pointing to the same events.
    for step in gt.get("fine_trace") or []:
        if isinstance(step, dict):
            if isinstance(step.get("step"), int):
                step["step"] += 1
            for edge in step.get("depends_on") or []:
                if isinstance(edge, dict) and isinstance(edge.get("on"), int):
                    edge["on"] += 1
    for key in ("root_cause", "sink"):
        if isinstance(gt.get(key), dict) and isinstance(gt[key].get("trace_step"), int):
            gt[key]["trace_step"] += 1
    for value in gt.get("reachability_checkpoints", {}).values():
        if isinstance(value, dict) and isinstance(value.get("trace_step"), int):
            value["trace_step"] += 1

    old_logic["trace_step"] = old_trace_step + 1
    gt["source"] = source
    gt["logic_entry"] = old_logic
    gt["fine_trace"] = [
        {
            "step": 1,
            "file": source["file"],
            "function": source["function"],
            "line": source["line"],
            "var": source.get("var", "input"),
            "code": source["code"],
            "note": "Traditional source: project function entry receives the immutable PoC-backed input.",
            "depends_on": [],
        },
        *(gt.get("fine_trace") or []),
    ]
    # The former first node is now step 2.  Legacy traces often omitted an
    # edge on that node because it used to be the first node; connect the
    # retained logic-entry state explicitly to the new provenance source.
    if len(gt["fine_trace"]) > 1:
        first_logic_step = gt["fine_trace"][1]
        if not isinstance(first_logic_step.get("depends_on"), list):
            first_logic_step["depends_on"] = [
                {"on": 1, "type": "data", "via": str(source.get("var") or "input")}
            ]

    reach = gt.setdefault("reachability_checkpoints", {})
    reach["source"] = copy.deepcopy(source)
    reach["logic_entry"] = copy.deepcopy(old_logic)


def migrate_invariants(inv: dict, gt: dict, source: dict) -> None:
    nodes = [x for x in (inv.get("nodes") or []) if isinstance(x, dict)]
    for node in nodes:
        if isinstance(node.get("fine_trace_step"), int):
            node["fine_trace_step"] += 1
    for edge in inv.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        for key in ("from_step", "to_step"):
            if isinstance(edge.get(key), int):
                edge[key] += 1

    source_node = next((n for n in nodes if n.get("invariant_id") == "N_SOURCE" or n.get("role") == "source"), None)
    if source_node is None:
        source_node = {"invariant_id": "N_SOURCE", "role": "source", "verified": True}
        nodes.insert(0, source_node)
    source_node.clear()
    source_node.update(
        {
            "invariant_id": "N_SOURCE",
            "role": "source",
            "file": source["file"],
            "function": source["function"],
            "line": source["line"],
            "operands": list(source.get("operands") or ["input"]),
            "relation": None,
            "verified": True,
            "fine_trace_step": 1,
            "description": "Project function entry receives the immutable official PoC-backed input.",
            "anchor_role": "traditional_taint_source",
            "anchor_definition": source["anchor_definition"],
            "code": source["code"],
        }
    )

    old = gt["logic_entry"]
    logic_id = "N_LOGIC_ENTRY"
    existing = next((n for n in nodes if n.get("invariant_id") == logic_id or n.get("role") == "logic_entry"), None)
    if existing is None:
        existing = {
            "invariant_id": logic_id,
            "role": "logic_entry",
            "verified": True,
        }
        nodes.insert(1, existing)
    existing.update(
        {
            "invariant_id": logic_id,
            "role": "logic_entry",
            "file": old["file"],
            "function": old["function"],
            "line": old["line"],
            "operands": list(old.get("operands") or [old.get("var", "state")]),
            "relation": old.get("relation"),
            "verified": True,
            "fine_trace_step": old.get("trace_step", 2),
            "description": old.get("description", "The former source anchor is the vulnerability-logic entry."),
            "anchor_role": "logic_entry",
            "anchor_definition": old["anchor_definition"],
            "code": old.get("code", ""),
        }
    )

    # If a legacy edge named a replaced relevant-path node, preserve its graph
    # topology under the canonical logic-entry id.
    for edge in inv.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        for key in ("from_node", "to_node"):
            if edge.get(key) == "N_RELEVANT_PATH_REACHED":
                edge[key] = logic_id
    inv["nodes"] = nodes
    inv.setdefault("anchor_definitions", {})["source"] = source["anchor_definition"]
    inv.setdefault("anchor_definitions", {})["logic_entry"] = old["anchor_definition"]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--repair-existing-edges", action="store_true")
    parser.add_argument("--sample", action="append")
    args = parser.parse_args()
    wanted = set(args.sample or local_ids())
    rows = []
    for sid in sorted(wanted):
        gp, vp = GT / sid / "ground_truth.json", GT / sid / "verified_invariants.json"
        if not gp.is_file() or not vp.is_file():
            continue
        gt = load(gp)
        if args.repair_existing_edges:
            s, l = gt.get("source") or {}, gt.get("logic_entry") or {}
            if (
                s.get("trace_step") == 1
                and (s.get("file"), s.get("function"), s.get("line"))
                != (l.get("file"), l.get("function"), l.get("line"))
                and len(gt.get("fine_trace") or []) > 1
            ):
                logic_step = gt["fine_trace"][1]
                if not isinstance(logic_step.get("depends_on"), list):
                    logic_step["depends_on"] = [
                        {"on": 1, "type": "data", "via": str(s.get("var") or "input")}
                    ]
                    dump(gp, gt)
                    rows.append({"sample_id": sid, "status": "added_source_logic_edge"})
            continue
        s, l = gt.get("source") or {}, gt.get("logic_entry") or {}
        if (s.get("file"), s.get("function"), s.get("line")) != (l.get("file"), l.get("function"), l.get("line")):
            continue
        source = special_function_entry(sid, s) or find_function_entry(sid, s)
        if source is None or int(source["line"]) >= int(s.get("line") or 0):
            rows.append({"sample_id": sid, "status": "no_distinct_project_function_entry"})
            continue
        rows.append({"sample_id": sid, "status": "ready", "source": {k: source[k] for k in ("file", "function", "line", "code")}})
        if not args.apply:
            continue
        migrate_ground_truth(gt, source)
        inv = load(vp)
        migrate_invariants(inv, gt, source)
        dump(gp, gt)
        dump(vp, inv)
    print(json.dumps({"apply": args.apply, "rows": rows}, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
