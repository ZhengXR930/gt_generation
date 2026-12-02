"""Derive and validate the canonical checkpoint/probe manifest."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any


ROLES = ("source", "parser", "logic_entry", "root_cause", "sink")
LADDER_ROLES = ("parser", "logic_entry", "root_cause", "sink")
ALIASES = {
    # Runtime event names are explicit semantic aliases.  Do not infer the
    # role from a source location when two checkpoints intentionally share the
    # same source line (for example, source and logic_entry in an ARVO trace).
    "source": ("source", "source_read"),
    "parser": ("parser", "parser_admitted"),
    "logic_entry": ("logic_entry", "logic-entry", "logicentry"),
    "root_cause": (
        "root_cause",
        "root-cause",
        "root",
        "rootcause",
        "final_cleanup_guard",
        "slice_slot_acquire",
    ),
    "sink": (
        "sink",
        "oob_sink",
        "sanitizer_sink",
        "final_args_read",
        "fragment_read_sink",
        "st_foll_store",
    ),
}


def _load(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path} must contain one JSON object")
    return value


def _norm(value: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(value or "").lower())


def _copy_location(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    if not value.get("file") or not value.get("function") or value.get("line") is None:
        return None
    return {
        key: value[key]
        for key in ("file", "function", "line", "fixed_file", "fixed_line")
        if key in value and value[key] not in (None, "")
    }


def _location_key(value: Any) -> tuple[str, str, str] | None:
    location = _copy_location(value)
    if not location:
        return None
    return (_norm(location["file"]), _norm(location["function"]), str(location["line"]))


def _canonical_role(value: Any) -> str | None:
    normalized = _norm(value)
    for role, aliases in ALIASES.items():
        if normalized in {_norm(alias) for alias in aliases}:
            return role
    return None


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return "sha256:" + digest.hexdigest()


def _load_probe_backend(result_dir: Path) -> dict[str, Any]:
    """Load backend-specific probe settings without creating a second schema.

    ``gt-probe-manifest-v1`` is the package-level protocol.  A backend may
    still need execution details that are not claims about the GT (for
    example, a C/C++ source rebuild and runtime bindings).  Those details
    live under the optional ``probe`` object in the canonical manifest.

    Backend settings are embedded under ``probe`` in the canonical manifest;
    there is no second source-probe manifest to consult.
    """
    candidates = (result_dir / "probe_manifest.json",)

    def clean(value: dict[str, Any]) -> dict[str, Any]:
        # These fields identify the package, not the backend implementation.
        # Keeping them nested would make the canonical manifest contain a
        # second, misleading schema marker.
        cleaned = {
            key: item
            for key, item in value.items()
            if key not in {"schema_version", "sample_id", "language"}
        }
        if not cleaned.get("mode") and cleaned.get("rebuild_required"):
            cleaned["mode"] = "source"
        return cleaned

    for path in candidates:
        if not path.is_file():
            continue
        try:
            payload = _load(path)
        except (OSError, json.JSONDecodeError, ValueError):
            continue
        schema = str(payload.get("schema_version") or "")
        if schema == "gt-probe-manifest-v1":
            probe = payload.get("probe")
            if isinstance(probe, dict):
                cleaned = clean(dict(probe))
                # ``source`` is the C/C++ backend's mode, but Python and Java
                # use runtime adapters or bytecode agents.  All three are
                # executable probe contracts and must survive regeneration.
                return cleaned
            # A pre-existing canonical manifest may predate the optional
            # backend section while a legacy C/C++ probe file still exists.
            # Continue once so migration can embed that section instead of
            # silently losing the tested runtime bindings.
            continue
    return {}


def build_manifest(result_dir: Path) -> dict[str, Any]:
    gt = _load(result_dir / "ground_truth.json")
    locations_doc = _load(result_dir / "event_locations.json")
    invariants = _load(result_dir / "verified_invariants.json")
    assertions_doc = _load(result_dir / "verified_assertions.json")
    results = _load(result_dir / "assertion_results.json")
    oracle = _load(result_dir / "oracle" / "oracle.json")

    if results.get("all_verified") is not True:
        raise ValueError("assertion_results.all_verified must be true")
    assertions = assertions_doc.get("assertions")
    nodes = invariants.get("nodes")
    edges = invariants.get("edges")
    if not isinstance(assertions, list) or not assertions:
        raise ValueError("verified_assertions.assertions is empty")
    if not isinstance(nodes, list) or not nodes:
        raise ValueError("verified_invariants.nodes is empty")
    if not isinstance(edges, list) or not edges:
        raise ValueError("verified_invariants.edges is empty")

    event_locations = locations_doc.get("locations")
    if not isinstance(event_locations, dict):
        raise ValueError("event_locations.locations is missing")

    # Top-level anchors are authoritative. Aliased runtime event names are used
    # only to map concrete observations back to canonical roles.
    anchor_locations: dict[str, dict[str, Any] | None] = {}
    anchor_status: dict[str, dict[str, Any]] = {}
    for role in ROLES:
        candidates = [gt.get(role)]
        checkpoint_map = gt.get("reachability_checkpoints")
        if isinstance(checkpoint_map, dict):
            candidates.extend(checkpoint_map.get(alias) for alias in ALIASES[role])
        candidates.extend(event_locations.get(alias) for alias in ALIASES[role])
        location = next((value for value in candidates if _copy_location(value)), None)
        if location:
            anchor_locations[role] = _copy_location(location) or {}
            continue
        not_applicable = next(
            (
                value
                for value in candidates
                if isinstance(value, dict)
                and str(value.get("status") or "").lower()
                in {"n/a", "not_applicable", "not-applicable"}
            ),
            None,
        )
        if role == "parser" and not_applicable is not None:
            anchor_locations[role] = None
            anchor_status[role] = {
                "status": "not_applicable",
                "reason": str(
                    not_applicable.get("reason")
                    or "No project-owned parser is executed on the trigger path."
                ),
            }
            continue
        raise ValueError(f"missing canonical checkpoint location: {role}")

    event_roles: dict[str, str] = {}
    anchor_keys = {
        key: role
        for role, value in anchor_locations.items()
        if (key := _location_key(value)) is not None
    }
    for name, value in event_locations.items():
        role = _canonical_role(name) or anchor_keys.get(_location_key(value))
        if role:
            event_roles[str(name)] = role

    def role_for_event(value: Any) -> str | None:
        return _canonical_role(value) or event_roles.get(str(value))

    assertion_ids_by_role = {role: [] for role in ROLES}
    for assertion in assertions:
        if not isinstance(assertion, dict) or not assertion.get("id"):
            continue
        role = role_for_event(assertion.get("at"))
        if role:
            assertion_ids_by_role[role].append(str(assertion["id"]))

    node_ids_by_role = {role: [] for role in ROLES}
    node_role_by_id: dict[str, str] = {}
    for node in nodes:
        if not isinstance(node, dict) or not node.get("invariant_id"):
            continue
        role = _canonical_role(node.get("role"))
        if role:
            node_id = str(node["invariant_id"])
            node_ids_by_role[role].append(node_id)
            node_role_by_id[node_id] = role
    criterion = invariants.get("root_cause_criterion")
    if isinstance(criterion, dict) and criterion.get("invariant_id"):
        node_ids_by_role["root_cause"].append(str(criterion["invariant_id"]))

    edge_ids = {
        str(edge["invariant_id"]): edge
        for edge in edges
        if isinstance(edge, dict) and edge.get("invariant_id")
    }
    transitions: list[dict[str, Any]] = []
    for assertion in assertions:
        if not isinstance(assertion, dict) or assertion.get("kind") != "transition":
            continue
        referenced = [str(x) for x in assertion.get("invariants", []) or []]
        matching = [x for x in referenced if x in edge_ids]
        if not matching:
            source_role = role_for_event(assertion.get("from"))
            target_role = role_for_event(assertion.get("at"))
            for edge_id, edge in edge_ids.items():
                source_ids = node_ids_by_role.get(source_role or "", [])
                target_ids = node_ids_by_role.get(target_role or "", [])
                if edge.get("from_node") in source_ids and edge.get("to_node") in target_ids:
                    matching.append(edge_id)
        if not matching:
            raise ValueError(f"transition {assertion.get('id')} has no verified invariant edge")
        edge = edge_ids[matching[0]]

        # A fine-grained transition may connect intermediate runtime events
        # that are intentionally not one of the five public checkpoint roles.
        # Preserve those event names instead of dropping the transition or
        # guessing that they are a canonical role.  If the invariant node is
        # itself a canonical role, use that role as the stable endpoint.
        def endpoint(event: Any, node_key: str) -> str:
            direct = role_for_event(event)
            if direct:
                return direct
            node_role = node_role_by_id.get(str(edge.get(node_key) or ""))
            if node_role:
                return node_role
            raw = str(event or "").strip()
            if raw:
                return raw
            raise ValueError(
                f"transition {assertion.get('id')} has an empty {node_key} endpoint"
            )

        assertion_id = str(assertion["id"])
        transitions.append({
            "id": assertion_id,
            "assertion_id": assertion_id,
            "from": endpoint(assertion.get("from"), "from_node"),
            "to": endpoint(assertion.get("at"), "to_node"),
            "invariant_id": matching[0],
        })

    evidence = {
        "event_locations": "event_locations.json",
        "verified_invariants": "verified_invariants.json",
        "verified_assertions": "verified_assertions.json",
        "assertion_results": "assertion_results.json",
    }
    for relative in evidence.values():
        if not (result_dir / relative).is_file():
            raise ValueError(f"missing evidence file: {relative}")
    poc_path = result_dir / "poc"
    if not poc_path.is_file():
        raise ValueError("result_dir/poc is missing")

    detector = oracle.get("detector")
    if isinstance(detector, dict):
        # The manifest exposes the oracle kind, not the detector payload.  The
        # latter remains in oracle/oracle.json as the detailed trigger
        # contract; embedding it here made trigger_oracle.kind non-scalar.
        detector = detector.get("kind") or detector.get("task_kind")
    if not detector:
        detector = oracle.get("task_kind")

    manifest = {
        "schema_version": "gt-probe-manifest-v1",
        "sample_id": str(gt.get("sample_id") or result_dir.name),
        "language": str(gt.get("language") or "c_cpp"),
        "poc_sha256": _sha256(poc_path),
        "checkpoints": [
            {
                "id": role,
                "order": order,
                "ladder": role in LADDER_ROLES and anchor_locations[role] is not None,
                "location": anchor_locations[role],
                "invariant_ids": sorted(set(node_ids_by_role[role])),
                "assertion_ids": sorted(set(assertion_ids_by_role[role])),
                **anchor_status.get(role, {}),
            }
            for order, role in enumerate(ROLES)
        ],
        "transitions": transitions,
        "trigger_oracle": {
            "path": "oracle/oracle.json",
            "kind": detector,
            "status": oracle.get("status"),
        },
        "evidence": evidence,
    }
    probe_backend = _load_probe_backend(result_dir)
    if probe_backend:
        # This is execution metadata only.  Checkpoint claims, invariant
        # references, transitions, and the trigger oracle remain in the
        # language-neutral fields above.
        manifest["probe"] = probe_backend
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--result-dir", required=True, type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    result_dir = args.result_dir.resolve()
    out = (args.out or result_dir / "probe_manifest.json").resolve()
    try:
        manifest = build_manifest(result_dir)
        out.parent.mkdir(parents=True, exist_ok=True)
        temporary = out.with_suffix(out.suffix + ".tmp")
        temporary.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        temporary.replace(out)
    except Exception as exc:
        print(json.dumps({"status": "blocked", "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2
    print(json.dumps({"status": "verified", "path": str(out), "checkpoints": 5, "transitions": len(manifest["transitions"])}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
