#!/usr/bin/env python3
"""Normalize legacy source/relevant-path invariant IDs in selected GT packages."""

from __future__ import annotations

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def repair(sample_id: str) -> None:
    path = ROOT / "gt_results" / sample_id / "verified_invariants.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    out = []
    relevant_seen = False
    for item in data.get("nodes", []):
        item = dict(item)
        if item.get("invariant_id") == "N_SOURCE" and item.get("role") != "source":
            item["invariant_id"] = "N_RELEVANT_PATH_REACHED"
        if item.get("invariant_id") == "N_RELEVANT_PATH_REACHED":
            if relevant_seen:
                # Prefer the node tied to a concrete fine-trace step over an
                # older duplicate metadata-only node.
                existing = next(
                    (x for x in out if x.get("invariant_id") == "N_RELEVANT_PATH_REACHED"),
                    None,
                )
                if existing is not None and existing.get("fine_trace_step") is None and item.get("fine_trace_step") is not None:
                    out[out.index(existing)] = item
                continue
            relevant_seen = True
        out.append(item)
    data["nodes"] = out
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    for sid in ("arvo_10955", "arvo_11000"):
        repair(sid)
    print("deduped arvo_10955 and arvo_11000")
