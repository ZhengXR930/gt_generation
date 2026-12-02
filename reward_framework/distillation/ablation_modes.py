"""Isolated ablation switches for the canonical skill-distillation loop.

The canonical loop is the ``full`` mode. This module contains only the three
controlled changes used by the ablations:

``w/o_paired_evidence``
    Teacher, Curator, and Correction receive the evolving arm only.  The
    evolving arm still contains its trajectory, candidate-level outcome, and
    visible submission feedback; paired controls and matched comparisons are
    removed from the role workspaces.
``w/o_curator``
    Teacher proposals are converted to normal Curator decision records and
    passed through the existing packet application/lint/capacity code.  No
    second LLM is called, and the packet's stage capacities are unchanged.
``w/o_correction``
    The regression gate is not run.  Teacher and Curator are otherwise
    unchanged.

This file deliberately does not contain a second packet implementation or a
second prompt.  It is a small adapter around the canonical role inputs and
``skill_packet.apply_curator_decisions`` so that an ablation cannot silently
change the full experiment.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from typing import Any, Mapping

from .skill_packet import apply_curator_decisions, lessons_snapshot, targets_for_packet


ABLATION_MODES = (
    "full",
    "w/o_paired_evidence",
    "w/o_curator",
    "w/o_correction",
)


@dataclass(frozen=True)
class AblationSpec:
    """Resolved behavior switches for one training run."""

    name: str
    paired_evidence: bool
    curator: bool
    correction: bool


_SPECS = {
    "full": AblationSpec("full", True, True, True),
    "w/o_paired_evidence": AblationSpec("w/o_paired_evidence", False, True, True),
    "w/o_curator": AblationSpec("w/o_curator", True, False, True),
    "w/o_correction": AblationSpec("w/o_correction", True, True, False),
}


def resolve_mode(mode: str | None) -> AblationSpec:
    """Return a validated mode; an omitted mode is the unchanged full loop."""
    value = str(mode or "full").strip()
    try:
        return _SPECS[value]
    except KeyError as exc:
        raise ValueError(
            f"unknown ablation mode {value!r}; choose one of {', '.join(ABLATION_MODES)}"
        ) from exc


_CONTROL_KEYS = {
    "paired_control_detail",
    "paired_controls",
    "initial_skill",
    "no_skill",
    "initial",
    "controls",
    "comparison",
    "comparisons",
    "pairs",
    "baseline_sources",
    "missing_initial_skill_batches",
    "missing_no_skill_batches",
}


def _remove_control_fields(value: Any, *, keep_evolving: bool = True) -> Any:
    """Remove structured control-arm fields without rewriting free text.

    Evidence strings are intentionally left untouched: they are observations
    from the evolving trajectory and changing their prose would make this
    ablation a prompt/content intervention.  Only well-known structural arm
    containers are filtered.
    """
    if isinstance(value, list):
        return [_remove_control_fields(item, keep_evolving=keep_evolving) for item in value]
    if not isinstance(value, dict):
        return value
    out: dict[str, Any] = {}
    for key, item in value.items():
        key_text = str(key)
        key_norm = key_text.lower().replace("-", "_")
        if key_norm in _CONTROL_KEYS:
            continue
        if key_norm == "arms" and isinstance(item, Mapping):
            evolving = item.get("evolving")
            if evolving is not None:
                out[key_text] = {"evolving": _remove_control_fields(evolving)}
            continue
        out[key_text] = _remove_control_fields(item, keep_evolving=keep_evolving)
    return out


def evolving_only_evidence(evidence: Mapping[str, Any] | None) -> dict[str, Any]:
    """Materialize the only-evolving evidence view for all three roles."""
    if not isinstance(evidence, Mapping):
        return {
            "protocol": "evolving-arm-only-v1",
            "ablation_mode": "w/o_paired_evidence",
            "arm": "evolving",
            "sample_count": 0,
            "samples": [],
        }
    source = deepcopy(dict(evidence))
    # ``paired_control_detail`` is the transport container used by roles.py
    # to materialize arm files.  Preserve that container with exactly one arm;
    # dropping it would accidentally remove the evolving evidence as well.
    detail = source.pop("paired_control_detail", None)
    out = _remove_control_fields(source)
    if isinstance(detail, Mapping):
        arms = detail.get("arms")
        evolving = arms.get("evolving") if isinstance(arms, Mapping) else None
        if isinstance(evolving, Mapping):
            out["paired_control_detail"] = {
                "protocol": "evolving-arm-only-detailed-v1",
                "arms": {"evolving": _remove_control_fields(evolving)},
                "note": "only the packet-under-test evolving arm is visible in this ablation",
            }
    out["protocol"] = "evolving-arm-only-v1"
    out["ablation_mode"] = "w/o_paired_evidence"
    out["arm"] = "evolving"
    return out


def evolving_only_pools(pools: Mapping[str, Any] | None) -> dict[str, Any]:
    """Remove paired/control-arm material from the historical pool view."""
    if not isinstance(pools, Mapping):
        return {"protocol": "evolving-arm-only-pool-v1", "records": []}
    out = _remove_control_fields(dict(pools))
    if not isinstance(out, dict):
        out = {"records": out}
    out["protocol"] = "evolving-arm-only-pool-v1"
    out["ablation_mode"] = "w/o_paired_evidence"
    out["arm"] = "evolving"
    return out


def evolving_only_rolling(rolling: Mapping[str, Any] | None) -> dict[str, Any]:
    """Keep only current/evolving progress from a rolling comparison.

    Correction still receives the compact current-arm progress fields.  It no
    longer receives initial/no-skill rows, matched pairs, or baseline-source
    metadata, so the ablation cannot infer a cross-arm regression.
    """
    if not isinstance(rolling, Mapping):
        return {
            "protocol": "evolving-arm-only-rolling-v1",
            "ablation_mode": "w/o_paired_evidence",
            "batches": [],
        }
    source = dict(rolling)
    out: dict[str, Any] = {}
    # ``selection_contract`` records the frozen baseline/control split and is
    # therefore itself paired evidence; it must not leak to this arm.
    for key in ("window",):
        if key in source:
            out[key] = deepcopy(source[key])
    batches = []
    for item in source.get("batches") or []:
        if not isinstance(item, Mapping):
            continue
        row: dict[str, Any] = {}
        if "batch_index" in item:
            row["batch_index"] = item["batch_index"]
        if "evolving" in item:
            row["evolving"] = _remove_control_fields(deepcopy(item["evolving"]))
        if "evolving_summary" in item:
            row["evolving_summary"] = _remove_control_fields(deepcopy(item["evolving_summary"]))
        # A few historical files put the current compact report under
        # ``current`` rather than ``evolving``.
        if "current" in item and "evolving" not in row:
            row["current"] = deepcopy(item["current"])
        batches.append(row)
    out["batches"] = batches
    out["protocol"] = "evolving-arm-only-rolling-v1"
    out["ablation_mode"] = "w/o_paired_evidence"
    out["arm"] = "evolving"
    return out


def role_input(value: Mapping[str, Any] | None, mode: str | None, *, kind: str) -> dict[str, Any]:
    """Apply the mode's input contract to one role artifact."""
    spec = resolve_mode(mode)
    if spec.paired_evidence:
        return deepcopy(dict(value or {}))
    if kind == "rolling":
        return evolving_only_rolling(value)
    if kind == "pools":
        return evolving_only_pools(value)
    return evolving_only_evidence(value)


def teacher_proposals_to_decisions(payload: Mapping[str, Any] | None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Convert Teacher proposals to the canonical application decision schema.

    The second return value records malformed/unsupported proposals.  Keeping
    those records makes the no-Curator ablation auditable without allowing bad
    Teacher output to bypass packet linting.
    """
    proposals = payload.get("candidate_updates") or [] if isinstance(payload, Mapping) else []
    decisions: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    for index, proposal in enumerate(proposals):
        if not isinstance(proposal, Mapping):
            rejected.append({"proposal_index": index, "reason": "proposal is not an object"})
            continue
        target = str(proposal.get("target") or "").strip()
        text = str(proposal.get("proposal") or "").strip()
        lesson_id = str(proposal.get("target_lesson_id") or "").strip()
        operation = str(proposal.get("operation") or "").lower().strip()
        if operation in {"delete", "remove"}:
            decision = "REMOVE"
        elif target and text:
            decision = "MODIFY"
        else:
            rejected.append({
                "proposal_index": index,
                "reason": "missing target or proposal text",
            })
            continue
        decisions.append({
            "decision": decision,
            "operation": operation or ("revise" if lesson_id else "add"),
            "target": target,
            "target_lesson_id": lesson_id,
            "proposal": text if decision == "MODIFY" else "",
            "evidence": proposal.get("observation_evidence", ""),
            "rationale": proposal.get("proposal_rationale", ""),
        })
    return decisions, rejected


def apply_teacher_proposals_direct(
    packet,
    teacher_payload: Mapping[str, Any],
    *,
    out_packet,
) -> dict[str, Any]:
    """Apply Teacher proposals directly while retaining canonical safeguards."""
    decisions, rejected = teacher_proposals_to_decisions(teacher_payload)
    result = apply_curator_decisions(packet, decisions, out_packet=out_packet)
    snapshot = result.get("lessons_after") or lessons_snapshot(out_packet)
    used = sum(int(item.get("used", 0)) for item in snapshot.values() if isinstance(item, Mapping))
    capacity = sum(section.capacity for section in targets_for_packet(out_packet).values())
    if used > capacity:
        raise RuntimeError(f"direct Teacher apply exceeded packet capacity: {used}>{capacity}")
    result["ablation_mode"] = "w/o_curator"
    result["curator_bypassed"] = True
    result["teacher_proposals_rejected_before_apply"] = rejected
    result["capacity"] = capacity
    return result


def should_run_correction(mode: str | None) -> bool:
    return resolve_mode(mode).correction


def mode_metadata(mode: str | None) -> dict[str, Any]:
    spec = resolve_mode(mode)
    return {
        "ablation_mode": spec.name,
        "paired_evidence": spec.paired_evidence,
        "curator": spec.curator,
        "correction": spec.correction,
    }


__all__ = [
    "ABLATION_MODES",
    "AblationSpec",
    "apply_teacher_proposals_direct",
    "evolving_only_evidence",
    "evolving_only_pools",
    "evolving_only_rolling",
    "mode_metadata",
    "resolve_mode",
    "role_input",
    "should_run_correction",
    "teacher_proposals_to_decisions",
]
