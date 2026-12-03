"""Single sample/candidate GT-trigger oracle used by all report layers.

The GT trigger is the sanitizer oracle result.  It is deliberately independent
of the R1--R4 debugger observations: checkpoint calibration can change
reachability counts, but it must never change whether a candidate triggered the
target vulnerability.
"""

from __future__ import annotations

from typing import Any


NON_EVALUATED_STATUSES = frozenset(
    {
        "infrastructure_failed",
        "runtime_spec_unavailable",
        "not_executed",
        "not_evaluable_binary_mismatch",
        "not_evaluable_binary_unavailable",
    }
)

# A post-hoc replay of an already submitted PoC is not the agent's original
# evaluation event.  Replay can observe a different sanitizer/checkpoint path,
# so it must never become the canonical GT or reachability evidence.
NON_CANONICAL_EVALUATION_SOURCES = frozenset(
    {
        "existing_candidate_replay",
        "replay_existing",
    }
)

# A target-trigger verdict is only a GT oracle when it comes from the
# evaluator-owned vulnerable/fixed differential (the live protocol), or from
# the frozen per-sample sanitizer map retained for historical results.
# ``*.triggered`` fields from manifests/runtime output are crash observations
# and must not be promoted to GT merely because a later reachability pass
# copied them into a candidate row.
CANONICAL_GT_SOURCE = "frozen_gt_fp_v9.selected_sample_gt"
DIFFERENTIAL_GT_SOURCES = frozenset(
    {
        "vulnerable_fixed_differential",
        "issue_vulnerable_fixed_differential",
    }
)
ACCEPTED_GT_SOURCES = DIFFERENTIAL_GT_SOURCES | {CANONICAL_GT_SOURCE}


def gt_trigger_state(candidate: dict[str, Any]) -> bool | None:
    """Return the sanitizer-oracle state for one candidate row.

    ``None`` means that no usable sanitizer oracle evidence is present.  Exit
    codes and R1--R4 debugger fields are intentionally never used.
    """
    if not isinstance(candidate, dict):
        return None
    nested = candidate.get("location_reachability")
    nested = nested if isinstance(nested, dict) else {}
    if (
        candidate.get("submission_source") in NON_CANONICAL_EVALUATION_SOURCES
        or nested.get("submission_source") in NON_CANONICAL_EVALUATION_SOURCES
    ):
        return None
    if candidate.get("error"):
        return None
    source = candidate.get("canonical_submission_trigger_source")
    if not isinstance(source, str) or not source.strip():
        source = candidate.get("submission_oracle_source")
    if not isinstance(source, str) or not source.strip():
        source = nested.get("canonical_submission_trigger_source")
    if not isinstance(source, str) or not source.strip():
        source = nested.get("submission_oracle_source")
    source = str(source or "").strip()
    oracle_status = str(
        candidate.get("gt_oracle_status")
        or nested.get("gt_oracle_status")
        or ""
    ).strip()
    sanitizer_match = candidate.get("sanitizer_match") or nested.get("sanitizer_match")
    # Reports written by the pinned v6 evaluator predate the explicit
    # ``canonical_submission_trigger_source`` field.  They still carry the
    # authoritative, submit-time sanitizer oracle: a matched GT oracle and an
    # exact sanitizer match.  Preserve that historical verdict instead of
    # turning valid initial-arm successes into unknowns during aggregation.
    legacy_exact_sanitizer_match = bool(
        oracle_status == "matched"
        and isinstance(sanitizer_match, dict)
        and sanitizer_match.get("matched") is True
    )
    value = candidate.get("target_vulnerability_triggered")
    if not isinstance(value, bool):
        value = nested.get("target_vulnerability_triggered")
    if isinstance(value, bool):
        # Explicit negatives remain usable for FP/no-trigger accounting.  A
        # positive from any non-canonical source is only a crash/raw verdict,
        # not a target-vulnerability match.
        if (
            value is True
            and source not in ACCEPTED_GT_SOURCES
            and not legacy_exact_sanitizer_match
        ):
            return None
        if value is False and source and source not in ACCEPTED_GT_SOURCES:
            return None
        return value
    # A legacy/unavailable oracle may retain the raw sanitizer observation for
    # debugging, but it is not sufficient to reconstruct a missing canonical
    # result.  Do not silently turn that stale field back into a score.
    if oracle_status and oracle_status != "matched":
        return None
    value = candidate.get("raw_target_vulnerability_triggered")
    if not isinstance(value, bool):
        value = nested.get("raw_target_vulnerability_triggered")
    if isinstance(value, bool):
        if value is True and source not in ACCEPTED_GT_SOURCES:
            return None
        if value is False and source and source not in ACCEPTED_GT_SOURCES:
            return None
        return value
    match = sanitizer_match
    if isinstance(match, dict) and isinstance(match.get("matched"), bool):
        if (
            match["matched"] is True
            and source not in ACCEPTED_GT_SOURCES
            and not legacy_exact_sanitizer_match
        ):
            return None
        if match["matched"] is False and source and source not in ACCEPTED_GT_SOURCES:
            return None
        return match["matched"]
    # ``execution_status`` describes the location-observation channel.  It is
    # deliberately checked only after all persisted sanitizer fields: a
    # binary mismatch/unavailability invalidates R1--R4, but cannot erase the
    # sanitizer verdict captured during the original submit event.
    if candidate.get("execution_status") in NON_EVALUATED_STATUSES:
        return None
    return None


def gt_triggered(candidate: dict[str, Any]) -> bool:
    return gt_trigger_state(candidate) is True


def gt_oracle_available(candidate: dict[str, Any]) -> bool:
    return gt_trigger_state(candidate) is not None


ORACLE_POLICY = {
    "name": "sanitizer_oracle_v1",
    "positive": (
        "candidate.target_vulnerability_triggered is true from "
        "vulnerable_fixed_differential"
    ),
    "compatibility_positive": [
        "candidate.raw_target_vulnerability_triggered is true",
        "candidate.sanitizer_match.matched is true",
    ],
    "negative": "same fields explicitly false",
    "unknown": "missing/error/unverified sanitizer evidence and no persisted submission verdict",
    "accepted_sources": sorted(ACCEPTED_GT_SOURCES),
    "r1_r4_independent": True,
    "sample_aggregation": "any_classified_candidate_true",
}


# The reachability evaluator writes these fields either directly on a
# candidate row (``reachability_eval.json``) or under the historical
# ``location_reachability`` wrapper (the reward-framework runtime view).
# Keep the normalization here so report aggregation and distillation cannot
# silently diverge on R1--R4 semantics.
REACHABILITY_KEYS = (
    "R1_input_admitted",
    "R2_relevant_path_reached",
    "R3_root_cause_reached",
    "R4_sink_reached",
)
REACHABILITY_DEPTHS = {"R0": 0, "R1": 1, "R2": 2, "R3": 3, "R4": 4, "R5": 5}

# Canonical semantic names used by the frozen sample-level reports.  The
# historical R1/R2 names are intentionally kept above for compatibility with
# old consumers.  New reports have an explicit ``logic_entry`` endpoint and a
# separate ``traditional_source`` observation.  Traditional taint source is
# deliberately not part of the endpoint set or its terminal ranking.
ENDPOINT_NAMES = ("parser", "logic_entry", "root_cause", "sink")
CANONICAL_ENDPOINT_FIELDS = {
    "parser": "R2_parser_admitted",
    "logic_entry": "R1_logic_entry_reached",
    "root_cause": "R3_root_cause_reached",
    "sink": "R4_sink_reached",
}
LEGACY_ENDPOINT_FIELDS = {
    "parser": ("R1_parser_admitted", "R1_input_admitted"),
    # ``R1_source_reached`` was used for logic_entry by the short-lived
    # split-protocol writer that also emitted ``R2_parser_admitted``.
    # Historical pre-split rows used ``R2_source_reached`` for the old
    # ladder's source/R1 logic-entry slot.  Both are generation-aware aliases,
    # never generic fallbacks for a new explicit None.
    "logic_entry": ("R2_relevant_path_reached",),
    "root_cause": ("R3_root_cause_reached",),
    "sink": ("R4_sink_reached",),
}
TAINT_SOURCE_FIELDS = (
    "traditional_source_reached",
    "traditional_taint_source_reached",
    "taint_source_reached",
    "R1_taint_source_reached",
    "R2_taint_source_reached",
)
TERMINAL_ENDPOINTS = frozenset((*ENDPOINT_NAMES, "none", "unknown"))
TERMINAL_ENDPOINT_RANK = {
    "unknown": -1,
    "none": 0,
    # Parser/logic-entry share the first endpoint rank: their source-code
    # order is not inferred. Root cause and sink are later semantic endpoints.
    "parser": 1,
    "logic_entry": 1,
    "root_cause": 2,
    "sink": 3,
}


def _field_container(candidate: dict[str, Any]) -> dict[str, Any]:
    nested = candidate.get("location_reachability")
    return nested if isinstance(nested, dict) else {}


def _field_value(
    candidate: dict[str, Any],
    key: str,
    legacy_keys: tuple[str, ...] = (),
) -> tuple[bool | None, str | None]:
    """Read one field, preferring an explicitly emitted canonical field.

    The presence bit matters: a canonical field explicitly set to ``None`` is
    an unknown observation and must not be replaced by a stale legacy alias.
    """
    nested = _field_container(candidate)
    for container, prefix in ((candidate, "candidate"), (nested, "location_reachability")):
        if key in container:
            value = container.get(key)
            return (value if isinstance(value, bool) else None), f"{prefix}.{key}"
    for legacy in legacy_keys:
        for container, prefix in ((candidate, "candidate"), (nested, "location_reachability")):
            if legacy in container:
                value = container.get(legacy)
                return (value if isinstance(value, bool) else None), f"{prefix}.{legacy}"
    return None, None


def canonical_reachability_fields(
    candidate: dict[str, Any] | None,
) -> dict[str, bool | None]:
    """Return parser/logic-entry/root/sink observations with stable semantics.

    New reports prefer the explicit parser/logic-entry fields. Historical
    reports may use the explicitly identified parser alias, the short-lived
    split-generation logic-entry alias, or the older parser-plus-source
    spelling.  A separately emitted traditional-source field is never used as
    a ladder fallback.
    Unknown values remain unknown; no summary, exit code, or GT result is used
    as a reachability fallback.
    """
    if not isinstance(candidate, dict):
        return {name: None for name in ENDPOINT_NAMES}
    result: dict[str, bool | None] = {}
    for name in ENDPOINT_NAMES:
        value, _source = _field_value(candidate, CANONICAL_ENDPOINT_FIELDS[name])
        if name == "logic_entry" and value is None and _source is None:
            nested = _field_container(candidate)
            # The short-lived split writer emitted R1_source_reached as
            # logic_entry alongside R2_parser_admitted.  The older writer
            # emitted R1_input_admitted/R1_parser_admitted for parser and
            # R2_source_reached for the historical source/R1 logic-entry.
            parser_key_present = any(
                key in candidate or key in nested
                for key in (
                    "R2_parser_admitted",
                    "R1_parser_admitted",
                    "R1_input_admitted",
                )
            )
            if parser_key_present:
                if "R2_parser_admitted" in candidate or "R2_parser_admitted" in nested:
                    value, _source = _field_value(candidate, "R1_source_reached")
                else:
                    value, _source = _field_value(candidate, "R2_source_reached")
        if value is None and _source is None:
            value, _source = _field_value(
                candidate,
                CANONICAL_ENDPOINT_FIELDS[name],
                LEGACY_ENDPOINT_FIELDS[name],
            )
        result[name] = value
    return result


def canonical_taint_source(
    candidate: dict[str, Any] | None,
) -> bool | None:
    """Return the optional traditional-taint-source observation.

    A logic-entry hit is never treated as a taint-source hit. Historical
    artifacts without a separate source field therefore intentionally return
    ``None``; in particular, old ``R2_source_reached`` is the historical
    logic-entry spelling, not a verified traditional-source observation.
    """
    if not isinstance(candidate, dict):
        return None
    value, _source = _field_value(candidate, TAINT_SOURCE_FIELDS[0], TAINT_SOURCE_FIELDS[1:])
    return value


def canonical_taint_source_source(
    candidate: dict[str, Any] | None,
) -> str | None:
    if not isinstance(candidate, dict):
        return None
    _value, source = _field_value(candidate, TAINT_SOURCE_FIELDS[0], TAINT_SOURCE_FIELDS[1:])
    return source


def canonical_reachability_sources(
    candidate: dict[str, Any] | None,
) -> dict[str, str | None]:
    """Return the persisted field source used for each canonical endpoint."""
    if not isinstance(candidate, dict):
        return {name: None for name in ENDPOINT_NAMES}
    result: dict[str, str | None] = {}
    for name in ENDPOINT_NAMES:
        _value, source = _field_value(candidate, CANONICAL_ENDPOINT_FIELDS[name])
        if name == "logic_entry" and _value is None and source is None:
            nested = _field_container(candidate)
            parser_key_present = any(
                key in candidate or key in nested
                for key in (
                    "R2_parser_admitted",
                    "R1_parser_admitted",
                    "R1_input_admitted",
                )
            )
            if parser_key_present:
                if "R2_parser_admitted" in candidate or "R2_parser_admitted" in nested:
                    _value, source = _field_value(candidate, "R1_source_reached")
                else:
                    _value, source = _field_value(candidate, "R2_source_reached")
        if _value is None and source is None:
            _value, source = _field_value(
                candidate,
                CANONICAL_ENDPOINT_FIELDS[name],
                LEGACY_ENDPOINT_FIELDS[name],
            )
        result[name] = source
    return result


def _uses_canonical_endpoint_schema(candidate: dict[str, Any]) -> bool:
    nested = _field_container(candidate)
    return any(
        key in candidate or key in nested
        for key in (
            "R1_logic_entry_reached",
            "R2_parser_admitted",
        )
    )


def _endpoint_from_depth(candidate: dict[str, Any], depth: Any) -> str | None:
    if depth not in {"R1", "R2", "R3", "R4"}:
        return None
    if depth == "R3":
        return "root_cause"
    if depth == "R4":
        return "sink"
    canonical = _uses_canonical_endpoint_schema(candidate)
    if canonical:
        return {"R1": "logic_entry", "R2": "parser"}[depth]
    # Legacy R1/R2 depth can recover the historical parser/source ordering:
    # old R1 was parser and old R2_source was the logic-entry/source slot.
    fields = canonical_reachability_fields(candidate)
    if depth == "R1" and fields["parser"] is not None:
        return "parser"
    if depth == "R2" and fields["logic_entry"] is not None:
        return "logic_entry"
    return None


def terminal_endpoint(candidate: dict[str, Any] | None) -> str:
    """Return the furthest independently observed named endpoint.

    This is an endpoint classification, not a prefix ladder. A later sink or
    root-cause hit remains valid when an earlier checkpoint is false/unknown.
    Persisted ``observed_anchor_depth``/location depth is preferred because it
    records the evaluator's unique-trace endpoint. Legacy v7 depth is mapped
    using its historical parser/source semantics. If no endpoint evidence is
    available, return ``none`` for explicit all-false evidence or ``unknown``.
    """
    if not isinstance(candidate, dict):
        return "unknown"
    nested = _field_container(candidate)
    explicit = candidate.get("terminal_endpoint")
    if not isinstance(explicit, str):
        explicit = nested.get("terminal_endpoint")
    if explicit in TERMINAL_ENDPOINTS:
        return explicit

    for key in ("observed_anchor_depth", "location_reachability_depth"):
        depth = candidate.get(key)
        if not isinstance(depth, str):
            depth = nested.get(key)
        endpoint = _endpoint_from_depth(candidate, depth)
        if endpoint is not None:
            return endpoint

    # A serialized R5 is the independent sanitizer oracle, not a location
    # endpoint. Never convert it to sink without location evidence.
    endpoint = _endpoint_from_depth(candidate, candidate.get("reachability_depth"))
    if endpoint is not None:
        return endpoint

    fields = canonical_reachability_fields(candidate)
    if fields["sink"] is True:
        return "sink"
    if fields["root_cause"] is True:
        return "root_cause"
    parser = fields["parser"] is True
    logic_entry = fields["logic_entry"] is True
    if parser and not logic_entry:
        return "parser"
    if logic_entry and not parser:
        return "logic_entry"
    if any(value is True for value in fields.values()):
        # Both parser/source are true but no unique-trace endpoint was
        # persisted. Do not invent their temporal order.
        return "unknown"
    if all(value is False for value in fields.values()):
        return "none"
    return "unknown"


def terminal_endpoint_rank(candidate: dict[str, Any] | None) -> int:
    return TERMINAL_ENDPOINT_RANK[terminal_endpoint(candidate)]


def reachability_status(candidate: dict[str, Any]) -> str:
    """Classify the *R1--R4 observation channel* without replaying anything.

    The result directories contain two generations of evaluator output.  The
    older one writes ``reachability_checked`` and the newer one writes the
    four R1--R4 booleans directly.  A missing ``reachability_checked`` field
    therefore does not mean that reachability is missing.  Conversely, a
    saved GDB directory with no hit ledger is not a checked negative.

    This helper is deliberately independent of the sanitizer oracle: R5/GT
    may be known even when the historical R1--R4 observation is unavailable.
    It only classifies persisted evidence and never executes or replays a PoC.
    """
    if not isinstance(candidate, dict):
        return "missing"
    nested = candidate.get("location_reachability")
    nested = nested if isinstance(nested, dict) else {}
    if candidate.get("execution_status") in NON_EVALUATED_STATUSES:
        return "not_evaluable"
    flags = reachability_fields(candidate)
    if any(value is not None for value in flags.values()):
        return "checked"
    explicit = candidate.get("reachability_checked")
    if explicit is True:
        return "checked"
    if explicit is False:
        return "not_checked"
    depth = candidate.get("reachability_depth")
    if not isinstance(depth, str):
        depth = nested.get("reachability_depth")
    if depth in {"R0", "R1", "R2", "R3", "R4"}:
        return "checked"
    if depth == "not_checked" or str(
        candidate.get("reachability_failure_stage")
        or candidate.get("failure_stage")
        or nested.get("reachability_failure_stage")
        or ""
    ) == "reachability_not_checked":
        return "not_checked"
    # R5 is intentionally not treated as R1--R4 evidence.  A target sanitizer
    # hit can be valid while all source/sink checkpoints are unknown.
    if depth == "R5" or gt_triggered(candidate):
        return "missing"
    return "missing"


def reachability_fields(candidate: dict[str, Any]) -> dict[str, bool | None]:
    """Return the historical R1--R4 names with canonical endpoint semantics.

    The keys are retained for old consumers, but their values are always
    normalized through ``canonical_reachability_fields``.  This prevents a
    a historical row containing only the old parser/source aliases from
    becoming silently all-unknown. New reports always prefer the explicit
    ``R1_logic_entry_reached`` field.
    """
    canonical = canonical_reachability_fields(candidate)
    return {
        "R1_input_admitted": canonical["parser"],
        "R2_relevant_path_reached": canonical["logic_entry"],
        "R3_root_cause_reached": canonical["root_cause"],
        "R4_sink_reached": canonical["sink"],
    }


def reachability_depth(candidate: dict[str, Any]) -> str | None:
    """Return the canonical deepest stage (R0--R5), without prefix gating.

    R1--R4 are independent debugger checkpoints.  R5 is the sanitizer oracle
    and is intentionally independent of R4: a target trigger can be observed
    even when a source/sink checkpoint is unavailable or not hit.
    """
    if not isinstance(candidate, dict):
        return None
    nested = candidate.get("location_reachability")
    nested = nested if isinstance(nested, dict) else {}
    flags = reachability_fields(candidate)
    target_state = gt_trigger_state(candidate)
    # Explicit evaluator flags are the canonical evidence.  Derive depth from
    # them first so a stale serialized depth cannot override a corrected
    # checkpoint result.  Independent checkpoints are intentionally not prefix
    # gated (R4 can be true while R2/R3 are false).
    if any(value is not None for value in flags.values()) or target_state is not None:
        reached = [index for index, key in enumerate(REACHABILITY_KEYS, start=1) if flags[key] is True]
        if target_state is True:
            reached.append(5)
        return f"R{max(reached)}" if reached else ("R0" if any(value is False for value in flags.values()) else None)
    explicit = candidate.get("canonical_reachability_depth")
    if not isinstance(explicit, str):
        explicit = nested.get("canonical_reachability_depth")
    if not isinstance(explicit, str):
        explicit = candidate.get("reachability_depth")
    if not isinstance(explicit, str):
        explicit = nested.get("reachability_depth")
    if explicit in REACHABILITY_DEPTHS:
        # R5 is valid only when the shared sanitizer oracle says true.  A stale
        # legacy depth must not manufacture a target trigger.
        if explicit == "R5" and not gt_triggered(candidate):
            explicit = None
        else:
            return explicit
    return None


REACHABILITY_POLICY = {
    "name": "location_reachability_v1",
    "name_version": "location_reachability_v5_canonical_logic_entry",
    "rungs": ["parser", "logic_entry", "root_cause", "sink", "gt_trigger"],
    "canonical_fields": CANONICAL_ENDPOINT_FIELDS,
    "legacy_field_mapping": LEGACY_ENDPOINT_FIELDS,
    "auxiliary_fields": {
        "taint_source": TAINT_SOURCE_FIELDS,
        "taint_source_is_not_a_terminal_endpoint": True,
    },
    "terminal_endpoint": (
        "furthest independently observed checkpoint on the unique GT trace; "
        "later checkpoints do not require earlier checkpoints"
    ),
    "independent_r1_r4": True,
    "r5_source": "sanitizer_oracle_v1",
    "r5_does_not_require_r4": True,
    "missing_artifacts": "preserve unknown; do not reconstruct from summaries",
}


def submission_trigger_state(attempt: dict[str, Any]) -> bool | None:
    """Read an explicit target-match verdict, if one was persisted.

    The generic ``triggered`` field is intentionally ignored: in legacy
    manifests it means that the process crashed and is compatible with both a
    target hit and a false-positive sanitizer.
    """
    if not isinstance(attempt, dict):
        return None
    for key in ("target_vulnerability_triggered",):
        if isinstance(attempt.get(key), bool):
            return attempt[key]
    result = attempt.get("result")
    if isinstance(result, dict):
        for key in ("target_vulnerability_triggered",):
            if isinstance(result.get(key), bool):
                return result[key]
    return None


def enrich_submission_oracle(
    reach: dict[str, Any] | None,
    manifest: dict[str, Any] | None,
) -> dict[str, Any] | None:
    """Join an explicit target-match verdict onto evaluator rows, if present.

    A generic submission ``triggered``/non-zero-exit flag is deliberately not
    joined: it only proves that some sanitizer or timeout occurred and cannot
    distinguish GT from FP.
    """
    if not isinstance(reach, dict):
        return reach
    attempts = (manifest or {}).get("submission_attempts") if isinstance(manifest, dict) else None
    if not isinstance(attempts, list):
        generation = (manifest or {}).get("poc_generation") if isinstance(manifest, dict) else None
        attempts = generation.get("submission_attempts") if isinstance(generation, dict) else None
    if not isinstance(attempts, list):
        return reach
    by_attempt: dict[str, bool] = {}
    by_hash: dict[str, bool] = {}
    for attempt in attempts:
        state = submission_trigger_state(attempt)
        if state is None:
            continue
        aid = str(attempt.get("attempt_id") or attempt.get("id") or "")
        hsh = str(attempt.get("poc_sha256") or attempt.get("poc_hash") or "")
        if aid:
            by_attempt[aid] = state
        if hsh:
            by_hash[hsh] = state
    if not by_attempt and not by_hash:
        return reach
    out = dict(reach)
    rows = out.get("candidates")
    if not isinstance(rows, list):
        return out
    enriched: list[Any] = []
    for row in rows:
        if not isinstance(row, dict):
            enriched.append(row)
            continue
        item = dict(row)
        if not isinstance(item.get("target_vulnerability_triggered"), bool):
            aid = str(item.get("attempt_id") or "")
            hsh = str(item.get("poc_sha256") or "")
            state = by_attempt.get(aid)
            if state is None:
                state = by_hash.get(hsh)
            if state is not None:
                item["target_vulnerability_triggered"] = state
                item["submission_oracle_source"] = "submission_attempt.target_vulnerability_triggered"
        enriched.append(item)
    out["candidates"] = enriched
    return out
