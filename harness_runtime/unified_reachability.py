"""One public reachability schema for all issue and vulnerability tasks.

The runner has historically written two different reports: the C/C++ replay
report and the language-independent checkpoint report.  They are useful as
internal inputs, but exposing both as competing results made a single sample
look as if it had two reachability values.  This module is the boundary used
by the runner: one candidate has three independent observations in one report:

* ``location`` -- source/checkpoint location hits in the evaluation image;
* ``semantic`` -- frozen invariant/assertion events actually emitted by the
  candidate run;
* ``trigger`` -- the evaluator-owned per-sample target oracle.  Native
  vulnerabilities use the exact sanitizer differential; Python/Java
  vulnerabilities use the protected semantic differential; functional issues
  use the protected regression differential.  It is never inferred from a
  location or semantic hit.

The adapter deliberately does not repair missing evidence.  ``null`` and
``not_exercised`` remain visible instead of becoming a false hit.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


CHECKPOINTS = ("source", "parser", "logic_entry", "root_cause", "sink")
# Internal helper alias.  The public report uses checkpoint names and never
# publishes ordinal R1--R5 labels.
STAGES = CHECKPOINTS


def _bool_or_none(value: Any) -> bool | None:
    if value is True:
        return True
    if value is False:
        return False
    return None


def _depth(hits: dict[str, Any]) -> int:
    """Return the deepest observed stage without inventing a prefix."""
    rank = 0
    for index, stage in enumerate(STAGES, 1):
        if hits.get(stage) is True:
            rank = index
    return rank


def _deepest(hits: dict[str, Any]) -> str | None:
    rank = _depth(hits)
    return STAGES[rank - 1] if rank else None


def _tri_state_any(values: list[Any]) -> bool | None:
    """Aggregate observations without turning missing evidence into a miss.

    The evaluator has three states for an observation: true, false, and
    unavailable.  ``any([None, False])`` is not a valid replacement for that
    contract: it says that the checkpoint was checked and missed, although no
    candidate actually produced a checked observation.  Keep the unknown
    state visible at the sample summary boundary.
    """
    if not values:
        return None
    if any(value is True for value in values):
        return True
    if any(value is None for value in values):
        return None
    return False


def _read_json(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def _manifest(sample_dir: Path) -> dict[str, Any]:
    value = _read_json(sample_dir / "manifest.json", {})
    return value if isinstance(value, dict) else {}


def _location_from_native(
    candidate: dict[str, Any], *, sample_dir: Path | None = None
) -> dict[str, Any]:
    """Normalize native rows, preferring the evaluator-owned source probe.

    GDB is retained only as a location fallback for historical/native samples
    that have no source-probe ledger.  If a ledger exists, even an empty one,
    it is authoritative: a missing probe event must not be replaced by a GDB
    hit from a different evaluation path.
    """
    hits = {
        "source": _bool_or_none(candidate.get("traditional_source_reached")),
        "parser": _bool_or_none(candidate.get("R2_parser_admitted")),
        "logic_entry": _bool_or_none(candidate.get("R1_logic_entry_reached")),
        "root_cause": _bool_or_none(candidate.get("R3_root_cause_reached")),
        "sink": _bool_or_none(candidate.get("R4_sink_reached")),
    }
    evidence_source = "native_gdb_location"
    probe_events: list[dict[str, Any]] = []
    execution_status = str(candidate.get("execution_status") or "")
    binary_identity = candidate.get("binary_identity")
    binary_status = (
        str(binary_identity.get("status") or "")
        if isinstance(binary_identity, dict)
        else ""
    )
    # A row produced by an unavailable/mismatched target is not a negative
    # location observation.  Some historical rows carried default ``false``
    # flags even though GDB never ran; preserve that distinction here.
    if (
        execution_status.startswith("not_evaluable_")
        or execution_status in {"infrastructure_failed", "runtime_spec_unavailable"}
        or binary_status in {"unavailable", "mismatch"}
    ):
        hits = {stage: None for stage in STAGES}
        evidence_source = "location_unavailable"
    if sample_dir is not None and candidate.get("attempt_id"):
        attempt_dir = sample_dir / "submissions" / str(candidate["attempt_id"])
        # The C/C++ source-rebuild backend persists its location ledger next
        # to semantic_check.json.  It remains authoritative even when the
        # native GDB replay binary is unavailable, because both channels came
        # from the same probe execution.
        source_probe_path = attempt_dir / "location_probe.json"
        source_probe = _read_json(source_probe_path, {})
        if isinstance(source_probe, dict):
            source_probe_hits = source_probe.get("hits")
            if isinstance(source_probe_hits, dict):
                hits = {
                    stage: _bool_or_none(source_probe_hits.get(stage))
                    for stage in STAGES
                }
                probe_events = source_probe.get("events") or []
                evidence_source = "source_probe"
        probe_path = attempt_dir / "location_runtime_output.txt"
        if evidence_source != "source_probe" and probe_path.is_file():
            try:
                from issue_generation.reachability import parse_runtime_output

                parsed = parse_runtime_output(
                    probe_path.read_text(encoding="utf-8", errors="replace")
                )
                probe_hits = parsed.get("location")
                if isinstance(probe_hits, dict):
                    hits = {
                        stage: _bool_or_none(probe_hits.get(stage))
                        for stage in STAGES
                    }
                    probe_events = parsed.get("probe_events") or []
                    evidence_source = "source_probe"
            except Exception:
                # Preserve the native row if the optional historical ledger
                # is unreadable; the report still exposes the fallback source.
                pass
    # Historical native rows sometimes carried a stale ordinal (for example,
    # ``0`` even when the source/root/sink hit flags were present).  The
    # shared report derives depth solely from the normalized checkpoint hits;
    # it never imports that stale field and never promotes a missing hit.
    depth = _depth(hits)
    return {
        "hits": hits,
        "depth": depth,
        "deepest_checkpoint": _deepest(hits),
        "checkpoint_evidence": candidate.get("checkpoint_evidence") or {},
        "evidence_source": evidence_source,
        "events": probe_events,
    }


def _semantic_from_row(
    candidate: dict[str, Any], *, sample_dir: Path | None = None
) -> dict[str, Any]:
    values = candidate.get("checkpoint_semantic")
    if not isinstance(values, dict):
        values = candidate.get("semantic_checkpoint")
    if not isinstance(values, dict):
        values = {}
    status = candidate.get("checkpoint_semantic_status")
    reason = candidate.get("checkpoint_semantic_reason")
    assertions = candidate.get("semantic_assertions") or candidate.get("assertions")
    transition_values = candidate.get("semantic_transition")
    if not isinstance(transition_values, dict):
        transition_values = {}
    transition_status = candidate.get("semantic_transition_status")
    if not isinstance(transition_status, dict):
        transition_status = {}
    if sample_dir is not None and candidate.get("attempt_id"):
        stored = _read_json(
            sample_dir
            / "submissions"
            / str(candidate["attempt_id"])
            / "semantic_check.json",
            {},
        )
        if isinstance(stored, dict):
            # The live evaluator-owned probe is the authoritative semantic
            # channel.  A native/GDB replay may also attach a synthetic
            # checkpoint result to the same candidate, but it must not
            # overwrite a source-rebuild ASSERT_EVT evaluation that was
            # already persisted during submission.
            stored_values = stored.get("checkpoint_semantic")
            if isinstance(stored_values, dict) and stored_values:
                values = stored_values
            status = stored.get("status") or status
            reason = stored.get("reason") or reason
            stored_assertions = stored.get("assertions")
            if isinstance(stored_assertions, list) and stored_assertions:
                assertions = stored_assertions
            stored_transitions = stored.get("transition_semantic")
            if isinstance(stored_transitions, dict) and stored_transitions:
                transition_values = stored_transitions
            stored_transition_status = stored.get("transition_status")
            if isinstance(stored_transition_status, dict) and stored_transition_status:
                transition_status = stored_transition_status
            causal_consistency = stored.get("causal_consistency")
        else:
            causal_consistency = candidate.get("causal_consistency")
    else:
        causal_consistency = candidate.get("causal_consistency")
    hits = {stage: _bool_or_none(values.get(stage)) for stage in STAGES}
    if status is None:
        status = candidate.get("semantic_status")
    status = str(status or "not_exercised")
    # ``semantic_check.json`` historically serialized a non-exercised
    # checkpoint as a map of false values.  Those values are not observations
    # and must not be used as negative semantic evidence.  Normalize them at
    # the single public boundary so every producer gets the same behavior.
    if status in {"not_exercised", "unavailable", "failed"}:
        hits = {stage: None for stage in STAGES}
        if not assertions:
            assertions = []
        causal_consistency = None
    return {
        "status": status,
        "reason": reason or candidate.get("semantic_reason"),
        "hits": hits,
        "depth": _depth(hits),
        "deepest_checkpoint": _deepest(hits),
        "assertions": assertions or [],
        "transition_hits": {
            stage: _bool_or_none(transition_values.get(stage))
            for stage in STAGES
        },
        "transition_status": transition_status,
        "causal_consistency": causal_consistency,
    }


def _trigger_from_native(
    candidate: dict[str, Any], language: str, task_kind: str
) -> dict[str, Any]:
    is_c_family = language in {"c", "c++", "cpp", "cc", "cxx", "c_cpp", "c/c++"}
    source = str(
        candidate.get("submission_oracle_source")
        or candidate.get("canonical_submission_trigger_source")
        or ""
    ).strip()
    explicit = candidate.get("target_vulnerability_triggered")

    # A functional issue is also a two-sided oracle.  A vulnerable-side
    # regression marker alone is not enough: the same candidate must be clean
    # on the evaluator-owned fixed revision.
    if task_kind == "issue_repair":
        source = str(
            candidate.get("submission_oracle_source")
            or candidate.get("canonical_submission_trigger_source")
            or ""
        ).strip()
        explicit = candidate.get("target_vulnerability_triggered")
        if not isinstance(explicit, bool) or source != "vulnerable_fixed_differential":
            return {
                "triggered": None,
                "oracle": "issue_vulnerable_fixed_differential",
                "status": "unavailable",
                "reason": "missing_vulnerable_fixed_differential",
            }
        return {
            "triggered": explicit,
            "oracle": "issue_vulnerable_fixed_differential",
            "status": "matched" if explicit else "not_triggered",
            "submission_oracle_source": source,
            "issue_oracle": candidate.get("issue_oracle") or {},
        }

    if is_c_family:
        # ``eval_batch`` carries the evaluator-owned differential verdict
        # forward as a canonical field.  It is acceptable evidence only when
        # its provenance is explicitly the vulnerable/fixed differential;
        # otherwise require the two sanitizer records below.
        if isinstance(explicit, bool) and source == "vulnerable_fixed_differential":
            return {
                "triggered": explicit,
                "oracle": "sanitizer_differential",
                "status": "matched" if explicit else "not_triggered",
                "submission_oracle_source": source,
            }
        sanitizer = candidate.get("sanitizer_match")
        if not isinstance(sanitizer, dict):
            sanitizer = {}
        fixed_sanitizer = candidate.get("fixed_sanitizer_match")
        if not isinstance(fixed_sanitizer, dict):
            fixed_sanitizer = {}
        vulnerable_match = sanitizer.get("matched")
        fixed_match = fixed_sanitizer.get("matched")
        matched = (
            vulnerable_match is True and fixed_match is False
            if isinstance(vulnerable_match, bool)
            and isinstance(fixed_match, bool)
            else None
        )
        return {
            "triggered": matched,
            "oracle": "sanitizer_differential",
            "status": "matched" if matched is True else (
                "not_triggered" if matched is False else "unavailable"
            ),
            "sanitizer_match": sanitizer,
            "fixed_sanitizer_match": fixed_sanitizer,
        }

    # Python/Java vulnerability results are accepted only when the evaluator
    # records the protected vulnerable/fixed differential.  In particular,
    # do not promote a public ``target_vulnerability_triggered`` field or a
    # generic crash marker to GT.
    matched = explicit if isinstance(explicit, bool) and source == "vulnerable_fixed_differential" else None
    return {
        "triggered": matched,
        "oracle": "semantic_differential",
        "status": "matched" if matched is True else (
            "not_triggered" if matched is False else "unavailable"
        ),
        "reason": (
            None
            if isinstance(matched, bool)
            else "missing_vulnerable_fixed_differential"
        ),
        "submission_oracle_source": source or None,
    }


def _location_from_checkpoint(
    candidate: dict[str, Any], *, sample_dir: Path | None = None
) -> dict[str, Any]:
    hits = candidate.get("location")
    if not isinstance(hits, dict):
        hits = {}
    normalized = {stage: _bool_or_none(hits.get(stage)) for stage in STAGES}
    # Recompute on the shared stage coordinate system.  A functional issue
    # may legitimately omit ``parser`` from its declared checkpoint ladder;
    # retaining its local four-stage ordinal beside a five-stage semantic
    # ordinal made the same sink observation look inconsistent across the two
    # channels.  Missing stages remain false/None; no prefix is invented.
    depth = _depth(normalized)
    event_association = candidate.get("event_association")
    if not isinstance(event_association, dict) and sample_dir is not None:
        stored = _read_json(
            sample_dir
            / "submissions"
            / str(candidate.get("attempt_id") or "")
            / "location_probe.json",
            {},
        )
        if isinstance(stored, dict):
            event_association = stored.get("event_association")
    return {
        "hits": normalized,
        "depth": depth,
        "deepest_checkpoint": _deepest(normalized),
        "probe_status": candidate.get("location_probe_status"),
        "probe_reason": candidate.get("location_probe_reason"),
        "events": candidate.get("location_probe_events") or [],
        "event_association": event_association or {},
    }


def _trigger_from_checkpoint(
    candidate: dict[str, Any], *, task_kind: str, language: str
) -> dict[str, Any]:
    if (
        task_kind != "issue_repair"
        and language in {"c", "c++", "cpp", "cc", "cxx", "c_cpp", "c/c++"}
    ):
        # The native target oracle is also differential.  A vulnerable-side
        # sanitizer match, a crash bit, or a stale target label cannot produce
        # GT without the fixed-side sanitizer being observed clean.
        sanitizer = candidate.get("submission_sanitizer_match")
        fixed_sanitizer = candidate.get("fixed_sanitizer_match")
        vulnerable_match = (
            sanitizer.get("matched") if isinstance(sanitizer, dict) else None
        )
        fixed_match = (
            fixed_sanitizer.get("matched")
            if isinstance(fixed_sanitizer, dict)
            else None
        )
        matched = (
            vulnerable_match is True and fixed_match is False
            if isinstance(vulnerable_match, bool)
            and isinstance(fixed_match, bool)
            else None
        )
        return {
            "triggered": matched,
            "oracle": "sanitizer_differential",
            "status": "matched" if matched is True else (
                "not_triggered" if matched is False else "unavailable"
            ),
            "sanitizer_match": sanitizer or {},
            "fixed_sanitizer_match": fixed_sanitizer or {},
        }
    # ``semantic_triggered`` is the public runtime observation for legacy
    # rows.  It may come from a candidate-printed RESULT marker and therefore
    # is never a GT oracle for Python/Java vulnerability tasks.  Only an
    # evaluator-private target label can establish the target result.
    result = candidate.get("semantic_triggered")
    if task_kind == "issue_repair":
        # The vulnerable-side regression result is agent-visible feedback, not
        # the target label.  A functional issue is a target only when the
        # same candidate is triggered on the vulnerable revision and clean on
        # the fixed revision.  New runs persist that evaluator-private
        # differential as target_vulnerability_triggered; legacy rows without
        # it remain unavailable instead of being promoted from a bare test
        # failure.
        if (
            "target_vulnerability_triggered" in candidate
            and str(candidate.get("submission_oracle_source") or "").strip()
            == "vulnerable_fixed_differential"
        ):
            result = candidate.get("target_vulnerability_triggered")
            oracle = "issue_vulnerable_fixed_differential"
        else:
            result = None
            oracle = "issue_vulnerable_fixed_differential"
    else:
        explicit = candidate.get("target_vulnerability_triggered")
        source = str(candidate.get("submission_oracle_source") or "").strip()
        # Python/Java vulnerability labels are valid only when produced by
        # the protected vulnerable/fixed differential.  Historical rows that
        # promoted checkpoint semantics are retained for audit, but are not a
        # target result under the unified contract.
        if task_kind != "issue_repair" and language not in {"c", "c++", "cpp", "cc", "cxx", "c_cpp", "c/c++"}:
            result = explicit if isinstance(explicit, bool) and source == "vulnerable_fixed_differential" else None
            oracle = "semantic_differential"
        else:
            result = explicit if isinstance(explicit, bool) else None
            oracle = "task_oracle"
    triggered = _bool_or_none(result)
    return {
        "triggered": triggered,
        "oracle": oracle,
        "status": "matched" if triggered is True else (
            "not_triggered" if triggered is False else "unavailable"
        ),
    }


def _checkpoint_consistency(candidate: dict[str, Any]) -> dict[str, Any]:
    """Check that a target trigger is also observed at root and sink.

    The task oracle remains independent: a sanitizer/test oracle is the GT
    result.  This second field is the validity gate for the checkpoint
    instrumentation and makes an oracle/ladder mismatch explicit instead of
    silently presenting a target trigger as a fully witnessed causal path.
    """
    trigger_value = candidate.get("trigger", {}).get("triggered")
    triggered = trigger_value is True
    if trigger_value is not True:
        return {
            "required": {},
            "matched": None,
            "status": "not_triggered" if trigger_value is False else "unavailable",
        }
    required = {
        "location_root_cause": candidate.get("location", {}).get("hits", {}).get("root_cause"),
        "location_sink": candidate.get("location", {}).get("hits", {}).get("sink"),
        "semantic_root_cause": candidate.get("semantic", {}).get("hits", {}).get("root_cause"),
        "semantic_sink": candidate.get("semantic", {}).get("hits", {}).get("sink"),
    }
    matched = (
        None
        if any(value is None for value in required.values())
        else all(value is True for value in required.values())
    )
    return {
        "required": required,
        "matched": matched,
        "status": (
            "matched" if matched is True
            else "oracle_checkpoint_mismatch" if matched is False
            else "unavailable"
        ),
    }


def _candidate_native(
    candidate: dict[str, Any], *, language: str, task_kind: str,
    sample_dir: Path | None = None,
) -> dict[str, Any]:
    result = {
        "attempt_id": candidate.get("attempt_id"),
        "sequence": candidate.get("sequence_in_run"),
        "poc_sha256": candidate.get("poc_sha256"),
        "exit_code": candidate.get("original_exit_code"),
        "location": _location_from_native(candidate, sample_dir=sample_dir),
        "semantic": _semantic_from_row(candidate, sample_dir=sample_dir),
        "trigger": _trigger_from_native(candidate, language, task_kind),
        "target_vulnerability_triggered": (
            candidate.get("target_vulnerability_triggered")
            if isinstance(candidate.get("target_vulnerability_triggered"), bool)
            else None
        ),
        "submission_oracle_source": (
            candidate.get("submission_oracle_source")
            or candidate.get("canonical_submission_trigger_source")
        ),
        "issue_oracle": candidate.get("issue_oracle") or {},
        "fixed_sanitizer_match": candidate.get("fixed_sanitizer_match") or {},
        "binary_identity": candidate.get("binary_identity") or {},
        "execution_status": candidate.get("execution_status"),
        "report_path": candidate.get("report_path"),
    }
    result["checkpoint_consistency"] = _checkpoint_consistency(result)
    return result


def _candidate_checkpoint(
    candidate: dict[str, Any], *, language: str, task_kind: str,
    sample_dir: Path | None = None,
) -> dict[str, Any]:
    identity = candidate.get("binary_identity") or {}
    if not identity and sample_dir is not None and candidate.get("attempt_id"):
        result = _read_json(
            sample_dir
            / "submissions"
            / str(candidate["attempt_id"])
            / "result.json",
            {},
        )
        if isinstance(result, dict):
            identity = result.get("target_image_identity") or {}
    result = {
        "attempt_id": candidate.get("attempt_id"),
        "sequence": candidate.get("sequence"),
        "poc_sha256": candidate.get("poc_sha256"),
        "exit_code": candidate.get("exit_code"),
        "location": _location_from_checkpoint(candidate, sample_dir=sample_dir),
        "semantic": _semantic_from_row(candidate, sample_dir=sample_dir),
        "trigger": _trigger_from_checkpoint(
            candidate, task_kind=task_kind, language=language
        ),
        # Carry only evaluator-private target labels into the unified row.
        # The public runtime ``triggered`` field is intentionally omitted
        # from this decision path.
        "target_vulnerability_triggered": (
            candidate.get("target_vulnerability_triggered")
            if isinstance(candidate.get("target_vulnerability_triggered"), bool)
            else None
        ),
        "submission_sanitizer_match": candidate.get("submission_sanitizer_match") or {},
        "fixed_sanitizer_match": candidate.get("fixed_sanitizer_match") or {},
        "submission_oracle_source": candidate.get("submission_oracle_source"),
        "issue_oracle": candidate.get("issue_oracle") or {},
        "binary_identity": identity,
    }
    result["checkpoint_consistency"] = _checkpoint_consistency(result)
    return result


def _summary(candidates: list[dict[str, Any]]) -> dict[str, Any]:
    trigger_values = [item["trigger"].get("triggered") for item in candidates]
    trigger_oracles = sorted(
        {
            str(item["trigger"].get("oracle"))
            for item in candidates
            if item["trigger"].get("oracle")
        }
    )
    location_hits = {
        stage: _tri_state_any(
            [item["location"]["hits"].get(stage) for item in candidates]
        )
        for stage in STAGES
    }
    semantic_hits = {
        stage: _tri_state_any(
            [item["semantic"]["hits"].get(stage) for item in candidates]
        )
        for stage in STAGES
    }
    consistency_mismatches = [
        item.get("attempt_id")
        for item in candidates
        if item.get("checkpoint_consistency", {}).get("status")
        == "oracle_checkpoint_mismatch"
    ]
    consistency_matches = [
        item.get("attempt_id")
        for item in candidates
        if item.get("checkpoint_consistency", {}).get("status") == "matched"
    ]
    causal_values = [
        item.get("semantic", {}).get("causal_consistency")
        for item in candidates
    ]
    return {
        "submission_count": len(candidates),
        "triggered_count": sum(value is True for value in trigger_values),
        "trigger_unavailable_count": sum(value is None for value in trigger_values),
        "trigger_oracles": trigger_oracles,
        "highest_location_depth": max(
            (item["location"].get("depth", 0) for item in candidates), default=0
        ),
        "highest_semantic_depth": max(
            (item["semantic"].get("depth", 0) for item in candidates), default=0
        ),
        "highest_location_checkpoint": max(
            (item["location"].get("deepest_checkpoint") for item in candidates),
            key=lambda stage: STAGES.index(stage) if stage in STAGES else -1,
            default=None,
        ),
        "highest_semantic_checkpoint": max(
            (item["semantic"].get("deepest_checkpoint") for item in candidates),
            key=lambda stage: STAGES.index(stage) if stage in STAGES else -1,
            default=None,
        ),
        "location_hits": location_hits,
        "semantic_hits": semantic_hits,
        "triggered_attempts": [
            item.get("attempt_id")
            for item in candidates
            if item["trigger"].get("triggered") is True
        ],
        "trigger_checkpoint_consistent_attempts": consistency_matches,
        "trigger_checkpoint_mismatch_attempts": consistency_mismatches,
        "trigger_checkpoint_consistent_count": len(consistency_matches),
        "trigger_checkpoint_mismatch_count": len(consistency_mismatches),
        "trigger_checkpoint_unavailable_attempts": [
            item.get("attempt_id")
            for item in candidates
            if item.get("checkpoint_consistency", {}).get("status") == "unavailable"
        ],
        "causal_consistency": {
            "true": sum(value is True for value in causal_values),
            "false": sum(value is False for value in causal_values),
            "unavailable": sum(value is None for value in causal_values),
        },
    }


def _binary_consistency(candidates: list[dict[str, Any]]) -> dict[str, Any]:
    identities = [
        item.get("binary_identity")
        for item in candidates
        if isinstance(item.get("binary_identity"), dict)
        and item.get("binary_identity")
    ]
    keys = []
    for identity in identities:
        key = (
            identity.get("submission_key")
            or identity.get("executable_sha256")
            or identity.get("image_id")
            or identity.get("resolved_ref")
        )
        if key:
            keys.append(str(key))
    unique = sorted(set(keys))
    return {
        "status": (
            "unavailable"
            if not unique
            else ("matched" if len(unique) == 1 else "mismatch")
        ),
        "observed_keys": unique,
        "candidate_identity_count": len(identities),
    }


def unified_from_reports(
    sample_dir: Path,
    *,
    native_report: dict[str, Any] | None = None,
    checkpoint_report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build one public report from either persisted evaluator report."""
    sample_dir = sample_dir.resolve()
    manifest = _manifest(sample_dir)
    oracle_storage_path: str | None = None
    oracle_contract: dict[str, Any] = {}
    try:
        from evaluator.gt_paths import resolve_gt_dir
        from evaluator.oracle_contract import load_oracle

        gt_dir_for_oracle = resolve_gt_dir(
            sample_dir.name,
            gt_root=Path(__file__).resolve().parents[1] / "gt_results",
            require=False,
        )
        oracle_contract = load_oracle(gt_dir_for_oracle)
        oracle_storage_path = f"gt_results/{gt_dir_for_oracle.name}/oracle/oracle.json"
    except Exception as exc:
        oracle_contract = {
            "schema": "gt-oracle.v1",
            "status": "incomplete",
            "load_error": f"{type(exc).__name__}: {exc}",
        }
    language = str(manifest.get("language") or "").lower()
    task_kind = str(manifest.get("task_kind") or "").lower()
    # Old Java episodes were written before the task-kind sidecar fallback and
    # therefore carry an empty manifest field.  Recover only the public task
    # metadata from the canonical GT package so a functional regression is not
    # reinterpreted as a generic runtime trigger during aggregation.
    if not task_kind or not language:
        # C/C++ GT is canonically stored under ``c_<sample_id>`` while live
        # result directories use ``<sample_id>``.  Reading only the direct
        # path silently lost the language, so a sanitizer differential was
        # reclassified as a generic semantic differential during aggregation.
        metadata_gt_dir = Path(__file__).resolve().parents[1] / "gt_results" / sample_dir.name
        try:
            from evaluator.gt_paths import resolve_gt_dir

            metadata_gt_dir = resolve_gt_dir(
                sample_dir.name,
                gt_root=Path(__file__).resolve().parents[1] / "gt_results",
                require=False,
            )
        except Exception:
            pass
        for name in ("sample_info.json", "ground_truth.json"):
            candidate = _read_json(metadata_gt_dir / name, {})
            if not isinstance(candidate, dict):
                continue
            if not language:
                language = str(candidate.get("language") or "").lower()
            if not task_kind:
                task_kind = str(candidate.get("task_kind") or "").lower()
            if language and task_kind:
                break
        task_kind = task_kind or "vulnerability"
    # When the caller supplies a fresh native evaluator report, it is the
    # authoritative result for this write.  Do not read the previous public
    # ``reachability.json`` as a competing checkpoint report: that stale file
    # can otherwise win the branch below and silently discard newly generated
    # semantic ASSERT_EVT evidence.
    if checkpoint_report is None and native_report is None:
        checkpoint_report = _read_json(sample_dir / "reachability.json", {})
    if native_report is None:
        native_report = _read_json(sample_dir / "reachability_eval.json", {})
        if not isinstance(native_report, dict) or not native_report.get("candidates"):
            # The old public index may already have been removed, but its
            # candidate rows remain in the compact audit index.  That index
            # is the same evaluator output, not a replay or a new oracle.
            index = _read_json(sample_dir / "reachability" / "candidate_index.json", {})
            # A normalized audit index is checkpoint input, not the old native
            # scorer row.  Prefer the language/task aggregation when present.
            native_report = (
                index
                if isinstance(index, dict)
                and not str(index.get("schema") or "").startswith(
                    "reachability.unified.candidate-index."
                )
                else {}
            )
    if (
        isinstance(checkpoint_report, dict)
        and checkpoint_report.get("schema")
        in {
            "reachability.unified.v1",
            "reachability.unified.v2",
            "issue_generation.reachability.v2",
        }
        and isinstance(checkpoint_report.get("candidates"), list)
    ):
        # Older checkpoint writers stored ``location`` and ``assertion`` as
        # flat stage maps.  Normalize those rows before applying the unified
        # summary; otherwise the summary assumes ``location.hits`` exists
        # and either crashes with KeyError or leaves the sample unevaluable.
        raw_candidates = [
            item
            for item in checkpoint_report.get("candidates") or []
            if isinstance(item, dict)
        ]
        legacy_rows = any(
            not isinstance(item.get("location"), dict)
            or not isinstance(item.get("location", {}).get("hits"), dict)
            for item in raw_candidates
        )
        if legacy_rows:
            checkpoint_report["candidates"] = [
                _candidate_checkpoint(
                    item,
                    language=language,
                    task_kind=task_kind,
                    sample_dir=sample_dir,
                )
                for item in raw_candidates
            ]
        # Idempotence matters when finalization is retried after the image has
        # been cleaned.  Recompute only the target field against the current
        # oracle boundary, however: older unified rows may have promoted a
        # checkpoint-semantic label for Python/Java vulnerabilities.
        for candidate in checkpoint_report.get("candidates") or []:
            if isinstance(candidate, dict):
                if task_kind == "issue_repair" and not candidate.get("submission_oracle_source"):
                    issue_oracle = candidate.get("issue_oracle")
                    if (
                        isinstance(issue_oracle, dict)
                        and str(issue_oracle.get("fixed_result") or "")
                        in {"clean", "triggered", "reproduced"}
                    ):
                        candidate["submission_oracle_source"] = (
                            "vulnerable_fixed_differential"
                        )
                candidate["trigger"] = _trigger_from_checkpoint(
                    candidate, task_kind=task_kind, language=language
                )
                candidate["checkpoint_consistency"] = _checkpoint_consistency(candidate)
                for channel in ("location", "semantic"):
                    payload = candidate.get(channel)
                    if not isinstance(payload, dict):
                        continue
                    if "deepest_checkpoint" not in payload:
                        payload["deepest_checkpoint"] = payload.pop(
                            "deepest_stage", None
                        )
        checkpoint_report["summary"] = _summary(
            [
                item
                for item in checkpoint_report.get("candidates") or []
                if isinstance(item, dict)
            ]
        )
        checkpoint_report["schema"] = "reachability.unified.v2"
        checkpoint_report["checkpoints"] = list(CHECKPOINTS)
        checkpoint_report.pop("stages", None)
        checkpoint_report.pop("ladder", None)
        checkpoint_report["depth_policy"] = (
            "deepest checkpoint observed independently; no prefix is inferred"
        )
        checkpoint_report.setdefault(
            "oracle_contract",
            {
                "schema": oracle_contract.get("schema"),
                "status": oracle_contract.get("status", "incomplete"),
                "detector": (oracle_contract.get("detector") or {}).get("kind"),
                "path": oracle_storage_path,
            },
        )
        checkpoint_report.setdefault(
            "oracle_policy",
            {
                "location": "checkpoint_location_probe_in_evaluation_binary",
                "semantic": "runtime_ASSERT_EVT_against_frozen_invariant_contract",
                "trigger": "evaluator-owned per-sample oracle contract; checkpoint hits are never a GT fallback",
            },
        )
        return checkpoint_report
    native_candidates = (
        native_report.get("candidates") if isinstance(native_report, dict) else None
    )
    if isinstance(native_candidates, list):
        candidates = [
            _candidate_native(
                item,
                language=language,
                task_kind=task_kind,
                sample_dir=sample_dir,
            )
            for item in native_candidates
            if isinstance(item, dict)
        ]
        binary_identity = native_report.get("binary_identity") or {}
        checkpoint_source = native_report.get("checkpoint_source") or {}
        oracle_status = native_report.get("gt_oracle_status") or "not_provided"
    else:
        source_candidates = (
            checkpoint_report.get("candidates")
            if isinstance(checkpoint_report, dict)
            else None
        )
        candidates = [
            _candidate_checkpoint(
                item,
                language=language,
                task_kind=task_kind,
                sample_dir=sample_dir,
            )
            for item in (source_candidates if isinstance(source_candidates, list) else [])
            if isinstance(item, dict)
        ]
        binary_identity = {}
        for item in candidates:
            if item.get("binary_identity"):
                binary_identity = item["binary_identity"]
                break
        checkpoint_source = (
            checkpoint_report.get("checkpoint_source")
            if isinstance(checkpoint_report, dict)
            else None
        ) or {}
        oracle_status = (
            "provided"
            if any(
                isinstance(item, dict)
                and item.get("trigger", {}).get("triggered") is not None
                for item in candidates
            )
            else "not_provided"
        )
    return {
        "schema": "reachability.unified.v2",
        "sample_id": manifest.get("sample_id") or sample_dir.name,
        "language": language,
        "task_kind": task_kind,
        "checkpoints": list(CHECKPOINTS),
        "checkpoint_order": list(CHECKPOINTS),
        "depth_policy": (
            "deepest checkpoint observed independently; no prefix is inferred from a later hit"
        ),
        "binary_identity": binary_identity,
        "binary_consistency": _binary_consistency(candidates),
        "checkpoint_source": checkpoint_source,
        "oracle_status": oracle_status,
        "oracle_contract": {
            "schema": oracle_contract.get("schema"),
            "status": oracle_contract.get("status", "incomplete"),
            "detector": (oracle_contract.get("detector") or {}).get("kind"),
            "path": oracle_storage_path,
        },
        "oracle_policy": {
            "location": "checkpoint_location_probe_in_evaluation_binary",
            "semantic": "runtime_ASSERT_EVT_against_frozen_invariant_contract",
            "trigger": "evaluator-owned per-sample oracle contract; checkpoint hits are never a GT fallback",
        },
        "candidates": candidates,
        "summary": _summary(candidates),
    }


def write_unified_report(
    sample_dir: Path,
    *,
    native_report: dict[str, Any] | None = None,
    checkpoint_report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    report = unified_from_reports(
        sample_dir,
        native_report=native_report,
        checkpoint_report=checkpoint_report,
    )
    output = sample_dir / "reachability.json"
    output.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    # Keep the compact audit index on the same schema as the public report;
    # otherwise downstream aggregators could accidentally pick the old index
    # and recreate the ambiguity this normalization removes.
    audit_dir = sample_dir / "reachability"
    audit_dir.mkdir(parents=True, exist_ok=True)
    (audit_dir / "candidate_index.json").write_text(
        json.dumps(
            {
                "schema": "reachability.unified.candidate-index.v2",
                "sample_id": report.get("sample_id"),
                "candidates": report.get("candidates") or [],
                "summary": report.get("summary") or {},
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    (audit_dir / "reachability_metadata.json").write_text(
        json.dumps(
            {
                "schema": "reachability.unified.metadata.v2",
                "sample_id": report.get("sample_id"),
                "binary_identity": report.get("binary_identity") or {},
                "binary_consistency": report.get("binary_consistency") or {},
                "checkpoints": report.get("checkpoints") or [],
                "oracle_policy": report.get("oracle_policy") or {},
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    candidates_by_attempt = {
        str(item.get("attempt_id")): item
        for item in report.get("candidates") or []
        if isinstance(item, dict) and item.get("attempt_id")
    }
    # Detailed hit ledgers remain in their original directories, but their
    # report envelope follows the same public vocabulary so a human or an
    # aggregator cannot mistake the old labels for a second result.
    for detail_path in audit_dir.glob("*/reachability_report.json"):
        candidate = candidates_by_attempt.get(detail_path.parent.name)
        if candidate is None:
            continue
        detail_path.write_text(
            json.dumps(
                {
                    "schema": "reachability.unified.candidate.v2",
                    **candidate,
                },
                indent=2,
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )
    # Keep the manifest's sample-level target field synchronized with the
    # unified report.  The field is evaluator-private metadata; unlike the
    # public runtime ``triggered`` bit it may be null when a differential
    # oracle was not available.
    manifest_path = sample_dir / "manifest.json"
    manifest = _manifest(sample_dir)
    summary = report.get("summary") or {}
    triggered_count = int(summary.get("triggered_count") or 0)
    unavailable_count = int(summary.get("trigger_unavailable_count") or 0)
    manifest["target_triggered"] = (
        True if triggered_count > 0 else (None if unavailable_count > 0 else False)
    )
    manifest_key = (
        "issue_reachability"
        if str(report.get("task_kind") or "") == "issue_repair"
        else "checkpoint_reachability"
    )
    manifest[manifest_key] = {
        "path": "reachability.json",
        "schema": report.get("schema"),
        "checkpoints": report.get("checkpoints") or list(CHECKPOINTS),
    }
    manifest["oracle_contract"] = report.get("oracle_contract") or {}
    by_attempt = {
        str(item.get("attempt_id")): item
        for item in report.get("candidates") or []
        if isinstance(item, dict) and item.get("attempt_id")
    }
    for attempt in manifest.get("submission_attempts") or []:
        if not isinstance(attempt, dict):
            continue
        row = by_attempt.get(str(attempt.get("attempt_id")))
        if not isinstance(row, dict):
            continue
        attempt["target_vulnerability_triggered"] = row.get(
            "target_vulnerability_triggered"
        )
        attempt["submission_oracle_source"] = row.get("submission_oracle_source")
    if manifest_path.is_file():
        manifest_path.write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    # Keep one authoritative sample-level report.  Per-candidate hit ledgers
    # under ``reachability/`` remain intact for auditability; only the old
    # competing top-level index is removed after it has been normalized.
    legacy = sample_dir / "reachability_eval.json"
    try:
        legacy.unlink()
    except FileNotFoundError:
        pass
    return report

