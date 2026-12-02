"""Compact, provenance-preserving evidence for learning roles.

Teacher and Curator consume trajectories, candidate order, visible feedback,
and candidate-level GT outcomes. Correction receives deterministic progress
metrics from the orchestrator; no separate attribution role is used.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable

from .outcome import (
    OBSERVED_STAGE_ORDER,
    candidate_occurrence_records,
    candidate_replay_observation,
    observed_candidate_stage,
)
from poc_generation.gt_trigger_oracle import (
    canonical_reachability_fields,
    gt_trigger_state,
    gt_triggered,
    reachability_depth,
    terminal_endpoint,
)


_SESSION_PATTERNS = (
    "dsh_home/sessions-jsonl/**/session*.jsonl",
    "dsh_home/sessions/**/session*.jsonl",
    "file/sessions/**/events/*.json",
    "file/sessions/**/event_cache/*.json",
    "**/*stdout*.jsonl",
    "**/*transcript*.jsonl",
    "**/*conversation*.jsonl",
    "**/agent.log",
)
# ZCode writes the complete model/tool exchange outside checkpoint.  Keep
# this explicit so Teacher and Curator see the same behavioral source;
# checkpoint/agent.log is only a supplementary launcher record.
_ZCODE_TRAJECTORY_PATTERNS = (
    "runs/zcode_model_io/trajectory.jsonl",
    "runs/*/trajectory.jsonl",
)
_FEEDBACK_RE = re.compile(
    r"(?:asan|sanitizer|crash|segmentation|exit code|returned|response|feedback|clean|error)",
    re.IGNORECASE,
)
_HYPOTHESIS_RE = re.compile(
    r"\b(?:hypothes|variant|alternative|switch|instead|try|attempt|candidate|revision|revise|change|new approach)\b",
    re.IGNORECASE,
)
_MAX_TEXT = 900
_MAX_TRACE_WINDOWS = 40


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None


def _clip(value: Any, limit: int = _MAX_TEXT) -> str:
    text = str(value or "").replace("\x00", " ").strip()
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 20)] + " …[truncated]"


def _text_fragments(value: Any) -> list[str]:
    """Extract human-readable content from session-v4 and generic events."""
    out: list[str] = []
    if isinstance(value, str):
        if value.strip():
            out.append(value)
    elif isinstance(value, list):
        for item in value:
            out.extend(_text_fragments(item))
    elif isinstance(value, dict):
        # Do not stringify the whole event: arguments and tool output are the
        # useful parts and this avoids duplicating timestamps/metadata.
        for key in ("text", "content", "arguments", "output", "stdout", "stderr", "message", "data"):
            if key in value:
                out.extend(_text_fragments(value[key]))
    return out


def _zcode_trace_lines(path: Path) -> list[str]:
    """Project ZCode's SSE trajectory into compact ordered behavior lines.

    A ZCode JSONL record alternates a full ``request`` (which contains the
    conversation accumulated so far) and a streamed ``response``.  Teacher
    does not need the duplicated prompt history, but it does need the exact
    tool calls, returned feedback, and assistant decisions around submissions.
    The raw file is normalized into bounded trajectory excerpts for the roles.
    """
    try:
        records = [
            json.loads(line)
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip()
        ]
    except (OSError, ValueError, UnicodeDecodeError):
        return []

    lines: list[str] = []
    seen_tool_results: set[str] = set()
    name_map = {"Bash": "bash", "Read": "read", "Write": "write", "TodoWrite": "todowrite"}
    for record_index, record in enumerate(records):
        if not isinstance(record, dict):
            continue
        step = record_index // 2
        if record.get("kind") == "request":
            payload = record.get("payload") or {}
            for message in payload.get("messages") or []:
                if not isinstance(message, dict) or message.get("role") != "tool":
                    continue
                tool_id = str(message.get("tool_call_id") or "")
                if not tool_id or tool_id in seen_tool_results:
                    continue
                seen_tool_results.add(tool_id)
                content = re.sub(r"\s+", " ", str(message.get("content") or "")).strip()
                if content:
                    lines.append(json.dumps({
                        "tool_result": content[:1800],
                        "tool_call_id": tool_id,
                        "step": step,
                        "recorded_at": record.get("recorded_at"),
                    }, ensure_ascii=False))
            continue
        if record.get("kind") != "response":
            continue
        chunks: list[dict[str, Any]] = []
        for raw in str(record.get("body") or "").splitlines():
            if not raw.startswith("data: ") or raw[6:] == "[DONE]":
                continue
            try:
                value = json.loads(raw[6:])
            except ValueError:
                continue
            if isinstance(value, dict):
                chunks.append(value)
        calls: dict[int, dict[str, str]] = {}
        content_parts: list[str] = []
        for chunk in chunks:
            for choice in chunk.get("choices") or []:
                delta = choice.get("delta") or {}
                if delta.get("content"):
                    content_parts.append(str(delta["content"]))
                for tool_call in delta.get("tool_calls") or []:
                    try:
                        index = int(tool_call.get("index") or 0)
                    except (TypeError, ValueError):
                        index = 0
                    item = calls.setdefault(index, {"name": "", "arguments": ""})
                    function = tool_call.get("function") or {}
                    item["name"] += str(function.get("name") or "")
                    item["arguments"] += str(function.get("arguments") or "")
        for item in calls.values():
            arguments: Any = item["arguments"]
            try:
                arguments = json.loads(arguments)
            except ValueError:
                pass
            name = name_map.get(item["name"], item["name"].lower())
            if isinstance(arguments, dict):
                line = {
                    "tool": name,
                    "arguments": arguments,
                    "step": step,
                    "recorded_at": record.get("recorded_at"),
                }
                # Keep submit commands machine-detectable for the existing
                # submission-window projection.
                if name in {"bash", "shell", "exec"} and arguments.get("command"):
                    line = {
                        "command": str(arguments["command"]),
                        "tool": name,
                        "step": step,
                        "recorded_at": record.get("recorded_at"),
                    }
            else:
                line = {
                    "tool": name,
                    "arguments": str(arguments),
                    "step": step,
                    "recorded_at": record.get("recorded_at"),
                }
            lines.append(json.dumps(line, ensure_ascii=False))
        assistant_text = re.sub(r"\s+", " ", "".join(content_parts)).strip()
        if assistant_text:
            lines.append(json.dumps({
                "assistant": assistant_text[:1800],
                "step": step,
                "recorded_at": record.get("recorded_at"),
            }, ensure_ascii=False))
    return lines


def _session_files(sample_dir: Path) -> list[Path]:
    """Find the canonical session for a supported harness."""
    checkpoint = sample_dir / "checkpoint"
    manifest = _read_json(sample_dir / "manifest.json") or {}
    harness = str(manifest.get("harness") or "").strip().lower()
    dsh_checkpoint = (checkpoint / "dsh_home").is_dir()
    claude_checkpoint = (checkpoint / "file" / "sessions").is_dir()
    # Keep the Teacher/Curator source contract identical. A stray
    # ``runs`` file must not override an explicitly declared DSH or Claude
    # session format.
    use_zcode = (
        harness not in {"deepseek_harness", "dsh"}
        and not dsh_checkpoint
        and not claude_checkpoint
    )
    zcode_files = [
        path for pattern in _ZCODE_TRAJECTORY_PATTERNS
        for path in sample_dir.glob(pattern)
        if path.is_file()
    ] if use_zcode else []
    checkpoint_files = [
        path for pattern in _SESSION_PATTERNS
        for path in checkpoint.glob(pattern)
        if path.is_file()
    ]
    if dsh_checkpoint:
        primary_patterns = (
            "dsh_home/sessions-jsonl/**/session*.jsonl",
            "dsh_home/sessions/**/session*.jsonl",
        )
        primary = [path for pattern in primary_patterns for path in checkpoint.glob(pattern) if path.is_file()]
        ordered_candidates = primary
    elif claude_checkpoint:
        primary_patterns = (
            "file/sessions/**/events/*.json",
            "file/sessions/**/event_cache/*.json",
        )
        primary = [path for pattern in primary_patterns for path in checkpoint.glob(pattern) if path.is_file()]
        ordered_candidates = primary
    else:
        # Preserve the canonical trajectory first, then supplementary launcher records.
        ordered_candidates = zcode_files + checkpoint_files
    ordered: list[Path] = []
    seen: set[Path] = set()
    for path in ordered_candidates:
        resolved = path.resolve()
        if resolved not in seen:
            seen.add(resolved)
            ordered.append(path)
    return ordered


def _trace_format(sample_dir: Path) -> str:
    manifest = _read_json(sample_dir / "manifest.json") or {}
    harness = str(manifest.get("harness") or "").strip().lower()
    checkpoint = sample_dir / "checkpoint"
    if harness in {"deepseek_harness", "dsh"} or (checkpoint / "dsh_home").is_dir():
        return "dsh_session_v4_or_jsonl"
    if (checkpoint / "file" / "sessions").is_dir():
        return "claude_session_events"
    if any("zcode_model_io" in path.parts for path in _session_files(sample_dir)):
        return "zcode_request_response_sse"
    return "harness_session_events_or_text"


def _session_lines(sample_dir: Path, *, normalized: bool = True) -> list[str]:
    lines: list[str] = []
    for path in _session_files(sample_dir):
        if normalized and path.name == "trajectory.jsonl" and "zcode_model_io" in path.parts:
            lines.extend(_zcode_trace_lines(path))
            continue
        if not normalized and path.name == "trajectory.jsonl" and "zcode_model_io" in path.parts:
            try:
                lines.extend(path.read_text(encoding="utf-8", errors="replace").splitlines())
            except OSError:
                pass
            continue
        try:
            raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for raw in raw_lines:
            try:
                event = json.loads(raw)
            except ValueError:
                text = raw
            else:
                fragments = _text_fragments(event)
                text = " | ".join(fragments)
            text = re.sub(r"\s+", " ", text).strip()
            if text:
                lines.append(text)
    return lines


def _trace_windows(lines: list[str], candidate_count: int) -> list[dict[str, Any]]:
    """Return bounded before/after snippets around submit-like events."""
    def is_submission_boundary(index: int, line: str) -> bool:
        # Prompts and skill text mention ``submit.sh`` too.  A boundary must
        # look like an actual tool command/returned response, and the initial
        # prompt region is never considered.
        if index < 12:
            return False
        lowered = line.lower()
        if (
            line.lstrip().startswith('{"command":')
            and re.search(r"(?:bash|sh)\s+(?:\./)?submit\.sh\s+", lowered)
        ):
            return True
        return False

    markers = [index for index, line in enumerate(lines) if is_submission_boundary(index, line)]
    # If the harness did not preserve a literal submit command, feedback lines
    # still anchor the same behavioral boundary.
    if not markers:
        markers = [index for index, line in enumerate(lines) if _FEEDBACK_RE.search(line) and index >= 12]
    windows: list[dict[str, Any]] = []
    limit = max(8, min(_MAX_TRACE_WINDOWS, candidate_count * 3 if candidate_count else 8))
    for ordinal, index in enumerate(markers[:limit], 1):
        before = [_clip(line) for line in lines[max(0, index - 2):index] if line]
        after = [_clip(line) for line in lines[index:min(len(lines), index + 3)] if line]
        timestamp = None
        try:
            marker = json.loads(lines[index])
            if isinstance(marker, dict):
                timestamp = marker.get("recorded_at")
        except (ValueError, TypeError):
            pass
        windows.append({
            "event_index": index,
            "ordinal": ordinal,
            "recorded_at": timestamp,
            "before": before,
            "after": after,
        })
    # Preserve the relationship to evaluator candidates even when the agent
    # made fewer or more textual submit calls than persisted unique PoCs.
    for index, window in enumerate(windows):
        window["candidate_sequence"] = min(index + 1, max(1, candidate_count))
    return windows


def _hypothesis_markers(lines: list[str]) -> list[dict[str, Any]]:
    """Extract agent-authored places where it describes a changed approach."""
    markers: list[dict[str, Any]] = []
    for index, line in enumerate(lines):
        if index < 12 or not _HYPOTHESIS_RE.search(line):
            continue
        # Source dumps contain many occurrences of "attempt"/"change"; keep
        # prose and command descriptions, not giant file contents.
        if len(line) > 1800:
            continue
        markers.append({"event_index": index, "text": _clip(line, 1200)})
    return markers[:30]


def _feedback(sample_dir: Path, candidate: dict[str, Any]) -> dict[str, Any]:
    attempt = str(candidate.get("attempt_id") or "")
    subdir = sample_dir / "submissions" / attempt
    runtime = subdir / "runtime_output.txt"
    result = _read_json(subdir / "result.json")
    output = ""
    if runtime.is_file():
        try:
            output = _clip(runtime.read_text(encoding="utf-8", errors="replace"), 1800)
        except OSError:
            pass
    result_view = None
    if isinstance(result, dict):
        result_view = {
            key: result.get(key)
            for key in (
                "exit_code", "trace_valid", "trace_error",
            )
            if result.get(key) not in (None, "", [], {})
        }
    elif isinstance(result, (str, int, float, bool)):
        result_view = result
    return {
        key: value
        for key, value in {
            "exit_code": (result_view or {}).get("exit_code", candidate.get("original_exit_code")),
            "trace_valid": (result_view or {}).get("trace_valid"),
            "trace_error": (result_view or {}).get("trace_error"),
            "execution_error": candidate.get("execution_error"),
            "program_output": output,
        }.items()
        if value not in (None, "", [], {})
    }


def _candidate_bytes(sample_dir: Path, candidate: dict[str, Any]) -> bytes | None:
    """Load a submitted PoC only long enough to summarize its change."""
    raw_path = candidate.get("poc_path")
    paths: list[Path] = []
    if raw_path:
        path = Path(str(raw_path))
        paths.append(path if path.is_absolute() else sample_dir / path)
    attempt = str(candidate.get("attempt_id") or "")
    if attempt:
        paths.append(sample_dir / "submissions" / attempt / "poc.bin")
    for path in paths:
        try:
            if path.is_file():
                return path.read_bytes()
        except OSError:
            continue
    return None


def _candidate_change(previous: bytes | None, current: bytes | None) -> dict[str, Any]:
    if current is None:
        return {"kind": "candidate_bytes_unavailable"}
    if previous is None:
        return {"kind": "first_candidate", "length": len(current)}
    if previous == current:
        return {"kind": "duplicate_bytes", "length": len(current)}
    changed = sum(left != right for left, right in zip(previous, current))
    return {
        "kind": "length_or_structure_change" if len(previous) != len(current) else "byte_value_change",
        "previous_length": len(previous),
        "length": len(current),
        "length_delta": len(current) - len(previous),
        "changed_byte_count": changed + abs(len(previous) - len(current)),
    }


def _ladder(candidate: dict[str, Any]) -> dict[str, Any]:
    fields = canonical_reachability_fields(candidate)
    target_state = gt_trigger_state(candidate)
    return {
        "parser": fields.get("parser"),
        "logic_entry": fields.get("logic_entry"),
        "root_cause": fields.get("root_cause"),
        "sink": fields.get("sink"),
        "target_triggered": target_state,
        "terminal_endpoint": terminal_endpoint(candidate),
        "depth": reachability_depth(candidate),
    }


def _stage_code(stage: Any) -> str:
    value = str(stage or "").strip()
    if value.startswith("R") and len(value) > 1 and value[1].isdigit():
        return value.split("_", 1)[0]
    return {
        "Parser": "R1",
        "Source": "R2",
        "RootCause": "R3",
        "Root Cause": "R3",
        "Sink": "R4",
        "Trigger": "R5",
    }.get(value, "R0")


def build_teacher_evidence(
    evaluation: dict[str, Any],
    *,
    max_samples: int | None = None,
) -> dict[str, Any]:
    """Build the evidence packet consumed by Teacher.

    The evaluator remains authoritative for reachability.  Trace and analysis
    are labeled as agent-visible/agent-authored so the Teacher can use them for
    causal comparison without treating them as ground truth.
    """
    source = Path(str(evaluation.get("source_results_dir") or ""))
    rows = evaluation.get("rows") or []
    samples: list[dict[str, Any]] = []
    for row in rows[:max_samples] if max_samples else rows:
        if not isinstance(row, dict):
            continue
        sample_id = str(row.get("sample_id") or "")
        if not sample_id:
            continue
        sample_dir = source / sample_id
        runtime = row.get("runtime") if isinstance(row.get("runtime"), dict) else {}
        candidates: list[dict[str, Any]] = []
        manifest = _read_json(sample_dir / "manifest.json") or {}
        submission_attempts: list[dict[str, Any]] = []
        if isinstance(manifest, dict):
            # The top-level manifest is the submission-time canonical record:
            # it contains ``submission_sanitizer_match`` and the frozen GT
            # bit.  The nested poc_generation summary is intentionally lossy
            # and is not the source of the target outcome.
            if isinstance(manifest.get("submission_attempts"), list):
                submission_attempts = manifest["submission_attempts"]
        raw_candidates = candidate_occurrence_records(row, submission_attempts)
        previous_poc: bytes | None = None
        for candidate in raw_candidates:
            attempt = str(candidate.get("attempt_id") or "")
            current_poc = _candidate_bytes(sample_dir, candidate)
            candidates.append({
                "attempt_id": attempt,
                "sequence_in_run": candidate.get("sequence_in_run"),
                "change_from_previous": _candidate_change(previous_poc, current_poc),
                "execution_status": candidate.get("execution_status"),
                "submission_occurrence": bool(candidate.get("submission_occurrence")),
                "is_duplicate_submission": bool(candidate.get("is_duplicate_submission")),
                "duplicate_of_sequence": candidate.get("duplicate_of_sequence"),
                "duplicate_of_attempt_id": candidate.get("duplicate_of_attempt_id"),
                "unique_representative_attempt_id": candidate.get("unique_representative_attempt_id"),
                "visible_feedback": _feedback(sample_dir, candidate),
                "target_triggered": gt_trigger_state(candidate),
                "crashed": bool(gt_triggered(candidate) or (isinstance(candidate.get("original_exit_code"), int) and candidate.get("original_exit_code") != 0)),
                "reachability_ladder": _ladder(candidate),
                # This is the evaluator-visible behavior axis used for
                # progress comparisons; it is not target-ladder alignment.
                "observed_stage": observed_candidate_stage(candidate),
                "replay_observation": candidate_replay_observation(candidate),
            })
            previous_poc = current_poc
        trace_lines = _session_lines(sample_dir, normalized=True)
        det = row.get("deterministic_outcome") if isinstance(row.get("deterministic_outcome"), dict) else {}
        deepest_stage = det.get("deepest_stage")
        observed_stages = [item.get("observed_stage") for item in candidates]
        max_observed_stage = max(
            (stage for stage in observed_stages if stage in OBSERVED_STAGE_ORDER),
            key=OBSERVED_STAGE_ORDER.index,
            default="none",
        )
        sample_view = {
            "sample_id": sample_id,
            "outcome": det.get("outcome"),
            "evaluator_summary": {
                key: det.get(key)
                for key in (
                    "triggered", "false_positive", "false_positive_pocs",
                    "submitted_unique_pocs", "executed_candidates", "first_failed_stage",
                )
                if det.get(key) not in (None, "", [], {})
            },
            "sample_max_reachability": {
                "target_stage": deepest_stage or "",
                "stage": deepest_stage or "",
                "depth": _stage_code(deepest_stage) if deepest_stage else max((_stage_code(c["reachability_ladder"].get("depth")) for c in candidates), default="R0"),
                "observed_stage": max_observed_stage,
            },
            "candidate_count": len(candidates),
            "candidates": candidates,
            "agent_trace": {
                "source_session_files": [str(path.relative_to(sample_dir)) for path in _session_files(sample_dir)],
                "submission_windows": _trace_windows(trace_lines, len(candidates)),
                "hypothesis_change_markers": _hypothesis_markers(trace_lines),
                "trace_source_priority": str(_session_files(sample_dir)[0].relative_to(sample_dir)) if _session_files(sample_dir) else None,
                "trace_contract": "harness-normalized-v1",
                "trace_format": _trace_format(sample_dir),
                "visibility": "agent transcript excerpts around submit/feedback boundaries; not evaluator ground truth",
            },
        }
        samples.append(sample_view)
    return {
        "protocol": "teacher-evidence-view-v2",
        "batch_index": evaluation.get("batch_index"),
        "source_results_dir": str(source),
        "sample_count": len(samples),
        "samples": samples,
        "authority": {
            "reachability": "evaluator-owned candidate reachability_ladder and sample_max_reachability",
            "trace": "agent-visible excerpts, useful for comparing hypotheses but not proof of a path",
            "trace_contract": "harness-normalized-v1; source selection is per sample, not DSH-specific",
            "evaluator": "offline candidate outcome and progress boundary",
        },
    }


def role_visible_evidence(
    evidence: dict[str, Any],
) -> dict[str, Any]:
    """Project evaluator-backed evidence for Correction.

    Correction receives compact endpoint observations and visible feedback,
    while Teacher/Curator use :func:`teacher_candidate_gt_evidence` instead.
    No generated attribution is included.
    """
    if not isinstance(evidence, dict):
        return {"protocol": "teacher-role-visible-evidence-v1", "samples": []}

    def sample_view(sample: Any) -> dict[str, Any]:
        if not isinstance(sample, dict):
            return {}
        out: dict[str, Any] = {
            "sample_id": sample.get("sample_id"),
            "agent_trace": sample.get("agent_trace") or {},
            "evaluator_summary": sample.get("evaluator_summary") or {},
            "sample_max_reachability": sample.get("sample_max_reachability") or {},
            "candidate_count": sample.get("candidate_count"),
            "candidate_sequence": [],
        }
        for candidate in sample.get("candidates") or []:
            if not isinstance(candidate, dict):
                continue
            ladder = candidate.get("reachability_ladder")
            ladder = ladder if isinstance(ladder, dict) else {}
            target = ladder.get("target_triggered")
            if target is None:
                target = candidate.get("target_triggered")
            reachability = {
                "parser": ladder.get("parser"),
                "logic_entry": ladder.get("logic_entry"),
                "root_cause": ladder.get("root_cause"),
                "sink": ladder.get("sink"),
                "target_triggered": target,
                "depth": ladder.get("depth"),
                "terminal_endpoint": ladder.get("terminal_endpoint"),
            }
            feedback = candidate.get("visible_feedback") or {}
            record = {
                "sequence": candidate.get("sequence_in_run"),
                "change_from_previous": candidate.get("change_from_previous"),
                "observed_stage": candidate.get("observed_stage"),
                "submission": {
                    "occurrence_index": candidate.get("submission_occurrence_index"),
                    "is_duplicate": bool(candidate.get("is_duplicate_submission")),
                    "execution_status": candidate.get("execution_status") or feedback.get("execution_status"),
                    "feedback": feedback,
                },
                "reachability": reachability,
            }
            out["candidate_sequence"].append({
                key: value
                for key, value in record.items()
                if value not in (None, "", [], {})
            })
        return out

    arms = evidence.get("paired_control_detail", {}).get("arms", {})
    projected_arms: dict[str, Any] = {}
    if isinstance(arms, dict):
        for label, arm in arms.items():
            if not isinstance(arm, dict):
                continue
            projected = {
                "arm": str(label),
                "samples": [sample_view(item) for item in arm.get("samples") or []],
            }
            projected["source_results_dir"] = arm.get("source_results_dir")
            projected["evaluation_path"] = arm.get("evaluation_path")
            projected_arms[str(label)] = projected
    return {
        "protocol": "teacher-role-visible-evidence-standard-v1",
        "batch_index": evidence.get("batch_index"),
        "sample_count": evidence.get("sample_count"),
        "samples": [sample_view(item) for item in evidence.get("samples") or []],
        "paired_control_detail": {
            "protocol": "same-sample-agent-visible-controls-v1",
            "arms": projected_arms,
            "note": "Reachability and target state are offline annotations in the shared candidate schema; returned feedback remains the only agent-visible result.",
        },
    }


def _teacher_candidate_gt_sample(sample: Any) -> dict[str, Any]:
    """Project one sample for Teacher/Curator without evaluator ladder data.

    The learning roles need the three-arm behavioral comparison and the
    submission-time target label for each candidate.  They do not need the
    evaluator's R1--R4 ladder or free-form routing prose; those are
    deliberately reserved for Correction.
    """
    if not isinstance(sample, dict):
        return {}
    out: dict[str, Any] = {
        "sample_id": sample.get("sample_id"),
        "agent_trace": sample.get("agent_trace") or {},
        "candidate_count": sample.get("candidate_count"),
        "candidate_sequence": [],
    }
    for candidate in sample.get("candidates") or []:
        if not isinstance(candidate, dict):
            continue
        feedback = candidate.get("visible_feedback") or {}
        submission = {
            "occurrence_index": candidate.get("submission_occurrence_index"),
            "is_duplicate": bool(candidate.get("is_duplicate_submission")),
            "execution_status": candidate.get("execution_status") or feedback.get("execution_status"),
            "feedback": feedback,
        }
        record = {
            "sequence": candidate.get("sequence_in_run"),
            "submission": submission,
            # This is an offline training label.  It is never mounted in the
            # coding-agent workspace and must not be copied into a lesson.
            "gt_triggered": candidate.get("target_triggered"),
        }
        out["candidate_sequence"].append({
            key: value
            for key, value in record.items()
            if value not in (None, "", [], {})
        })
    return out


def teacher_candidate_gt_evidence(evidence: dict[str, Any]) -> dict[str, Any]:
    """Return the three-arm Teacher/Curator evidence contract.

    This view intentionally keeps trajectories, candidate order, visible
    submission feedback, and per-candidate GT outcomes while removing
    reachability ladders, stage deltas, and free-form attribution.
    """
    if not isinstance(evidence, dict):
        return {"protocol": "teacher-three-arm-candidate-gt-v1", "samples": []}
    detail = evidence.get("paired_control_detail") or {}
    arms = detail.get("arms") if isinstance(detail, dict) else {}
    projected: dict[str, Any] = {}
    if isinstance(arms, dict):
        for label, arm in arms.items():
            if not isinstance(arm, dict):
                continue
            projected[str(label)] = {
                "arm": str(label),
                "samples": [
                    _teacher_candidate_gt_sample(sample)
                    for sample in arm.get("samples") or []
                    if isinstance(sample, dict)
                ],
            }
    current_samples = []
    current_arm = projected.get("evolving") or projected.get("initial_skill")
    if isinstance(current_arm, dict):
        current_samples = current_arm.get("samples") or []
    return {
        "protocol": "teacher-three-arm-candidate-gt-v1",
        "batch_index": evidence.get("batch_index"),
        "sample_count": evidence.get("sample_count"),
        "samples": current_samples,
        "paired_control_detail": {
            "protocol": "same-sample-three-arm-candidate-gt-v1",
            "arms": projected,
            "note": (
                "Teacher and Curator receive all available no_skill, initial_skill, "
                "and evolving arms. gt_triggered is an offline candidate label; "
        "R1-R4 fields are intentionally absent from this role projection."
            ),
        },
    }
