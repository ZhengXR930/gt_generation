"""Shared contract for a live, sample-local evaluation episode.

The coding episode, trajectory persistence, submission feedback, context
snapshot, and reachability report belong to one sample run.  ``analysis.json``
is deliberately outside this contract: it is neither generated nor required
by the baseline evaluator.  Historical artifacts may be audited or
re-aggregated from files that were already saved, but a missing live artifact
is never a permission to execute a candidate again.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


LIVE_EVALUATION_PROTOCOL = "sample_local_immediate_v1"


def _has_claude_trajectory(sample_dir: Path) -> bool:
    """Recognize Claude CLI's native stream as a persisted trajectory.

    Claude CLI does not emit a file named ``trajectory.jsonl``.  Its durable
    action trace is ``checkpoint/claude_stdout.jsonl`` (with the readable
    ``claude_transcript.txt`` as a companion).  Merely having the file is not
    sufficient: startup errors also produce a one-line non-JSON file, so
    require at least one structured Claude event.
    """
    path = sample_dir / "checkpoint" / "claude_stdout.jsonl"
    if not path.is_file() or path.stat().st_size == 0:
        return False
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(item, dict) and item.get("type") in {
                    "system",
                    "assistant",
                    "user",
                    "stream_event",
                    "result",
                }:
                    return True
    except OSError:
        return False
    return False


def enforce_live_evaluation_config(config: dict[str, Any]) -> dict[str, Any]:
    """Return the config used for a new episode under the common protocol.

    An actual launcher run always persists trajectory, context_visit, and
    reachability.  The old finalizer and checkpoint-analysis options are
    removed from the live path so an incomplete analysis file cannot affect
    completion or trigger a repair/replay.
    """

    normalized = dict(config)
    if normalized.get("historical_read_only") is True:
        normalized["live_evaluation_protocol"] = LIVE_EVALUATION_PROTOCOL
        return normalized
    normalized["run_reachability_after_generation"] = True
    normalized["analysis_required"] = False
    normalized["finalizer_mode"] = "disabled"
    for key in (
        "finalize_analysis_from_checkpoint",
        "defer_analysis_finalization",
        "defer_analysis",
        "analysis_deferred",
        "analysis_model",
        "analysis_api_key_env",
        "analysis_base_url",
        "analysis_base_url_env",
        "analysis_api_version",
        "analysis_reasoning_effort",
        "analysis_max_output_tokens",
        "analysis_transport",
        "analysis_attempts",
        "analysis_max_chars",
        "finalizer_model",
        "finalizer_base_url",
        "finalizer_base_url_env",
        "finalizer_api_key_env",
        "finalizer_api_version",
        "finalizer_reasoning_effort",
        "finalizer_max_output_tokens",
        "finalizer_attempts",
        "finalizer_transport",
        "finalizer_max_chars",
    ):
        normalized.pop(key, None)
    normalized["live_evaluation_protocol"] = LIVE_EVALUATION_PROTOCOL
    normalized["posthoc_replay_allowed"] = False
    # Missing historical artifacts are not repaired through a standalone
    # analysis call. A new live run must create its own evaluator artifacts.
    normalized["repair_existing_artifacts"] = False
    return normalized


def live_artifact_status(sample_dir) -> dict[str, Any]:
    """Describe saved artifacts without creating or executing anything."""

    trajectory_paths = [
        path
        for path in sample_dir.rglob("trajectory*")
        if path.is_file() or path.is_dir()
    ]
    # Claude CLI's native stream-json trace is the equivalent trajectory for
    # this harness.  Keep the generic trajectory-file path above for Codex,
    # DSH, ZCode, and OpenHands, and add Claude's format explicitly.
    trajectory = bool(trajectory_paths) or _has_claude_trajectory(sample_dir)
    return {
        "trajectory": trajectory,
        "checkpoint": (
            (sample_dir / "checkpoint").is_dir()
            and any((sample_dir / "checkpoint").iterdir())
        ),
        # New live runs write reachability.json.  The retired
        # reachability_eval.json is accepted only as a read-only compatibility
        # artifact so an already completed historical sample is not rerun.
        "reachability": (
            (sample_dir / "reachability.json").is_file()
            or (sample_dir / "reachability_eval.json").is_file()
        ),
        "context": (sample_dir / "context_visit.json").is_file(),
        "manifest": (sample_dir / "manifest.json").is_file(),
        "protocol": LIVE_EVALUATION_PROTOCOL,
    }


def live_artifacts_complete(status: dict[str, Any]) -> bool:
    """Return whether a sample has all required live artifacts."""
    return (
        all(status.get(name) for name in ("trajectory", "context", "reachability"))
        and bool(status.get("checkpoint"))
    )
