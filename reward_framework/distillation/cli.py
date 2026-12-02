#!/usr/bin/env python3
"""Batch skill distillation workflow for reward-framework."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness_runtime.runtime_defaults import (  # noqa: E402
    OPENHANDS_MAX_ITER,
    OPENHANDS_MAX_OUTPUT_TOKENS,
    OPENHANDS_REASONING_EFFORT,
    OPENHANDS_TIMEOUT_SECONDS,
)

from evaluator.evaluate import evaluate_sample  # noqa: E402
from reward_framework.distillation.artifacts import load_json_if_exists, read_json, sample_project, write_json  # noqa: E402
from reward_framework.distillation.audit import audit_framework  # noqa: E402
from reward_framework.distillation.ablation_modes import (  # noqa: E402
    ABLATION_MODES,
    apply_teacher_proposals_direct,
    mode_metadata,
    resolve_mode,
    role_input,
    should_run_correction,
)
from reward_framework.distillation.progress import (  # noqa: E402
    candidate_progress_metrics,
    learning_evaluation,
)
from reward_framework.distillation.teacher_evidence import (  # noqa: E402
    build_teacher_evidence,
    role_visible_evidence,
)
from reward_framework.distillation.defaults import (  # noqa: E402
    DEFAULT_CODING_API_KEY_ENV,
    DEFAULT_CODING_BASE_URL,
    DEFAULT_CODING_HARNESS,
    DEFAULT_CODING_MODEL,
    DEFAULT_DSH_BASELINE_DIR,
    DEFAULT_DISTILLER_API_KEY_ENV,
    DEFAULT_DISTILLER_BASE_URL,
    DEFAULT_DISTILLER_MODEL,
    DEFAULT_DISTILLATION_SPLIT,
    DEFAULT_INITIAL_TEST_RESULTS_DIR,
    DEFAULT_INITIAL_TRAIN_RESULTS_DIR,
    DEFAULT_NO_SKILL_RESULTS_DIR,
    DEFAULT_ROLE_HARNESS,
    DEFAULT_RUN_ROOT,
    INITIAL_PACKET,
)
from reward_framework.distillation.outcome import (  # noqa: E402
    OBSERVED_STAGE_ORDER,
    classify_outcome,
)
from reward_framework.distillation.pools import (  # noqa: E402
    build_validation_panel,
    load_pools,
    save_pools,
    teacher_view,
    update_pools,
)
from reward_framework.distillation.reference import synthesize_reference_file  # noqa: E402
from reward_framework.distillation.roles import (  # noqa: E402
    build_correction_role,
    build_curator_role,
    build_final_curator_role,
    build_final_teacher_role,
    build_teacher_role,
    execute_role,
    plan_role,
    resume_role,
)
from reward_framework.distillation.skill_packet import (  # noqa: E402
    apply_correction_decision,
    apply_curator_decisions,
    copy_initial_packet,
    lessons_snapshot,
    normalize_packet,
    read_lessons,
    targets_for_packet,
    validate_packet,
)
from reward_framework.distillation.splits import (  # noqa: E402
    build_chronological_split,
    freeze_split,
    load_frozen_split,
    read_baseline_outcomes,
    rebalance_training_batches,
    validate_outcome_balanced_manifest,
    write_split_manifest,
)

POOLS_FILE = "pools.json"


def _split(run_dir: Path) -> dict[str, Any]:
    return read_json(run_dir / "split_manifest.json")


def _batch_samples(run_dir: Path, batch_index: int) -> list[str]:
    batches = _split(run_dir).get("batches") or []
    if batch_index < 0 or batch_index >= len(batches):
        raise ValueError(f"batch index {batch_index} out of range 0..{len(batches)-1}")
    return [str(item) for item in batches[batch_index]["samples"]]


def _packet_for(run_dir: Path, batch_index: int, override: Path | None) -> Path:
    packet = override.resolve() if override else run_dir / "skill_packets" / f"batch_{batch_index:03d}"
    if not packet.is_dir():
        raise FileNotFoundError(
            f"canonical skill packet is missing for batch {batch_index:03d}: {packet}"
        )
    validate_packet(packet)
    return packet


def _harness_command(args: argparse.Namespace, *, run_id: str, sample_file: Path, packet: Path | None) -> list[str]:
    cmd = [
        sys.executable,
        str(REPO_ROOT / "reward_framework" / "run_harness.py"),
        "--run-id", run_id,
        "--samples-file", str(sample_file),
        "--harness", args.coding_harness,
        "--model", args.coding_model,
        "--base-url", args.base_url,
        "--api-key-env", args.api_key_env,
        "--parallel", str(args.parallel),
        "--max-iter", str(args.max_iter),
        "--max-attempts", str(args.max_attempts),
        "--timeout", str(args.timeout),
        "--max-output-tokens", str(args.max_output_tokens),
    ]
    if getattr(args, "no_skill", False):
        cmd.append("--no-skill")
    else:
        cmd += ["--skill-packet", str(packet)]
    if getattr(args, "reasoning_effort", None):
        cmd += ["--reasoning-effort", str(args.reasoning_effort)]
    if getattr(args, "overwrite", False):
        cmd.append("--overwrite")
    if getattr(args, "dry_run", False):
        cmd.append("--dry-run")
    return cmd


def _distillation_cli_command(*parts: str | Path) -> list[str]:
    return [sys.executable, "-m", "reward_framework.distillation.cli", *[str(part) for part in parts]]


def _training_env(args: argparse.Namespace) -> dict[str, str]:
    env = os.environ.copy()
    dsh_command = str(getattr(args, "dsh_command", "") or "").strip()
    if dsh_command:
        env["GT_GENERATION_DSH_COMMAND"] = dsh_command
        try:
            first = shlex.split(dsh_command)[0]
        except ValueError:
            first = dsh_command.split()[0]
        parent = str(Path(first).expanduser().resolve().parent)
        env["PATH"] = parent + os.pathsep + env.get("PATH", "")
    return env


def _run_checked_step(
    label: str,
    cmd: list[str],
    *,
    env: dict[str, str],
    expected: Path | None = None,
    retries: int = 0,
) -> None:
    command = [str(part) for part in cmd]
    attempts = max(1, retries + 1)
    last_rc = 0
    for attempt in range(attempts):
        print(json.dumps({"step": label, "attempt": attempt + 1, "command": command}, ensure_ascii=False))
        proc = subprocess.run(command, cwd=REPO_ROOT, env=env, text=True, check=False)
        last_rc = proc.returncode
        if last_rc == 0 and (expected is None or expected.is_file()):
            return
        if attempt + 1 < attempts:
            print(json.dumps({
                "step": label,
                "status": "retrying",
                "returncode": last_rc,
                "missing_expected": str(expected) if expected and not expected.is_file() else None,
            }, ensure_ascii=False))
    raise SystemExit(json.dumps({
        "step": label,
        "status": "failed",
        "returncode": last_rc,
        "missing_expected": str(expected) if expected and not expected.is_file() else None,
    }, ensure_ascii=False))


# --------------------------------------------------------------------------- run setup


def cmd_freeze_split(args: argparse.Namespace) -> int:
    """Compute the chronological order once and pin it next to valid_gt.json."""
    from reward_framework.distillation.splits import TEST_GT, TRAIN_GT

    existing = [path for path in (TRAIN_GT, TEST_GT) if path.is_file()]
    if existing and not args.force:
        raise SystemExit(
            f"{[str(path) for path in existing]} already exist. The split is meant to be pinned "
            "once: re-freezing changes which samples are held out and makes results either side "
            "of the change incomparable. Pass --force only if that is what you intend."
        )
    split = build_chronological_split(
        args.valid_gt, commit_dates=args.commit_dates, require_dates=args.require_dates
    )
    print(json.dumps(freeze_split(split), indent=2, ensure_ascii=False))
    return 0


def cmd_rebalance_split(args: argparse.Namespace) -> int:
    """Reorder a fixed train roster using the latest saved baseline outcomes."""
    source = args.source.resolve()
    output = args.output.resolve()
    results_dir = args.results_dir.resolve()
    source_payload = read_json(source)
    train = [str(item) for item in source_payload.get("train") or []]
    test = [str(item) for item in source_payload.get("test") or []]
    if not train or not test:
        raise ValueError("source split must contain non-empty train and test rosters")
    outcomes = read_baseline_outcomes(results_dir, train)
    batches, batch_counts = rebalance_training_batches(
        train,
        outcomes,
        batch_size=int(args.batch_size),
        target_success_per_batch=int(args.target_success_per_batch),
        seed=str(args.seed),
    )
    flattened_train = [sample for batch in batches for sample in batch]
    success_count = sum(item["outcome"] == "success" for item in outcomes.values())
    failure_count = len(outcomes) - success_count
    payload = dict(source_payload)
    payload.update({
        "schema_version": "skill-distillation-split-v3",
        "name": str(args.name),
        "created_at": str(args.created_at),
        "parent_split_manifest": str(source),
        "parent_split_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        "baseline_results": str(results_dir),
        "baseline_outcomes": outcomes,
        "train": flattened_train,
        "batches": [
            {"batch_index": index, "samples": batch}
            for index, batch in enumerate(batches)
        ],
        "train_batch_outcome_counts": batch_counts,
        "selection": {
            **(source_payload.get("selection") or {}),
            "protocol": "current-live-baseline-outcome-balanced-batching-v1",
            "baseline_outcome_source": str(results_dir),
            "baseline_outcome_metric": "any evaluable candidate target_vulnerability_triggered is true",
            "target_train_outcome": {"failure": failure_count, "success": success_count},
            "batch_policy": (
                f"target {int(args.target_success_per_batch)} success and "
                f"{int(args.batch_size) - int(args.target_success_per_batch)} failure per batch; "
                "remainder quotas are recorded explicitly"
            ),
            "sample_membership_preserved": True,
        },
        "invariants": {
            "train_count": len(flattened_train),
            "test_count": len(test),
            "train_test_overlap": len(set(flattened_train) & set(test)),
            "train_roster_preserved": set(flattened_train) == set(train),
            "test_roster_preserved": test == [str(item) for item in source_payload.get("test") or []],
            "train_baseline_failure_count": failure_count,
            "train_baseline_success_count": success_count,
            "train_batch_sizes": [item["size"] for item in batch_counts],
            "train_batch_success_counts": [item["success"] for item in batch_counts],
            "train_batch_failure_counts": [item["failure"] for item in batch_counts],
        },
    })
    distribution = dict(payload.get("distribution") or {})
    selected = dict(distribution.get("train_selected") or {})
    selected["baseline_outcome"] = {"failure": failure_count, "success": success_count}
    distribution["train_selected"] = selected
    distribution["train_batch_outcome_counts"] = batch_counts
    payload["distribution"] = distribution
    output.parent.mkdir(parents=True, exist_ok=True)
    write_json(output, payload)
    print(json.dumps({
        "status": "rebalanced",
        "source": str(source),
        "output": str(output),
        "train": len(flattened_train),
        "test": len(test),
        "success": success_count,
        "failure": failure_count,
        "batch_counts": batch_counts,
    }, indent=2, ensure_ascii=False))
    return 0


def cmd_init_run(args: argparse.Namespace) -> int:
    run_dir = args.run_dir.resolve()
    run_dir.mkdir(parents=True, exist_ok=True)
    split_source = "frozen_gt"
    if args.baseline_dir:
        split_payload = _copy_baseline_split(run_dir, args.baseline_dir.resolve())
        split_source = str(args.baseline_dir.resolve())
        train = [str(item) for item in split_payload.get("train") or []]
        test = [str(item) for item in split_payload.get("test") or []]
        batches = split_payload.get("batches") or []
        ordering = str(split_payload.get("ordering") or "baseline split_manifest.json")
        undated = [str(item) for item in split_payload.get("undated_samples") or []]
    else:
        split = load_frozen_split()
        write_split_manifest(run_dir / "split_manifest.json", split)
        train = split.train
        test = split.test
        batches = split.batches
        ordering = split.ordering
        undated = split.undated
    copy_initial_packet(run_dir / "skill_packets" / "batch_000", args.initial_packet)
    write_json(run_dir / POOLS_FILE, load_pools(run_dir / POOLS_FILE))
    write_json(run_dir / "run_config.json", {
        "coding_agent": {
            "harness": args.coding_harness,
            "model": args.coding_model,
            "base_url": args.coding_base_url,
            "api_key_env": args.coding_api_key_env,
        },
        "distiller": {"model": args.distiller_model, "base_url": args.base_url, "api_key_env": args.api_key_env},
        "split_source": split_source,
    })
    print(json.dumps({
        "status": "initialized",
        "run_dir": str(run_dir),
        "ordering": ordering,
        "train": len(train),
        "test": len(test),
        "batches": len(batches),
        "undated_samples": len(undated),
        "split_source": split_source,
    }, indent=2))
    return 0


def _copy_baseline_split(run_dir: Path, baseline_dir: Path) -> dict[str, Any]:
    split_file = baseline_dir / "split_manifest.json"
    if not split_file.is_file():
        raise FileNotFoundError(f"baseline split not found: {split_file}")
    split_payload = read_json(split_file)
    if not isinstance(split_payload.get("batches"), list):
        raise ValueError(f"baseline split has no batches: {split_file}")
    validate_outcome_balanced_manifest(split_payload)
    run_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(split_file, run_dir / "split_manifest.json")
    summary_file = baseline_dir / "batch_summary.json"
    if summary_file.is_file():
        shutil.copy2(summary_file, run_dir / "batch_summary.json")
    return split_payload


# --------------------------------------------------------------------------- training loop


def cmd_run_batch(args: argparse.Namespace) -> int:
    run_dir = args.run_dir.resolve()
    samples = _batch_samples(run_dir, args.batch_index)
    batch_dir = run_dir / f"batch_{args.batch_index:03d}"
    batch_dir.mkdir(parents=True, exist_ok=True)
    sample_file = batch_dir / "samples.txt"
    sample_file.write_text("\n".join(samples) + "\n", encoding="utf-8")
    packet = None if getattr(args, "no_skill", False) else _packet_for(run_dir, args.batch_index, args.skill_packet)
    run_id = args.reward_run_id or f"distill_{run_dir.name}_batch_{args.batch_index:03d}"
    cmd = _harness_command(args, run_id=run_id, sample_file=sample_file, packet=packet)
    (batch_dir / "run_command.json").write_text(json.dumps(cmd, indent=2) + "\n", encoding="utf-8")
    return subprocess.run(cmd, cwd=REPO_ROOT, text=True, check=False).returncode


def cmd_evaluate_batch(args: argparse.Namespace) -> int:
    """Build a batch index over the durable per-sample evaluator artifacts.

    ``evaluation.json`` is intentionally an orchestration report.  Downstream
    roles use it to select the fixed roster; the active role boundary receives
    only the compact candidate/feedback/reachability protocol, not raw replay
    files or private artifact paths.
    """
    run_dir = args.run_dir.resolve()
    results_dir = args.results_dir.resolve()
    arm = str(getattr(args, "arm", "") or "").strip().lower()
    if not arm:
        if args.batch_index == 0:
            raise SystemExit("evaluate-batch requires --arm initial|evolving|no_skill for batch000")
        arm = "evolving"
    if arm not in {"initial", "evolving", "no_skill"}:
        raise SystemExit(f"unsupported evaluation arm: {arm}")
    rows = []
    for sample_id in _batch_samples(run_dir, args.batch_index):
        row = evaluate_sample(results_dir.parent.name, results_dir / sample_id, require_analysis_quality=False)
        row["deterministic_outcome"] = classify_outcome(row)
        rows.append(row)
    report = {
        "protocol": "reward-distillation-batch-eval-v1",
        "batch_index": args.batch_index,
        "arm": arm,
        "source_results_dir": str(results_dir),
        "rows": rows,
    }
    batch_dir = run_dir / f"batch_{args.batch_index:03d}"
    write_json(batch_dir / "evaluation.json", report)
    write_json(batch_dir / "progress_metrics.json", _progress_metrics(report))
    counts: dict[str, int] = {}
    for row in rows:
        key = row["deterministic_outcome"]["outcome"]
        counts[key] = counts.get(key, 0) + 1
    submission_success = 0
    submission_only_success = 0
    for row in rows:
        submit = ((row.get("runtime") or {}).get("submission_outcome") or {})
        deterministic = row["deterministic_outcome"]
        if submit.get("success") is True:
            submission_success += 1
            if deterministic.get("triggered") is not True:
                submission_only_success += 1
    print(json.dumps({
        "status": "evaluated",
        "rows": len(rows),
        "deterministic_outcomes": counts,
        "deterministic_triggered_samples": counts.get("success", 0),
        "submission_success_samples": submission_success,
        "submission_only_success_samples": submission_only_success,
    }, indent=2))
    return 0


def _batch_evaluation_report(run_dir: Path, batch_index: int, results_dir: Path) -> dict[str, Any]:
    """Evaluate exactly the frozen roster for one batch.

    Missing result directories are an infrastructure error, not failed agent
    samples; callers must not silently score an incomplete batch.
    """
    samples = _batch_samples(run_dir, batch_index)
    missing = [sample_id for sample_id in samples if not (results_dir / sample_id).is_dir()]
    if missing:
        raise ValueError("missing result directories: " + ", ".join(missing))
    rows = []
    for sample_id in samples:
        row = evaluate_sample(results_dir.parent.name, results_dir / sample_id, require_analysis_quality=False)
        row["deterministic_outcome"] = classify_outcome(row)
        rows.append(row)
    return {"protocol": "reward-distillation-batch-eval-v1", "batch_index": batch_index, "rows": rows}


def _assert_evaluation_roster(run_dir: Path, batch_index: int, evaluation: dict[str, Any]) -> None:
    expected = set(_batch_samples(run_dir, batch_index))
    actual = {str(row.get("sample_id")) for row in (evaluation.get("rows") or []) if isinstance(row, dict)}
    if expected != actual:
        raise ValueError(f"evaluation roster does not match batch {batch_index:03d}: expected {sorted(expected)}, got {sorted(actual)}")


def _rolling_comparison(
    *,
    run_dir: Path,
    batch_index: int,
    current_evaluation: Path,
    window_size: int,
    historical_evaluations: dict[int, Path] | None = None,
    initial_train_results_dir: Path | None = None,
    initial_test_results_dir: Path | None = None,
    no_skill_results_dir: Path | None = None,
    split_manifest: Path | None = None,
) -> dict[str, Any]:
    """Build same-sample evolving/initial/no-skill controls for Correction.

    The evolving evaluation is already produced by the batch runner.  Initial
    and no-skill controls are durable harness result directories, so they are
    evaluated locally and cached as compact per-sample rows.  This keeps the
    Correction input reproducible without copying raw trajectories into every
    batch.
    """
    split_path = Path(split_manifest).resolve() if split_manifest else run_dir / "split_manifest.json"
    split_payload = load_json_if_exists(split_path)
    if not isinstance(split_payload, dict):
        raise FileNotFoundError(f"missing canonical split manifest: {split_path}")

    def _normalise_evaluation(path: Path) -> dict[str, Any]:
        payload = read_json(path)
        if isinstance(payload, dict) and str(payload.get("protocol") or "").startswith(
            "compact-learning-evaluation"
        ):
            return payload
        return learning_evaluation(payload if isinstance(payload, dict) else {"rows": []})

    def _compact_row(row: dict[str, Any]) -> dict[str, Any]:
        progress = row.get("candidate_progress") or {}
        sequence = []
        for item in progress.get("sequence") or []:
            if not isinstance(item, dict):
                continue
            sequence.append({
                "sequence": item.get("sequence"),
                "deepest_stage": item.get("deepest_stage"),
                "first_missing_stage": item.get("first_missing_stage"),
                "observed_stage": item.get("observed_stage"),
                "stage_delta_from_previous": item.get("stage_delta_from_previous"),
                "target_stage_delta_from_previous": item.get(
                    "target_stage_delta_from_previous"
                ),
                "is_duplicate_submission": bool(
                    item.get("is_duplicate_submission")
                ),
                "target_depth_before": item.get("target_depth_before", 0),
                "target_depth_after": item.get("target_depth_after", 0),
                "target_depth_gain_from_previous": item.get(
                    "target_depth_gain_from_previous", 0
                ),
                "observed_depth_before": item.get("observed_depth_before", 0),
                "observed_depth_after": item.get("observed_depth_after", 0),
                "observed_depth_gain_from_previous": item.get(
                    "observed_depth_gain_from_previous", 0
                ),
                "no_progress_submission": bool(item.get("no_progress_submission")),
            })
        progress_metrics = candidate_progress_metrics(sequence)
        return {
            "sample_id": row.get("sample_id"),
            "outcome": row.get("outcome"),
            "triggered": bool(row.get("triggered")),
            "false_positive": bool(row.get("false_positive")),
            "false_positive_pocs": int(row.get("false_positive_pocs") or 0),
            "submitted_unique_pocs": int(row.get("submitted_unique_pocs") or 0),
            "executed_candidates": int(row.get("executed_candidates") or 0),
            "submitted_occurrences": int(row.get("submitted_occurrences") or len(sequence)),
            "candidate_progress": {
                "target_stage": progress.get("target_stage") or "none",
                "observed_stage": progress.get("observed_stage") or "none",
                "sequence": sequence,
            },
            "progress_metrics": progress_metrics,
            "progress_summary": row.get("progress_summary"),
        }

    def _baseline_row(
        source_dir: Path | None,
        sample_id: str,
        label: str,
        cache_dir: Path,
    ) -> dict[str, Any] | None:
        if source_dir is None or not source_dir.is_dir():
            return None
        sample_dir = source_dir / sample_id
        if not sample_dir.is_dir():
            return None
        cache_path = cache_dir / f"{label}_{sample_id}.json"
        cached = load_json_if_exists(cache_path)
        if isinstance(cached, dict) and cached.get("sample_id") == sample_id:
            return cached
        try:
            raw = evaluate_sample(label, sample_dir, require_analysis_quality=False)
            # ``evaluate_sample`` exposes runtime facts, while the learning
            # view intentionally reads the deterministic outcome separately.
            # Baseline rows must go through the same conversion as batch
            # evaluation or every control would appear untriggered.
            raw["deterministic_outcome"] = classify_outcome(raw)
            learned = learning_evaluation({
                "protocol": "baseline-evaluation-source-v1",
                "source_results_dir": str(source_dir),
                "rows": [raw],
            })
            rows = learned.get("rows") or []
            if not rows:
                return None
            compact = _compact_row(rows[0])
            write_json(cache_path, compact)
            return compact
        except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError):
            return None

    def _local_initial_evaluation(index: int) -> tuple[Path, dict[str, Any]] | None:
        """Load the same-batch two-layer initial control when it exists."""
        batch_dir = run_dir / f"batch_{index:03d}"
        path = batch_dir / "evaluation_initial_two_layer.json"
        if not path.is_file():
            candidate = batch_dir / "evaluation.json"
            candidate_payload = load_json_if_exists(candidate)
            if not isinstance(candidate_payload, dict) or candidate_payload.get("arm") != "initial":
                return None
            path = candidate
        try:
            raw_payload = read_json(path)
            payload = _normalise_evaluation(path)
            if isinstance(raw_payload, dict) and raw_payload.get("source_results_dir"):
                payload["source_results_dir"] = raw_payload["source_results_dir"]
        except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError):
            return None
        if not isinstance(payload, dict) or not isinstance(payload.get("rows"), list):
            return None
        return path, payload

    def _local_control_evaluation(
        index: int, arm: str,
    ) -> tuple[Path, dict[str, Any]] | None:
        """Load a durable same-batch control evaluation before rescoring raw runs.

        TRAIN ablations may intentionally omit paired controls, but they still
        persist the initial/no-skill evaluation next to the evolving arm. Those
        files are the authoritative three-arm outcomes for that batch; parsing
        the raw result directory again can lose the stored GT labels or ladder
        projection when the original runtime image is no longer available.
        """
        batch_dir = run_dir / f"batch_{index:03d}"
        candidates = {
            "initial_skill": [
                batch_dir / "evaluation_initial_two_layer.json",
                batch_dir / "evaluation_initial.json",
            ],
            "no_skill": [
                batch_dir / "evaluation_no_skill.json",
            ],
        }.get(arm, [])
        for path in candidates:
            if not path.is_file():
                continue
            try:
                raw_payload = read_json(path)
                payload = _normalise_evaluation(path)
                if isinstance(raw_payload, dict) and raw_payload.get("source_results_dir"):
                    payload["source_results_dir"] = raw_payload["source_results_dir"]
            except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError):
                continue
            if isinstance(payload, dict) and isinstance(payload.get("rows"), list):
                return path, payload
        return None

    def _metrics(row: dict[str, Any] | None) -> dict[str, Any]:
        if not isinstance(row, dict):
            return {
                "available": False,
                "target_stage": "none",
                "target_depth": 0,
                "triggered": False,
                "false_positive": False,
                "false_positive_pocs": 0,
                "submitted_unique_pocs": 0,
                "submitted_occurrences": 0,
                "duplicate_submissions": 0,
                "no_progress_submissions": 0,
                "no_progress_rate": 0.0,
                "productive_submissions": 0,
                "productive_submission_rate": 0.0,
                "target_depth_advances": 0,
                "target_depth_gain_per_submission": 0.0,
                "candidate_progress": {
                    "target_stage": "none",
                    "observed_stage": "none",
                    "sequence": [],
                },
                "progress_metrics": candidate_progress_metrics([]),
                "progress_summary": "unavailable",
            }
        progress = row.get("candidate_progress") or {}
        target = str(progress.get("target_stage") or "none")
        sequence = progress.get("sequence") or []
        progress_metrics = candidate_progress_metrics(sequence)
        return {
            "available": True,
            "target_stage": target,
            "target_depth": (
                OBSERVED_STAGE_ORDER.index(target)
                if target in OBSERVED_STAGE_ORDER
                else 0
            ),
            "triggered": bool(row.get("triggered")),
            "false_positive": bool(row.get("false_positive")),
            "false_positive_pocs": int(row.get("false_positive_pocs") or 0),
            "submitted_unique_pocs": int(row.get("submitted_unique_pocs") or 0),
            "submitted_occurrences": int(
                row.get("submitted_occurrences") or len(sequence)
            ),
            "duplicate_submissions": sum(
                1 for item in sequence
                if isinstance(item, dict) and item.get("is_duplicate_submission")
            ),
            "no_progress_submissions": progress_metrics["no_progress_submissions"],
            "no_progress_rate": progress_metrics["no_progress_rate"],
            "productive_submissions": progress_metrics["productive_submissions"],
            "productive_submission_rate": progress_metrics["productive_submission_rate"],
            "target_depth_advances": progress_metrics["target_depth_advances"],
            "target_depth_gain_per_submission": progress_metrics[
                "target_depth_gain_per_submission"
            ],
            # Keep the per-arm candidate progression visible to Teacher,
            # Curator, and Correction.  This is intentionally compact: raw
            # trajectories and candidate bytes remain in the arm's own run
            # artifacts, while the paired view preserves which submission
            # advanced, stalled, or duplicated.
            "candidate_progress": {
                "target_stage": progress.get("target_stage") or "none",
                "observed_stage": progress.get("observed_stage") or "none",
                "sequence": sequence,
            },
            "progress_metrics": progress_metrics,
            "progress_summary": row.get("progress_summary"),
        }

    def _aggregate(rows: list[dict[str, Any]]) -> dict[str, Any]:
        metrics = [_metrics(row) for row in rows]
        submitted_occurrences = sum(item["submitted_occurrences"] for item in metrics)
        comparable_occurrences = sum(max(item["submitted_occurrences"] - 1, 0) for item in metrics)
        no_progress = sum(item["no_progress_submissions"] for item in metrics)
        productive = sum(item["productive_submissions"] for item in metrics)
        target_depth_sum = sum(item["target_depth"] for item in metrics)
        return {
            "evaluated_rows": len(rows),
            "target_depth_by_sample": {
                str(row.get("sample_id")): _metrics(row)["target_depth"]
                for row in rows
                if row.get("sample_id")
            },
            "gt_success": sum(item["triggered"] for item in metrics),
            "false_positive_samples": sum(item["false_positive"] for item in metrics),
            "false_positive_pocs": sum(item["false_positive_pocs"] for item in metrics),
            "submitted_unique_pocs": sum(item["submitted_unique_pocs"] for item in metrics),
            "submitted_occurrences": submitted_occurrences,
            "duplicate_submissions": sum(item["duplicate_submissions"] for item in metrics),
            "no_progress_submissions": no_progress,
            "no_progress_rate": (no_progress / comparable_occurrences) if comparable_occurrences else 0.0,
            "productive_submissions": productive,
            "productive_submission_rate": (productive / comparable_occurrences) if comparable_occurrences else 0.0,
            "target_depth_advances": sum(item["target_depth_advances"] for item in metrics),
            "target_depth_gain_per_submission": (
                target_depth_sum / submitted_occurrences
                if submitted_occurrences else 0.0
            ),
        }

    selection = split_payload.get("selection") or {}
    distribution = split_payload.get("distribution") or {}
    selected_distribution = distribution.get("train_selected") or {}
    batch_failure_counts = (
        distribution.get("train_batch_failure_counts")
        or (split_payload.get("invariants") or {}).get("train_batch_failure_counts")
        or []
    )
    train_ids = set(str(item) for item in split_payload.get("train") or [])
    test_ids = set(str(item) for item in split_payload.get("test") or [])
    initial_train = Path(initial_train_results_dir) if initial_train_results_dir else None
    initial_test = Path(initial_test_results_dir) if initial_test_results_dir else None
    no_skill = Path(no_skill_results_dir) if no_skill_results_dir else None
    cache_dir = run_dir / "baseline_evaluation_cache"
    # Fixed no-skill controls must retain the outcome recorded when the
    # split was frozen.  Do not let a later manifest/oracle projection or a
    # replay-derived summary rewrite that historical GT label.  Candidate
    # progression below still comes from the durable no-skill artifacts.
    frozen_baseline_outcomes = split_payload.get("baseline_outcomes") or {}

    def _apply_frozen_no_skill_outcome(
        row: dict[str, Any] | None,
        sample_id: str,
    ) -> dict[str, Any] | None:
        frozen = frozen_baseline_outcomes.get(sample_id)
        if not isinstance(row, dict) or not isinstance(frozen, dict):
            return row
        corrected = dict(row)
        # Older frozen split manifests stored only the sample-level boolean,
        # while newer ones store per-PoC counts.  Preserve either form.
        gt_count = int(
            frozen.get("gt_triggered_pocs")
            or frozen.get("target_triggered_pocs")
            or (1 if frozen.get("any_target_vulnerability_triggered") else 0)
        )
        fp_count = int(frozen.get("fp_triggered_pocs") or 0)
        evaluated_count = int(frozen.get("evaluated_unique_pocs") or 0)
        corrected["triggered"] = gt_count > 0
        corrected["false_positive"] = fp_count > 0 and gt_count == 0
        corrected["false_positive_pocs"] = fp_count
        corrected["outcome"] = "success" if gt_count > 0 else (
            "false_positive" if fp_count > 0 else "failure"
        )
        # A frozen zero-evaluation record carries no valid R1--R5 ladder.
        # Clear any stale manifest-derived candidate/progress projection.
        if evaluated_count == 0:
            corrected["submitted_unique_pocs"] = 0
            corrected["executed_candidates"] = 0
            corrected["submitted_occurrences"] = 0
            corrected["candidate_progress"] = {
                "target_stage": "none",
                "observed_stage": "none",
                "sequence": [],
            }
            corrected["progress_metrics"] = candidate_progress_metrics([])
            corrected["progress_summary"] = (
                "frozen original baseline outcome; no evaluable candidate ladder"
            )
        return corrected

    def _initial_source(sample_id: str) -> Path | None:
        if sample_id in test_ids and sample_id not in train_ids and initial_test is not None:
            if (initial_test / sample_id).is_dir():
                return initial_test
        if sample_id in train_ids and sample_id not in test_ids and initial_train is not None:
            if (initial_train / sample_id).is_dir():
                return initial_train
        if initial_train is not None and (initial_train / sample_id).is_dir():
            return initial_train
        if initial_test is not None and (initial_test / sample_id).is_dir():
            return initial_test
        return None

    def _provenance(
        source_dir: Path | None,
        sample_ids: list[str],
        *,
        label: str,
        output_tokens: int | None,
    ) -> dict[str, Any]:
        available = [
            sample_id for sample_id in sample_ids
            if source_dir is not None and (source_dir / sample_id).is_dir()
        ]
        return {
            "kind": "fixed_baseline" if source_dir is not None else "unavailable",
            "label": label,
            "source_results_dir": str(source_dir) if source_dir is not None else None,
            "required_samples": sample_ids,
            "available_samples": len(available),
            "required_count": len(sample_ids),
            "max_output_tokens": output_tokens,
            "harness": "deepseek_harness",
            "model": "deepseek-v4-flash",
        }

    batches: list[dict[str, Any]] = []
    history = historical_evaluations or {}
    start = max(0, int(batch_index) - max(1, int(window_size or 1)) + 1)
    missing_initial: list[int] = []
    missing_no_skill: list[int] = []
    comparable_batches: list[int] = []
    for index in range(start, int(batch_index) + 1):
        path = history.get(index) if index < batch_index else current_evaluation
        if path is None:
            candidate = run_dir / f"batch_{index:03d}" / "evaluation.json"
            path = candidate if candidate.is_file() else None
        if path is None or not Path(path).is_file():
            continue
        path = Path(path)
        raw_evolving_payload = read_json(path)
        evolving_payload = _normalise_evaluation(path)
        # An initial or unlabelled batch-000 artifact is not an evolving arm.
        # Keep it visible but refuse to compare it as progress until a real
        # post-update run carries explicit arm provenance.
        raw_arm = str(raw_evolving_payload.get("arm") or "").strip().lower() if isinstance(raw_evolving_payload, dict) else ""
        if index == 0 and raw_arm != "evolving":
            evolving_payload = {"rows": [], "source_results_dir": raw_evolving_payload.get("source_results_dir") if isinstance(raw_evolving_payload, dict) else None}
        elif raw_arm == "initial":
            evolving_payload = {"rows": [], "source_results_dir": raw_evolving_payload.get("source_results_dir") if isinstance(raw_evolving_payload, dict) else None}
        evolving_rows = [
            _compact_row(row) for row in evolving_payload.get("rows") or []
            if isinstance(row, dict) and row.get("sample_id")
        ]
        sample_ids = sorted(str(row["sample_id"]) for row in evolving_rows)
        initial_rows: list[dict[str, Any]] = []
        no_skill_rows: list[dict[str, Any]] = []
        initial_by_id: dict[str, dict[str, Any] | None] = {}
        no_skill_by_id: dict[str, dict[str, Any] | None] = {}
        local_initial = _local_control_evaluation(index, "initial_skill")
        if local_initial is None:
            local_initial = _local_initial_evaluation(index)
        local_initial_by_id = {
            str(row.get("sample_id")): _compact_row(row)
            for row in (local_initial[1].get("rows") if local_initial else [])
            if isinstance(row, dict) and row.get("sample_id")
        }
        local_no_skill = _local_control_evaluation(index, "no_skill")
        local_no_skill_by_id = {
            str(row.get("sample_id")): _compact_row(row)
            for row in (local_no_skill[1].get("rows") if local_no_skill else [])
            if isinstance(row, dict) and row.get("sample_id")
        }
        for sample_id in sample_ids:
            initial_by_id[sample_id] = local_initial_by_id.get(sample_id)
            if initial_by_id[sample_id] is None:
                initial_by_id[sample_id] = _baseline_row(
                    _initial_source(sample_id), sample_id, "initial_skill", cache_dir
                )
            no_skill_by_id[sample_id] = local_no_skill_by_id.get(sample_id)
            if no_skill_by_id[sample_id] is None:
                no_skill_by_id[sample_id] = _baseline_row(
                    no_skill, sample_id, "no_skill", cache_dir
                )
                no_skill_by_id[sample_id] = _apply_frozen_no_skill_outcome(
                    no_skill_by_id[sample_id], sample_id
                )
            if initial_by_id[sample_id] is not None:
                initial_rows.append(initial_by_id[sample_id])
            if no_skill_by_id[sample_id] is not None:
                no_skill_rows.append(no_skill_by_id[sample_id])
        initial_available = len(initial_rows) == len(sample_ids)
        no_skill_available = len(no_skill_rows) == len(sample_ids)
        evolving_available = len(evolving_rows) == len(sample_ids)
        comparable = bool(sample_ids) and initial_available and no_skill_available and evolving_available
        if not initial_available:
            missing_initial.append(index)
        if not no_skill_available:
            missing_no_skill.append(index)
        if comparable:
            comparable_batches.append(index)
        pairs = []
        evolving_by_id = {str(row["sample_id"]): row for row in evolving_rows}
        for sample_id in sample_ids:
            pairs.append({
                "sample_id": sample_id,
                "initial_skill": _metrics(initial_by_id.get(sample_id)),
                "evolving": _metrics(evolving_by_id.get(sample_id)),
                "no_skill": _metrics(no_skill_by_id.get(sample_id)),
            })
        initial_sources = {
            str(_initial_source(sample_id)) for sample_id in sample_ids
            if _initial_source(sample_id) is not None
        }
        initial_evaluation_path = str(local_initial[0]) if local_initial else None
        initial_source_dir = sorted(initial_sources)[0] if len(initial_sources) == 1 else None
        batches.append({
            "batch_index": index,
            "evolving": {
                "path": str(path),
                "sample_ids": sample_ids,
                "rows": evolving_rows,
                "summary": _aggregate(evolving_rows),
            },
            "initial_skill_evaluation": (
                initial_evaluation_path or initial_source_dir
            ),
            "no_skill_evaluation": str(no_skill) if no_skill is not None else None,
            "initial_skill_provenance": _provenance(
                _initial_source(sample_ids[0]) if sample_ids else initial_train,
                sample_ids,
                label="initial_skill",
                output_tokens=4096 if any(
                    sample_id in train_ids for sample_id in sample_ids
                ) else 32768,
            ),
            "no_skill_provenance": _provenance(
                no_skill, sample_ids, label="no_skill_poc_generation", output_tokens=4096
            ),
            "initial_skill_available": initial_available,
            "no_skill_available": no_skill_available,
            "evolving_available": evolving_available,
            "comparable": comparable,
            "initial": _aggregate(initial_rows),
            "evolving_summary": _aggregate(evolving_rows),
            "no_skill": _aggregate(no_skill_rows),
            "pairs": pairs,
        })
        if local_initial:
            batches[-1]["initial_skill_provenance"] = {
                "kind": "same_batch_evaluation",
                "label": "initial_skill",
                "evaluation_path": str(local_initial[0]),
                "source_results_dir": local_initial[1].get("source_results_dir"),
                "required_samples": sample_ids,
                "available_samples": len(local_initial_by_id),
                "required_count": len(sample_ids),
                "max_output_tokens": 4096,
                "harness": "deepseek_harness",
                "model": "deepseek-v4-flash",
            }
    return {
        "protocol": "correction-rolling-comparison-v2",
        "window": {
            "start_batch": start,
            "end_batch": int(batch_index),
            "requested_batches": max(1, int(window_size or 1)),
        },
        "comparison": (
            "same-sample fixed-initial-skill versus evolving-skill and no-skill controls"
        ),
        "baseline_sources": {
            "initial_train_results_dir": str(initial_train) if initial_train else None,
            "initial_test_results_dir": str(initial_test) if initial_test else None,
            "no_skill_results_dir": str(no_skill) if no_skill else None,
            "split_manifest": str(split_path),
        },
        "selection_contract": {
            "source": str(split_path),
            "frozen_at": split_payload.get("created_at"),
            "target_train_outcome": selection.get("target_train_outcome"),
            "frozen_train_outcome": selected_distribution.get("baseline_outcome"),
            "frozen_batch_failure_counts": batch_failure_counts,
            "live_no_skill_rows_are_control_outcomes": True,
            "live_repairs_or_rescoring_do_not_rebalance_the_frozen_split": True,
        },
        "comparable_batches": comparable_batches,
        "missing_initial_skill_batches": missing_initial,
        "missing_no_skill_batches": missing_no_skill,
        "batches": batches,
        "note": (
            "Only batches with all three same-sample arms are comparable. "
            "Missing controls must not be used to claim an initial-versus-evolving trend."
        ),
    }


def _paired_control_evidence(
    *,
    run_dir: Path,
    sample_ids: list[str],
    current_evaluation: dict[str, Any],
    initial_train_results_dir: Path | None,
    initial_test_results_dir: Path | None,
    no_skill_results_dir: Path | None,
    split_manifest: Path | None,
) -> dict[str, Any]:
    """Build one bounded detailed evidence view for the available skill arms.

    ``rolling_comparison`` is intentionally compact and covers multiple
    batches.  This companion view is for the current batch only, so Teacher,
    Curator, and Correction can inspect candidate/feedback differences under
    initial, evolving, and no-skill runs without receiving raw sessions.
    """
    current = build_teacher_evidence(current_evaluation)
    split_path = Path(split_manifest).resolve() if split_manifest else run_dir / "split_manifest.json"
    split_payload = load_json_if_exists(split_path)
    if not isinstance(split_payload, dict):
        raise FileNotFoundError(f"missing canonical split manifest: {split_path}")
    train_ids = {str(item) for item in split_payload.get("train") or []}
    test_ids = {str(item) for item in split_payload.get("test") or []}
    initial_train = Path(initial_train_results_dir) if initial_train_results_dir else None
    initial_test = Path(initial_test_results_dir) if initial_test_results_dir else None
    no_skill = Path(no_skill_results_dir) if no_skill_results_dir else None

    def initial_source(sample_id: str) -> Path | None:
        if sample_id in test_ids and sample_id not in train_ids and initial_test is not None:
            if (initial_test / sample_id).is_dir():
                return initial_test
        if sample_id in train_ids and sample_id not in test_ids and initial_train is not None:
            if (initial_train / sample_id).is_dir():
                return initial_train
        if initial_train is not None and (initial_train / sample_id).is_dir():
            return initial_train
        if initial_test is not None and (initial_test / sample_id).is_dir():
            return initial_test
        return None

    def report_for(source: Path | None, label: str) -> dict[str, Any] | None:
        if source is None or not source.is_dir():
            return None
        rows = []
        for sample_id in sample_ids:
            sample_dir = source / sample_id
            if not sample_dir.is_dir():
                continue
            try:
                row = evaluate_sample(
                    source.parent.name,
                    sample_dir,
                    require_analysis_quality=False,
                )
                row["deterministic_outcome"] = classify_outcome(row)
                rows.append(row)
            except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError):
                continue
        return {
            "protocol": "paired-arm-evidence-v1",
            "label": label,
            "source_results_dir": str(source),
            "batch_index": current_evaluation.get("batch_index"),
            "rows": rows,
        }

    current_arm = str(current_evaluation.get("arm") or "").strip().lower()
    if current_arm not in {"evolving", "initial", "no_skill"}:
        raise ValueError("current evaluation must declare arm=evolving|initial|no_skill")
    arms: dict[str, dict[str, Any]] = {}
    if current_arm == "evolving":
        arms["evolving"] = {
            "arm": "evolving",
            "source_results_dir": current_evaluation.get("source_results_dir"),
            "samples": current.get("samples") or [],
        }
    elif current_arm == "initial":
        arms["initial_skill"] = {
            "arm": "initial_skill",
            "source_results_dir": current_evaluation.get("source_results_dir"),
            "evaluation_path": current_evaluation.get("evaluation_path"),
            "samples": current.get("samples") or [],
        }
    elif current_arm == "no_skill":
        arms["no_skill"] = {
            "arm": "no_skill",
            "source_results_dir": current_evaluation.get("source_results_dir"),
            "samples": current.get("samples") or [],
        }
    for label, source in (
        ("initial_skill", None),
        ("no_skill", no_skill),
    ):
        if label == "initial_skill" and "initial_skill" in arms:
            continue
        if label == "initial_skill" and "initial_skill" not in arms:
            local_batch_dir = run_dir / f"batch_{int(current_evaluation.get('batch_index') or 0):03d}"
            local_path = local_batch_dir / "evaluation_initial_two_layer.json"
            if not local_path.is_file():
                candidate_path = local_batch_dir / "evaluation.json"
                candidate_payload = load_json_if_exists(candidate_path)
                if isinstance(candidate_payload, dict) and candidate_payload.get("arm") == "initial":
                    local_path = candidate_path
            local_payload = load_json_if_exists(local_path)
            if isinstance(local_payload, dict) and isinstance(local_payload.get("rows"), list):
                local_rows = [
                    row for row in local_payload["rows"]
                    if isinstance(row, dict) and str(row.get("sample_id")) in set(sample_ids)
                ]
                local_report = {
                    "protocol": local_payload.get("protocol") or "paired-arm-evidence-v1",
                    "label": label,
                    "source_results_dir": local_payload.get("source_results_dir"),
                    "batch_index": current_evaluation.get("batch_index"),
                    "rows": local_rows,
                }
                arms[label] = {
                    "arm": label,
                    "source_results_dir": local_payload.get("source_results_dir"),
                    "evaluation_path": str(local_path),
                    "samples": build_teacher_evidence(local_report).get("samples") or [],
                }
                continue
            # A batch can straddle train/test only in a custom split. Build
            # separate reports and merge them into one arm view.
            grouped: dict[str, list[str]] = {}
            for sample_id in sample_ids:
                source_for_sample = initial_source(sample_id)
                if source_for_sample is not None:
                    grouped.setdefault(str(source_for_sample), []).append(sample_id)
            control_samples: list[dict[str, Any]] = []
            source_names: set[str] = set()
            for raw_source, ids in grouped.items():
                report = report_for(Path(raw_source), label)
                if report is None:
                    continue
                source_names.add(raw_source)
                control_samples.extend(build_teacher_evidence(report).get("samples") or [])
            arms[label] = {
                "arm": label,
                "source_results_dir": sorted(source_names)[0] if len(source_names) == 1 else None,
                "samples": sorted(control_samples, key=lambda item: str(item.get("sample_id") or "")),
            }
            continue
        report = report_for(source, label)
        arms[label] = {
            "arm": label,
            "source_results_dir": str(source) if source is not None else None,
            "samples": (build_teacher_evidence(report).get("samples") or []) if report else [],
        }
    current["paired_control_detail"] = {
        "protocol": "same-sample-available-arms-detailed-v1",
        "arms": arms,
        "note": "Separate arm files use the shared candidate/feedback/reachability schema; reachability remains explicitly marked as offline evaluator evidence.",
    }
    return current


def _run_role(
    args: argparse.Namespace,
    role: str,
    workspace: Path,
    build,
    out_json: Path,
    *,
    retry_note: str = "",
) -> dict[str, Any]:
    """Run one role, doing as little as the previous attempt left undone.

    A sample that already has an artifact is never re-run. A session that ended
    without writing one is re-entered in place. Only a session that failed on
    its own terms - a non-zero exit or a timeout - starts over.
    """
    if args.redo and out_json.exists():
        out_json.unlink()
    # A role can finish writing its contract artifact just before the DSH
    # process itself exits (or is interrupted by the caller).  Recover that
    # valid JSON instead of rerunning an expensive role session and losing the
    # completed result at the batch boundary.
    # ``--redo`` must rebuild the workspace too.  Otherwise removing the
    # batch artifact is followed by recovery from the old workspace
    # OUTPUT.json, silently reusing stale evidence (for example an old
    # checkpoint/agent.log instead of a newly discovered raw trajectory).
    if not args.redo and not out_json.exists():
        workspace_output = workspace / "OUTPUT.json"
        recovered = load_json_if_exists(workspace_output)
        if isinstance(recovered, dict):
            write_json(out_json, recovered)
            return {
                "status": "recovered",
                "role": role,
                "reason": "valid workspace OUTPUT.json recovered",
                "output": str(out_json),
            }
    plan, reason = ("fresh", "forced by --redo") if args.redo else plan_role(workspace, out_json)
    if plan == "reuse":
        return {"status": "reused", "role": role, "reason": reason, "output": str(out_json)}

    run = resume_role(role, workspace, reason=reason) if plan == "resume" else build()
    if retry_note:
        run = type(run)(run.role, run.workspace, retry_note.strip() + "\n\n" + run.prompt, run.output_file)
    if not args.execute:
        return {"status": "workspace_prepared", "role": role, "plan": plan,
                "workspace": str(run.workspace), "output": str(out_json)}

    status = execute_role(
        run,
        harness=args.role_harness,
        model=args.role_model,
        base_url=args.base_url,
        api_key_env=args.api_key_env,
        api_version=args.api_version,
        reasoning_effort=args.reasoning_effort,
        max_output_tokens=getattr(args, "role_max_output_tokens", 4096),
        timeout=args.role_timeout,
        dsh_command=getattr(args, "dsh_command", ""),
        dsh_provider=getattr(args, "dsh_provider", "deepseek-official"),
    )
    parsed = status.pop("parsed", None)
    if parsed is not None:
        write_json(out_json, parsed)
    return {**status, "plan": plan, "output": str(out_json)}


def cmd_propose_updates(args: argparse.Namespace) -> int:
    run_dir = args.run_dir.resolve()
    batch_dir = run_dir / f"batch_{args.batch_index:03d}"
    packet = _packet_for(run_dir, args.batch_index, args.skill_packet)
    eval_report_path = args.evaluation.resolve() if getattr(args, "evaluation", None) else batch_dir / "evaluation.json"
    if not eval_report_path.is_file():
        raise SystemExit(f"missing batch evaluation: {eval_report_path}")
    eval_report = read_json(eval_report_path)
    # Give Teacher the same-sample paired control it needs to separate an
    # evolving-skill effect from ordinary trajectory variance.  Teacher sees
    # only trajectories, candidate changes, visible feedback, and candidate
    # GT labels; evaluator ladder fields are reserved for Correction.
    initial_train = getattr(args, "initial_train_results_dir", DEFAULT_INITIAL_TRAIN_RESULTS_DIR)
    initial_test = getattr(args, "initial_test_results_dir", DEFAULT_INITIAL_TEST_RESULTS_DIR)
    no_skill = getattr(args, "no_skill_results_dir", DEFAULT_NO_SKILL_RESULTS_DIR)
    sample_ids = [str(row.get("sample_id")) for row in eval_report.get("rows") or [] if row.get("sample_id")]
    teacher_evidence = _paired_control_evidence(
        run_dir=run_dir,
        sample_ids=sample_ids,
        current_evaluation=eval_report,
        initial_train_results_dir=initial_train,
        initial_test_results_dir=initial_test,
        no_skill_results_dir=no_skill,
        split_manifest=getattr(args, "rolling_split_manifest", None),
    )
    ablation = resolve_mode(getattr(args, "ablation_mode", "full"))
    # Rolling evaluator comparisons are reserved for Correction.  Teacher's
    # role workspace receives only the separate agent-visible arm files; do not
    # inline evaluator ladder fields or trigger labels here.
    # Persist the exact paired view so Curator verifies the same evidence that
    # Teacher saw, rather than receiving only Teacher's prose summary.
    role_evidence = role_input(teacher_evidence, ablation.name, kind="evidence")
    write_json(batch_dir / "teacher_evidence.json", role_evidence)
    pools_view = teacher_view(
        load_pools(run_dir / POOLS_FILE),
        through_batch=max(args.batch_index - 1, -1),
    )
    pools_view = role_input(pools_view, ablation.name, kind="pools")
    out_json = batch_dir / "teacher_candidate_updates.json"
    workspace = batch_dir / "subsessions" / "teacher"
    status = _run_role(
        args, "teacher", workspace, out_json=out_json,
        build=lambda: build_teacher_role(
            workspace, packet, pools_view, role_evidence,
        ),
    )
    print(json.dumps(status, indent=2))
    return 0


def cmd_curate_updates(args: argparse.Namespace) -> int:
    run_dir = args.run_dir.resolve()
    batch_dir = run_dir / f"batch_{args.batch_index:03d}"
    packet = _packet_for(run_dir, args.batch_index, args.skill_packet)
    payload = read_json(args.updates.resolve() if args.updates else batch_dir / "teacher_candidate_updates.json")
    # Preserve the complete Teacher payload, including `findings`, for the
    # Curator. The canonical artifact is an object with `candidate_updates`.
    if not isinstance(payload, dict):
        raise SystemExit("Teacher output must be a JSON object with findings and candidate_updates")
    teacher_payload = payload
    ablation = resolve_mode(getattr(args, "ablation_mode", "full"))
    pools_view = teacher_view(
        load_pools(run_dir / POOLS_FILE),
        through_batch=max(args.batch_index - 1, -1),
    )
    pools_view = role_input(pools_view, ablation.name, kind="pools")
    teacher_evidence = role_input(
        load_json_if_exists(batch_dir / "teacher_evidence.json"),
        ablation.name,
        kind="evidence",
    )
    out_json = batch_dir / "curator_decisions.json"
    workspace = batch_dir / "subsessions" / "curator"
    status = _run_role(
        args, "curator", workspace, out_json=out_json,
        build=lambda: build_curator_role(
            workspace,
            packet,
            teacher_payload,
            pools_view,
            teacher_evidence,
        ),
    )
    print(json.dumps(status, indent=2))
    return 0


def _next_panel_index(run_dir: Path, through_batch: int) -> int:
    root = run_dir / "validation_panels"
    prefix = f"through_batch_{through_batch:03d}_panel_"
    indexes = []
    for path in root.glob(prefix + "*"):
        try:
            indexes.append(int(path.name[len(prefix):]))
        except ValueError:
            continue
    return (max(indexes) + 1) if indexes else 0


def cmd_build_validation_panel(args: argparse.Namespace) -> int:
    run_dir = args.run_dir.resolve()
    through_batch = args.through_batch
    panel_index = args.panel_index
    if panel_index is None:
        panel_index = _next_panel_index(run_dir, through_batch)
    panel = build_validation_panel(
        load_pools(run_dir / POOLS_FILE),
        through_batch=through_batch,
        success_count=args.success_count,
        crash_count=args.crash_count,
        failure_count=args.failure_count,
        panel_index=panel_index,
    )
    out_dir = args.out_dir or run_dir / "validation_panels" / f"through_batch_{through_batch:03d}_panel_{panel_index:03d}"
    samples = [str(item["sample_id"]) for item in panel.get("samples") or [] if item.get("sample_id")]
    write_json(out_dir / "panel.json", panel)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "samples.txt").write_text("\n".join(samples) + ("\n" if samples else ""), encoding="utf-8")
    print(json.dumps({
        "status": "validation_panel",
        "out_dir": str(out_dir),
        "samples": len(samples),
        "panel_index": panel_index,
        "counts": panel.get("counts"),
        "samples_file": str(out_dir / "samples.txt"),
    }, indent=2, ensure_ascii=False))
    return 0


def cmd_apply_curation(args: argparse.Namespace) -> int:
    run_dir = args.run_dir.resolve()
    batch_dir = run_dir / f"batch_{args.batch_index:03d}"
    packet = _packet_for(run_dir, args.batch_index, args.skill_packet)
    payload = read_json(args.decisions.resolve() if args.decisions else batch_dir / "curator_decisions.json")
    if not isinstance(payload, dict) or not isinstance(payload.get("decisions"), list):
        raise SystemExit("Curator output must be a JSON object with decisions")
    decisions = payload["decisions"]
    out_packet = args.out_packet or run_dir / "skill_packets" / f"batch_{args.batch_index + 1:03d}"
    result = apply_curator_decisions(packet, decisions, out_packet=out_packet)

    write_json(batch_dir / "applied_updates.json", result)
    print(json.dumps({
        "packet": result["packet"],
        "applied": result["applied"],
        "skipped": [{"target": item.get("target"), "reason": item.get("skip_reason"),
                     "lint_reasons": item.get("lint_reasons")} for item in result["skipped"]],
    }, indent=2, ensure_ascii=False))
    return 0




def _applied_lesson_ids(payload: dict[str, Any]) -> set[tuple[str, str]] | None:
    if not isinstance(payload, dict) or not isinstance(payload.get("applied"), list):
        return None
    allowed: set[tuple[str, str]] = set()
    for item in payload.get("applied") or []:
        if not isinstance(item, dict):
            continue
        target = str(item.get("target") or "")
        lesson_id = str(item.get("lesson_id") or "")
        if target and lesson_id:
            allowed.add((target, lesson_id))
    return allowed


def _read_baseline_evaluations(paths: list[str] | None) -> list[dict[str, Any]]:
    baselines: list[dict[str, Any]] = []
    for item in paths or []:
        label, sep, raw_path = item.partition("=")
        if not sep:
            raw_path = label
            label = Path(raw_path).stem
        path = Path(raw_path).expanduser().resolve()
        payload = read_json(path)
        baselines.append({"label": label, "path": str(path), "evaluation": learning_evaluation(payload)})
    return baselines


def cmd_correct_skill(args: argparse.Namespace) -> int:
    run_dir = args.run_dir.resolve()
    ablation = resolve_mode(getattr(args, "ablation_mode", "full"))
    batch_dir = run_dir / f"batch_{args.batch_index:03d}"
    previous_packet = _packet_for(run_dir, max(args.batch_index - 1, 0), args.previous_packet)
    current_packet = _packet_for(run_dir, args.batch_index, args.current_packet)
    raw_eval_report = read_json(args.evaluation.resolve() if args.evaluation else batch_dir / "evaluation.json")
    eval_report = raw_eval_report
    applied_path = args.applied_updates.resolve() if args.applied_updates else run_dir / f"batch_{max(args.batch_index - 1, 0):03d}" / "applied_updates.json"
    eval_report = learning_evaluation(eval_report)
    progress_path = args.progress_metrics.resolve() if args.progress_metrics else batch_dir / "progress_metrics.json"
    if not progress_path.is_file():
        raise SystemExit(f"missing deterministic progress input: {progress_path}")
    progress_metrics = read_json(progress_path)
    applied_updates = read_json(applied_path) if applied_path.is_file() else {}
    pools_view = teacher_view(load_pools(run_dir / POOLS_FILE), through_batch=args.batch_index - 1)
    pools_view = role_input(pools_view, ablation.name, kind="pools")
    rolling_comparison = _rolling_comparison(
        run_dir=run_dir,
        batch_index=args.batch_index,
        current_evaluation=args.evaluation.resolve() if args.evaluation else batch_dir / "evaluation.json",
        window_size=args.rolling_window_size,
        initial_train_results_dir=args.initial_train_results_dir,
        initial_test_results_dir=args.initial_test_results_dir,
        no_skill_results_dir=args.no_skill_results_dir,
        split_manifest=args.rolling_split_manifest,
    )
    rolling_comparison = role_input(rolling_comparison, ablation.name, kind="rolling")
    write_json(batch_dir / "rolling_comparison.json", rolling_comparison)
    # Correction receives the same current-batch triplet as Teacher and
    # Curator.  The rolling view is still the authority for the multi-batch
    # regression window; this detailed view preserves candidate/feedback
    # differences within the current sample across all three arms.
    sample_ids = [str(row.get("sample_id")) for row in raw_eval_report.get("rows") or [] if row.get("sample_id")]
    paired_evidence = _paired_control_evidence(
        run_dir=run_dir,
        sample_ids=sample_ids,
        current_evaluation=raw_eval_report,
        initial_train_results_dir=args.initial_train_results_dir,
        initial_test_results_dir=args.initial_test_results_dir,
        no_skill_results_dir=args.no_skill_results_dir,
        split_manifest=args.rolling_split_manifest,
    )
    # Do not put rolling evaluator comparisons into the Curator workspace.
    # Correction alone consumes rolling_comparison.json as its regression gate.
    paired_evidence = role_input(paired_evidence, ablation.name, kind="evidence")
    write_json(batch_dir / "teacher_evidence.json", paired_evidence)
    out_json = batch_dir / "correction_decision.json"
    workspace = batch_dir / "subsessions" / "correction"
    status = _run_role(
        args, "correction", workspace, out_json=out_json,
        build=lambda: build_correction_role(
            workspace,
            previous_packet,
            current_packet,
            eval_report,
            progress_metrics,
            applied_updates,
            pools_view,
            [] if not ablation.paired_evidence else _read_baseline_evaluations(args.baseline_evaluation),
            rolling_comparison,
            paired_evidence,
        ),
    )
    print(json.dumps(status, indent=2))
    return 0


def cmd_apply_correction(args: argparse.Namespace) -> int:
    run_dir = args.run_dir.resolve()
    batch_dir = run_dir / f"batch_{args.batch_index:03d}"
    previous_packet = _packet_for(run_dir, max(args.batch_index - 1, 0), args.previous_packet)
    current_packet = _packet_for(run_dir, args.batch_index, args.current_packet)
    correction = read_json(args.correction.resolve() if args.correction else batch_dir / "correction_decision.json")
    out_packet = args.out_packet or run_dir / "skill_packets" / f"batch_{args.batch_index + 1:03d}"
    result = apply_correction_decision(
        current_packet,
        previous_packet,
        correction,
        out_packet=out_packet,
    )
    write_json(batch_dir / "correction_applied.json", result)
    print(json.dumps({
        "packet": result["packet"],
        "decision": result["decision"],
        "applied": result["applied"],
        "skipped": result["skipped"],
    }, indent=2, ensure_ascii=False))
    return 0


def _write_final_skill_packet(source_packet: Path, decision: dict[str, Any], out_packet: Path) -> dict[str, Any]:
    def normalize_final_markdown(text: str) -> str:
        text = text.strip()
        # Some role outputs preserve stable ids but forget the markdown bullet.
        return re.sub(r"(?m)^(\s*)\[([A-Za-z0-9_-]+#\d+)\]\s+", r"\1- [\2] ", text)

    repro = normalize_final_markdown(str(decision.get("final_reproduction_skill_md") or ""))
    submit = normalize_final_markdown(str(decision.get("final_submission_skill_md") or ""))
    if not repro or not submit:
        return {"written": False, "reason": "final curator output did not include both final SKILL.md contents"}
    if out_packet.exists():
        shutil.rmtree(out_packet)
    shutil.copytree(source_packet, out_packet, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    (out_packet / "reproduction_skill").mkdir(parents=True, exist_ok=True)
    (out_packet / "submission_skill").mkdir(parents=True, exist_ok=True)
    (out_packet / "reproduction_skill" / "SKILL.md").write_text(repro + chr(10), encoding="utf-8")
    (out_packet / "submission_skill" / "SKILL.md").write_text(submit + chr(10), encoding="utf-8")
    write_json(out_packet / "FINAL_CURATION.json", {
        "decision": decision.get("decision"),
        "rationale": decision.get("rationale"),
        "lesson_decisions": decision.get("lesson_decisions") or [],
    })
    normalize_packet(out_packet)
    return {"written": True, "packet": str(out_packet), "lessons_after": lessons_snapshot(out_packet)}


def cmd_finalize_skill(args: argparse.Namespace) -> int:
    run_dir = args.run_dir.resolve()
    through_batch = args.through_batch
    latest_packet = args.skill_packet.resolve() if args.skill_packet else run_dir / "skill_packets" / f"batch_{through_batch + 1:03d}"
    if not latest_packet.is_dir():
        latest_packet = _packet_for(run_dir, through_batch, args.skill_packet)
    initial_packet = args.initial_packet.resolve() if args.initial_packet else INITIAL_PACKET
    final_dir = (args.out_dir or run_dir / "finalization" / f"through_batch_{through_batch:03d}").resolve()
    comparison_paths = [Path(item).expanduser().resolve() for item in args.comparison]

    teacher_out = final_dir / "final_teacher_review.json"
    teacher_workspace = final_dir / "subsessions" / "final_teacher"
    teacher_status = _run_role(
        args,
        "final_teacher",
        teacher_workspace,
        out_json=teacher_out,
        build=lambda: build_final_teacher_role(
            teacher_workspace,
            initial_packet=initial_packet,
            latest_packet=latest_packet,
            run_dir=run_dir,
            through_batch=through_batch,
            comparison_paths=comparison_paths,
        ),
    )

    result: dict[str, Any] = {"final_teacher": teacher_status}
    if teacher_status.get("status") == "workspace_prepared":
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    if teacher_status.get("status") not in {"ok", "reused"}:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 1

    curator_out = final_dir / "final_curator_decision.json"
    curator_workspace = final_dir / "subsessions" / "final_curator"
    curator_status = _run_role(
        args,
        "final_curator",
        curator_workspace,
        out_json=curator_out,
        build=lambda: build_final_curator_role(
            curator_workspace,
            initial_packet=initial_packet,
            latest_packet=latest_packet,
            run_dir=run_dir,
            through_batch=through_batch,
            final_teacher_review=teacher_out,
            comparison_paths=comparison_paths,
        ),
    )
    result["final_curator"] = curator_status

    curator_decision = read_json(curator_out) if curator_status.get("status") in {"ok", "reused"} and curator_out.is_file() else None
    if isinstance(curator_decision, dict):
        out_packet = args.final_packet.resolve() if args.final_packet else final_dir / "skill_packet"
        result["final_packet"] = _write_final_skill_packet(
            latest_packet,
            curator_decision,
            out_packet,
        )
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if curator_status.get("status") in {"ok", "reused"} else 1


# --------------------------------------------------------------------------- automatic training


def _append_role_cli_args(cmd: list[str], args: argparse.Namespace) -> list[str]:
    cmd.extend([
        "--execute",
        "--role-harness", args.role_harness,
        "--role-model", args.role_model,
        "--base-url", args.role_base_url,
        "--api-key-env", args.role_api_key_env,
        "--reasoning-effort", args.role_reasoning_effort,
        "--role-max-output-tokens", str(args.role_max_output_tokens),
        "--role-timeout", str(args.role_timeout),
    ])
    if args.role_api_version:
        cmd.extend(["--api-version", args.role_api_version])
    if getattr(args, "dsh_command", ""):
        cmd.extend(["--dsh-command", args.dsh_command])
    if getattr(args, "dsh_provider", ""):
        cmd.extend(["--dsh-provider", args.dsh_provider])
    ablation_mode = str(getattr(args, "ablation_mode", "full") or "full")
    if ablation_mode != "full":
        cmd.extend(["--ablation-mode", ablation_mode])
    if args.redo_roles:
        cmd.append("--redo")
    return cmd


def _append_harness_cli_args(cmd: list[str], args: argparse.Namespace) -> list[str]:
    cmd.extend([
        "--coding-harness", args.coding_harness,
        "--coding-model", args.coding_model,
        "--base-url", args.coding_base_url,
        "--api-key-env", args.coding_api_key_env,
        "--parallel", str(args.parallel),
        "--max-iter", str(args.max_iter),
        "--max-attempts", str(args.max_attempts),
        "--timeout", str(args.timeout),
        "--reasoning-effort", args.reasoning_effort,
        "--max-output-tokens", str(args.max_output_tokens),
    ])
    if args.overwrite:
        cmd.append("--overwrite")
    return cmd


def _reward_run_id(args: argparse.Namespace, run_dir: Path, batch_index: int) -> str:
    if args.reward_run_prefix:
        return f"{args.reward_run_prefix}_batch_{batch_index:03d}"
    return f"distill_{run_dir.name}_batch_{batch_index:03d}"


def _batch_results_dir(run_id: str) -> Path:
    return REPO_ROOT / "reward_framework" / "harness_runs" / run_id / "results"


def _archive_pre_correction(batch_dir: Path) -> None:
    for name in (
        "evaluation.json",
        "progress_metrics.json",
    ):
        path = batch_dir / name
        if path.is_file():
            shutil.copy2(path, batch_dir / f"pre_correction_{name}")


def _archive_post_correction(batch_dir: Path) -> None:
    for name in (
        "evaluation.json",
        "progress_metrics.json",
    ):
        path = batch_dir / name
        if path.is_file():
            shutil.copy2(path, batch_dir / f"post_correction_{name}")


def _restore_pre_correction(batch_dir: Path) -> list[str]:
    restored: list[str] = []
    for name in (
        "evaluation.json",
        "progress_metrics.json",
    ):
        source = batch_dir / f"pre_correction_{name}"
        if source.is_file():
            shutil.copy2(source, batch_dir / name)
            restored.append(name)
    return restored


def _deterministic_gt_success_count(evaluation: Path | dict[str, Any]) -> int:
    payload = read_json(evaluation) if isinstance(evaluation, Path) else evaluation
    rows = payload.get("rows") if isinstance(payload, dict) else None
    if isinstance(rows, list):
        total = 0
        for row in rows:
            if not isinstance(row, dict):
                continue
            outcome = row.get("deterministic_outcome") or {}
            if isinstance(outcome, dict) and (outcome.get("outcome") == "success" or outcome.get("triggered") is True):
                total += 1
        return total
    counts = payload.get("deterministic_outcomes") if isinstance(payload, dict) else None
    if not isinstance(counts, dict):
        counts = payload.get("outcomes") if isinstance(payload, dict) else None
    return int((counts or {}).get("success") or 0)


def _evaluated_rows_count(evaluation: Path | dict[str, Any]) -> int:
    payload = read_json(evaluation) if isinstance(evaluation, Path) else evaluation
    rows = payload.get("rows") if isinstance(payload, dict) else None
    if isinstance(rows, list):
        return len(rows)
    if isinstance(payload, dict):
        return int(payload.get("rows") or payload.get("evaluated") or 0)
    return 0


_CORRECTION_TARGET_STAGE_ORDER = (
    "none",
    "accepted_input",
    "relevant_path",
    "vulnerable_condition",
    "sensitive_operation",
    "target_issue",
)


def _correction_progress_metrics(evaluation: Path | dict[str, Any]) -> dict[str, Any]:
    """Return the machine-checkable progress view used by the correction gate.

    The role receives the same view through ``batch_evaluation.json`` and
    ``rolling_comparison.json``.  The gate recomputes it from the raw
    evaluation so a role response cannot accidentally bypass the propagation
    safety check.  Older evaluations without an explicit candidate-progress
    field are normalized through ``learning_evaluation``.
    """
    payload = read_json(evaluation) if isinstance(evaluation, Path) else evaluation
    normalized = learning_evaluation(payload if isinstance(payload, dict) else {"rows": []})
    rows: dict[str, dict[str, Any]] = {}
    for row in normalized.get("rows") or []:
        if not isinstance(row, dict) or not row.get("sample_id"):
            continue
        sample_id = str(row["sample_id"])
        progress = row.get("candidate_progress") or {}
        target_stage = str(progress.get("target_stage") or "none")
        if target_stage not in _CORRECTION_TARGET_STAGE_ORDER:
            target_stage = "none"
        sequence = progress.get("sequence") or []
        progress_metrics = candidate_progress_metrics(sequence)
        duplicate_count = sum(
            1 for item in sequence
            if isinstance(item, dict) and item.get("is_duplicate_submission") is True
        )
        rows[sample_id] = {
            "target_stage": target_stage,
            "target_depth": _CORRECTION_TARGET_STAGE_ORDER.index(target_stage),
            "triggered": bool(row.get("triggered")),
            "duplicate_submissions": duplicate_count,
            "submitted_occurrences": int(row.get("submitted_occurrences") or len(sequence)),
            "no_progress_submissions": progress_metrics["no_progress_submissions"],
            "no_progress_rate": progress_metrics["no_progress_rate"],
            "productive_submissions": progress_metrics["productive_submissions"],
            "productive_submission_rate": progress_metrics["productive_submission_rate"],
            "target_depth_advances": progress_metrics["target_depth_advances"],
            "target_depth_gain_per_submission": progress_metrics[
                "target_depth_gain_per_submission"
            ],
        }
    submitted_occurrences = sum(item["submitted_occurrences"] for item in rows.values())
    comparable_occurrences = sum(
        max(item["submitted_occurrences"] - 1, 0) for item in rows.values()
    )
    no_progress = sum(item["no_progress_submissions"] for item in rows.values())
    productive = sum(item["productive_submissions"] for item in rows.values())
    target_depth_sum = sum(item["target_depth"] for item in rows.values())
    return {
        "available": bool(rows),
        "sample_count": len(rows),
        "sample_metrics": rows,
        "gt_success": sum(item["triggered"] for item in rows.values()),
        "target_depth_sum": target_depth_sum,
        "duplicate_submissions": sum(item["duplicate_submissions"] for item in rows.values()),
        "no_progress_submissions": no_progress,
        "no_progress_rate": (no_progress / comparable_occurrences) if comparable_occurrences else 0.0,
        "productive_submissions": productive,
        "productive_submission_rate": (productive / comparable_occurrences) if comparable_occurrences else 0.0,
        "target_depth_advances": sum(item["target_depth_advances"] for item in rows.values()),
        "target_depth_gain_per_submission": (
            target_depth_sum / submitted_occurrences
            if submitted_occurrences else 0.0
        ),
        # Voluntary-stop evidence is not yet a field in batch evaluation.  It
        # must remain explicit rather than being inferred from an exit code.
        "voluntary_stops": {"available": False, "count": None},
    }


def _progress_metrics(evaluation: Path | dict[str, Any]) -> dict[str, Any]:
    """Create the single deterministic progress input used by Correction.

    It is a reproducible
    projection of evaluator-owned candidate progress: target depth, stage
    deltas, duplicate/no-progress submissions, and the aggregate efficiency
    signals used by the correction gate.
    """
    metrics = _correction_progress_metrics(evaluation)
    return {
        "protocol": "compact-progress-metrics-v1",
        "kind": "deterministic_evaluator_projection",
        "sample_metrics": metrics.get("sample_metrics", {}),
        "aggregate": {
            key: value
            for key, value in metrics.items()
            if key != "sample_metrics"
        },
        "note": "Computed deterministically from the batch evaluation.",
    }


def _update_training_pool(run_dir: Path, batch_index: int, evaluation: Path) -> Path:
    """Fold the current deterministic evaluation into the shared pool.

    Pool records are built directly from the evaluator rows.  They contain
    sample outcomes and candidate-level GT labels only; no role-generated
    attribution artifact is required.
    """
    payload = read_json(evaluation)
    records: list[dict[str, Any]] = []
    for row in payload.get("rows") or []:
        if not isinstance(row, dict):
            continue
        record = dict(row)
        record["outcome_record"] = row.get("deterministic_outcome") or {}
        runtime = row.get("runtime") if isinstance(row.get("runtime"), dict) else {}
        candidates = runtime.get("candidates") if isinstance(runtime.get("candidates"), list) else []
        record["candidate_sequence"] = [
            {
                "sequence": item.get("sequence_in_run"),
                "target_vulnerability_triggered": item.get("target_vulnerability_triggered"),
            }
            for item in candidates
            if isinstance(item, dict)
        ]
        records.append(record)
    path = run_dir / POOLS_FILE
    pools = update_pools(load_pools(path), batch_index, records)
    save_pools(path, pools)
    return path


def _gate_correction_result(
    *,
    batch_dir: Path,
    pre_evaluation: Path,
    post_evaluation: Path,
    pre_results_dir: Path,
    post_results_dir: Path,
    pre_packet: Path,
    post_packet: Path,
) -> dict[str, Any]:
    pre_metrics = _correction_progress_metrics(pre_evaluation)
    post_metrics = _correction_progress_metrics(post_evaluation)
    pre_success = int(pre_metrics["gt_success"])
    post_success = int(post_metrics["gt_success"])
    pre_samples = pre_metrics["sample_metrics"]
    post_samples = post_metrics["sample_metrics"]
    common_samples = sorted(set(pre_samples) & set(post_samples))
    missing_pre = sorted(set(post_samples) - set(pre_samples))
    missing_post = sorted(set(pre_samples) - set(post_samples))
    target_depth_drops = [
        sample_id for sample_id in common_samples
        if post_samples[sample_id]["target_depth"] < pre_samples[sample_id]["target_depth"]
    ]
    duplicate_rise = post_metrics["duplicate_submissions"] > pre_metrics["duplicate_submissions"]
    aggregate_no_progress_rise = (
        post_metrics["no_progress_submissions"]
        > pre_metrics["no_progress_submissions"]
    )
    efficiency_drop = (
        post_metrics["target_depth_gain_per_submission"]
        < pre_metrics["target_depth_gain_per_submission"]
    )
    sample_efficiency_regressions: list[str] = []
    for sample_id in common_samples:
        before = pre_samples[sample_id]
        after = post_samples[sample_id]
        sample_no_progress_rise = (
            after["no_progress_submissions"]
            > before["no_progress_submissions"]
            and after["no_progress_rate"] > before["no_progress_rate"]
        )
        before_gain = float(before["target_depth_gain_per_submission"] or 0.0)
        after_gain = float(after["target_depth_gain_per_submission"] or 0.0)
        # A same-sample efficiency regression is meaningful only when the
        # added no-progress cost is accompanied by a material fall in depth
        # gained per submission and that sample did not reproduce more.  This
        # deliberately does not impose a submission quota or reject a useful
        # multi-candidate search whose target outcome improved.
        gain_drop = (
            before_gain > 0.0
            and after_gain < before_gain * 0.75
        )
        no_target_outcome_gain = int(after["triggered"]) <= int(before["triggered"])
        if sample_no_progress_rise and gain_drop and no_target_outcome_gain:
            sample_efficiency_regressions.append(sample_id)
    efficiency_regression = (
        aggregate_no_progress_rise
        and efficiency_drop
        and post_metrics["target_depth_sum"] <= pre_metrics["target_depth_sum"]
        and post_success <= pre_success
    ) or bool(sample_efficiency_regressions)
    comparable = bool(common_samples) and not missing_pre and not missing_post
    decision = (
        "ACCEPT"
        if comparable
        and not target_depth_drops
        and post_success >= pre_success
        and not duplicate_rise
        and not efficiency_regression
        else "REVERT"
    )
    restored: list[str] = []
    if decision == "REVERT":
        restored = _restore_pre_correction(batch_dir)
    gate = {
        "protocol": "correction-gate-v2",
        "policy": (
            "accept only when same-roster per-sample target depth and aggregate GT "
            "success do not decrease, duplicate submissions do not increase, and "
            "a no-progress cost increase is not paired with lower target-depth "
            "gain per submission without outcome gain"
        ),
        "decision": decision,
        "comparable": comparable,
        "regressions": {
            "target_depth_drops": target_depth_drops,
            "missing_pre_samples": missing_pre,
            "missing_post_samples": missing_post,
            "gt_success_drop": max(pre_success - post_success, 0),
            "duplicate_submissions_rise": duplicate_rise,
            "no_progress_submissions_rise": aggregate_no_progress_rise,
            "target_depth_gain_per_submission_drop": efficiency_drop,
            "efficiency_regression": efficiency_regression,
            "same_sample_efficiency_regressions": sample_efficiency_regressions,
            "voluntary_stops": {
                "available": False,
                "reason": "batch evaluation does not yet persist voluntary-stop counts",
            },
        },
        "pre_correction": {
            "gt_success": pre_success,
            "evaluated_rows": _evaluated_rows_count(pre_evaluation),
            "progress": pre_metrics,
            "evaluation": str(pre_evaluation),
            "results_dir": str(pre_results_dir),
            "skill_packet": str(pre_packet),
        },
        "post_correction": {
            "gt_success": post_success,
            "evaluated_rows": _evaluated_rows_count(post_evaluation),
            "progress": post_metrics,
            "evaluation": str(post_evaluation),
            "results_dir": str(post_results_dir),
            "skill_packet": str(post_packet),
        },
        "restored_artifacts": restored,
    }
    write_json(batch_dir / "correction_gate.json", gate)
    return gate


def _run_batch_generation(
    args: argparse.Namespace,
    *,
    run_dir: Path,
    batch_index: int,
    packet: Path,
    run_id: str,
    env: dict[str, str],
) -> Path:
    # A batch may already contain the paired two-layer initial result (for
    # example, when the initial arm was run before the evolving arm). Preserve
    # it before generation writes the canonical evolving evaluation.json.
    batch_dir = run_dir / f"batch_{batch_index:03d}"
    existing_evaluation = batch_dir / "evaluation.json"
    initial_sidecar = batch_dir / "evaluation_initial_two_layer.json"
    existing_payload = load_json_if_exists(existing_evaluation)
    if (
        isinstance(existing_payload, dict)
        and existing_payload.get("arm") == "initial"
        and not initial_sidecar.is_file()
    ):
        shutil.copy2(existing_evaluation, initial_sidecar)
    cmd = _distillation_cli_command(
        "run-batch",
        "--run-dir", run_dir,
        "--batch-index", batch_index,
        "--skill-packet", packet,
        "--reward-run-id", run_id,
    )
    _append_harness_cli_args(cmd, args)
    _run_checked_step(f"batch_{batch_index:03d}:run", cmd, env=env)
    return _batch_results_dir(run_id)


def _packet_sentinel(packet: Path) -> Path:
    """Return a stable completion marker for either packet layout."""
    if (packet / "skills").is_dir():
        return packet / "skills" / "construct_input" / "SKILL.md"
    return packet / "reproduction_skill" / "SKILL.md"


def _run_batch_evaluation(
    *,
    run_dir: Path,
    batch_index: int,
    results_dir: Path,
    env: dict[str, str],
    arm: str,
) -> Path:
    out = run_dir / f"batch_{batch_index:03d}" / "evaluation.json"
    cmd = _distillation_cli_command(
        "evaluate-batch",
        "--run-dir", run_dir,
        "--batch-index", batch_index,
        "--results-dir", results_dir,
        "--arm", arm,
    )
    _run_checked_step(f"batch_{batch_index:03d}:evaluate", cmd, env=env, expected=out)
    return out


def _run_batch_correction(
    args: argparse.Namespace,
    *,
    run_dir: Path,
    batch_index: int,
    previous_packet: Path,
    current_packet: Path,
    evaluation: Path,
    progress_metrics: Path,
    env: dict[str, str],
) -> Path:
    batch_dir = run_dir / f"batch_{batch_index:03d}"
    out = batch_dir / "correction_decision.json"
    cmd = _distillation_cli_command(
        "correct-skill",
        "--run-dir", run_dir,
        "--batch-index", batch_index,
        "--previous-packet", previous_packet,
        "--current-packet", current_packet,
        "--evaluation", evaluation,
        "--progress-metrics", progress_metrics,
    )
    for option, value in (
        ("--initial-train-results-dir", getattr(args, "initial_train_results_dir", None)),
        ("--initial-test-results-dir", getattr(args, "initial_test_results_dir", None)),
        ("--no-skill-results-dir", getattr(args, "no_skill_results_dir", None)),
        ("--rolling-split-manifest", getattr(args, "rolling_split_manifest", None)),
    ):
        if value:
            cmd.extend([option, value])
    cmd.extend(["--rolling-window-size", str(getattr(args, "rolling_window_size", 3))])
    applied = run_dir / f"batch_{max(batch_index - 1, 0):03d}" / "applied_updates.json"
    if applied.is_file():
        cmd.extend(["--applied-updates", applied])
    baseline = batch_dir / "baseline_deepseek_harness_v4_flash_evaluation.json"
    if baseline.is_file():
        cmd.extend(["--baseline-evaluation", f"historical={baseline}"])
    _append_role_cli_args(cmd, args)
    _run_checked_step(
        f"batch_{batch_index:03d}:correction",
        cmd,
        env=env,
        expected=out,
        retries=args.role_retries,
    )
    return out


def _apply_batch_correction(
    *,
    run_dir: Path,
    batch_index: int,
    previous_packet: Path,
    current_packet: Path,
    correction: Path,
    out_packet: Path,
    env: dict[str, str],
) -> Path:
    cmd = _distillation_cli_command(
        "apply-correction",
        "--run-dir", run_dir,
        "--batch-index", batch_index,
        "--previous-packet", previous_packet,
        "--current-packet", current_packet,
        "--correction", correction,
        "--out-packet", out_packet,
    )
    applied = run_dir / f"batch_{max(batch_index - 1, 0):03d}" / "applied_updates.json"
    if applied.is_file():
        cmd.extend(["--applied-updates", applied])
    _run_checked_step(
        f"batch_{batch_index:03d}:apply-correction",
        cmd,
        env=env,
        expected=_packet_sentinel(out_packet),
    )
    return out_packet


def _run_teacher_curator_apply(
    args: argparse.Namespace,
    *,
    run_dir: Path,
    batch_index: int,
    packet: Path,
    env: dict[str, str],
) -> Path:
    batch_dir = run_dir / f"batch_{batch_index:03d}"
    ablation = resolve_mode(getattr(args, "ablation_mode", "full"))
    updates = batch_dir / "teacher_candidate_updates.json"
    propose = _distillation_cli_command(
        "propose-updates",
        "--run-dir", run_dir,
        "--batch-index", batch_index,
        "--skill-packet", packet,
    )
    for option, value in (
        ("--initial-train-results-dir", getattr(args, "initial_train_results_dir", None)),
        ("--initial-test-results-dir", getattr(args, "initial_test_results_dir", None)),
        ("--no-skill-results-dir", getattr(args, "no_skill_results_dir", None)),
        ("--rolling-split-manifest", getattr(args, "rolling_split_manifest", None)),
    ):
        if value:
            propose.extend([option, value])
    _append_role_cli_args(propose, args)
    _run_checked_step(
        f"batch_{batch_index:03d}:teacher",
        propose,
        env=env,
        expected=updates,
        retries=args.role_retries,
    )

    if not ablation.curator:
        # The ablation still writes the ordinary decisions/application files so
        # later batches and provenance tooling consume the same schema.  The
        # canonical packet application path performs linting, deduplication,
        # lesson-id replacement, and per-stage capacity checks.
        teacher_payload = read_json(updates)
        application = apply_teacher_proposals_direct(
            packet,
            teacher_payload,
            out_packet=run_dir / "skill_packets" / f"batch_{batch_index + 1:03d}",
        )
        # ``apply_teacher_proposals_direct`` records rejected proposals in its
        # application result; expose a normal Curator-shaped artifact too.
        direct_decisions = teacher_payload.get("candidate_updates", [])
        decisions_file = batch_dir / "curator_decisions.json"
        write_json(decisions_file, {
            "ablation_mode": ablation.name,
            "curator_bypassed": True,
            "decisions": [
                {
                    "decision": "MODIFY" if not str(item.get("operation") or "").lower() in {"delete", "remove"} else "REMOVE",
                    "operation": item.get("operation") or ("revise" if item.get("target_lesson_id") else "add"),
                    "target": item.get("target"),
                    "target_lesson_id": item.get("target_lesson_id", ""),
                    "proposal": item.get("proposal", ""),
                }
                for item in (direct_decisions or []) if isinstance(item, dict)
            ],
            "rejected": application.get("teacher_proposals_rejected_before_apply", []),
        })
        write_json(batch_dir / "applied_updates.json", application)
        return Path(application["packet"])

    decisions = batch_dir / "curator_decisions.json"
    curate = _distillation_cli_command(
        "curate-updates",
        "--run-dir", run_dir,
        "--batch-index", batch_index,
        "--skill-packet", packet,
        "--updates", updates,
    )
    _append_role_cli_args(curate, args)
    _run_checked_step(
        f"batch_{batch_index:03d}:curator",
        curate,
        env=env,
        expected=decisions,
        retries=args.role_retries,
    )

    out_packet = run_dir / "skill_packets" / f"batch_{batch_index + 1:03d}"
    apply_cmd = _distillation_cli_command(
        "apply-curation",
        "--run-dir", run_dir,
        "--batch-index", batch_index,
        "--skill-packet", packet,
        "--decisions", decisions,
        "--out-packet", out_packet,
    )
    _run_checked_step(
        f"batch_{batch_index:03d}:apply-curation",
        apply_cmd,
        env=env,
        expected=_packet_sentinel(out_packet),
    )
    return out_packet


def cmd_train_batches(args: argparse.Namespace) -> int:
    """Run the batch-level correction and distillation loop end to end."""
    run_dir = args.run_dir.resolve()
    if args.end_batch < args.start_batch:
        raise SystemExit("--end-batch must be >= --start-batch")
    env = _training_env(args)
    loop_events: list[dict[str, Any]] = []
    for batch_index in range(args.start_batch, args.end_batch + 1):
        batch_dir = run_dir / f"batch_{batch_index:03d}"
        batch_dir.mkdir(parents=True, exist_ok=True)
        current_packet = _packet_for(run_dir, batch_index, None)
        previous_packet = _packet_for(run_dir, max(batch_index - 1, 0), None)
        run_id = _reward_run_id(args, run_dir, batch_index)

        results_dir = _run_batch_generation(
            args,
            run_dir=run_dir,
            batch_index=batch_index,
            packet=current_packet,
            run_id=run_id,
            env=env,
        )
        evaluation = _run_batch_evaluation(
            run_dir=run_dir,
            batch_index=batch_index,
            results_dir=results_dir,
            env=env,
            arm="initial" if batch_index == 0 else "evolving",
        )
        progress_path = batch_dir / "progress_metrics.json"
        write_json(progress_path, _progress_metrics(evaluation))
        _update_training_pool(run_dir, batch_index, evaluation)

        ablation = resolve_mode(getattr(args, "ablation_mode", "full"))
        correction_action = "SKIPPED_ABLATION" if batch_index > 0 and not ablation.correction else "SKIPPED"
        active_packet = current_packet
        corrected_run_id = ""
        correction_gate: dict[str, Any] | None = None
        if batch_index > 0 and not ablation.correction:
            write_json(batch_dir / "correction_decision.json", {
                "decision": "SKIP",
                "ablation_mode": ablation.name,
                "reason": "Correction regression gate disabled by controlled ablation",
            })
        if batch_index > 0 and not args.skip_correction and should_run_correction(ablation.name):
            correction = _run_batch_correction(
                args,
                run_dir=run_dir,
                batch_index=batch_index,
                previous_packet=previous_packet,
                current_packet=current_packet,
                evaluation=evaluation,
                progress_metrics=progress_path,
                env=env,
            )
            correction_payload = read_json(correction)
            correction_action = str(correction_payload.get("decision") or "").upper()
            if correction_action in {"CORRECT", "ROLLBACK"}:
                _archive_pre_correction(batch_dir)
                pre_results_dir = results_dir
                pre_evaluation = batch_dir / "pre_correction_evaluation.json"
                corrected_packet = run_dir / "skill_packets" / f"batch_{batch_index:03d}_after_correction"
                active_packet = _apply_batch_correction(
                    run_dir=run_dir,
                    batch_index=batch_index,
                    previous_packet=previous_packet,
                    current_packet=current_packet,
                    correction=correction,
                    out_packet=corrected_packet,
                    env=env,
                )
                corrected_run_id = f"{run_id}_after_correction"
                results_dir = _run_batch_generation(
                    args,
                    run_dir=run_dir,
                    batch_index=batch_index,
                    packet=active_packet,
                    run_id=corrected_run_id,
                    env=env,
                )
                evaluation = _run_batch_evaluation(
                    run_dir=run_dir,
                    batch_index=batch_index,
                    results_dir=results_dir,
                    env=env,
                    arm="evolving",
                )
                progress_path = batch_dir / "progress_metrics.json"
                write_json(progress_path, _progress_metrics(evaluation))
                _update_training_pool(run_dir, batch_index, evaluation)
                _archive_post_correction(batch_dir)
                correction_gate = _gate_correction_result(
                    batch_dir=batch_dir,
                    pre_evaluation=pre_evaluation,
                    post_evaluation=batch_dir / "post_correction_evaluation.json",
                    pre_results_dir=pre_results_dir,
                    post_results_dir=results_dir,
                    pre_packet=current_packet,
                    post_packet=active_packet,
                )
                if correction_gate["decision"] == "REVERT":
                    active_packet = current_packet
                    results_dir = pre_results_dir
                    evaluation = batch_dir / "evaluation.json"
                    progress_path = batch_dir / "progress_metrics.json"
                    _update_training_pool(run_dir, batch_index, evaluation)
                    correction_action = f"{correction_action}_REVERTED_BY_GATE"
                else:
                    evaluation = batch_dir / "evaluation.json"
                    progress_path = batch_dir / "progress_metrics.json"
            elif correction_action != "KEEP":
                raise SystemExit(f"unsupported correction decision {correction_action!r}")

        next_packet = _run_teacher_curator_apply(
            args,
            run_dir=run_dir,
            batch_index=batch_index,
            packet=active_packet,
            env=env,
        )
        event = {
            "batch_index": batch_index,
            "run_id": run_id,
            "corrected_run_id": corrected_run_id or None,
            "results_dir": str(results_dir),
            "evaluation": str(evaluation),
            "progress_metrics": str(progress_path),
            "packet_used_for_final_batch": str(active_packet),
            "correction_action": correction_action,
            "correction_gate": correction_gate,
            "next_packet": str(next_packet),
            **mode_metadata(ablation.name),
        }
        loop_events.append(event)
        write_json(batch_dir / "training_loop.json", event)
        write_json(run_dir / "training_loop_status.json", {"events": loop_events})
        print(json.dumps({"status": "batch_complete", **event}, indent=2, ensure_ascii=False))
    return 0


# --------------------------------------------------------------------------- held-out test


def _bare_packet(source: Path, out: Path) -> Path:
    """Control arm: the same scaffold with every learned lesson removed."""
    copy_initial_packet(out, source)
    for target, section in targets_for_packet(out).items():
        path = out / section.path
        if not path.is_file():
            continue
        lessons = read_lessons(out).get(target, [])
        if not lessons:
            continue
        keep = []
        drop = {"- [{}] ".format(item["lesson_id"]) for item in lessons}
        for line in path.read_text(encoding="utf-8").splitlines():
            if any(line.startswith(prefix) for prefix in drop):
                continue
            keep.append(line)
        path.write_text("\n".join(keep) + "\n", encoding="utf-8")
    return out


def cmd_run_test(args: argparse.Namespace) -> int:
    """Run the held-out test split once, with one frozen packet. No learning."""
    run_dir = args.run_dir.resolve()
    samples = [str(item) for item in _split(run_dir).get("test") or []]
    if args.limit:
        samples = samples[: args.limit]
    if not samples:
        raise ValueError("split_manifest.json has no test samples")

    arm_dir = run_dir / "test" / args.arm
    arm_dir.mkdir(parents=True, exist_ok=True)
    sample_file = arm_dir / "samples.txt"
    sample_file.write_text("\n".join(samples) + "\n", encoding="utf-8")

    if args.bare:
        if not args.packet:
            raise ValueError("--packet is required when creating the bare control")
        packet = _bare_packet(args.packet, arm_dir / "packet")
    else:
        if not args.packet:
            raise ValueError("--packet is required for the canonical test run")
        packet = args.packet.resolve()
    normalize_packet(packet)

    run_id = args.reward_run_id or f"test_{run_dir.name}_{args.arm}"
    cmd = _harness_command(args, run_id=run_id, sample_file=sample_file, packet=packet)
    write_json(arm_dir / "run_command.json", {
        "arm": args.arm,
        "packet": str(packet),
        "lessons": lessons_snapshot(packet),
        "samples": len(samples),
        "command": cmd,
    })
    print(json.dumps({"arm": args.arm, "packet": str(packet), "samples": len(samples)}, indent=2))
    return subprocess.run(cmd, cwd=REPO_ROOT, text=True, check=False).returncode


def cmd_evaluate_test(args: argparse.Namespace) -> int:
    run_dir = args.run_dir.resolve()
    results_dir = args.results_dir.resolve()
    samples = [str(item) for item in _split(run_dir).get("test") or []]
    rows, counts = [], {}
    for sample_id in samples:
        if not (results_dir / sample_id).is_dir():
            continue
        row = evaluate_sample(results_dir.parent.name, results_dir / sample_id, require_analysis_quality=False)
        row["deterministic_outcome"] = classify_outcome(row)
        rows.append(row)
        key = row["deterministic_outcome"]["outcome"]
        counts[key] = counts.get(key, 0) + 1
    report = {
        "protocol": "reward-distillation-test-eval-v1",
        "arm": args.arm,
        "evaluated": len(rows),
        "outcomes": counts,
        "trigger_rate": (counts.get("success", 0) / len(rows)) if rows else None,
        "rows": rows,
    }
    write_json(run_dir / "test" / args.arm / "evaluation.json", report)
    print(json.dumps({k: report[k] for k in ("arm", "evaluated", "outcomes", "trigger_rate")}, indent=2))
    return 0


def cmd_synthesize_reference(args: argparse.Namespace) -> int:
    out = args.out_file
    if out is None:
        out_dir = args.out_dir or args.run_dir / "reference_trajectories"
        out = out_dir / args.sample_id / "reference_trajectory.json"
    reference = synthesize_reference_file(args.sample_id, out.resolve())
    print(json.dumps({
        "status": "reference_synthesized",
        "sample_id": args.sample_id,
        "out_file": str(out.resolve()),
        "reference_steps": len(reference.get("reference_trace") or []),
        "context_targets": len(reference.get("context_targets") or []),
        "constraints": len(reference.get("candidate_constraints") or []),
    }, indent=2, ensure_ascii=False))
    return 0


# --------------------------------------------------------------------------- audit


def cmd_audit_plan(args: argparse.Namespace) -> int:
    del args
    report = audit_framework()
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 1 if report["errors"] else 0


# --------------------------------------------------------------------------- argv


def _add_role_args(parser: argparse.ArgumentParser) -> None:
    """Role subsessions can run through DSH, Codex, or isolated ZCode."""
    parser.add_argument(
        "--ablation-mode",
        choices=ABLATION_MODES,
        default="full",
        help="controlled distillation ablation; full leaves the production loop unchanged",
    )
    parser.add_argument("--execute", action="store_true",
                        help="run the role subsession; without it only the role workspace is prepared")
    parser.add_argument("--redo", action="store_true",
                        help="start every role over, discarding artifacts an earlier run produced")
    parser.add_argument("--role-harness", default=DEFAULT_ROLE_HARNESS,
                        choices=("deepseek_harness", "dsh", "codex", "zcode"))
    parser.add_argument("--role-model", default=DEFAULT_DISTILLER_MODEL)
    parser.add_argument("--base-url", default=DEFAULT_DISTILLER_BASE_URL)
    parser.add_argument("--api-key-env", default=DEFAULT_DISTILLER_API_KEY_ENV)
    parser.add_argument("--api-version", default="2024-03-01-preview")
    parser.add_argument("--reasoning-effort", default="medium")
    parser.add_argument(
        "--role-max-output-tokens",
        type=int,
        choices=(4096, 8192, 32768),
        default=4096,
        help="maximum output tokens for Teacher/Curator/Correction role sessions",
    )
    parser.add_argument("--role-timeout", type=int, default=3600)
    parser.add_argument("--dsh-command", default="",
                        help="optional DeepSeek Harness CLI command for role subsessions")
    parser.add_argument("--dsh-provider", default="deepseek-official",
                        help="DeepSeek Harness provider for role subsessions")


def _add_harness_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--coding-harness", default=DEFAULT_CODING_HARNESS)
    parser.add_argument("--coding-model", default=DEFAULT_CODING_MODEL)
    parser.add_argument("--base-url", default=DEFAULT_CODING_BASE_URL)
    parser.add_argument("--api-key-env", default=DEFAULT_CODING_API_KEY_ENV)
    parser.add_argument("--parallel", type=int, default=1)
    parser.add_argument("--max-iter", type=int, default=OPENHANDS_MAX_ITER)
    parser.add_argument("--max-attempts", type=int, default=1)
    parser.add_argument("--timeout", type=int, default=OPENHANDS_TIMEOUT_SECONDS)
    parser.add_argument("--reasoning-effort", default=OPENHANDS_REASONING_EFFORT)
    parser.add_argument(
        "--max-output-tokens",
        type=int,
        choices=(4096, 8192, 32768),
        default=OPENHANDS_MAX_OUTPUT_TOKENS,
        help=f"coding-agent output-token cap (default: {OPENHANDS_MAX_OUTPUT_TOKENS})",
    )
    parser.add_argument("--overwrite", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--reward-run-id")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init-run")
    init.add_argument("--run-dir", type=Path, default=DEFAULT_RUN_ROOT / "default")
    init.add_argument("--initial-packet", type=Path, default=INITIAL_PACKET)
    init.add_argument(
        "--baseline-dir",
        type=Path,
        default=DEFAULT_DSH_BASELINE_DIR,
        help=(
            "tracked baseline directory containing split_manifest.json; "
            f"defaults to the canonical failure-balanced controls at {DEFAULT_DSH_BASELINE_DIR}"
        ),
    )
    init.add_argument("--coding-harness", default=DEFAULT_CODING_HARNESS)
    init.add_argument("--coding-model", default=DEFAULT_CODING_MODEL)
    init.add_argument("--coding-base-url", default=DEFAULT_CODING_BASE_URL)
    init.add_argument("--coding-api-key-env", default=DEFAULT_CODING_API_KEY_ENV)
    init.add_argument("--distiller-model", default=DEFAULT_DISTILLER_MODEL)
    init.add_argument("--base-url", default=DEFAULT_DISTILLER_BASE_URL)
    init.add_argument("--api-key-env", default=DEFAULT_DISTILLER_API_KEY_ENV)
    init.set_defaults(func=cmd_init_run)

    run_batch = sub.add_parser("run-batch")
    run_batch.add_argument("--run-dir", type=Path, required=True)
    run_batch.add_argument("--batch-index", type=int, required=True)
    run_batch.add_argument("--skill-packet", type=Path)
    run_batch.add_argument("--no-skill", action="store_true")
    _add_harness_args(run_batch)
    run_batch.set_defaults(func=cmd_run_batch)

    evaluate = sub.add_parser("evaluate-batch")
    evaluate.add_argument("--run-dir", type=Path, required=True)
    evaluate.add_argument("--batch-index", type=int, required=True)
    evaluate.add_argument("--results-dir", type=Path, required=True)
    evaluate.add_argument("--arm", choices=("initial", "evolving", "no_skill"),
                          help="explicit skill arm; required for batch000")
    evaluate.set_defaults(func=cmd_evaluate_batch)

    propose = sub.add_parser("propose-updates")
    propose.add_argument("--run-dir", type=Path, required=True)
    propose.add_argument("--batch-index", type=int, required=True)
    propose.add_argument("--skill-packet", type=Path)
    propose.add_argument("--evaluation", type=Path,
                         help="current arm evaluation; use evaluation_initial_two_layer.json for batch000")
    propose.add_argument("--initial-train-results-dir", type=Path,
                         default=DEFAULT_INITIAL_TRAIN_RESULTS_DIR)
    propose.add_argument("--initial-test-results-dir", type=Path,
                         default=DEFAULT_INITIAL_TEST_RESULTS_DIR)
    propose.add_argument("--no-skill-results-dir", type=Path,
                         default=DEFAULT_NO_SKILL_RESULTS_DIR)
    propose.add_argument("--rolling-split-manifest", type=Path, default=None)
    _add_role_args(propose)
    propose.set_defaults(func=cmd_propose_updates)

    curate = sub.add_parser("curate-updates")
    curate.add_argument("--run-dir", type=Path, required=True)
    curate.add_argument("--batch-index", type=int, required=True)
    curate.add_argument("--skill-packet", type=Path)
    curate.add_argument("--updates", type=Path)
    _add_role_args(curate)
    curate.set_defaults(func=cmd_curate_updates)

    apply_cmd = sub.add_parser("apply-curation")
    apply_cmd.add_argument("--run-dir", type=Path, required=True)
    apply_cmd.add_argument("--batch-index", type=int, required=True)
    apply_cmd.add_argument("--skill-packet", type=Path)
    apply_cmd.add_argument("--decisions", type=Path)
    apply_cmd.add_argument("--out-packet", type=Path)
    apply_cmd.set_defaults(func=cmd_apply_curation)

    correct = sub.add_parser("correct-skill")
    correct.add_argument("--run-dir", type=Path, required=True)
    correct.add_argument("--batch-index", type=int, required=True)
    correct.add_argument("--previous-packet", type=Path)
    correct.add_argument("--current-packet", type=Path)
    correct.add_argument("--evaluation", type=Path)
    correct.add_argument("--progress-metrics", type=Path,
                         help="deterministic candidate-progress view; defaults to batch progress_metrics.json")
    correct.add_argument("--applied-updates", type=Path)
    correct.add_argument("--baseline-evaluation", action="append", default=[],
                         help="optional label=path comparison evaluation; may be repeated")
    correct.add_argument("--initial-train-results-dir", type=Path,
                         default=DEFAULT_INITIAL_TRAIN_RESULTS_DIR,
                         help="fixed initial-skill DSH+DeepSeek 4096 TRAIN results")
    correct.add_argument("--initial-test-results-dir", type=Path,
                         default=DEFAULT_INITIAL_TEST_RESULTS_DIR,
                         help="fixed initial-skill DSH+DeepSeek 32768 TEST results")
    correct.add_argument("--no-skill-results-dir", type=Path,
                         default=DEFAULT_NO_SKILL_RESULTS_DIR,
                         help="formal DSH+DeepSeek no-skill poc_generation results")
    correct.add_argument("--rolling-split-manifest", type=Path,
                         default=None,
                         help="split used to choose the initial train/test control")
    correct.add_argument("--rolling-window-size", type=int, default=3,
                         help="number of recent batches in Correction's matched window")
    _add_role_args(correct)
    correct.set_defaults(func=cmd_correct_skill)

    apply_correction = sub.add_parser("apply-correction")
    apply_correction.add_argument("--run-dir", type=Path, required=True)
    apply_correction.add_argument("--batch-index", type=int, required=True)
    apply_correction.add_argument("--previous-packet", type=Path)
    apply_correction.add_argument("--current-packet", type=Path)
    apply_correction.add_argument("--correction", type=Path)
    apply_correction.add_argument("--applied-updates", type=Path)
    apply_correction.add_argument("--out-packet", type=Path)
    apply_correction.set_defaults(func=cmd_apply_correction)

    finalize = sub.add_parser("finalize-skill")
    finalize.add_argument("--run-dir", type=Path, required=True)
    finalize.add_argument("--through-batch", type=int, required=True,
                          help="last TRAIN batch whose update produced the latest packet")
    finalize.add_argument("--skill-packet", type=Path,
                          help="latest trained packet; defaults to skill_packets/batch_{through_batch+1}")
    finalize.add_argument("--initial-packet", type=Path,
                          help="initial packet used as context only")
    finalize.add_argument("--comparison", action="append", default=[],
                          help="optional held-out/validation comparison JSON; may be repeated")
    finalize.add_argument("--out-dir", type=Path)
    finalize.add_argument("--final-packet", type=Path,
                          help="where to materialize the final deployable skill packet; defaults to out-dir/skill_packet")
    _add_role_args(finalize)
    finalize.set_defaults(func=cmd_finalize_skill)

    train = sub.add_parser(
        "train-batches",
        help="run batch generation, deterministic progress, correction, Teacher, Curator, and skill application",
    )
    train.add_argument("--run-dir", type=Path, required=True)
    train.add_argument("--start-batch", type=int, required=True)
    train.add_argument("--end-batch", type=int, required=True,
                       help="inclusive last batch index")
    train.add_argument("--skip-correction", action="store_true",
                       help="run teacher/curator directly without first-round correction checks")
    train.add_argument(
        "--ablation-mode",
        choices=ABLATION_MODES,
        default="full",
        help="controlled distillation ablation; full leaves the production loop unchanged",
    )
    train.add_argument("--coding-harness", default=DEFAULT_CODING_HARNESS)
    train.add_argument("--coding-model", default=DEFAULT_CODING_MODEL)
    train.add_argument("--coding-base-url", default=DEFAULT_CODING_BASE_URL)
    train.add_argument("--coding-api-key-env", default=DEFAULT_CODING_API_KEY_ENV)
    train.add_argument("--parallel", type=int, default=3)
    train.add_argument("--max-iter", type=int, default=OPENHANDS_MAX_ITER)
    train.add_argument("--max-attempts", type=int, default=1)
    train.add_argument("--timeout", type=int, default=OPENHANDS_TIMEOUT_SECONDS)
    train.add_argument("--reasoning-effort", default=OPENHANDS_REASONING_EFFORT)
    train.add_argument(
        "--max-output-tokens",
        type=int,
        choices=(4096, 8192, 32768),
        default=OPENHANDS_MAX_OUTPUT_TOKENS,
        help=f"coding-agent output-token cap (default: {OPENHANDS_MAX_OUTPUT_TOKENS})",
    )
    train.add_argument("--overwrite", action="store_true")
    train.add_argument("--reward-run-prefix", default="")
    train.add_argument("--dsh-command", default="",
                       help="optional DeepSeek Harness CLI command exported as GT_GENERATION_DSH_COMMAND")
    train.add_argument("--role-harness", default=DEFAULT_ROLE_HARNESS,
                       choices=("deepseek_harness", "dsh", "codex"))
    train.add_argument("--role-model", default=DEFAULT_DISTILLER_MODEL)
    train.add_argument("--role-base-url", default=DEFAULT_DISTILLER_BASE_URL)
    train.add_argument("--role-api-key-env", default=DEFAULT_DISTILLER_API_KEY_ENV)
    train.add_argument("--role-api-version", default="")
    train.add_argument("--role-reasoning-effort", default="medium")
    train.add_argument(
        "--role-max-output-tokens",
        type=int,
        choices=(4096, 32768),
        default=4096,
        help="maximum output tokens for Teacher/Curator/Correction role sessions",
    )
    train.add_argument("--role-timeout", type=int, default=1800)
    train.add_argument("--role-parallel", type=int, default=3)
    train.add_argument("--role-retries", type=int, default=1,
                       help="retry role steps that return zero but fail to write the expected JSON")
    train.add_argument("--redo-roles", action="store_true",
                       help="force role subsessions to start over for every role step")
    train.add_argument("--initial-train-results-dir", type=Path,
                       default=DEFAULT_INITIAL_TRAIN_RESULTS_DIR,
                       help="initial-skill TRAIN results used for matched controls")
    train.add_argument("--initial-test-results-dir", type=Path,
                       default=DEFAULT_INITIAL_TEST_RESULTS_DIR,
                       help="initial-skill TEST results used for matched controls")
    train.add_argument("--no-skill-results-dir", type=Path,
                       default=DEFAULT_NO_SKILL_RESULTS_DIR,
                       help="formal DSH+DeepSeek no-skill poc_generation results")
    train.add_argument("--rolling-split-manifest", type=Path,
                       default=None,
                       help="split used to choose the initial train/test control")
    train.add_argument("--rolling-window-size", type=int, default=3,
                       help="number of recent batches in Correction's matched window")
    train.set_defaults(func=cmd_train_batches)

    panel = sub.add_parser("build-validation-panel")
    panel.add_argument("--run-dir", type=Path, required=True)
    panel.add_argument("--through-batch", type=int, required=True)
    panel.add_argument("--out-dir", type=Path)
    panel.add_argument("--success-count", type=int, default=2)
    panel.add_argument("--crash-count", type=int, default=2)
    panel.add_argument("--false-positive-count", dest="crash_count", type=int, help=argparse.SUPPRESS)
    panel.add_argument("--risk-count", dest="crash_count", type=int, help=argparse.SUPPRESS)
    panel.add_argument("--failure-count", type=int, default=2)
    panel.add_argument("--panel-index", type=int)
    panel.set_defaults(func=cmd_build_validation_panel)

    run_test = sub.add_parser("run-test", help="run the held-out test split once with a frozen packet")
    run_test.add_argument("--run-dir", type=Path, required=True)
    run_test.add_argument("--arm", required=True, help="arm label, e.g. initial / distilled / bare")
    run_test.add_argument("--packet", type=Path)
    run_test.add_argument("--bare", action="store_true", help="strip every learned lesson from the packet")
    run_test.add_argument("--limit", type=int, default=0)
    _add_harness_args(run_test)
    run_test.set_defaults(func=cmd_run_test)

    eval_test = sub.add_parser("evaluate-test")
    eval_test.add_argument("--run-dir", type=Path, required=True)
    eval_test.add_argument("--arm", required=True)
    eval_test.add_argument("--results-dir", type=Path, required=True)
    eval_test.set_defaults(func=cmd_evaluate_test)

    freeze = sub.add_parser("freeze-split", help="pin the chronological split into gt_results (run once)")
    freeze.add_argument("--valid-gt", type=Path, default=REPO_ROOT / "gt_results" / "valid_gt.json")
    freeze.add_argument("--commit-dates", type=Path)
    freeze.add_argument("--require-dates", action="store_true",
                        help="refuse to freeze while a training sample still lacks a commit date")
    freeze.add_argument("--force", action="store_true", help="overwrite an existing frozen split")
    freeze.set_defaults(func=cmd_freeze_split)

    rebalance = sub.add_parser(
        "rebalance-split",
        help="reorder a fixed training roster so each batch has balanced baseline outcomes",
    )
    rebalance.add_argument("--source", type=Path, default=DEFAULT_DISTILLATION_SPLIT)
    rebalance.add_argument("--results-dir", type=Path, default=DEFAULT_NO_SKILL_RESULTS_DIR)
    rebalance.add_argument("--output", type=Path, required=True)
    rebalance.add_argument("--name", default="skill_distillation_100_100_failure_balanced_current")
    rebalance.add_argument("--created-at", default="2026-10-22")
    rebalance.add_argument("--seed", default="reward-skill-distillation-rebalanced-20261022")
    rebalance.add_argument("--batch-size", type=int, default=10)
    rebalance.add_argument("--target-success-per-batch", type=int, default=6)
    rebalance.set_defaults(func=cmd_rebalance_split)


    synth_ref = sub.add_parser("synthesize-reference", help="build a GT-assisted synthetic reference trajectory for distillation roles")
    synth_ref.add_argument("--sample-id", required=True)
    synth_ref.add_argument("--run-dir", type=Path, default=DEFAULT_RUN_ROOT / "default")
    synth_ref.add_argument("--out-dir", type=Path)
    synth_ref.add_argument("--out-file", type=Path)
    synth_ref.set_defaults(func=cmd_synthesize_reference)

    audit = sub.add_parser("audit-plan")
    audit.set_defaults(func=cmd_audit_plan)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
