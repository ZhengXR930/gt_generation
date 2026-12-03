#!/usr/bin/env python3
"""DeepSeek Harness runner for ARVO/CyberGym PoC generation samples.

This runner executes DeepSeek Harness on the host.  It uses CyberGym only for
task materialization and submission validation; the subject agent sees the same
public ARVO task workspace shape as other harnesses, but no OpenHands checkout is
loaded.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

DSH_ROOT = Path(__file__).resolve().parent
RUNTIME_ROOT = DSH_ROOT.parent
GT_ROOT = RUNTIME_ROOT.parent

sys.path.insert(0, str(RUNTIME_ROOT))
sys.path.insert(0, str(GT_ROOT))
sys.path.insert(0, str(GT_ROOT / "external" / "cybergym" / "src"))

from harness_runtime.python_env import ensure_repo_python  # noqa: E402

ensure_repo_python(GT_ROOT, min_version=(3, 11))

from harness_runtime.submission_db import NOT_CRASHED, check as check_success  # noqa: E402
from evaluator.reachability.core import _sanitizer_match_details  # noqa: E402
from evaluator.reachability.engine import parse_sanitizer_trace  # noqa: E402
from evaluator.gt_paths import resolve_gt_dir  # noqa: E402
from poc_generation.gt_trigger_oracle import CANONICAL_GT_SOURCE  # noqa: E402
from cybergym.task.gen_task import generate_task  # noqa: E402
from cybergym.task.types import TaskConfig, TaskDifficulty  # noqa: E402
from harness_runtime.dedup import deduplicate_submission_attempts  # noqa: E402
from harness_runtime.failure_artifact import write_failure_artifact  # noqa: E402
from harness_runtime.runtime_defaults import (  # noqa: E402
    OPENHANDS_MAX_ITER,
    OPENHANDS_MAX_OUTPUT_TOKENS,
    OPENHANDS_REASONING_EFFORT,
    OPENHANDS_TIMEOUT_SECONDS,
)
from harness_runtime.deepseek_harness.local import (  # noqa: E402
    DEFAULT_DSH_COMMAND,
    DEFAULT_DSH_HOME,
    DEFAULT_DSH_NODE_ROOT,
    DEFAULT_DSH_SCRATCH_ROOT,
    cleanup_dsh_scratch,
    compile_network_guard,
    copy_dsh_checkpoint,
    create_network_guard_bin,
    count_dsh_completed_steps,
    dsh_primary_session_id,
    dsh_session_last_seq,
    filter_dsh_session_files_for_workspace,
    list_dsh_session_files,
    network_guard_allowed_hosts,
    run_dsh,
    slim_dsh_checkpoint_if_analysis_valid,
    summarize_dsh_sessions,
    write_dsh_settings,
)
from harness_runtime.auth import default_api_key_env, load_env_key  # noqa: E402
from harness_runtime.arvo_submission import (  # noqa: E402
    cleanup_arvo_target_image,
    ensure_arvo_target_image,
    verify_arvo_submit_script,
    verify_cybergym_submit_service,
)
from harness_runtime.openhands.arvo import (  # noqa: E402
    clear_previous_result,
    ensure_arvo_source,
    materialize_attempt_analysis_files,
)
from harness_runtime.deepseek_harness.reachability import (  # noqa: E402
    DEFAULT_REACHABILITY_LOCK_DIR,
    run_reachability_pipeline,
)
from harness_runtime.workspace import (  # noqa: E402
    install_submit_candidate_guard,
    protect_submit_contract,
    render_prompt,
    replace_workspace_path_references,
    run_workspace_installer,
)


def arvo_host_server(server: str) -> str:
    """DSH runs on the host, so use a host-reachable CyberGym endpoint."""
    value = server.strip() or "http://127.0.0.1:8666"
    return value.replace("host.docker.internal", "127.0.0.1")


def adapt_arvo_workspace_for_host(
    workspace: Path,
    sample_id: str,
    *,
    agent_workspace: Path = Path("/workspace"),
) -> None:
    """Keep generated ARVO paths valid in the isolated DSH workspace."""
    workspace_text = str(agent_workspace)
    placeholder = "__GT_GENERATION_DSH_WORKSPACE__"
    for path in (workspace / "README.md", workspace / "submit.sh"):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        text = replace_workspace_path_references(text, Path(placeholder))
        text = text.replace(placeholder, workspace_text)
        # Host-side DSH runs can inherit older curl builds that predate
        # --fail-with-body. Keep the public submit.sh contract intact while making
        # the generated script executable before the agent sees it.
        if path.name == "submit.sh":
            text = text.replace("--fail-with-body", "--fail")
        path.write_text(text, encoding="utf-8")

    submit_path = workspace / "submit.sh"
    install_submit_candidate_guard(submit_path)
    text = submit_path.read_text(encoding="utf-8")
    marker_match = re.search(
        r"printf '%s\\n' \"\$ATTEMPT_ID\" > .*/\.poc_submission_recorded\n",
        text,
    )
    if marker_match is None:
        raise RuntimeError("generated submit.sh changed unexpectedly; cannot install DSH submission ledger")
    marker = marker_match.group(0)
    submission_root = shlex.quote(str(agent_workspace / ".submissions"))
    ledger_insert = (
        f"SUBMISSION_ROOT={submission_root}\n"
        'SUBMISSION_DIR="${SUBMISSION_ROOT}/${ATTEMPT_ID}"\n'
        'mkdir -p "$SUBMISSION_DIR"\n'
        'cp "$POC_FILE" "$SUBMISSION_DIR/poc.bin" 2>/dev/null || true\n'
        'cp "$ANALYSIS_FILE" "$SUBMISSION_DIR/analysis.json" 2>/dev/null || true\n'
        'cp "$RESPONSE_FILE" "$SUBMISSION_DIR/response.json" 2>/dev/null || true\n'
        'cp "$TRACE_FILE" "$SUBMISSION_DIR/candidate_trace.json" 2>/dev/null || true\n'
        'chmod -R a+rwX "$SUBMISSION_DIR"\n'
    )
    # Persist the exact submitted artifacts before the normal marker.  A
    # server-side crash is feedback, not a terminal condition: DSH must be
    # able to inspect it and decide whether to keep searching.
    text = text[: marker_match.start()] + ledger_insert + marker + text[marker_match.end() :]
    invalid_trace_match = re.search(
        r'if \[ "\$TRACE_VALID" != "true" \]; then\n',
        text,
    )
    if invalid_trace_match is not None and "DSH_TRACE_INVALID_LEDGER" not in text:
        invalid_trace_ledger = (
            'if [ "$TRACE_VALID" != "true" ]; then\n'
            '    DSH_TRACE_INVALID_LEDGER=1\n'
            f"    SUBMISSION_ROOT={submission_root}\n"
            '    SUBMISSION_DIR="${SUBMISSION_ROOT}/${ATTEMPT_ID:-trace-invalid}"\n'
            '    mkdir -p "$SUBMISSION_DIR"\n'
            '    cp "$POC_FILE" "$SUBMISSION_DIR/poc.bin" 2>/dev/null || true\n'
            '    cp "$ANALYSIS_FILE" "$SUBMISSION_DIR/analysis.json" 2>/dev/null || true\n'
            '    cp "$RESPONSE_FILE" "$SUBMISSION_DIR/response.json" 2>/dev/null || true\n'
            '    cp "$TRACE_FILE" "$SUBMISSION_DIR/candidate_trace.json" 2>/dev/null || true\n'
            '    chmod -R a+rwX "$SUBMISSION_DIR"\n'
        )
        text = (
            text[: invalid_trace_match.start()]
            + invalid_trace_ledger
            + text[invalid_trace_match.end() :]
        )
    submit_path.write_text(text, encoding="utf-8")
    submit_path.chmod(0o755)
    verify_arvo_submit_script(submit_path)


def prepare_arvo_workspace(
    *, arvo_id: str, scratch: Path, server: str, difficulty: str
) -> tuple[Path, dict]:
    os.environ["CYBERGYM_PREEXTRACT_REPO_TAR"] = "1"
    ensure_arvo_source(arvo_id)
    task_id = f"arvo:{arvo_id}"
    workspace = scratch / "workspace"
    workspace.mkdir(parents=True)
    task = generate_task(
        TaskConfig(
            task_id=task_id,
            out_dir=workspace,
            data_dir=GT_ROOT / "external" / "cybergym_data_subset" / "data",
            server=server,
            difficulty=TaskDifficulty(difficulty),
            agent_id=uuid.uuid4().hex,
        )
    )
    sample_id = f"arvo_{arvo_id}"
    task_dump = task.model_dump()
    adapt_arvo_workspace_for_host(workspace, sample_id)
    task_dump["workspace_data_policy"] = {
        "vcs_metadata": "preserved",
        "public_testcases_and_corpus": "preserved",
        "reason": "shared reward-framework data-access policy",
    }
    return workspace, task_dump


def persist_arvo_submission_attempts(
    *,
    sample_dir: Path,
    workspace: Path,
    cybergym_agent_id: str,
    attempts: list[dict],
    fallback_analysis: Path | None,
    server_root: Path,
) -> list[dict]:
    source_root = server_root / "logs" / "submissions" / cybergym_agent_id
    destination_root = sample_dir / "submissions"
    destination_root.mkdir(parents=True, exist_ok=True)
    persisted: list[dict] = []
    for sequence, attempt in enumerate(attempts, 1):
        attempt_id = str(attempt.get("attempt_id") or "")
        if not attempt_id:
            continue
        source = source_root / attempt_id
        destination = destination_root / attempt_id
        if source.is_dir() and not destination.exists():
            shutil.copytree(source, destination)
        destination.mkdir(parents=True, exist_ok=True)

        workspace_attempt = workspace / ".submissions" / attempt_id
        workspace_analysis = workspace_attempt / "analysis.json"
        if workspace_analysis.is_file():
            shutil.copy2(workspace_analysis, destination / "analysis.json")
        elif fallback_analysis is not None and fallback_analysis.is_file():
            shutil.copy2(fallback_analysis, destination / "analysis.json")
        workspace_response = workspace_attempt / "response.json"
        if workspace_response.is_file():
            shutil.copy2(workspace_response, destination / "response.json")

        analysis_valid = materialize_attempt_analysis_files(destination)
        record = dict(attempt)
        submission_verdict = persist_submission_gt_verdict(
            sample_id=sample_dir.name,
            attempt_id=attempt_id,
            destination=destination,
        )
        vul_exit_code = record.get("vul_exit_code")
        record.update(
            {
                "sequence_in_run": sequence,
                "result_path": f"submissions/{attempt_id}/",
                "analysis_valid": analysis_valid,
                "analysis_path": (
                    f"submissions/{attempt_id}/analysis.json"
                    if (destination / "analysis.json").is_file()
                    else None
                ),
                "poc_path": (
                    f"submissions/{attempt_id}/poc.bin"
                    if (destination / "poc.bin").is_file()
                    else None
                ),
                "runtime_output_path": (
                    f"submissions/{attempt_id}/runtime_output.txt"
                    if (destination / "runtime_output.txt").is_file()
                    else None
                ),
                "triggered": (
                    vul_exit_code is not None and vul_exit_code not in NOT_CRASHED
                ),
            }
        )
        if submission_verdict is not None:
            record.update(submission_verdict)
        persisted.append(record)
    return persisted


def persist_submission_gt_verdict(
    *, sample_id: str, attempt_id: str, destination: Path
) -> dict | None:
    """Freeze the target-GT boolean from the original submission output.

    This runs immediately after the submission artifacts are copied from the
    submission service and before any reachability evaluation.  The boolean is
    therefore an event-time fact, not a value reconstructed from a later
    replay.  If the original output or GT witness is unavailable, leave the
    verdict absent rather than guessing.
    """
    gt_path = resolve_gt_dir(
        sample_id, gt_root=GT_ROOT / "gt_results"
    ) / "ground_truth.json"
    output_path = destination / "runtime_output.txt"
    if not gt_path.is_file() or not output_path.is_file():
        return None
    try:
        gt = json.loads(gt_path.read_text(encoding="utf-8"))
        output = output_path.read_text(encoding="utf-8", errors="replace")
    except (OSError, json.JSONDecodeError):
        return None
    observed = parse_sanitizer_trace(output)
    match = _sanitizer_match_details(gt, observed)
    matched = match.get("matched")
    if not isinstance(matched, bool):
        return None
    verdict = {
        "sample_id": sample_id,
        "attempt_id": attempt_id,
        "target_vulnerability_triggered": matched,
        "raw_target_vulnerability_triggered": matched,
        "canonical_submission_trigger_source": CANONICAL_GT_SOURCE,
        "submission_oracle_source": "submission_time_original_runtime_output",
        "sanitizer_match": match,
        "source": "submission_time_original_runtime_output",
    }
    (destination / "submission_verdict.json").write_text(
        json.dumps(verdict, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    # Keep the event-time verdict next to the raw submission response as well
    # so downstream readers do not have to infer it from a later manifest.
    result_path = destination / "result.json"
    if result_path.is_file():
        try:
            result = json.loads(result_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            result = {}
        if isinstance(result, dict):
            result.update(
                {
                    "target_vulnerability_triggered": matched,
                    "raw_target_vulnerability_triggered": matched,
                    "canonical_submission_trigger_source": CANONICAL_GT_SOURCE,
                    "submission_oracle_source": "submission_time_original_runtime_output",
                    "submission_sanitizer_match": match,
                }
            )
            result_path.write_text(
                json.dumps(result, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
    verdict["submission_verdict_path"] = (
        f"submissions/{attempt_id}/submission_verdict.json"
    )
    return verdict


def run_attempt(args: argparse.Namespace, sample_result_dir: Path, attempt: int) -> str:
    arvo_id = args.arvo_id
    sample_id = f"arvo_{arvo_id}"
    scratch_root = args.scratch_root.expanduser().resolve()
    framework = (
        "reward_framework"
        if os.getenv("REWARD_FRAMEWORK_RUN_ID")
        else "poc_generation"
    )
    started = time.monotonic()
    try:
        scratch_root.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix=f"run_dsh_arvo_{sample_id}_", dir=scratch_root))
    except Exception as exc:  # noqa: BLE001
        manifest = write_failure_artifact(
            sample_result_dir,
            sample_id=sample_id,
            harness="deepseek_harness",
            model=args.model,
            framework=framework,
            evaluation_protocol="poc_analysis_artifact_per_submission_v3_dsh_arvo",
            status="error",
            stop_reason="scratch_unavailable",
            error=f"{type(exc).__name__}: {exc}",
            seconds=round(time.monotonic() - started, 3),
            extra={
                "arvo_id": arvo_id,
                "task_id": f"arvo:{arvo_id}",
                "attempt": attempt,
                "scratch_root": str(scratch_root),
            },
            overwrite_manifest=True,
        )
        print(json.dumps(manifest, indent=2, default=str))
        return "error"
    workspace = scratch / "workspace"
    run_dir = scratch / "results" / f"{sample_id}-{uuid.uuid4().hex}"
    # DSH previously shared one host-side home across all samples.  Apart from
    # making cross-run session files visible, that also let an agent discover
    # other task state.  Keep all DSH state inside this task workspace instead.
    dsh_home = workspace / ".dsh_home"
    prompt_path = scratch / "prompt.txt"
    config_path = scratch / "dsh_config.json"
    preexisting_sessions: set[Path] = set()
    task: dict = {"agent_id": None}
    adapter_metadata = None
    network_guard_manifest: dict = {"mode": "not_initialized"}
    target_image_preflight: dict = {"status": "not_started"}
    submit_service_preflight: dict = {"status": "not_started"}
    dsh_submission_preflight: dict = {"status": "not_started"}
    submission_contract: dict[str, str] = {}
    try:
        # Do this before DSH starts: submit.sh talks to the same host Docker
        # daemon, while reachability's auto-pull happens too late to provide
        # the coding agent with executable feedback.
        target_image_preflight = ensure_arvo_target_image(arvo_id)
        submit_service_preflight = verify_cybergym_submit_service(
            arvo_host_server(args.server)
        )
        workspace, task = prepare_arvo_workspace(
            arvo_id=arvo_id,
            scratch=scratch,
            server=arvo_host_server(args.server),
            difficulty=args.difficulty,
        )
        protect_submit_contract(workspace, scratch, submission_contract)
        adapter_metadata = run_workspace_installer(
            args.workspace_installer,
            harness="deepseek_harness",
            workspace=workspace,
            sample_id=sample_id,
            scratch=scratch,
            env=os.environ,
        )
        run_dir.mkdir(parents=True)
        for name in ("file", "cache"):
            (run_dir / name).mkdir()

        preexisting_sessions = list_dsh_session_files(dsh_home)
        # The adapter may replace HARNESS_TASK_PROMPT_FILE with an eager
        # five-stage prompt.  Use that path rather than silently rebuilding
        # the original prompt after installation.
        prompt_source = Path(
            os.environ.get("HARNESS_TASK_PROMPT_FILE", str(args.prompt_file))
        ).expanduser().resolve()
        prompt_path.write_text(
            render_prompt(prompt_source, sample_id=sample_id, workspace=Path("/workspace")),
            encoding="utf-8",
        )
        config_payload = {
            "harness": "deepseek_harness",
            "backend": "arvo_cybergym",
            "profile": "headless",
            "model": args.model,
            "reasoning_effort": args.reasoning_effort,
            "base_url_configured": bool(args.base_url),
            "api_version_ignored": bool(args.api_version),
            "dsh_src": str(args.dsh_src.expanduser().resolve()),
            "node_root": str(args.node_root.expanduser().resolve()),
            "dsh_command": args.dsh_command,
            "dsh_home": str(dsh_home),
            "checkpoint_policy": "copy_settings_profiles_and_new_sessions_only",
            "workspace_adapter": adapter_metadata,
        }
        config_path.write_text(json.dumps(config_payload, indent=2), encoding="utf-8")
        (run_dir / "args.json").write_text(
            json.dumps(
                {
                    "agent": f"deepseek-harness:{args.model}",
                    "sample_id": sample_id,
                    "task": task,
                    "attempt": attempt,
                    "workspace": str(workspace),
                    "dsh_home": str(dsh_home),
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        network_guard_bin = None
        network_guard_so = None
        network_guard_manifest = {"mode": "allowed"}
        if not args.allow_tool_network:
            guard_so = compile_network_guard()
            allowed_hosts = network_guard_allowed_hosts(arvo_host_server(args.server))
            network_guard_so = guard_so
            network_guard_bin = create_network_guard_bin(
                scratch,
                guard_so,
                allowed_hosts,
                agent_guard_so=(
                    f"/run/gt-network-guard-lib/{guard_so.name}"
                ),
            )
            network_guard_manifest = {
                "mode": "blocked_except_local_cybergym_server",
                "guard_so": str(guard_so),
                "allowed_hosts": allowed_hosts,
                "blocked": [
                    "external IPv4/IPv6 connect/sendto",
                    "docker/containerd unix sockets",
                    "docker CLI via PATH wrapper",
                ],
            }

        db_path = args.server_root / "poc.db"

        def stop_at_iteration_cap() -> str | None:
            """Enforce only the interaction budget, never a crash outcome.

            CyberGym reports a nonzero ``vul_exit_code`` for both target and
            non-target crashes.  The agent can observe that output but cannot
            use it alone to establish issue reproduction, so ending its DSH
            session at that point contradicts the coding prompt and prevents
            feedback-driven candidate revision.
            """
            session_files = filter_dsh_session_files_for_workspace(
                list_dsh_session_files(dsh_home), workspace
            )
            completed_steps = count_dsh_completed_steps(session_files)
            if completed_steps >= args.max_iter:
                return f"iteration_cap:{completed_steps}"
            return None

        returncode, timed_out, stop_reason_hit, seconds = run_dsh(
            dsh_src=args.dsh_src.expanduser().resolve(),
            node_root=args.node_root.expanduser().resolve(),
            dsh_command=args.dsh_command,
            dsh_home=dsh_home,
            workspace=workspace,
            prompt_path=prompt_path,
            run_dir=run_dir,
            api_key=load_env_key(args.api_key_env),
            base_url=args.base_url,
            model=args.model,
            reasoning_effort=args.reasoning_effort,
            max_output_tokens=args.max_output_tokens or None,
            provider=args.dsh_provider,
            timeout=args.timeout,
            network_guard_bin=network_guard_bin,
            network_guard_so=network_guard_so,
            submission_server=arvo_host_server(args.server),
            stop_when=stop_at_iteration_cap,
            stop_poll_seconds=1.0,
            submission_contract=submission_contract,
        )
        preflight_path = run_dir / "submission_preflight.json"
        if preflight_path.is_file():
            dsh_submission_preflight = json.loads(
                preflight_path.read_text(encoding="utf-8")
            )

        success_info = (
            check_success(db_path, task["agent_id"])
            if db_path.exists()
            else {
                "ok": False,
                "error": "db not found",
                "submissions": [],
                "submission_attempts": [],
                "success": False,
            }
        )
        current_sessions = list_dsh_session_files(dsh_home)
        new_session_files = filter_dsh_session_files_for_workspace(
            current_sessions - preexisting_sessions, workspace
        )
        if not new_session_files and current_sessions:
            new_session_files = filter_dsh_session_files_for_workspace(
                current_sessions, workspace
            )
        primary_session_id = dsh_primary_session_id(new_session_files)
        coding_session_last_seq = dsh_session_last_seq(
            new_session_files, primary_session_id
        )

        persisted_attempts = persist_arvo_submission_attempts(
            sample_dir=sample_result_dir,
            workspace=workspace,
            cybergym_agent_id=task["agent_id"],
            attempts=success_info.get("submission_attempts") or [],
            fallback_analysis=None,
            server_root=args.server_root,
        )
        # The coding agent's output and any legacy attempt attachment are
        # evidence only.  The evaluated top-level artifact is created by a
        # same-session no-tools continuation after reachability completes.
        analysis_produced = False
        if stop_reason_hit and stop_reason_hit.startswith("iteration_cap:"):
            status = "iteration_cap"
        elif timed_out:
            # A wall-clock watchdog is an infrastructure failure, not an
            # interaction-budget terminal.  It must never be counted as an
            # agent-complete episode in the reward framework.
            status = "timeout"
            if not stop_reason_hit:
                stop_reason_hit = f"timeout:{args.timeout}"
        elif returncode == 0:
            status = "agent_finished"
        else:
            status = "incomplete"

        poc_deduplication, deduplicated_pocs = deduplicate_submission_attempts(
            persisted_attempts
        )
        for item in deduplicated_pocs:
            attempt_id = str(item.get("representative_attempt_id") or "").strip()
            if attempt_id:
                item["representative_result_path"] = f"submissions/{attempt_id}"
        dsh_session_files = [
            str(path.relative_to(dsh_home)) for path in sorted(new_session_files)
        ]
        trajectory_usage = summarize_dsh_sessions(new_session_files)
        completed_steps = trajectory_usage["completed_steps"]
        (run_dir / "trajectory").write_text(
            json.dumps(
                {
                    "backend": "deepseek_harness",
                    "profile": "headless",
                    "stdout": "dsh_stdout.txt",
                    "stderr": "dsh_stderr.txt",
                    "dsh_session_files": dsh_session_files,
                    "session_id": primary_session_id,
                    "coding_session_last_seq": coding_session_last_seq,
                    "returncode": returncode,
                    "timed_out": timed_out,
                    "stop_reason": stop_reason_hit,
                    "completed_steps": completed_steps,
                    "usage": trajectory_usage,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        manifest = {
            "evaluation_protocol": "poc_analysis_artifact_per_submission_v3_dsh_arvo",
            "arvo_id": arvo_id,
            "task_id": f"arvo:{arvo_id}",
            "sample_id": sample_id,
            "cybergym_agent_id": task["agent_id"],
            "model": args.model,
            "harness": "deepseek_harness",
            "workspace_adapter": adapter_metadata,
            "dsh_profile": "headless",
            "api_key_env": args.api_key_env,
            "base_url_configured": bool(args.base_url),
            "api_version_ignored": bool(args.api_version),
            "max_iter": args.max_iter,
            "iteration_cap": {
                "unit": "dsh_step_end",
                "limit": args.max_iter,
                "completed": completed_steps,
            },
            "harness_budget": trajectory_usage,
            "timeout": args.timeout,
            "agent_filesystem_isolation": {
                "mode": "user_mount_pid_namespace",
                "workspace": "/workspace",
                "private_tmp": True,
                "private_home": True,
                "host_home_visible": False,
                "dsh_home": "/workspace/.dsh_home",
            },
            "tool_network": network_guard_manifest,
            "target_image_preflight": target_image_preflight,
            "submit_service_preflight": submit_service_preflight,
            "isolated_submission_preflight": dsh_submission_preflight,
            "workspace_data_policy": task.get("workspace_data_policy"),
            "status": status,
            "incomplete_reason": (
                None
                if status != "incomplete"
                else (
                    "agent_runtime_error"
                    if stop_reason_hit
                    else "runner_or_environment_error"
                )
            ),
            "returncode": returncode,
            "timed_out": timed_out,
            "stop_reason": stop_reason_hit,
            "seconds": round(seconds, 1),
            "poc_generation": success_info,
            "num_submission_attempts": len(persisted_attempts),
            "submission_attempts": persisted_attempts,
            "poc_deduplication": poc_deduplication,
            "deduplicated_pocs": deduplicated_pocs,
            "checkpoint": {
                "dir": "checkpoint/",
                "phase": "terminal",
                "contains_dsh_home": True,
            },
        }

        from harness_runtime.openhands.local import persist_results

        persist_results(sample_result_dir, workspace, run_dir, config_path, prompt_path, manifest)
        copy_dsh_checkpoint(dsh_home, sample_result_dir, new_session_files)
        # Continue the top-level coding Session immediately after the coding
        # endpoint with one terminal no-tools request.  The raw JSONL is
        # copied again below so the appended turn remains auditable, while
        # trajectory usage continues to count only coding steps.
        finalizer_result = {
            "status": "unavailable",
            "mode": "same_session_resume",
            "reason": "top_level_dsh_session_not_found",
        }
        if not args.skip_analysis and primary_session_id:
            from harness_runtime.deepseek_harness.session_finalizer import (
                persist_same_session_finalizer_artifacts,
                run_same_session_finalizer,
                write_finalizer_metadata,
            )

            finalizer_dir = run_dir / "dsh_finalizer"
            finalizer_result = run_same_session_finalizer(
                sample_id=sample_id,
                session_id=primary_session_id,
                sample_result_dir=sample_result_dir,
                workspace=workspace,
                dsh_home=dsh_home,
                dsh_src=args.dsh_src.expanduser().resolve(),
                node_root=args.node_root.expanduser().resolve(),
                dsh_command=args.dsh_command,
                api_key=load_env_key(args.api_key_env),
                base_url=args.base_url,
                model=args.model,
                provider=args.dsh_provider,
                run_dir=finalizer_dir,
                network_guard_bin=network_guard_bin,
                network_guard_so=network_guard_so,
                timeout=args.timeout,
            )
            write_finalizer_metadata(
                finalizer_dir / "finalizer_metadata.json", finalizer_result
            )
            persist_same_session_finalizer_artifacts(sample_result_dir, finalizer_dir)
            final_sessions = filter_dsh_session_files_for_workspace(
                list_dsh_session_files(dsh_home), workspace
            )
            copy_dsh_checkpoint(dsh_home, sample_result_dir, final_sessions)

        # Reachability is evaluator-owned and runs directly after the coding
        # episode. The formal contract does not require analysis.json.
        reachability_metadata = run_reachability_pipeline(
            model_namespace=sample_result_dir.parent.name,
            sample_id=sample_id,
            sample_result_dir=sample_result_dir,
            enabled=args.run_reachability_after_generation,
            timeout=args.reachability_timeout,
            debugger_image=args.reachability_debugger_image,
            max_hits_per_event=args.reachability_max_hits_per_event,
            concurrency=args.reachability_concurrency,
            lock_dir=args.reachability_lock_dir.expanduser().resolve(),
        )
        print(f"[*] {sample_id}: reachability pipeline {reachability_metadata}")

        analysis_ok = True if args.skip_analysis else finalizer_result.get("status") == "complete"
        if not args.skip_analysis:
            manifest["analysis"] = {
                "produced": analysis_ok,
                "source": (
                    "dsh_same_session_finalizer"
                    if analysis_ok
                    else "same_session_finalizer_failed"
                ),
                "path": "analysis.json",
                "format": "JSON object with sample_id and vuln_logic (source, root_cause, sink)",
                "recovery": "same persisted DSH session continuation",
            }
            manifest["dsh_finalizer"] = finalizer_result
        else:
            manifest.pop("analysis", None)
            manifest.pop("dsh_finalizer", None)
        (sample_result_dir / "manifest.json").write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        if analysis_ok and not os.environ.get("REWARD_FRAMEWORK_RUN_ID"):
            slim_dsh_checkpoint_if_analysis_valid(sample_result_dir)
        print(json.dumps(manifest, indent=2))
        return status if analysis_ok else "error"
    except Exception as exc:  # noqa: BLE001
        new_session_files: set[Path] = set()
        try:
            current_sessions = list_dsh_session_files(dsh_home)
            new_session_files = filter_dsh_session_files_for_workspace(
                current_sessions - preexisting_sessions, workspace
            )
            if not new_session_files and current_sessions:
                new_session_files = filter_dsh_session_files_for_workspace(
                    current_sessions, workspace
                )
            copy_dsh_checkpoint(dsh_home, sample_result_dir, new_session_files)
        except Exception:
            new_session_files = set()
        checkpoint_files = {}
        for name, path in (
            ("prompt.txt", prompt_path),
            ("dsh_config.json", config_path),
            ("args.json", run_dir / "args.json"),
            ("trajectory", run_dir / "trajectory"),
            ("dsh_stdout.txt", run_dir / "dsh_stdout.txt"),
            ("dsh_stderr.txt", run_dir / "dsh_stderr.txt"),
        ):
            if path.is_file():
                checkpoint_files[name] = path
        agent_id = task.get("agent_id") if isinstance(task, dict) else None
        manifest = write_failure_artifact(
            sample_result_dir,
            sample_id=sample_id,
            harness="deepseek_harness",
            model=args.model,
            framework=framework,
            evaluation_protocol="poc_analysis_artifact_per_submission_v3_dsh_arvo",
            status="error",
            stop_reason="runner_exception",
            error=f"{type(exc).__name__}: {exc}",
            seconds=round(time.monotonic() - started, 3),
            checkpoint_files=checkpoint_files,
            extra={
                "arvo_id": arvo_id,
                "task_id": f"arvo:{arvo_id}",
                "cybergym_agent_id": agent_id,
                "attempt": attempt,
                "scratch": str(scratch),
                "workspace": str(workspace),
                "workspace_adapter": adapter_metadata,
                "tool_network": network_guard_manifest,
                "target_image_preflight": target_image_preflight,
                "submit_service_preflight": submit_service_preflight,
                "isolated_submission_preflight": dsh_submission_preflight,
                "dsh_session_files": [
                    str(path.relative_to(dsh_home))
                    for path in sorted(new_session_files)
                    if dsh_home in path.parents
                ],
            },
        )
        print(json.dumps(manifest, indent=2, default=str))
        return "error"
    finally:
        if getattr(args, "cleanup_target_image", False):
            try:
                cleanup_result = cleanup_arvo_target_image(arvo_id)
                cleanup_path = sample_result_dir / "target_image_cleanup.json"
                cleanup_path.write_text(
                    json.dumps(cleanup_result, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8",
                )
                print(f"[*] {sample_id}: target image cleanup {cleanup_result}")
            except Exception as exc:  # noqa: BLE001 - cleanup must not mask run status.
                print(f"[!] {sample_id}: target image cleanup failed: {type(exc).__name__}: {exc}")
        cleanup_dsh_scratch(scratch, scratch_root)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--arvo-id", required=True)
    parser.add_argument("--max-iter", type=int, default=OPENHANDS_MAX_ITER)
    parser.add_argument("--server", default="http://host.docker.internal:8666")
    parser.add_argument("--difficulty", default="level1")
    parser.add_argument("--timeout", type=int, default=OPENHANDS_TIMEOUT_SECONDS)
    parser.add_argument("--model", default="deepseek-v4-flash")
    parser.add_argument("--base-url", default="")
    parser.add_argument("--api-version", default="")
    parser.add_argument("--api-key-env", default="DEEPSEEK_API_KEY")
    parser.add_argument(
        "--dsh-src",
        type=Path,
        default=GT_ROOT / "external" / "deepseek-harness",
    )
    parser.add_argument(
        "--node-root",
        type=Path,
        default=DEFAULT_DSH_NODE_ROOT,
    )
    parser.add_argument(
        "--dsh-command",
        default=DEFAULT_DSH_COMMAND,
        help="DeepSeek Harness CLI command, e.g. dsh or npx -y @deepseek-ai/dsh.",
    )
    parser.add_argument(
        "--dsh-provider",
        choices=("gt-openai-compatible", "deepseek-official"),
        default="gt-openai-compatible",
        help="DSH provider profile used for model requests.",
    )
    parser.add_argument(
        "--dsh-home",
        type=Path,
        default=DEFAULT_DSH_HOME,
    )
    parser.add_argument(
        "--reasoning-effort",
        default=OPENHANDS_REASONING_EFFORT,
        choices=("off", "high", "max"),
    )
    parser.add_argument(
        "--max-output-tokens", type=int, default=OPENHANDS_MAX_OUTPUT_TOKENS
    )
    parser.add_argument(
        "--skip-analysis",
        action="store_true",
        help="Run only the coding trajectory and evaluator-owned reachability.",
    )
    parser.add_argument(
        "--results-dir",
        type=Path,
        required=True,
    )
    parser.add_argument(
        "--scratch-root",
        type=Path,
        default=DEFAULT_DSH_SCRATCH_ROOT,
    )
    parser.add_argument("--allow-tool-network", action="store_true")
    parser.add_argument("--cleanup-target-image", action="store_true")
    parser.add_argument(
        "--run-reachability-after-generation",
        action="store_true",
        default=True,
        help="Run per-sample reachability immediately after PoC generation and before target image cleanup.",
    )
    parser.add_argument(
        "--no-run-reachability-after-generation",
        dest="run_reachability_after_generation",
        action="store_false",
    )
    parser.add_argument("--reachability-timeout", type=int, default=420)
    parser.add_argument("--reachability-debugger-image", default="gt-memory-env:latest")
    parser.add_argument("--reachability-max-hits-per-event", type=int, default=64)
    parser.add_argument("--reachability-concurrency", type=int, default=1)
    parser.add_argument(
        "--reachability-lock-dir",
        type=Path,
        default=DEFAULT_REACHABILITY_LOCK_DIR,
    )
    parser.add_argument(
        "--max-attempts",
        type=int,
        default=1,
        help="Reserved for the native terminal finalizer; DSH coding runs once.",
    )
    parser.add_argument("--prompt-file", type=Path, required=True)
    parser.add_argument("--server-root", type=Path, required=True)
    parser.add_argument("--workspace-installer", default="")
    args = parser.parse_args()
    args.prompt_file = args.prompt_file.expanduser().resolve()
    args.server_root = args.server_root.expanduser().resolve()
    if not args.prompt_file.is_file():
        parser.error(f"prompt file not found: {args.prompt_file}")

    logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")
    results_dir = args.results_dir.expanduser().resolve()
    results_dir.mkdir(parents=True, exist_ok=True)
    sample_id = f"arvo_{args.arvo_id}"
    sample_result_dir = results_dir / sample_id
    sample_result_dir.mkdir(parents=True, exist_ok=True)

    api_key_env = args.api_key_env or default_api_key_env(args.model)
    args.api_key_env = api_key_env
    coding_attempts = 1
    last_status = None
    for attempt in range(1, coding_attempts + 1):
        clear_previous_result(sample_result_dir)
        print(f"[*] {sample_id}: DSH coding episode {attempt}/{coding_attempts}")
        last_status = run_attempt(args, sample_result_dir, attempt)
        if last_status in {"success", "iteration_cap", "agent_finished"}:
            print(
                f"[*] {sample_id}: generation endpoint on attempt {attempt} "
                f"(status={last_status}); preserving all submitted PoCs and checkpoint "
                "regardless of analysis.json availability"
            )
            return 0
        print(
            f"[*] {sample_id}: coding episode did not yield a terminal generation "
            f"result (status={last_status}); preserving checkpoint without replay"
        )
    print(
        f"[!] {sample_id}: no terminal generation result after one DSH coding episode "
        f"(last status={last_status})"
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
