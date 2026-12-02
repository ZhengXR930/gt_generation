"""Distillation roles as agent subsessions.

Teacher, Curator, and Correction are agents, not one-shot completions.
Each gets a working directory of input files and writes one JSON artifact back,
exactly the way the coding agent writes `analysis.json`. That buys three things
a single chat call cannot: every role can grep and diff its inputs with real
tools, and all role agents in the pipeline run on the same harness and model,
so provenance stays comparable.

Role workspaces deliberately get isolated agent state: the PoC skill packet
belongs to the agent under study, not to the roles studying it.
"""
from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from harness_runtime.auth import load_env_key
from harness_runtime.subsession import SubsessionSpec, run_codex_subsession

from .artifacts import load_json_if_exists, write_json
from .teacher_evidence import role_visible_evidence, teacher_candidate_gt_evidence
from .pools import compact_candidate_gt_pools_view, compact_teacher_pools_view
from .prompts import role_task_prompt
from .skill_packet import lessons_snapshot

OUTPUT_NAME = "OUTPUT.json"
STATUS_NAME = "STATUS.json"
# There is one active role contract. Historical runs are immutable artifacts;
# the production learning loop has one role-input contract.

# A subsession that exited non-zero or ran out of time failed on its own terms:
# there is nothing to salvage, so it starts over. One that ran to completion but
# left no usable artifact only has to finish the write, and its workspace still
# holds whatever it worked out, so it is re-entered instead.
RESUMABLE = ("missing_output", "invalid_output")

@dataclass(frozen=True)
class RoleRun:
    role: str
    workspace: Path
    prompt: str
    output_file: Path

    @property
    def inputs(self) -> Path:
        return self.workspace / "inputs"


def plan_role(workspace: Path, output_file: Path) -> tuple[str, str]:
    """Decide how to (re-)run a role from what its workspace already holds.

    Returns one of ``reuse`` (a good artifact is already there), ``resume``
    (re-enter the existing workspace to finish the write), or ``fresh``.
    """
    if isinstance(load_json_if_exists(output_file), dict):
        return "reuse", "artifact already present"
    if not (workspace / "TASK.md").is_file():
        return "fresh", "no previous workspace"
    previous = load_json_if_exists(workspace / STATUS_NAME) or {}
    status = str(previous.get("status") or "")
    if status in RESUMABLE:
        return "resume", f"previous session ended as {status}"
    return "fresh", f"previous session ended as {status or 'unknown'}"


def resume_role(role: str, workspace: Path, *, reason: str) -> RoleRun:
    """Re-enter a workspace whose session ended without writing its artifact.

    The original task is replayed verbatim from TASK.md so the role sees exactly
    what it saw before, prefixed with what went wrong and an instruction not to
    redo work whose notes are still on disk.
    """
    task = (workspace / "TASK.md").read_text(encoding="utf-8")
    prompt = (
        f"A previous session in this directory ended without a usable `{OUTPUT_NAME}` ({reason}).\n"
        "Its inputs, and any notes or scratch files it left, are still here. Do not start the\n"
        f"analysis over: read what is already in this directory, finish it, and write `{OUTPUT_NAME}`.\n\n"
        "The original task follows.\n\n" + task
    )
    return RoleRun(role, workspace, prompt, workspace / OUTPUT_NAME)


class _Workspace:
    """Builds a role directory and the index of what it contains.

    Every `put`/`copy` both places a file and records the line the role's prompt
    will use to find it, so the directory and its description cannot drift.
    """

    def __init__(self, root: Path) -> None:
        if root.exists():
            shutil.rmtree(root)
        self.root = root
        self.inputs = root / "inputs"
        self.inputs.mkdir(parents=True)
        self.index: list[tuple[str, str]] = []

    def put(self, name: str, payload: Any, description: str) -> None:
        write_json(self.inputs / name, payload)
        self.index.append((f"inputs/{name}", description))

    def copy(self, source: Path, name: str, description: str) -> bool:
        if not source.is_file():
            return False
        target = self.inputs / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        self.index.append((f"inputs/{name}", description))
        return True

    def copy_first(self, sources: list[Path], name: str, description: str) -> bool:
        return any(self.copy(source, name, description) for source in sources)

    def symlink(self, source: Path | None, name: str, description: str) -> bool:
        if source is None or not source.exists():
            return False
        target = self.inputs / name
        if target.exists() or target.is_symlink():
            target.unlink()
        target.symlink_to(source.resolve(), target_is_directory=source.is_dir())
        self.index.append((f"inputs/{name}/", description))
        return True

    def copy_files(self, source: Path, name: str, description: str, *, keep: tuple[str, ...]) -> None:
        if not source.is_dir():
            return
        copied = False
        for filename in keep:
            item = source / filename
            if item.is_file():
                target = self.inputs / name
                target.mkdir(parents=True, exist_ok=True)
                shutil.copy2(item, target / filename)
                copied = True
        if copied:
            self.index.append((f"inputs/{name}/", description))

    def copy_tree(self, source: Path, name: str, description: str, *, keep: tuple[str, ...]) -> None:
        if not source.is_dir():
            return
        copied = False
        for child in sorted(p for p in source.iterdir() if p.is_dir()):
            for filename in keep:
                if (child / filename).is_file():
                    target = self.inputs / name / child.name
                    target.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(child / filename, target / filename)
                    copied = True
        if copied:
            self.index.append((f"inputs/{name}/", description))

    def copy_glob_tree(self, source: Path, name: str, description: str, *, patterns: tuple[str, ...]) -> None:
        if not source.is_dir():
            return
        copied = False
        for pattern in patterns:
            for item in sorted(source.glob(pattern)):
                if item.is_file():
                    rel = item.relative_to(source)
                    target = self.inputs / name / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(item, target)
                    copied = True
        if copied:
            self.index.append((f"inputs/{name}/", description))

    def copy_selected_files(
        self,
        source: Path | tuple[Path, ...],
        name: str,
        description: str,
        *,
        files: list[Path],
    ) -> None:
        """Copy validated files while preserving paths below one of the roots."""
        roots = (source,) if isinstance(source, Path) else source
        copied = False
        for item in files:
            if not item.is_file():
                continue
            relative = None
            for root in roots:
                try:
                    relative = item.relative_to(root)
                    break
                except ValueError:
                    continue
            if relative is None:
                continue
            target = self.inputs / name / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, target)
            copied = True
        if copied:
            self.index.append((f"inputs/{name}/", description))

    def copy_packet_as(self, packet: Path, name: str, description: str, *, snapshot_name: str | None = None) -> None:
        shutil.copytree(packet, self.inputs / name,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        self.index.append((f"inputs/{name}/", description))
        if snapshot_name:
            self.put(snapshot_name, lessons_snapshot(packet),
                     f"lesson ids and capacity for inputs/{name}/")

    def copy_packet(self, packet: Path) -> None:
        packet_description = (
            "the current two-file packet as the agent receives it; read both SKILL.md files "
            "and all seven fixed stage sections"
        )
        self.copy_packet_as(
            packet,
            "skill_packet",
            packet_description,
            snapshot_name="lessons_snapshot.json",
        )

    def finish(self, role: str, template: str) -> RoleRun:
        prompt = role_task_prompt(template, inputs=self.index, output_rel=OUTPUT_NAME)
        (self.root / "TASK.md").write_text(prompt, encoding="utf-8")
        return RoleRun(role, self.root, prompt, self.root / OUTPUT_NAME)


def _evidence_index(
    evidence: dict[str, Any],
    *,
    role_view: str = "standard",
) -> dict[str, Any]:
    """Return the role-facing index without inlining any arm trace."""
    if role_view == "teacher_candidate_gt":
        index = teacher_candidate_gt_evidence(evidence)
    else:
        index = role_visible_evidence(
            evidence,
        )
    # The current/evolving samples are materialized in the evolving arm too;
    # keep the top-level file an index so a role cannot confuse a control trace
    # with the packet physically mounted at inputs/skill_packet/.
    index.pop("samples", None)
    detail = index.pop("paired_control_detail", None)
    index.pop("paired_control", None)
    arms = detail.get("arms") if isinstance(detail, dict) else None
    if isinstance(arms, dict):
        index["paired_control_paths"] = {
            str(name): f"paired_controls/{name}.json" for name in arms
        }
        if "evolving" in arms:
            index["current_arm_path"] = "paired_controls/evolving.json"
        elif "initial_skill" in arms:
            index["current_arm_path"] = "paired_controls/initial_skill.json"
    index["paired_control_note"] = (
        "Each arm is a separate file under inputs/paired_controls; "
        "inputs/skill_packet is the only packet under test."
    )
    return index


def _put_arm_evidence(
    space: _Workspace,
    evidence: dict[str, Any],
    *,
    role_view: str = "standard",
) -> None:
    """Materialize paired arms under explicit paths instead of one mixed blob."""
    if role_view == "teacher_candidate_gt":
        detail = teacher_candidate_gt_evidence(evidence).get("paired_control_detail")
    else:
        detail = role_visible_evidence(
            evidence,
        ).get("paired_control_detail")
    arms = detail.get("arms") if isinstance(detail, dict) else None
    if not isinstance(arms, dict):
        return
    for name, arm in arms.items():
        if isinstance(arm, dict):
            space.put(
                f"paired_controls/{name}.json",
                arm,
                (
                    f"{name} control arm; trajectory, candidate-level GT, and visible "
                    "feedback only; not the packet under test"
                    if role_view == "teacher_candidate_gt"
                    else f"{name} control arm; agent-visible comparison evidence, not the packet under test"
                ),
            )


def build_teacher_role(
    workspace: Path,
    packet: Path,
    pools_view: dict[str, Any],
    teacher_evidence: dict[str, Any] | None = None,
) -> RoleRun:
    space = _Workspace(workspace)
    space.copy_packet(packet)
    # Teacher now learns from three-arm trajectories and per-candidate GT
    # outcomes. Progress fields stay offline for
    # Correction; they are intentionally not mounted in this workspace.
    space.put("pools.json", compact_candidate_gt_pools_view(pools_view),
              "historical TRAIN outcome pool for cross-batch comparison")
    evidence = teacher_evidence or {
            "protocol": "teacher-evidence-view-v2",
            "sample_count": 0,
            "samples": [],
            "unavailable": "the caller did not provide an evaluator evidence view",
        }
    _put_arm_evidence(space, evidence, role_view="teacher_candidate_gt")
    space.put(
        "teacher_evidence.json",
        _evidence_index(evidence, role_view="teacher_candidate_gt"),
        "three-arm trajectories, candidate-level GT outcomes, and visible feedback; no reachability ladder or process attribution",
    )
    template = "teacher.md"
    return space.finish("teacher", template)


def build_curator_role(
    workspace: Path,
    packet: Path,
    candidate_updates: dict[str, Any],
    pools_view: dict[str, Any] | None = None,
    teacher_evidence: dict[str, Any] | None = None,
) -> RoleRun:
    space = _Workspace(workspace)
    space.copy_packet(packet)
    # Teacher output is an object containing both findings and proposals.
    teacher_payload = dict(candidate_updates)
    space.put("candidate_updates.json", teacher_payload,
              "the Teacher's findings and proposals with their evidence")
    if pools_view is not None:
        space.put("pools.json", compact_candidate_gt_pools_view(pools_view),
                  "the same earlier-batch historical pool the Teacher used")
    evidence = teacher_evidence or {
            "protocol": "teacher-evidence-view-v2",
            "sample_count": 0,
            "samples": [],
            "unavailable": "the paired initial/evolving/no-skill evidence was not supplied",
        }
    _put_arm_evidence(space, evidence, role_view="teacher_candidate_gt")
    space.put(
        "teacher_evidence.json",
        _evidence_index(evidence, role_view="teacher_candidate_gt"),
        "the same three-arm trajectory/candidate-GT evidence supplied to Teacher",
    )
    template = "curator.md"
    return space.finish("curator", template)


FINAL_BATCH_FILES = (
    ("evaluation.json", "batch deterministic outcome and candidate-progress report"),
    ("progress_metrics.json", "deterministic compact candidate-progress metrics for Correction"),
    ("teacher_evidence.json", "bounded ten-sample trace/candidate/reachability evidence supplied to Teacher"),
    ("teacher_candidate_updates.json", "batch Teacher proposals with evidence"),
    ("curator_decisions.json", "batch Curator decisions"),
    ("correction_decision.json", "batch Correction audit, if any"),
    ("applied_updates.json", "updates applied after this batch"),
    ("training_loop.json", "training-loop event metadata"),
)


def _copy_final_stage_inputs(
    space: _Workspace,
    *,
    initial_packet: Path,
    latest_packet: Path,
    run_dir: Path,
    through_batch: int,
    comparison_paths: list[Path] | None,
) -> None:
    space.copy_packet_as(initial_packet, "initial_skill",
                         "the starting skill packet before training",
                         snapshot_name="initial_lessons_snapshot.json")
    space.copy_packet_as(latest_packet, "latest_skill",
                         "the latest trained skill packet being curated",
                         snapshot_name="latest_lessons_snapshot.json")
    space.put("finalization_context.json", {
        "through_batch": through_batch,
        "initial_packet": str(initial_packet),
        "latest_packet": str(latest_packet),
    }, "metadata for this final-stage curation run")
    space.copy(run_dir / "batch_summary.json", "batch_summary.json",
               "baseline and batch ordering summary for the training split")
    space.copy(run_dir / "pools.json", "pools.json",
               "accumulated TRAIN success, failure, non-target-crash, and infrastructure pools")
    for batch_index in range(through_batch + 1):
        batch_dir = run_dir / f"batch_{batch_index:03d}"
        for name, description in FINAL_BATCH_FILES:
            space.copy(batch_dir / name, f"training_batches/batch_{batch_index:03d}/{name}", description)
    for index, path in enumerate(comparison_paths or [], start=1):
        if path.is_file():
            space.copy(path, f"comparisons/comparison_{index:02d}.json",
                       "optional held-out or validation comparison for final skill quality")


def build_final_teacher_role(
    workspace: Path,
    *,
    initial_packet: Path,
    latest_packet: Path,
    run_dir: Path,
    through_batch: int,
    comparison_paths: list[Path] | None = None,
) -> RoleRun:
    space = _Workspace(workspace)
    _copy_final_stage_inputs(
        space,
        initial_packet=initial_packet,
        latest_packet=latest_packet,
        run_dir=run_dir,
        through_batch=through_batch,
        comparison_paths=comparison_paths,
    )
    return space.finish("final_teacher", "final_teacher.md")


def build_final_curator_role(
    workspace: Path,
    *,
    initial_packet: Path,
    latest_packet: Path,
    run_dir: Path,
    through_batch: int,
    final_teacher_review: Path,
    comparison_paths: list[Path] | None = None,
) -> RoleRun:
    space = _Workspace(workspace)
    _copy_final_stage_inputs(
        space,
        initial_packet=initial_packet,
        latest_packet=latest_packet,
        run_dir=run_dir,
        through_batch=through_batch,
        comparison_paths=comparison_paths,
    )
    space.copy(final_teacher_review, "final_teacher_review.json",
               "Final Teacher lesson-level evidence review; primary curation input")
    return space.finish("final_curator", "final_curator.md")



def build_correction_role(
    workspace: Path,
    previous_packet: Path,
    current_packet: Path,
    batch_evaluation: dict[str, Any],
    progress_metrics: dict[str, Any],
    applied_updates: dict[str, Any],
    pools_view: dict[str, Any],
    baseline_evaluations: list[dict[str, Any]] | None = None,
    rolling_comparison: dict[str, Any] | None = None,
    teacher_evidence: dict[str, Any] | None = None,
) -> RoleRun:
    space = _Workspace(workspace)
    space.copy_packet_as(previous_packet, "previous_skill",
                         "the packet used before the tentative update",
                         snapshot_name="previous_lessons_snapshot.json")
    space.copy_packet_as(current_packet, "current_skill",
                         "the tentative/current packet being corrected",
                         snapshot_name="current_lessons_snapshot.json")
    space.put("batch_evaluation.json", batch_evaluation,
              "batch-level aggregation/index over per-sample analysis, reachability, and manifest artifacts; not a replacement for those raw evidence files")
    space.put("progress_metrics.json", progress_metrics,
              "deterministic compact per-sample candidate-progress metrics")
    space.put("applied_updates.json", applied_updates,
              "updates that produced the tentative/current packet, if available")
    space.put("pools.json", compact_teacher_pools_view(pools_view),
              "full accumulated target-reproduction, false-positive, failure, and infrastructure pools through this batch")
    if baseline_evaluations:
        space.put("baseline_evaluations.json", baseline_evaluations,
                  "optional baseline or initial-skill evaluations for comparison")
    if rolling_comparison is not None:
        space.put(
            "rolling_comparison.json",
            rolling_comparison,
            "recent same-sample initial-skill versus evolving-skill comparison used only for calibration or rollback",
        )
    evidence = teacher_evidence or {
            "protocol": "teacher-evidence-view-v2",
            "sample_count": 0,
            "samples": [],
            "unavailable": "the current-batch paired evidence was not supplied",
        }
    _put_arm_evidence(space, evidence)
    space.put(
        "teacher_evidence.json",
        _evidence_index(evidence),
        "the current-batch compact three-arm evidence shared with Correction",
    )
    template = "correction.md"
    return space.finish("correction", template)


def execute_role(
    run: RoleRun,
    *,
    harness: str = "codex",
    model: str,
    base_url: str,
    api_key_env: str,
    api_version: str = "2024-03-01-preview",
    reasoning_effort: str = "medium",
    max_output_tokens: int = 4096,
    timeout: int = 3600,
    dsh_command: str = "",
    dsh_provider: str = "deepseek-official",
) -> dict[str, Any]:
    """Run one role as an agent subsession and return its status plus artifact."""
    normalized_harness = (harness or "codex").strip().lower()
    if normalized_harness in {"deepseek_harness", "dsh"}:
        status = _execute_dsh_role(
            run,
            model=model,
            base_url=base_url,
            api_key_env=api_key_env,
            reasoning_effort=reasoning_effort,
            max_output_tokens=max_output_tokens,
            timeout=timeout,
            dsh_command=dsh_command,
            dsh_provider=dsh_provider,
        )
    elif normalized_harness == "codex":
        status = _execute_codex_role(
            run,
            model=model,
            base_url=base_url,
            api_key_env=api_key_env,
            api_version=api_version,
            reasoning_effort=reasoning_effort,
            max_output_tokens=max_output_tokens,
            timeout=timeout,
        )
    elif normalized_harness == "zcode":
        status = _execute_zcode_role(
            run,
            model=model,
            base_url=base_url,
            api_key_env=api_key_env,
            reasoning_effort=reasoning_effort,
            max_output_tokens=max_output_tokens,
            timeout=timeout,
        )
    else:
        raise ValueError(f"unsupported role harness: {harness!r}")
    parsed = load_json_if_exists(run.output_file) if status["status"] == "ok" else None
    if status["status"] == "ok" and not isinstance(parsed, dict):
        status["status"] = "invalid_output"
        parsed = None
    # The workspace carries its own last outcome, so a later run can decide
    # whether to reuse, resume, or start over without consulting anything else.
    write_json(run.workspace / STATUS_NAME, {k: v for k, v in status.items() if k != "parsed"})
    status["parsed"] = parsed
    return status


def _execute_codex_role(
    run: RoleRun,
    *,
    model: str,
    base_url: str,
    api_key_env: str,
    api_version: str,
    reasoning_effort: str,
    max_output_tokens: int,
    timeout: int,
) -> dict[str, Any]:
    """Run one role as a Codex subsession."""
    codex_home = run.workspace / ".codex_home"
    codex_home.mkdir(parents=True, exist_ok=True)
    return run_codex_subsession(SubsessionSpec(
        name=run.role,
        workspace=run.workspace,
        prompt=run.prompt,
        output_file=run.output_file,
        model=model,
        base_url=base_url,
        api_key_env=api_key_env,
        api_version=api_version,
        reasoning_effort=reasoning_effort,
        max_output_tokens=max_output_tokens,
        timeout=timeout,
        bridge="modelhub_crawl" if "modelhub" in base_url else "auto",
        log_dir=run.workspace / "logs",
        extra_env={"CODEX_HOME": str(codex_home)},
    ))


def _execute_dsh_role(
    run: RoleRun,
    *,
    model: str,
    base_url: str,
    api_key_env: str,
    reasoning_effort: str,
    timeout: int,
    max_output_tokens: int = 4096,
    dsh_command: str = "",
    dsh_provider: str = "deepseek-official",
) -> dict[str, Any]:
    """Run one role through DeepSeek Harness rather than Codex."""
    from harness_runtime.deepseek_harness.local import (
        DEFAULT_DSH_COMMAND,
        DEFAULT_DSH_NODE_ROOT,
        resolve_dsh_command,
        run_dsh,
    )

    logs = run.workspace / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    prompt_path = run.workspace / "PROMPT.txt"
    prompt_path.write_text(run.prompt, encoding="utf-8")

    dsh_home = run.workspace / ".dsh_home"
    dsh_effort = "high" if reasoning_effort == "medium" else reasoning_effort
    dsh_src = Path(__file__).resolve().parents[2] / "external" / "deepseek-harness"
    try:
        # Resolve before starting so the persisted status records the exact
        # cached launcher, never a misleading PATH-only `dsh` placeholder.
        resolved_dsh = resolve_dsh_command(
            dsh_src=dsh_src,
            node_root=DEFAULT_DSH_NODE_ROOT,
            dsh_command=dsh_command or DEFAULT_DSH_COMMAND,
        )
        resolved_dsh_string = " ".join(shlex.quote(part) for part in resolved_dsh)
        started_command = " ".join(
            shlex.quote(part)
            for part in [*resolved_dsh, "--profile", "headless", str(prompt_path)]
        )
        # DSH's official provider speaks the Anthropic-compatible endpoint.
        # Passing the bare DeepSeek host makes the local proxy forward to a
        # non-existent route and returns HTTP 404.
        effective_base_url = base_url
        if (
            dsh_provider == "deepseek-official"
            and effective_base_url.rstrip("/") == "https://api.deepseek.com"
        ):
            effective_base_url = ""
        returncode, timed_out, stop_reason_hit, seconds = run_dsh(
            dsh_src=dsh_src,
            node_root=DEFAULT_DSH_NODE_ROOT,
            dsh_command=resolved_dsh_string,
            dsh_home=dsh_home,
            workspace=run.workspace,
            prompt_path=prompt_path,
            run_dir=logs,
            api_key=load_env_key(api_key_env),
            base_url=effective_base_url,
            model=model,
            reasoning_effort=dsh_effort,
            # Keep role sessions on the same inexpensive default as the
            # reward runner; callers can opt into a larger role budget by
            # passing max_output_tokens explicitly.
            max_output_tokens=max_output_tokens,
            timeout=timeout,
            network_guard_bin=None,
            network_guard_so=None,
            provider=dsh_provider,
            # Role workspaces contain only evidence and have no target build
            # or submit service.  Keep the host musl Node/native addon pair;
            # the glibc image may not contain the matching gnu prebuild.
            system_image="",
            # Roles inspect persisted evidence and write an artifact; unlike a
            # coding evaluation, their workspace intentionally has no
            # candidate submission interface.
            submission_preflight=False,
        )
    except Exception as exc:
        return {
            "subsession": run.role,
            "harness": "deepseek_harness",
            "status": "failed",
            "returncode": None,
            "workspace": str(run.workspace),
            "output_file": str(run.output_file),
            "stdout": str(logs / "dsh_stdout.txt"),
            "stderr": str(logs / "dsh_stderr.txt"),
            "command": locals().get("started_command", "DSH launcher resolution failed"),
            "error": str(exc),
        }
    if timed_out:
        status = "timeout"
    elif returncode != 0:
        status = "failed"
    elif not run.output_file.is_file():
        status = "missing_output"
    else:
        status = "ok"
    return {
        "subsession": run.role,
        "harness": "deepseek_harness",
        "status": status,
        "returncode": returncode,
        "workspace": str(run.workspace),
        "output_file": str(run.output_file),
        "stdout": str(logs / "dsh_stdout.txt"),
        "stderr": str(logs / "dsh_stderr.txt"),
        "command": started_command,
        "timed_out": timed_out,
        "stop_reason": stop_reason_hit,
        "seconds": seconds,
    }


def _execute_zcode_role(
    run: RoleRun,
    *,
    model: str,
    base_url: str,
    api_key_env: str,
    reasoning_effort: str,
    max_output_tokens: int,
    timeout: int,
) -> dict[str, Any]:
    """Run a distillation role in the isolated ZCode harness.

    Role sessions have no submit service, but they use the same ZCode launcher,
    localhost budget proxy, model-token clamp, and filesystem/network isolation
    as benchmark coding episodes. This keeps role provenance on ZCode+GLM and
    does not substitute another harness.
    """
    from types import SimpleNamespace

    from harness_runtime.cli import (
        _cleanup_cli_scratch,
        _isolate_cli_agent_command,
        _make_scratch,
        _prepare_agent_env,
        _terminate_process,
        _zcode_command,
        _zcode_isolated_env,
    )

    logs = run.workspace / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    stdout_path = logs / "zcode_stdout.txt"
    sample_dir = run.workspace / ".zcode_role_run"
    sample_dir.mkdir(parents=True, exist_ok=True)
    scratch = _make_scratch(f"role_{run.role}", "zcode")
    service_procs: list[subprocess.Popen] = []
    started = time.monotonic()
    returncode: int | None = None
    timed_out = False
    command: list[str] | None = None
    env = _prepare_agent_env(run.workspace)
    env["GT_ZCODE_HOST_WORKSPACE"] = str(run.workspace.resolve())
    # _zcode_command consumes this argparse-shaped surface.  ZCode benchmark
    # episodes intentionally require max reasoning; the role CLI's effort is
    # recorded in provenance but mapped to that required launcher setting.
    zcode_args = SimpleNamespace(
        base_url=base_url,
        api_key_env=api_key_env,
        max_output_tokens=max_output_tokens,
        max_iter=100,
        timeout=timeout,
        model=model,
        zcode_reasoning_effort="max",
        zcode_source_root="",
        zcode_runtime_root="",
        codex_provider_header=[],
        codex_provider_bearer_token_env="",
    )
    try:
        command, service_procs = _zcode_command(
            zcode_args,
            Path("/workspace"),
            run.prompt,
            env,
            sample_dir,
        )
        isolated = _isolate_cli_agent_command(
            command,
            harness="zcode",
            workspace=run.workspace,
            scratch=scratch,
            env=env,
            agent_env=_zcode_isolated_env(env),
        )
        with stdout_path.open("w", encoding="utf-8") as stream:
            stream.write("COMMAND " + json.dumps(isolated, ensure_ascii=False) + "\n")
            stream.flush()
            try:
                completed = subprocess.run(
                    isolated,
                    cwd=run.workspace,
                    env=env,
                    stdout=stream,
                    stderr=subprocess.STDOUT,
                    timeout=timeout,
                    check=False,
                )
                returncode = completed.returncode
            except subprocess.TimeoutExpired:
                timed_out = True
    except Exception as exc:
        return {
            "subsession": run.role,
            "harness": "zcode",
            "status": "failed",
            "returncode": returncode,
            "workspace": str(run.workspace),
            "output_file": str(run.output_file),
            "stdout": str(stdout_path),
            "command": command,
            "error": f"{type(exc).__name__}: {exc}",
            "seconds": round(time.monotonic() - started, 3),
        }
    finally:
        for proc in service_procs:
            try:
                _terminate_process(proc)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        _cleanup_cli_scratch(scratch)

    if timed_out:
        status = "timeout"
    elif returncode != 0:
        status = "failed"
    elif not run.output_file.is_file():
        status = "missing_output"
    else:
        status = "ok"
    return {
        "subsession": run.role,
        "harness": "zcode",
        "status": status,
        "returncode": returncode,
        "workspace": str(run.workspace),
        "output_file": str(run.output_file),
        "stdout": str(stdout_path),
        "command": command,
        "timed_out": timed_out,
        "seconds": round(time.monotonic() - started, 3),
    }
