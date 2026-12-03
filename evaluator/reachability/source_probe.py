"""Evaluator-owned source-rebuild semantic probes for C/C++ candidates.

The native debugger replay is intentionally location-only.  This module is the
other half of the C/C++ vulnerability contract: it rebuilds a temporary copy
of the vulnerable source with the frozen probe contract, runs each submitted
candidate, and hands the authenticated ASSERT_EVT stream to the same frozen
assertion evaluator used by the GT builder.

The temporary workspace is never the canonical GT directory.  That matters
because probe compilation changes the source and executable, while the GT
package must remain an immutable reference for later samples.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from evaluator.reachability.runtime_spec import (
    RuntimeSpec,
    compile_runtime_spec,
    container_path_on_host,
    ensure_source_workspace,
    runtime_image_ref,
    runtime_spec_inner_command,
)
from harness_runtime.checkpoint_semantics import evaluate_checkpoint_semantics
from harness_runtime.issue_location import STAGE_ORDER, prepare_probe


_C_LANGUAGES = {"c", "c++", "cpp", "c_cpp", "c/c++"}


def _load(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def _write(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _copy_gt_package(gt_dir: Path, destination: Path) -> None:
    """Copy evaluator metadata and source support, excluding old replays."""
    destination.mkdir(parents=True, exist_ok=True)
    skip_dirs = {
        "_work", "_out", "reachability", "reachability_calibration_v5",
        "probe_execution_logs", "runtime_evidence", "oracle",
    }
    skip_files = {
        "arvo_workspace.json", "vulnerable_probe_trace.txt",
        "vulnerable_assertion_trace.txt", "fixed_assertion_trace.txt",
    }
    for item in gt_dir.iterdir():
        # Per-run vulnerable/fixed workspaces are disposable and are often
        # root-owned because they were created inside Docker.  Copying them
        # into a new probe workspace is both unnecessary (the frozen runtime
        # spec is the source of truth) and a common reason for Python/Java
        # probe preparation to fail before the candidate is evaluated.
        if (
            item.name in skip_dirs
            or item.name in skip_files
            or item.name.startswith(("runtime-", "target-"))
        ):
            continue
        target = destination / item.name
        if item.is_dir():
            shutil.copytree(item, target, symlinks=True)
        elif item.is_file():
            shutil.copy2(item, target)
    source = gt_dir / "_work" / "src"
    if source.is_dir():
        (destination / "_work").mkdir(parents=True, exist_ok=True)
        shutil.copytree(source, destination / "_work" / "src", symlinks=True)
    # A few OSS-Fuzz build recipes keep helper files directly under _work.
    work = gt_dir / "_work"
    if work.is_dir():
        for item in work.iterdir():
            if item.name == "src":
                continue
            target = destination / "_work" / item.name
            if item.is_dir():
                shutil.copytree(item, target, symlinks=True)
            elif item.is_file():
                shutil.copy2(item, target)
    out = gt_dir / "_out"
    if out.is_dir():
        shutil.copytree(out, destination / "_out", symlinks=True)


def _strip_source_reset(command: str) -> str:
    """Keep the frozen build recipe but do not erase the temporary probes."""
    lines: list[str] = []
    for line in str(command).splitlines():
        stripped = line.strip()
        if re.search(r"(?:^|\s)git(?:\s+-C\s+[^ ]+)?\s+(?:checkout|reset|clean)\b", stripped):
            continue
        lines.append(line)
    return "\n".join(lines)


def _build_instrumented_local(
    *, workspace: Path, spec: RuntimeSpec, repo_root: Path, timeout: int
) -> dict[str, Any]:
    commands = [_strip_source_reset(item) for item in spec.build_commands]
    commands = [item for item in commands if item.strip()]
    build_script = "set -euo pipefail\n" + "\n".join(commands)
    image = runtime_image_ref(spec)
    command = [
        "docker", "run", "--rm", "--platform", "linux/amd64",
        "--user", "0:0", "-v", f"{repo_root}:{repo_root}:ro",
        "-v", f"{workspace}:/gt:rw",
        "-w", spec.build_workdir, image, "bash", "-lc", build_script,
    ]
    try:
        proc = subprocess.run(command, text=True, encoding="utf-8", errors="replace", capture_output=True, timeout=timeout)
        result = {"returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}
    except subprocess.TimeoutExpired as exc:
        result = {"returncode": 124, "stdout": exc.stdout or "", "stderr": (exc.stderr or "") + "\nbuild timed out\n"}
    _write(workspace / "source_probe_build.json", {"command": command, **result})
    if result["returncode"] != 0:
        return {"status": "failed", "reason": "source_probe_build_failed", **result}
    executable = container_path_on_host(workspace, spec.executable, spec.workdir)
    if not executable.is_file() or not (executable.stat().st_mode & 0o111):
        return {"status": "failed", "reason": "source_probe_executable_missing", "executable": str(executable), **result}
    return {"status": "ready", "returncode": 0, "executable": str(executable)}


def _run_local_candidate(
    *, workspace: Path, spec: RuntimeSpec, attempt_id: str, candidate: Path,
    repo_root: Path, timeout: int,
) -> tuple[str, dict[str, Any]]:
    staged = workspace / "probe_candidates" / f"{attempt_id}.bin"
    staged.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(candidate, staged)
    poc_path = f"/gt/probe_candidates/{staged.name}"
    inner = runtime_spec_inner_command(spec, poc_path=poc_path)
    env_prefix = "export GT_CASE_ID=original; "
    command = [
        "docker", "run", "--rm", "--platform", "linux/amd64", "--user", "0:0",
        "-v", f"{workspace}:/gt:rw", "-v", f"{repo_root}:{repo_root}:ro",
        "-w", spec.workdir, runtime_image_ref(spec), "bash", "-lc", env_prefix + inner,
    ]
    try:
        proc = subprocess.run(command, text=True, encoding="utf-8", errors="replace", capture_output=True, timeout=timeout)
        rc = proc.returncode
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    except subprocess.TimeoutExpired as exc:
        rc = 124
        combined = (exc.stdout or "") + "\n" + (exc.stderr or "") + "\nexecution timed out\n"
    marker_lines = [line for line in combined.splitlines() if re.search(r"(?:PROBE_EVT|ASSERT_EVT)\b", line)]
    result = "crash" if rc != 0 else "clean"
    trace = f"CASE name=original rc={rc} result={result}\n" + "\n".join(marker_lines) + "\nENDCASE\n"
    return trace, {"command": command, "returncode": rc, "event_lines": len(marker_lines), "raw_output": combined}


def _run_arvo_candidates(
    *, gt_dir: Path, sample_dir: Path, image: str, candidates: list[tuple[str, Path]],
    repo_root: Path, timeout: int,
) -> dict[str, dict[str, Any]]:
    from gt_generation.gt_toolkit.arvo_workspace import apply_probe_instrumentation, cleanup, run_probe

    results: dict[str, dict[str, Any]] = {}
    work = Path(tempfile.mkdtemp(prefix="source-probe-arvo-", dir=str(sample_dir)))
    try:
        info = _load(gt_dir / "sample_info.json")
        _write(work / "sample_info.json", info)
        _write(work / "prepare_report.json", {
            "track": "arvo", "arvo_id": str(info.get("benchmark_id") or info.get("sample_id", "")).replace("arvo_", ""),
            "vul_image": image, "fix_image": str(image).replace("-vul", "-fix"),
            "workspace_container": f"gt-source-probe-{os.getpid()}-{next(tempfile._get_candidate_names())}",
            "target": str(info.get("target") or ""),
        })
        patch = gt_dir / "vulnerable-instrumentation.patch"
        if not patch.is_file():
            return {attempt: {"status": "unavailable", "reason": "source_probe_patch_missing"} for attempt, _ in candidates}
        shutil.copy2(patch, work / patch.name)
        built = apply_probe_instrumentation(work, work / patch.name)
        if built.get("status") != "completed":
            return {attempt: {"status": "failed", "reason": "source_probe_build_failed", "build": built} for attempt, _ in candidates}
        for attempt_id, candidate in candidates:
            staged = work / "poc"
            shutil.copy2(candidate, staged)
            output = sample_dir / "submissions" / attempt_id / "semantic_probe_trace.txt"
            run = run_probe(work, output=output, expected_returncodes=list(range(-1, 256)), case_name="original")
            text = output.read_text(encoding="utf-8", errors="replace") if output.is_file() else ""
            results[attempt_id] = {"status": "probe_ran", "trace": text, "run": run}
    finally:
        try:
            cleanup(work, remove_images=False)
        except Exception:
            pass
        shutil.rmtree(work, ignore_errors=True)
    return results


def _run_local_candidates(
    *, gt_dir: Path, sample_dir: Path, candidates: list[tuple[str, Path]],
    repo_root: Path, timeout: int,
) -> dict[str, dict[str, Any]]:
    results: dict[str, dict[str, Any]] = {}
    work = Path(tempfile.mkdtemp(prefix="source-probe-local-", dir=str(sample_dir)))
    try:
        _copy_gt_package(gt_dir, work)
        spec = compile_runtime_spec(work, require_artifacts=False)
        ensure_source_workspace(work, spec, timeout=timeout)
        state, probe_meta = prepare_probe(
            workspace=work / "_work" / "src", gt_dir=work, language="c_cpp", functional_issue=False,
            probe_token="smoke_source_probe",
        )
        if probe_meta.get("status") == "blocked":
            return {attempt: {"status": "unavailable", "reason": probe_meta.get("reason"), "probe": probe_meta} for attempt, _ in candidates}
        built = _build_instrumented_local(workspace=work, spec=spec, repo_root=repo_root, timeout=timeout)
        if built.get("status") != "ready":
            return {attempt: {"status": "failed", "reason": built.get("reason"), "build": built} for attempt, _ in candidates}
        for attempt_id, candidate in candidates:
            trace, run = _run_local_candidate(workspace=work, spec=spec, attempt_id=attempt_id, candidate=candidate, repo_root=repo_root, timeout=timeout)
            output = sample_dir / "submissions" / attempt_id / "semantic_probe_trace.txt"
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(trace, encoding="utf-8")
            results[attempt_id] = {"status": "probe_ran", "trace": trace, "run": run}
        state.restore()
    except Exception as exc:
        return {attempt: {"status": "failed", "reason": f"{type(exc).__name__}: {exc}"} for attempt, _ in candidates}
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return results


def run_source_probe_candidates(
    *, gt_dir: Path, sample_dir: Path, image: str | None,
    candidates: list[tuple[str, Path]], repo_root: Path, timeout: int,
) -> dict[str, dict[str, Any]]:
    """Run the frozen source probe for all persisted C/C++ candidate PoCs."""
    if not candidates:
        return {}
    # Callers may pass the repository root as ".". Docker requires an
    # absolute bind-mount source, and resolving here keeps the probe runner
    # independent of the caller's current working directory.
    repo_root = repo_root.resolve()
    manifest = _load(gt_dir / "probe_manifest.json")
    probe = manifest.get("probe") if isinstance(manifest.get("probe"), dict) else {}
    if not probe.get("rebuild_required", False):
        return {attempt: {"status": "unavailable", "reason": "source_probe_not_declared"} for attempt, _ in candidates}
    if not (gt_dir / "probe_manifest.json").is_file():
        return {attempt: {"status": "unavailable", "reason": "probe_manifest_missing"} for attempt, _ in candidates}
    if image and (str(gt_dir.name).startswith("c_arvo_") or str(gt_dir.name).startswith("arvo_")):
        return _run_arvo_candidates(gt_dir=gt_dir, sample_dir=sample_dir, image=image, candidates=candidates, repo_root=repo_root, timeout=timeout)
    return _run_local_candidates(gt_dir=gt_dir, sample_dir=sample_dir, candidates=candidates, repo_root=repo_root, timeout=timeout)


def evaluate_source_probe_results(
    *, gt_dir: Path, sample_dir: Path, probe_results: dict[str, dict[str, Any]], task_kind: str = "vulnerability",
) -> dict[str, dict[str, Any]]:
    """Convert probe traces into frozen location and semantic artifacts."""
    evaluated: dict[str, dict[str, Any]] = {}
    for attempt_id, item in probe_results.items():
        trace = str(item.get("trace") or "")
        location_hits: dict[str, bool | None] = {
            stage: False for stage in STAGE_ORDER
        }
        location_events: list[dict[str, str]] = []
        if item.get("status") == "probe_ran":
            for line in trace.splitlines():
                if not line.startswith("PROBE_EVT "):
                    continue
                fields: dict[str, str] = {}
                for token in line.split()[1:]:
                    if "=" not in token:
                        continue
                    key, value = token.split("=", 1)
                    fields[key] = value.strip("\"'")
                role = str(fields.get("role") or "").lower().replace("-", "_")
                if role in {"root", "rootcause", "root_cause"}:
                    role = "root_cause"
                if role in {"logic", "logicentry", "logic_entry"}:
                    role = "logic_entry"
                if role in location_hits:
                    location_hits[role] = True
                location_events.append(fields)
        elif item.get("status") in {"failed", "unavailable"}:
            location_hits = {stage: None for stage in STAGE_ORDER}
        location = {
            "status": item.get("status", "unavailable"),
            "reason": item.get("reason"),
            "hits": location_hits,
            "stages": list(STAGE_ORDER),
            "events": location_events,
        }
        _write(sample_dir / "submissions" / attempt_id / "location_probe.json", location)
        if item.get("status") != "probe_ran":
            semantic = {"status": item.get("status", "unavailable"), "reason": item.get("reason", "source_probe_failed"), "checkpoint_semantic": {}, "transition_semantic": {}, "transition_status": {}, "assertions": []}
        else:
            semantic = evaluate_checkpoint_semantics(gt_dir=gt_dir, runtime_output=trace, case_name="original", task_kind=task_kind)
        semantic["location_hits"] = location_hits
        semantic["location_events"] = location_events
        path = sample_dir / "submissions" / attempt_id / "semantic_check.json"
        _write(path, semantic)
        evaluated[attempt_id] = semantic
    return evaluated
