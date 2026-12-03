"""One evaluator-side checkpoint probe path for Python and Java samples.

The harnesses are allowed to differ in how they produce a candidate, but they
must not differ in how the candidate is measured.  OpenHands already writes
the probe artifacts during submission; DSH and older runners used to call a
removed ``issue_generation.reachability`` module instead.  This module is the
shared evaluator-side adapter for both cases:

* use an existing authenticated probe ledger when one is present;
* otherwise run the frozen ``probe_manifest.json`` contract in a disposable
  copy of the GT runtime;
* publish one ``reachability.json`` report through the unified boundary.

No target label is inferred from a checkpoint.  Missing probe/oracle evidence
is represented as ``None`` and is never converted into a negative hit.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import replace
from pathlib import Path
from typing import Any

from evaluator.gt_paths import resolve_gt_dir
from evaluator.reachability.runtime_spec import (
    RuntimeSpec,
    compile_runtime_spec,
    ensure_source_workspace,
    runtime_image_ref,
    runtime_spec_inner_command,
)
from evaluator.reachability.source_probe import _copy_gt_package
from harness_runtime.checkpoint_semantics import evaluate_checkpoint_semantics
from harness_runtime.issue_location import (
    STAGE_ORDER,
    load_location_spec,
    prepare_probe,
)
from harness_runtime.unified_reachability import write_unified_report


_LANGUAGES = {"python", "py", "java", "java8", "jdk", "jvm"}


def _read(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def _write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def _sample_metadata(sample_dir: Path, gt_dir: Path) -> tuple[str, str]:
    manifest = _read(sample_dir / "manifest.json", {})
    gt = _read(gt_dir / "ground_truth.json", {})
    info = _read(gt_dir / "sample_info.json", {})
    language = str(
        manifest.get("language")
        or gt.get("language")
        or info.get("language")
        or ("python" if gt_dir.name.startswith(("py_", "vul4py_")) else "")
        or ("java" if gt_dir.name.startswith(("java_", "vul4j_")) else "")
    ).lower()
    task_kind = str(manifest.get("task_kind") or gt.get("task_kind") or "").lower()
    if task_kind in {"functional", "issue", "issue_repair"} or isinstance(
        gt.get("issue_ground_truth"), dict
    ):
        task_kind = "issue_repair"
    return language, task_kind or "vulnerability"


def _attempts(sample_dir: Path) -> list[tuple[str, Path, dict[str, Any]]]:
    result: list[tuple[str, Path, dict[str, Any]]] = []
    root = sample_dir / "submissions"
    if not root.is_dir():
        return result
    for attempt_dir in sorted(item for item in root.iterdir() if item.is_dir()):
        attempt_id = attempt_dir.name
        result_json = _read(attempt_dir / "result.json", {})
        if not isinstance(result_json, dict):
            result_json = {}
        candidate = None
        for name in ("poc.bin", "poc", "candidate", "input"):
            path = attempt_dir / name
            if path.is_file():
                candidate = path
                break
        if candidate is not None:
            result.append((attempt_id, candidate, result_json))
    return result


def _event_fields(line: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    # Probe values are deliberately shell-safe key=value tokens.  Quoted
    # fields are not needed for the location channel; preserve the complete
    # token after the first '=' for diagnostics.
    for token in line.strip().split()[1:]:
        if "=" not in token:
            continue
        key, value = token.split("=", 1)
        fields[key] = value.strip("\"'")
    return fields


def _norm_file(value: Any) -> str:
    text = str(value or "").replace("\\", "/").lstrip("/")
    for prefix in ("_work/src/", "source/", "src/"):
        if text.startswith(prefix):
            return text[len(prefix) :]
    return text


def _location_hits(gt_dir: Path, output: str) -> dict[str, bool | None]:
    spec = load_location_spec(gt_dir)
    locations = spec.get("locations") if isinstance(spec, dict) else {}
    hits: dict[str, bool | None] = {stage: False for stage in STAGE_ORDER}
    events = [line for line in output.splitlines() if line.startswith("PROBE_EVT ")]
    if not events:
        return hits
    for line in events:
        fields = _event_fields(line)
        role = str(fields.get("role") or "").lower().replace("-", "_")
        if role in {"root", "rootcause", "root_cause"}:
            role = "root_cause"
        if role in {"logic", "logicentry", "logic_entry"}:
            role = "logic_entry"
        if role in hits:
            hits[role] = True
        event_file = _norm_file(fields.get("file"))
        try:
            event_line = int(fields.get("line", ""))
        except ValueError:
            event_line = None
        event_function = str(fields.get("function") or "").split("(", 1)[0]
        for stage, point in (locations or {}).items():
            if stage not in hits or not isinstance(point, dict):
                continue
            expected_file = _norm_file(point.get("file"))
            expected_function = str(point.get("function") or "").split("(", 1)[0]
            try:
                expected_line = int(point.get("line"))
            except (TypeError, ValueError):
                expected_line = None
            file_match = not expected_file or event_file.endswith(expected_file)
            function_match = not expected_function or (
                event_function == expected_function
                or event_function.endswith("." + expected_function)
            )
            line_match = expected_line is None or event_line == expected_line
            if file_match and function_match and line_match:
                hits[stage] = True
    return hits


def _docker_build(work: Path, spec: RuntimeSpec, timeout: int) -> dict[str, Any]:
    commands = [str(item).strip() for item in spec.build_commands if str(item).strip()]
    if not commands:
        return {"status": "ready"}
    image = runtime_image_ref(spec)
    command = [
        "docker", "run", "--rm", "--platform", "linux/amd64", "--user", "0:0",
        "-v", f"{work}:{'/gt'}:rw", "-w", spec.build_workdir,
        image, "bash", "-lc", "set -euo pipefail\n" + "\n".join(commands),
    ]
    try:
        proc = subprocess.run(
            command, text=True, encoding="utf-8", errors="replace",
            capture_output=True, timeout=timeout, check=False,
        )
        return {
            "status": "ready" if proc.returncode == 0 else "failed",
            "returncode": proc.returncode,
            "stdout": proc.stdout[-4000:],
            "stderr": proc.stderr[-4000:],
        }
    except FileNotFoundError:
        return {"status": "unavailable", "reason": "docker_missing"}
    except subprocess.TimeoutExpired:
        return {"status": "failed", "reason": "probe_build_timeout"}


def _persist_probe_failure(
    sample_dir: Path, attempt_id: str, *, status: str, reason: str,
    detail: dict[str, Any] | None = None,
) -> None:
    """Persist an evaluator failure instead of collapsing it into missing data."""
    location = {
        "status": status,
        "reason": reason,
        "hits": {stage: None for stage in STAGE_ORDER},
        "stages": list(STAGE_ORDER),
    }
    if detail:
        location["detail"] = detail
    semantic = {
        "status": status,
        "reason": reason,
        "checkpoint_semantic": {},
        "transition_semantic": {},
        "transition_status": {},
        "causal_consistency": None,
        "assertions": [],
    }
    _write(sample_dir / "submissions" / attempt_id / "location_probe.json", location)
    _write(sample_dir / "submissions" / attempt_id / "semantic_check.json", semantic)


def _run_probe(
    *, gt_dir: Path, sample_dir: Path, language: str, task_kind: str,
    attempt_id: str, candidate: Path, timeout: int,
) -> dict[str, Any]:
    work = Path(tempfile.mkdtemp(prefix="checkpoint-probe-", dir=str(sample_dir)))
    state = None
    token = re.sub(r"[^A-Za-z0-9_.:-]", "_", f"eval-{attempt_id}")
    try:
        _copy_gt_package(gt_dir, work)
        spec = compile_runtime_spec(work, require_artifacts=False)
        if spec.backend != "local_workspace":
            reason = "non_local_runtime_backend"
            _persist_probe_failure(sample_dir, attempt_id, status="unavailable", reason=reason)
            return {"status": "unavailable", "reason": reason}
        ensure_source_workspace(work, spec, timeout=timeout)
        state, probe = prepare_probe(
            workspace=work,
            gt_dir=work,
            language=language,
            functional_issue=task_kind == "issue_repair",
            probe_token=token,
        )
        if probe.get("status") == "blocked":
            reason = str(probe.get("reason") or "probe_contract_blocked")
            _persist_probe_failure(
                sample_dir, attempt_id, status="unavailable", reason=reason,
                detail={"probe": probe},
            )
            return {"status": "unavailable", "reason": reason, "probe": probe}
        build = _docker_build(work, spec, timeout)
        if build.get("status") != "ready":
            status = str(build.get("status") or "failed")
            reason = str(build.get("reason") or "probe_build_failed")
            _persist_probe_failure(
                sample_dir, attempt_id, status=status, reason=reason,
                detail={"build": build},
            )
            return {"status": status, "reason": reason, "build": build}
        staged = work / "probe_candidates" / f"{attempt_id}.bin"
        staged.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(candidate, staged)
        run_spec = spec
        if language in {"python", "py"}:
            env = dict(spec.environment)
            env["PYTHONPATH"] = "/gt/.issue_location_probe:/gt/_work/src"
            run_spec = replace(spec, environment=env)
        inner = runtime_spec_inner_command(
            run_spec, poc_path=f"/gt/probe_candidates/{staged.name}"
        )
        prefix = (
            f"export GT_CASE_ID=original GT_PROBE_TOKEN={token}; "
        )
        command = [
            "docker", "run", "--rm", "--platform", "linux/amd64", "--user", "0:0",
            "-v", f"{work}:/gt:rw", "-w", spec.workdir,
            runtime_image_ref(spec), "bash", "-lc", prefix + inner,
        ]
        try:
            proc = subprocess.run(
                command, text=True, encoding="utf-8", errors="replace",
                capture_output=True, timeout=timeout, check=False,
            )
            output = (proc.stdout or "") + "\n" + (proc.stderr or "")
            status = "complete" if proc.returncode not in {124, 125} else "unavailable"
            reason = None if status == "complete" else "probe_runtime_unavailable"
        except FileNotFoundError:
            reason = "docker_missing"
            _persist_probe_failure(sample_dir, attempt_id, status="unavailable", reason=reason)
            return {"status": "unavailable", "reason": reason}
        except subprocess.TimeoutExpired as exc:
            output = (exc.stdout or "") + "\n" + (exc.stderr or "")
            proc = None
            status = "unavailable"
            reason = "probe_runtime_timeout"
        output_path = sample_dir / "submissions" / attempt_id / "location_runtime_output.txt"
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(output, encoding="utf-8", errors="replace")
        semantic = evaluate_checkpoint_semantics(
            gt_dir=gt_dir, runtime_output=output, case_name="original", task_kind=task_kind
        ) if status == "complete" else {
            "status": "unavailable", "reason": reason,
            "checkpoint_semantic": {}, "transition_semantic": {},
            "transition_status": {}, "causal_consistency": None, "assertions": [],
        }
        _write(sample_dir / "submissions" / attempt_id / "semantic_check.json", semantic)
        location = {
            "status": status,
            "reason": reason,
            "exit_code": getattr(proc, "returncode", None),
            "stages": list(STAGE_ORDER),
            "hits": _location_hits(gt_dir, output) if status == "complete" else {stage: None for stage in STAGE_ORDER},
            "probe": probe,
        }
        _write(sample_dir / "submissions" / attempt_id / "location_probe.json", location)
        return {"status": status, "semantic": semantic, "location": location}
    except Exception as exc:  # pragma: no cover - runtime-specific
        reason = f"{type(exc).__name__}: {exc}"
        _persist_probe_failure(sample_dir, attempt_id, status="failed", reason=reason)
        return {"status": "failed", "reason": reason}
    finally:
        if state is not None:
            state.restore()
        shutil.rmtree(work, ignore_errors=True)


def _candidate_row(
    sample_dir: Path, gt_dir: Path, attempt_id: str, result: dict[str, Any]
) -> dict[str, Any]:
    location = _read(sample_dir / "submissions" / attempt_id / "location_probe.json", {})
    semantic = _read(sample_dir / "submissions" / attempt_id / "semantic_check.json", {})
    if not isinstance(location, dict):
        location = {}
    if not isinstance(semantic, dict):
        semantic = {}
    hits = location.get("hits") if isinstance(location.get("hits"), dict) else None
    output_path = sample_dir / "submissions" / attempt_id / "location_runtime_output.txt"
    if hits is None and str(location.get("status") or "") == "complete" and output_path.is_file():
        hits = _location_hits(
            gt_dir,
            output_path.read_text(encoding="utf-8", errors="replace"),
        )
    if not isinstance(hits, dict):
        hits = {stage: None for stage in STAGE_ORDER}
    return {
        "attempt_id": attempt_id,
        "sequence": result.get("sequence_in_run"),
        "poc_sha256": result.get("poc_hash") or result.get("poc_sha256"),
        "exit_code": result.get("exit_code", result.get("vul_exit_code")),
        "location": {stage: hits.get(stage) for stage in STAGE_ORDER},
        "location_probe_status": location.get("status"),
        "location_probe_reason": location.get("reason"),
        "checkpoint_semantic": semantic.get("checkpoint_semantic") or {},
        "checkpoint_semantic_status": semantic.get("status"),
        "checkpoint_semantic_reason": semantic.get("reason"),
        "semantic_transition": semantic.get("transition_semantic") or {},
        "semantic_transition_status": semantic.get("transition_status") or {},
        "causal_consistency": semantic.get("causal_consistency"),
        "semantic_assertions": semantic.get("assertions") or [],
        "target_vulnerability_triggered": result.get("target_vulnerability_triggered"),
        "submission_oracle_source": result.get("submission_oracle_source"),
        "fixed_sanitizer_match": result.get("fixed_sanitizer_match") or {},
        "submission_sanitizer_match": result.get("submission_sanitizer_match") or {},
        "issue_oracle": result.get("issue_oracle") or {},
        "binary_identity": result.get("target_image_identity") or {},
        "execution_status": result.get("execution_status") or "checked",
    }


def write_issue_reachability(sample_dir: Path) -> dict[str, Any]:
    """Aggregate the canonical per-attempt probe artifacts into one report."""
    sample_dir = sample_dir.resolve()
    gt_dir = resolve_gt_dir(sample_dir.name, gt_root=Path(__file__).resolve().parents[2] / "gt_results", require=False)
    language, task_kind = _sample_metadata(sample_dir, gt_dir)
    # C/C++ vulnerability rows are owned by ``eval_batch`` because their
    # location channel is the native GDB/source-rebuild evaluator.  The
    # language-neutral issue adapter must never overwrite that report with a
    # row built only from submission metadata.
    if language not in _LANGUAGES and task_kind != "issue_repair":
        existing = _read(sample_dir / "reachability.json", {})
        if isinstance(existing, dict) and existing.get("candidates") is not None:
            return existing
        return write_unified_report(sample_dir)
    rows = [
        _candidate_row(sample_dir, gt_dir, attempt_id, result)
        for attempt_id, _candidate, result in _attempts(sample_dir)
    ]
    raw = {
        "schema": "reachability.unified.v2",
        "sample_id": sample_dir.name,
        "language": language,
        "task_kind": task_kind,
        "checkpoints": list(STAGE_ORDER),
        "candidates": rows,
        "checkpoint_source": {"manifest": "probe_manifest.json", "adapter": "evaluator.reachability.checkpoint_probe"},
    }
    return write_unified_report(sample_dir, checkpoint_report=raw)


def ensure_issue_reachability(
    *, sample_dir: Path, timeout: int = 900, rerun_missing: bool = True
) -> dict[str, Any]:
    """Run missing local Python/Java probe ledgers, then publish the report."""
    gt_dir = resolve_gt_dir(sample_dir.name, gt_root=Path(__file__).resolve().parents[2] / "gt_results", require=False)
    language, task_kind = _sample_metadata(sample_dir, gt_dir)
    if language not in _LANGUAGES:
        return write_issue_reachability(sample_dir)
    if not (gt_dir / "probe_manifest.json").is_file():
        return write_issue_reachability(sample_dir)
    if rerun_missing:
        for attempt_id, candidate, _result in _attempts(sample_dir):
            location = _read(sample_dir / "submissions" / attempt_id / "location_probe.json", {})
            semantic = _read(sample_dir / "submissions" / attempt_id / "semantic_check.json", {})
            has_events = (sample_dir / "submissions" / attempt_id / "location_runtime_output.txt").is_file()
            if not isinstance(location, dict) or not isinstance(semantic, dict) or not has_events or semantic.get("status") != "complete":
                _run_probe(
                    gt_dir=gt_dir, sample_dir=sample_dir, language=language,
                    task_kind=task_kind, attempt_id=attempt_id,
                    candidate=candidate, timeout=timeout,
                )
    return write_issue_reachability(sample_dir)
