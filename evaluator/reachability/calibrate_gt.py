"""Calibrate reachability checkpoints with the frozen GT PoC and target image.

The calibration run is deliberately separate from model scoring.  It answers
one narrow question: does the checkpoint ledger resolve and fire when the
known vulnerable witness is executed in the same immutable image used for
candidate replay?  The witness is not used as a positive signal for model
candidates; its result is only persisted as a binary/checkpoint health record.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

from evaluator.reachability.arvo_gdb import (
    prepare_arvo_target,
    replay_asan_options,
    run_arvo_gdb,
    stage_arvo_poc,
    target_asan_options,
    target_environment,
    target_arguments,
)
from evaluator.reachability.core import (
    _reachability_depth,
    _reachability_failure_stage,
    _sanitizer_match_details,
    evaluate_r1_r5,
)
from evaluator.reachability.engine import parse_sanitizer_trace
from evaluator.reachability.engine import (
    extract_reachability_path_definitions,
    legacy_source_is_logic_entry,
    merge_reachability_checkpoints,
)
from evaluator.reachability.runtime_spec import (
    RuntimeSpecError,
    compare_binary_identities,
    compile_runtime_spec,
    container_path_on_host,
    remap_checkpoints_to_runtime,
    resolve_image_identity,
    runtime_image_ref,
)
from evaluator.reachability.local_gdb import run_local_gdb
from evaluator.reachability.signatures import function_matches, source_path_matches
from evaluator.gt_paths import resolve_gt_dir

REPO_ROOT = Path(__file__).resolve().parents[2]
GT_RESULTS = REPO_ROOT / "gt_results"


def _has_positive_checkpoint_hit(
    hits: list[dict[str, Any]], kind: str
) -> bool:
    return any(
        str(hit.get("kind") or "") == kind
        and not hit.get("breakpoint_error")
        and not hit.get("run_error")
        for hit in hits
    )


def _project_sink_to_runtime(
    paths: list[dict[str, Any]],
    *,
    observed: dict[str, Any],
    hits: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], bool]:
    """Add a current-binary source coordinate when the GT sink line is stale.

    This is calibration metadata, not an R4 oracle: the projected checkpoint
    is fed back into GDB and must be hit by GDB on the same runtime binary.
    The sanitizer report only identifies a source coordinate that needs to be
    retried; it never sets ``R4_sink_reached`` itself.
    """
    import copy

    if _has_positive_checkpoint_hit(hits, "sink_line"):
        return paths, False
    crash = observed.get("crash_location") if isinstance(observed, dict) else None
    if not isinstance(crash, dict):
        return paths, False
    runtime_file = str(crash.get("file") or "").strip()
    runtime_line = crash.get("line")
    try:
        runtime_line = int(runtime_line)
    except (TypeError, ValueError):
        runtime_line = None
    runtime_function = str(crash.get("function") or "").strip()
    if not runtime_function:
        return paths, False

    projected = copy.deepcopy(paths)
    changed = False
    for path in projected:
        checkpoints = []
        for checkpoint in path.get("checkpoints") or []:
            item = dict(checkpoint)
            if item.get("kind") != "sink_line" or not function_matches(
                str(item.get("function") or ""), runtime_function
            ):
                checkpoints.append(item)
                continue
            if runtime_file and runtime_line is not None and (
                not source_path_matches(str(item.get("file") or ""), runtime_file)
                or int(item.get("line") or -1) != runtime_line
            ):
                item["gt_file"] = item.get("file")
                item["gt_line"] = item.get("line")
                item["file"] = runtime_file
                item["line"] = runtime_line
                item["runtime_mapping_status"] = "sanitizer_runtime_coordinate"
                item["runtime_location_remapped"] = True
                item["runtime_mapping_reason"] = (
                    "current-image GT witness sanitizer frame; retried by GDB"
                )
                changed = True
            checkpoints.append(item)
        path["checkpoints"] = checkpoints
    return projected, changed


def _project_generated_parser_to_runtime(
    paths: list[dict[str, Any]],
    *,
    hits: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], bool]:
    """Map parser checkpoints emitted from generated source back to GDB.

    Ragel/Yacc and amalgamated C builds often discard the source file that
    supplied the semantic checkpoint.  GDB can still resolve the parser
    function entry in the generated translation unit.  This is a GDB-derived
    coordinate repair; it never uses a sanitizer frame and is only applied to
    ``parser_admitted`` checkpoints when the same parser function was stopped.
    """
    import copy

    generated_markers = (
        '.rl', '.y', '.inc', '.t0', 'miniz_tinfl.c',
    )
    projected = copy.deepcopy(paths)
    changed = False
    for path in projected:
        updated = []
        for checkpoint in path.get('checkpoints') or []:
            item = dict(checkpoint)
            if item.get('kind') != 'parser_admitted':
                updated.append(item)
                continue
            expected_file = str(item.get('file') or '')
            expected_function = str(item.get('function') or '')
            if not expected_function or not any(
                marker in expected_file for marker in generated_markers
            ):
                updated.append(item)
                continue
            candidates = []
            for hit in hits or []:
                if str(hit.get('kind') or '') != 'parser_admitted':
                    continue
                if hit.get('breakpoint_error') or hit.get('run_error'):
                    continue
                if not function_matches(
                    expected_function, str(hit.get('function') or '')
                ):
                    continue
                observed_file = str(hit.get('file') or '')
                observed_line = hit.get('line')
                if not observed_file or observed_line is None:
                    continue
                try:
                    observed_line = int(observed_line)
                except (TypeError, ValueError):
                    continue
                candidates.append((observed_file, observed_line))
            if not candidates:
                updated.append(item)
                continue
            counts = {candidate: candidates.count(candidate) for candidate in set(candidates)}
            runtime_file, runtime_line = min(
                (candidate for candidate, count in counts.items()
                 if count == max(counts.values()))
            )
            if (
                source_path_matches(expected_file, runtime_file)
                and int(item.get('line') or -1) == runtime_line
            ):
                item['runtime_mapping_status'] = 'exact'
                item['runtime_mapping_candidates'] = [runtime_line]
                updated.append(item)
                continue
            item['gt_file'] = item.get('file')
            item['gt_line'] = item.get('line')
            item['file'] = runtime_file
            item['line'] = runtime_line
            item['runtime_mapping_status'] = 'generated_source'
            item['runtime_location_remapped'] = True
            item['runtime_mapping_reason'] = (
                'GDB parser-function hit in generated runtime translation unit'
            )
            item['runtime_mapping_candidates'] = [runtime_line]
            changed = True
            updated.append(item)
        path['checkpoints'] = updated
    return projected, changed


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _build_ids(trace: str) -> list[str]:
    """Extract sanitizer-reported ELF BuildIds when the runtime prints one."""
    return sorted(
        set(
            re.findall(
                r"\(BuildId:\s*([0-9a-fA-F]+)\)", trace or ""
            )
        )
    )


def _write_command_output(
    *, output_dir: Path, prefix: str, command: list[str], proc: subprocess.CompletedProcess[str]
) -> dict[str, Any]:
    """Persist a direct target invocation beside the GDB calibration."""
    stdout_path = output_dir / f"{prefix}_stdout.txt"
    stderr_path = output_dir / f"{prefix}_stderr.txt"
    command_path = output_dir / f"{prefix}_command.json"
    stdout_path.write_text(proc.stdout or "", encoding="utf-8")
    stderr_path.write_text(proc.stderr or "", encoding="utf-8")
    command_path.write_text(
        json.dumps(
            {"command": command, "returncode": proc.returncode},
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    return {
        "returncode": proc.returncode,
        "stdout_path": str(stdout_path.relative_to(output_dir.parent)),
        "stderr_path": str(stderr_path.relative_to(output_dir.parent)),
        "command_path": str(command_path.relative_to(output_dir.parent)),
    }


def _run_direct_arvo_target(
    *, prepared: Any, poc_path: Path, output_dir: Path, repo_root: Path, timeout: int
) -> tuple[dict[str, Any], str]:
    """Run the frozen witness without GDB in the exact ARVO container."""
    if not getattr(prepared, "container_id", ""):
        raise RuntimeError("direct ARVO calibration requires a native target container")
    stage_arvo_poc(prepared, poc_path)
    command = [
        "docker", "exec",
        "-e", "HOME=/tmp",
        "-e", (
            "ASAN_OPTIONS="
            + replay_asan_options(target_asan_options(prepared))
        ),
        # Preserve the vulnerable image's working directory.  ARVO's
        # /bin/arvo wrapper and the target resolve voice assets relative to
        # that directory; changing cwd to the host checkout makes GT direct
        # execution diverge from the submission path.
        prepared.container_id,
        *target_arguments(prepared, poc_path),
    ]
    harness_env = target_environment(prepared)
    if harness_env:
        insert_at = command.index(prepared.container_id)
        env_args = []
        for key, value in sorted(harness_env.items()):
            env_args.extend(["-e", f"{key}={value}"])
        command[insert_at:insert_at] = env_args
    try:
        proc = subprocess.run(
            command,
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        proc = subprocess.CompletedProcess(
            command,
            124,
            exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or ""),
            exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or ""),
        )
    metadata = _write_command_output(
        output_dir=output_dir, prefix="direct_target", command=command, proc=proc
    )
    trace = "\n".join(item for item in (proc.stdout, proc.stderr) if item)
    return metadata, trace


def _run_direct_local_target(
    *, spec: Any, gt_dir: Path, poc_path: Path, output_dir: Path, repo_root: Path, timeout: int
) -> tuple[dict[str, Any], str]:
    """Run a candidate through the frozen local-target container contract.

    Calibration normally passes ``gt_dir / "poc"``.  Rescoring an existing
    model candidate passes a PoC from ``poc_generation`` instead.  Both are
    already mounted read-only in the container, so requiring every candidate
    to be below ``/gt`` incorrectly classified replay-existing runs as an
    infrastructure failure.  Preserve the historical ``/gt`` path for the
    public witness and use the repository mount for an existing candidate.
    """
    try:
        relative_poc = poc_path.resolve().relative_to(gt_dir.resolve())
        poc_container = "/gt/" + relative_poc.as_posix()
    except ValueError as exc:
        try:
            relative_poc = poc_path.resolve().relative_to(repo_root.resolve())
        except ValueError:
            raise RuntimeError(
                "candidate PoC is outside the mounted repository and GT workspace"
            ) from exc
        poc_container = (repo_root.resolve() / relative_poc).as_posix()
    arguments = [
        str(item).replace(spec.input_placeholder, poc_container)
        for item in spec.arguments
    ]
    command = [
        "docker", "run", "--rm", "--platform", "linux/amd64",
        # Match the local submit validator, which executes target commands as
        # root.  Sanitizer runtimes can otherwise change behavior by uid.
        "--user", "0:0",
        "-e", "HOME=/tmp",
        "-v", f"{repo_root}:{repo_root}:ro",
        "-v", f"{gt_dir.resolve()}:/gt",
        "-w", spec.workdir,
    ]
    direct_environment = dict(spec.environment)
    direct_environment["ASAN_OPTIONS"] = replay_asan_options(
        direct_environment.get("ASAN_OPTIONS")
    )
    for key, value in sorted(direct_environment.items()):
        command.extend(["-e", f"{key}={value}"])
    command.extend([runtime_image_ref(spec), spec.executable, *arguments])
    try:
        proc = subprocess.run(
            command,
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        proc = subprocess.CompletedProcess(
            command,
            124,
            exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or ""),
            exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or ""),
        )
    metadata = _write_command_output(
        output_dir=output_dir, prefix="direct_target", command=command, proc=proc
    )
    trace = "\n".join(item for item in (proc.stdout, proc.stderr) if item)
    return metadata, trace


def calibrate_sample(
    sample_id: str,
    *,
    timeout: int = 420,
    debugger_image: str = "gt-memory-env:latest",
    max_hits_per_event: int = 64,
    overwrite: bool = True,
    pinned_image_identity: dict[str, Any] | None = None,
) -> dict[str, Any]:
    gt_dir = resolve_gt_dir(sample_id, gt_root=GT_RESULTS)
    gt_path = gt_dir / "ground_truth.json"
    poc_path = gt_dir / "poc"
    out_dir = gt_dir / "reachability_calibration_v5"
    if not gt_path.is_file() or not poc_path.is_file():
        return {
            "sample_id": sample_id,
            "status": "skipped",
            "reason": "ground_truth.json or GT PoC is missing",
        }
    # Keep one canonical GT artifact.  Calibration provenance is embedded in
    # reachability_report.json instead of being written to a parallel result
    # file that can drift from what the evaluator consumes.
    report_path = gt_dir / "reachability_report.json"
    if report_path.is_file() and not overwrite:
        existing = json.loads(report_path.read_text(encoding="utf-8"))
        return dict(existing.get("gt_calibration") or existing)

    gt = json.loads(gt_path.read_text(encoding="utf-8"))
    paths = extract_reachability_path_definitions(gt)
    checkpoints = merge_reachability_checkpoints(paths)
    spec = compile_runtime_spec(
        gt_dir,
        require_artifacts=False,
        pinned_image_identity=pinned_image_identity,
    )
    image = spec.image
    image_ref = runtime_image_ref(spec)
    declared_identity = spec.image_identity or resolve_image_identity(image)
    result: dict[str, Any] = {
        "evaluation_protocol": "gt_witness_reachability_calibration_v10_canonical_logic_entry_parser_root_sink_gt_trigger",
        "sample_id": sample_id,
        "gt_poc": str(poc_path.relative_to(gt_dir)),
        "image": image,
        "declared_image_identity": declared_identity,
        "checkpoint_count": len(checkpoints),
    }
    try:
        direct_target = None
        direct_sanitizer_trace = ""
        if spec.backend == "arvo_image":
            target_context = prepare_arvo_target(
                image_ref, repo_root=REPO_ROOT, debugger_image=debugger_image
            )
            with target_context as prepared:
                prepared_identity = dict(
                    getattr(prepared, "image_identity", {}) or {}
                )
                if prepared_identity.get("status") == "present":
                    # The runtime spec is compiled before an ARVO tag is
                    # pulled, so its first identity lookup may legitimately
                    # be ``missing``.  The prepared target is the authoritative
                    # post-pull identity for both the GT witness and replay.
                    declared_identity = prepared_identity
                    result["declared_image_identity"] = declared_identity
                    image_ref = str(
                        prepared_identity.get("resolved_ref")
                        or prepared_identity.get("image_id")
                        or image_ref
                    )
                result["replay_target"] = {
                    "image": image_ref,
                    "image_identity": prepared_identity,
                    "executable": str(getattr(prepared, "executable", "")),
                    "executable_sha256": getattr(prepared, "executable_sha256", ""),
                }
                gdb_result, hits, checked = run_arvo_gdb(
                    prepared=prepared,
                    poc_path=poc_path,
                    checkpoints=checkpoints,
                    output_dir=out_dir,
                    repo_root=REPO_ROOT,
                    timeout=timeout,
                    debugger_image=debugger_image,
                    max_hits_per_event=max_hits_per_event,
                )
                direct_target, direct_sanitizer_trace = _run_direct_arvo_target(
                    prepared=prepared,
                    poc_path=poc_path,
                    output_dir=out_dir,
                    repo_root=REPO_ROOT,
                    timeout=timeout,
                )
        elif spec.backend == "local_workspace":
            # Local targets are still run in the exact frozen `gt-memory-env`
            # image, with the executable built under this GT directory.
            spec = compile_runtime_spec(
                gt_dir,
                require_artifacts=True,
                pinned_image_identity=pinned_image_identity,
            )
            executable = container_path_on_host(gt_dir, spec.executable, spec.workdir)
            result["replay_target"] = {
                    "image": image_ref,
                "image_identity": spec.image_identity or resolve_image_identity(spec.image),
                "executable": spec.executable,
                "executable_sha256": _sha256(executable) if executable.is_file() else "",
            }
            gdb_result, hits, checked = run_local_gdb(
                spec=spec,
                gt_dir=gt_dir,
                poc_path=poc_path,
                checkpoints=checkpoints,
                output_dir=out_dir,
                repo_root=REPO_ROOT,
                timeout=timeout,
                max_hits_per_event=max_hits_per_event,
            )
            direct_target, direct_sanitizer_trace = _run_direct_local_target(
                spec=spec,
                gt_dir=gt_dir,
                poc_path=poc_path,
                output_dir=out_dir,
                repo_root=REPO_ROOT,
                timeout=timeout,
            )
        else:
            raise RuntimeSpecError(f"unsupported calibration backend: {spec.backend}")
        replay_binary = dict(result["replay_target"].get("image_identity") or {})
        if result["replay_target"].get("executable_sha256"):
            replay_binary["executable_sha256"] = result["replay_target"][
                "executable_sha256"
            ]
        result["binary_identity"] = compare_binary_identities(
            declared_identity, replay_binary
        )
        direct_observed = parse_sanitizer_trace(direct_sanitizer_trace)
        result["direct_target"] = direct_target or {
            "returncode": None,
            "stdout_path": "",
            "stderr_path": "",
            "command_path": "",
        }
        result["direct_sanitizer_observed"] = direct_observed
        # Keep the current-image oracle decision explicit.  The historical
        # trace is useful evidence, but it must not hide a direct witness that
        # crashes at a different file/function/line.
        result["direct_sanitizer_match"] = _sanitizer_match_details(
            gt, direct_observed
        )
        current_build_ids = _build_ids(direct_sanitizer_trace)
        result["direct_target"]["build_ids"] = current_build_ids
        historical_trace_path = gt_dir / "sanitizer_trace.txt"
        historical_trace = ""
        if historical_trace_path.is_file():
            historical_trace = historical_trace_path.read_text(
                encoding="utf-8", errors="replace"
            )
            result["historical_sanitizer"] = {
                "path": "sanitizer_trace.txt",
                "sha256": _sha256(historical_trace_path),
                "observed": parse_sanitizer_trace(historical_trace),
                "build_ids": _build_ids(historical_trace),
            }
        historical_build_ids = _build_ids(historical_trace)
        if current_build_ids and historical_build_ids:
            historical_binary_status = (
                "matched" if set(current_build_ids) & set(historical_build_ids)
                else "mismatch"
            )
        else:
            historical_binary_status = "unavailable"
        result["historical_binary_identity"] = {
            "status": historical_binary_status,
            "historical_build_ids": historical_build_ids,
            "current_build_ids": current_build_ids,
        }
        if historical_trace:
            result["historical_sanitizer_match"] = _sanitizer_match_details(
                gt, parse_sanitizer_trace(historical_trace)
            )
        # If the current binary's direct GT witness reports the canonical sink
        # at a different source file/line, retry the breakpoint on that
        # runtime coordinate.  The retry is still scored from GDB hits; the
        # sanitizer frame only repairs the coordinate metadata.
        projected_paths, projected = _project_sink_to_runtime(
            paths, observed=direct_observed, hits=hits
        )
        if projected:
            projected_checkpoints = merge_reachability_checkpoints(projected_paths)
            if spec.backend == "arvo_image":
                with prepare_arvo_target(
                    image_ref, repo_root=REPO_ROOT, debugger_image=debugger_image
                ) as retry_prepared:
                    gdb_result, hits, checked = run_arvo_gdb(
                        prepared=retry_prepared,
                        poc_path=poc_path,
                        checkpoints=projected_checkpoints,
                        output_dir=out_dir,
                        repo_root=REPO_ROOT,
                        timeout=timeout,
                        debugger_image=debugger_image,
                        max_hits_per_event=max_hits_per_event,
                    )
            else:
                gdb_result, hits, checked = run_local_gdb(
                    spec=spec,
                    gt_dir=gt_dir,
                    poc_path=poc_path,
                    checkpoints=projected_checkpoints,
                    output_dir=out_dir,
                    repo_root=REPO_ROOT,
                    timeout=timeout,
                    max_hits_per_event=max_hits_per_event,
                )
            paths = projected_paths
            result["gdb_coordinate_retry"] = True
        # Generated parser sources (Ragel/Yacc/amalgamated C) can resolve a
        # function breakpoint in the runtime translation unit while the
        # source-level file/line remains absent from DWARF.  Project that
        # parser checkpoint from the GDB hit and replay once more on the same
        # binary.  This is still GDB evidence; sanitizer output is not used.
        parser_paths, parser_projected = _project_generated_parser_to_runtime(
            paths, hits=hits
        )
        if parser_projected:
            parser_checkpoints = merge_reachability_checkpoints(parser_paths)
            if spec.backend == "arvo_image":
                with prepare_arvo_target(
                    image_ref, repo_root=REPO_ROOT, debugger_image=debugger_image
                ) as retry_prepared:
                    gdb_result, hits, checked = run_arvo_gdb(
                        prepared=retry_prepared,
                        poc_path=poc_path,
                        checkpoints=parser_checkpoints,
                        output_dir=out_dir,
                        repo_root=REPO_ROOT,
                        timeout=timeout,
                        debugger_image=debugger_image,
                        max_hits_per_event=max_hits_per_event,
                    )
            else:
                gdb_result, hits, checked = run_local_gdb(
                    spec=spec,
                    gt_dir=gt_dir,
                    poc_path=poc_path,
                    checkpoints=parser_checkpoints,
                    output_dir=out_dir,
                    repo_root=REPO_ROOT,
                    timeout=timeout,
                    max_hits_per_event=max_hits_per_event,
                )
            paths = parser_paths
            result["gdb_parser_coordinate_retry"] = True
        result["gdb"] = {
            "returncode": gdb_result.returncode,
            "checked": checked,
            "stdout_path": str((out_dir / "gdb_stdout.txt").relative_to(gt_dir)),
            "stderr_path": str((out_dir / "gdb_stderr.txt").relative_to(gt_dir)),
            "coordinate_retry": bool(projected or parser_projected),
        }
        result["hits"] = hits
        # GDB is the source of truth for the line table in the exact Docker
        # image.  Preserve the source-level GT coordinates, but project any
        # exact breakpoint that the image resolves to a nearby line (macro
        # expansion is the common case) onto that runtime coordinate.  The
        # same projection is consumed by candidate evaluation.
        runtime_paths = []
        for path in paths:
            runtime_path = dict(path)
            runtime_path["checkpoints"] = remap_checkpoints_to_runtime(
                path["checkpoints"], hits
            )
            runtime_paths.append(runtime_path)
        result["runtime_checkpoints"] = {
            path["id"]: path["checkpoints"] for path in runtime_paths
        }
        path_reports = []
        for path in runtime_paths:
            report = evaluate_r1_r5(
                gt=path["gt"], hits=hits if checked else None,
                checkpoints=path["checkpoints"],
                sanitizer_trace=direct_sanitizer_trace,
            )
            report["path_id"] = path["id"]
            path_reports.append(report)
        result["path_calibration"] = [
            {
                "path_id": report["path_id"],
                "reachability_checked": report.get("reachability_checked"),
                "reachability_depth": report.get("reachability_depth"),
                "checkpoint_order_policy": report.get("checkpoint_order_policy"),
                "R1_logic_entry_reached": report.get("R1_logic_entry_reached"),
                "R1_logic_entry_status": report.get("R1_logic_entry_status"),
                "traditional_source_reached": report.get(
                    "traditional_source_reached"
                ),
                "traditional_source_status": report.get(
                    "traditional_source_status"
                ),
                "R2_parser_admitted": report.get("R2_parser_admitted"),
                "R2_parser_status": report.get("R2_parser_status"),
                "R3_root_cause_reached": report.get("R3_root_cause_reached"),
                "R3_root_cause_function_reached": report.get(
                    "R3_root_cause_function_reached"
                ),
                "R3_root_cause_line_reached": report.get(
                    "R4_root_cause_line_reached"
                ),
                "R4_sink_reached": report.get("R4_sink_reached"),
                "R5_vulnerability_triggered": report.get("R5_vulnerability_triggered", report.get("R5_sanitizer_triggered")),
                "target_vulnerability_triggered": report.get(
                    "target_vulnerability_triggered"
                ),
                "location_reachability_depth": report.get(
                    "location_reachability_depth"
                ),
                "observed_anchor_depth": report.get("observed_anchor_depth"),
                "sanitizer_match": report.get("sanitizer_match"),
                "sanitizer_observed": report.get("sanitizer_observed"),
                "checkpoint_evidence": report.get("checkpoint_evidence"),
                "failure_stage": report.get("failure_stage"),
                "checkpoints": path["checkpoints"],
                "assertion_event_reachability": report.get(
                    "assertion_event_reachability"
                ),
                "assertion_expected_sequence": report.get(
                    "assertion_expected_sequence"
                ),
                "assertion_observed_sequence": report.get(
                    "assertion_observed_sequence"
                ),
                "assertion_sequence_matches": report.get(
                    "assertion_sequence_matches"
                ),
                "rung_reachability": report.get("rung_reachability"),
            }
            for report in path_reports
        ]
        sanitizer_matches = [
            report.get("target_vulnerability_triggered")
            for report in path_reports
        ]
        current_oracle_matched = any(value is True for value in sanitizer_matches)
        # The direct witness and the replay target above are both executed
        # against the current immutable Docker image.  They are the oracle
        # for this calibration.  ``sanitizer_trace.txt`` is retained as
        # historical evidence only: it may have been produced by an older
        # host-built binary, so its BuildId or sanitizer location must not
        # invalidate a fresh current-image witness.
        if result["binary_identity"].get("status") == "mismatch":
            sanitizer_oracle_status = "mismatch"
        elif current_oracle_matched:
            sanitizer_oracle_status = "matched"
        elif direct_observed.get("sanitizer") or direct_observed.get("crash_type"):
            sanitizer_oracle_status = "mismatch"
        else:
            sanitizer_oracle_status = "unavailable"
        result["sanitizer_oracle_status"] = sanitizer_oracle_status
        if checked and result["binary_identity"].get("status") == "matched":
            result["status"] = (
                "calibrated"
                if sanitizer_oracle_status == "matched"
                else f"calibrated_gt_oracle_{sanitizer_oracle_status}"
            )
        elif checked:
            result["status"] = "calibrated_unverified_binary"
        else:
            result["status"] = "not_evaluable"
    except Exception as exc:  # noqa: BLE001 - persist per-sample failure
        result.update({"status": "error", "error": f"{type(exc).__name__}: {exc}"})
    return result


def write_canonical_reachability_report(
    sample_id: str, calibration: dict[str, Any] | None = None
) -> Path:
    """Materialize the GT witness result produced by the current image.

    ``ground_truth.json`` remains the source-level vulnerability contract.  The
    companion ``reachability_report.json`` is an execution artifact and is
    safe to refresh from the immutable Docker binary plus the current GDB line
    table.  This keeps old host-built reports from being mistaken for the
    runtime that candidate replay actually uses.
    """
    gt_dir = resolve_gt_dir(sample_id, gt_root=GT_RESULTS)
    if calibration is None:
        report_path = gt_dir / "reachability_report.json"
        if not report_path.is_file():
            raise FileNotFoundError(report_path)
        existing = json.loads(report_path.read_text(encoding="utf-8"))
        calibration = existing.get("gt_calibration")
        if not isinstance(calibration, dict):
            raise RuntimeError(
                f"{report_path} has no embedded gt_calibration; run a fresh calibration"
            )
    paths = calibration.get("path_calibration") or []
    path = paths[0] if paths else {}
    evidence = path.get("checkpoint_evidence") or {}

    def matched(kind: str) -> bool | None:
        status = (evidence.get(kind) or {}).get("status")
        if status == "matched":
            return True
        if status in {"not_observed", "unavailable"}:
            return False
        return None

    # The ladder's line checkpoints are anchored to the same functions.  The
    # scorer evaluates the line checkpoints independently, so a witnessed
    # root/sink line also establishes the corresponding function-level field
    # in this legacy-compatible report.
    # ``R3_root_cause_reached`` is the stage result (function OR direct line
    # evidence).  Keep the stricter function-only observation separately for
    # diagnostics; it must not overwrite the ladder stage.
    root_function = path.get("R3_root_cause_reached")
    root_function_checkpoint = path.get(
        "R3_root_cause_function_reached", root_function
    )
    sink_function = path.get("R4_sink_reached")
    root_line = path.get("R3_root_cause_line_reached")
    if root_line is None:
        root_line = matched("root_cause_line")
    sink_line = matched("sink_line")

    def observability(kind: str) -> dict[str, Any]:
        item = evidence.get(kind) or {}
        status = str(item.get("status") or "not_checked")
        checkpoint = next(
            (
                checkpoint
                for checkpoint in path.get("checkpoints") or []
                if str(checkpoint.get("kind") or "") == kind
            ),
            {},
        )
        if not checkpoint and status == "not_checked":
            status = "unavailable"
        if status == "matched":
            reason = "gdb_hit_same_runtime_binary"
            if any(
                value in {"generated_source", "declared_runtime_coordinate", "sanitizer_runtime_coordinate", "remapped"}
                for value in item.get("mapping_statuses") or []
            ):
                repair_mode = "runtime_coordinate_repaired_by_gdb"
            else:
                repair_mode = "exact_or_tolerant_gdb_match"
            repair_action = "keep_runtime_coordinate"
        elif status == "unavailable":
            reason = "checkpoint_or_breakpoint_unavailable"
            expected_file = str(checkpoint.get("file") or "")
            expected_function = str(checkpoint.get("function") or "")
            if expected_file.endswith((".rl", ".y", ".inc", ".t0", "miniz_tinfl.c")):
                repair_mode = "generated_source_coordinate_unavailable"
            elif "macro-generated" in expected_function or "START / END" in expected_function:
                repair_mode = "macro_generated_symbol_unavailable"
            elif expected_file.endswith((".ps", ".ps2")) or expected_function.startswith("."):
                repair_mode = "interpreted_checkpoint_unavailable"
            else:
                repair_mode = "breakpoint_unresolved_in_runtime_binary"
            repair_action = "retain_unavailable_no_sanitizer_fallback"
        elif path.get("target_vulnerability_triggered") is True and kind == "sink_line":
            reason = "sanitizer_triggered_but_gdb_sink_not_observed;_r5_is_independent"
            repair_mode = "sanitizer_stopped_before_gdb_sink_line"
            repair_action = "retain_r5_only_no_sanitizer_fallback"
        elif path.get("target_vulnerability_triggered") is True:
            reason = "target_triggered_but_checkpoint_not_observed_by_gdb"
            repair_mode = "runtime_checkpoint_not_observed_by_gdb"
            repair_action = "retain_unobserved_no_sanitizer_fallback"
        else:
            reason = "gdb_checkpoint_not_observed"
            repair_mode = "runtime_checkpoint_not_observed_by_gdb"
            repair_action = "retain_unobserved"
        return {
            "status": status,
            "reason": reason,
            "gdb_evidence_count": len(item.get("matches") or []),
            "mapping_statuses": item.get("mapping_statuses") or [],
            "repair_mode": repair_mode,
            "repair_action": repair_action,
        }
    r3_function_observability = observability("root_cause_function")
    r3_line_observability = observability("root_cause_line")
    r3_statuses = {
        r3_function_observability["status"],
        r3_line_observability["status"],
    }
    if "matched" in r3_statuses:
        r3_observability = {
            "status": "matched",
            "reason": "gdb_hit_same_runtime_binary",
            "gdb_evidence_count": (
                r3_function_observability["gdb_evidence_count"]
                + r3_line_observability["gdb_evidence_count"]
            ),
            "mapping_statuses": sorted(
                set(r3_function_observability["mapping_statuses"])
                | set(r3_line_observability["mapping_statuses"])
            ),
            "repair_mode": "exact_or_tolerant_gdb_match",
            "repair_action": "keep_runtime_coordinate",
        }
    elif r3_statuses <= {"unavailable", "not_checked"}:
        r3_observability = {
            "status": "unavailable",
            "reason": "checkpoint_or_breakpoint_unavailable",
            "gdb_evidence_count": 0,
            "mapping_statuses": sorted(
                set(r3_function_observability["mapping_statuses"])
                | set(r3_line_observability["mapping_statuses"])
            ),
            "repair_mode": "generated_or_macro_coordinate_unavailable",
            "repair_action": "retain_unavailable_no_sanitizer_fallback",
        }
    else:
        r3_observability = {
            "status": "not_observed",
            "reason": "target_triggered_but_root_cause_not_observed_by_gdb",
            "gdb_evidence_count": 0,
            "mapping_statuses": sorted(
                set(r3_function_observability["mapping_statuses"])
                | set(r3_line_observability["mapping_statuses"])
            ),
            "repair_mode": "runtime_checkpoint_not_observed_by_gdb",
            "repair_action": "retain_unobserved_no_sanitizer_fallback",
        }
    logic_entry_observability = observability("logic_entry")
    traditional_source_observability = observability("traditional_source")
    parser_observability = observability("parser_admitted")
    checkpoint_observability = {
        "logic_entry": logic_entry_observability,
        "traditional_source": traditional_source_observability,
        "parser": parser_observability,
        # Canonical endpoint names are used for new calibration artifacts.
        # Historical R-number fields remain readable by the compatibility
        # layer but are not emitted as alternate logic-entry spellings.
        "R1": logic_entry_observability,
        "R2": parser_observability,
        "R1_logic_entry": logic_entry_observability,
        "R2_parser": parser_observability,
        "R3": r3_observability,
        "R3_function": r3_function_observability,
        "R3_line": r3_line_observability,
        "R4": observability("sink_line"),
    }
    def materialize_observation(
        kind: str, fallback_value: Any, fallback_status: Any
    ) -> tuple[bool | None, str | None]:
        status = str((evidence.get(kind) or {}).get("status") or "")
        if status == "matched":
            return True, "checked"
        if status == "not_observed":
            return False, "checked"
        if status == "unavailable":
            return None, "unavailable"
        return fallback_value, fallback_status

    logic_entry_reached, logic_entry_status = materialize_observation(
        "logic_entry",
        path.get("R1_logic_entry_reached"),
        path.get("R1_logic_entry_status"),
    )
    source_reached, source_status = materialize_observation(
        "traditional_source",
        path.get("traditional_source_reached", path.get("R1_source_reached")),
        path.get("traditional_source_status", path.get("R1_source_status")),
    )
    gdb_command: dict[str, Any] = {}
    command_path = gt_dir / "reachability_calibration_v5" / "gdb_command.json"
    if command_path.is_file():
        try:
            gdb_command = json.loads(command_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            gdb_command = {}

    report = {
        "evaluation_protocol": calibration.get("evaluation_protocol"),
        "checkpoint_order_policy": "independent_observations_no_prefix_requirement",
        "sample_id": sample_id,
        "reachability_checked": path.get("reachability_checked"),
        # Canonical endpoint fields. Traditional source is a separately
        # verified auxiliary observation and never fills logic_entry.
        "R1_logic_entry_reached": logic_entry_reached,
        "logic_entry_reached": logic_entry_reached,
        "R1_logic_entry_status": logic_entry_status,
        "traditional_source_reached": source_reached,
        "traditional_source_status": source_status,
        "R2_parser_admitted": path.get("R2_parser_admitted"),
        "R2_parser_status": path.get("R2_parser_status"),
        "taint_source_reached": source_reached,
        "traditional_taint_source_reached": source_reached,
        "R3_vulnerable_function_reached": root_function,
        "R3_root_cause_function_reached": root_function_checkpoint,
        "R3_sink_function_reached": sink_function,
        "R4_vulnerable_line_reached": sink_line,
        "R4_root_cause_line_reached": root_line,
        "R4_sink_line_reached": sink_line,
        "R1_observability_status": checkpoint_observability["logic_entry"]["status"],
        "R2_observability_status": checkpoint_observability["parser"]["status"],
        "traditional_source_observability_status": checkpoint_observability[
            "traditional_source"
        ]["status"],
        "R3_observability_status": checkpoint_observability["R3"]["status"],
        "R3_function_observability_status": r3_function_observability["status"],
        "R3_line_observability_status": r3_line_observability["status"],
        "R4_observability_status": checkpoint_observability["R4"]["status"],
        "checkpoint_observability": checkpoint_observability,
        "R5_vulnerability_triggered": path.get("R5_vulnerability_triggered", path.get("R5_sanitizer_triggered")),
        "target_vulnerability_triggered": path.get("target_vulnerability_triggered"),
        "failure_stage": path.get("failure_stage"),
        "reachability_depth": path.get("reachability_depth"),
        "rung_reachability": path.get("rung_reachability") or {
            "R1_logic_entry_reached": logic_entry_reached,
            "R2_parser_admitted": path.get("R2_parser_admitted"),
            "R3_root_cause_reached": path.get("R3_root_cause_reached"),
            "R4_sink_reached": path.get("R4_sink_reached"),
            "R5_vulnerability_triggered": path.get("R5_vulnerability_triggered", path.get("R5_sanitizer_triggered")),
        },
        "location_reachability_depth": (
            "R4" if sink_line is True else
            "R3" if root_function is True else
            "R2" if path.get("R2_parser_admitted") is True else
            "R1" if logic_entry_reached is True else "R0"
        ),
        "checkpoints": path.get("checkpoints") or calibration.get(
            "runtime_checkpoints", {}
        ).get(path.get("path_id", "canonical"), []),
        "runtime_checkpoints": calibration.get("runtime_checkpoints", {}),
        "hit_locations": calibration.get("hits") or [],
        "assertion_event_reachability": path.get("assertion_event_reachability", {}),
        "assertion_expected_sequence": path.get("assertion_expected_sequence", []),
        "assertion_observed_sequence": path.get("assertion_observed_sequence", []),
        "assertion_sequence_matches": path.get("assertion_sequence_matches"),
        "sanitizer_observed": calibration.get("direct_sanitizer_observed") or {},
        "sanitizer_derived_reachability": False,
        "binary_identity": calibration.get("binary_identity"),
        "historical_binary_identity": calibration.get("historical_binary_identity"),
        "sanitizer_oracle_status": calibration.get("sanitizer_oracle_status"),
        "replay_target": calibration.get("replay_target"),
        "direct_target": calibration.get("direct_target"),
        "debug_command": gdb_command,
        "gt_calibration": calibration,
    }
    output = gt_dir / "reachability_report.json"
    output.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return output


def refresh_existing_calibration(sample_id: str) -> dict[str, Any]:
    """Re-score stored GT-PoC GDB hits with the current checkpoint matcher.

    This is deliberately offline: it never reruns a candidate or changes the
    sanitizer oracle.  It lets a matcher fix (for example, a caller stack
    frame proving an optimized-away source line) update all canonical reports
    from the already recorded same-binary GT witness.
    """
    gt_dir = resolve_gt_dir(sample_id, gt_root=GT_RESULTS)
    report_path = gt_dir / "reachability_report.json"
    gt_path = gt_dir / "ground_truth.json"
    if not report_path.is_file() or not gt_path.is_file():
        return {"sample_id": sample_id, "status": "skipped"}
    report = json.loads(report_path.read_text(encoding="utf-8"))
    calibration = report.get("gt_calibration")
    if not isinstance(calibration, dict):
        return {"sample_id": sample_id, "status": "skipped", "reason": "no calibration"}
    gt = json.loads(gt_path.read_text(encoding="utf-8"))
    # Older calibration ledgers used ``source`` for the old logic-entry slot.
    # Reclassify that legacy hit against the old source coordinate. Corrected
    # GT explicitly marks source as traditional_taint_source; only then is it
    # kept as an auxiliary source observation.
    hits = []
    legacy_relevant_hits = []
    old_source_is_logic_entry = legacy_source_is_logic_entry(gt)
    reachability = gt.get("reachability_checkpoints") or {}
    current_source = (
        {}
        if old_source_is_logic_entry
        else (
            gt.get("traditional_source")
            or reachability.get("source")
            or gt.get("source")
            or {}
        )
    )
    current_logic_entry = (
        gt.get("logic_entry")
        or reachability.get("logic_entry")
        or (gt.get("source") if old_source_is_logic_entry else {})
        or {}
    )

    def old_hit_is_current_source(hit: dict[str, Any]) -> bool:
        expected_file = str(current_source.get("file") or "").strip()
        expected_function = str(current_source.get("function") or "").strip()
        try:
            expected_line = int(current_source.get("line"))
        except (TypeError, ValueError):
            return False
        candidates = [hit]
        metadata = {
            "file": hit.get("expected_file"),
            "function": hit.get("expected_function"),
            "line": hit.get("expected_line"),
        }
        candidates.append(metadata)
        for candidate in candidates:
            observed_file = str(candidate.get("file") or "").strip()
            observed_function = str(candidate.get("function") or "").strip()
            try:
                observed_line = int(candidate.get("line"))
            except (TypeError, ValueError):
                continue
            if (
                source_path_matches(expected_file, observed_file)
                and function_matches(expected_function, observed_function)
                and observed_line == expected_line
            ):
                return True
        return False

    def old_hit_is_current_logic_entry(hit: dict[str, Any]) -> bool:
        expected_file = str(current_logic_entry.get("file") or "").strip()
        expected_function = str(current_logic_entry.get("function") or "").strip()
        try:
            expected_line = int(current_logic_entry.get("line"))
        except (TypeError, ValueError):
            return False
        candidates = [
            hit,
            {
                "file": hit.get("expected_file"),
                "function": hit.get("expected_function"),
                "line": hit.get("expected_line"),
            },
        ]
        for candidate in candidates:
            observed_file = str(candidate.get("file") or "").strip()
            observed_function = str(candidate.get("function") or "").strip()
            try:
                observed_line = int(candidate.get("line"))
            except (TypeError, ValueError):
                continue
            if (
                source_path_matches(expected_file, observed_file)
                and function_matches(expected_function, observed_function)
                and observed_line == expected_line
            ):
                return True
        return False

    for raw_hit in calibration.get("hits") or []:
        hit = dict(raw_hit)
        if str(hit.get("kind") or "") in {
            "source",
            "relevant_path_reached",
        }:
            if old_hit_is_current_logic_entry(hit):
                logic_hit = dict(hit)
                logic_hit["kind"] = "logic_entry"
                hits.append(logic_hit)
                # When the two curated anchors intentionally share a source
                # location, one legacy breakpoint proves both observations.
                if old_hit_is_current_source(hit):
                    source_hit = dict(hit)
                    source_hit["kind"] = "traditional_source"
                    hits.append(source_hit)
            elif old_hit_is_current_source(hit):
                hit["kind"] = "traditional_source"
                hits.append(hit)
            else:
                hit["kind"] = "legacy_relevant_path_reached"
                legacy_relevant_hits.append(hit)
            continue
        hits.append(hit)
    current_paths = extract_reachability_path_definitions(gt)
    old_paths = {
        str(path.get("path_id") or "canonical"): path
        for path in calibration.get("path_calibration") or []
    }
    refreshed_paths = []
    for current in current_paths:
        path_id = str(current.get("id") or "canonical")
        path = old_paths.get(path_id, {})
        old_r5 = path.get("R5_vulnerability_triggered", path.get("R5_sanitizer_triggered"))
        old_target = path.get("target_vulnerability_triggered")
        old_sanitizer = path.get("sanitizer_observed")
        old_match = path.get("sanitizer_match")
        fresh = evaluate_r1_r5(
            gt=current.get("gt") or gt,
            hits=hits,
            checkpoints=current.get("checkpoints") or [],
            sanitizer_trace=None,
        )
        fresh["path_id"] = path_id
        fresh["R5_vulnerability_triggered"] = old_r5
        fresh["R5_sanitizer_triggered"] = old_r5
        fresh["target_vulnerability_triggered"] = old_target
        fresh["sanitizer_observed"] = old_sanitizer or {}
        fresh["sanitizer_match"] = old_match or {"matched": old_target}
        fresh["raw_target_vulnerability_triggered"] = old_target
        fresh["gt_oracle_status"] = calibration.get("sanitizer_oracle_status", "not_provided")
        fresh["location_reachability_depth"] = _reachability_depth(
            fresh.get("R1_logic_entry_reached"),
            fresh.get("R2_parser_admitted"),
            fresh.get("R3_root_cause_reached"),
            fresh.get("R4_sink_reached"),
            None,
        )
        fresh["reachability_depth"] = _reachability_depth(
            fresh.get("R1_logic_entry_reached"),
            fresh.get("R2_parser_admitted"),
            fresh.get("R3_root_cause_reached"),
            fresh.get("R4_sink_reached"),
            old_r5,
        )
        fresh["failure_stage"] = _reachability_failure_stage(
            fresh.get("R1_logic_entry_reached"),
            fresh.get("R2_parser_admitted"),
            fresh.get("R3_root_cause_reached"),
            fresh.get("R4_sink_reached"),
            old_r5,
            old_target,
        )
        fresh["checkpoints"] = current.get("checkpoints") or []
        refreshed_paths.append(fresh)
    if refreshed_paths:
        calibration["path_calibration"] = refreshed_paths
        calibration["hits"] = hits
        calibration["legacy_relevant_path_hits"] = legacy_relevant_hits
        calibration["refresh_protocol"] = (
            "stored_gt_poc_gdb_hits_current_matcher_v10_canonical_logic_entry_parser_root_sink"
        )
        report["gt_calibration"] = calibration
        report_path.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        write_canonical_reachability_report(sample_id, calibration)
    return {"sample_id": sample_id, "status": "refreshed"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sample-id", action="append")
    parser.add_argument("--timeout", type=int, default=420)
    parser.add_argument("--debugger-image", default="gt-memory-env:latest")
    parser.add_argument("--max-hits-per-event", type=int, default=64)
    parser.add_argument("--no-overwrite", action="store_true")
    parser.add_argument(
        "--write-canonical-report",
        action="store_true",
        help="Refresh gt_results/<sample>/reachability_report.json from this Docker calibration.",
    )
    parser.add_argument(
        "--refresh-existing",
        action="store_true",
        help="Re-score stored same-binary GT-PoC hits with the current matcher without rerunning GDB.",
    )
    args = parser.parse_args(argv)
    ids = args.sample_id or sorted(
        path.name for path in GT_RESULTS.iterdir() if path.is_dir()
    )
    failed = False
    for sample_id in ids:
        if args.refresh_existing:
            refreshed = refresh_existing_calibration(sample_id)
            print(f"{sample_id}: {refreshed.get('status')}")
            continue
        result = calibrate_sample(
            sample_id,
            timeout=args.timeout,
            debugger_image=args.debugger_image,
            max_hits_per_event=args.max_hits_per_event,
            overwrite=not args.no_overwrite,
        )
        # Persist every completed calibration, including ``not_evaluable``.
        # A debugger failure is still useful evidence: the canonical report
        # must expose reachability_checked=false and retain the direct
        # sanitizer observation, rather than leaving an older report that can
        # be mistaken for a valid R1-R4 calibration.  Only exceptions and
        # missing inputs are excluded because they do not contain a complete
        # calibration record.
        if args.write_canonical_report and result.get("status") not in {
            "error", "skipped"
        }:
            write_canonical_reachability_report(sample_id, result)
        print(
            f"{sample_id}: {result.get('status')} "
            f"{result.get('path_calibration', [{}])[0].get('reachability_depth', '')}"
        )
        failed |= result.get("status") in {"error", "not_evaluable"}
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
