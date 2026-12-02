"""Storage-bounded image-native GT witness runner.

The runner never changes canonical GT or evaluator reachability.  It creates
one temporary source/build workspace, runs at most one ``--rm`` container at a
time, writes compact reachability/sanitizer evidence, and removes the entire
temporary workspace before returning.
The native image build is the primary path.  The historical ``pilot-o0`` name
is retained for CLI compatibility.  The only auxiliary policy is
same-optimization-plus-``-g``; this runner never creates an ``-O0`` binary.
"""

from __future__ import annotations

import json
import fcntl
import hashlib
import os
import re
import shlex
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from evaluator.reachability.core import evaluate_r1_r5
from evaluator.reachability.arvo_gdb import (
    _prepare_native_target,
    _container_file_sha256,
    replay_asan_options,
    run_arvo_gdb,
    target_arguments,
    target_environment,
)
from evaluator.reachability.engine import (
    extract_reachability_path_definitions,
    merge_reachability_checkpoints,
    write_breakpoint_spec,
)
from evaluator.reachability.runtime_spec import resolve_image_identity
from evaluator.gt_paths import resolve_gt_dir


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _host_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for block in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(block)
    except OSError:
        return ""
    return digest.hexdigest()


def _git_head(source_dir: Path) -> str:
    """Return the staged source commit without fetching or modifying it."""
    try:
        result = subprocess.run(
            ["git", "-C", str(source_dir), "rev-parse", "HEAD"],
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return (result.stdout or "").strip() if result.returncode == 0 else ""


def _runtime_contract_sha256(spec: dict[str, Any]) -> str:
    """Hash the recorded image/build/run contract deterministically."""
    contract = {
        key: spec.get(key)
        for key in (
            "image", "image_digest", "source_commit", "workdir",
            "executable", "arguments", "environment", "build_commands",
        )
    }
    payload = json.dumps(contract, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _same_opt_debug_build_script(spec: dict[str, Any]) -> str:
    command = "\n".join(str(item) for item in spec.get("build_commands") or [])
    # Preserve every optimization and sanitizer flag from the runtime
    # contract.  The wrapper only appends full debug info, which is the
    # preferred way to recover symbols without changing optimized control
    # flow.
    return (
        "set -e; mkdir -p /tmp/gt-debug-tools; "
        "export GT_REAL_CC=\"$(command -v \"${CC:-clang}\" || command -v clang)\"; "
        "export GT_REAL_CXX=\"$(command -v \"${CXX:-clang++}\" || command -v clang++)\"; "
        "cat > /tmp/gt-debug-tools/clang <<'GT_DEBUG_CC'\n"
        "#!/usr/bin/env bash\nexec \"$GT_REAL_CC\" \"$@\" -g\nGT_DEBUG_CC\n"
        "cat > /tmp/gt-debug-tools/clang++ <<'GT_DEBUG_CXX'\n"
        "#!/usr/bin/env bash\nexec \"$GT_REAL_CXX\" \"$@\" -g\nGT_DEBUG_CXX\n"
        "chmod 755 /tmp/gt-debug-tools/clang /tmp/gt-debug-tools/clang++; "
        "export PATH=/tmp/gt-debug-tools:$PATH CC=clang CXX=clang++; "
        f"{command}"
    )


def _native_build_script(spec: dict[str, Any], binary_policy: str) -> str:
    """Keep a local runtime contract intact unless a policy says otherwise."""
    commands = "\n".join(str(item) for item in spec.get("build_commands") or [])
    if binary_policy == "native":
        return commands
    if binary_policy == "same_opt_debug":
        return _same_opt_debug_build_script(spec)
    raise ValueError(
        "unsupported binary policy; only native and same_opt_debug are allowed"
    )


def pilot_status(report: dict[str, Any]) -> str:
    """Classify evidence only after binary identity has been proven.

    A sanitizer match from a different executable cannot validate the frozen
    GT.  Native witnesses are exact-promotable when both the image digest and
    rebuilt executable hash match.  If the image, source commit, and recorded
    build/run contract match but the rebuilt ELF is not bit-for-bit identical,
    report ``contract_validated`` as component evidence without promoting it as
    the exact evaluator executable. Same-optimization debug witnesses remain
    auxiliary, regardless of their checkpoint hits.
    """
    explicit = str(report.get("pilot_status") or "").strip()
    if explicit in {"infrastructure", "skipped"}:
        return explicit
    if str(report.get("binary_policy") or "") != "native":
        return "binary_mismatch"
    if report.get("native_image_matches_canonical") is not True:
        return "binary_mismatch"
    if (
        report.get("native_executable_matches_canonical") is not True
        and report.get("native_runtime_contract_matches_canonical") is not True
    ):
        return "binary_mismatch"
    o0_locations = (
        report.get("R1_logic_entry_reached") is True
        and report.get("R2_parser_admitted") is True
        and report.get("R3_root_cause_function_reached") is True
        and (
            report.get("R4_sink_reached") is True
            or report.get("R4_sink_line_reached") is True
        )
    )
    canonical_gt = report.get("canonical_target_vulnerability_triggered")
    if canonical_gt is True and o0_locations:
        if report.get("native_executable_matches_canonical") is True:
            return "validated"
        if report.get("native_runtime_contract_matches_canonical") is True:
            # The image, source commit, and recorded build contract match, but
            # the rebuilt ELF hash differs (for example due to non-reproducible
            # build metadata). This is useful component evidence, but is not
            # an exact-executable promotion.
            return "contract_validated"
    return "mismatch"


def _symbol_status(report: dict[str, Any]) -> str:
    """Use only direct GDB checkpoint evidence for the fallback decision."""
    evidence = report.get("checkpoint_evidence") or {}
    required = ("source", "root_cause_function", "sink_line")
    if all((evidence.get(key) or {}).get("status") == "matched" for key in required):
        return "sufficient"
    if any((evidence.get(key) or {}).get("status") == "unavailable" for key in required):
        return "missing_or_unresolvable"
    return "not_conclusive"


def _canonical_evaluator_evidence(gt_dir: Path) -> dict[str, Any]:
    """Read only the pinned evaluator report; never recompute or mutate it."""
    path = gt_dir / "reachability_report.json"
    if not path.is_file():
        return {"canonical_evaluator_report": None}
    try:
        report = _load(path)
    except (OSError, json.JSONDecodeError):
        return {
            "canonical_evaluator_report": str(path),
            "canonical_report_status": "invalid",
        }
    return {
        "canonical_evaluator_report": str(path),
        "canonical_report_status": "present",
        "canonical_target_vulnerability_triggered": report.get(
            "target_vulnerability_triggered"
        ),
        "canonical_r1_r4": {
            key: report.get(key)
            for key in (
                "R1_logic_entry_reached", "R2_parser_admitted",
                "traditional_source_reached",
                "R3_root_cause_function_reached", "R4_sink_line_reached",
            )
        },
    }


def _debug_executable(spec: dict[str, Any], source_dir: Path) -> str:
    """Resolve libtool-style wrapper scripts to the debuggable ELF target."""
    executable = str(spec.get("executable") or "")
    relative = executable.removeprefix("/gt/_work/src/").lstrip("./")
    candidate = source_dir / relative
    try:
        first_line = candidate.open("rb").read(2)
    except OSError:
        first_line = b""
    if first_line == b"#!":
        sibling = candidate.parent / ".libs" / candidate.name
        if sibling.is_file():
            return f"/gt/_work/src/{sibling.relative_to(source_dir)}"
    return executable


def _debug_command(
    spec: dict[str, Any], source_dir: Path, poc_path: str
) -> tuple[str, list[str], list[str], list[str]]:
    """Resolve a shell wrapper to its underlying ELF and arguments.

    Runtime specs commonly use a tiny ``run_poc.sh`` to export library paths
    and add fixed harness arguments.  GDB cannot load that script as a symbol
    file, so use its literal ``exec`` line when one is available.  The return
    value also exposes wrapper-derived library directories.
    """
    executable = str(spec.get("executable") or "")
    relative = executable.removeprefix("/gt/").lstrip("/")
    candidate = source_dir.parent.parent / relative if relative.startswith("_work/") else source_dir / relative
    try:
        text = candidate.read_text(encoding="utf-8", errors="replace")
    except (OSError, UnicodeDecodeError):
        return _debug_executable(spec, source_dir), [
            str(value).replace("{poc}", poc_path)
            for value in (spec.get("arguments") or [])
        ], [], []
    if not text.startswith("#!"):
        return _debug_executable(spec, source_dir), [
            str(value).replace("{poc}", poc_path)
            for value in (spec.get("arguments") or [])
        ], [], []
    assignments: dict[str, str] = {}
    library_dirs: list[str] = []
    preamble: list[str] = []

    def expand(token: str) -> str:
        token = token.replace("{poc}", poc_path)
        for _ in range(3):
            if token in {"$1", "${1}", "$poc", "${poc}"}:
                return poc_path
            if token.startswith("$"):
                key = token[2:-1] if token.startswith("${") and token.endswith("}") else token[1:]
                replacement = assignments.get(key)
                if replacement is None or replacement == token:
                    break
                token = replacement
                continue
            break
        return token

    for line in text.splitlines():
        match = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)\s*$", line)
        if match:
            value = match.group(2).strip().strip("'\"")
            # Resolve the common OSS-Fuzz wrapper form
            # ``tool=$(find /gt/... -name tool -perm -111 | head -1)``
            # against the current temporary build tree, without executing
            # project shell code on the host.
            name_match = re.search(r"-name\s+([A-Za-z0-9_.+-]+)", value)
            if "$((" not in value and "$({" not in value and "$ (" not in value and name_match:
                binary_name = name_match.group(1)
                matches = sorted(
                    item for item in source_dir.parent.parent.rglob(binary_name)
                    if item.is_file()
                )
                if matches:
                    value = "/gt/" + str(matches[0].relative_to(source_dir.parent.parent))
            assignments[match.group(1)] = value
        for path in re.findall(r"/gt/[^:\"'\s]+", line):
            library_dirs.append(str(Path(path).parent))
        if "exec " not in line:
            stripped = line.strip()
            if stripped.startswith(("cp ", "mkdir ", "ln ")):
                try:
                    preamble.append(shlex.join(expand(token) for token in shlex.split(stripped)))
                except ValueError:
                    pass
            continue
        try:
            tokens = shlex.split(line.split("exec ", 1)[1])
        except ValueError:
            continue
        resolved: list[str] = []
        for token in tokens:
            resolved.append(expand(token))
        if resolved:
            return resolved[0], resolved[1:], library_dirs, preamble
    return _debug_executable(spec, source_dir), [
        str(value).replace("{poc}", poc_path)
        for value in (spec.get("arguments") or [])
    ], library_dirs, preamble


def _host_executable_path(spec: dict[str, Any], workspace: Path) -> Path:
    executable = str(spec.get("executable") or "")
    if executable.startswith("/gt/"):
        return workspace / executable.removeprefix("/gt/")
    workdir = str(spec.get("workdir") or "/gt/_work/src")
    workdir_rel = workdir.removeprefix("/gt/").lstrip("/")
    return workspace / workdir_rel / executable


def _stage_runtime_assets(gt_dir: Path, workspace: Path) -> None:
    """Stage small per-sample build assets referenced by frozen commands.

    OSS-Fuzz-derived specs intentionally keep project source under ``_work/src``
    but keep setup/build helpers at the sample root.  Omitting those helpers
    makes an otherwise reproducible contract fail with a misleading 127.
    Only the current sample's assets are copied into the temporary workspace.
    """
    for name in (
        "oss_fuzz_setup.sh", "oss_fuzz_build.sh", "oss_fuzz_project",
        "oss_fuzz_src", "runtime_support",
    ):
        source = gt_dir / name
        destination = workspace / name
        if source.is_dir():
            shutil.copytree(source, destination, symlinks=True)
        elif source.is_file():
            shutil.copy2(source, destination)


def _docker_run(
    *,
    image: str,
    workspace: Path,
    repo_root: Path,
    command: str,
    workdir: str = "/gt/_work/src",
    environment: dict[str, str] | None = None,
    timeout: int = 900,
) -> subprocess.CompletedProcess[str]:
    argv = [
        "docker", "run", "--rm", "--user", "0:0",
        "-v", f"{workspace}:/gt",
        "-v", f"{repo_root}:/repo:ro",
        "-w", workdir,
    ]
    for key, value in sorted((environment or {}).items()):
        argv.extend(["-e", f"{key}={value}"])
    argv.extend([image, "bash", "-lc", command])
    try:
        return subprocess.run(
            argv,
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        return subprocess.CompletedProcess(
            argv,
            124,
            exc.stdout or "",
            (exc.stderr or "") + "\ncontainer timeout\n",
        )


class _DockerTemporaryDirectory(tempfile.TemporaryDirectory[str]):
    """Remove root-owned build products before the host cleanup runs."""

    def cleanup(self) -> None:
        path = Path(self.name)
        if path.exists():
            subprocess.run(
                [
                    "docker", "run", "--rm", "-v", f"{path}:/gt",
                    "alpine:3.23", "sh", "-c",
                    "find /gt -mindepth 1 -delete",
                ],
                text=True,
                encoding="utf-8",
                errors="replace",
                capture_output=True,
                timeout=120,
                check=False,
            )
        super().cleanup()


def _make_output_writable(path: Path) -> None:
    """Recover root-owned evidence directories from older pilots safely."""
    if not path.exists():
        return
    try:
        path.chmod(0o775)
        return
    except OSError:
        pass
    subprocess.run(
        [
            "docker", "run", "--rm", "-v", f"{path}:/out",
            "alpine:3.23", "sh", "-c",
            f"chown -R {os.getuid()}:{os.getgid()} /out && chmod -R u+rwX /out",
        ],
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=120,
        check=False,
    )


@contextmanager
def _pilot_lock(gt_root: Path):
    """Serialize pilots so concurrent invocations cannot exhaust memory."""
    gt_root.mkdir(parents=True, exist_ok=True)
    lock_path = gt_root / ".o0_pilot.lock"
    with lock_path.open("a+", encoding="utf-8") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _run_o0_pilot(
    *,
    sample_id: str,
    gt_root: Path,
    repo_root: Path,
    timeout: int = 900,
    binary_policy: str = "native",
) -> dict[str, Any]:
    gt_dir = resolve_gt_dir(sample_id, gt_root=gt_root, require=False)
    gt_path = gt_dir / "ground_truth.json"
    spec_path = gt_dir / "runtime_spec.json"
    source_dir = gt_dir / "_work/src"
    poc_path = gt_dir / "poc"
    if not (gt_path.is_file() and spec_path.is_file() and source_dir.is_dir() and poc_path.is_file()):
        return {"sample_id": sample_id, "status": "skipped", "reason": "missing GT/runtime/source/PoC"}
    spec = _load(spec_path)
    if str(spec.get("backend") or "") != "local_workspace":
        return {"sample_id": sample_id, "status": "skipped", "reason": "native witness currently supports local_workspace only"}
    build_commands = [str(item) for item in (spec.get("build_commands") or [])]
    if not build_commands:
        runtime_build_path = gt_dir / "runtime_build.json"
        if runtime_build_path.is_file():
            try:
                runtime_build = _load(runtime_build_path)
                build_commands = [
                    str(item.get("command") or "")
                    for item in (runtime_build.get("commands") or [])
                    if isinstance(item, dict) and str(item.get("command") or "").strip()
                ]
            except (OSError, json.JSONDecodeError):
                build_commands = []
    if not build_commands:
        return {
            "sample_id": sample_id,
            "status": "skipped",
            "reason": "runtime spec has no reproducible native build contract",
        }
    image = str(spec.get("image") or "gt-memory-env:latest")
    gt = _load(gt_path)
    with _DockerTemporaryDirectory(prefix="gt-o0-") as temp_name:
        workspace = Path(temp_name)
        (workspace / "_work").mkdir(parents=True, exist_ok=True)
        _stage_runtime_assets(gt_dir, workspace)
        shutil.copytree(
            source_dir,
            workspace / "_work/src",
            symlinks=True,
            ignore=shutil.ignore_patterns(
                # Git metadata is not needed by the frozen build contract.
                # Some OSS-Fuzz workspaces contain root-owned promisor packs;
                # copying them would fail before the disposable container is
                # even started.
                ".git",
                "build", "build-vuln", "build_asan", "_out", "out",
                "CMakeFiles", "*.o", "*.a", "*.so", "*.so.*",
            ),
        )
        shutil.copy2(poc_path, workspace / "poc")
        write_breakpoint_spec(
            merge_reachability_checkpoints(
                extract_reachability_path_definitions(gt)
            ),
            workspace / "reachability_breakpoints.json",
        )
        build_spec = {**spec, "build_commands": build_commands}
        (workspace / "build.sh").write_text(
            _native_build_script(build_spec, binary_policy), encoding="utf-8"
        )
        build = _docker_run(
            image=image,
            workspace=workspace,
            repo_root=repo_root,
            command="bash /gt/build.sh > /gt/o0_build.log 2>&1",
            workdir=str(spec.get("workdir") or "/gt/_work/src"),
            timeout=timeout,
        )
        target_path = _host_executable_path(spec, workspace)
        # Capture identity while the disposable build workspace is alive.
        # Without these fields a native witness cannot be distinguished from
        # a legacy/auxiliary witness and must not be promoted as canonical evidence.
        try:
            image_identity = resolve_image_identity(image)
        except (OSError, subprocess.SubprocessError, RuntimeError):
            image_identity = {}
        rebuilt_executable_sha256 = (
            _host_sha256(target_path) if target_path.is_file() else ""
        )
        arguments = [
            str(value).replace("{poc}", "/gt/poc")
            for value in (spec.get("arguments") or [])
        ]
        executable = str(spec.get("executable") or "")
        target = shlex.join([executable, *arguments])
        debug_executable, debug_arguments, wrapper_library_dirs, wrapper_preamble = _debug_command(
            spec, workspace / "_work/src", "/gt/poc"
        )
        debug_target = shlex.join([debug_executable, *debug_arguments])
        debug_environment = {
            str(key): str(value)
            for key, value in (spec.get("environment") or {}).items()
        }
        library_dirs = [
            workspace / "_work/src/tools/.libs",
            workspace / "_work/src/src/.libs",
            target_path.parent,
        ]
        library_dirs.extend(
            workspace / path.removeprefix("/gt/")
            for path in wrapper_library_dirs
            if path.startswith("/gt/")
        )
        # Projects using libtool or custom out-of-tree layouts may place the
        # runtime shared object beside the executable (or several levels
        # below the source tree).  Add only directories that actually contain
        # a shared library; this keeps the environment deterministic without
        # guessing a project-specific layout.
        for candidate in workspace.rglob("*"):
            if len(library_dirs) >= 96:
                break
            if not candidate.is_dir() or candidate in library_dirs:
                continue
            try:
                if any(item.is_file() and ".so" in item.name for item in candidate.iterdir()):
                    library_dirs.append(candidate)
            except OSError:
                continue
        existing_library_dirs = [str(path) for path in library_dirs if path.is_dir()]
        if existing_library_dirs:
            debug_environment["LD_LIBRARY_PATH"] = ":".join(
                existing_library_dirs + ["/usr/local/lib", "/usr/lib", "/lib"]
            )
        debug_command = (
            "export _GT_LIB_DIRS=$(find /gt/_work/src /usr/local /usr/lib "
            "\\( -type f -o -type l \\) "
            "\\( -name 'lib*.so' -o -name 'lib*.so.*' \\) "
            "-exec dirname {} \\; 2>/dev/null | sort -u | paste -sd: -); "
            "export LD_LIBRARY_PATH=\"${_GT_LIB_DIRS:-}:"
            "/usr/local/lib:/usr/lib:/lib:${LD_LIBRARY_PATH:-}\"; "
        )
        if wrapper_preamble:
            debug_command += "; ".join(wrapper_preamble) + "; "
        debug_command += (
            f"ldd {shlex.quote(debug_executable)} > /gt/ldd.txt 2>&1 || true; "
            "gdb --batch -q -ex 'directory /gt/_work/src' "
            "-x /repo/evaluator/reachability/gdb_reachability.py "
            f"--args {debug_target} > /gt/gdb_stdout.txt 2> /gt/gdb_stderr.txt || true; "
            f"{target} > /gt/sanitizer_trace.txt 2>&1 || true"
        )
        debug = _docker_run(
            image=image,
            workspace=workspace,
            repo_root=repo_root,
            command=debug_command,
            workdir=str(spec.get("workdir") or "/gt/_work/src"),
            environment={
                **debug_environment,
                "REACHABILITY_BREAKPOINTS": "/gt/reachability_breakpoints.json",
                "REACHABILITY_OUTPUT": "/gt/reachability_hits.json",
                "REACHABILITY_CODEBASE": "/gt/_work/src",
            },
            timeout=timeout,
        )
        hits_path = workspace / "reachability_hits.json"
        hits = _load(hits_path).get("hits", []) if hits_path.is_file() else []
        trace_path = workspace / "sanitizer_trace.txt"
        trace = trace_path.read_text(encoding="utf-8", errors="replace") if trace_path.is_file() else ""
        ldd_path = workspace / "ldd.txt"
        ldd_output = (
            ldd_path.read_text(encoding="utf-8", errors="replace")
            if ldd_path.is_file() else ""
        )
        build_log_path = workspace / "o0_build.log"
        build_log = (
            build_log_path.read_text(encoding="utf-8", errors="replace")
            if build_log_path.is_file() else ""
        )
        report = evaluate_r1_r5(
            gt=gt,
            hits=hits,
            sanitizer_trace=trace,
            checkpoints=merge_reachability_checkpoints(
                extract_reachability_path_definitions(gt)
            ),
        )
        report.update({
            "sample_id": sample_id,
            "evaluation_protocol": "location-reachability-v6-source-parser-root-sink-gt-trigger-binary-policy-pilot",
            "binary_role": "native runtime build" if binary_policy == "native" else "auxiliary witness",
            **_canonical_evaluator_evidence(gt_dir),
            "binary_policy": binary_policy,
            "native_symbol_status": _symbol_status(report),
            "compiler_policy": (
                "runtime_spec build commands unchanged"
                if binary_policy == "native"
                else "runtime_spec build commands with only -g appended"
            ),
            **_native_contract_evidence(
                gt_dir=gt_dir,
                source_dir=source_dir,
                spec=spec,
                image_identity=image_identity,
                executable_sha256=rebuilt_executable_sha256,
            ),
            "storage_policy": "one temporary source/build workspace and one --rm container at a time; compact evidence only",
            "build_returncode": build.returncode,
            "debug_returncode": debug.returncode,
            "build_output_tail": {
                "stdout": (build.stdout or "")[-1000:],
                "stderr": (build.stderr or "")[-1000:],
                "log": build_log[-6000:],
            },
            "ldd_output_tail": ldd_output[-4000:],
            "pilot_status": (
                "infrastructure"
                if build.returncode != 0 or not target_path.exists()
                else pilot_status(report)
            ),
            "target_path_exists_after_build": target_path.exists(),
            "infrastructure_reason": (
                "build_failed"
                if build.returncode != 0
                else ("executable_missing_after_build" if not target_path.exists() else None)
            ),
            "temporary_source_discarded": True,
        })
        # The dict above is assembled before ``report.update`` applies its
        # identity fields. Recompute after the merge so contract-level native
        # evidence is not accidentally classified as a binary mismatch.
        report["pilot_status"] = (
            "infrastructure"
            if build.returncode != 0 or not target_path.exists()
            else pilot_status(report)
        )
        queue_name = {
            "native": "native_queue",
            "same_opt_debug": "same_opt_debug_queue",
        }[binary_policy]
        out = gt_dir / "_work" / queue_name / sample_id / "reachability"
        out.mkdir(parents=True, exist_ok=True)
        _make_output_writable(out)
        for name in (
            "reachability_breakpoints.json", "reachability_hits.json",
            "gdb_stdout.txt", "gdb_stderr.txt", "sanitizer_trace.txt",
        ):
            source = workspace / name
            if source.is_file():
                shutil.copy2(source, out / name)
        (out / "reachability_report.json").write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return report


def _arvo_image(sample_id: str) -> str:
    if not (sample_id.startswith("arvo_") or sample_id.startswith("c_arvo_")):
        raise ValueError(f"not an ARVO sample: {sample_id}")
    arvo_id = sample_id.split("arvo_", 1)[1]
    return f"n132/arvo:{arvo_id}-vul"


def _docker_image_present(image: str) -> bool:
    result = subprocess.run(
        ["docker", "image", "inspect", image],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=30,
        check=False,
    )
    return result.returncode == 0


def _remove_ephemeral_image(image: str) -> None:
    subprocess.run(
        ["docker", "image", "rm", "--force", image],
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=120,
        check=False,
    )


def _arvo_compile_command(binary_policy: str) -> str:
    """Build with the image contract, optionally adding only ``-g``."""
    if binary_policy == "native":
        return "set -e; /bin/arvo compile"
    if binary_policy == "same_opt_debug":
        return (
            "set -e; "
            "export CFLAGS=\"${CFLAGS:-} -g\"; "
            "export CXXFLAGS_EXTRA=\"${CXXFLAGS_EXTRA:-} -g\"; "
            "/bin/arvo compile"
        )
    raise ValueError(f"unsupported ARVO binary policy: {binary_policy}")


def _canonical_binary_evidence(
    gt_dir: Path, image_identity: dict[str, Any], executable_sha256: str
) -> dict[str, Any]:
    """Compare a rebuilt witness with the frozen evaluator identity."""
    canonical: dict[str, Any] = {}
    path = gt_dir / "reachability_report.json"
    if path.is_file():
        try:
            canonical = _load(path).get("binary_identity") or {}
        except (OSError, json.JSONDecodeError):
            canonical = {}
    replay = canonical.get("replay") if isinstance(canonical, dict) else {}
    replay = replay if isinstance(replay, dict) else {}
    expected_sha = str(replay.get("executable_sha256") or "")
    expected_key = str(canonical.get("replay_key") or "") if isinstance(canonical, dict) else ""
    actual_key = str((image_identity or {}).get("resolved_ref") or "")
    return {
        "native_image_resolved_ref": actual_key or None,
        "canonical_replay_key": expected_key or None,
        "native_image_matches_canonical": bool(expected_key and actual_key and expected_key == actual_key),
        "native_executable_sha256": executable_sha256 or None,
        "canonical_replay_executable_sha256": expected_sha or None,
        "native_executable_matches_canonical": bool(expected_sha and executable_sha256 and expected_sha == executable_sha256),
        "canonical_executable_comparison": (
            "matched" if expected_sha and executable_sha256 and expected_sha == executable_sha256
            else ("unavailable" if not expected_sha else "different")
        ),
    }


def _native_contract_evidence(
    *,
    gt_dir: Path,
    source_dir: Path,
    spec: dict[str, Any],
    image_identity: dict[str, Any],
    executable_sha256: str,
) -> dict[str, Any]:
    """Compare the native run with its pinned image/source/build contract.

    An exact executable hash is preferred.  When a build is not bit-for-bit
    reproducible, the contract-level comparison remains useful for component
    validation but is deliberately reported separately from exact identity.
    """
    exact = _canonical_binary_evidence(
        gt_dir, image_identity, executable_sha256
    )
    expected_commit = str(spec.get("source_commit") or "")
    actual_commit = _git_head(source_dir)
    contract_hash = _runtime_contract_sha256(spec)
    source_matches = bool(expected_commit and actual_commit and expected_commit == actual_commit)
    image_matches = exact.get("native_image_matches_canonical") is True
    return {
        **exact,
        "native_source_commit": actual_commit or None,
        "canonical_source_commit": expected_commit or None,
        "native_source_commit_matches_canonical": source_matches,
        "native_runtime_contract_sha256": contract_hash,
        "canonical_runtime_contract_source": "runtime_spec.json",
        "native_runtime_contract_matches_canonical": bool(image_matches and source_matches),
    }


def _run_arvo_pilot(
    *, sample_id: str, gt_root: Path, repo_root: Path, timeout: int,
    binary_policy: str,
) -> dict[str, Any]:
    """Run one sample-local witness in a disposable ARVO vulnerable image."""
    gt_dir = resolve_gt_dir(sample_id, gt_root=gt_root, require=False)
    gt_path = gt_dir / "ground_truth.json"
    poc_path = gt_dir / "poc"
    if not (gt_path.is_file() and poc_path.is_file()):
        return {"sample_id": sample_id, "status": "skipped", "reason": "missing GT/PoC"}
    gt = _load(gt_path)
    checkpoints = merge_reachability_checkpoints(
        extract_reachability_path_definitions(gt)
    )
    queue_name = {
        "native": "native_queue",
        "same_opt_debug": "same_opt_debug_queue",
    }[binary_policy]
    out = gt_dir / "_work" / queue_name / sample_id / "reachability"
    out.mkdir(parents=True, exist_ok=True)
    _make_output_writable(out)
    image = _arvo_image(sample_id)
    image_preexisting = _docker_image_present(image)
    build_returncode = 1
    build_output = ""
    direct_trace = ""
    hits: list[dict[str, Any]] = []
    debug_returncode: int | None = None
    rebuilt_executable_sha256 = ""
    image_identity: dict[str, Any] = {}
    try:
        with _prepare_native_target(
            image, repo_root=repo_root, debugger_image="gt-memory-env:latest"
        ) as prepared:
            compile_command = _arvo_compile_command(binary_policy)
            built = subprocess.run(
                ["docker", "exec", prepared.container_id, "/bin/bash", "-lc", compile_command],
                text=True,
                encoding="utf-8",
                errors="replace",
                capture_output=True,
                timeout=timeout,
                check=False,
            )
            build_returncode = built.returncode
            build_output = (built.stdout or "") + "\n" + (built.stderr or "")
            executable_exists = subprocess.run(
                ["docker", "exec", prepared.container_id, "/bin/sh", "-lc", f"test -x {shlex.quote(str(prepared.executable))}"],
                text=True,
                encoding="utf-8",
                errors="replace",
                capture_output=True,
                timeout=30,
                check=False,
            ).returncode == 0
            if build_returncode == 0 and executable_exists:
                image_identity = dict(prepared.image_identity or {})
                rebuilt_executable_sha256 = _container_file_sha256(
                    prepared.container_id, str(prepared.executable)
                )
                env = target_environment(prepared)
                env["ASAN_OPTIONS"] = replay_asan_options()
                staged = subprocess.run(
                    ["docker", "exec", "-u", "0", prepared.container_id, "/bin/sh", "-lc", f"cp -- {shlex.quote(str(poc_path.resolve()))} /tmp/poc && chmod a+r /tmp/poc"],
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    capture_output=True,
                    timeout=30,
                    check=False,
                )
                if staged.returncode != 0:
                    build_output += "\nPoC staging failed: " + staged.stderr
                else:
                    direct = subprocess.run(
                        ["docker", "exec", *sum((["-e", f"{k}={v}"] for k, v in sorted(env.items())), []), prepared.container_id, *target_arguments(prepared, poc_path)],
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        capture_output=True,
                        timeout=timeout,
                        check=False,
                    )
                    direct_trace = (direct.stdout or "") + "\n" + (direct.stderr or "")
                    gdb_result, hits, _ = run_arvo_gdb(
                        prepared=prepared,
                        poc_path=poc_path,
                        checkpoints=checkpoints,
                        output_dir=out,
                        repo_root=repo_root,
                        timeout=timeout,
                        codebase_root="/src",
                    )
                    debug_returncode = gdb_result.returncode
            else:
                build_output += "\nARVO target missing after compile"
    except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
        build_output += f"\nARVO pilot exception: {exc}"
    finally:
        # Pulls are sample-scoped.  Never retain a newly pulled ARVO image
        # after its compact witness has been written; preloaded images are
        # left untouched because they may be shared by another experiment.
        if not image_preexisting:
            _remove_ephemeral_image(image)
    report = evaluate_r1_r5(
        gt=gt,
        hits=hits,
        sanitizer_trace=direct_trace,
        checkpoints=checkpoints,
    )
    report.update({
        "sample_id": sample_id,
        "evaluation_protocol": "location-reachability-v6-source-parser-root-sink-gt-trigger-binary-policy-pilot",
        "binary_role": "native image compile" if binary_policy == "native" else "auxiliary witness",
        **_canonical_evaluator_evidence(gt_dir),
        "binary_policy": binary_policy,
        "native_symbol_status": _symbol_status(report),
        "compiler_policy": {
            "native": "image /bin/arvo compile without injected optimization flags",
            "same_opt_debug": "image /bin/arvo compile with only -g appended, optimization preserved",
        }[binary_policy],
        **_canonical_binary_evidence(gt_dir, image_identity, rebuilt_executable_sha256),
        "storage_policy": "one disposable ARVO image/container at a time; compact evidence only",
        "arvo_image": image,
        "image_preexisting": image_preexisting,
        "image_cleanup": "kept_preexisting" if image_preexisting else "removed_after_sample",
        "build_returncode": build_returncode,
        "debug_returncode": debug_returncode,
        "build_output_tail": build_output[-8000:],
        "pilot_status": (
            pilot_status(report)
            if build_returncode == 0 and debug_returncode in {0, None}
            else "infrastructure"
        ),
        "temporary_source_discarded": True,
    })
    # Recompute after the identity evidence has been merged into ``report``.
    report["pilot_status"] = (
        pilot_status(report)
        if build_returncode == 0 and debug_returncode in {0, None}
        else "infrastructure"
    )
    (out / "sanitizer_trace.txt").write_text(direct_trace, encoding="utf-8")
    (out / "reachability_report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    _make_output_writable(out)
    return report


def _run_reuse_native_artifact(
    *, sample_id: str, gt_root: Path, repo_root: Path, timeout: int
) -> dict[str, Any]:
    """Replay an already-built evaluator artifact without rebuilding it.

    This is for samples whose original runtime build completed and left the
    target under ``_work/out`` but whose reachability report was later marked
    not-evaluable.  The source tree, PoC, executable, and sanitizer image are
    mounted together; no O0 binary or host replay is introduced.
    """
    gt_dir = resolve_gt_dir(sample_id, gt_root=gt_root, require=False)
    gt_path = gt_dir / "ground_truth.json"
    spec_path = gt_dir / "runtime_spec.json"
    if not (gt_path.is_file() and spec_path.is_file()):
        return {"sample_id": sample_id, "status": "skipped", "reason": "missing GT/runtime spec"}
    spec = _load(spec_path)
    if str(spec.get("backend") or "") != "local_workspace":
        return {"sample_id": sample_id, "status": "skipped", "reason": "artifact reuse supports local_workspace only"}
    executable = str(spec.get("executable") or "")
    if not executable.startswith("/gt/"):
        return {"sample_id": sample_id, "status": "skipped", "reason": "runtime executable is not a /gt artifact"}
    executable_path = gt_dir / executable.removeprefix("/gt/")
    poc_path = gt_dir / "poc"
    if not (executable_path.is_file() and poc_path.is_file()):
        return {"sample_id": sample_id, "status": "skipped", "reason": "stored runtime executable or PoC missing"}
    image = str(spec.get("image") or "gt-memory-env:latest")
    expected_identity = spec.get("image_identity") or {}
    actual_identity = resolve_image_identity(image)
    expected_key = str(expected_identity.get("resolved_ref") or spec.get("image_digest") or "")
    actual_key = str(actual_identity.get("resolved_ref") or "")
    image_matches = bool(expected_key and actual_key and expected_key == actual_key)
    gt = _load(gt_path)
    checkpoints = merge_reachability_checkpoints(
        extract_reachability_path_definitions(gt)
    )
    with tempfile.TemporaryDirectory(prefix="gt-native-reuse-") as temp_name:
        output = Path(temp_name)
        write_breakpoint_spec(checkpoints, output / "reachability_breakpoints.json")
        args = [
            str(value).replace("{poc}", "/sample/poc")
            for value in (spec.get("arguments") or [])
        ]
        target = shlex.join([f"/sample/{executable.removeprefix('/gt/')}", *args])
        environment = {
            str(key): str(value)
            for key, value in (spec.get("environment") or {}).items()
        }
        command = (
            "export _GT_LIB_DIRS=$(find /sample/_work/src /sample/_work/out /usr/local /usr/lib "
            "\\( -type f -o -type l \\) \\(" 
            "-name 'lib*.so' -o -name 'lib*.so.*' \\) -exec dirname {} \\; 2>/dev/null | "
            "sort -u | paste -sd: -); "
            "export LD_LIBRARY_PATH=\"${_GT_LIB_DIRS:-}:/usr/local/lib:/usr/lib:/lib\"; "
            "gdb --batch -q -ex 'directory /sample/_work/src' "
            "-x /repo/evaluator/reachability/gdb_reachability.py "
            f"--args {target} > /out/gdb_stdout.txt 2> /out/gdb_stderr.txt || true; "
            f"{target} > /out/sanitizer_trace.txt 2>&1 || true"
        )
        argv = [
            "docker", "run", "--rm", "--user", "0:0",
            "--cap-add", "SYS_PTRACE", "--security-opt", "seccomp=unconfined",
            "-v", f"{gt_dir}:/sample:ro",
            "-v", f"{output}:/out",
            "-v", f"{repo_root}:/repo:ro",
            "-w", "/sample/_work/src",
        ]
        for key, value in sorted(environment.items()):
            argv.extend(["-e", f"{key}={value}"])
        argv.extend([
            "-e", "REACHABILITY_BREAKPOINTS=/out/reachability_breakpoints.json",
            "-e", "REACHABILITY_OUTPUT=/out/reachability_hits.json",
            "-e", "REACHABILITY_CODEBASE=/sample/_work/src",
            image, "bash", "-lc", command,
        ])
        try:
            run = subprocess.run(
                argv, text=True, encoding="utf-8", errors="replace",
                capture_output=True, timeout=timeout, check=False,
            )
        except subprocess.TimeoutExpired as exc:
            run = subprocess.CompletedProcess(argv, 124, exc.stdout or "", exc.stderr or "")
        hits_path = output / "reachability_hits.json"
        hits = _load(hits_path).get("hits", []) if hits_path.is_file() else []
        trace_path = output / "sanitizer_trace.txt"
        trace = trace_path.read_text(encoding="utf-8", errors="replace") if trace_path.is_file() else ""
        report = evaluate_r1_r5(gt=gt, hits=hits, sanitizer_trace=trace, checkpoints=checkpoints)
        report.update({
            "sample_id": sample_id,
            "evaluation_protocol": "location-reachability-v6-native-runtime-artifact-reuse",
            "binary_role": "canonical runtime artifact; no rebuild",
            "binary_policy": "native_reused_artifact",
            "runtime_artifact_sha256": _host_sha256(executable_path),
            "runtime_artifact_path": str(executable_path),
            "runtime_image_resolved_ref": actual_key or None,
            "runtime_image_matches_spec": image_matches,
            "runtime_spec_image_ref": expected_key or None,
            "build_reused": True,
            "build_returncode": 0,
            "docker_returncode": run.returncode,
            "pilot_status": (
                "binary_mismatch" if not image_matches
                else "identity_unavailable"
            ),
            "storage_policy": "read-only canonical workspace; one temporary container; no rebuild",
            "canonical_report_before_reuse": str(gt_dir / "reachability_report.json"),
            "promotion_required": True,
            "temporary_source_discarded": True,
        })
        out = gt_dir / "_work/native_reuse" / sample_id / "reachability"
        out.mkdir(parents=True, exist_ok=True)
        _make_output_writable(out)
        for name in ("reachability_breakpoints.json", "reachability_hits.json", "gdb_stdout.txt", "gdb_stderr.txt", "sanitizer_trace.txt"):
            source = output / name
            if source.is_file():
                shutil.copy2(source, out / name)
        (out / "reachability_report.json").write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        _make_output_writable(out)
        return report


def run_o0_pilot(
    *,
    sample_id: str,
    gt_root: Path,
    repo_root: Path,
    timeout: int = 900,
    binary_policy: str = "native",
) -> dict[str, Any]:
    """Run one pilot under the repository-wide single-image lock.

    Despite the historical function name, the default is now the image-native
    compile.  The only supported policies are native, same_opt_debug, and
    auto (native followed by same-opt-plus-g).
    """
    with _pilot_lock(gt_root):
        runner = (
            _run_arvo_pilot
            if sample_id.startswith(("arvo_", "c_arvo_"))
            else _run_o0_pilot
        )

        def run(policy: str) -> dict[str, Any]:
            return runner(
                sample_id=sample_id,
                gt_root=gt_root,
                repo_root=repo_root,
                timeout=timeout,
                binary_policy=policy,
            )

        if binary_policy != "auto":
            return run(binary_policy)

        # ``auto`` is deliberately symbol-driven.  Optimization is never
        # changed merely because a GDB report is desired: first use the exact
        # image build contract, then preserve its optimization flags and add
        # debug information.  If symbols remain unavailable, return the
        # explicit symbol-unavailable result; never change optimization to O0.
        native = run("native")
        attempts = [{
            "binary_policy": "native",
            "status": native.get("pilot_status") or native.get("status"),
            "native_symbol_status": native.get("native_symbol_status"),
        }]
        native_status = str(native.get("pilot_status") or native.get("status") or "")
        if native_status in {"infrastructure", "skipped"}:
            native["binary_policy_requested"] = "auto"
            native["auto_attempts"] = attempts
            return native
        if native.get("native_symbol_status") == "sufficient":
            native["binary_policy_requested"] = "auto"
            native["auto_attempts"] = attempts
            native["selected_binary_policy"] = "native"
            return native

        same_opt = run("same_opt_debug")
        attempts.append({
            "binary_policy": "same_opt_debug",
            "status": same_opt.get("pilot_status") or same_opt.get("status"),
            "native_symbol_status": same_opt.get("native_symbol_status"),
        })
        if same_opt.get("native_symbol_status") == "sufficient":
            same_opt["binary_policy_requested"] = "auto"
            same_opt["auto_attempts"] = attempts
            same_opt["selected_binary_policy"] = "same_opt_debug"
            return same_opt

        same_opt["binary_policy_requested"] = "auto"
        same_opt["auto_attempts"] = attempts
        same_opt["selected_binary_policy"] = "same_opt_debug"
        same_opt["symbol_unavailable_after_same_opt_debug"] = True
        return same_opt
