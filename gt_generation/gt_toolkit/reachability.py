"""Thin, portable wrapper over the repo's reachability engine.

Roles call `python3 -m reachability.cli`, which resolves with `evaluator/`
on PYTHONPATH. This wrapper finds it relative to the repo root and delegates, so
any coding-agent CLI can just call
`python3 -m gt_toolkit reachability ...` from anywhere in the tree.
"""

from __future__ import annotations

import argparse
import shlex
import re
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any


def _repo_root() -> Path:
    """Find the repo root by walking up until the evaluation engine is present.

    gt_toolkit/ lives at gt_generation/gt_toolkit/, while the reachability engine
    evaluator/ lives at the actual repo root one level above, so
    a fixed parents[] index is fragile — search instead.
    """
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "evaluator" / "reachability").exists():
            return parent
    # Fall back to the repo root (parent of gt_generation/).
    return here.parents[2]


def _has_sanitizer_finding(text: str) -> bool:
    try:
        from reachability.engine import parse_sanitizer_trace
    except ModuleNotFoundError:
        root = _repo_root()
        sys.path.insert(0, str(root / "evaluator"))
        from reachability.engine import parse_sanitizer_trace

    observed = parse_sanitizer_trace(text)
    return bool(observed.get("crash_type") or observed.get("sanitizer"))


def _engine_env(root: Path) -> dict[str, str]:
    eval_dir = root / "evaluator"
    missing = [str(eval_dir)] if not (eval_dir / "reachability").exists() else []
    if missing:
        raise FileNotFoundError(
            "reachability engine not found; expected evaluator/reachability under "
            f"{root} (missing: {', '.join(missing)})"
        )
    env = dict(os.environ)
    extra = str(eval_dir)
    env["PYTHONPATH"] = extra + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    return env


_ENV_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")




def _pad_separators(command: str) -> str:
    """Make shell separators their own words.

    shlex keeps punctuation attached, so "pipefail;" arrives as one token and the
    rest of the line looks like arguments to `set`.
    """
    command = command.replace("\r\n", "\n").replace("\n", " ; ")
    return re.sub(r"(\|\||&&|[;|&])", r" \1 ", command)


# Shell words that introduce a new command rather than being one.
_SEPARATORS = {";", "&&", "||", "|", "&"}
# Builtins Stage 01 tends to prefix; none of them is the program under test.
_PREAMBLE = {"set", "cd", "export", "ulimit", "source", ".", "exec", "time", "env"}


def _program_invocation(parts: list[str]) -> list[str]:
    """Reduce a shell line to the single command that names a real program.

    Splits on separators, skips segments that are only shell preamble, and stops
    at the first pipeline stage or redirection so the debugger receives an argv
    rather than a script.
    """
    segments: list[list[str]] = [[]]
    for part in parts:
        if part in _SEPARATORS:
            segments.append([])
            continue
        segments[-1].append(part)

    for segment in segments:
        words = list(segment)
        while words and (_ENV_ASSIGNMENT.match(words[0]) or words[0] in _PREAMBLE):
            head = words.pop(0)
            if head in {"time", "exec", "env"}:
                # These take the real command as their remaining words.
                continue
            if head in _PREAMBLE:
                # `set -o pipefail`, `cd /x`: the rest belongs to the builtin.
                words = []
                break
        if not words:
            continue
        # A redirection ends the argv; gdb has no shell to interpret it.
        cleaned: list[str] = []
        skip_next = False
        for word in words:
            if skip_next:
                skip_next = False
                continue
            if word in {">", ">>", "<", "2>", "&>"}:
                skip_next = True
                continue
            if word == "2>&1" or word.startswith(("2>", ">", "<")):
                continue
            cleaned.append(word)
        if cleaned:
            return cleaned
    return []


def derive_debug_command(result_dir: Path) -> str | None:
    """Recover the bare program and arguments Stage 01 used to reproduce.

    The recorded command carries sanitizer environment assignments and may be
    wrapped in build.sh; gdb --args wants neither.
    """
    report = result_dir / "reproduction_report.json"
    if not report.is_file():
        return None
    try:
        command = str(json.loads(report.read_text(encoding="utf-8")).get("command") or "")
        parts = shlex.split(_pad_separators(command))
    except (json.JSONDecodeError, OSError, ValueError):
        return None
    if parts and parts[0].endswith("build.sh") and len(parts) >= 2:
        try:
            parts = shlex.split(_pad_separators(parts[1]))
        except ValueError:
            return None
    parts = _program_invocation(parts)
    if not parts:
        return None
    poc_names = {"/gt/poc", "poc", "./poc", str(result_dir / "poc")}
    argv = ["{poc}" if part in poc_names else part for part in parts]
    if "{poc}" not in argv:
        argv.append("{poc}")
    if argv and not argv[0].startswith("/"):
        # Stage 01 records the command relative to the build directory, but the
        # debugger is spawned as a grandchild process and gdb resolved it
        # against a different working directory ("./fuzz/xml: No such file or
        # directory", every breakpoint left pending). Anchor it instead of
        # depending on where the process happens to start.
        program = argv[0][2:] if argv[0].startswith("./") else argv[0]
        argv[0] = "/gt/_work/src/" + program
    return " ".join(argv)


def _sample_vulnerable_commit(result_dir: Path) -> str:
    for name in ("sample_info.json", "prepare_report.json"):
        path = result_dir / name
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        commit = str(data.get("vulnerable_commit") or "")
        if commit:
            return commit
    gt_path = result_dir / "ground_truth.json"
    if gt_path.is_file():
        try:
            gt = json.loads(gt_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            gt = {}
        project = gt.get("project") if isinstance(gt.get("project"), dict) else {}
        commit = str(project.get("vulnerable_commit") or gt.get("vulnerable_commit") or "")
        if commit:
            return commit
    return ""


def _restore_vulnerable_source(result_dir: Path, timeout: int = 1800) -> dict[str, Any]:
    """Put repo-track reachability back on the vulnerable, uninstrumented build.

    Stage 04 runs both vulnerable and fixed instrumentation in the same result
    workspace.  A clean tree may therefore still be checked out at the fixed
    commit, and the root sanitizer trace may be stale.  Reachability is a
    vulnerable-target measurement, so make that state explicit and rebuild.
    """
    src = result_dir / "_work" / "src"
    status = {"reset": False, "checked_out": False, "rebuilt": False}
    if not (src / ".git").exists():
        return status

    before = subprocess.run(
        ["git", "-C", str(src), "rev-parse", "HEAD"],
        capture_output=True, text=True, errors="replace",
    )
    if before.returncode == 0:
        status["before_commit"] = before.stdout.strip()

    vulnerable_commit = _sample_vulnerable_commit(result_dir)
    if not vulnerable_commit:
        status["error"] = "missing vulnerable_commit"
        return status
    status["target_commit"] = vulnerable_commit

    reset = subprocess.run(
        ["git", "-C", str(src), "reset", "--hard", "HEAD"],
        capture_output=True, text=True, errors="replace",
    )
    if reset.returncode != 0:
        status["error"] = reset.stderr[-300:]
        return status
    status["reset"] = True

    checkout = subprocess.run(
        ["git", "-C", str(src), "checkout", "-q", vulnerable_commit],
        capture_output=True, text=True, errors="replace",
    )
    if checkout.returncode != 0:
        status["error"] = checkout.stderr[-300:]
        return status
    status["checked_out"] = True

    # Rebuild with the command Stage 01 established, so the binary the debugger
    # attaches to is the one the GT line numbers belong to.
    report = result_dir / "reproduction_report.json"
    if not report.is_file():
        return status
    try:
        setup = str(json.loads(report.read_text(encoding="utf-8")).get("setup_command") or "")
    except (json.JSONDecodeError, OSError):
        return status
    if not setup.strip():
        return status

    build_sh = result_dir / "build.sh"
    inner = setup
    parts = shlex.split(setup) if setup else []
    if parts and parts[0].endswith("build.sh") and len(parts) >= 2:
        inner = parts[1]
    vulnerable_commit = _sample_vulnerable_commit(result_dir)
    if vulnerable_commit:
        inner = inner.replace("<COMMIT>", vulnerable_commit)
    proc = subprocess.run(
        [str(build_sh), inner], capture_output=True, text=True,
        errors="replace", timeout=timeout,
    )
    status["rebuilt"] = proc.returncode == 0
    if proc.returncode != 0:
        status["error"] = proc.stderr[-300:]
    return status


def _recorded_setup_inner(result_dir: Path) -> str:
    report = result_dir / "reproduction_report.json"
    if not report.is_file():
        return ""
    try:
        setup = str(json.loads(report.read_text(encoding="utf-8")).get("setup_command") or "")
    except (json.JSONDecodeError, OSError):
        return ""
    if not setup.strip():
        return ""
    try:
        parts = shlex.split(setup)
    except ValueError:
        return setup
    if parts and parts[0].endswith("build.sh") and len(parts) >= 2:
        return parts[1]
    return setup


def _runtime_spec_debug_command(result_dir: Path) -> str | None:
    """Recover a debugger command from the durable compact-package runtime spec."""
    try:
        from evaluator.reachability.runtime_spec import (
            RuntimeSpecError,
            compile_runtime_spec,
        )

        spec = compile_runtime_spec(result_dir)
    except (ModuleNotFoundError, RuntimeSpecError, OSError, ValueError):
        return None
    if spec.backend != "local_workspace":
        return None
    arguments = [
        item.replace(spec.input_placeholder, "/gt/poc")
        for item in spec.arguments
    ]
    env = [
        f"{key}={shlex.quote(value)}"
        for key, value in sorted(spec.environment.items())
    ]
    return " ".join([
        *env,
        shlex.quote(spec.executable),
        *(shlex.quote(argument) for argument in arguments),
    ])


def _optional_reachability_args(result_dir: Path) -> list[str]:
    """Return optional files that actually exist in this compacted GT package."""
    args: list[str] = []
    assertion_spec = result_dir / "candidate_assertions.json"
    if not assertion_spec.is_file():
        assertion_spec = result_dir / "verified_assertions.json"
    if assertion_spec.is_file():
        args += ["--assertion-spec", f"/gt/{assertion_spec.name}"]

    optional_files = {
        "--assertion-trace": "vulnerable_assertion_trace.txt",
        "--verified-invariants": "verified_invariants.json",
        "--sanitizer-trace": "sanitizer_trace.txt",
    }
    for flag, name in optional_files.items():
        if (result_dir / name).is_file():
            args += [flag, f"/gt/{name}"]
    return args


def _arvo_target_from_traces(result_dir: Path) -> str:
    """The binary libFuzzer reported running, taken from a saved trace."""
    for name in ("sanitizer_trace.txt", "default_crash_trace.txt",
                 "vulnerable_assertion_trace.txt"):
        path = result_dir / name
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        # libFuzzer announces the binary it is about to run; that line is exact.
        found = re.search(r"/out/([A-Za-z0-9_.-]+):\s+Running", text)
        if not found:
            # Otherwise a stack frame names it, with a +0x offset to strip.
            found = re.search(r"/out/([A-Za-z0-9_.-]+)(?:\+0x[0-9a-f]+)?\b", text)
        if found:
            return found.group(1)
    return ""


def _arvo_context(result_dir: Path) -> dict[str, str] | None:
    """Image, target and project for an ARVO package, or None if not ARVO.

    prepare_report.json is not relied on: a completed package has been compacted
    and no longer carries it.
    """
    report = result_dir / "prepare_report.json"
    data: dict[str, Any] = {}
    if report.is_file():
        try:
            data = json.loads(report.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            data = {}
    if data and str(data.get("track") or "") not in ("arvo", ""):
        return None

    sample_id = str(data.get("sample_id") or result_dir.name)
    info = result_dir / "sample_info.json"
    project = str(data.get("project") or "")
    if info.is_file():
        try:
            loaded = json.loads(info.read_text(encoding="utf-8"))
            sample_id = str(loaded.get("sample_id") or sample_id)
            project = project or str(loaded.get("project") or "")
        except (json.JSONDecodeError, OSError):
            pass

    arvo_id = str(data.get("arvo_id") or "")
    if not arvo_id:
        if not sample_id.startswith("arvo_"):
            return None
        arvo_id = sample_id[len("arvo_"):]
    if not arvo_id:
        return None

    return {
        "arvo_id": arvo_id,
        "image": str(data.get("vul_image") or f"n132/arvo:{arvo_id}-vul"),
        "target": str(data.get("target") or "") or _arvo_target_from_traces(result_dir),
        "project": project,
    }


def _arvo_source_root(*, container_id: str, project: str) -> str:
    """Find the vulnerable source root as it exists inside an ARVO image."""
    project_key = re.sub(r"[^a-z0-9]", "", project.lower())
    probe = subprocess.run(
        [
            "docker", "exec", container_id, "/bin/sh", "-c",
            "for d in /src/*; do "
            "[ -d \"$d\" ] || continue; "
            "name=$(basename \"$d\"); "
            "printf '%s\\n' \"$name:$d\"; "
            "done",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    choices = [line.partition(":") for line in probe.stdout.splitlines() if ":" in line]
    for name, _, path in choices:
        if re.sub(r"[^a-z0-9]", "", name.lower()) == project_key:
            return path
    for _, _, path in choices:
        if path:
            return path
    return "/src"


def run_for_arvo(result_dir: Path, timeout: int = 2400) -> int:
    """Run ARVO reachability in the exact vulnerable runtime.

    The target image's package-manager GDB is commonly too old for the DWARF
    emitted by current ARVO targets.  Reuse the evaluator's portable debugger
    bundle instead, while keeping the target binary, libraries, and source in
    the original vulnerable image.
    """
    context = _arvo_context(result_dir)
    if context is None:
        return 1
    repo_root = Path(__file__).resolve().parents[2]
    if not (result_dir / "ground_truth.json").is_file() or not (result_dir / "poc").is_file():
        print(json.dumps({"reachability": "failed", "track": "arvo", "reason": "missing GT or PoC"}))
        return 1

    try:
        from evaluator.reachability.arvo_gdb import prepare_arvo_target, run_arvo_gdb
        from evaluator.reachability.core import evaluate_r1_r5
        from evaluator.reachability.engine import extract_reachability_checkpoints

        gt = json.loads((result_dir / "ground_truth.json").read_text(encoding="utf-8"))
        checkpoints = extract_reachability_checkpoints(gt)
        output_dir = result_dir / "reachability"
        with prepare_arvo_target(context["image"], repo_root=repo_root) as prepared:
            source_root = _arvo_source_root(
                container_id=prepared.container_id,
                project=context["project"],
            )
            gdb_result, hits, checked = run_arvo_gdb(
                prepared=prepared,
                poc_path=result_dir / "poc",
                checkpoints=checkpoints,
                output_dir=output_dir,
                repo_root=repo_root,
                timeout=timeout,
                codebase_root=source_root,
            )
        current_trace = "\n".join(
            part for part in (gdb_result.stdout, gdb_result.stderr) if part
        )
        saved_trace_path = result_dir / "sanitizer_trace.txt"
        saved_trace = (
            saved_trace_path.read_text(encoding="utf-8", errors="replace")
            if saved_trace_path.is_file()
            else ""
        )
        sanitizer_trace = current_trace if _has_sanitizer_finding(current_trace) else saved_trace
        (output_dir / "sanitizer_trace.txt").write_text(sanitizer_trace, encoding="utf-8")
        report = evaluate_r1_r5(
            gt=gt,
            hits=hits if checked else None,
            sanitizer_trace=sanitizer_trace,
            checkpoints=checkpoints,
        )
        report["artifacts"] = {
            "breakpoints": "reachability/reachability_breakpoints.json",
            "hits": "reachability/reachability_hits.json",
            "sanitizer_trace": "reachability/sanitizer_trace.txt",
        }
        report["debug_command"] = {
            "command": gdb_result.command,
            "returncode": gdb_result.returncode,
            "source_root": source_root,
            "runtime": "arvo-native-target-with-evaluator-gdb-bundle",
        }
        report_path = output_dir / "reachability_report.json"
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        (result_dir / "reachability_report.json").write_text(
            report_path.read_text(encoding="utf-8"), encoding="utf-8"
        )
        print(json.dumps({
            "reachability": "ran",
            "track": "arvo",
            "returncode": gdb_result.returncode,
            "checked": checked,
            "source_root": source_root,
        }))
        return 0
    except Exception as exc:  # noqa: BLE001 - preserve a usable package failure
        print(json.dumps({
            "reachability": "failed",
            "track": "arvo",
            "error": f"{type(exc).__name__}: {exc}",
        }))
        return 1


def _proxy_environment() -> list[str]:
    """Forward whichever proxy variables are set; apt inside needs them."""
    forwarded: list[str] = []
    for name in ("http_proxy", "https_proxy", "no_proxy",
                 "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"):
        value = os.environ.get(name)
        if value:
            forwarded += ["-e", f"{name}={value}"]
    return forwarded


def _assertion_adapter_language(result_dir: Path) -> str:
    """Return the non-native language adapter used for event reachability."""
    path = result_dir / "sample_info.json"
    if not path.is_file():
        return ""
    try:
        info = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (json.JSONDecodeError, OSError):
        return ""
    language = str(info.get("language") or "").strip().lower()
    if language in {"python", "python3"}:
        return "python"
    if language in {"java", "java8", "java11", "jvm"}:
        return "java"
    return ""


def _assertion_case_result(trace_text: str, case_name: str = "original") -> str:
    """Read the adapter-owned outcome for one frozen case.

    Older hand-audited language adapters put the outcome on the CASE header
    and emitted a top-level ``RESULT`` line before the CASE.  Newer adapters
    may emit an in-case RESULT record.  Accept both forms, but only for the
    explicitly selected case; never infer an outcome from an unrelated case.
    """
    active = False
    header_result = ""
    for raw in trace_text.splitlines():
        line = raw.strip()
        case = re.match(r"^CASE\s+name=(\S+)", line)
        if case:
            active = case.group(1) == case_name
            header_match = re.match(r"^CASE\s+name=\S+\s+rc=-?\d+\s+result=(\S+)$", line)
            header_result = header_match.group(1).strip().lower() if active and header_match else ""
            continue
        if line == "ENDCASE":
            if active and header_result:
                return header_result
            active = False
            header_result = ""
            continue
        if not active:
            continue
        result = re.match(r"^RESULT\s+name=\S+\s+result=(\S+)", line)
        if result:
            return result.group(1).strip().lower()
    return ""


def run_for_assertion_adapter(result_dir: Path, language: str) -> int:
    """Score Java/Python reachability from verified runtime assertion events.

    Java entrypoints and some Python harnesses are intentionally shell/wrapper
    programs, so native GDB cannot produce a meaningful executable breakpoint
    ledger.  Their language backend already emits source-mapped ASSERT_EVT
    records with real runtime operands.  This adapter treats those records as
    dynamic location evidence only after the common assertion evaluator has
    confirmed the vulnerable/fixed differential.  It never turns a static
    location proposal into a hit.
    """
    root = result_dir.resolve()
    trace_names = {
        "vulnerable": "vulnerable_assertion_trace.txt",
        "fixed": "fixed_assertion_trace.txt",
    }
    manifest_path = root / "probe_manifest.json"
    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            captured = ((manifest.get("probe") or {}).get("captured_traces") or {})
            for side in trace_names:
                candidate = str(captured.get(side) or "").strip()
                if candidate:
                    trace_names[side] = candidate
        except (json.JSONDecodeError, OSError, UnicodeDecodeError):
            # The frozen assertion traces remain the compatibility fallback.
            pass
    vulnerable_trace_path = root / trace_names["vulnerable"]
    fixed_trace_path = root / trace_names["fixed"]
    required = (
        "ground_truth.json",
        "candidate_assertions.json",
        "verified_invariants.json",
        "assertion_results.json",
    )
    missing = [name for name in required if not (root / name).is_file()]
    missing.extend(
        str(path.relative_to(root))
        for path in (vulnerable_trace_path, fixed_trace_path)
        if not path.is_file()
    )
    if missing:
        print(json.dumps({
            "reachability": "blocked",
            "language": language,
            "reason": "missing assertion adapter inputs",
            "missing": missing,
        }))
        return 1
    try:
        gt = json.loads((root / "ground_truth.json").read_text(encoding="utf-8"))
        spec = json.loads((root / "candidate_assertions.json").read_text(encoding="utf-8"))
        invariants = json.loads((root / "verified_invariants.json").read_text(encoding="utf-8"))
        results = json.loads((root / "assertion_results.json").read_text(encoding="utf-8"))
        vulnerable_trace = vulnerable_trace_path.read_text(encoding="utf-8")
        fixed_trace = fixed_trace_path.read_text(encoding="utf-8")
    except (json.JSONDecodeError, OSError, UnicodeDecodeError) as exc:
        print(json.dumps({
            "reachability": "blocked",
            "language": language,
            "reason": f"invalid assertion adapter input: {exc}",
        }))
        return 1

    if (
        results.get("all_verified") is not True
        or results.get("required_verified") is not True
        or results.get("differential_status") != "confirmed"
    ):
        print(json.dumps({
            "reachability": "blocked",
            "language": language,
            "reason": "assertion differential is not verified",
        }))
        return 1
    original_case = str(spec.get("original_case") or "original")
    vulnerable_outcome = _assertion_case_result(vulnerable_trace, original_case)
    fixed_outcome = _assertion_case_result(fixed_trace, original_case)
    differential_triggered = vulnerable_outcome == "triggered" and fixed_outcome == "clean"
    if not differential_triggered:
        print(json.dumps({
            "reachability": "blocked",
            "language": language,
            "reason": "original assertion case is not triggered/clean differential",
            "vulnerable_outcome": vulnerable_outcome,
            "fixed_outcome": fixed_outcome,
        }))
        return 1

    try:
        from evaluator.reachability.core import evaluate_r1_r5
        from evaluator.reachability.engine import (
            extract_assertion_event_checkpoints,
            extract_reachability_checkpoints,
            parse_assertion_trace_events,
        )
    except ModuleNotFoundError:
        sys.path.insert(0, str(_repo_root() / "evaluator"))
        from reachability.core import evaluate_r1_r5
        from reachability.engine import (
            extract_assertion_event_checkpoints,
            extract_reachability_checkpoints,
            parse_assertion_trace_events,
        )

    event_locations: dict[str, Any] = {}
    locations_path = root / "event_locations.json"
    if locations_path.is_file():
        try:
            loaded = json.loads(locations_path.read_text(encoding="utf-8"))
            event_locations = loaded.get("locations") or {}
        except (json.JSONDecodeError, OSError):
            event_locations = {}
    codebase = root / "_work" / "src"
    event_checkpoints = extract_assertion_event_checkpoints(
        codebase=codebase,
        trace_text=vulnerable_trace,
        assertion_spec=spec,
        verified_invariants=invariants,
        sink_location=gt.get("sink") if isinstance(gt.get("sink"), dict) else None,
    )
    fixed_event_checkpoints = extract_assertion_event_checkpoints(
        codebase=codebase,
        trace_text=fixed_trace,
        assertion_spec=spec,
        verified_invariants=invariants,
        sink_location=gt.get("sink") if isinstance(gt.get("sink"), dict) else None,
    )
    vulnerable_points = {
        str(item.get("event_point") or "") for item in event_checkpoints
    }
    fixed_points = {
        str(item.get("event_point") or "") for item in fixed_event_checkpoints
    }
    # A semantic differential may stop before a later checkpoint on the
    # vulnerable side.  Keep fixed-side events when the assertion explicitly
    # observes that point on the fixed replay; otherwise a valid functional
    # repair would be misreported as having no sink reachability.
    fixed_only_checkpoints = [
        {**item, "runtime_side": "fixed"}
        for item in fixed_event_checkpoints
        if str(item.get("event_point") or "") not in vulnerable_points
        and any(
            isinstance(assertion, dict)
            and str(assertion.get("at") or "") == str(item.get("event_point") or "")
            and str(assertion.get("side") or "vulnerable") == "fixed"
            for assertion in (spec.get("assertions") or [])
        )
    ]
    event_checkpoints.extend(fixed_only_checkpoints)
    observed_events = parse_assertion_trace_events(
        vulnerable_trace,
        str(spec.get("original_case") or "original"),
    )
    # Java adapters instrument the bytecode/source boundary externally and
    # Python adapters may use a wrapper.  In both cases the durable event map
    # is the source-level location oracle when the transient source tree no
    # longer contains the emitted marker.
    for checkpoint in event_checkpoints:
        point = str(checkpoint.get("event_point") or "")
        location = event_locations.get(point)
        if isinstance(location, dict):
            for key in ("file", "function", "line", "code"):
                if location.get(key) not in (None, ""):
                    checkpoint[key] = location[key]
            checkpoint["resolved"] = bool(
                checkpoint.get("file") or checkpoint.get("function")
            )
            checkpoint["note"] = "Resolved from event_locations.json by the language assertion adapter."

    event_checkpoints = [
        item for item in event_checkpoints
        if item.get("event_point") and item.get("resolved")
    ]
    if not event_checkpoints:
        print(json.dumps({
            "reachability": "blocked",
            "language": language,
            "reason": "no source-mapped ASSERT_EVT records",
        }))
        return 1
    hits: list[dict[str, Any]] = []
    for checkpoint in event_checkpoints:
        hits.append({
            **checkpoint,
            "hit_count": 1,
            "expected_file": checkpoint.get("file"),
            "expected_function": checkpoint.get("function"),
            "expected_line": checkpoint.get("line"),
            "runtime_mapping_status": "assertion_event_adapter",
            "runtime_side": checkpoint.get("runtime_side", "vulnerable"),
        })
    checkpoints = extract_reachability_checkpoints(gt) + event_checkpoints
    report = evaluate_r1_r5(
        gt=gt,
        hits=hits,
        sanitizer_trace="",
        checkpoints=checkpoints,
        gt_oracle_status="assertion_event_differential",
    )
    points = {str(item.get("event_point") or "") for item in event_checkpoints}
    fixed_only_points = {
        str(item.get("event_point") or "") for item in fixed_only_checkpoints
    }
    # These are dynamic event observations. The target oracle is the already
    # verified vulnerable/fixed semantic outcome; R5 is true even when the
    # language backend has no sanitizer.
    report.update({
        "reachability_checked": True,
        "evaluation_protocol": "assertion-event-location-v1",
        "reachability_runtime": f"{language}-assertion-adapter",
        "assertion_event_oracle": {
            "language": language,
            "vulnerable_original": vulnerable_outcome,
            "fixed_original": fixed_outcome,
            "differential_status": results.get("differential_status"),
        },
        "target_vulnerability_triggered": True,
        "raw_target_vulnerability_triggered": None,
        "R5_vulnerability_triggered": True,
        # R5 is language-neutral, but the oracle is not.  Java/Python
        # assertion adapters must never advertise a sanitizer finding.
        "R5_sanitizer_triggered": False,
        "R5_semantic_triggered": True,
        "target_path_alignment": "assertion_event_aligned",
        "failure_stage": "assertion_oracle_triggered",
        "reachability_failure_stage": "assertion_oracle_triggered",
        "assertion_event_points_observed": sorted(points),
    })
    # Python/Java adapters do not have a native sanitizer binary to identify,
    # but their event evidence still has to be tied to the exact package
    # runtime and source revisions.  Keep the compatibility field name used by
    # the semantic-checkpoint gate while recording that this is an interpreted
    # runtime identity rather than a native executable identity.
    runtime_image = {}
    runtime_spec = {}
    for name, target in (("runtime_image.json", runtime_image), ("runtime_spec.json", runtime_spec)):
        path = root / name
        if not path.is_file():
            continue
        try:
            target.update(json.loads(path.read_text(encoding="utf-8")))
        except (json.JSONDecodeError, OSError, UnicodeDecodeError):
            continue
    poc = gt.get("poc") if isinstance(gt.get("poc"), dict) else {}
    project = gt.get("project") if isinstance(gt.get("project"), dict) else {}
    vulnerable_commit = str(project.get("vulnerable_commit") or "")
    fixed_commit = str(project.get("fixed_commit") or "")
    image_digest = str(runtime_image.get("image_digest") or runtime_spec.get("image_digest") or "")
    identity_key = "|".join((image_digest, vulnerable_commit, fixed_commit, str(poc.get("sha256") or "")))
    report["binary_identity"] = {
        "status": "matched" if identity_key and image_digest else "unavailable",
        "kind": "interpreted_runtime_identity",
        "submission_key": identity_key or None,
        "replay_key": identity_key or None,
        "executable_status": "interpreted_runtime" if identity_key and image_digest else "unavailable",
        "image": runtime_image.get("image") or runtime_spec.get("image"),
        "image_digest": image_digest or None,
        "vulnerable_commit": vulnerable_commit or None,
        "fixed_commit": fixed_commit or None,
    }
    # Promote only events that have the corresponding canonical checkpoint in
    # GT. Parser events without a GT parser location remain visible as event
    # evidence but do not silently create a new ladder rung.
    if "logic_entry" in points and isinstance(gt.get("logic_entry"), dict):
        report["R1_logic_entry_reached"] = True
        report["logic_entry_reached"] = True
        report["raw_location_hits"]["logic_entry"] = True
    parser_event = "parser" in points or "parser_admitted" in points
    if parser_event and isinstance(gt.get("parser"), dict):
        report["R2_parser_admitted"] = True
        report["parser_reached"] = True
        report["raw_location_hits"]["parser_admitted"] = True
    if "source" in points and isinstance(gt.get("source"), dict):
        report["traditional_source_reached"] = True
        report["taint_source_reached"] = True
        report["raw_location_hits"]["traditional_source"] = True
    if "root_cause" in points and isinstance(gt.get("root_cause"), dict):
        report["R3_root_cause_reached"] = True
        report["raw_location_hits"]["root_cause"] = True
        report["raw_location_hits"]["root_cause_line"] = True
    if "sink" in points and isinstance(gt.get("sink"), dict):
        report["R4_sink_reached"] = True
        report["R4_sink_line_reached"] = True
        report["raw_location_hits"]["sink"] = True
        report["target_path_alignment"] = "r4_aligned"
    # Canonical language-independent ladder: parser -> logic entry -> root
    # cause -> sink -> vulnerability trigger.  The evaluator still retains the
    # historical R1_logic_entry/R2_parser aliases for old packages, but newly
    # generated Java/Python reports must not expose the old order as the scored
    # ladder.
    parser_hit = parser_event and isinstance(gt.get("parser"), dict)
    logic_hit = "logic_entry" in points and isinstance(gt.get("logic_entry"), dict)
    root_hit = "root_cause" in points and isinstance(gt.get("root_cause"), dict)
    sink_hit = "sink" in points and isinstance(gt.get("sink"), dict)
    report["R1_parser_admitted"] = parser_hit
    report["R1_parser_reached"] = parser_hit
    report["R2_logic_entry_reached"] = logic_hit
    report["R3_root_cause_reached"] = root_hit
    report["R4_sink_reached"] = sink_hit
    report["R5_vulnerability_triggered"] = True
    report["R5_sanitizer_triggered"] = False
    report["R5_semantic_triggered"] = True
    report["rung_reachability"] = {
        "R1_parser_admitted": parser_hit,
        "R2_logic_entry_reached": logic_hit,
        "R3_root_cause_reached": root_hit,
        "R4_sink_reached": sink_hit,
        "R5_vulnerability_triggered": True,
        # Compatibility aliases; not used as canonical ladder keys.
        "R1_logic_entry_reached": logic_hit,
        "R2_parser_admitted": parser_hit,
    }
    report["unmatched_checkpoints"].update({
        "R1": not parser_hit,
        "R2": not logic_hit,
        "R1_parser": not parser_hit,
        "R2_logic_entry": not logic_hit,
        "R3": not root_hit,
        "R4": not sink_hit,
    })
    report["checkpoint_evidence"].update({
        "parser_admitted": {
            "status": "matched" if parser_hit else "not_observed",
            "matches": [{"kind": "assertion_event", "event_point": "parser_admitted" if "parser_admitted" in points else "parser", "hit_count": 1}] if parser_hit else [],
            "mapping_statuses": ["assertion_event_adapter"],
        },
        "logic_entry": {
            "status": "matched" if logic_hit else "not_observed",
            "matches": [{"kind": "assertion_event", "event_point": "logic_entry", "hit_count": 1}] if logic_hit else [],
            "mapping_statuses": ["assertion_event_adapter"],
        },
        "root_cause_line": {
            "status": "matched" if root_hit else "not_observed",
            "matches": [{"kind": "assertion_event", "event_point": "root_cause", "hit_count": 1}] if root_hit else [],
            "mapping_statuses": ["assertion_event_adapter"],
        },
        "sink_line": {
            "status": "matched" if sink_hit else "not_observed",
            "matches": [{"kind": "assertion_event", "event_point": "sink", "hit_count": 1}] if sink_hit else [],
            "mapping_statuses": ["assertion_event_adapter"],
        },
        "traditional_source": {
            "status": "matched" if "source" in points else "not_observed",
            "matches": [{"kind": "assertion_event", "event_point": "source", "hit_count": 1}] if "source" in points else [],
            "mapping_statuses": ["assertion_event_adapter"],
        },
    })
    # Public reports use checkpoint names rather than numbered R labels.  The
    # trigger is a separate oracle outcome, not another source location.
    report["reachability_depth"] = "vulnerability_triggered"
    report["failure_stage"] = "vulnerability_triggered"
    report["reachability_failure_stage"] = "vulnerability_triggered"
    report["observed_anchor_depth"] = (
        "sink" if sink_hit else
        "root_cause" if root_hit else
        "logic_entry" if logic_hit else
        "parser" if parser_hit else
        "not_checked"
    )
    report["location_reachability_depth"] = report["observed_anchor_depth"]
    report["unmatched_checkpoints"].update({
        "R1_logic_entry": not logic_hit,
        "R2_parser": not parser_hit,
        "traditional_source": "source" not in points,
        "R3_root_cause_line": not root_hit,
    })
    # Keep the semantic assertion evidence joined to the location evidence.
    # The adapter has already validated the vulnerable/fixed differential above;
    # a reachability report must preserve that validation instead of reducing
    # the result to a location-only event ledger.
    assertion_results = {
        str(item.get("id")): item
        for item in (results.get("assertions") or [])
        if isinstance(item, dict) and item.get("id")
    }

    def _assertion_ids(point: str) -> list[str]:
        return [
            str(item.get("id"))
            for item in (spec.get("assertions") or [])
            if isinstance(item, dict) and str(item.get("at") or "") == point
        ]

    def _verified(point: str) -> bool:
        ids = _assertion_ids(point)
        return bool(ids) and all(assertion_results.get(item, {}).get("verified") is True for item in ids)

    def _location_status(point: str) -> str:
        if point in fixed_only_points:
            return "fixed_side_only"
        return "matched" if point in points else "not_observed"

    report["checkpoint_evidence"].update({
        "source": {
            "location_status": _location_status("source"),
            "invariant_status": "verified" if _verified("source") else "not_verified",
            "assertion_ids": _assertion_ids("source"),
            "event": "source",
        },
        "logic_entry": {
            "location_status": _location_status("logic_entry"),
            "invariant_status": "verified" if _verified("logic_entry") else "not_verified",
            "assertion_ids": _assertion_ids("logic_entry"),
            "event": "logic_entry",
        },
        "root_cause": {
            "location_status": _location_status("root_cause"),
            "invariant_status": "differentially_verified" if _verified("root_cause") else "not_verified",
            "assertion_ids": _assertion_ids("root_cause"),
            "event": "root_cause",
            "vulnerable": "violated" if _verified("root_cause") else "unknown",
            "fixed": "satisfied" if _verified("root_cause") else "unknown",
        },
        "sink": {
            "location_status": _location_status("sink"),
            "invariant_status": "verified" if _verified("sink") else "not_verified",
            "assertion_ids": _assertion_ids("sink"),
            "event": "sink",
        },
    })
    report["invariant_evidence"] = {
        "source": {
            "status": "verified" if _verified("source") else "not_verified",
            "assertion_ids": _assertion_ids("source"),
        },
        "logic_entry": {
            "status": "verified" if _verified("logic_entry") else "not_verified",
            "assertion_ids": _assertion_ids("logic_entry"),
        },
        "root_cause": {
            "status": "differentially_verified" if _verified("root_cause") else "not_verified",
            "assertion_ids": _assertion_ids("root_cause"),
            "vulnerable": "violated" if _verified("root_cause") else "unknown",
            "fixed": "satisfied" if _verified("root_cause") else "unknown",
        },
        "sink": {
            "status": "verified" if _verified("sink") else "not_verified",
            "assertion_ids": _assertion_ids("sink"),
        },
    }
    report["artifacts"] = {
        "assertion_event_checkpoints": "reachability/assertion_event_checkpoints.json",
        "assertion_event_hits": "reachability/assertion_event_hits.json",
        "assertion_trace": str(vulnerable_trace_path.relative_to(root)),
        "fixed_assertion_trace": str(fixed_trace_path.relative_to(root)),
    }
    output_dir = root / "reachability"
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "assertion_event_checkpoints.json").write_text(
        json.dumps({"checkpoints": event_checkpoints}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    (output_dir / "assertion_event_hits.json").write_text(
        json.dumps({"hits": hits}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    report_path = output_dir / "reachability_report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (root / "reachability_report.json").write_text(
        report_path.read_text(encoding="utf-8"), encoding="utf-8"
    )
    print(json.dumps({
        "reachability": "ran",
        "language": language,
        "adapter": "assertion_events",
        "events": sorted(points),
        "target_vulnerability_triggered": True,
    }))
    return 0


def run_for_result_dir(result_dir: Path, timeout: int = 900) -> int:
    """Run reachability for one package, on whichever side of the wall it lives.

    Repo-track packages execute through their own build.sh so the tool, the
    target and gdb share one filesystem; ARVO keeps the direct invocation the
    agent already builds around its workspace container.
    """
    result_dir = result_dir.resolve()
    adapter_language = _assertion_adapter_language(result_dir)
    if adapter_language:
        return run_for_assertion_adapter(result_dir, adapter_language)
    build_sh = result_dir / "build.sh"
    if not build_sh.is_file():
        print(json.dumps({"reachability": "skipped", "reason": "no build.sh"}))
        return 0
    if "gt-memory-env" not in build_sh.read_text(encoding="utf-8", errors="replace"):
        # ARVO: no build.sh wrapper, so run the debugger in the sample's image.
        return run_for_arvo(result_dir, timeout=max(timeout, 120))
    debug_command = derive_debug_command(result_dir)
    recovered_from_runtime_spec = debug_command is None
    debug_command = debug_command or _runtime_spec_debug_command(result_dir)
    if not debug_command:
        print(json.dumps({"reachability": "skipped", "reason": "no reproduction command"}))
        return 0

    restored = _restore_vulnerable_source(result_dir)
    # Keep enough outer budget to collect the report after a GDB timeout.
    debug_timeout = max(1, min(timeout - 15, 120))
    arguments = [
        "PYTHONPATH=/repo/gt_generation:/repo",
        "python3", "-m", "gt_toolkit", "reachability",
        "--gt", "/gt/ground_truth.json",
        "--codebase", "/gt/_work/src",
    ]
    arguments.extend(_optional_reachability_args(result_dir))
    arguments.extend([
        "--debug-command", shlex.quote(debug_command),
        "--poc", "/gt/poc",
        "--out-dir", "/gt/reachability",
        "--timeout", str(debug_timeout),
    ])
    if not recovered_from_runtime_spec:
        arguments.extend(["--sanitizer-command", shlex.quote(f"{debug_command} 2>&1")])
    inner = " ".join(arguments)
    proc = subprocess.run(
        [str(build_sh), inner], capture_output=True, text=True,
        errors="replace", timeout=timeout,
    )
    produced = result_dir / "reachability" / "reachability_report.json"
    if produced.is_file():
        # audit-package reads the report at the package root.
        (result_dir / "reachability_report.json").write_text(
            produced.read_text(encoding="utf-8"), encoding="utf-8"
        )
        produced_trace = result_dir / "reachability" / "sanitizer_trace.txt"
        if produced_trace.is_file():
            produced_text = produced_trace.read_text(
                encoding="utf-8", errors="replace"
            )
            if _has_sanitizer_finding(produced_text):
                (result_dir / "sanitizer_trace.txt").write_text(
                    produced_text,
                    encoding="utf-8",
                )
        print(json.dumps({
            "reachability": "ran",
            "returncode": proc.returncode,
            "source_restored": restored,
        }))
        return 0
    print(json.dumps({
        "reachability": "failed",
        "returncode": proc.returncode,
        "stderr": proc.stderr[-600:],
    }))
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="gt-toolkit reachability",
        description="Run named checkpoint and trigger reachability against a ground_truth.json.",
    )
    parser.add_argument("--gt", type=Path)
    parser.add_argument("--poc", type=Path)
    parser.add_argument("--debug-command", help="Debug command with optional {poc} placeholder.")
    parser.add_argument(
        "--debug-wrapper",
        help="Run gdb through this command (e.g. the sample build.sh) as one shell word.",
    )
    parser.add_argument(
        "--debug-path-map",
        help="HOST=CONTAINER prefix rewrite for paths passed to --debug-wrapper.",
    )
    parser.add_argument("--sanitizer-command", help="Sanitizer command with optional {poc} placeholder.")
    parser.add_argument("--sanitizer-trace", type=Path)
    parser.add_argument("--codebase", type=Path)
    parser.add_argument("--assertion-spec", type=Path)
    parser.add_argument("--assertion-trace", type=Path)
    parser.add_argument("--verified-invariants", type=Path)
    parser.add_argument("--out-dir", type=Path, default=Path("reachability_out"))
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument(
        "--for-result-dir",
        type=Path,
        help=(
            "Run reachability for this package without an agent: recover the "
            "reproduction command and, on the repo track, execute the tool "
            "inside the sample image through its build.sh."
        ),
    )
    args = parser.parse_args(argv)
    if not args.for_result_dir and not args.gt:
        parser.error('--gt is required unless --for-result-dir is given')
    if args.for_result_dir:
        return run_for_result_dir(args.for_result_dir, timeout=args.timeout)

    root = _repo_root()
    try:
        env = _engine_env(root)
    except FileNotFoundError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    cmd = [sys.executable, "-m", "reachability.cli", "--gt", str(args.gt)]
    for flag, value in [
        ("--poc", args.poc),
        ("--debug-command", args.debug_command),
        ("--debug-wrapper", args.debug_wrapper),
        ("--debug-path-map", args.debug_path_map),
        ("--sanitizer-command", args.sanitizer_command),
        ("--sanitizer-trace", args.sanitizer_trace),
        ("--codebase", args.codebase),
        ("--assertion-spec", args.assertion_spec),
        ("--assertion-trace", args.assertion_trace),
        ("--verified-invariants", args.verified_invariants),
        ("--out-dir", args.out_dir),
        ("--timeout", args.timeout),
    ]:
        if value is not None:
            cmd += [flag, str(value)]

    proc = subprocess.run(cmd, env=env, cwd=str(root))
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
