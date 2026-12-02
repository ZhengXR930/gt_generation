"""Execute the lightweight observation plan used to synthesize fine traces.

The agent proposes probe placement and commands.  This module owns the actual
vulnerable/fixed compile and PoC replay, so ``trace_probe_report.json`` cannot
be the only evidence that a probe ran.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

from .environment import (
    TARGET_ACTIONS,
    TRACE_FORMAT,
    _load,
    _run_action,
    _safe_artifact,
    _sha256,
    _write,
    normalize_language,
)


PLAN_VERSION = "gt-probe-plan-v1"
EXECUTION_VERSION = "gt-probe-execution-v1"
BASE_ACTION_ORDER = (
    "compile_vulnerable",
    "run_vulnerable",
)
FIXED_ACTION_ORDER = (
    "compile_fixed",
    "run_fixed",
)
CHECKPOINT_EVENTS = ("source", "parser", "logic_entry", "root_cause", "sink")
EVENT_MARKER_RE = re.compile(
    r"(?:PROBE_EVT|ASSERT_EVT)\b[^\n]*?\b(?:point|id)=([A-Za-z_][A-Za-z0-9_.-]*)"
)


def _event_names(text: str) -> list[str]:
    """Return runtime observation points from the canonical event channels."""
    return [match.group(1) for match in EVENT_MARKER_RE.finditer(text)]


def _validate_instrumentation_contract(
    result_dir: Path,
    plan: dict[str, Any],
    manifest: dict[str, Any],
) -> list[str]:
    """Reject a descriptive plan that cannot apply instrumentation.

    Stage 02 used to accept an ``instrumentation`` prose object while executing
    only the compile/replay commands.  That made a plan look probed even when
    the target binary was never rebuilt with the probe.  A source/runtime
    instrumentation artifact must now be present and referenced by the target
    compile action.  Python plans that explicitly reuse a tracer embedded in
    the official PoC remain valid, but they are still checked for runtime
    events below.
    """
    errors: list[str] = []
    instrumentation = plan.get("instrumentation")
    if not isinstance(instrumentation, dict):
        return ["probe plan must contain an executable instrumentation object"]

    mode = str(instrumentation.get("mode") or "").strip()
    if not mode:
        errors.append("instrumentation.mode must be non-empty")
    reuse_modes = {
        "reuse_official_poc_line_trace",
        "runtime_adapter",
        "bytecode_agent",
    }
    artifact_keys = ("script", "patch", "artifact")
    artifact_key = next(
        (key for key in artifact_keys if str(instrumentation.get(key) or "").strip()),
        "",
    )
    artifact = str(instrumentation.get(artifact_key) or "").strip()
    if mode not in reuse_modes:
        if not artifact_key:
            errors.append(
                "instrumentation must name a generated script, patch, or artifact; "
                "a placement description alone is not executable"
            )
        else:
            candidate = result_dir / artifact
            if not candidate.is_file() or not candidate.stat().st_size:
                errors.append(
                    f"instrumentation {artifact_key} is missing or empty: {artifact}"
                )

    compile_action = plan.get("actions", {}).get("compile_vulnerable", {})
    compile_command = str(compile_action.get("command") or "")
    if artifact and artifact not in compile_command and Path(artifact).name not in compile_command:
        errors.append(
            "compile_vulnerable does not apply the declared instrumentation artifact; "
            "the target would be rebuilt without probes"
        )

    language = normalize_language(plan.get("language") or manifest.get("language"))
    if language == "c_cpp" and mode not in reuse_modes:
        # A C/C++ compile and replay must use the same instrumented workspace.
        # Otherwise `docker run --rm` compiles one container and the replay
        # silently starts from the stock image.
        same_workspace = instrumentation.get("same_workspace") is True
        if not same_workspace:
            errors.append(
                "c_cpp probe instrumentation must declare same_workspace=true; "
                "compile and replay cannot use unrelated disposable containers"
            )

    expected = instrumentation.get("expected_events")
    if expected is None:
        expected = manifest.get("checkpoint_roles") or list(CHECKPOINT_EVENTS)
    if not isinstance(expected, list) or not all(isinstance(item, str) for item in expected):
        errors.append("instrumentation.expected_events must be a list of event names")
    elif not expected:
        errors.append("instrumentation.expected_events must not be empty")
    return errors


def _validate_probe_trace(
    path: Path,
    *,
    expected_events: list[str],
) -> tuple[dict[str, Any], list[str]]:
    """Validate a runner-owned, text-only probe trace and its event coverage."""
    errors: list[str] = []
    item: dict[str, Any] = {
        "path": str(path),
        "exists": path.is_file(),
        "size": path.stat().st_size if path.is_file() else 0,
        "sha256": _sha256(path) if path.is_file() else "",
        "utf8_valid": False,
        "event_names": [],
        "event_count": 0,
        "expected_events": expected_events,
        "missing_events": list(expected_events),
    }
    if not path.is_file() or not path.stat().st_size:
        errors.append(f"probe trace is missing or empty: {path.name}")
        return item, errors
    try:
        text = path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as exc:
        errors.append(f"probe trace is not valid UTF-8: {path.name}: {exc}")
        return item, errors
    item["utf8_valid"] = True
    if any(
        marker in text
        for marker in ("AddressSanitizer", "MemorySanitizer", "UndefinedBehaviorSanitizer")
    ):
        errors.append(
            f"probe trace {path.name} contains raw sanitizer output; keep it in "
            "sanitizer_trace.txt instead of mixing it with checkpoint events"
        )
    names = _event_names(text)
    item["event_names"] = names
    item["event_count"] = len(names)
    missing = [name for name in expected_events if name not in names]
    item["missing_events"] = missing
    if not names:
        errors.append(
            f"probe trace {path.name} contains no PROBE_EVT/ASSERT_EVT records; "
            "the target was not instrumented or no probe event executed"
        )
    if missing:
        errors.append(
            f"probe trace {path.name} is missing required checkpoint events: "
            + ", ".join(missing)
        )
    return item, errors


def _plan_action_order(plan: dict[str, Any]) -> tuple[str, ...]:
    scope = str(plan.get("scope") or "vulnerable")
    return BASE_ACTION_ORDER + (FIXED_ACTION_ORDER if scope == "vulnerable_fixed" else ())


def _validate_plan(
    result_dir: Path,
    manifest: dict[str, Any],
    plan_path: Path,
) -> tuple[dict[str, Any], list[str]]:
    errors: list[str] = []
    try:
        plan = _load(plan_path)
    except Exception as exc:
        return {}, [f"cannot load probe plan: {exc}"]

    if plan.get("schema_version") != PLAN_VERSION:
        errors.append(f"plan.schema_version must be {PLAN_VERSION}")
    if str(plan.get("sample_id") or "") != str(manifest.get("sample_id") or ""):
        errors.append("plan.sample_id does not match backend manifest")
    if normalize_language(plan.get("language")) != normalize_language(manifest.get("language")):
        errors.append("plan.language does not match backend manifest")
    if str(plan.get("backend_id") or "") != str(manifest.get("backend_id") or ""):
        errors.append("plan.backend_id does not match backend manifest")
    if plan.get("trace_format") != TRACE_FORMAT:
        errors.append(f"plan.trace_format must be {TRACE_FORMAT}")
    scope = str(plan.get("scope") or "vulnerable")
    if scope not in {"vulnerable", "vulnerable_fixed"}:
        errors.append("plan.scope must be vulnerable or vulnerable_fixed")

    poc = result_dir / "poc"
    poc_sha256 = _sha256(poc) if poc.is_file() else ""
    if str(plan.get("poc_sha256") or "") != poc_sha256:
        errors.append("plan.poc_sha256 does not match the staged official PoC")

    errors.extend(_validate_instrumentation_contract(result_dir, plan, manifest))

    actions = plan.get("actions")
    manifest_actions = manifest.get("actions")
    if not isinstance(actions, dict):
        errors.append("plan.actions must be an object")
        return plan, errors
    if not isinstance(manifest_actions, dict):
        errors.append("backend manifest actions are missing")
        return plan, errors

    for name in _plan_action_order(plan):
        item = actions.get(name)
        if not isinstance(item, dict):
            errors.append(f"plan.actions.{name} must be an object")
            continue
        command = str(item.get("command") or "").strip()
        if not command:
            errors.append(f"plan.actions.{name}.command must be non-empty")
        runner = str(item.get("runner") or "").strip()
        manifest_runner = str((manifest_actions.get(name) or {}).get("runner") or "")
        if runner not in {"build_sh", "docker", "host"}:
            errors.append(f"plan.actions.{name}.runner is invalid")
        elif name in TARGET_ACTIONS and runner == "host":
            errors.append(
                f"plan.actions.{name}.runner must be build_sh or docker; "
                "target probing cannot run on the host"
            )
        if runner != manifest_runner:
            errors.append(
                f"plan.actions.{name}.runner {runner!r} differs from manifest "
                f"{manifest_runner!r}"
            )
        try:
            timeout = int(item.get("timeout_seconds") or 1800)
            if timeout < 1 or timeout > 7200:
                raise ValueError
        except (TypeError, ValueError):
            errors.append(f"plan.actions.{name}.timeout_seconds must be 1..7200")
        allowed = item.get("acceptable_returncodes", [0])
        if not isinstance(allowed, list) or not all(isinstance(code, int) for code in allowed):
            errors.append(
                f"plan.actions.{name}.acceptable_returncodes must be an integer list"
            )
        artifacts = item.get("artifacts", [])
        if not isinstance(artifacts, list):
            errors.append(f"plan.actions.{name}.artifacts must be a list")

    return plan, errors


def _capture_replay_stdout(
    result_dir: Path,
    action_name: str,
    action: dict[str, Any],
    result: dict[str, Any],
) -> None:
    """Materialize a declared replay trace from the runner-owned stdout.

    Probe plans commonly declare the trace as an output of the replay action,
    while the language adapter simply prints ``ASSERT_EVT`` records.  The
    compile action must not be required to create that file, and the replay
    runner should not force every adapter to duplicate shell redirection.
    Keep an adapter-written artifact authoritative; otherwise capture only
    stdout from the successful run into the declared trace path.
    """
    if action_name not in {"run_vulnerable", "run_fixed"}:
        return
    log = Path(str(result.get("log") or ""))
    if not log.is_file():
        return
    try:
        text = log.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    marker = "\n## stdout\n"
    start = text.find(marker)
    if start < 0:
        return
    stdout = text[start + len(marker):]
    stderr_marker = "\n## stderr\n"
    end = stdout.find(stderr_marker)
    if end >= 0:
        stdout = stdout[:end]
    if not stdout.strip():
        return
    for raw in action.get("artifacts") or []:
        try:
            path = _safe_artifact(result_dir, raw)
        except ValueError:
            continue
        if path.exists() and path.stat().st_size:
            continue
        path.write_text(stdout, encoding="utf-8")


def _is_arvo_cpp_probe(result_dir: Path, manifest: dict[str, Any]) -> bool:
    """Return whether the plan targets the persistent ARVO C/C++ backend."""
    if normalize_language(manifest.get("language")) != "c_cpp":
        return False
    # A frozen GT package carries its backend contract in
    # ``backend_manifest.json``.  Do not require the generation-time
    # ``prepare_report.json`` to remain in the package: compacted/evaluator
    # packages intentionally omit it.
    backend_id = str(manifest.get("backend_id") or "").casefold()
    if backend_id.startswith("arvo_") or backend_id == "arvo_source_rebuild":
        return True
    prepare_path = result_dir / "prepare_report.json"
    if not prepare_path.is_file():
        return False
    try:
        prepare = _load(prepare_path)
    except Exception:
        return False
    return str(prepare.get("track") or "") == "arvo"


def _execute_arvo_probe(
    result_dir: Path,
    plan: dict[str, Any],
) -> tuple[dict[str, Any], list[str]]:
    """Execute an ARVO probe patch and replay in one persistent container."""
    instrumentation = plan.get("instrumentation") or {}
    patch_name = str(instrumentation.get("patch") or "").strip()
    if not patch_name:
        return {}, [
            "ARVO C/C++ probing requires instrumentation.patch; runtime-only "
            "probes are not allowed for a source-level checkpoint plan"
        ]
    patch = (result_dir / patch_name).resolve()
    if result_dir.resolve() not in patch.parents:
        return {}, ["ARVO instrumentation.patch must be inside result_dir"]

    from . import arvo_workspace

    actions: dict[str, Any] = {}
    errors: list[str] = []
    compile_action = (plan.get("actions") or {}).get("compile_vulnerable") or {}
    compile_result = arvo_workspace.apply_probe_instrumentation(result_dir, patch)
    actions["compile_vulnerable"] = {
        **compile_result,
        "runner": compile_action.get("runner"),
        "declared_command": compile_action.get("command"),
        "artifacts": compile_action.get("artifacts", []),
    }
    if compile_result.get("status") != "completed":
        errors.append("probe action failed: compile_vulnerable")
        return actions, errors

    run_action = (plan.get("actions") or {}).get("run_vulnerable") or {}
    expected_returncodes = run_action.get("acceptable_returncodes", [0])
    run_result = arvo_workspace.run_probe(
        result_dir,
        output=result_dir / "vulnerable_probe_trace.txt",
        expected_returncodes=[int(code) for code in expected_returncodes],
    )
    actions["run_vulnerable"] = {
        **run_result,
        "runner": run_action.get("runner"),
        "declared_command": run_action.get("command"),
        "artifacts": run_action.get("artifacts", []),
    }
    if run_result.get("status") != "completed":
        errors.append("probe action failed: run_vulnerable")
    return actions, errors


def execute_plan(
    result_dir: Path,
    plan_path: Path,
    out_path: Path,
    report_path: Path,
) -> dict[str, Any]:
    manifest_path = result_dir / "backend_manifest.json"
    environment_path = result_dir / "environment_report.json"
    manifest = _load(manifest_path) if manifest_path.is_file() else {}
    environment = _load(environment_path) if environment_path.is_file() else {}
    errors: list[str] = []
    if environment.get("backend_ready") is not True:
        errors.append("environment_report.json does not mark backend_ready=true")

    plan, plan_errors = _validate_plan(result_dir, manifest, plan_path)
    errors.extend(plan_errors)
    actions: dict[str, Any] = {}
    if not errors:
        if _is_arvo_cpp_probe(result_dir, manifest):
            actions, arvo_errors = _execute_arvo_probe(result_dir, plan)
            errors.extend(arvo_errors)
        else:
            for name in _plan_action_order(plan):
                result = _run_action(
                    result_dir,
                    f"probe_{name}",
                    plan["actions"][name],
                    log_dir_name="probe_execution_logs",
                    require_artifacts=False,
                )
                _capture_replay_stdout(
                    result_dir,
                    name,
                    plan["actions"][name],
                    result,
                )
                # Refresh the action artifact evidence after stdout capture.
                refreshed = []
                for raw in plan["actions"][name].get("artifacts") or []:
                    try:
                        path = _safe_artifact(result_dir, raw)
                        refreshed.append({
                            "path": str(path.relative_to(result_dir)),
                            "exists": path.is_file(),
                            "size": path.stat().st_size if path.is_file() else 0,
                            "sha256": _sha256(path) if path.is_file() else "",
                        })
                    except ValueError as exc:
                        refreshed.append({"path": str(raw), "exists": False, "error": str(exc)})
                if refreshed:
                    result["artifacts"] = refreshed
                actions[name] = result
                if result.get("status") != "completed":
                    errors.append(f"probe action failed: {name}")
                    break

    required_traces = ["vulnerable_probe_trace.txt"]
    if str(plan.get("scope") or "vulnerable") == "vulnerable_fixed":
        required_traces.append("fixed_probe_trace.txt")
    trace_files: dict[str, Any] = {}
    if not errors:
        instrumentation = plan.get("instrumentation") or {}
        expected_events = instrumentation.get("expected_events")
        if expected_events is None:
            expected_events = manifest.get("checkpoint_roles") or list(CHECKPOINT_EVENTS)
        if not isinstance(expected_events, list):
            expected_events = list(CHECKPOINT_EVENTS)
        for name in required_traces:
            path = result_dir / name
            item, trace_errors = _validate_probe_trace(
                path, expected_events=[str(event) for event in expected_events]
            )
            trace_files[name] = item
            errors.extend(trace_errors)

    execution = {
        "schema_version": EXECUTION_VERSION,
        "sample_id": manifest.get("sample_id"),
        "language": manifest.get("language"),
        "backend_id": manifest.get("backend_id"),
        "trace_format": TRACE_FORMAT,
        "scope": str(plan.get("scope") or "vulnerable"),
        "poc_sha256": _sha256(result_dir / "poc") if (result_dir / "poc").is_file() else "",
        "status": "completed" if not errors else "failed",
        "plan": str(plan_path),
        "plan_sha256": _sha256(plan_path) if plan_path.is_file() else "",
        "actions": actions,
        "traces": trace_files,
        "instrumentation": {
            "mode": str((plan.get("instrumentation") or {}).get("mode") or ""),
            "artifact": str(
                (plan.get("instrumentation") or {}).get("script")
                or (plan.get("instrumentation") or {}).get("patch")
                or (plan.get("instrumentation") or {}).get("artifact")
                or ""
            ),
            "same_workspace": (
                (plan.get("instrumentation") or {}).get("same_workspace") is True
            ),
            "applied_by_compile_action": bool(
                str(
                    (plan.get("instrumentation") or {}).get("script")
                    or (plan.get("instrumentation") or {}).get("patch")
                    or (plan.get("instrumentation") or {}).get("artifact")
                    or ""
                )
                and (
                    str(
                        (plan.get("instrumentation") or {}).get("script")
                        or (plan.get("instrumentation") or {}).get("patch")
                        or (plan.get("instrumentation") or {}).get("artifact")
                        or ""
                    )
                    in str(
                        (plan.get("actions") or {})
                        .get("compile_vulnerable", {})
                        .get("command")
                        or ""
                    )
                    or Path(
                        str(
                            (plan.get("instrumentation") or {}).get("script")
                            or (plan.get("instrumentation") or {}).get("patch")
                            or (plan.get("instrumentation") or {}).get("artifact")
                            or ""
                        )
                    ).name
                    in str(
                        (plan.get("actions") or {})
                        .get("compile_vulnerable", {})
                        .get("command")
                        or ""
                    )
                )
            ),
        },
        "errors": errors,
    }
    _write(out_path, execution)
    report = {
        "schema_version": EXECUTION_VERSION,
        "sample_id": manifest.get("sample_id"),
        "language": manifest.get("language"),
        "backend_id": manifest.get("backend_id"),
        "probe_execution_verified": not errors,
        "status": "verified" if not errors else "blocked",
        "errors": errors,
        "execution": str(out_path),
        "plan_sha256": execution["plan_sha256"],
    }
    _write(report_path, report)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--result-dir", type=Path, required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--report-out", type=Path, required=True)
    args = parser.parse_args(argv)
    report = execute_plan(args.result_dir, args.plan, args.out, args.report_out)
    return 0 if report["probe_execution_verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
