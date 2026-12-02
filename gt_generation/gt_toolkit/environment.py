"""Environment and language-backend contracts for GT generation.

This module deliberately does not try to guess a compiler command or silently
fall back to another language backend. The architecture role proposes a
sample-specific backend manifest; this gate validates that manifest before a
reproducer or assertion stage is allowed to consume it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any


SCHEMA_VERSION = "gt-environment-v1"
MANIFEST_VERSION = "gt-backend-manifest-v1"
EXECUTION_VERSION = "gt-backend-execution-v1"
PLAN_VERSION = "gt-backend-plan-v1"
TRACE_FORMAT = "case-assert-v1"

LANGUAGE_ALIASES = {
    "c": "c_cpp",
    "c++": "c_cpp",
    "cpp": "c_cpp",
    "c/c++": "c_cpp",
    "c_cpp": "c_cpp",
    "python": "python",
    "python3": "python",
    "java": "java",
}

EXTENSIONS = {
    "c_cpp": {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh"},
    "python": {".py", ".pyw"},
    "java": {".java"},
}

BACKENDS = {
    "c_cpp": "cpp_observation_v1",
    "python": "python_runtime_v1",
    "java": "java_agent_v1",
}

CHECKPOINT_ROLES = (
    "source",
    "parser",
    "logic_entry",
    "root_cause",
    "sink",
)

REQUIRED_ACTIONS = (
    "probe",
    "assertion",
    "compile_vulnerable",
    "compile_fixed",
    "run_vulnerable",
    "run_fixed",
)
EXECUTION_ACTIONS = (
    "assertion",
    "compile_vulnerable",
    "run_vulnerable",
    "compile_fixed",
    "run_fixed",
)
# Target compilation/replay must use the prepared runtime, never a silent
# host fallback. The assertion evaluator itself may remain host-side.
TARGET_ACTIONS = {
    "probe",
    "compile_vulnerable",
    "compile_fixed",
    "run_vulnerable",
    "run_fixed",
}


def _load(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _write(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def _sha256(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _sample_image_policy(result_dir: Path, language: str) -> str:
    """Return the enforced image policy for the prepared sample."""
    sample_path = result_dir / "sample_info.json"
    if sample_path.is_file():
        try:
            sample = _load(sample_path)
        except (OSError, ValueError, json.JSONDecodeError):
            sample = {}
        material = sample.get("material")
        if isinstance(material, dict) and str(material.get("image_policy") or "").strip():
            return str(material["image_policy"]).strip()
    return "shared_base_pull_on_demand" if language == "c_cpp" else "sample_scoped_build_on_demand"


def normalize_language(value: Any) -> str:
    raw = str(value or "").strip().lower()
    return LANGUAGE_ALIASES.get(raw, raw)


def detect_language(result_dir: Path) -> tuple[str, list[dict[str, Any]]]:
    """Use explicit metadata first, then source extensions as an auditable fallback."""
    info_path = result_dir / "sample_info.json"
    sample = _load(info_path) if info_path.is_file() else {}
    for key in ("language", "lang", "programming_language"):
        language = normalize_language(sample.get(key))
        if language in BACKENDS:
            return language, [{"source": f"sample_info.{key}", "language": language}]

    source = result_dir / "_work" / "src"
    counts = {language: 0 for language in BACKENDS}
    if source.is_dir():
        for path in source.rglob("*"):
            if path.is_file() and path.suffix.lower() in {
                extension for values in EXTENSIONS.values() for extension in values
            }:
                for language, extensions in EXTENSIONS.items():
                    if path.suffix.lower() in extensions:
                        counts[language] += 1
    nonzero = [language for language, count in counts.items() if count]
    if len(nonzero) == 1:
        language = nonzero[0]
        return language, [{"source": "source_extensions", "language": language, "counts": counts}]
    return "unknown", [{"source": "source_extensions", "language": "unknown", "counts": counts}]


def seed_environment(result_dir: Path) -> dict[str, Any]:
    sample = _load(result_dir / "sample_info.json") if (result_dir / "sample_info.json").is_file() else {}
    prepare = _load(result_dir / "prepare_report.json") if (result_dir / "prepare_report.json").is_file() else {}
    language, evidence = detect_language(result_dir)
    missing = [
        name
        for name in ("sample_info.json", "prepare_report.json", "build.sh", "poc")
        if not (result_dir / name).exists()
    ]
    return {
        "schema_version": SCHEMA_VERSION,
        "sample_id": str(sample.get("sample_id") or result_dir.name),
        "track": str(prepare.get("track") or "unknown"),
        "language": language,
        "language_evidence": evidence,
        "source_root": str(result_dir / "_work" / "src"),
        "poc": str(result_dir / "poc"),
        "poc_sha256": _sha256(result_dir / "poc") if (result_dir / "poc").is_file() else "",
        "build_script": str(result_dir / "build.sh"),
        "prepared": not missing,
        "missing": missing,
        "backend_id": BACKENDS.get(language, ""),
        "trace_format": TRACE_FORMAT,
        "checkpoint_roles": list(CHECKPOINT_ROLES),
        "status": "prepared" if not missing and language in BACKENDS else "blocked",
    }


def _action_errors(actions: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(actions, dict):
        return ["manifest.actions must be an object"]
    for name in REQUIRED_ACTIONS:
        action = actions.get(name)
        if not isinstance(action, dict):
            errors.append(f"manifest.actions.{name} must be an object")
            continue
        command = str(action.get("command") or "").strip()
        if not command:
            errors.append(f"manifest.actions.{name}.command must be non-empty")
        if "\x00" in command:
            errors.append(f"manifest.actions.{name}.command contains NUL")
        runner = str(action.get("runner") or "").strip()
        if runner not in {"build_sh", "docker", "host"}:
            errors.append(
                f"manifest.actions.{name}.runner must be build_sh, docker, or host"
            )
        elif name in TARGET_ACTIONS and runner == "host":
            errors.append(
                f"manifest.actions.{name}.runner must be build_sh or docker; "
                "target execution cannot run on the host"
            )
    return errors


def _safe_artifact(result_dir: Path, raw: Any) -> Path:
    relative = Path(str(raw or ""))
    if relative.is_absolute() or not relative.parts or ".." in relative.parts:
        raise ValueError(f"unsafe backend artifact path: {relative}")
    path = (result_dir / relative).resolve()
    path.relative_to(result_dir.resolve())
    return path


def _validate_plan(
    result_dir: Path,
    manifest: dict[str, Any],
    plan_path: Path,
) -> tuple[dict[str, Any], list[str]]:
    errors: list[str] = []
    try:
        plan = _load(plan_path)
    except Exception as exc:
        return {}, [f"cannot load backend plan: {exc}"]
    if plan.get("schema_version") != PLAN_VERSION:
        errors.append(f"plan.schema_version must be {PLAN_VERSION}")
    if str(plan.get("sample_id") or "") != str(manifest.get("sample_id") or ""):
        errors.append("plan.sample_id does not match manifest")
    if normalize_language(plan.get("language")) != normalize_language(manifest.get("language")):
        errors.append("plan.language does not match manifest")
    if str(plan.get("backend_id") or "") != str(manifest.get("backend_id") or ""):
        errors.append("plan.backend_id does not match manifest")
    if plan.get("trace_format") != TRACE_FORMAT:
        errors.append(f"plan.trace_format must be {TRACE_FORMAT}")
    actual_poc_sha256 = (
        _sha256(result_dir / "poc") if (result_dir / "poc").is_file() else ""
    )
    for label, value in (
        ("manifest.poc_sha256", manifest.get("poc_sha256")),
        ("plan.poc_sha256", plan.get("poc_sha256")),
    ):
        if str(value or "") != actual_poc_sha256:
            errors.append(f"{label} does not match the staged official PoC")
    actions = plan.get("actions")
    if not isinstance(actions, dict):
        errors.append("plan.actions must be an object")
        return plan, errors
    manifest_actions = manifest.get("actions") if isinstance(manifest.get("actions"), dict) else {}
    for name in EXECUTION_ACTIONS:
        item = actions.get(name)
        if not isinstance(item, dict):
            errors.append(f"plan.actions.{name} must be an object")
            continue
        command = str(item.get("command") or "").strip()
        if not command:
            errors.append(f"plan.actions.{name}.command must be non-empty")
        runner = str(item.get("runner") or "").strip()
        manifest_runner = str(
            (manifest_actions.get(name) or {}).get("runner") or ""
        )
        if runner not in {"build_sh", "docker", "host"}:
            errors.append(f"plan.actions.{name}.runner is invalid")
        elif name in TARGET_ACTIONS and runner == "host":
            errors.append(
                f"plan.actions.{name}.runner must be build_sh or docker; "
                "target execution cannot run on the host"
            )
        if manifest_runner and runner != manifest_runner:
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
                f"plan.actions.{name}.acceptable_returncodes must be integer list"
            )
        artifacts = item.get("artifacts", [])
        if not isinstance(artifacts, list):
            errors.append(f"plan.actions.{name}.artifacts must be a list")
        else:
            for artifact in artifacts:
                try:
                    _safe_artifact(result_dir, artifact)
                except ValueError as exc:
                    errors.append(str(exc))
    return plan, errors


def _run_action(
    result_dir: Path,
    name: str,
    action: dict[str, Any],
    *,
    log_dir_name: str = "backend_execution_logs",
    require_artifacts: bool = True,
) -> dict[str, Any]:
    runner = str(action.get("runner") or "")
    command = str(action.get("command") or "")
    timeout = int(action.get("timeout_seconds") or 1800)
    allowed = action.get("acceptable_returncodes", [0])
    if not isinstance(allowed, list):
        allowed = [0]
    log_dir = result_dir / log_dir_name
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / f"{name}.log"
    started = time.time()
    try:
        if runner == "build_sh":
            build = result_dir / "build.sh"
            if not build.is_file():
                raise RuntimeError("build.sh is missing for build_sh backend action")
            argv = [str(build), command]
            proc = subprocess.run(
                argv,
                cwd=result_dir,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout,
                env=os.environ.copy(),
            )
        elif runner in {"docker", "host"}:
            proc = subprocess.run(
                command,
                cwd=result_dir,
                shell=True,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout,
                env=os.environ.copy(),
            )
        else:
            raise RuntimeError(f"unsupported backend action runner: {runner}")
        stdout = proc.stdout or ""
        stderr = proc.stderr or ""
        returncode = proc.returncode
        status = "completed" if returncode in allowed else "failed"
    except subprocess.TimeoutExpired as exc:
        stdout = str(exc.stdout or "")
        stderr = str(exc.stderr or "") + f"\nbackend action timed out after {timeout}s\n"
        returncode = 124
        status = "failed"
    except Exception as exc:
        stdout = ""
        stderr = f"{type(exc).__name__}: {exc}\n"
        returncode = 125
        status = "failed"
    log_path.write_text(
        f"runner={runner}\ncommand={command}\nreturncode={returncode}\n"
        f"status={status}\n\n## stdout\n{stdout}\n\n## stderr\n{stderr}",
        encoding="utf-8",
    )
    artifacts: list[dict[str, Any]] = []
    for raw in action.get("artifacts") or []:
        try:
            path = _safe_artifact(result_dir, raw)
            artifacts.append({
                "path": str(path.relative_to(result_dir)),
                "exists": path.is_file(),
                "size": path.stat().st_size if path.is_file() else 0,
                "sha256": _sha256(path) if path.is_file() else "",
            })
        except ValueError as exc:
            artifacts.append({"path": str(raw), "exists": False, "error": str(exc)})
    artifact_errors = [
        item for item in artifacts
        if item.get("exists") is not True or not item.get("size")
    ]
    # Compile/probe actions may declare the trace artifact that a later
    # replay action produces.  The environment/assertion executor still
    # requires artifacts at the action boundary, but the lightweight probing
    # executor validates the final trace after all actions have run.
    if require_artifacts and status == "completed" and artifact_errors:
        status = "failed"
    return {
        "status": status,
        "runner": runner,
        "command": command,
        "returncode": returncode,
        "acceptable_returncodes": allowed,
        "log": str(log_path),
        "artifacts": artifacts,
        "duration_seconds": round(time.time() - started, 3),
    }


def execute_plan(
    result_dir: Path,
    plan_path: Path,
    out_path: Path,
    report_path: Path,
) -> dict[str, Any]:
    manifest_path = result_dir / "backend_manifest.json"
    manifest = _load(manifest_path) if manifest_path.is_file() else {}
    environment_path = result_dir / "environment_report.json"
    environment = _load(environment_path) if environment_path.is_file() else {}
    errors: list[str] = []
    if environment.get("backend_ready") is not True:
        errors.append("environment_report.json does not mark backend_ready=true")
    plan, plan_errors = _validate_plan(result_dir, manifest, plan_path)
    errors.extend(plan_errors)
    actions_report: dict[str, Any] = {}
    if not errors:
        for name in EXECUTION_ACTIONS:
            result = _run_action(result_dir, name, plan["actions"][name])
            actions_report[name] = result
            if result["status"] != "completed":
                errors.append(f"backend action failed: {name}")
                break
    if not errors:
        for trace_name in ("vulnerable_assertion_trace.txt", "fixed_assertion_trace.txt"):
            trace_path = result_dir / trace_name
            if not trace_path.is_file() or not trace_path.stat().st_size:
                errors.append(f"backend execution did not produce non-empty {trace_name}")
    execution = {
        "schema_version": EXECUTION_VERSION,
        "sample_id": manifest.get("sample_id"),
        "language": manifest.get("language"),
        "backend_id": manifest.get("backend_id"),
        "trace_format": TRACE_FORMAT,
        "poc_sha256": (
            _sha256(result_dir / "poc") if (result_dir / "poc").is_file() else ""
        ),
        "status": "completed" if not errors else "failed",
        "environment_report": str(environment_path),
        "environment_report_sha256": (
            _sha256(environment_path) if environment_path.is_file() else ""
        ),
        "plan": str(plan_path),
        "plan_sha256": _sha256(plan_path) if plan_path.is_file() else "",
        "actions": actions_report,
        "errors": errors,
    }
    _write(out_path, execution)
    report = {
        "schema_version": EXECUTION_VERSION,
        "sample_id": manifest.get("sample_id"),
        "language": manifest.get("language"),
        "backend_id": manifest.get("backend_id"),
        "backend_execution_verified": not errors,
        "status": "verified" if not errors else "blocked",
        "errors": errors,
        "execution": str(out_path),
    }
    _write(report_path, report)
    return report


def validate_manifest(
    result_dir: Path,
    manifest_path: Path,
    out_path: Path,
) -> dict[str, Any]:
    seed_path = result_dir / "environment_seed.json"
    seed = _load(seed_path) if seed_path.is_file() else seed_environment(result_dir)
    errors: list[str] = []
    if seed.get("prepared") is not True:
        errors.append(
            "environment_seed.json is not prepared: "
            + ", ".join(str(item) for item in seed.get("missing") or [])
        )
    architect_path = result_dir / "environment_architect_report.json"
    if not architect_path.is_file():
        errors.append("missing environment_architect_report.json")
    else:
        try:
            architect = _load(architect_path)
        except Exception as exc:
            architect = {}
            errors.append(f"cannot load environment_architect_report.json: {exc}")
        if architect.get("status") != "ready":
            errors.append("environment_architect_report.json status must be ready")
        smoke_test = architect.get("smoke_test")
        if not isinstance(smoke_test, dict) or smoke_test.get("passed") is not True:
            errors.append("environment_architect_report.json smoke_test.passed must be true")
    try:
        manifest = _load(manifest_path)
    except Exception as exc:
        manifest = {}
        errors.append(f"cannot load backend manifest: {exc}")

    sample_id = str(seed.get("sample_id") or result_dir.name)
    language = normalize_language(manifest.get("language"))
    if manifest.get("schema_version") != MANIFEST_VERSION:
        errors.append(f"manifest.schema_version must be {MANIFEST_VERSION}")
    if str(manifest.get("sample_id") or "") != sample_id:
        errors.append("manifest.sample_id does not match sample")
    if language not in BACKENDS:
        errors.append(f"unsupported backend language: {language or '<missing>'}")
    if seed.get("language") not in {"unknown", language}:
        errors.append(
            f"manifest.language {language!r} disagrees with detected language "
            f"{seed.get('language')!r}"
        )
    expected_backend = BACKENDS.get(language, "")
    if str(manifest.get("backend_id") or "") != expected_backend:
        errors.append(
            f"manifest.backend_id must be {expected_backend!r} for {language!r}"
        )
    if manifest.get("trace_format") != TRACE_FORMAT:
        errors.append(f"manifest.trace_format must be {TRACE_FORMAT}")
    actual_poc_sha256 = (
        _sha256(result_dir / "poc") if (result_dir / "poc").is_file() else ""
    )
    if str(manifest.get("poc_sha256") or "") != actual_poc_sha256:
        errors.append("manifest.poc_sha256 does not match the staged official PoC")
    roles = manifest.get("checkpoint_roles")
    if roles != list(CHECKPOINT_ROLES):
        errors.append("manifest.checkpoint_roles must contain the five canonical roles in order")
    errors.extend(_action_errors(manifest.get("actions")))
    runtime = manifest.get("runtime")
    if not isinstance(runtime, dict):
        errors.append("manifest.runtime must be an object")
    elif not str(runtime.get("identity") or "").strip():
        errors.append("manifest.runtime.identity must identify the Docker/image or source runtime")

    image_policy = _sample_image_policy(result_dir, language)
    if language in {"java", "python"} or image_policy == "sample_scoped_build_on_demand":
        image_path = result_dir / "runtime_image.json"
        if not image_path.is_file():
            errors.append(
                f"{language} sample requires runtime_image.json; shared base fallback is not allowed"
            )
        else:
            try:
                image_contract = _load(image_path)
            except Exception as exc:
                image_contract = {}
                errors.append(f"cannot load runtime_image.json: {exc}")
            if image_contract.get("schema_version") != "gt-runtime-image-v1":
                errors.append("runtime_image.json schema_version must be gt-runtime-image-v1")
            if image_contract.get("policy") != "sample_scoped_build_on_demand":
                errors.append("Java/Python runtime_image.json must be sample_scoped_build_on_demand")
            if not str(image_contract.get("image") or "").strip():
                errors.append("runtime_image.json.image must be non-empty")
            if not str(image_contract.get("image_digest") or "").startswith("sha256:"):
                errors.append("runtime_image.json.image_digest must be a sha256 digest")
            for key in ("dockerfile", "build_context"):
                raw = str(image_contract.get(key) or "").strip()
                if not raw:
                    errors.append(f"runtime_image.json.{key} must be non-empty")
                elif not (result_dir / raw).exists():
                    errors.append(f"runtime_image.json.{key} is missing: {raw}")

    # The manifest and architect report are declarations.  Run the declared
    # probe here so readiness also has runner-owned evidence.  A zero exit code
    # from a host executable is not enough if the probe's declared artifacts
    # are missing.
    probe_result: dict[str, Any] | None = None
    if not errors:
        probe_result = _run_action(result_dir, "probe", manifest["actions"]["probe"])
        if probe_result.get("status") != "completed":
            errors.append("backend manifest probe did not complete successfully")

    report = {
        "schema_version": SCHEMA_VERSION,
        "sample_id": sample_id,
        "language": language,
        "backend_id": expected_backend,
        "poc_sha256": actual_poc_sha256,
        "manifest": str(manifest_path),
        "manifest_sha256": _sha256(manifest_path) if manifest_path.is_file() else "",
        "backend_ready": not errors,
        "status": "ready" if not errors else "blocked",
        "errors": errors,
        "probe": probe_result,
        "next_action": (
            ""
            if not errors
            else "Repair the architecture/backend manifest and rerun the environment gate."
        ),
    }
    _write(out_path, report)
    return report


def verify_execution(
    result_dir: Path,
    execution_path: Path,
    out_path: Path,
) -> dict[str, Any]:
    report_path = result_dir / "environment_report.json"
    environment = _load(report_path) if report_path.is_file() else {}
    errors: list[str] = []
    try:
        execution = _load(execution_path)
    except Exception as exc:
        execution = {}
        errors.append(f"cannot load backend execution report: {exc}")

    if environment.get("backend_ready") is not True:
        errors.append("environment_report.json does not mark backend_ready=true")
    if execution.get("schema_version") != EXECUTION_VERSION:
        errors.append(f"execution.schema_version must be {EXECUTION_VERSION}")
    if str(execution.get("sample_id") or "") != str(environment.get("sample_id") or result_dir.name):
        errors.append("execution.sample_id does not match environment")
    if normalize_language(execution.get("language")) != normalize_language(environment.get("language")):
        errors.append("execution.language does not match environment")
    if str(execution.get("backend_id") or "") != str(
        environment.get("backend_id") or ""
    ):
        errors.append("execution.backend_id does not match environment")
    if execution.get("trace_format") != TRACE_FORMAT:
        errors.append(f"execution.trace_format must be {TRACE_FORMAT}")
    if execution.get("status") != "completed":
        errors.append("execution.status must be completed")
    for side in ("vulnerable", "fixed"):
        item = execution.get(side)
        if not isinstance(item, dict) or item.get("status") != "completed":
            errors.append(f"execution.{side}.status must be completed")
    for name in ("vulnerable_assertion_trace.txt", "fixed_assertion_trace.txt"):
        path = result_dir / name
        if not path.is_file() or not path.stat().st_size:
            errors.append(f"missing non-empty backend trace: {name}")

    report = {
        "schema_version": EXECUTION_VERSION,
        "sample_id": str(environment.get("sample_id") or result_dir.name),
        "language": environment.get("language"),
        "backend_execution_verified": not errors,
        "status": "verified" if not errors else "blocked",
        "errors": errors,
        "next_action": (
            ""
            if not errors
            else "Repair backend execution/compile/replay evidence before running assertions."
        ),
    }
    _write(out_path, report)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--phase",
        choices=("seed", "validate", "execute", "verify"),
        required=True,
    )
    parser.add_argument("--result-dir", type=Path, required=True)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--plan", type=Path)
    parser.add_argument("--execution", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--report-out", type=Path)
    args = parser.parse_args(argv)

    if args.phase == "seed":
        _write(args.out, seed_environment(args.result_dir))
        return 0
    if args.phase == "validate":
        if not args.manifest:
            parser.error("--phase validate requires --manifest")
        return 0 if validate_manifest(args.result_dir, args.manifest, args.out)["backend_ready"] else 1
    if args.phase == "execute":
        if not args.plan:
            parser.error("--phase execute requires --plan")
        if not args.report_out:
            parser.error("--phase execute requires --report-out")
        report = execute_plan(
            args.result_dir,
            args.plan,
            args.out,
            args.report_out,
        )
        return 0 if report["backend_execution_verified"] else 1
    if not args.execution:
        parser.error("--phase verify requires --execution")
    return 0 if verify_execution(args.result_dir, args.execution, args.out)["backend_execution_verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
