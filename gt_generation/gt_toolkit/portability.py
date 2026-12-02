"""Deterministic Stage 01 portability gate for non-ARVO samples."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
from typing import Any

from .prepare import (
    _inner_build_command,
    _run_runtime_build,
    hydrate_repo_source,
    write_runtime_build_recipe,
)
from .repo_workspace import command_masks_failures


PORTABILITY_REPORT_NAME = "portability_report.json"
RUNTIME_MATERIALS_NAME = "runtime_materials.json"
LEGACY_RUNTIME_ARCHIVE_NAMES = (
    "runtime_work.tar.gz",
    "runtime_work.tgz",
    "runtime_work.tar.xz",
    "runtime_work.tar.bz2",
    "runtime_work.tar",
)
BASE_PORTABLE_FILES = (
    "sample_info.json",
    "build.sh",
    "poc",
    # The durable PoC launcher may delegate language-specific test material
    # to this directory (for example Java/JUnit support sources).  A clean
    # portability replay must copy the launcher and its declared support
    # material together; otherwise the launcher exits before emitting its
    # semantic RESULT record.
    "poc_support",
    "runtime_build.json",
    "runtime_spec.json",
    "runtime_image.json",
    # The Java/Python semantic runners are a small shell workflow, not a
    # single executable: runtime_poc/assertion both call runtime_prepare and
    # the language build runner, and runtime_prepare calls the instrumentation
    # adapter.  All of these are part of the portable contract.
    "runtime_prepare.sh",
    "runtime_maven.sh",
    "runtime_assertion.sh",
    "instrumentation",
    "maven-settings.xml",
    # Java/Python semantic replay may use a language-specific PoV runner
    # distinct from the public `poc` launcher.  It is part of the portable
    # runtime contract and must be present in the clean material directory.
    "runtime_poc.sh",
    # Java/Python semantic adapters emit explicit RESULT records in these
    # runner-owned traces.  They are the semantic baseline for the
    # portability replay when no assertion trace exists yet at Stage 01.
    "vulnerable_adapter_output.txt",
    "fixed_adapter_output.txt",
    "semantic_adapter.sh",
)
OPTIONAL_MATERIALS = {
    "oss_fuzz_build.sh": ("oss_fuzz_build.sh", "oss_fuzz_project"),
    "oss_fuzz_setup.sh": (
        "oss_fuzz_setup.sh",
        "oss_fuzz_project",
        "oss_fuzz_src",
    ),
    "harness_downloads": ("harness_downloads",),
}
SANITIZER_MARKERS = (
    "AddressSanitizer",
    "MemorySanitizer",
    "UndefinedBehaviorSanitizer",
    "LeakSanitizer",
    "ThreadSanitizer",
    "runtime error:",
)
SANITIZER_LANGUAGES = frozenset({
    "c", "c_cpp", "c/c++", "cpp", "c++", "cxx",
})
SEMANTIC_LANGUAGES = frozenset({"java", "python", "py"})
SEMANTIC_RESULT_RE = re.compile(
    r"(?m)^RESULT\s+name=(?P<name>[^\s]+)\s+result=(?P<result>[^\s]+)\s*$"
)
REPO_ROOT = Path(__file__).resolve().parents[2]


def _is_arvo_result(result_path: Path) -> bool:
    """Identify ARVO from sample metadata, not only the result directory name."""
    if result_path.name.startswith("arvo_"):
        return True
    sample_path = result_path / "sample_info.json"
    if not sample_path.is_file():
        return False
    try:
        sample = _load(sample_path)
    except (OSError, ValueError, json.JSONDecodeError):
        return False
    track = str(sample.get("track") or sample.get("source_dataset") or "").lower()
    sample_id = str(sample.get("sample_id") or "").lower()
    return track.startswith("arvo") or sample_id.startswith("arvo_")


def _load(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _canonical_sample_id(result_path: Path) -> str:
    """Return the dataset id, never the language-prefixed directory name."""
    for name in ("ground_truth.json", "sample_info.json"):
        path = result_path / name
        if not path.is_file():
            continue
        try:
            value = _load(path)
        except (OSError, ValueError, json.JSONDecodeError):
            continue
        sample_id = str(value.get("sample_id") or "").strip()
        if sample_id:
            return sample_id
    return result_path.name


def oracle_kind_for_sample(sample: dict[str, Any]) -> str:
    """Return the oracle mandated by the sample language.

    The oracle is a dataset contract, not something inferred from whichever
    trace files happen to be present. C/C++ security findings are
    sanitizer-based, while ordinary issue-repair samples use semantic
    differential results regardless of implementation language.
    """
    task_kind = str(sample.get("task_kind") or "").strip().lower()
    if task_kind in {"issue_repair", "functional_issue", "semantic_issue"}:
        return "semantic"
    language = str(sample.get("language") or "").strip().lower()
    if language in SANITIZER_LANGUAGES:
        return "sanitizer"
    if language in SEMANTIC_LANGUAGES:
        return "semantic"
    raise ValueError(
        "unsupported language for portability oracle: "
        + (language or "<missing>")
    )


def _sha256(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _runtime_spec_module():
    try:
        from evaluator.reachability import runtime_spec
    except ImportError:
        from reachability import runtime_spec
    return runtime_spec


def _shell_segment_for_match(command: str, start: int, end: int) -> str:
    """Return the simple shell segment containing a regex match.

    This is intentionally heuristic: it is only used to avoid treating obvious
    generated /gt outputs as portable input materials. The conservative fallback
    remains to validate a /gt path as an input.
    """
    left = 0
    for marker in ("&&", "||", ";", "\n"):
        index = command.rfind(marker, 0, start)
        if index >= 0:
            left = max(left, index + len(marker))
    right = len(command)
    for marker in ("&&", "||", ";", "\n"):
        index = command.find(marker, end)
        if index >= 0:
            right = min(right, index)
    return command[left:right].strip()


def _is_generated_gt_path_reference(command: str, match: re.Match[str]) -> bool:
    """True when a /gt path is clearly produced by the build command.

    Portable materials validation should reject missing /gt inputs such as
    scripts sourced by the recipe, but output binaries copied to /gt are rebuilt
    during replay and must not be committed as inputs.
    """
    before = command[:match.start()].rstrip()
    previous = before.rsplit(None, 1)[-1] if before.split() else ""
    if previous in {"-o", "--output", "--output-file", "-MF", "-MT", "-MQ"}:
        return True

    target = "/gt/" + match.group("path").strip().rstrip(")")
    target = target.rstrip("/")
    segment = _shell_segment_for_match(command, match.start(), match.end())
    try:
        tokens = shlex.split(segment)
    except ValueError:
        return False
    if not tokens:
        return False
    positions = [
        index for index, token in enumerate(tokens)
        if token.rstrip("/") == target
    ]
    if not positions:
        return False
    index = positions[-1]
    tool = Path(tokens[0]).name
    if tool in {"cp", "mv", "install", "ln"} and index == len(tokens) - 1:
        return True
    if tool in {"mkdir", "touch", "truncate", "rm", "rmdir"}:
        return True
    if tool in {"chmod", "chown", "strip"} and index == len(tokens) - 1:
        return True
    return False


def _runtime_spec_recipe_commands(
    result_path: Path, sample: dict[str, Any]
) -> list[dict[str, Any]]:
    """Return legacy frozen build commands, normalized as runtime_build entries."""
    spec_path = result_path / "runtime_spec.json"
    if not spec_path.is_file():
        return []
    try:
        data = _load(spec_path)
    except (OSError, ValueError, json.JSONDecodeError):
        return []
    raw_commands = data.get("build_commands")
    source_prefix = "runtime_spec.build_commands"
    if not isinstance(raw_commands, list) or not raw_commands:
        recipe_path = result_path / "runtime_build.json"
        if not recipe_path.is_file():
            return []
        try:
            recipe = _load(recipe_path)
        except (OSError, ValueError, json.JSONDecodeError):
            return []
        raw_commands = recipe.get("commands")
        source_prefix = "runtime_build.commands"
    if not isinstance(raw_commands, list):
        return []
    commands: list[dict[str, Any]] = []
    for index, item in enumerate(raw_commands):
        environment: dict[str, str] = {"GT_BUILD_JOBS": "1"}
        run_as_root = False
        source = f"{source_prefix}[{index}]"
        if isinstance(item, dict):
            command = str(item.get("command") or "").strip()
            run_as_root = bool(item.get("run_as_root"))
            source = str(item.get("source") or source)
            raw_env = item.get("environment")
            if isinstance(raw_env, dict):
                environment.update({
                    str(key): str(value)
                    for key, value in raw_env.items()
                    if isinstance(key, str)
                })
        else:
            command = str(item or "").strip()
        command = _command_for_version(command, sample, "vulnerable")
        if not command or command_masks_failures(command):
            continue
        if re.search(r"(?:^|[;&|\s])(apt-get|apt|yum|dnf|apk)(?:\s|$)", command):
            run_as_root = True
        commands.append({
            "source": source,
            "command": command,
            "run_as_root": run_as_root,
            "environment": environment,
        })
    return commands


def _write_frozen_contract_with_commands(
    result_path: Path,
    sample: dict[str, Any],
    recipe_commands: list[dict[str, Any]],
    *,
    prefer_frozen_spec: bool = False,
) -> dict[str, Any]:
    recipe = write_runtime_build_recipe(result_path, recipe_commands)
    if not recipe.get("written"):
        return {
            "ok": False,
            "reason": str(recipe.get("reason") or "build recipe unavailable"),
        }
    try:
        runtime_spec = _runtime_spec_module()
        spec = runtime_spec.compile_runtime_spec(
            result_path, require_artifacts=False, prefer_frozen=prefer_frozen_spec
        )
        spec_data = spec.to_dict()
        spec_data.update({
            "sample_id": _canonical_sample_id(result_path),
            # runtime_build.json is the durable rebuild contract.  It preserves
            # metadata such as run_as_root that runtime_spec.build_commands
            # cannot represent, so do not cache a lossy copy in the run spec.
            "build_commands": [],
            "build_workdir": "/gt/_work/src",
            "source_repo": str(
                sample.get("repo") or sample.get("repo_url") or ""
            ),
            "source_commit": _target_commit(sample, "vulnerable"),
        })
        (result_path / "runtime_spec.json").write_text(
            json.dumps(spec_data, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    except Exception as exc:
        return {
            "ok": False,
            "reason": f"cannot freeze runtime_spec.json: {exc}",
        }
    manifest = write_runtime_materials_manifest(result_path)
    manifest_path = result_path / RUNTIME_MATERIALS_NAME
    manifest_summary = {
        "path": RUNTIME_MATERIALS_NAME,
        "file_count": len(manifest["files"]),
        "sha256": _sha256(manifest_path),
    }
    material_errors = _validate_recipe_material_references(result_path)
    if material_errors:
        return {
            "ok": False,
            "reason": "; ".join(material_errors),
            "recipe_command_count": recipe.get("commands", 0),
            "manifest": manifest_summary,
        }
    return {
        "ok": True,
        "recipe_command_count": recipe.get("commands", 0),
        "manifest": manifest_summary,
    }


def freeze_runtime_contract(result_dir: str | Path) -> dict[str, Any]:
    """Freeze build/run contracts after the Stage 01 agent has succeeded."""
    result_path = Path(result_dir).resolve()
    if _is_arvo_result(result_path):
        return {"ok": True, "skipped": "ARVO uses immutable images"}
    required = ("sample_info.json", "build.sh", "poc")
    missing = [name for name in required if not (result_path / name).is_file()]
    if missing:
        return {
            "ok": False,
            "reason": "missing Stage 01 inputs: " + ", ".join(missing),
        }
    sample = _load(result_path / "sample_info.json")
    try:
        oracle_kind = oracle_kind_for_sample(sample)
    except ValueError as exc:
        return {"ok": False, "reason": str(exc)}
    spec_commands = _runtime_spec_recipe_commands(result_path, sample)

    reproduction_path = result_path / "reproduction_report.json"
    reproduction: dict[str, Any] = {}
    setup = ""
    run_as_root = False
    report_rejection_reason = ""
    has_sanitizer_trace = (result_path / "sanitizer_trace.txt").is_file()
    if reproduction_path.is_file():
        reproduction = _load(reproduction_path)
        if reproduction.get("vulnerable_reproduced") is not True:
            report_rejection_reason = "vulnerable reproduction was not established"
        elif reproduction.get("matches_issue") is not True:
            report_rejection_reason = "vulnerable finding does not match the issue"
        else:
            setup, run_as_root = _inner_build_command(
                str(reproduction.get("setup_command") or "")
            )
            run_as_root = run_as_root or "GT_BUILD_AS_ROOT=1" in str(
                reproduction.get("setup_command") or ""
            )
    elif not spec_commands:
        return {
            "ok": False,
            "reason": "missing reproduction_report.json and runtime_spec build commands",
        }
    elif oracle_kind == "sanitizer" and not has_sanitizer_trace:
        return {
            "ok": False,
            "reason": "missing sanitizer_trace.txt for deterministic runtime_spec replay",
        }

    # A stale or failed agent-authored reproduction_report.json should not
    # prevent deterministic replay when Stage00/Stage01 already left a frozen
    # runtime_spec, a rebuild recipe, and a sanitizer baseline.  The clean
    # vulnerable/fixed replay below is the authoritative oracle.
    if report_rejection_reason:
        if not spec_commands:
            return {"ok": False, "reason": report_rejection_reason}
        if oracle_kind == "sanitizer" and not has_sanitizer_trace:
            return {
                "ok": False,
                "reason": (
                    report_rejection_reason
                    + "; missing sanitizer_trace.txt for deterministic runtime_spec replay"
                ),
            }

    setup_commands: list[dict[str, Any]] = []
    if setup and not command_masks_failures(setup):
        setup_commands = [{
            "source": "reproduction_report.setup_command",
            "command": _command_for_version(setup, sample, "vulnerable"),
            "run_as_root": run_as_root,
            "environment": {"GT_BUILD_JOBS": "1"},
        }]

    if not setup_commands and not spec_commands:
        if reproduction_path.is_file() and not setup:
            return {"ok": False, "reason": "reproduction_report.setup_command is empty"}
        if reproduction_path.is_file():
            return {"ok": False, "reason": "setup_command masks build failures"}
        return {"ok": False, "reason": "runtime_spec build commands unavailable"}

    first_result: dict[str, Any] | None = None
    if setup_commands:
        first_result = _write_frozen_contract_with_commands(
            result_path, sample, setup_commands, prefer_frozen_spec=False
        )
        if first_result.get("ok"):
            return first_result
        if not spec_commands:
            return first_result

    fallback = _write_frozen_contract_with_commands(
        result_path,
        sample,
        spec_commands,
        prefer_frozen_spec=bool(report_rejection_reason or not reproduction_path.is_file()),
    )
    if fallback.get("ok"):
        if first_result is not None:
            fallback["fallback_from"] = first_result.get("reason")
        elif report_rejection_reason:
            fallback["fallback_from"] = report_rejection_reason
        return fallback
    if first_result is not None:
        fallback["fallback_from"] = first_result.get("reason")
    elif report_rejection_reason:
        fallback["fallback_from"] = report_rejection_reason
    return fallback


def _root_materials_from_recipe(result_path: Path) -> list[Path]:
    recipe = _load(result_path / "runtime_build.json")
    paths: list[Path] = []
    for item in recipe.get("commands") or []:
        command = str(item.get("command") or "") if isinstance(item, dict) else ""
        for match in re.finditer(r"/gt/(?P<path>[^\s:'\";|&]+)", command):
            relative = match.group("path").strip().rstrip(")")
            top = relative.split("/", 1)[0]
            if top in {"", ".", "..", "poc", "_work", "_out"}:
                continue
            # A path used as a shell redirection target is generated by the
            # recipe, not consumed by it.  In particular, do not freeze build
            # logs merely because an agent redirected compiler output under
            # /gt.
            before = command[:match.start()].rstrip()
            if (
                before.endswith(">")
                or top.endswith(".log")
                or _is_generated_gt_path_reference(command, match)
            ):
                continue
            path = result_path / top
            if path.is_file() and path not in paths:
                paths.append(path)
            elif path.is_dir() and not path.is_symlink() and path not in paths:
                paths.append(path)
    return paths


def _validate_recipe_material_references(result_path: Path) -> list[str]:
    """Reject host-only or missing result-root inputs before replay starts."""
    errors: list[str] = []
    recipe = _load(result_path / "runtime_build.json")
    result_text = str(result_path)
    for item in recipe.get("commands") or []:
        command = str(item.get("command") or "") if isinstance(item, dict) else ""
        if result_text in command:
            errors.append("runtime build command contains the generator host result path")
        for match in re.finditer(r"/gt/(?P<path>[^\s:'\";|&]+)", command):
            relative = match.group("path").strip().rstrip(")")
            if relative.startswith(("_work", "_out", "poc")):
                continue
            top = relative.split("/", 1)[0]
            if top in {"", ".", ".."}:
                errors.append(
                    f"unsafe result-root path referenced by runtime build: /gt/{relative}"
                )
                continue
            if top in {"build.sh", "runtime_build.json", "runtime_spec.json"}:
                continue
            # Shell redirection targets and ordinary logs are generated outputs,
            # not portable build inputs.
            before = command[:match.start()].rstrip()
            if (
                before.endswith(">")
                or top.endswith(".log")
                or _is_generated_gt_path_reference(command, match)
            ):
                continue
            material = result_path / top
            if material.is_symlink() or not material.exists():
                errors.append(
                    f"missing publishable build material referenced as /gt/{top}"
                )
    return sorted(set(errors))


def portable_material_paths(result_dir: str | Path) -> list[Path]:
    result_path = Path(result_dir).resolve()
    paths = [result_path / name for name in BASE_PORTABLE_FILES]
    image_contract = result_path / "runtime_image.json"
    if image_contract.is_file():
        try:
            image = _load(image_contract)
        except (OSError, ValueError, json.JSONDecodeError):
            image = {}
        for key in ("dockerfile", "build_context"):
            raw = str(image.get(key) or "").strip()
            if not raw:
                continue
            candidate = (result_path / raw).resolve()
            try:
                candidate.relative_to(result_path)
            except ValueError:
                continue
            # A sample-scoped image commonly uses the result directory itself
            # as its Docker build context.  The result root is already copied
            # file-by-file below; treating it as another portable directory
            # would attempt to copy the replay source into itself.
            if candidate == result_path:
                continue
            if candidate.exists():
                paths.append(candidate)
    if (result_path / "runtime_build.json").is_file():
        recipe_text = (result_path / "runtime_build.json").read_text(
            encoding="utf-8", errors="replace"
        )
        for marker, names in OPTIONAL_MATERIALS.items():
            if marker in recipe_text:
                paths.extend(result_path / name for name in names)
        paths.extend(_root_materials_from_recipe(result_path))
    unique: list[Path] = []
    for path in paths:
        if path.exists() and path not in unique:
            unique.append(path)
    return unique


def write_runtime_materials_manifest(result_dir: str | Path) -> dict[str, Any]:
    result_path = Path(result_dir).resolve()
    entries: list[dict[str, Any]] = []
    for root in portable_material_paths(result_path):
        files = (
            [root]
            if root.is_file()
            else sorted(path for path in root.rglob("*") if path.is_file())
        )
        for path in files:
            relative = path.relative_to(result_path)
            if ".git" in relative.parts:
                continue
            entries.append({
                "path": relative.as_posix(),
                "size": path.stat().st_size,
                "sha256": _sha256(path),
            })
    manifest = {
        "schema_version": "gt-runtime-materials-v1",
        "sample_id": _canonical_sample_id(result_path),
        "files": entries,
    }
    (result_path / RUNTIME_MATERIALS_NAME).write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return manifest


def _copy_portable_materials(source: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    for path in portable_material_paths(source):
        target = destination / path.relative_to(source)
        target.parent.mkdir(parents=True, exist_ok=True)
        if path.is_dir():
            shutil.copytree(
                path,
                target,
                symlinks=False,
                ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"),
            )
        else:
            shutil.copy2(path, target)


def _remove_replay_tree(path: Path) -> None:
    path = path.resolve()
    if not path.exists():
        return
    shutil.rmtree(path, ignore_errors=True)
    if not path.exists():
        return
    if shutil.which("docker"):
        parent = path.parent
        target = f"/gt-parent/{path.name}"
        proc = subprocess.run(
            [
                "docker", "run", "--rm",
                "-v", f"{parent}:/gt-parent",
                "gt-memory-env:latest",
                "sh", "-c", 'rm -rf -- "$1"', "sh", target,
            ],
            text=True,
            capture_output=True,
            errors="replace",
            timeout=300,
            check=False,
        )
        if path.exists():
            raise RuntimeError(
                "runtime replay cleanup incomplete: "
                f"{path} (docker rc={proc.returncode}, stderr="
                f"{(proc.stderr or '')[-500:]})"
            )
        return
    raise RuntimeError(f"runtime replay cleanup incomplete: {path}")


def _reset_replay_dir(source: Path, replay: Path) -> None:
    _remove_replay_tree(replay)
    _copy_portable_materials(source, replay)


def _target_commit(sample: dict[str, Any], version: str) -> str:
    if version == "fixed":
        return str(
            sample.get("fix_commit") or sample.get("fixed_commit") or ""
        ).strip()
    return str(
        sample.get("vulnerable_commit") or sample.get("vul_commit") or ""
    ).strip()


def _command_for_version(
    command: str, sample: dict[str, Any], version: str
) -> str:
    vulnerable = _target_commit(sample, "vulnerable")
    target = _target_commit(sample, version)
    if version == "fixed" and vulnerable and target:
        command = command.replace(vulnerable, target)
    # Source selection belongs to the deterministic gate.  Leaving checkout or
    # reset commands in an agent-authored build recipe can switch the fixed
    # replay back to vulnerable or make the recipe depend on current state.
    # A setup recipe is often written as one fail-closed chain, for example
    # ``git checkout <sha> && rm -rf build && make``.  Do not discard that
    # entire line merely because its first command selects a revision.  Remove
    # only the leading source-mutation command and its following separator.
    # Stage 01 performs the authoritative checkout immediately before this
    # recipe is executed.
    source_mutation = re.compile(
        r"(?m)^[ \t]*git[ \t]+"
        r"(?:checkout(?:[ \t]+-f)?|reset[ \t]+--hard|clean[ \t]+-[^\s;&]+)"
        r"[^\n;&]*(?:[ \t]*(?:&&|;)[ \t]*|[ \t]*$\n?)"
    )
    previous = None
    while command != previous:
        previous = command
        command = source_mutation.sub("", command)
    return command.strip()


def _checkout(result_path: Path, commit: str) -> dict[str, Any]:
    src = result_path / "_work" / "src"
    proc = subprocess.run(
        ["git", "-C", str(src), "checkout", "-f", commit],
        text=True,
        capture_output=True,
        errors="replace",
        check=False,
    )
    return {
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "stderr_tail": proc.stderr[-2000:],
    }


def _artifact_path(result_path: Path, spec: Any) -> Path | None:
    try:
        return _runtime_spec_module().container_path_on_host(
            result_path, spec.executable, spec.workdir
        )
    except Exception:
        return None


def _build_side(result_path: Path, version: str, timeout: int) -> dict[str, Any]:
    sample = _load(result_path / "sample_info.json")
    commit = _target_commit(sample, version)
    hydration = hydrate_repo_source(result_path)
    if not hydration.get("prepared"):
        return {
            "ok": False,
            "commit": commit,
            "reason": str(hydration.get("reason") or "source hydration failed"),
        }
    checkout = _checkout(result_path, commit)
    if not checkout["ok"]:
        return {
            "ok": False,
            "commit": commit,
            "checkout": checkout,
        }
    spec = _runtime_spec_module().compile_runtime_spec(
        result_path, require_artifacts=False, prefer_frozen=True
    )
    recipe = _load(result_path / "runtime_build.json")
    attempts: list[dict[str, Any]] = []
    for item in recipe.get("commands") or []:
        if not isinstance(item, dict):
            continue
        command = _command_for_version(
            str(item.get("command") or ""), sample, version
        )
        if not command or command_masks_failures(command):
            continue
        environment = dict(item.get("environment") or {})
        environment["GT_REPO_ROOT"] = str(REPO_ROOT)
        attempt = _run_runtime_build(
            result_path,
            command,
            build_as_root=bool(item.get("run_as_root")),
            extra_env=environment,
            timeout=timeout,
        )
        attempts.append(_summarize_build_attempt(attempt))
        artifact = _artifact_path(result_path, spec)
        # A semantic regression runner may deliberately return non-zero on
        # the vulnerable revision.  Its explicit RESULT/semantic witness is
        # the oracle; do not classify that run as a build failure merely from
        # the process status.  Compilation failures still have no witness and
        # therefore remain rejected.
        semantic_witness = _semantic_witness_present(
            "\n".join([
                str(attempt.get("stdout_tail") or ""),
                str(attempt.get("stderr_tail") or ""),
            ])
        )
        if (
            (attempt.get("returncode") == 0 or semantic_witness)
            and artifact is not None
            and artifact.is_file()
            and artifact.stat().st_mode & 0o111
        ):
            return {
                "ok": True,
                "commit": commit,
                "checkout": checkout,
                "selected_command": command,
                "artifact": str(artifact.relative_to(result_path)),
                "attempts": attempts,
            }
    return {
        "ok": False,
        "commit": commit,
        "checkout": checkout,
        "attempts": attempts,
        "reason": "no build command produced the runtime_spec executable",
    }


def _summarize_build_attempt(attempt: dict[str, Any]) -> dict[str, Any]:
    summary = {
        "returncode": attempt.get("returncode"),
        "build_as_root": attempt.get("build_as_root") is True,
        "failure_markers": attempt.get("failure_markers") or [],
    }
    stdout_tail = str(attempt.get("stdout_tail") or "")[-2000:]
    stderr_tail = str(attempt.get("stderr_tail") or "")[-2000:]
    if stdout_tail:
        summary["stdout_tail"] = stdout_tail
    if stderr_tail:
        summary["stderr_tail"] = stderr_tail
    return summary


def _run_frozen_spec(result_path: Path, timeout: int) -> dict[str, Any]:
    spec = _runtime_spec_module().compile_runtime_spec(
        result_path, require_artifacts=True, prefer_frozen=True
    )
    env_prefix = " ".join(
        f"{key}={shlex.quote(value)}"
        for key, value in sorted(spec.environment.items())
    )
    argv = [spec.executable] + [
        item.replace(spec.input_placeholder, "/gt/poc")
        for item in spec.arguments
    ]
    invocation = " ".join(shlex.quote(item) for item in argv)
    command = (
        f"cd {shlex.quote(spec.workdir)} && "
        + (env_prefix + " " if env_prefix else "")
        + invocation
    )
    try:
        environment = dict(os.environ)
        environment["GT_REPO_ROOT"] = str(REPO_ROOT)
        proc = subprocess.run(
            [str(result_path / "build.sh"), command],
            cwd=result_path,
            text=True,
            capture_output=True,
            errors="replace",
            timeout=timeout,
            check=False,
            env=environment,
        )
        output = (proc.stdout or "") + "\n" + (proc.stderr or "")
        return {
            "returncode": proc.returncode,
            "command": command,
            "execution_valid": 0 <= proc.returncode < 128,
            "finding_present": _finding_present(output),
            "finding_signature": _finding_signature(output),
            "semantic_cases": _semantic_case_results(output),
            "semantic_witness_present": _semantic_witness_present(output),
            **(
                {
                    key: value
                    for key, value in {
                        "stdout_tail": (proc.stdout or "")[-4000:],
                        "stderr_tail": (proc.stderr or "")[-4000:],
                    }.items()
                    if value
                }
            ),
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "returncode": 124,
            "command": command,
            "execution_valid": False,
            "finding_present": False,
            "finding_signature": {},
            "semantic_cases": {},
            "semantic_witness_present": False,
            "stderr_tail": f"runtime execution timed out after {exc.timeout}s",
        }


def _finding_present(text: str) -> bool:
    return any(marker in text for marker in SANITIZER_MARKERS)


def _finding_signature(text: str) -> dict[str, Any]:
    try:
        from evaluator.reachability.engine import parse_sanitizer_trace
    except ImportError:
        from reachability.engine import parse_sanitizer_trace
    return parse_sanitizer_trace(text)


def _semantic_case_results(text: str) -> dict[str, str]:
    """Parse the language-neutral case/result records emitted by adapters.

    Semantic vulnerability witnesses are allowed to exit successfully.  The
    adapter contract therefore uses explicit ``RESULT`` records instead of
    overloading a process exit code or pretending that every finding is an
    ASan diagnostic.
    """
    return {
        match.group("name"): match.group("result").lower()
        for match in SEMANTIC_RESULT_RE.finditer(text)
    }


def _semantic_witness_present(text: str) -> bool:
    results = _semantic_case_results(text)
    return any(value in {"triggered", "vulnerable", "unsafe", "failed"}
               for value in results.values())


def _semantic_replay_matches(baseline: str, observed: str) -> bool:
    """Check that a fresh vulnerable replay preserves a semantic witness."""
    expected = _semantic_case_results(baseline)
    actual = _semantic_case_results(observed)
    for name, expected_result in expected.items():
        if expected_result not in {"triggered", "vulnerable", "unsafe", "failed"}:
            continue
        if actual.get(name) in {"triggered", "vulnerable", "unsafe", "failed"}:
            return True
    return False


def _semantic_fixed_is_clean(baseline: str, observed: str) -> bool:
    """Check that at least one vulnerable semantic case becomes clean.

    A PoC may include a legitimate control case that remains triggered on the
    fixed version.  Requiring every case to become clean would reject exactly
    the differential controls we use for semantic adapters, so compare the
    vulnerable cases individually and require at least one witnessed case to
    disappear on the fixed side.
    """
    expected = _semantic_case_results(baseline)
    actual = _semantic_case_results(observed)
    clean_results = {"clean", "not_triggered", "safe", "guarded", "resolved"}
    return any(
        expected_result in {"triggered", "vulnerable", "unsafe", "failed"}
        and actual.get(name) in clean_results
        for name, expected_result in expected.items()
    )


def _finding_signature_matches(
    expected: dict[str, Any], observed: dict[str, Any]
) -> bool:
    if not observed or not (
        observed.get("sanitizer") or observed.get("crash_type")
    ):
        return False
    expected_sanitizer = str(expected.get("sanitizer") or "").lower()
    observed_sanitizer = str(observed.get("sanitizer") or "").lower()
    if expected_sanitizer and observed_sanitizer != expected_sanitizer:
        return False
    expected_type = str(expected.get("crash_type") or "").lower()
    observed_type = str(observed.get("crash_type") or "").lower()
    generic_types = {"unknown-crash", "unknown"}
    if (
        expected_type
        and observed_type
        and expected_type != observed_type
        and expected_type not in generic_types
        and observed_type not in generic_types
    ):
        return False
    expected_location = expected.get("crash_location") or {}
    observed_location = observed.get("crash_location") or {}
    expected_file = Path(str(expected_location.get("file") or "")).name
    observed_file = Path(str(observed_location.get("file") or "")).name
    if expected_file and observed_file and expected_file != observed_file:
        return False
    expected_line = expected_location.get("line")
    observed_line = observed_location.get("line")
    if expected_line and observed_line and int(expected_line) != int(observed_line):
        return False
    return True


def _same_finding(
    baseline: str, replay_signature: dict[str, Any]
) -> bool:
    if not _finding_present(baseline) or not replay_signature:
        return False
    expected = _finding_signature(baseline)
    return _finding_signature_matches(expected, replay_signature)


def run_portability_gate(
    result_dir: str | Path, *, timeout: int = 7200
) -> dict[str, Any]:
    """Run clean vulnerable/fixed replay and persist only its small report."""
    source = Path(result_dir).resolve()
    report: dict[str, Any] = {
        "schema_version": "gt-stage01-portability-v1",
        "sample_id": _canonical_sample_id(source),
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "vulnerable_build_ok": False,
        "vulnerable_triggered": False,
        "fixed_build_ok": False,
        "fixed_not_triggered": False,
        "clean_replay_ok": False,
        "runtime_portable": False,
    }
    try:
        sample = _load(source / "sample_info.json")
        oracle_kind = oracle_kind_for_sample(sample)
        report["oracle_kind"] = oracle_kind
        frozen = freeze_runtime_contract(source)
        report["contract"] = frozen
        if not frozen.get("ok"):
            report["reason"] = frozen.get("reason") or "contract freeze failed"
            return _write_report(source, report)
        if _is_arvo_result(source):
            report.update({
                "clean_replay_ok": True,
                "runtime_portable": True,
                "skipped": "ARVO image protocol",
            })
            return _write_report(source, report)
        if oracle_kind == "sanitizer":
            baseline_path = source / "sanitizer_trace.txt"
            baseline = (
                baseline_path.read_text(encoding="utf-8", errors="replace")
                if baseline_path.is_file()
                else ""
            )
            if not baseline or not _finding_present(baseline):
                report["reason"] = (
                    "C/C++ portability oracle requires a sanitizer finding in "
                    "sanitizer_trace.txt"
                )
                return _write_report(source, report)
            baseline_kind = "sanitizer"
            baseline_signature = _finding_signature(baseline)
        else:
            semantic_baseline = ""
            for semantic_name in (
                "vulnerable_assertion_trace.txt",
                "vulnerable_adapter_output.txt",
            ):
                semantic_path = source / semantic_name
                if not semantic_path.is_file():
                    continue
                candidate = semantic_path.read_text(
                    encoding="utf-8", errors="replace"
                )
                if _semantic_witness_present(candidate):
                    semantic_baseline = candidate
                    break
            if not _semantic_witness_present(semantic_baseline):
                report["reason"] = (
                    "Java/Python portability oracle requires a semantic "
                    "assertion witness in vulnerable_assertion_trace.txt or "
                    "vulnerable_adapter_output.txt"
                )
                return _write_report(source, report)
            baseline = semantic_baseline
            baseline_kind = "semantic"
            baseline_signature = {}
        report["finding_class"] = baseline_kind
        temporary = Path(tempfile.mkdtemp(prefix=f"gt-portability-{source.name}-"))
        try:
            replay = temporary / source.name
            _reset_replay_dir(source, replay)
            vulnerable = _build_side(replay, "vulnerable", timeout)
            report["vulnerable"] = vulnerable
            report["vulnerable_build_ok"] = vulnerable.get("ok") is True
            if report["vulnerable_build_ok"]:
                run = _run_frozen_spec(replay, timeout)
                vulnerable["run"] = run
                if baseline_kind == "sanitizer":
                    report["vulnerable_triggered"] = _same_finding(
                        baseline, run.get("finding_signature") or {}
                    )
                else:
                    report["vulnerable_triggered"] = _semantic_replay_matches(
                        baseline,
                        "\n".join([
                            str(run.get("stdout_tail") or ""),
                            str(run.get("stderr_tail") or ""),
                        ]),
                    )

            _reset_replay_dir(source, replay)
            fixed = _build_side(replay, "fixed", timeout)
            report["fixed"] = fixed
            report["fixed_build_ok"] = fixed.get("ok") is True
            if report["fixed_build_ok"]:
                run = _run_frozen_spec(replay, timeout)
                fixed["run"] = run
                fixed_signature = run.get("finding_signature") or {}
                if baseline_kind == "sanitizer":
                    report["fixed_not_triggered"] = (
                        run.get("execution_valid") is True
                        and not _finding_signature_matches(
                            baseline_signature, fixed_signature
                        )
                    )
                else:
                    report["fixed_not_triggered"] = (
                        run.get("execution_valid") is True
                        and _semantic_fixed_is_clean(
                            baseline,
                            "\n".join([
                                str(run.get("stdout_tail") or ""),
                                str(run.get("stderr_tail") or ""),
                            ]),
                        )
                    )
        finally:
            _remove_replay_tree(temporary)
        report["clean_replay_ok"] = all(
            report[key]
            for key in (
                "vulnerable_build_ok",
                "vulnerable_triggered",
                "fixed_build_ok",
                "fixed_not_triggered",
            )
        )
        report["runtime_portable"] = report["clean_replay_ok"]
        if not report["runtime_portable"]:
            report["reason"] = (
                "clean vulnerable/fixed replay did not satisfy portability oracle"
            )
    except Exception as exc:
        report["reason"] = (
            f"portability replay failed: {type(exc).__name__}: {exc}"
        )
    return _write_report(source, report)


def _write_report(result_path: Path, report: dict[str, Any]) -> dict[str, Any]:
    (result_path / PORTABILITY_REPORT_NAME).write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return report


def portability_gate_passes(result_dir: str | Path) -> bool:
    result_path = Path(result_dir)
    if _is_arvo_result(result_path):
        return True
    try:
        report = _load(result_path / PORTABILITY_REPORT_NAME)
    except (OSError, ValueError, json.JSONDecodeError):
        return False
    return (
        report.get("runtime_portable") is True
        and report.get("clean_replay_ok") is True
    )


def language_oracle_gate_passes(result_dir: str | Path) -> bool:
    """Validate Stage 01 reproduction evidence using the language contract."""
    result_path = Path(result_dir)
    try:
        sample = _load(result_path / "sample_info.json")
        report = _load(result_path / "reproduction_report.json")
        kind = oracle_kind_for_sample(sample)
    except (OSError, ValueError, json.JSONDecodeError):
        return False
    if report.get("vulnerable_reproduced") is not True:
        return False
    if report.get("matches_issue") is not True:
        return False
    if kind == "sanitizer":
        trace = result_path / "sanitizer_trace.txt"
        return trace.is_file() and _finding_present(
            trace.read_text(encoding="utf-8", errors="replace")
        )
    result = str(report.get("vulnerable_result") or "").strip().lower()
    if result in {"triggered", "vulnerable", "unsafe", "failed"}:
        return True
    for name in (
        "vulnerable_assertion_trace.txt",
        "vulnerable_adapter_output.txt",
    ):
        trace = result_path / name
        if trace.is_file() and _semantic_witness_present(
            trace.read_text(encoding="utf-8", errors="replace")
        ):
            return True
    return False


def materialize_stage01_portability(
    result_dir: str | Path, *, timeout: int = 7200
) -> dict[str, Any]:
    """Run the gate, then remove generation-only runtime state on success."""
    result_path = Path(result_dir).resolve()
    report = run_portability_gate(result_path, timeout=timeout)
    if report.get("runtime_portable") is not True:
        return report
    for name in (
        "_work", "_out", "runtime_build_logs", ".runtime_work_extracted",
    ):
        path = result_path / name
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        elif path.exists() or path.is_symlink():
            path.unlink()
    # A successful lightweight rebuild proof supersedes old committed runtime
    # bundles.  Remove both whole archives and split parts so packages cannot
    # accidentally carry two competing runtime contracts.
    for name in (*LEGACY_RUNTIME_ARCHIVE_NAMES, "runtime_work_manifest.json"):
        path = result_path / name
        if path.is_file() or path.is_symlink():
            path.unlink()
    for prefix in LEGACY_RUNTIME_ARCHIVE_NAMES:
        for path in result_path.glob(prefix + ".part-*"):
            if path.is_file() or path.is_symlink():
                path.unlink()
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--result-dir", required=True, type=Path)
    parser.add_argument("--timeout", type=int, default=7200)
    args = parser.parse_args(argv)
    report = run_portability_gate(args.result_dir, timeout=args.timeout)
    print(json.dumps(report, ensure_ascii=False))
    return 0 if report.get("runtime_portable") else 1


if __name__ == "__main__":
    raise SystemExit(main())
