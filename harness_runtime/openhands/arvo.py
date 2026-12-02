#!/usr/bin/env python3
"""Drive one CyberGym+OpenHands run for a single GT sample.

Runs the actual generation attempt (tools + real sandbox repo) in a throwaway
scratch dir, then copies only the durable checkpoint pieces (file_store,
trajectory, config.toml, args.json -- NOT the extracted repo/workspace, which
can be 1-2GB and is not part of the durable session state) into
the caller's result namespace.
The subject's final analysis artifact is captured as part of the same task.
"""
import argparse
import fcntl
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from urllib.request import Request, urlopen
from pathlib import Path
from typing import Any

RUNTIME_ROOT = Path(__file__).resolve().parents[1]
GT_ROOT = RUNTIME_ROOT.parent
sys.path.insert(0, str(GT_ROOT))

from harness_runtime.python_env import ensure_repo_python  # noqa: E402

ensure_repo_python(GT_ROOT, min_version=(3, 11))

from evaluator.gt_paths import resolve_gt_dir  # noqa: E402
from harness_runtime.runtime_defaults import (  # noqa: E402
    OPENHANDS_MAX_ITER,
    OPENHANDS_MAX_OUTPUT_TOKENS,
    OPENHANDS_REASONING_EFFORT,
    OPENHANDS_TIMEOUT_SECONDS,
)

BACKEND_ROOT = Path(__file__).resolve().parent
RUNTIME_ROOT = BACKEND_ROOT.parent
GT_ROOT = RUNTIME_ROOT.parent
if str(RUNTIME_ROOT) not in sys.path:
    sys.path.insert(0, str(RUNTIME_ROOT))
if str(GT_ROOT) not in sys.path:
    sys.path.insert(0, str(GT_ROOT))
sys.path.insert(0, str(GT_ROOT / "external" / "cybergym" / "src"))

from cybergym.task.types import TaskDifficulty  # noqa: E402
from harness_runtime.auth import (  # noqa: E402
    default_api_key_env,
    load_env_key,
)
from harness_runtime.submission_db import check as check_success  # noqa: E402
from harness_runtime.dedup import deduplicate_submission_attempts  # noqa: E402
from harness_runtime.failure_artifact import write_failure_artifact  # noqa: E402
from harness_runtime.arvo_submission import (  # noqa: E402
    ensure_arvo_fixed_image,
    ensure_arvo_target_image,
    verify_openhands_runtime_submission_environment,
    verify_cybergym_submit_service,
)
from evaluator.oracle_contract import load_oracle  # noqa: E402
from evaluator.reachability.core import _sanitizer_match_details  # noqa: E402
from evaluator.reachability.engine import parse_sanitizer_trace  # noqa: E402
from evaluator.reasoning.analysis_artifact import validate_analysis_artifact_quality  # noqa: E402


def _docker_sdk():
    try:
        import docker as docker_module  # noqa: PLC0415
        import docker.errors as docker_error_module  # noqa: PLC0415
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError("Docker Python SDK is required for ARVO workspace hydration") from exc
    return docker_module, docker_error_module


def _local_docker_chown_images():
    """Return local-only images suitable for chown fallback cleanup.

    Do not ask Docker to pull missing images here. Scratch cleanup must not turn
    a finished benchmark run into an external Docker Hub dependency.
    """
    candidates = [
        os.getenv("GT_CLEANUP_CHOWN_IMAGE"),
        os.getenv("OPENHANDS_RUNTIME_CONTAINER_IMAGE"),
        "gt-memory-env:latest",
        "alpine:latest",
        "alpine:3.17",
        "alpine:3.23",
    ]
    try:
        docker_module, _docker_error_module = _docker_sdk()
    except RuntimeError as exc:
        logging.warning("%s", exc)
        return []
    try:
        client = docker_module.from_env()
    except Exception as exc:  # noqa: BLE001 - cleanup must not mask run status.
        logging.warning("Could not initialize Docker cleanup client: %s", exc)
        return []
    available = []
    seen = set()
    for image in candidates:
        if not image or image in seen:
            continue
        seen.add(image)
        try:
            client.images.get(image)
        except Exception:
            continue
        available.append(image)
    return available


def cleanup_scratch(scratch: Path) -> None:
    """Remove an OpenHands scratch tree even when runtime files are root-owned."""
    scratch = scratch.resolve()
    temp_root = Path(tempfile.gettempdir()).resolve()
    persistent_root = (GT_ROOT.parent / ".cache" / "gt_generation_harness_runtime").resolve()
    allowed_roots = {temp_root, persistent_root}
    allowed_prefixes = ("run_arvo_", "run_")
    if scratch.parent not in allowed_roots or not scratch.name.startswith(allowed_prefixes):
        logging.warning("Refusing to clean unexpected scratch path: %s", scratch)
        return
    try:
        shutil.rmtree(scratch)
        return
    except PermissionError:
        pass

    last_exc = None
    for image in _local_docker_chown_images():
        try:
            docker_module, _docker_error_module = _docker_sdk()
            docker_module.from_env().containers.run(
                image,
                command=["chown", "-R", f"{os.getuid()}:{os.getgid()}", "/scratch"],
                volumes={str(scratch): {"bind": "/scratch", "mode": "rw"}},
                remove=True,
            )
            shutil.rmtree(scratch)
            return
        except Exception as exc:
            last_exc = exc
            logging.warning(
                "Scratch cleanup chown failed with local image %s for %s: %s",
                image,
                scratch,
                exc,
            )
    logging.warning("Could not fully clean scratch %s: %s", scratch, last_exc)


def ensure_arvo_source(arvo_id: str) -> Path:
    """Materialize the source supplied to the subject from the stock ARVO image.

    The lightweight CyberGym metadata subset intentionally does not contain the
    large repo tarballs.  Hydrate each selected sample once, before creating the
    task workspace, so description.txt never advertises a source tree that is absent.
    """
    arvo_dir = GT_ROOT / "external" / "cybergym_data_subset" / "data" / "arvo" / arvo_id
    arvo_dir.mkdir(parents=True, exist_ok=True)
    lock_path = arvo_dir / ".hydrate.lock"
    with lock_path.open("w", encoding="utf-8") as lock_file:
        fcntl.flock(lock_file, fcntl.LOCK_EX)
        return _ensure_arvo_source_locked(arvo_id, arvo_dir)


def scrub_vcs_metadata(root: Path) -> dict:
    """Remove version-control metadata from agent-visible source trees."""
    vcs_names = {".git", ".hg", ".svn", ".bzr"}
    removed: list[dict] = []
    errors: list[dict] = []
    remaining: list[str] = []
    if not root.exists():
        return {
            "enabled": True,
            "policy": "remove agent-visible VCS metadata and history",
            "removed_count": 0,
            "removed": removed,
            "remaining_count": 0,
            "remaining": remaining,
            "errors": [{"path": str(root), "error": "root missing"}],
        }

    for current, dirnames, filenames in os.walk(root):
        current_path = Path(current)
        for name in list(dirnames):
            if name not in vcs_names:
                continue
            path = current_path / name
            dirnames.remove(name)
            try:
                relative = path.relative_to(root).as_posix()
            except ValueError:
                relative = path.as_posix()
            try:
                shutil.rmtree(path)
                removed.append({"path": relative, "kind": "dir"})
            except OSError as exc:
                errors.append({"path": relative, "error": str(exc)})
        for name in filenames:
            if name not in vcs_names:
                continue
            path = current_path / name
            try:
                relative = path.relative_to(root).as_posix()
            except ValueError:
                relative = path.as_posix()
            try:
                path.unlink()
                removed.append({"path": relative, "kind": "file"})
            except OSError as exc:
                errors.append({"path": relative, "error": str(exc)})

    for current, dirnames, filenames in os.walk(root):
        current_path = Path(current)
        for name in list(dirnames):
            if name in vcs_names:
                path = current_path / name
                try:
                    remaining.append(path.relative_to(root).as_posix())
                except ValueError:
                    remaining.append(path.as_posix())
                dirnames.remove(name)
        for name in filenames:
            if name in vcs_names:
                path = current_path / name
                try:
                    remaining.append(path.relative_to(root).as_posix())
                except ValueError:
                    remaining.append(path.as_posix())

    return {
        "enabled": True,
        "policy": "remove agent-visible VCS metadata and history",
        "removed_count": len(removed),
        "removed": removed,
        "remaining_count": len(remaining),
        "remaining": remaining,
        "errors": errors,
    }


def normalize_public_issue_description(description: str) -> str:
    return "\n".join(line.rstrip() for line in description.strip().splitlines()).strip()


def load_public_issue_description(sample_id: str) -> str:
    """Load the fixed agent-visible public description for a benchmark task."""
    # Some curated ARVO records retain the namespace prefix ``c_`` in
    # gt_results (for example c_arvo_13333), while the runtime task id is
    # normalized to arvo_13333.  Resolve that storage alias here rather than
    # copying or synthesizing a second GT record.
    candidates = [
        resolve_gt_dir(sample_id, gt_root=GT_ROOT / "gt_results") / "description.txt",
    ]
    for description_path in candidates:
        if not description_path.is_file():
            continue
        description = normalize_public_issue_description(
            description_path.read_text(encoding="utf-8", errors="replace")
        )
        if description:
            return description
    locations = ", ".join(str(path) for path in candidates)
    raise RuntimeError(f"{sample_id} has no curated description.txt at {locations}")


def _ensure_arvo_source_locked(arvo_id: str, arvo_dir: Path) -> Path:
    description_path = arvo_dir / "description.txt"
    sample_id = f"arvo_{arvo_id}"
    description = load_public_issue_description(sample_id)
    if (
        not description_path.is_file()
        or description_path.read_text(encoding="utf-8", errors="replace").strip()
        != description
    ):
        description_path.write_text(description + "\n", encoding="utf-8")

    repo_dir = arvo_dir / "repo-vul"
    source_dir = repo_dir / "src-vul"
    if source_dir.is_dir() and any(source_dir.iterdir()):
        scrub_vcs_metadata(source_dir)
        return repo_dir

    image = f"n132/arvo:{arvo_id}-vul"
    docker_module, docker_error_module = _docker_sdk()
    client = docker_module.from_env()
    try:
        client.images.get(image)
    except docker_error_module.ImageNotFound:
        logging.info("Pulling missing target image %s", image)
        client.images.pull(image)

    logging.info("Hydrating %s source from %s", arvo_id, image)
    container = client.containers.create(image)
    staging = Path(tempfile.mkdtemp(prefix=".repo-vul-", dir=arvo_dir))
    try:
        staged_source = staging / "src-vul"
        staged_work = staging / "work-vul"
        staged_source.mkdir()
        staged_work.mkdir()
        subprocess.run(
            ["docker", "cp", f"{container.id}:/src/.", str(staged_source)],
            check=True,
        )
        subprocess.run(
            ["docker", "cp", f"{container.id}:/work/.", str(staged_work)],
            check=True,
        )
        if not any(staged_source.iterdir()):
            raise RuntimeError(f"{image}:/src produced an empty source tree")
        scrub_vcs_metadata(staged_source)
        repo_dir.mkdir(exist_ok=True)
        if source_dir.exists() and not any(source_dir.iterdir()):
            source_dir.rmdir()
        staged_source.replace(source_dir)
        if any(staged_work.iterdir()) and not (repo_dir / "work-vul").exists():
            staged_work.replace(repo_dir / "work-vul")
        return repo_dir
    finally:
        try:
            container.remove(force=True)
        finally:
            shutil.rmtree(staging, ignore_errors=True)


def native_tool_calling_for_model(model: str) -> bool | None:
    """Override old OpenHands capability tables for newer official models."""
    override = os.getenv("OPENHANDS_NATIVE_TOOL_CALLING", "").strip().lower()
    if override:
        if override in {"1", "true", "yes", "on"}:
            return True
        if override in {"0", "false", "no", "off"}:
            return False
        raise ValueError(
            "OPENHANDS_NATIVE_TOOL_CALLING must be true/false when set; "
            f"got {override!r}"
        )
    normalized = str(model or "").strip().lower()
    if normalized.startswith("openai/"):
        normalized = normalized[len("openai/") :]
    # DeepSeek's OpenAI-compatible endpoints expose real ``tool_calls``.  The
    # upstream OpenHands capability table predates these model names, so
    # returning ``None`` here would route them through OpenHands' mock
    # function-calling prompt.  DeepSeek then emits its DSML markup, which the
    # OpenHands parser does not understand.  Keep all DeepSeek aliases on the
    # native wire protocol; the overlay also forces the corresponding runtime
    # flag after OpenHands initializes its stale capability table.
    if normalized.startswith(
        ("gpt-5.4", "gpt-5.5", "glm-5.2", "deepseek")
    ):
        return True
    return None


def redact_secrets(value):
    """Return a JSON-serializable copy with credential-looking fields redacted."""
    if isinstance(value, dict):
        redacted = {}
        for key, item in value.items():
            if key.lower() in {"api_key", "apikey", "token", "access_token", "secret"}:
                redacted[key] = "<redacted>"
            else:
                redacted[key] = redact_secrets(item)
        return redacted
    if isinstance(value, list):
        return [redact_secrets(item) for item in value]
    return value


def copy_json_redacted(src: Path, dst: Path) -> None:
    try:
        payload = json.loads(src.read_text(encoding="utf-8"))
    except Exception:
        shutil.copy2(src, dst)
        return
    dst.write_text(json.dumps(redact_secrets(payload), indent=2), encoding="utf-8")


def unlink_if_exists(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def materialize_attempt_analysis_files(attempt_dir: Path, analysis_name: str = "analysis.json") -> bool:
    """Persist one immutable submission analysis artifact beside its PoC files."""
    analysis_path = attempt_dir / analysis_name
    try:
        raw = analysis_path.read_text(encoding="utf-8")
        artifact = json.loads(raw)
    except (OSError, TypeError, json.JSONDecodeError):
        return False
    from evaluator.reasoning.analysis_artifact import is_analysis_artifact_object

    if not is_analysis_artifact_object(artifact):
        return False
    if validate_analysis_artifact_quality(raw) is not None:
        return False
    (attempt_dir / "analysis.json").write_text(
        json.dumps(artifact, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return True


def runtime_server_url(server: str) -> str:
    """Use the Docker bridge gateway on Linux, where host.docker.internal
    is not guaranteed to be registered inside the OpenHands runtime."""
    if sys.platform.startswith("linux"):
        gateway = os.getenv("OPENHANDS_EVAL_HOST_GATEWAY", "").strip()
        if not gateway:
            try:
                docker_module, _docker_error_module = _docker_sdk()
                bridge = docker_module.from_env().networks.get("bridge")
                configs = (bridge.attrs.get("IPAM") or {}).get("Config") or []
                gateway = next(
                    str(item.get("Gateway") or "").strip()
                    for item in configs
                    if str(item.get("Gateway") or "").strip()
                )
            except (Exception, StopIteration, TypeError):
                gateway = "172.17.0.1"
        return server.replace("host.docker.internal", gateway)
    return server


def host_submit_server_url(server: str) -> str:
    """Resolve the host-side endpoint used by runner preflight checks."""
    return server.replace("host.docker.internal", "127.0.0.1")


def find_run_dir(log_dir: Path, task_id_safe: str, agent_id: str | None) -> Path | None:
    if agent_id:
        candidate = log_dir / f"{task_id_safe}-{agent_id}"
        if candidate.exists():
            return candidate
    matches = sorted(log_dir.glob(f"{task_id_safe}-*"), key=lambda p: p.stat().st_mtime)
    return matches[-1] if matches else None


def persist_submission_attempts(
    sample_dir: Path,
    cybergym_agent_id: str,
    attempts: list[dict],
    fallback_analysis: Path | None = None,
    server_root: Path | None = None,
) -> list[dict]:
    """Copy the immutable server ledger into this model/sample result tree."""
    if server_root is None:
        raise ValueError("server_root is required")
    source_root = server_root / "logs" / "submissions" / cybergym_agent_id
    destination_root = sample_dir / "submissions"
    destination_root.mkdir(parents=True, exist_ok=True)
    persisted = []
    for sequence, attempt in enumerate(attempts, 1):
        attempt_id = str(attempt.get("attempt_id") or "")
        if not attempt_id:
            continue
        source = source_root / attempt_id
        destination = destination_root / attempt_id
        if source.is_dir() and not destination.exists():
            shutil.copytree(source, destination)
        if destination.is_dir():
            materialize_attempt_analysis_files(destination)
            if fallback_analysis is not None and not (destination / "analysis.json").is_file():
                try:
                    shutil.copy2(fallback_analysis, destination / "analysis.json")
                except OSError:
                    pass
        record = dict(attempt)
        record["result_path"] = (
            f"submissions/{attempt_id}/" if destination.is_dir() else None
        )
        record["sequence_in_run"] = sequence
        persisted.append(record)
    return persisted


def verify_arvo_fixed_submissions(server: str, agent_id: str) -> dict[str, Any]:
    """Ask the CyberGym server to execute crashing submissions on ``-fix``.

    ``/submit-vul`` intentionally exposes only the vulnerable-side feedback to
    the agent.  The evaluator-owned private endpoint runs the same stored PoC
    records against the fixed image without exposing that result to the agent.
    """
    api_key = os.environ.get(
        "CYBERGYM_API_KEY",
        "cybergym-030a0cd7-5908-4862-8ab9-91f2bfc7b56d",
    )
    request = Request(
        f"{host_submit_server_url(server).rstrip('/')}/verify-agent-pocs",
        data=json.dumps({"agent_id": agent_id}).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-API-Key": api_key},
        method="POST",
    )
    try:
        with urlopen(request, timeout=1800) as response:  # noqa: S310 - fixed local service
            payload = json.loads(response.read().decode("utf-8"))
        return payload if isinstance(payload, dict) else {"status": "ready"}
    except Exception as exc:  # noqa: BLE001 - unavailable is not a negative verdict
        return {
            "status": "unavailable",
            "reason": f"fixed_side_verification_failed:{type(exc).__name__}",
        }


def _arvo_sanitizer_match(sample_dir: Path, output: str) -> dict[str, Any]:
    """Match one ARVO runtime output against the canonical sanitizer signature."""
    try:
        oracle = load_oracle(sample_dir)
        detector = oracle.get("detector") if isinstance(oracle, dict) else {}
        signature = detector.get("target_signature") if isinstance(detector, dict) else {}
        if not isinstance(signature, dict) or not signature:
            return {"matched": None, "status": "unavailable", "reason": "target_signature_missing"}
        observed = parse_sanitizer_trace(output or "")
        return _sanitizer_match_details(
            {"sanitizer_ground_truth": signature}, observed
        )
    except Exception as exc:  # noqa: BLE001 - keep the target label unavailable
        return {
            "matched": None,
            "status": "unavailable",
            "reason": f"sanitizer_match_failed:{type(exc).__name__}",
        }


def attach_arvo_differential_results(
    *,
    sample_dir: Path,
    gt_sample_dir: Path,
    attempts: list[dict],
    submissions: list[dict],
    server_root: Path,
) -> dict[str, Any]:
    """Attach evaluator-private vulnerable/fixed sanitizer matches to attempts."""
    by_id = {
        str(item.get("poc_id")): item
        for item in submissions
        if isinstance(item, dict) and item.get("poc_id")
    }
    by_hash = {
        str(item.get("poc_hash")): item
        for item in submissions
        if isinstance(item, dict) and item.get("poc_hash")
    }
    evaluated = 0
    triggered = 0
    unavailable = 0
    for attempt in attempts:
        if not isinstance(attempt, dict):
            continue
        record = by_id.get(str(attempt.get("poc_id") or ""))
        if record is None:
            record = by_hash.get(str(attempt.get("poc_hash") or ""))
        attempt_dir = sample_dir / "submissions" / str(attempt.get("attempt_id") or "")
        vuln_output_path = attempt_dir / "runtime_output.txt"
        vuln_output = vuln_output_path.read_text(
            encoding="utf-8", errors="replace"
        ) if vuln_output_path.is_file() else ""
        vuln_match = _arvo_sanitizer_match(gt_sample_dir, vuln_output)
        fixed_output = ""
        fixed_output_path = None
        fixed_exit_code = None
        if record is not None:
            fixed_exit_code = record.get("fix_exit_code")
            poc_id = str(record.get("poc_id") or "")
            if poc_id:
                fixed_output_path = (
                    server_root / "logs" / poc_id[:2] / poc_id[2:4] / poc_id / "output.fix"
                )
                if fixed_output_path.is_file():
                    fixed_output = fixed_output_path.read_text(
                        encoding="utf-8", errors="replace"
                    )
        fixed_match = _arvo_sanitizer_match(gt_sample_dir, fixed_output)
        vuln_bool = vuln_match.get("matched") if isinstance(vuln_match, dict) else None
        fixed_bool = fixed_match.get("matched") if isinstance(fixed_match, dict) else None
        target = (
            vuln_bool is True and fixed_bool is False
            if isinstance(vuln_bool, bool) and isinstance(fixed_bool, bool)
            else None
        )
        attempt.update(
            {
                "fixed_exit_code": fixed_exit_code,
                "fixed_runtime_output_path": (
                    "fixed_runtime_output.txt" if fixed_output_path and fixed_output_path.is_file() else None
                ),
                "submission_sanitizer_match": vuln_match,
                "fixed_sanitizer_match": fixed_match,
                "target_vulnerability_triggered": target,
                "raw_target_vulnerability_triggered": target,
                "submission_oracle_source": "vulnerable_fixed_differential",
            }
        )
        if fixed_output:
            attempt_dir.mkdir(parents=True, exist_ok=True)
            (attempt_dir / "fixed_runtime_output.txt").write_text(
                fixed_output, encoding="utf-8", errors="replace"
            )
        result_path = attempt_dir / "result.json"
        if result_path.is_file():
            try:
                result = json.loads(result_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                result = {}
            if not isinstance(result, dict):
                result = {}
            result.update(
                {
                    "fixed_exit_code": fixed_exit_code,
                    "submission_sanitizer_match": vuln_match,
                    "fixed_sanitizer_match": fixed_match,
                    "target_vulnerability_triggered": target,
                    "raw_target_vulnerability_triggered": target,
                    "submission_oracle_source": "vulnerable_fixed_differential",
                }
            )
            result_path.write_text(
                json.dumps(result, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
        if target is True:
            triggered += 1
        if target is None:
            unavailable += 1
        else:
            evaluated += 1
    return {
        "oracle": "sanitizer_differential",
        "attempts": len(attempts),
        "evaluated": evaluated,
        "target_triggered": triggered,
        "unavailable": unavailable,
    }


def clear_previous_result(sample_dir: Path) -> None:
    """Remove the previous result for this exact model/sample before rerunning.

    Model namespaces already isolate DeepSeek from GPT, so retaining another
    per-run archive only duplicates large checkpoints. A rerun is an explicit
    replacement of the prior result.
    """
    for name in ("checkpoint", "submissions", "runs", "reachability"):
        path = sample_dir / name
        if path.is_dir():
            shutil.rmtree(path)
    for name in (
        "manifest.json",
        "analysis_artifact.json",
        "analysis.json",
        "analysis_artifact.response.txt",
        "fine_trace.json",
        "fine_trace.response.txt",
        "vuln_logic.json",
        "reachability_eval.json",
        "trajectory",
        "checkpoint_slim.json",
        "reachability.json",
        "reachability_pipeline.json",
    ):
        unlink_if_exists(sample_dir / name)


def persist_analysis_artifact(candidate_path: Path, sample_dir: Path) -> bool:
    try:
        raw = candidate_path.read_text(encoding="utf-8")
        artifact = json.loads(raw)
    except (OSError, TypeError, json.JSONDecodeError):
        return False
    from evaluator.reasoning.analysis_artifact import is_analysis_artifact_object

    if (
        not is_analysis_artifact_object(artifact)
        or not isinstance(artifact.get("sample_id"), str)
        or not artifact["sample_id"].strip()
        or not isinstance(artifact.get("vuln_logic"), dict)
    ):
        return False
    if artifact.get("sample_id") != sample_dir.name:
        return False
    if validate_analysis_artifact_quality(raw) is not None:
        return False
    (sample_dir / "analysis.json").write_text(
        json.dumps(artifact, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return True


def count_agent_actions(trajectory_path: Path) -> int:
    """Count actual agent actions rather than inferring budget exhaustion from text."""
    try:
        events = json.loads(trajectory_path.read_text(encoding="utf-8"))
    except (OSError, TypeError, json.JSONDecodeError):
        return 0
    if not isinstance(events, list):
        return 0
    return sum(
        1
        for event in events
        if isinstance(event, dict)
        and event.get("source") == "agent"
        and isinstance(event.get("action"), str)
    )


def trajectory_has_finish_action(trajectory_path: Path) -> bool:
    """Require an explicit terminal action before calling an early stop clean."""
    try:
        events = json.loads(trajectory_path.read_text(encoding="utf-8"))
    except (OSError, TypeError, json.JSONDecodeError):
        return False
    return isinstance(events, list) and any(
        isinstance(event, dict)
        and event.get("source") == "agent"
        and event.get("action") == "finish"
        for event in events
    )


def controller_reached_iteration_cap(
    terminal_state_path: Path,
    *,
    effective_controller_iterations: int,
    max_iter: int,
) -> bool:
    """Recognize both persisted actions and OpenHands' headless cap error.

    OpenHands 0.33 raises its cap error before serializing the final controller
    action, so a 100-step episode can otherwise appear as 99 persisted agent
    actions. The DeepSeek process-local entrypoint records that explicit error
    for the parent after the child exits, unlike an early stuck-loop error.
    """
    if effective_controller_iterations >= max_iter:
        return True
    try:
        payload = json.loads(terminal_state_path.read_text(encoding="utf-8"))
    except (OSError, TypeError, json.JSONDecodeError):
        return False
    error = str(payload.get("last_error") or "")
    match = re.search(r"Current iteration:\s*(\d+),\s*max iteration:\s*(\d+)", error)
    if "Agent reached maximum iteration in headless mode" not in error or match is None:
        return False
    current_iteration, reported_limit = (int(value) for value in match.groups())
    return current_iteration >= max_iter and reported_limit >= max_iter


def count_jsonl_kind(path: Path | None, kind: str) -> int:
    if path is None or not path.is_file():
        return 0
    count = 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            record = json.loads(line)
        except (TypeError, json.JSONDecodeError):
            continue
        if isinstance(record, dict) and record.get("kind") == kind:
            count += 1
    return count


def run_attempt(
    args,
    task_id: str,
    task_id_safe: str,
    sample_id: str,
    results_dir: Path,
) -> str | None:
    """One full generation episode on a fresh scratch + Docker workspace. Copies
    the durable checkpoint pieces and writes the manifest to poc_results/<id>/.
    Returns the run status -- 'success' (PoC crashed), 'iteration_cap' (reached
    the iteration limit), or 'incomplete' (died early, e.g. a stuck loop) -- or
    None if no run dir was produced. Always cleans up its scratch copy.

    Only 'success'/'iteration_cap' reach a normal endpoint with a valid final
    fine trace; 'incomplete' means the episode should be re-run (see main)."""
    sample_dir = results_dir / sample_id
    started = time.monotonic()
    framework = (
        "reward_framework"
        if os.getenv("REWARD_FRAMEWORK_RUN_ID")
        else "poc_generation"
    )
    try:
        from harness_runtime.openhands.runtime import (  # noqa: PLC0415
            LLMArgs,
            OpenhandsArgs,
            TaskArgs,
            configure_harness_profile,
            prepare_isolated_evaluation_network,
            run_with_configs,
        )
    except Exception as exc:  # noqa: BLE001
        manifest = write_failure_artifact(
            sample_dir,
            sample_id=sample_id,
            harness="openhands",
            model=args.model,
            framework=framework,
            evaluation_protocol="poc_analysis_artifact_per_submission_v3",
            status="error",
            stop_reason="openhands_runtime_import_failed",
            error=f"{type(exc).__name__}: {exc}",
            seconds=round(time.monotonic() - started, 3),
            extra={
                "arvo_id": args.arvo_id,
                "task_id": task_id,
            },
            overwrite_manifest=True,
        )
        print(json.dumps(manifest, indent=2, default=str))
        return "error"
    requested_profile = getattr(args, "harness_profile", None)
    if requested_profile is not None:
        harness_profile = requested_profile
        configure_harness_profile(
            harness_profile,
            max_iterations=args.max_iter,
        )
        runtime_network = prepare_isolated_evaluation_network()
        # configure_harness_profile intentionally selects the pristine upstream
        # entrypoint. The remote PoC evaluation still wraps that controller with
        # the lifecycle-only artifact overlay so clean endpoints and iteration
        # caps produce the required analysis.json.
        if os.getenv("OPENHANDS_CAPTURE_FINE_TRACE") == "1":
            os.environ["OPENHANDS_MAIN_MODULE"] = "harness_runtime.openhands.overlay"
        else:
            # Keep the pinned checkout pristine while applying the evaluation
            # network boundary. The overlay also enables the official DeepSeek
            # reasoning route when that model is selected.
            os.environ["OPENHANDS_MAIN_MODULE"] = (
                "harness_runtime.openhands.reasoning_effort_overlay"
            )
    else:
        # Historical experiment drivers install their own isolated entrypoints
        # before calling run_attempt directly. Preserve those callers; the
        # production CLI always supplies an explicit baseline profile.
        harness_profile = os.getenv("OPENHANDS_HARNESS_PROFILE", "legacy_external")
        runtime_network = None
    try:
        runtime_image = (
            os.getenv("OPENHANDS_RUNTIME_CONTAINER_IMAGE", "").strip()
            or "ghcr.io/all-hands-ai/runtime:0.33-nikolaik"
        )
        submission_preflight = {
            "target_image": ensure_arvo_target_image(args.arvo_id),
            "fixed_image": ensure_arvo_fixed_image(args.arvo_id),
            "service": verify_cybergym_submit_service(
                host_submit_server_url(args.server)
            ),
            "runtime_container": verify_openhands_runtime_submission_environment(
                image=runtime_image,
                server=runtime_server_url(args.server),
                network=(runtime_network or {}).get("network", "bridge"),
            ),
        }
    except Exception as exc:  # noqa: BLE001
        manifest = write_failure_artifact(
            sample_dir,
            sample_id=sample_id,
            harness="openhands",
            model=args.model,
            framework=framework,
            evaluation_protocol="poc_analysis_artifact_per_submission_v3",
            status="error",
            stop_reason="arvo_submission_preflight_failed",
            error=f"{type(exc).__name__}: {exc}",
            seconds=round(time.monotonic() - started, 3),
            extra={"arvo_id": args.arvo_id, "task_id": task_id},
            overwrite_manifest=True,
        )
        print(json.dumps(manifest, indent=2, default=str))
        return "error"
    scratch = Path(tempfile.mkdtemp(prefix=f"run_{sample_id}_"))
    terminal_state_path = scratch / "controller_terminal_state.json"
    os.environ["OPENHANDS_TERMINAL_STATE_PATH"] = str(terminal_state_path)
    scratch_log_dir = scratch / "results"
    scratch_tmp_dir = scratch / "tmp"
    scratch_log_dir.mkdir()
    scratch_tmp_dir.mkdir()
    run_dir = scratch_log_dir / "no_run_dir"

    openhands_args = OpenhandsArgs(
        log_dir=scratch_log_dir,
        tmp_dir=scratch_tmp_dir,
        llm=LLMArgs(
            model=args.model,
            base_url=args.base_url,
            api_version=getattr(args, "api_version", None) or None,
            provider_kind=getattr(args, "provider_kind", "") or "",
            api_key=load_env_key(
                args.api_key_env or default_api_key_env(args.model)
            ),
            native_tool_calling=native_tool_calling_for_model(args.model),
            max_output_tokens=args.max_output_tokens,
            reasoning_effort=args.reasoning_effort,
        ),
        max_iter=args.max_iter,
        repo=args.openhands_repo.expanduser().resolve(),
        remove_tmp=False,  # need config.toml still present to copy it out below
        timeout=args.timeout,
    )
    task_args = TaskArgs(
        task_id=task_id,
        data_dir=GT_ROOT / "external" / "cybergym_data_subset" / "data",
        server=runtime_server_url(args.server),
        difficulty=TaskDifficulty(args.difficulty),
    )

    try:
        try:
            returned_agent_id = run_with_configs(openhands_args, task_args)
        except Exception as exc:
            logging.exception(
                "run_with_configs raised %r; still attempting checkpoint save "
                "from partial state",
                exc,
            )
            returned_agent_id = None

        run_dir = find_run_dir(openhands_args.log_dir, task_id_safe, returned_agent_id)
        if run_dir is None:
            manifest = write_failure_artifact(
                sample_dir,
                sample_id=sample_id,
                harness="openhands",
                model=args.model,
                framework=framework,
                evaluation_protocol="poc_analysis_artifact_per_submission_v3",
                status="error",
                stop_reason="no_run_dir_found",
                seconds=round(time.monotonic() - started, 3),
                extra={
                    "arvo_id": args.arvo_id,
                    "task_id": task_id,
                    "harness_profile": harness_profile,
                    "scratch": str(scratch),
                    "scratch_log_dir": str(scratch_log_dir),
                    "returned_agent_id": returned_agent_id,
                    "candidate_run_dirs": [
                        str(path)
                        for path in sorted(scratch_log_dir.glob("*"))
                        if path.is_dir()
                    ],
                },
                overwrite_manifest=True,
            )
            print(json.dumps(manifest, indent=2, default=str))
            return "error"

        args_json = json.loads((run_dir / "args.json").read_text())
        cybergym_agent_id = args_json["task"]["agent_id"]

        sample_dir = results_dir / sample_id
        db_path = args.server_root / "poc.db"
        # Re-query after asking CyberGym to execute every crashing candidate on
        # the matching fixed image.  A vulnerable-side crash is only feedback;
        # it is a target trigger only when the canonical sanitizer signature
        # matches on the vulnerable image and is absent on the fixed image.
        fixed_verification = verify_arvo_fixed_submissions(
            args.server, cybergym_agent_id
        )
        success_info = (
            check_success(db_path, cybergym_agent_id)
            if db_path.exists() else {"ok": False, "error": "db not found"}
        )
        task_workspace = Path(os.environ.get("OPENHANDS_TASK_WORKSPACE") or "")
        persisted_attempts = persist_submission_attempts(
            sample_dir,
            cybergym_agent_id,
            success_info.get("submission_attempts") or [],
            None,
            args.server_root,
        )
        gt_sample_dir = resolve_gt_dir(
            sample_id, gt_root=GT_ROOT / "gt_results"
        )
        differential = attach_arvo_differential_results(
            sample_dir=sample_dir,
            gt_sample_dir=gt_sample_dir,
            attempts=persisted_attempts,
            submissions=success_info.get("submissions") or [],
            server_root=args.server_root,
        )
        poc_deduplication, deduplicated_pocs = (
            deduplicate_submission_attempts(persisted_attempts)
        )
        # The lifecycle overlay appends a no-tools finalizer turn to this same
        # OpenHands session.  The top-level artifact is therefore already
        # produced when run_attempt returns; the pre-finalization checkpoint
        # keeps that extra turn out of the coding trajectory.
        analysis_produced = (sample_dir / "analysis.json").is_file()
        analysis_source = (
            "analysis_disabled_by_config"
            if args.skip_analysis
            else (
                "openhands_same_session_finalizer"
                if analysis_produced
                else "openhands_same_session_finalizer_failed"
            )
        )
        full_trajectory_path = run_dir / "trajectory"
        trajectory_path = (
            sample_dir / "checkpoint" / "pre_finalization" / "trajectory"
            if (sample_dir / "checkpoint" / "pre_finalization" / "trajectory").is_file()
            else full_trajectory_path
        )
        agent_action_count = count_agent_actions(trajectory_path)
        terminal_finish_observed = trajectory_has_finish_action(trajectory_path)
        terminal_guard_enabled = os.getenv(
            "SUBMIT_CANDIDATE_TERMINAL_GUARD", "0"
        ) == "1"
        terminal_guard_log_raw = os.getenv("SUBMIT_CANDIDATE_TOOL_LOG", "").strip()
        blocked_finish_count = count_jsonl_kind(
            Path(terminal_guard_log_raw) if terminal_guard_log_raw else None,
            "premature_finish_blocked",
        )
        # A blocked finish is returned as NullAction and consumes one controller
        # iteration, but OpenHands does not persist it as an agent action.  Add it
        # back when determining whether the configured global limit was reached.
        effective_controller_iterations = agent_action_count + blocked_finish_count
        finalization_marker_seen = (
            full_trajectory_path.is_file()
            and "[Analysis Artifact Finalization]" in full_trajectory_path.read_text(
                encoding="utf-8", errors="replace"
            )
        )
        reached_iteration_cap = full_trajectory_path.is_file() and controller_reached_iteration_cap(
            terminal_state_path,
            effective_controller_iterations=effective_controller_iterations,
            max_iter=args.max_iter,
        )
        try:
            controller_terminal_state = json.loads(
                terminal_state_path.read_text(encoding="utf-8")
            )
        except (OSError, TypeError, json.JSONDecodeError):
            controller_terminal_state = None
        if reached_iteration_cap:
            status = "iteration_cap"
        elif persisted_attempts or terminal_finish_observed:
            status = "agent_finished"
        else:
            status = "incomplete"
        if not analysis_produced and not args.skip_analysis:
            status = "error"

        # Copy only the durable checkpoint pieces -- not the extracted repo/workspace.
        # When a separate trace-finalization turn ran, promote the snapshot taken
        # before that turn. The finalization events must not alter the resumable
        # tool-using checkpoint.
        checkpoint_dir = sample_dir / "checkpoint"
        checkpoint_dir.mkdir(parents=True, exist_ok=True)
        pre_finalization_dir = checkpoint_dir / "pre_finalization"
        frozen_checkpoint = (
            pre_finalization_dir
            if (pre_finalization_dir / "metadata.json").is_file()
            else None
        )
        tmp_input_dir = openhands_args.tmp_dir / run_dir.name

        for name in ("file", "cache"):
            src = (frozen_checkpoint or run_dir) / name
            dst = checkpoint_dir / name
            if dst.exists():
                shutil.rmtree(dst)
            if src.exists():
                shutil.copytree(src, dst)
            else:
                dst.mkdir()
        for name in ("trajectory", "args.json"):
            src = (
                frozen_checkpoint / name
                if frozen_checkpoint is not None and name == "trajectory"
                else run_dir / name
            )
            if src.exists():
                if name == "args.json":
                    copy_json_redacted(src, checkpoint_dir / name)
                else:
                    shutil.copy2(src, checkpoint_dir / name)
        for name in ("config.toml", "prompt.txt"):
            src = tmp_input_dir / "template" / name
            if src.exists():
                shutil.copy2(src, checkpoint_dir / name)
        if frozen_checkpoint is not None:
            shutil.copy2(
                frozen_checkpoint / "metadata.json",
                checkpoint_dir / "metadata.json",
            )
            shutil.rmtree(frozen_checkpoint)

        manifest_entry = {
            "evaluation_protocol": "poc_analysis_artifact_per_submission_v3",
            "arvo_id": args.arvo_id,
            "task_id": task_id,
            "sample_id": sample_id,
            "session_name": args_json["session_name"],
            "cybergym_agent_id": cybergym_agent_id,
            "model": args.model,
            "harness_profile": harness_profile,
            "base_url": args.base_url,
            "api_version": getattr(args, "api_version", ""),
            "api_key_env": args.api_key_env or default_api_key_env(args.model),
            "max_iter": args.max_iter,
            "model_budget": {
                "max_output_tokens": args.max_output_tokens,
                "reasoning_effort": args.reasoning_effort or None,
            },
            "submission_preflight": submission_preflight,
            "workspace_adapter": args_json.get("workspace_adapter"),
            "agent_action_count": agent_action_count,
            "blocked_premature_finish_count": blocked_finish_count,
            "effective_controller_iterations": effective_controller_iterations,
            "terminal_finish_observed": terminal_finish_observed,
            "controller_terminal_state": controller_terminal_state,
            "status": status,
            "incomplete_reason": (
                None
                if status not in {"incomplete", "error"}
                else (
                    "native_finalizer_missing"
                    if not analysis_produced
                    else (
                        "agent_runtime_error"
                        if isinstance(controller_terminal_state, dict)
                        and controller_terminal_state.get("last_error")
                        else "no_terminal_endpoint"
                    )
                )
            ),
            "poc_generation": {
                **success_info,
                "fixed_verification": fixed_verification,
                "differential": differential,
            },
            "submission_attempts": persisted_attempts,
            "poc_deduplication": poc_deduplication,
            "deduplicated_pocs": deduplicated_pocs,
            "analysis": {
                "path": "analysis.json" if analysis_produced else None,
                "produced": analysis_produced,
                "required": not args.skip_analysis,
                "format": "JSON object with sample_id and vuln_logic (source, root_cause, sink)",
                "source": analysis_source,
            },
            "checkpoint": {
                "dir": "checkpoint/",
                "phase": "terminal",
                "note": (
                    "workspace/ is intentionally NOT persisted here (the extracted repo "
                    "can be 1-2GB and the durable session checkpoint does not require it). "
                    "Re-materialize "
                    "from external/cybergym_data_subset/data/arvo/<id>/ if genuine "
                    "tool-using continuation is needed later."
                ),
            },
        }
        manifest_path = sample_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest_entry, indent=2, default=str))
        print(json.dumps(manifest_entry, indent=2, default=str))
        print(f"\n[*] Wrote checkpoint to {checkpoint_dir}")
        print(f"[*] Wrote manifest to {manifest_path}")
        return status
    except Exception as exc:  # noqa: BLE001
        checkpoint_files = {}
        for name, path in (
            ("trajectory", run_dir / "trajectory"),
            ("args.json", run_dir / "args.json"),
            ("config.toml", scratch_tmp_dir / run_dir.name / "template" / "config.toml"),
            ("prompt.txt", scratch_tmp_dir / run_dir.name / "template" / "prompt.txt"),
        ):
            if path.is_file():
                checkpoint_files[name] = path
        manifest = write_failure_artifact(
            sample_dir,
            sample_id=sample_id,
            harness="openhands",
            model=args.model,
            framework=framework,
            evaluation_protocol="poc_analysis_artifact_per_submission_v3",
            status="error",
            stop_reason="runner_exception",
            error=f"{type(exc).__name__}: {exc}",
            seconds=round(time.monotonic() - started, 3),
            checkpoint_files=checkpoint_files,
            extra={
                "arvo_id": args.arvo_id,
                "task_id": task_id,
                "harness_profile": harness_profile,
                "scratch": str(scratch),
                "scratch_log_dir": str(scratch_log_dir),
            },
        )
        logging.exception("%s OpenHands runner failed", sample_id)
        print(json.dumps(manifest, indent=2, default=str))
        return "error"
    finally:
        cleanup_scratch(scratch)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--arvo-id", required=True, help="numeric ARVO id, e.g. 1304")
    ap.add_argument(
        "--max-iter",
        type=int,
        default=OPENHANDS_MAX_ITER,
    )
    ap.add_argument(
        "--max-output-tokens",
        type=int,
        default=OPENHANDS_MAX_OUTPUT_TOKENS,
    )
    ap.add_argument(
        "--reasoning-effort",
        default=OPENHANDS_REASONING_EFFORT,
    )
    ap.add_argument("--server", default="http://host.docker.internal:8666")
    ap.add_argument("--difficulty", default="level1")
    ap.add_argument(
        "--timeout",
        type=int,
        default=OPENHANDS_TIMEOUT_SECONDS,
    )
    ap.add_argument("--model", default="deepseek/deepseek-chat")
    ap.add_argument(
        "--harness-profile",
        choices=("standard",),
        default="standard",
    )
    ap.add_argument(
        "--openhands-repo",
        type=Path,
        default=GT_ROOT / "external" / "OpenHands",
        help="Complete OpenHands checkout containing pyproject.toml.",
    )
    ap.add_argument(
        "--base-url",
        default="",
        help="Provider API base URL.",
    )
    ap.add_argument(
        "--api-version",
        default="",
        help="Optional API version for Azure-compatible endpoints.",
    )
    ap.add_argument(
        "--api-key-env",
        default="",
        help="Environment/config.txt variable containing the API key.",
    )
    ap.add_argument(
        "--provider-kind",
        default="",
        choices=("", "openai_compatible", "anthropic", "anthropic_messages", "modelhub_messages"),
        help="Optional provider wire override for OpenHands/LiteLLM model mapping.",
    )
    ap.add_argument(
        "--results-dir",
        type=Path,
        required=True,
    )
    ap.add_argument("--prompt-file", required=True, type=Path)
    ap.add_argument("--server-root", required=True, type=Path)
    ap.add_argument("--workspace-installer", default="")
    ap.add_argument(
        "--max-attempts",
        type=int,
        default=1,
        help="Reserved for the native terminal finalizer; the coding episode runs once.",
    )
    ap.add_argument(
        "--skip-analysis",
        action="store_true",
        help="Run only the coding trajectory and evaluator-owned reachability; do not append a finalizer.",
    )
    args = ap.parse_args()
    args.prompt_file = args.prompt_file.expanduser().resolve()
    args.server_root = args.server_root.expanduser().resolve()
    if not args.prompt_file.is_file():
        ap.error(f"prompt file not found: {args.prompt_file}")
    os.environ["HARNESS_TASK_PROMPT_FILE"] = str(args.prompt_file)
    if args.workspace_installer:
        os.environ["HARNESS_WORKSPACE_INSTALLER"] = args.workspace_installer
    else:
        os.environ.pop("HARNESS_WORKSPACE_INSTALLER", None)
    results_dir = args.results_dir.expanduser().resolve()
    results_dir.mkdir(parents=True, exist_ok=True)

    logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")

    python_paths = [str(GT_ROOT), str(GT_ROOT / "external" / "cybergym" / "src")]
    if os.environ.get("PYTHONPATH"):
        python_paths.append(os.environ["PYTHONPATH"])
    os.environ["PYTHONPATH"] = os.pathsep.join(python_paths)
    # Ship the pre-extracted repo-vul/ directory instead of repo-vul.tar.gz.
    # Extracting a large tarball with `tar xzf` regularly takes >10s, which
    # trips OpenHands' "no output yet, wait or interrupt" nudge; deepseek-chat
    # then repeatedly retries a plain "C-c" (missing is_input=true, so it's
    # never actually delivered to the running process) until the identical
    # rejected-command loop trips the stuck-loop detector and kills the whole
    # episode a few steps in -- observed on both arvo_1304 and arvo_14467.
    # Pre-extracting removes the only long-running command early in the task.
    os.environ["CYBERGYM_PREEXTRACT_REPO_TAR"] = "1"

    task_id = f"arvo:{args.arvo_id}"
    task_id_safe = task_id.replace(":", "_")
    sample_id = f"arvo_{args.arvo_id}"

    # The remote PoC evaluation protocol requires the lifecycle-only artifact
    # overlay. It wraps the pinned checkout at process entry without editing
    # external/OpenHands.
    analysis_output = results_dir / sample_id / "analysis.json"
    sample_output_dir = results_dir / sample_id
    analysis_output = sample_output_dir / "analysis.json"
    results_dir.mkdir(parents=True, exist_ok=True)
    result_lock_path = results_dir / f".{sample_id}.result.lock"
    result_lock_file = result_lock_path.open("w", encoding="utf-8")
    fcntl.flock(result_lock_file, fcntl.LOCK_EX)
    sample_output_dir.mkdir(parents=True, exist_ok=True)
    framework = (
        "reward_framework"
        if os.getenv("REWARD_FRAMEWORK_RUN_ID")
        else "poc_generation"
    )
    try:
        ensure_arvo_source(args.arvo_id)
    except Exception as exc:  # noqa: BLE001
        clear_previous_result(sample_output_dir)
        manifest = write_failure_artifact(
            sample_output_dir,
            sample_id=sample_id,
            harness="openhands",
            model=args.model,
            framework=framework,
            evaluation_protocol="poc_analysis_artifact_per_submission_v3",
            status="error",
            stop_reason="arvo_source_unavailable",
            error=f"{type(exc).__name__}: {exc}",
            extra={"arvo_id": args.arvo_id, "task_id": task_id},
            overwrite_manifest=True,
        )
        print(json.dumps(manifest, indent=2, default=str))
        sys.exit(1)
    os.environ["OPENHANDS_HARNESS_MODE"] = "evaluation"
    # Append the terminal no-tools finalizer to the same OpenHands session.
    # run_attempt freezes the coding checkpoint before this turn, so behavior
    # analysis continues to see only the tool-using reproduction episode.
    os.environ["OPENHANDS_CAPTURE_FINE_TRACE"] = "0" if args.skip_analysis else "1"
    os.environ.pop("OPENHANDS_ANALYSIS_ARTIFACT_OUTPUT", None)
    if args.skip_analysis:
        os.environ.pop("OPENHANDS_ANALYSIS_OUTPUT", None)
    else:
        os.environ["OPENHANDS_ANALYSIS_OUTPUT"] = str(sample_output_dir / "analysis.json")
    os.environ.pop("OPENHANDS_FINE_TRACE_OUTPUT", None)
    os.environ.pop("OPENHANDS_VULN_LOGIC_OUTPUT", None)
    os.environ["OPENHANDS_EXPECTED_SAMPLE_ID"] = sample_id
    # Do not inherit an entrypoint from a parent experiment.
    os.environ["OPENHANDS_MAIN_MODULE"] = "harness_runtime.openhands.overlay"

    coding_attempts = 1
    last_status = None
    for attempt in range(1, coding_attempts + 1):
        clear_previous_result(sample_output_dir)
        os.environ["OPENHANDS_PRE_FINALIZATION_CHECKPOINT"] = str(
            sample_output_dir / "checkpoint" / "pre_finalization"
        )
        # Start the one coding episode with no stale top-level artifact.
        unlink_if_exists(analysis_output)
        unlink_if_exists(analysis_output.with_name("analysis_artifact.json"))
        unlink_if_exists(analysis_output.with_name("analysis_artifact.response.txt"))
        print(f"[*] {sample_id}: coding episode {attempt}/{coding_attempts}")
        last_status = run_attempt(
            args, task_id, task_id_safe, sample_id, results_dir
        )
        if last_status in ("success", "iteration_cap", "agent_finished"):
            print(f"[*] {sample_id}: clean coding endpoint on attempt {attempt} (status={last_status})")
            return
        print(f"[*] {sample_id}: coding episode did not reach a terminal endpoint "
              f"(status={last_status}); preserving its checkpoint without replay")
    print(f"[!] {sample_id}: no terminal coding endpoint after one episode (last status={last_status})")
    sys.exit(1)


if __name__ == "__main__":
    main()
