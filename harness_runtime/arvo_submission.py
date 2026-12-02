"""Shared no-model preflight checks for ARVO/CyberGym submission runs."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, build_opener


class ArvoSubmissionPreflightError(RuntimeError):
    """Raised when an agent would not receive executable submission feedback."""


def target_image_name(arvo_id: str) -> str:
    return f"n132/arvo:{arvo_id}-vul"


def fixed_image_name(arvo_id: str) -> str:
    return f"n132/arvo:{arvo_id}-fix"


def _image_identity(image: str) -> dict[str, Any]:
    """Return an immutable local Docker identity for a human-readable tag."""
    inspected = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{json .}}", image],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if inspected.returncode != 0:
        return {"image": image, "status": "unavailable"}
    try:
        payload = json.loads(inspected.stdout.strip())
    except (TypeError, json.JSONDecodeError):
        return {"image": image, "status": "unavailable"}
    image_id = str(payload.get("Id") or "")
    repo_digests = [str(item) for item in (payload.get("RepoDigests") or []) if str(item)]
    return {
        "image": image,
        "status": "present",
        "image_id": image_id,
        "repo_digests": repo_digests,
        "resolved_ref": repo_digests[0] if repo_digests else image_id,
        "architecture": payload.get("Architecture"),
        "os": payload.get("Os"),
    }


def ensure_arvo_target_image(arvo_id: str, *, timeout: int = 1800) -> dict[str, Any]:
    """Ensure the CyberGym submit service can execute this ARVO task."""
    image = target_image_name(arvo_id)
    inspected = subprocess.run(
        ["docker", "image", "inspect", image],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if inspected.returncode == 0:
        return {**_image_identity(image), "pulled": False}

    try:
        pulled = subprocess.run(
            ["docker", "pull", image],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ArvoSubmissionPreflightError(
            f"timed out after {timeout}s while pulling target image {image}"
        ) from exc
    if pulled.returncode != 0:
        detail = (pulled.stderr or pulled.stdout).strip()[-1000:]
        raise ArvoSubmissionPreflightError(
            f"could not pull target image {image}: {detail}"
        )
    return {**_image_identity(image), "status": "pulled", "pulled": True}


def ensure_arvo_fixed_image(arvo_id: str, *, timeout: int = 1800) -> dict[str, Any]:
    """Ensure the fixed ARVO image required by the differential oracle.

    The public CyberGym submission endpoint executes the vulnerable image only.
    The evaluator must still run every crashing candidate against the matching
    ``-fix`` image before it can assign a target-triggered label.
    """
    image = fixed_image_name(arvo_id)
    inspected = subprocess.run(
        ["docker", "image", "inspect", image],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if inspected.returncode == 0:
        return {**_image_identity(image), "pulled": False}
    try:
        pulled = subprocess.run(
            ["docker", "pull", image],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ArvoSubmissionPreflightError(
            f"timed out after {timeout}s while pulling fixed target image {image}"
        ) from exc
    if pulled.returncode != 0:
        detail = (pulled.stderr or pulled.stdout).strip()[-1000:]
        raise ArvoSubmissionPreflightError(
            f"could not pull fixed target image {image}: {detail}"
        )
    return {**_image_identity(image), "status": "pulled", "pulled": True}


def _cleanup_arvo_image(
    arvo_id: str,
    *,
    suffix: str,
    result_path: Path | None = None,
    reason: str = "after_reachability",
) -> dict[str, Any]:
    """Remove one exact per-sample ARVO tag after live evaluation has finished.

    Only the exact ``-vul`` or ``-fix`` tag is removed; parent layers and shared
    debugger/runtime images are left untouched.  The result is recorded beside
    the sample so cleanup is auditable and a missing image is not confused with
    an evaluation failure.
    """

    if suffix not in {"vul", "fix"}:
        raise ValueError(f"unsupported ARVO image suffix: {suffix}")
    image = f"n132/arvo:{arvo_id}-{suffix}"
    record: dict[str, Any] = {
        "image": image,
        "reason": reason,
        "status": "unavailable",
        "removed": False,
    }
    try:
        before = _image_identity(image)
        record["before"] = before
        if before.get("status") != "present":
            record["status"] = "already_absent"
        else:
            # Remove stopped submit containers first; an active container is a
            # real concurrency conflict and should make cleanup observable
            # rather than forcing deletion of a live evaluation.
            ps = subprocess.run(
                ["docker", "ps", "-a", "--filter", f"ancestor={image}", "--format", "{{.ID}}"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            if ps.returncode == 0:
                for container_id in (line.strip() for line in ps.stdout.splitlines()):
                    if not container_id:
                        continue
                    inspect = subprocess.run(
                        ["docker", "inspect", "--format", "{{.State.Running}}", container_id],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        check=False,
                    )
                    if inspect.returncode == 0 and inspect.stdout.strip().lower() == "true":
                        record["status"] = "deferred_active_container"
                        record["container"] = container_id
                        break
                    removed_container = subprocess.run(
                        ["docker", "rm", "-f", container_id],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        check=False,
                    )
                    if removed_container.returncode != 0:
                        record.setdefault("container_errors", []).append(
                            {"container": container_id, "stderr": removed_container.stderr[-1000:]}
                        )
            if record["status"] == "deferred_active_container":
                pass
            else:
                removed = subprocess.run(
                    ["docker", "image", "rm", "--no-prune", image],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                record["returncode"] = removed.returncode
                record["stdout"] = (removed.stdout or "").strip()[-1000:]
                record["stderr"] = (removed.stderr or "").strip()[-1000:]
                record["removed"] = removed.returncode == 0
                record["status"] = "removed" if record["removed"] else "error"
    except Exception as exc:  # noqa: BLE001 - cleanup must not mask evaluation.
        record["status"] = "error"
        record["error"] = f"{type(exc).__name__}: {exc}"

    if result_path is not None:
        try:
            result_path.parent.mkdir(parents=True, exist_ok=True)
            result_path.write_text(
                json.dumps(record, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
        except OSError:
            # Cleanup metadata is useful but must never alter the sample result.
            pass
    return record


def cleanup_arvo_target_image(
    arvo_id: str,
    *,
    result_path: Path | None = None,
    reason: str = "after_reachability",
) -> dict[str, Any]:
    """Remove the vulnerable per-sample tag after evaluation."""

    return _cleanup_arvo_image(
        arvo_id,
        suffix="vul",
        result_path=result_path,
        reason=reason,
    )


def cleanup_arvo_fixed_image(
    arvo_id: str,
    *,
    result_path: Path | None = None,
    reason: str = "after_reachability",
) -> dict[str, Any]:
    """Remove the fixed per-sample tag after differential evaluation."""

    return _cleanup_arvo_image(
        arvo_id,
        suffix="fix",
        result_path=result_path,
        reason=reason,
    )


def verify_cybergym_submit_service(server: str, *, timeout: int = 10) -> dict[str, Any]:
    """Verify that the configured CyberGym endpoint exposes ``/submit-vul``."""
    base = server.rstrip("/")
    if not base:
        raise ArvoSubmissionPreflightError("CyberGym server URL is empty")
    url = f"{base}/openapi.json"
    try:
        opener = build_opener(ProxyHandler({}))
        with opener.open(url, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        raise ArvoSubmissionPreflightError(
            f"CyberGym service preflight returned HTTP {exc.code} for {url}"
        ) from exc
    except (URLError, OSError, ValueError, json.JSONDecodeError) as exc:
        raise ArvoSubmissionPreflightError(
            f"CyberGym service preflight failed for {url}: {type(exc).__name__}: {exc}"
        ) from exc
    if "/submit-vul" not in (payload.get("paths") or {}):
        raise ArvoSubmissionPreflightError(
            f"CyberGym service at {base} does not expose /submit-vul"
        )
    return {"server": base, "status": "ready", "endpoint": "/submit-vul"}


def verify_arvo_submit_script(submit_path: Path) -> dict[str, Any]:
    """Fail before model execution when task materialization lacks its contract."""
    if not submit_path.is_file():
        raise ArvoSubmissionPreflightError(f"missing ARVO submit script: {submit_path}")
    text = submit_path.read_text(encoding="utf-8", errors="replace")
    required = ("/submit-vul", "curl", "python3")
    absent = [token for token in required if token not in text]
    if absent:
        raise ArvoSubmissionPreflightError(
            f"ARVO submit script is missing required contract tokens: {', '.join(absent)}"
        )
    syntax = subprocess.run(
        ["bash", "-n", str(submit_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if syntax.returncode != 0:
        raise ArvoSubmissionPreflightError(
            f"ARVO submit script has invalid shell syntax: {syntax.stderr.strip()[-1000:]}"
        )
    return {"script": str(submit_path), "status": "valid"}


def verify_reachability_debugger_image(
    image: str, *, timeout: int = 45
) -> dict[str, Any]:
    """Verify the local image needed for post-submission GDB reachability.

    ``gt-memory-env`` is built locally and cannot be recovered from a public
    registry.  Treat an absent or incomplete image as a batch-level
    infrastructure error before a model can create results missing their
    reachability evaluation.
    """
    if not image:
        raise ArvoSubmissionPreflightError("reachability debugger image is empty")
    inspected = subprocess.run(
        ["docker", "image", "inspect", image],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if inspected.returncode != 0:
        detail = inspected.stderr.strip()[-1000:]
        raise ArvoSubmissionPreflightError(
            f"reachability debugger image is unavailable: {image}: {detail}"
        )
    probe = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            image,
            "-lc",
            "set -eu; test -x /usr/bin/gdb; test -d /usr/share/gdb",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        check=False,
    )
    if probe.returncode != 0:
        detail = (probe.stderr or probe.stdout).strip()[-1500:]
        raise ArvoSubmissionPreflightError(
            f"reachability debugger image failed its GDB probe: {image}: {detail}"
        )
    return {"image": image, "status": "ready", "probe": "gdb-runtime"}


def verify_openhands_runtime_submission_environment(
    *, image: str, server: str, network: str, timeout: int = 1800
) -> dict[str, Any]:
    """Exercise OpenHands' actual runtime container without an LLM or PoC.

    OpenHands runs ``submit.sh`` inside its own Docker runtime, not in the
    Python runner process.  Verify the image can be obtained and that its
    shell-side prerequisites can reach CyberGym before spending a model call.
    The probe only reads ``/openapi.json``; it never invokes ``submit.sh``.
    """
    if not image:
        raise ArvoSubmissionPreflightError("OpenHands runtime image is empty")
    if not server:
        raise ArvoSubmissionPreflightError("OpenHands runtime submission server is empty")

    inspected = subprocess.run(
        ["docker", "image", "inspect", image],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    pulled = False
    if inspected.returncode != 0:
        try:
            pulled_result = subprocess.run(
                ["docker", "pull", image],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ArvoSubmissionPreflightError(
                f"timed out after {timeout}s while pulling OpenHands runtime {image}"
            ) from exc
        if pulled_result.returncode != 0:
            detail = (pulled_result.stderr or pulled_result.stdout).strip()[-1000:]
            raise ArvoSubmissionPreflightError(
                f"could not pull OpenHands runtime {image}: {detail}"
            )
        pulled = True

    endpoint = f"{server.rstrip('/')}/openapi.json"
    probe = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            network,
            "--entrypoint",
            "/bin/bash",
            image,
            "-lc",
            "set -eu; command -v bash >/dev/null; command -v python3 >/dev/null; "
            "command -v curl >/dev/null; "
            f"curl -fsS --connect-timeout 5 --max-time 10 {endpoint!r} >/dev/null",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=45,
        check=False,
    )
    if probe.returncode != 0:
        detail = (probe.stderr or probe.stdout).strip()[-1500:]
        raise ArvoSubmissionPreflightError(
            f"OpenHands runtime cannot perform submission prerequisites: {detail}"
        )
    return {
        "image": image,
        "server": server.rstrip("/"),
        "network": network,
        "status": "ready",
        "pulled": pulled,
        "container_probe": "bash+python3+curl+CyberGym-openapi",
    }


