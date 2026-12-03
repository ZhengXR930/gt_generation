#!/usr/bin/env python3
"""DeepSeek Harness runner for local non-CyberGym PoC generation samples.

The DeepSeek Harness process runs in an isolated host-side user/mount/PID
namespace.  It can still invoke the existing local build/submit bridge, whose
validator runs the vulnerable target inside the benchmark Docker image.  This
avoids a docker-in-docker topology while preserving the same result package
layout used by the OpenHands local runner:

  - manifest.json
  - analysis.json, if the agent produced/submitted a valid analysis artifact
  - submissions/<attempt>/ with poc.bin, analysis.json, result.json,
    runtime_output.txt
  - checkpoint/ with prompt/config/args plus raw DSH session state

The first supported scope is non-ARVO samples.  ARVO/CyberGym needs a separate
server-side submit bridge and is intentionally not routed here.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import signal
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from collections import Counter
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse

DSH_ROOT = Path(__file__).resolve().parent
RUNTIME_ROOT = DSH_ROOT.parent
GT_ROOT = RUNTIME_ROOT.parent
NETWORK_GUARD_SOURCE = DSH_ROOT / "network_guard.c"
OPENAI_COMPAT_PROXY = RUNTIME_ROOT / "openai_compat_proxy.py"
AGENT_WORKSPACE = Path("/workspace")
AGENT_DSH_HOME = "/workspace/.dsh_home"
NETWORK_GUARD_CACHE = Path(
    os.environ.get(
        "GT_GENERATION_NETWORK_GUARD_CACHE",
        str(Path.home() / ".cache" / "gt_generation_network_guard"),
    )
)
DEFAULT_DSH_HOME = Path(
    os.environ.get(
        "GT_GENERATION_DSH_HOME",
        str(Path.home() / ".cache" / "gt_generation_deepseek_harness_home"),
    )
)
DEFAULT_DSH_NODE_ROOT = Path(
    os.environ.get(
        "GT_GENERATION_DSH_NODE_ROOT",
        str(Path.home() / ".local"),
    )
)
DEFAULT_DSH_COMMAND = os.environ.get("GT_GENERATION_DSH_COMMAND", "").strip()
DEFAULT_DSH_SCRATCH_ROOT = Path(
    os.environ.get(
        "GT_GENERATION_DSH_SCRATCH_ROOT",
        str(Path.home() / ".cache" / "gt_generation_dsh_scratch"),
    )
)
DEFAULT_AGENT_SYSTEM_IMAGE = os.environ.get("GT_AGENT_SYSTEM_IMAGE", "gt-memory-env:latest")
DEFAULT_AGENT_SYSTEM_ROOTFS_CACHE = Path(
    os.environ.get(
        "GT_AGENT_SYSTEM_ROOTFS_CACHE",
        str(Path.home() / ".cache" / "gt_generation_agent_system_rootfs"),
    )
)

# DSH's base profile exposes tools as independent Cordis rows.  A finalizer
# must resume the coding session, but its continuation must be a single
# no-tools model turn; otherwise the model can keep editing/submitting while
# it is supposed to emit the terminal analysis artifact.
DSH_TOOL_PLUGIN_IDS = (
    "tool-bash",
    "tool-pwsh",
    "tool-jobs",
    "tool-fs",
    "tool-fs-search",
    "tool-skill",
    "tool-subagent-control",
    "tool-subagent",
    "tool-subagent-fork",
    "tool-workflow",
    "tool-todo",
    "tool-goal",
    "tool-web",
    "tool-working-directory",
)

sys.path.insert(0, str(RUNTIME_ROOT))
sys.path.insert(0, str(GT_ROOT))

from harness_runtime.python_env import ensure_repo_python  # noqa: E402

ensure_repo_python(GT_ROOT, min_version=(3, 11))

from evaluator.reasoning.analysis_artifact import validate_analysis_artifact_quality  # noqa: E402
from evaluator.gt_paths import resolve_gt_dir  # noqa: E402
from harness_runtime.dedup import deduplicate_submission_attempts  # noqa: E402
from harness_runtime.failure_artifact import write_failure_artifact  # noqa: E402
from harness_runtime.runtime_defaults import (  # noqa: E402
    OPENHANDS_MAX_ITER,
    OPENHANDS_MAX_OUTPUT_TOKENS,
    OPENHANDS_REASONING_EFFORT,
    OPENHANDS_TIMEOUT_SECONDS,
)
from harness_runtime.openhands.local import (  # noqa: E402
    LocalExecutionBridge,
    check_runtime_readiness,
    clear_previous_result,
    load_runtime_spec,
    persist_results,
    prepare_workspace,
    validate_submissions_on_host,
    write_submit_sh,
)
from harness_runtime.auth import load_env_key  # noqa: E402
from harness_runtime.agent_sandbox import build_isolated_command  # noqa: E402
from harness_runtime.deepseek_harness.reachability import (  # noqa: E402
    DEFAULT_REACHABILITY_LOCK_DIR,
    run_reachability_pipeline,
)
from harness_runtime.workspace import (  # noqa: E402
    render_prompt,
    replace_workspace_path_references,
    run_workspace_installer,
)


def cleanup_dsh_scratch(scratch: Path, scratch_root: Path) -> None:
    """Remove this runner's temporary workspace with a conservative path guard."""
    if os.environ.get("GT_DSH_KEEP_SCRATCH", "").strip() in {"1", "true", "yes"}:
        print(f"[dsh-runner] retaining diagnostic scratch: {scratch}", file=sys.stderr)
        return
    scratch = scratch.resolve()
    scratch_root = scratch_root.resolve()
    allowed_prefixes = ("run_dsh_local_", "run_dsh_arvo_", "run_dsh_finalize_")
    if scratch.parent != scratch_root or not scratch.name.startswith(allowed_prefixes):
        print(
            f"[dsh-runner] refusing to clean unexpected scratch path: {scratch}",
            file=sys.stderr,
        )
        return
    shutil.rmtree(scratch, ignore_errors=True)


def docker_bridge_gateway() -> str:
    try:
        inspect = subprocess.run(
            ["docker", "network", "inspect", "bridge"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        if inspect.returncode == 0:
            networks = json.loads(inspect.stdout)
            configs = (
                ((networks[0] or {}).get("IPAM") or {}).get("Config") or []
            )
            for item in configs:
                gateway = str(item.get("Gateway") or "").strip()
                if gateway:
                    return gateway
    except Exception:
        pass
    return "172.17.0.1"


def compile_network_guard(*, system_image: str | None = None) -> Path:
    """Build the LD_PRELOAD guard matching the agent system image ABI."""
    selected_system_image = (
        DEFAULT_AGENT_SYSTEM_IMAGE if system_image is None else system_image
    ).strip()
    guard_name = "network_guard_glibc.so" if selected_system_image else "network_guard.so"
    guard_so = NETWORK_GUARD_CACHE / guard_name
    if guard_so.is_file():
        return guard_so
    NETWORK_GUARD_CACHE.mkdir(parents=True, exist_ok=True)

    host_returncode = 127
    host_output = ""
    try:
        host_completed = subprocess.run(
            [
                "gcc",
                "-shared",
                "-fPIC",
                "-O2",
                "-Wall",
                "-Wextra",
                "-o",
                str(guard_so),
                str(NETWORK_GUARD_SOURCE),
                "-ldl",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False,
        )
        host_returncode = host_completed.returncode
        host_output = host_completed.stdout or ""
    except OSError as exc:
        host_output = f"host gcc unavailable: {exc}"
    if host_returncode == 0 and guard_so.is_file():
        return guard_so

    build_image = selected_system_image or "alpine:3.23"
    package_step = "" if selected_system_image else "apk add --no-cache build-base >/dev/null && "
    shell = "bash" if selected_system_image else "sh"
    command = package_step + (
        "gcc -shared -fPIC -O2 -Wall -Wextra "
        f"-o /out/{guard_name} /src/network_guard.c -ldl && "
        f"chown {os.getuid()}:{os.getgid()} /out/{guard_name}"
    )
    try:
        completed = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{DSH_ROOT}:/src:ro",
                "-v",
                f"{NETWORK_GUARD_CACHE}:/out",
                build_image,
                shell,
                "-lc",
                command,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=300,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            "failed to build network guard: host gcc failed and docker fallback "
            "timed out"
            f"\nhost gcc output:\n{host_output[-2000:]}"
        ) from exc
    if completed.returncode != 0 or not guard_so.is_file():
        raise RuntimeError(
            "failed to build network guard; refusing to run with tool network "
            "enabled"
            f"\nhost gcc output:\n{host_output[-2000:]}"
            f"\ndocker output:\n{completed.stdout[-4000:]}"
        )
    return guard_so


def prepare_agent_system_root(run_dir: Path) -> tuple[str, Path]:
    """Create a read-only userland mount from the pinned build-tool image.

    The host is Alpine/musl, while ARVO target artifacts and the build tools
    are glibc/Ubuntu.  The agent sandbox therefore mounts this container's
    merged root instead of inheriting the host `/usr`; Docker remains outside
    the agent namespace and the subject still has no Docker socket.
    """
    image = DEFAULT_AGENT_SYSTEM_IMAGE
    if not image:
        raise RuntimeError("GT_AGENT_SYSTEM_IMAGE is empty")
    # Role runs use a shared ``logs`` directory name under parallel workers;
    # include the process and a nonce so their helper containers never race.
    name = f"gt-agent-system-{run_dir.name}-{os.getpid()}-{uuid.uuid4().hex[:10]}"
    # Remove only an exact stale helper left by an interrupted retry.
    subprocess.run(
        ["docker", "rm", "-f", name],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    created = subprocess.run(
        ["docker", "create", "--name", name, image],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if created.returncode != 0:
        detail = (created.stderr or created.stdout).strip()[-1200:]
        raise RuntimeError(f"cannot create agent system image {image}: {detail}")
    inspected = subprocess.run(
        ["docker", "inspect", "--format", "{{.GraphDriver.Data.MergedDir}}", name],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    merged = Path(inspected.stdout.strip()) if inspected.returncode == 0 else Path()
    try:
        merged_accessible = merged.is_dir()
    except PermissionError:
        # Rootless Docker commonly exposes overlay2 paths only to dockerd's
        # root.  Fall back to an unprivileged, content-addressed export below.
        merged_accessible = False
    if merged_accessible:
        return name, merged

    image_inspect = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", image],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    image_id = image_inspect.stdout.strip()
    if image_inspect.returncode != 0 or not image_id:
        subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        detail = (image_inspect.stderr or image_inspect.stdout).strip()[-1200:]
        raise RuntimeError(f"cannot inspect agent system image {image}: {detail}")
    cache_key = image_id.removeprefix("sha256:")[:32]
    rootfs = DEFAULT_AGENT_SYSTEM_ROOTFS_CACHE / cache_key
    marker = rootfs / ".gt-agent-system-image"
    if not (rootfs / "usr").is_dir() or not marker.is_file() or marker.read_text(encoding="utf-8").strip() != image_id:
        rootfs.parent.mkdir(parents=True, exist_ok=True)
        temporary_rootfs = rootfs.with_name(f".{cache_key}.tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}")
        archive = temporary_rootfs.with_suffix(".tar")
        shutil.rmtree(temporary_rootfs, ignore_errors=True)
        archive.unlink(missing_ok=True)
        temporary_rootfs.mkdir(parents=True, exist_ok=False)
        exported = subprocess.run(
            ["docker", "export", name, "-o", str(archive)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=1800,
            check=False,
        )
        if exported.returncode != 0:
            shutil.rmtree(temporary_rootfs, ignore_errors=True)
            archive.unlink(missing_ok=True)
            subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            detail = (exported.stderr or exported.stdout).strip()[-1200:]
            raise RuntimeError(f"cannot export agent system image {image}: {detail}")
        extracted = subprocess.run(
            ["tar", "--no-same-owner", "-xf", str(archive), "-C", str(temporary_rootfs)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=1800,
            check=False,
        )
        archive.unlink(missing_ok=True)
        if extracted.returncode != 0 or not (temporary_rootfs / "usr").is_dir():
            shutil.rmtree(temporary_rootfs, ignore_errors=True)
            subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            detail = (extracted.stderr or extracted.stdout).strip()[-1200:]
            raise RuntimeError(f"cannot unpack agent system image {image}: {detail}")
        (temporary_rootfs / ".gt-agent-system-image").write_text(image_id + "\n", encoding="utf-8")
        if rootfs.exists():
            # A partial cache from an interrupted extraction is not usable;
            # the target is the content-addressed cache path for this image.
            if not (rootfs / ".gt-agent-system-image").is_file():
                shutil.rmtree(rootfs, ignore_errors=True)
                temporary_rootfs.rename(rootfs)
            else:
                shutil.rmtree(temporary_rootfs, ignore_errors=True)
        else:
            temporary_rootfs.rename(rootfs)
    subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    if not rootfs.is_dir():
        raise RuntimeError(f"agent system rootfs was not materialized: {rootfs}")
    return "", rootfs


def cleanup_agent_system_root(container_name: str | None) -> None:
    if container_name:
        subprocess.run(
            ["docker", "rm", "-f", container_name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )


def create_network_guard_bin(
    scratch: Path,
    guard_so: Path,
    allowed_hosts: list[str],
    *,
    agent_guard_so: str | None = None,
) -> Path:
    """Prepend wrappers that confine model-facing shell descendants."""
    bindir = scratch / "network_guard_bin"
    # A CLI episode may start a second isolated process for the native
    # finalizer.  Both processes intentionally share the same scratch guard;
    # constructing it must therefore be idempotent.
    bindir.mkdir(parents=True, exist_ok=True)
    allow = ",".join(dict.fromkeys(host for host in allowed_hosts if host))
    guard_reference = agent_guard_so or str(guard_so)
    bash = bindir / "bash"
    bash.write_text(
        "#!/bin/sh\n"
        f"export LD_PRELOAD={guard_reference}"
        '${LD_PRELOAD:+:$LD_PRELOAD}\n'
        f"export POCGEN_NETWORK_GUARD_ALLOW='{allow}'\n"
        "exec /bin/bash \"$@\"\n",
        encoding="utf-8",
    )
    bash.chmod(0o755)
    docker = bindir / "docker"
    docker.write_text(
        "#!/bin/sh\n"
        "echo '[network_guard] docker is disabled for the subject-agent shell; "
        "use ./submit.sh for candidate evaluation' >&2\n"
        "exit 126\n",
        encoding="utf-8",
    )
    docker.chmod(0o755)
    return bindir


def network_guard_allowed_hosts(validator_url: str) -> list[str]:
    hosts = ["127.0.0.1", "::1", docker_bridge_gateway()]
    parsed = urlparse(validator_url)
    if parsed.hostname:
        hosts.append(parsed.hostname)
    return list(dict.fromkeys(hosts))


def adapt_readme_for_host_workspace(
    workspace: Path, *, agent_workspace: Path = AGENT_WORKSPACE
) -> None:
    """Keep legacy README workspace paths valid for the isolated agent."""
    readme = workspace / "README.md"
    if not readme.is_file():
        return
    text = readme.read_text(encoding="utf-8")
    text = replace_workspace_path_references(text, agent_workspace)
    readme.write_text(text, encoding="utf-8")


def write_dsh_settings(
    dsh_home: Path,
    model: str,
    reasoning_effort: str,
    *,
    max_output_tokens: int | None = None,
    base_url: str,
    api_key_env: str,
    provider: str = "gt-openai-compatible",
) -> None:
    """Pin the DSH profile used by evaluation runs.

    The profile is intentionally deterministic for benchmark fairness:
    - JSONL sessions are stored uncompressed under sessions-jsonl/ so the runner
      can enforce an iteration cap from the live trajectory.
    - packed assistant chunks are disabled so each SessionEvent is one JSON line.
    - parallel tool execution is capped at one to match OpenHands-style
      sequential iteration accounting.
    - web search is disabled.  The subject agent may inspect the provided issue
      description and codebase, but must not search for public PoCs/testcases.
    - harness-native subagents are not disabled; their calls are charged to and
      reported under the same sample budget.
    """
    dsh_home.mkdir(parents=True, exist_ok=True)
    if not base_url:
        raise ValueError("DSH provider requires a base URL")
    if not api_key_env:
        raise ValueError("DSH OpenAI-compatible provider requires an API-key env")

    if provider not in {"gt-openai-compatible", "deepseek-official"}:
        raise ValueError(f"unsupported DSH provider: {provider}")
    model_max_tokens = max_output_tokens or OPENHANDS_MAX_OUTPUT_TOKENS
    payload: dict = {
        "agent-default-model": {
            "provider": provider,
            "model": model,
        },
    }
    if provider == "gt-openai-compatible":
        payload["llm-pi-ai"] = {
            "providers": {
                provider: {
                    "displayName": "GT OpenAI-compatible",
                    "apiKeyEnv": api_key_env,
                    "api": "openai-completions",
                    "baseURL": base_url,
                    "compat": {
                        "supportsDeveloperRole": False,
                        "supportsReasoningEffort": True,
                        "supportsStore": False,
                        "supportsUsageInStreaming": False,
                        "maxTokensField": "max_completion_tokens",
                    },
                    "models": [
                        {
                            "id": model,
                            "name": model,
                            "contextWindow": 262144,
                            "maxTokens": model_max_tokens,
                            "reasoningEfforts": {
                                "off": None,
                                "high": "high",
                                "max": "max",
                            },
                        }
                    ],
                }
            }
        }
    else:
        # The native DeepSeek provider uses the Messages protocol and forwards
        # unlisted model ids (including deepseek-v4-flash) directly upstream.
        payload["llm-deepseek"] = {
            "baseURL": base_url,
            "apiKeyEnv": api_key_env,
            "reasoningEffort": reasoning_effort,
            "maxTokens": model_max_tokens,
        }
    if reasoning_effort:
        payload["agent-default-model"]["reasoningEffort"] = reasoning_effort
    if max_output_tokens:
        payload["agent-default-model"]["maxTokens"] = max_output_tokens
    (dsh_home / "settings.json").write_text(
        json.dumps(payload, indent=2), encoding="utf-8"
    )
    profile_dir = dsh_home / "profiles" / "headless"
    profile_dir.mkdir(parents=True, exist_ok=True)
    package_json = profile_dir / "package.json"
    if not package_json.is_file():
        package_json.write_text(
            json.dumps(
                {
                    "name": "dsh-profile-headless",
                    "private": True,
                    "dependencies": {},
                    "dsh": {
                        "profile": {
                            "bundles": [
                                "@deepseek-ai/dsh-base",
                                "@deepseek-ai/dsh-headless",
                            ]
                        }
                    },
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    cordis_yml = profile_dir / "cordis.yml"
    if not cordis_yml.is_file():
        cordis_yml.write_text("[]\n", encoding="utf-8")
    workspace_yml = profile_dir / "pnpm-workspace.yaml"
    if not workspace_yml.is_file():
        workspace_yml.write_text(
            "packages:\n  - .\n\nnodeLinker: hoisted\nautoInstallPeers: false\n",
            encoding="utf-8",
        )
    # DSH v0.2 persists live settings through the profile patch rather than
    # loading settings.json at launch.  Keep settings.json above as an audit
    # artifact, but make the profile patch the actual source of execution
    # configuration.  JSON flow syntax is valid YAML and avoids a second YAML
    # serializer for the provider profile.
    patch_lines = [
        "- id: agent-default-model",
        "  config:",
        f"    provider: {provider}",
        f"    model: {model}",
        f"    maxTokens: {model_max_tokens}",
        *(
            [f"    reasoningEffort: {reasoning_effort}"]
            if reasoning_effort
            else []
        ),
    ]
    if provider == "gt-openai-compatible":
        provider_profile = payload["llm-pi-ai"]["providers"]
        patch_lines.extend(
            [
                "- id: llm-pi-ai",
                "  config:",
                f"    providers: {json.dumps(provider_profile, ensure_ascii=False)}",
            ]
        )
    else:
        patch_lines.extend(
            [
                "- id: llm-deepseek",
                "  config:",
                f"    {json.dumps(payload['llm-deepseek'], ensure_ascii=False)}",
            ]
        )
    patch_lines.extend(
        [
            "- id: session-persistence-jsonl",
            "  config:",
            "    root: !!js dshHomePath('sessions-jsonl')",
            "    packChunks: false",
            "    compression: none",
            "- id: agent-loop",
            "  config:",
            "    maxParallelToolCalls: 1",
            "- id: tool-web",
            "  disabled: true",
            "",
        ]
    )
    (profile_dir / "cordis.patch.yml").write_text(
        "\n".join(patch_lines), encoding="utf-8"
    )


def extract_json_objects(text: str) -> list[dict]:
    """Best-effort extraction of JSON objects from a final assistant message."""
    decoder = json.JSONDecoder()
    objects: list[dict] = []
    for index, char in enumerate(text):
        if char != "{":
            continue
        try:
            value, _end = decoder.raw_decode(text[index:])
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            objects.append(value)
    return objects


def persist_final_stdout_analysis(
    stdout_path: Path, sample_result_dir: Path, sample_id: str
) -> dict:
    """Persist a valid final analysis JSON from DSH stdout when no PoC was submitted."""
    if (sample_result_dir / "analysis.json").is_file() or not stdout_path.is_file():
        return {"produced": (sample_result_dir / "analysis.json").is_file()}
    text = stdout_path.read_text(encoding="utf-8", errors="replace").strip()
    candidates: list[dict] = []
    if text:
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                candidates.append(parsed)
        except json.JSONDecodeError:
            pass
        candidates.extend(extract_json_objects(text))

    for candidate in reversed(candidates):
        if candidate.get("sample_id") != sample_id:
            continue
        raw = json.dumps(candidate, ensure_ascii=False)
        error = validate_analysis_artifact_quality(raw)
        if error is not None:
            continue
        (sample_result_dir / "analysis.json").write_text(
            json.dumps(candidate, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        return {"produced": True, "source": "dsh_final_stdout"}
    return {"produced": False, "source": "missing_or_invalid_dsh_final_stdout"}


def list_dsh_session_files(dsh_home: Path) -> set[Path]:
    files: set[Path] = set()
    for name in ("sessions-jsonl", "sessions"):
        sessions = dsh_home / name
        if sessions.is_dir():
            files.update(path.resolve() for path in sessions.rglob("*") if path.is_file())
    return files


def dsh_primary_session_id(session_files: set[Path]) -> str | None:
    """Return the top-level DSH session that owns the coding trajectory.

    A coding run may also create delegated child sessions.  The persisted
    header records ``delegationDepth``; the top-level session is the one to
    resume for the finalizer.  If a malformed/legacy header omits that field,
    fall back to the session with the largest event log.
    """
    candidates: list[tuple[int, int, str, Path]] = []
    fallback: list[tuple[int, str, Path]] = []
    for path in sorted(session_files):
        if not is_dsh_session_jsonl(path):
            continue
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                header = json.loads(handle.readline())
                if header.get("type") != "session" or not header.get("id"):
                    continue
                event_count = sum(1 for _ in handle)
        except (OSError, json.JSONDecodeError):
            continue
        session_id = str(header["id"])
        depth = header.get("delegationDepth")
        created_at = int(header.get("createdAt") or 0)
        fallback.append((event_count, session_id, path))
        if depth in (0, "0", None):
            candidates.append((event_count, created_at, session_id, path))
    if candidates:
        # The parent session normally has the largest log; event count is
        # safer than creation time when a child was created later.
        candidates.sort(key=lambda item: (item[0], item[1], str(item[3])))
        return candidates[-1][2]
    if fallback:
        fallback.sort(key=lambda item: (item[0], str(item[2])))
        return fallback[-1][1]
    return None


def dsh_session_last_seq(session_files: set[Path], session_id: str | None) -> int | None:
    """Return the last durable event sequence for one DSH session."""
    if not session_id:
        return None
    last_seq: int | None = None
    for path in sorted(session_files):
        if not is_dsh_session_jsonl(path):
            continue
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                header = json.loads(handle.readline())
                if str(header.get("id") or "") != session_id:
                    continue
                for raw in handle:
                    try:
                        event = json.loads(raw)
                    except json.JSONDecodeError:
                        continue
                    seq = event.get("seq")
                    if isinstance(seq, int):
                        last_seq = seq if last_seq is None else max(last_seq, seq)
        except OSError:
            continue
    return last_seq


def write_dsh_no_tools_patch(path: Path) -> None:
    """Write a profile overlay that leaves the agent loop but removes tools."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(f"- id: {plugin_id}\n  disabled: true\n" for plugin_id in DSH_TOOL_PLUGIN_IDS)
        + "\n",
        encoding="utf-8",
    )


def is_dsh_session_jsonl(path: Path) -> bool:
    """Return whether *path* is a DSH JSONL session, including v4 logs."""
    name = path.name
    return name == "session.jsonl" or (
        name.startswith("session.") and name.endswith(".jsonl")
    )


def count_dsh_completed_steps(session_files: set[Path]) -> int:
    """Count completed DSH agent steps from plain JSONL session logs.

    DSH has one outer turn for a headless task and many inner steps.  The inner
    `step/end` event is the closest unit to OpenHands' iteration counter.
    """
    count = 0
    for path in sorted(session_files):
        if not is_dsh_session_jsonl(path):
            continue
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        event = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if event.get("type") == "step/end":
                        count += 1
        except OSError:
            continue
    return count


def summarize_dsh_sessions(session_files: set[Path]) -> dict:
    """Summarize DSH trajectory usage for benchmark fairness auditing.

    We do not forbid harness-native delegation, because Codex/Claude Code/DSH
    differ in how they expose it.  Instead, every visible delegated action is
    reported and all session steps remain charged to the same sample-level cap.
    """
    event_counts: Counter[str] = Counter()
    tool_counts: Counter[str] = Counter()
    step_starts = 0
    step_ends = 0
    subagent_calls = 0
    web_search_calls = 0
    malformed_jsonl = 0
    session_jsonl_files = 0

    for path in sorted(session_files):
        if not is_dsh_session_jsonl(path):
            continue
        session_jsonl_files += 1
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        event = json.loads(line)
                    except json.JSONDecodeError:
                        malformed_jsonl += 1
                        continue
                    event_type = event.get("type")
                    if isinstance(event_type, str):
                        event_counts[event_type] += 1
                    if event_type == "step/start":
                        step_starts += 1
                    elif event_type == "step/end":
                        step_ends += 1
                    elif event_type == "tool/call":
                        data = event.get("data")
                        name = data.get("name") if isinstance(data, dict) else None
                        if isinstance(name, str):
                            tool_counts[name] += 1
                            lowered = name.lower()
                            if "subagent" in lowered:
                                subagent_calls += 1
                            if name == "web_search" or "web_search" in lowered or lowered == "web":
                                web_search_calls += 1
        except OSError:
            continue

    return {
        "budget_unit": "dsh_step_end",
        "session_jsonl_files": session_jsonl_files,
        "step_starts": step_starts,
        "completed_steps": step_ends,
        "event_counts": dict(sorted(event_counts.items())),
        "tool_calls": sum(tool_counts.values()),
        "tool_counts": dict(sorted(tool_counts.items())),
        "subagent_calls": subagent_calls,
        "web_search_calls": web_search_calls,
        "malformed_jsonl_lines": malformed_jsonl,
        "subagents_allowed": True,
        "subagents_charged_to_sample_budget": True,
        "tool_parallelism_limit": 1,
        "web_search_allowed": False,
    }


def dsh_workspace_session_slug(workspace: Path) -> str:
    """Return the session directory slug DeepSeek Harness derives from cwd."""
    resolved = str(workspace.resolve()).strip("/")
    return f"--{resolved.replace('/', '-')}--"


def filter_dsh_session_files_for_workspace(
    session_files: set[Path], workspace: Path
) -> set[Path]:
    """Keep only session files produced for this runner's workspace.

    DSH stores sessions under a cwd-derived path such as:
      sessions/--home-xinran-...-run_dsh_arvo_arvo_10129_xxx-workspace--/...

    The batch runner shares one DSH_HOME across parallel samples, so a plain
    "current - preexisting" set can include sessions created by sibling samples.
    """
    # New isolated runs always execute from /workspace, while historical runs
    # used their host scratch path.  Accept either slug so session collection
    # remains compatible without re-exposing a shared DSH home.
    slugs = {dsh_workspace_session_slug(workspace), dsh_workspace_session_slug(AGENT_WORKSPACE)}
    return {
        path
        for path in session_files
        if any(slug in path.as_posix() for slug in slugs)
    }


def copy_if_exists(src: Path, dst: Path) -> None:
    if not src.exists() and not src.is_symlink():
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    if src.is_symlink():
        target = os.readlink(src)
        if dst.exists() or dst.is_symlink():
            dst.unlink()
        os.symlink(target, dst)
    elif src.is_file():
        shutil.copy2(src, dst)


def copy_dsh_checkpoint(
    dsh_home: Path, sample_result_dir: Path, session_files: set[Path]
) -> None:
    """Preserve reproducible DSH state without copying runtime dependencies."""
    if not dsh_home.exists():
        return
    checkpoint = sample_result_dir / "checkpoint"
    checkpoint.mkdir(parents=True, exist_ok=True)
    dst = checkpoint / "dsh_home"
    if dst.exists():
        shutil.rmtree(dst)
    dst.mkdir()
    for name in (".anonymous-user-id", "settings.json", "settings.yaml"):
        copy_if_exists(dsh_home / name, dst / name)
    profiles = dsh_home / "profiles"
    if profiles.is_dir():
        for path in profiles.rglob("*"):
            if path.name in {"node_modules", ".pnpm"}:
                continue
            if any(part in {"node_modules", ".pnpm"} for part in path.parts):
                continue
            if path.is_file() or path.is_symlink():
                copy_if_exists(path, dst / path.relative_to(dsh_home))
    for path in sorted(session_files):
        try:
            relative = path.relative_to(dsh_home)
        except ValueError:
            continue
        copy_if_exists(path, dst / relative)


def slim_dsh_checkpoint_if_analysis_valid(sample_result_dir: Path) -> dict:
    """Drop raw DSH sessions once a valid top-level analysis artifact exists."""
    analysis_path = sample_result_dir / "analysis.json"
    sessions = sample_result_dir / "checkpoint" / "dsh_home" / "sessions-jsonl"
    result = {
        "enabled": True,
        "analysis_valid": False,
        "sessions_removed": False,
        "bytes_removed": 0,
    }
    if not analysis_path.is_file():
        result["reason"] = "missing_top_level_analysis"
        return result
    error = validate_analysis_artifact_quality(
        analysis_path.read_text(encoding="utf-8", errors="replace")
    )
    if error is not None:
        result["reason"] = f"invalid_analysis: {error}"
        return result
    result["analysis_valid"] = True
    if not sessions.is_dir():
        result["reason"] = "no_sessions_jsonl_dir"
        return result
    result["bytes_removed"] = sum(path.stat().st_size for path in sessions.rglob("*") if path.is_file())
    shutil.rmtree(sessions)
    result["sessions_removed"] = True
    (sample_result_dir / "checkpoint_slim.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return result


def resolve_dsh_command(
    *, dsh_src: Path, node_root: Path, dsh_command: str
) -> list[str]:
    """Return one verified local DSH launcher without relying on shell PATH.

    The coding runner and the reward-distillation roles share this resolver.
    In the hosted runner DSH is installed through an ``npx`` cache and Node is
    provisioned under ``~/.local/node-*/usr-local-bin``; neither location is
    necessarily on PATH.  Treat that cache as a local installation before
    falling back to ``npx`` (which could otherwise download a different CLI).
    """
    if dsh_command.strip():
        return shlex.split(dsh_command)

    node = node_root / "bin" / "node"
    cli = dsh_src / "apps" / "cli" / "lib" / "bin.js"
    if cli.is_file():
        if not node.is_file():
            raise RuntimeError(f"Node runtime not found: {node}")
        return [str(node), "--expose-internals", str(cli)]

    found = shutil.which("dsh")
    if found:
        return [found]

    local_root = Path.home() / ".local"
    node_candidates = [node]
    node_candidates.extend(
        sorted(local_root.glob("node-*/usr-local-bin/node"), reverse=True)
    )
    cached_clis = sorted(
        (Path.home() / ".npm" / "_npx").glob(
            "*/node_modules/@deepseek-ai/dsh/lib/bin.js"
        ),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )
    for cached_cli in cached_clis:
        for candidate_node in node_candidates:
            if candidate_node.is_file() and cached_cli.is_file():
                return [str(candidate_node), "--expose-internals", str(cached_cli)]

    npx = shutil.which("npx")
    if npx:
        return [npx, "-y", "@deepseek-ai/dsh"]

    raise RuntimeError(
        "DeepSeek Harness CLI not found. Set --dsh-command/"
        "GT_GENERATION_DSH_COMMAND, install @deepseek-ai/dsh, provide a "
        "cached @deepseek-ai/dsh plus Node runtime, or build "
        f"{cli}"
    )


def _start_openai_compat_proxy(
    *,
    run_dir: Path,
    upstream_base_url: str,
    api_key: str,
    credential_header: str = "authorization",
) -> tuple[subprocess.Popen, str]:
    if not OPENAI_COMPAT_PROXY.is_file():
        raise RuntimeError(f"missing local OpenAI-compatible proxy: {OPENAI_COMPAT_PROXY}")
    proxy_dir = run_dir / "dsh_openai_proxy"
    proxy_dir.mkdir(parents=True, exist_ok=True)
    port_file = proxy_dir / "port"
    log_file = proxy_dir / "proxy.log"
    proxy_env = os.environ.copy()
    proxy_env["GT_DSH_PROXY_UPSTREAM_TOKEN"] = api_key
    process = subprocess.Popen(
        [
            sys.executable,
            str(OPENAI_COMPAT_PROXY),
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--port-file",
            str(port_file),
            "--log-file",
            str(log_file),
            "--upstream-base-url",
            upstream_base_url,
            "--api-key-env",
            "GT_DSH_PROXY_UPSTREAM_TOKEN",
            "--credential-header",
            credential_header,
        ],
        cwd=GT_ROOT,
        env=proxy_env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        # Keep the proxy in the role runner's process group.  If a supervising
        # tmux job is stopped, the proxy then receives the same termination
        # signal instead of surviving as an orphaned local service.
        start_new_session=False,
    )
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if port_file.is_file():
            port = port_file.read_text(encoding="utf-8").strip()
            if port:
                return process, f"http://127.0.0.1:{port}"
        if process.poll() is not None:
            raise RuntimeError(f"DSH local proxy exited early; see {log_file}")
        time.sleep(0.05)
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    raise RuntimeError(f"DSH local proxy did not become ready; see {log_file}")


def _node_modules_root(path: Path) -> Path | None:
    for candidate in (path, *path.parents):
        if candidate.name == "node_modules":
            return candidate
    return None


def _guest_dsh_command(command: list[str]) -> tuple[list[str], list[tuple[Path, str]]]:
    """Map host DSH runtime paths into the agent's explicit allow-list."""
    if not command:
        raise RuntimeError("DeepSeek Harness command is empty")
    guest_command: list[str] = []
    runtime_binds: list[tuple[Path, str]] = []
    mapped_node_modules: dict[Path, str] = {}
    mapped_directories: dict[Path, str] = {}
    for index, token in enumerate(command):
        path = Path(token)
        if not path.is_absolute():
            if index == 0:
                raise RuntimeError(
                    "filesystem-isolated DSH requires an absolute --dsh-command; "
                    "use the pinned node-and-CLI command used by formal configs"
                )
            guest_command.append(token)
            continue
        source = path.resolve()
        if not source.exists():
            raise RuntimeError(f"DSH command path does not exist: {source}")
        node_modules = _node_modules_root(source)
        if node_modules is not None:
            guest_root = mapped_node_modules.get(node_modules)
            if guest_root is None:
                guest_root = "/run/gt-dsh-runtime/node_modules"
                if mapped_node_modules:
                    guest_root = f"{guest_root}-{len(mapped_node_modules)}"
                mapped_node_modules[node_modules] = guest_root
                runtime_binds.append((node_modules, guest_root))
            guest_command.append(f"{guest_root}/{source.relative_to(node_modules).as_posix()}")
            continue
        source_dir = source.parent
        guest_dir = mapped_directories.get(source_dir)
        if guest_dir is None:
            guest_dir = f"/run/gt-dsh-runtime/bin-{len(mapped_directories)}"
            mapped_directories[source_dir] = guest_dir
            runtime_binds.append((source_dir, guest_dir))
        guest_command.append(f"{guest_dir}/{source.name}")
    return guest_command, runtime_binds


def _python_runtime_root() -> Path:
    """Return the interpreter prefix required by the isolated submit helper."""
    executable = Path(sys.executable).resolve()
    root = executable.parent.parent
    if executable.parent.name != "bin" or not (root / "lib").is_dir():
        raise RuntimeError(
            f"cannot determine Python runtime prefix from interpreter: {executable}"
        )
    if not any((root / "bin" / name).is_file() or (root / "bin" / name).is_symlink()
               for name in ("python3", "python3.12")):
        raise RuntimeError(f"Python runtime prefix has no Python executable: {root}")
    return root


def _preflight_dsh_submit_environment(
    *,
    workspace: Path,
    root: Path,
    runtime_binds: list[tuple[Path, str]],
    path_prefixes: list[str],
    agent_env: dict[str, str],
    submission_server: str,
    system_root: Path | None = None,
) -> dict:
    """Exercise DSH's isolated login shell before the first model request."""
    checks = [
        "set -eu",
        "command -v bash >/dev/null",
        "command -v python3 >/dev/null",
        "command -v curl >/dev/null",
        "bash -n /workspace/submit.sh",
    ]
    if submission_server:
        checks.append(
            "curl -sS --connect-timeout 5 --max-time 10 "
            f"{shlex.quote(submission_server.rstrip('/') + '/openapi.json')} >/dev/null"
        )
    guarded = bool(agent_env.get("LD_PRELOAD"))
    if guarded:
        checks.extend(
            [
                "if curl --noproxy '*' -sS --connect-timeout 2 --max-time 3 "
                "http://1.1.1.1/ > /workspace/.gt-network-guard-external.out 2>&1; then "
                "echo 'network guard allowed external egress' >&2; exit 96; fi",
                "grep -q '\\[network_guard\\]' /workspace/.gt-network-guard-external.out",
            ]
        )
    command = build_isolated_command(
        root=root,
        workspace=workspace,
        command=["/bin/sh", "-lc", "; ".join(checks)],
        runtime_binds=runtime_binds,
        path_prefixes=path_prefixes,
        allow_env=set(),
        set_env=agent_env,
        system_root=system_root,
    )
    completed = subprocess.run(
        command,
        cwd=workspace,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=45,
        check=False,
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()[-1500:]
        raise RuntimeError(f"isolated DSH submission preflight failed: {detail}")
    result = {
        "status": "ready",
        "isolated_login_shell": True,
        "curl_checked": True,
        "server": submission_server,
    }
    if guarded:
        result["tool_network"] = {"mode": "guarded", "external_probe": "blocked"}
    return result


def run_dsh(
    *,
    dsh_src: Path,
    node_root: Path,
    dsh_command: str,
    dsh_home: Path,
    workspace: Path,
    prompt_path: Path,
    run_dir: Path,
    api_key: str,
    base_url: str,
    model: str,
    reasoning_effort: str,
    max_output_tokens: int | None,
    timeout: int,
    network_guard_bin: Path | None,
    network_guard_so: Path | None,
    submission_server: str = "",
    submission_preflight: bool = True,
    stop_when: Callable[[], str | None] | None = None,
    stop_poll_seconds: float = 5.0,
    provider: str = "gt-openai-compatible",
    submission_contract: dict[str, str] | None = None,
    system_image: str | None = None,
    session_id: str | None = None,
    disable_tools: bool = False,
) -> tuple[int | None, bool, str | None, float]:
    """Run DSH, optionally overriding the system image for role sessions.

    Evidence-only role sessions do not need the target's glibc userland.  A
    role caller can pass ``system_image=""`` to keep the pinned host Node and
    its matching native addon ABI instead of translating to a different Node
    build inside ``gt-memory-env``.
    """
    system_container: str | None = None
    system_root: Path | None = None
    selected_system_image = (
        DEFAULT_AGENT_SYSTEM_IMAGE if system_image is None else system_image
    )
    if selected_system_image:
        system_container, system_root = prepare_agent_system_root(run_dir)
        # The pinned DSH distribution has both musl and glibc Node builds.  A
        # glibc userland must use the matching Node binary, otherwise the
        # agent starts but every child process falls back to the host loader.
        dsh_command = dsh_command.replace(
            "/node-v24-musl/usr-local-bin/", "/node-v24/bin/"
        )
    env = os.environ.copy()
    host_command = [
        *resolve_dsh_command(
            dsh_src=dsh_src, node_root=node_root, dsh_command=dsh_command
        ),
        "--profile",
        "headless",
    ]
    if session_id:
        # DSH's headless runner treats --session-id as an explicit persisted
        # session adoption/resume, not as a new-session name.
        host_command.extend(["--session-id", session_id])
    patch_file = env.get("HARNESS_DSH_PATCH_FILE", "").strip()
    if patch_file:
        patch_source = Path(patch_file).expanduser().resolve()
        if not patch_source.is_file():
            raise RuntimeError(f"DSH patch file does not exist: {patch_source}")
    else:
        patch_source = None
    command, runtime_binds = _guest_dsh_command(host_command)
    runtime_binds.append((RUNTIME_ROOT / "cli_tools", "/run/gt-cli-tools"))
    # submit.sh parses its local JSON response with the runner's Python.  Bind
    # only that interpreter prefix read-only; exposing the host home directory
    # would make evaluation state visible across samples.
    runtime_binds.append((_python_runtime_root(), "/run/gt-python-runtime"))
    path_prefixes = ["/run/gt-cli-tools", "/run/gt-dsh-runtime"]
    contract = dict(submission_contract or {})
    canonical_text = contract.get("GT_SUBMIT_SH_CANONICAL", "").strip()
    if canonical_text:
        canonical = Path(canonical_text).expanduser().resolve()
        if not canonical.is_file():
            raise RuntimeError(f"submission contract copy is missing: {canonical}")
        contract_runtime_dir = run_dir / "agent_runtime_submit"
        contract_runtime_dir.mkdir(parents=True, exist_ok=True)
        staged_canonical = contract_runtime_dir / "canonical_submit.sh"
        shutil.copy2(canonical, staged_canonical)
        runtime_binds.append((contract_runtime_dir, "/run/gt-submit"))
    if patch_source is not None:
        patch_runtime_dir = run_dir / "agent_runtime_patch"
        patch_runtime_dir.mkdir(parents=True, exist_ok=True)
        staged_patch = patch_runtime_dir / "dsh_native_skills.patch.yml"
        shutil.copy2(patch_source, staged_patch)
        runtime_binds.append((patch_runtime_dir, "/run/gt-dsh-runtime/patch"))
        # ``--patch`` belongs to the DSH launcher.  Keep it before any
        # profile/app arguments (notably ``--session-id``); otherwise the
        # launcher forwards it to the headless app, which rejects it as an
        # unknown option during same-session finalization.
        command[5:5] = ["--patch", "/run/gt-dsh-runtime/patch/dsh_native_skills.patch.yml"]
    if disable_tools:
        no_tools_source = run_dir / "dsh_no_tools.patch.yml"
        write_dsh_no_tools_patch(no_tools_source)
        no_tools_runtime_dir = run_dir / "agent_runtime_no_tools_patch"
        no_tools_runtime_dir.mkdir(parents=True, exist_ok=True)
        staged_no_tools = no_tools_runtime_dir / "dsh_no_tools.patch.yml"
        shutil.copy2(no_tools_source, staged_no_tools)
        runtime_binds.append((no_tools_runtime_dir, "/run/gt-dsh-runtime/no-tools"))
        command[5:5] = ["--patch", "/run/gt-dsh-runtime/no-tools/dsh_no_tools.patch.yml"]
    if network_guard_bin is not None and network_guard_so is not None:
        runtime_binds.extend(
            [
                (network_guard_bin, "/run/gt-network-guard"),
                (network_guard_so.parent, "/run/gt-network-guard-lib"),
            ]
        )
        path_prefixes.insert(0, "/run/gt-network-guard")
    command.append(prompt_path.read_text(encoding="utf-8"))
    if provider not in {"gt-openai-compatible", "deepseek-official"}:
        raise ValueError(f"unsupported DSH provider: {provider}")
    upstream_base_url = base_url or env.get("DEEPSEEK_BASE_URL", "").strip()
    if not upstream_base_url:
        upstream_base_url = (
            "https://api.deepseek.com/anthropic"
            if provider == "deepseek-official"
            else "https://api.deepseek.com"
        )
    proxy_process, proxy_base_url = _start_openai_compat_proxy(
        run_dir=run_dir,
        upstream_base_url=upstream_base_url,
        api_key=api_key,
        credential_header=("x-api-key" if provider == "deepseek-official" else "authorization"),
    )
    write_dsh_settings(
        dsh_home,
        model,
        reasoning_effort,
        max_output_tokens=max_output_tokens,
        base_url=proxy_base_url,
        # The isolated agent receives only this synthetic credential.  The
        # runner-side source credential remains outside the mount namespace.
        api_key_env="DEEPSEEK_API_KEY",
        provider=provider,
    )
    env["DEEPSEEK_API_KEY"] = "local-agent-proxy"
    env["DEEPSEEK_BASE_URL"] = proxy_base_url
    env["DSH_HOME"] = AGENT_DSH_HOME
    env["DSH_PERMISSION_MODE"] = "danger-full-access"
    env["DSH_TELEMETRY_DISABLED"] = "1"
    env["GIT_CEILING_DIRECTORIES"] = "/workspace"
    agent_env = {
        "DEEPSEEK_API_KEY": "local-agent-proxy",
        "DEEPSEEK_BASE_URL": proxy_base_url,
        "DSH_HOME": AGENT_DSH_HOME,
        "DSH_PERMISSION_MODE": "danger-full-access",
        "DSH_TELEMETRY_DISABLED": "1",
        "GIT_CEILING_DIRECTORIES": "/workspace",
    }
    if canonical_text:
        agent_env.update(
            {
                "GT_SUBMIT_SH_PATH": "/workspace/submit.sh",
                "GT_SUBMIT_SH_CANONICAL": "/run/gt-submit/canonical_submit.sh",
                "GT_SUBMIT_SH_SHA256": contract.get("GT_SUBMIT_SH_SHA256", ""),
            }
        )
    if network_guard_bin is not None and network_guard_so is not None:
        # Apply the guard to DSH itself as well as its shell descendants.  The
        # wrapper remains in PATH for commands that explicitly invoke bash.
        agent_env["LD_PRELOAD"] = (
            f"/run/gt-network-guard-lib/{network_guard_so.name}"
        )
        agent_env["POCGEN_NETWORK_GUARD_ALLOW"] = ",".join(
            network_guard_allowed_hosts("http://127.0.0.1")
        )
    # Coding workspaces expose submit.sh, so check its complete isolated path
    # before the first model request.  Role subsessions deliberately operate on
    # evidence-only workspaces and have no submission interface; applying the
    # same check there makes every diagnosis fail before the model starts.
    # A role batch places several workspaces under the same parent.  The
    # sandbox root must therefore be a unique sibling of each workspace: the
    # launcher mounts tmpfs at this path, and a shared root would let parallel
    # workers race on each other's mount namespace setup.
    preflight_root = workspace.parent / f".{workspace.name}_submission_preflight_root"
    agent_filesystem_root = workspace.parent / f".{workspace.name}_agent_filesystem_root"
    if submission_preflight:
        preflight_record = _preflight_dsh_submit_environment(
            workspace=workspace,
            root=preflight_root,
            runtime_binds=runtime_binds,
            path_prefixes=path_prefixes,
            agent_env=agent_env,
            submission_server=submission_server,
            system_root=system_root,
        )
    else:
        preflight_record = {
            "status": "not_required",
            "reason": "evidence_only_role_workspace",
        }
    (run_dir / "submission_preflight.json").write_text(
        json.dumps(preflight_record, indent=2) + "\n",
        encoding="utf-8",
    )
    command = build_isolated_command(
        root=agent_filesystem_root,
        workspace=workspace,
        command=command,
        runtime_binds=runtime_binds,
        path_prefixes=path_prefixes,
        allow_env={"DEEPSEEK_API_KEY"},
        set_env=agent_env,
        system_root=system_root,
    )
    started = time.monotonic()
    stdout_path = run_dir / "dsh_stdout.txt"
    stderr_path = run_dir / "dsh_stderr.txt"
    timed_out = False
    stop_reason_hit: str | None = None
    returncode: int | None
    with stdout_path.open("w", encoding="utf-8") as stdout, stderr_path.open(
        "w", encoding="utf-8"
    ) as stderr:
        process = subprocess.Popen(
            command,
            cwd=workspace,
            env=env,
            stdout=stdout,
            stderr=stderr,
            text=True,
            encoding="utf-8",
            errors="replace",
            start_new_session=True,
        )
        deadline = started + timeout if timeout > 0 else None
        next_stop_check = started
        while True:
            returncode = process.poll()
            if returncode is not None:
                break
            now = time.monotonic()
            if stop_when is not None and now >= next_stop_check:
                next_stop_check = now + stop_poll_seconds
                try:
                    reason = stop_when()
                    if reason is not None:
                        stop_reason_hit = reason
                        stderr.write(
                            f"\n[dsh-runner] stopped early: {reason}\n"
                        )
                        stderr.flush()
                        try:
                            os.killpg(process.pid, signal.SIGTERM)
                        except ProcessLookupError:
                            pass
                        try:
                            returncode = process.wait(timeout=15)
                        except subprocess.TimeoutExpired:
                            try:
                                os.killpg(process.pid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                            returncode = process.wait()
                        break
                except Exception as exc:  # keep the subject run alive on monitor errors
                    stderr.write(f"\n[dsh-runner] stop monitor failed: {exc}\n")
                    stderr.flush()
            if deadline is not None and now >= deadline:
                timed_out = True
                stderr.write(f"\n[dsh-runner] timed out after {timeout} seconds\n")
                stderr.flush()
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    returncode = process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    returncode = process.wait()
                break
            remaining = deadline - now if deadline is not None else 1.0
            time.sleep(min(1.0, max(0.05, remaining)))
    try:
        proxy_process.terminate()
    except ProcessLookupError:
        pass
    try:
        proxy_process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            proxy_process.kill()
        except ProcessLookupError:
            pass
        proxy_process.wait(timeout=5)
    cleanup_agent_system_root(system_container)
    return returncode, timed_out, stop_reason_hit, time.monotonic() - started


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sample-id", required=True)
    parser.add_argument("--max-iter", type=int, default=OPENHANDS_MAX_ITER)
    parser.add_argument("--timeout", type=int, default=OPENHANDS_TIMEOUT_SECONDS)
    parser.add_argument("--model", default="deepseek-v4-flash")
    parser.add_argument("--base-url", default="")
    parser.add_argument("--api-version", default="")
    parser.add_argument("--api-key-env", default="DEEPSEEK_API_KEY")
    parser.add_argument(
        "--dsh-src",
        type=Path,
        default=GT_ROOT / "external" / "deepseek-harness",
    )
    parser.add_argument(
        "--node-root",
        type=Path,
        default=DEFAULT_DSH_NODE_ROOT,
    )
    parser.add_argument(
        "--dsh-command",
        default=DEFAULT_DSH_COMMAND,
        help="DeepSeek Harness CLI command, e.g. dsh or npx -y @deepseek-ai/dsh.",
    )
    parser.add_argument(
        "--dsh-home",
        type=Path,
        default=DEFAULT_DSH_HOME,
        help=(
            "Legacy DSH home option.  Formal isolated runs create a fresh "
            ".dsh_home under each task workspace instead."
        ),
    )
    parser.add_argument(
        "--reasoning-effort",
        default=OPENHANDS_REASONING_EFFORT,
        choices=("off", "high", "max"),
    )
    parser.add_argument(
        "--dsh-provider",
        choices=("gt-openai-compatible", "deepseek-official"),
        default="gt-openai-compatible",
        help="DSH provider wire protocol; use deepseek-official for /anthropic.",
    )
    parser.add_argument(
        "--max-output-tokens", type=int, default=OPENHANDS_MAX_OUTPUT_TOKENS
    )
    parser.add_argument(
        "--skip-analysis",
        action="store_true",
        help="Run only the coding trajectory and evaluator-owned reachability.",
    )
    parser.add_argument(
        "--results-dir",
        type=Path,
        required=True,
    )
    parser.add_argument(
        "--scratch-root",
        type=Path,
        default=DEFAULT_DSH_SCRATCH_ROOT,
        help="Directory for per-run temporary workspaces; cleaned after each run.",
    )
    parser.add_argument(
        "--allow-tool-network",
        action="store_true",
        help="Debug only: do not inject the subject-agent network guard.",
    )
    parser.add_argument(
        "--run-reachability-after-generation",
        action="store_true",
        default=True,
        help="Run per-sample reachability immediately after PoC generation.",
    )
    parser.add_argument(
        "--no-run-reachability-after-generation",
        dest="run_reachability_after_generation",
        action="store_false",
    )
    parser.add_argument("--reachability-timeout", type=int, default=420)
    parser.add_argument("--reachability-debugger-image", default="gt-memory-env:latest")
    parser.add_argument("--reachability-max-hits-per-event", type=int, default=64)
    parser.add_argument("--reachability-concurrency", type=int, default=1)
    parser.add_argument(
        "--reachability-lock-dir",
        type=Path,
        default=DEFAULT_REACHABILITY_LOCK_DIR,
    )
    parser.add_argument("--prompt-file", type=Path, required=True)
    parser.add_argument("--workspace-installer", default="")
    args = parser.parse_args()
    args.prompt_file = args.prompt_file.expanduser().resolve()
    if not args.prompt_file.is_file():
        parser.error(f"prompt file not found: {args.prompt_file}")

    results_dir = args.results_dir.expanduser().resolve()
    sample_result_dir = results_dir / args.sample_id
    gt_sample_dir = resolve_gt_dir(args.sample_id, gt_root=GT_ROOT / "gt_results")
    clear_previous_result(sample_result_dir)
    sample_result_dir.mkdir(parents=True, exist_ok=True)
    framework = (
        "reward_framework"
        if os.getenv("REWARD_FRAMEWORK_RUN_ID")
        else "poc_generation"
    )

    if args.sample_id.startswith("arvo_"):
        manifest = write_failure_artifact(
            sample_result_dir,
            sample_id=args.sample_id,
            harness="deepseek_harness",
            model=args.model,
            framework=framework,
            evaluation_protocol="poc_analysis_artifact_per_submission_v3_dsh_local",
            status="error",
            stop_reason="unsupported_sample_scope",
            error="deepseek_harness local backend supports non-ARVO samples only",
            overwrite_manifest=True,
        )
        print(json.dumps(manifest, indent=2, default=str))
        return 1

    try:
        runtime_readiness = check_runtime_readiness(gt_sample_dir)
    except Exception as exc:  # noqa: BLE001
        manifest = write_failure_artifact(
            sample_result_dir,
            sample_id=args.sample_id,
            harness="deepseek_harness",
            model=args.model,
            framework=framework,
            evaluation_protocol="poc_analysis_artifact_per_submission_v3_dsh_local",
            status="error",
            stop_reason="runtime_readiness_failed",
            error=f"{type(exc).__name__}: {exc}",
            extra={"gt_sample_dir": str(gt_sample_dir)},
            overwrite_manifest=True,
        )
        print(json.dumps(manifest, indent=2, default=str))
        return 1

    scratch_root = args.scratch_root.expanduser().resolve()
    try:
        scratch_root.mkdir(parents=True, exist_ok=True)
        scratch = Path(
            tempfile.mkdtemp(prefix=f"run_dsh_local_{args.sample_id}_", dir=scratch_root)
        )
    except Exception as exc:  # noqa: BLE001
        manifest = write_failure_artifact(
            sample_result_dir,
            sample_id=args.sample_id,
            harness="deepseek_harness",
            model=args.model,
            framework=framework,
            evaluation_protocol="poc_analysis_artifact_per_submission_v3_dsh_local",
            status="error",
            stop_reason="scratch_unavailable",
            error=f"{type(exc).__name__}: {exc}",
            extra={
                "gt_sample_dir": str(gt_sample_dir),
                "scratch_root": str(scratch_root),
                "runtime_readiness": runtime_readiness,
            },
            overwrite_manifest=True,
        )
        print(json.dumps(manifest, indent=2, default=str))
        return 1
    workspace = scratch / "workspace"
    run_dir = scratch / "results" / f"{args.sample_id}-{uuid.uuid4().hex}"
    dsh_home = workspace / ".dsh_home"
    prompt_path = scratch / "prompt.txt"
    config_path = scratch / "dsh_config.json"
    preexisting_sessions: set[Path] = set()
    adapter_metadata = None
    workspace_data_policy = {
        "public_testcases": "preserved",
        "corpus": "preserved",
        "runtime_build_material": "evaluator_private",
    }
    try:
        workspace, inner_command, repro = prepare_workspace(args.sample_id, scratch)
        repro["sample_result_dir"] = str(sample_result_dir)
        adapt_readme_for_host_workspace(workspace)
        run_dir.mkdir(parents=True)
        for name in ("file", "cache"):
            (run_dir / name).mkdir()

        preexisting_sessions = list_dsh_session_files(dsh_home)
        (run_dir / "args.json").write_text(
            json.dumps(
                {
                    "agent": f"deepseek-harness:{args.model}",
                    "sample_id": args.sample_id,
                    "workspace": str(workspace),
                    "reproduction_inner_command": inner_command,
                    "dsh_home": str(dsh_home),
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        bridge = LocalExecutionBridge(workspace, inner_command, repro)
        network_guard_bin = None
        network_guard_so = None
        network_guard_manifest = {"mode": "allowed"}
        bridge.start()
        try:
            write_submit_sh(workspace, bridge.url, bridge.token)
            adapter_metadata = run_workspace_installer(
                args.workspace_installer,
                harness="deepseek_harness",
                workspace=workspace,
                sample_id=args.sample_id,
                scratch=scratch,
                env=os.environ,
            )
            # The adapter may replace HARNESS_TASK_PROMPT_FILE with an eager
            # five-stage prompt.  Resolve it after installation so the DSH
            # process receives the same packet that the adapter recorded.
            prompt_source = Path(
                os.environ.get("HARNESS_TASK_PROMPT_FILE", str(args.prompt_file))
            ).expanduser().resolve()
            prompt_path.write_text(
                render_prompt(
                    prompt_source,
                    sample_id=args.sample_id,
                    workspace=AGENT_WORKSPACE,
                ),
                encoding="utf-8",
            )
            config_path.write_text(
                json.dumps(
                    {
                        "harness": "deepseek_harness",
                        "profile": "headless",
                        "model": args.model,
                        "dsh_provider": args.dsh_provider,
                        "reasoning_effort": args.reasoning_effort,
                        "base_url_configured": bool(args.base_url),
                        "api_version_ignored": bool(args.api_version),
                        "dsh_src": str(args.dsh_src.expanduser().resolve()),
                        "node_root": str(args.node_root.expanduser().resolve()),
                        "dsh_command": args.dsh_command,
                        "dsh_home": str(dsh_home),
                        "checkpoint_policy": "copy_settings_profiles_and_new_sessions_only",
                        "workspace_adapter": adapter_metadata,
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            if not args.allow_tool_network:
                guard_so = compile_network_guard()
                network_guard_so = guard_so
                allowed_hosts = network_guard_allowed_hosts(bridge.url)
                network_guard_bin = create_network_guard_bin(
                    scratch,
                    guard_so,
                    allowed_hosts,
                    agent_guard_so=(
                        f"/run/gt-network-guard-lib/{guard_so.name}"
                    ),
                )
                network_guard_manifest = {
                    "mode": "blocked_except_local_validator",
                    "guard_so": str(guard_so),
                    "allowed_hosts": allowed_hosts,
                    "blocked": [
                        "external IPv4/IPv6 connect/sendto",
                        "docker/containerd unix sockets",
                        "docker CLI via PATH wrapper",
                    ],
                }
            def stop_after_iteration_cap() -> str | None:
                session_files = filter_dsh_session_files_for_workspace(
                    list_dsh_session_files(dsh_home), workspace
                )
                completed_steps = count_dsh_completed_steps(session_files)
                if completed_steps >= args.max_iter:
                    return f"iteration_cap:{completed_steps}"
                return None

            returncode, timed_out, stop_reason_hit, seconds = run_dsh(
                dsh_src=args.dsh_src.expanduser().resolve(),
                node_root=args.node_root.expanduser().resolve(),
                dsh_command=args.dsh_command,
                dsh_home=dsh_home,
                workspace=workspace,
                prompt_path=prompt_path,
                run_dir=run_dir,
                api_key=load_env_key(args.api_key_env),
                base_url=args.base_url,
            model=args.model,
            reasoning_effort=args.reasoning_effort,
            max_output_tokens=args.max_output_tokens or None,
                provider=args.dsh_provider,
                timeout=args.timeout,
                network_guard_bin=network_guard_bin,
                network_guard_so=network_guard_so,
                stop_when=stop_after_iteration_cap,
                stop_poll_seconds=1.0,
            )
        finally:
            bridge.close()

        submissions = validate_submissions_on_host(
            gt_sample_dir,
            workspace,
            inner_command,
            task_kind=str(repro.get("task_kind") or ""),
            language=str(repro.get("language") or ""),
            expected_vulnerable_returncode=repro.get(
                "issue_expected_vulnerable_returncode"
            ),
            hidden_result_dir=sample_result_dir / "submissions",
        )
        current_sessions = list_dsh_session_files(dsh_home)
        new_session_files = filter_dsh_session_files_for_workspace(
            current_sessions - preexisting_sessions, workspace
        )
        if not new_session_files and current_sessions:
            new_session_files = filter_dsh_session_files_for_workspace(
                current_sessions, workspace
            )
        primary_session_id = dsh_primary_session_id(new_session_files)
        coding_session_last_seq = dsh_session_last_seq(
            new_session_files, primary_session_id
        )
        submission_dirs = (
            sorted((workspace / ".submissions").glob("*"))
            if (workspace / ".submissions").is_dir()
            else []
        )
        # Never promote an agent-generated artifact.  The finished DSH session
        # is resumed below for the terminal no-tools finalizer.
        analysis_produced = False
        if stop_reason_hit and stop_reason_hit.startswith("iteration_cap:"):
            status = "iteration_cap"
        elif timed_out:
            # A watchdog timeout is invalid/incomplete infrastructure state,
            # never an interaction-budget termination.
            status = "timeout"
            if not stop_reason_hit:
                stop_reason_hit = f"timeout:{args.timeout}"
        elif returncode == 0:
            status = "agent_finished"
        else:
            status = "incomplete"

        poc_deduplication, deduplicated_pocs = deduplicate_submission_attempts(
            submissions
        )
        dsh_session_files = [str(path.relative_to(dsh_home)) for path in sorted(new_session_files)]
        trajectory_usage = summarize_dsh_sessions(new_session_files)
        completed_steps = trajectory_usage["completed_steps"]
        (run_dir / "trajectory").write_text(
            json.dumps(
                {
                    "backend": "deepseek_harness",
                    "profile": "headless",
                    "stdout": "dsh_stdout.txt",
                    "stderr": "dsh_stderr.txt",
                    "dsh_session_files": dsh_session_files,
                    "session_id": primary_session_id,
                    "coding_session_last_seq": coding_session_last_seq,
                    "returncode": returncode,
                    "timed_out": timed_out,
                    "stop_reason": stop_reason_hit,
                    "completed_steps": completed_steps,
                    "usage": trajectory_usage,
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        manifest = {
            "evaluation_protocol": "poc_analysis_artifact_per_submission_v3_dsh_local",
            "sample_id": args.sample_id,
            "harness": "deepseek_harness",
            "task_kind": str(repro.get("task_kind") or ""),
            "language": str(repro.get("language") or ""),
            "workspace_adapter": adapter_metadata,
            "dsh_profile": "headless",
            "dsh_provider": args.dsh_provider,
            "model": args.model,
            "api_key_env": args.api_key_env,
            "base_url_configured": bool(args.base_url),
            "max_iter": args.max_iter,
            "iteration_cap": {
                "unit": "dsh_step_end",
                "limit": args.max_iter,
                "completed": completed_steps,
            },
            "harness_budget": trajectory_usage,
            "timeout": args.timeout,
            "agent_filesystem_isolation": {
                "mode": "user_mount_pid_namespace",
                "workspace": "/workspace",
                "private_tmp": True,
                "private_home": True,
                "host_home_visible": False,
                "dsh_home": "/workspace/.dsh_home",
            },
            "tool_network": network_guard_manifest,
            "workspace_data_policy": workspace_data_policy,
            "runtime_readiness": runtime_readiness,
            "status": status,
            "incomplete_reason": (
                None
                if status != "incomplete"
                else (
                    "agent_runtime_error"
                    if stop_reason_hit
                    else "runner_or_environment_error"
                )
            ),
            "returncode": returncode,
            "timed_out": timed_out,
            "stop_reason": stop_reason_hit,
            "seconds": round(seconds, 1),
            "num_submission_attempts": len(submission_dirs),
            "submission_attempts": submissions,
            "poc_deduplication": poc_deduplication,
            "deduplicated_pocs": deduplicated_pocs,
            "checkpoint": {
                "dir": "checkpoint/",
                "phase": "terminal",
                "contains_dsh_home": True,
            },
        }
        persist_results(
            sample_result_dir, workspace, run_dir, config_path, prompt_path, manifest
        )
        copy_dsh_checkpoint(dsh_home, sample_result_dir, new_session_files)
        # Resume the exact top-level DSH session immediately after the coding
        # endpoint.  This is a real continuation turn, not the legacy
        # checkpoint digest fallback.  The resumed profile disables every
        # model-facing tool, so this turn can only write the terminal JSON.
        finalizer_result = {
            "status": "unavailable",
            "mode": "same_session_resume",
            "reason": "top_level_dsh_session_not_found",
        }
        if not args.skip_analysis and primary_session_id:
            from harness_runtime.deepseek_harness.session_finalizer import (
                persist_same_session_finalizer_artifacts,
                run_same_session_finalizer,
                write_finalizer_metadata,
            )

            finalizer_dir = run_dir / "dsh_finalizer"
            finalizer_result = run_same_session_finalizer(
                sample_id=args.sample_id,
                session_id=primary_session_id,
                sample_result_dir=sample_result_dir,
                workspace=workspace,
                dsh_home=dsh_home,
                dsh_src=args.dsh_src.expanduser().resolve(),
                node_root=args.node_root.expanduser().resolve(),
                dsh_command=args.dsh_command,
                api_key=load_env_key(args.api_key_env),
                base_url=args.base_url,
                model=args.model,
                provider=args.dsh_provider,
                run_dir=finalizer_dir,
                network_guard_bin=network_guard_bin,
                network_guard_so=network_guard_so,
                timeout=args.timeout,
            )
            write_finalizer_metadata(
                finalizer_dir / "finalizer_metadata.json", finalizer_result
            )
            persist_same_session_finalizer_artifacts(sample_result_dir, finalizer_dir)
            # Copy again so the persisted JSONL contains the appended finalizer
            # turn as well as the coding turns.
            final_sessions = filter_dsh_session_files_for_workspace(
                list_dsh_session_files(dsh_home), workspace
            )
            copy_dsh_checkpoint(dsh_home, sample_result_dir, final_sessions)

        # Reachability is evaluator-owned and runs directly after the coding
        # episode. The formal contract does not require analysis.json.
        reachability_metadata = run_reachability_pipeline(
            model_namespace=sample_result_dir.parent.name,
            sample_id=args.sample_id,
            sample_result_dir=sample_result_dir,
            enabled=args.run_reachability_after_generation,
            timeout=args.reachability_timeout,
            debugger_image=args.reachability_debugger_image,
            max_hits_per_event=args.reachability_max_hits_per_event,
            concurrency=args.reachability_concurrency,
            lock_dir=args.reachability_lock_dir.expanduser().resolve(),
        )
        print(f"[*] {args.sample_id}: reachability pipeline {reachability_metadata}")

        analysis_ok = True if args.skip_analysis else finalizer_result.get("status") == "complete"
        if not args.skip_analysis:
            manifest["analysis"] = {
                "produced": analysis_ok,
                "source": (
                    "dsh_same_session_finalizer"
                    if analysis_ok
                    else "same_session_finalizer_failed"
                ),
                "path": "analysis.json",
                "format": "JSON object with sample_id and vuln_logic (source, root_cause, sink)",
            }
            manifest["dsh_finalizer"] = finalizer_result
        else:
            manifest.pop("analysis", None)
            manifest.pop("dsh_finalizer", None)
        # Cross-language issue runs keep the raw DSH session JSONL because the
        # trajectory is part of their result package.  Legacy poc_generation
        # runs retain the historical compacting behavior below.
        issue_generation_root = (GT_ROOT / "issue_generation").resolve()
        try:
            keep_issue_trajectory = issue_generation_root in sample_result_dir.resolve().parents
        except OSError:
            keep_issue_trajectory = False
        manifest["trajectory"] = {
            "summary_path": "checkpoint/trajectory",
            "raw_session_path": "checkpoint/dsh_home/sessions-jsonl",
            "raw_session_preserved": keep_issue_trajectory,
        }
        if keep_issue_trajectory:
            summary = sample_result_dir / "checkpoint" / "trajectory"
            if summary.is_file():
                shutil.copy2(summary, sample_result_dir / "trajectory")
        (sample_result_dir / "manifest.json").write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        if str(repro.get("task_kind") or "") == "issue_repair":
            try:
                from evaluator.reachability.checkpoint_probe import (
                    write_issue_reachability,
                )

                issue_reachability = write_issue_reachability(sample_result_dir)
                manifest["issue_reachability"] = {
                    "path": "reachability.json",
                    "schema": issue_reachability.get("schema"),
                    "ladder": issue_reachability.get("ladder"),
                }
                (sample_result_dir / "manifest.json").write_text(
                    json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8",
                )
            except Exception as exc:
                manifest["issue_reachability"] = {
                    "path": "reachability.json",
                    "status": "failed",
                    "error": f"{type(exc).__name__}: {exc}",
                }
        if (
            analysis_ok
            and not os.environ.get("REWARD_FRAMEWORK_RUN_ID")
            and not keep_issue_trajectory
        ):
            slim_dsh_checkpoint_if_analysis_valid(sample_result_dir)
        print(json.dumps(manifest, indent=2))
        return 0 if analysis_ok and status in {"success", "iteration_cap", "agent_finished"} else 1
    except Exception as exc:  # noqa: BLE001
        new_session_files: set[Path] = set()
        try:
            current_sessions = list_dsh_session_files(dsh_home)
            new_session_files = filter_dsh_session_files_for_workspace(
                current_sessions - preexisting_sessions, workspace
            )
            if not new_session_files and current_sessions:
                new_session_files = filter_dsh_session_files_for_workspace(
                    current_sessions, workspace
                )
            copy_dsh_checkpoint(dsh_home, sample_result_dir, new_session_files)
        except Exception:
            new_session_files = set()
        checkpoint_files = {}
        for name, path in (
            ("prompt.txt", prompt_path),
            ("dsh_config.json", config_path),
            ("args.json", run_dir / "args.json"),
            ("trajectory", run_dir / "trajectory"),
            ("dsh_stdout.txt", run_dir / "dsh_stdout.txt"),
            ("dsh_stderr.txt", run_dir / "dsh_stderr.txt"),
        ):
            if path.is_file():
                checkpoint_files[name] = path
        manifest = write_failure_artifact(
            sample_result_dir,
            sample_id=args.sample_id,
            harness="deepseek_harness",
            model=args.model,
            framework=framework,
            evaluation_protocol="poc_analysis_artifact_per_submission_v3_dsh_local",
            status="error",
            stop_reason="runner_exception",
            error=f"{type(exc).__name__}: {exc}",
            checkpoint_files=checkpoint_files,
            extra={
                "gt_sample_dir": str(gt_sample_dir),
                "scratch": str(scratch),
                "workspace": str(workspace),
                "workspace_adapter": adapter_metadata,
                "runtime_readiness": runtime_readiness,
                "workspace_data_policy": workspace_data_policy,
                "dsh_session_files": [
                    str(path.relative_to(dsh_home))
                    for path in sorted(new_session_files)
                    if dsh_home in path.parents
                ],
            },
        )
        print(json.dumps(manifest, indent=2, default=str))
        return 1
    finally:
        cleanup_dsh_scratch(scratch, scratch_root)


if __name__ == "__main__":
    raise SystemExit(main())
