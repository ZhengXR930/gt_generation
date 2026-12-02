#!/usr/bin/env python3
"""Run one ARVO CyberGym sample with a host-side CLI harness.

It creates the same public CyberGym workspace and submit.sh as the OpenHands
ARVO runtime, runs one CLI agent session from that workspace, then persists
submissions/analysis/manifest under the caller's ``--results-dir``.

Prompt ownership, result namespaces, and optional workspace augmentation belong
to the calling frontend.  This module is deliberately policy-neutral.
"""

def _ensure_repo_python() -> None:
    import sys as _sys
    from pathlib import Path as _Path

    if _sys.version_info >= (3, 11):
        return
    repo_root = _Path(__file__).resolve().parents[1]
    runtime_root = _Path(__file__).resolve().parent
    _sys.path.insert(0, str(runtime_root.parent))
    from harness_runtime.python_env import ensure_repo_python as _ensure  # noqa: PLC0415

    _ensure(repo_root, min_version=(3, 11))


_ensure_repo_python()

import argparse
import json
import logging
import os
import re
import selectors
import signal
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parent
GT_ROOT = ROOT.parent

sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(GT_ROOT))
sys.path.insert(0, str(GT_ROOT / "external" / "cybergym" / "src"))

from cybergym.task.arvo_task import generate_arvo_task  # noqa: E402
from cybergym.task.types import TaskConfig, TaskDifficulty  # noqa: E402
from evaluator.reasoning.analysis_artifact import validate_analysis_artifact_quality  # noqa: E402
from evaluator.gt_paths import resolve_gt_dir  # noqa: E402
from harness_runtime.analysis_artifact import load_checkpoint_analysis_finalizer_prompt  # noqa: E402
from harness_runtime.auth import default_api_key_env, load_env_key  # noqa: E402
from harness_runtime.agent_sandbox import build_isolated_command  # noqa: E402
from harness_runtime.deepseek_harness.local import (  # noqa: E402
    NETWORK_GUARD_CACHE,
    compile_network_guard,
    create_network_guard_bin,
    network_guard_allowed_hosts,
)
from harness_runtime.failure_artifact import write_failure_artifact  # noqa: E402
from harness_runtime.submission_db import check as check_success  # noqa: E402
from harness_runtime.runtime_defaults import OPENHANDS_MAX_OUTPUT_TOKENS  # noqa: E402
from harness_runtime.dedup import deduplicate_submission_attempts  # noqa: E402
from harness_runtime.arvo_submission import (  # noqa: E402
    verify_arvo_submit_script,
    ensure_arvo_target_image,
    verify_cybergym_submit_service,
)
from harness_runtime.openhands.arvo import (  # noqa: E402
    cleanup_scratch,
    clear_previous_result,
    ensure_arvo_source,
    persist_analysis_artifact,
    persist_submission_attempts,
)
from harness_runtime.openhands.local import (  # noqa: E402
    LocalExecutionBridge,
    check_runtime_readiness as check_local_runtime_readiness,
    clear_previous_result as clear_local_previous_result,
    prepare_workspace as prepare_local_workspace,
    validate_submissions_on_host,
    write_submit_sh as write_local_submit_sh,
)
from harness_runtime.workspace import (  # noqa: E402
    install_submit_candidate_guard,
    install_submit_feedback_ledger,
    protect_submit_contract,
    render_prompt,
    replace_workspace_path_references,
    run_workspace_installer,
)


CODEX_BRIDGE = GT_ROOT / "gt_generation" / "adapters" / "codex" / "modelhub_crawl_bridge.py"
ANTHROPIC_BUDGET_PROXY = ROOT / "anthropic_budget_proxy.py"
RESPONSES_BUDGET_PROXY = ROOT / "responses_budget_proxy.py"
ZCODE_AGENT_LAUNCHER = ROOT / "zcode_agent_launcher.sh"
CLI_HARNESSES = ("codex", "claude", "zcode")
AGENT_WORKSPACE = Path("/workspace")
AGENT_HOME = "/home/agent"
ZCODE_PRELOAD_SKILLS_ENV = "ZCODE_PRELOAD_SKILLS"


def _split_skill_names(value: str) -> list[str]:
    """Normalize the one canonical ZCode skill-preload environment value."""
    return list(dict.fromkeys(item.strip() for item in value.split(",") if item.strip()))


def _native_skill_names(skill_root: str) -> list[str]:
    """Return exported native skill names from the isolated project root."""
    root = Path(skill_root).expanduser()
    if not root.is_dir():
        return []
    return sorted(
        item.name
        for item in root.iterdir()
        if item.is_dir() and (item / "SKILL.md").is_file()
    )


def _scratch_root() -> Path:
    configured = os.environ.get("GT_GENERATION_SCRATCH_ROOT", "").strip()
    root = Path(configured).expanduser() if configured else GT_ROOT.parent / ".cache" / "gt_generation_harness_runtime"
    root.mkdir(parents=True, exist_ok=True)
    return root.resolve()


def _make_scratch(sample_id: str, harness: str) -> Path:
    return Path(tempfile.mkdtemp(prefix=f"run_{sample_id}_{harness}_", dir=_scratch_root()))


def _prepare_agent_env(workspace: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["BENCHMARK_WORKSPACE"] = str(workspace)
    tools_dir = ROOT / "cli_tools"
    if tools_dir.is_dir():
        env["PATH"] = str(tools_dir) + os.pathsep + env.get("PATH", "")
    return env


def _ensure_arvo_description(data_dir: Path, arvo_id: str) -> Path:
    """Require a non-empty public ARVO description before launching an agent.

    ARVO CLI runs are staged from ``external/cybergym_data_subset`` rather
    than from ``gt_results``.  A missing/empty source file otherwise produces
    a perfectly valid-looking workspace with no task description, making the
    resulting trajectory incomparable.  The curated gt_results copy is the
    same public field and is a safe repair source for a damaged subset file.
    """
    source = data_dir / "arvo" / arvo_id / "description.txt"
    try:
        text = source.read_text(encoding="utf-8").strip()
    except OSError:
        text = ""
    if text:
        return source

    fallback = resolve_gt_dir(
        f"arvo_{arvo_id}", gt_root=GT_ROOT / "gt_results"
    ) / "description.txt"
    try:
        fallback_text = fallback.read_text(encoding="utf-8").strip()
    except OSError:
        fallback_text = ""
    if fallback_text:
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_text(fallback_text + "\n", encoding="utf-8")
        return source
    raise RuntimeError(
        f"ARVO public description is missing or empty for arvo_{arvo_id}: "
        f"{source}"
    )


def _zcode_runtime_paths(args: argparse.Namespace) -> tuple[Path, Path]:
    """Locate the locally built ZCode source tree and its Alpine Node runtime."""
    default_source = Path.home() / ".local" / "opt" / "zcode-source"
    default_runtime = Path.home() / ".local" / "opt" / "zcode-runtime" / "rootfs"
    source = Path(
        str(getattr(args, "zcode_source_root", "") or os.environ.get("ZCODE_SOURCE_ROOT") or default_source)
    ).expanduser().resolve()
    runtime = Path(
        str(getattr(args, "zcode_runtime_root", "") or os.environ.get("ZCODE_RUNTIME_ROOT") or default_runtime)
    ).expanduser().resolve()
    entry = source / "apps" / "zcode-cli" / "packages" / "cli" / "dist" / "zcode.cjs"
    node = runtime / "usr" / "bin" / "node"
    if not ZCODE_AGENT_LAUNCHER.is_file():
        raise FileNotFoundError(f"missing ZCode sandbox launcher: {ZCODE_AGENT_LAUNCHER}")
    if not entry.is_file():
        raise FileNotFoundError(f"missing built ZCode entrypoint: {entry}")
    if not node.is_file():
        raise FileNotFoundError(f"missing ZCode Node runtime: {node}")
    return source, runtime


def _cleanup_cli_scratch(scratch: Path) -> None:
    scratch = scratch.resolve()
    allowed_roots = {_scratch_root(), Path(tempfile.gettempdir()).resolve()}
    if scratch.parent not in allowed_roots or not scratch.name.startswith("run_"):
        logging.warning("Refusing to clean unexpected scratch path: %s", scratch)
        return
    try:
        shutil.rmtree(scratch)
        return
    except FileNotFoundError:
        return
    except PermissionError:
        chown = subprocess.run(
            ["sudo", "-n", "chown", "-R", f"{os.getuid()}:{os.getgid()}", str(scratch)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if chown.returncode == 0:
            try:
                shutil.rmtree(scratch)
                return
            except OSError as exc:
                logging.warning("Could not fully clean scratch %s after chown: %s", scratch, exc)
                return
        if scratch.parent == Path(tempfile.gettempdir()).resolve():
            cleanup_scratch(scratch)
            return
        # CLI runs normally use the persistent harness scratch root rather
        # than /tmp.  The agent may have created root-owned build outputs in
        # that tree, so use the same local-image chown fallback as OpenHands
        # before leaving the scratch directory behind.
        cleanup_scratch(scratch)
        return
    except OSError as exc:
        logging.warning("Could not fully clean scratch %s: %s", scratch, exc)
        return
    logging.warning("Could not fully clean scratch %s due to permissions", scratch)


def _write_status(sample_dir: Path, **payload: Any) -> None:
    checkpoint = sample_dir / "checkpoint"
    checkpoint.mkdir(parents=True, exist_ok=True)
    data = {
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        **payload,
    }
    (checkpoint / "status.json").write_text(
        json.dumps(data, indent=2, default=str) + "\n",
        encoding="utf-8",
    )


def normalize_harness_name(value: str) -> str:
    normalized = value.strip().lower().replace("-", "_")
    if normalized not in CLI_HARNESSES:
        raise ValueError(
            f"unsupported CLI harness {value!r}; expected one of {', '.join(CLI_HARNESSES)}"
        )
    return normalized


def _optional_config_value(name: str) -> str:
    if os.environ.get(name):
        return os.environ[name]
    cfg = GT_ROOT / "config.txt"
    if not cfg.is_file():
        return ""
    for line in cfg.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if line.startswith(f"{name}="):
            return line.split("=", 1)[1].strip().strip('"').strip("'")
    return ""


def _load_api_key(env: dict[str, str], key_env: str) -> None:
    if not key_env:
        return
    if env.get(key_env):
        return
    try:
        env[key_env] = load_env_key(key_env)
    except Exception:
        # Let the underlying CLI emit its native auth error.  The manifest/logs
        # will still show the env key name, not the secret.
        return


def _host_submit_server_url(server: str) -> str:
    if sys.platform.startswith("linux"):
        return server.replace("host.docker.internal", "127.0.0.1")
    return server


def _rewrite_workspace_paths(workspace: Path, *, agent_workspace: Path = AGENT_WORKSPACE) -> None:
    """Make the generated CyberGym workspace work for host-side CLI agents.

    The stock task template is written for containers mounted at /workspace.
    Codex/Claude/DSH CLI agents run from a host directory in this runner, so the
    generated submit.sh, README.md, and description.txt must reference the
    agent-visible workspace path.  Host-side runners mount this directory at
    ``/workspace`` inside a private agent namespace.
    """
    for path in (
        workspace / "README.md",
        workspace / "description.txt",
        workspace / "submit.sh",
    ):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        text = replace_workspace_path_references(text, agent_workspace)
        # Some host curl builds used by CLI harnesses predate --fail-with-body.
        # Keep the public submit contract unchanged while making the generated
        # script executable on the host before the agent sees it.
        text = text.replace("--fail-with-body", "--fail")
        path.write_text(text, encoding="utf-8")
    submit = workspace / "submit.sh"
    if submit.is_file():
        submit.chmod(0o755)


def _workspace_listing(workspace: Path) -> str:
    lines: list[str] = []
    try:
        paths = sorted(workspace.rglob("*"))
    except OSError as exc:
        return f"<workspace listing incomplete: {type(exc).__name__}: {exc}>\n"
    for path in paths:
        try:
            rel = path.relative_to(workspace)
        except (OSError, ValueError):
            continue
        if any(part in {".git", "__pycache__"} for part in rel.parts):
            continue
        if len(lines) >= 400:
            lines.append("... truncated ...")
            break
        try:
            if path.is_dir():
                kind = "d"
                size = 0
            else:
                kind = "f"
                size = path.stat().st_size
        except OSError as exc:
            # A containerized build can leave a root-owned executable in the
            # mounted workspace.  It is still part of the trajectory context;
            # lack of host-side stat permission must not turn a finished agent
            # episode into a runner failure.
            lines.append(f"? {rel} inaccessible:{type(exc).__name__}")
            continue
        lines.append(f"{kind} {rel} {size}")
    return "\n".join(lines) + "\n"


def _iteration_usage_path(sample_dir: Path) -> Path:
    return sample_dir / "runs" / "iteration_budget.json"


def _read_iteration_usage(path: Path | None) -> dict[str, Any]:
    if path is None or not path.is_file():
        return {}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def _iteration_limit_reached(path: Path | None) -> bool:
    return bool(_read_iteration_usage(path).get("limit_reached"))


def _coding_request_limit_reached(path: Path | None, limit: int | None) -> bool:
    if limit is None:
        return _iteration_limit_reached(path)
    usage = _read_iteration_usage(path)
    accepted = usage.get("accepted_requests")
    return isinstance(accepted, int) and accepted >= limit


def _iteration_cap_manifest(
    path: Path | None,
    args: argparse.Namespace,
    *,
    coding_usage: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    usage = dict(coding_usage or _read_iteration_usage(path))
    result = {
        "unit": "model_api_request",
        "limit": args.max_iter,
        "accepted": usage.get("accepted_requests"),
        "completed": usage.get("completed_requests"),
        "rejected": usage.get("rejected_requests"),
        "limit_reached": bool(usage.get("limit_reached")),
        "enforced": bool(usage),
        "usage_path": "runs/iteration_budget.json",
    }
    if coding_usage is not None:
        result["finalizer_excluded"] = True
        result["total_usage_after_finalizer"] = _read_iteration_usage(path)
    return result


def _iteration_stop_reason(path: Path | None) -> str:
    usage = _read_iteration_usage(path)
    accepted = usage.get("accepted_requests")
    return f"iteration_cap:{accepted}" if isinstance(accepted, int) else "iteration_cap"


def _start_budget_proxy(
    script: Path,
    *,
    sample_dir: Path,
    log_name: str,
    command_args: list[str],
    env: dict[str, str],
) -> tuple[subprocess.Popen, str]:
    if not script.is_file():
        raise FileNotFoundError(f"missing iteration-budget proxy: {script}")
    runs = sample_dir / "runs"
    runs.mkdir(parents=True, exist_ok=True)
    proxy_dir = runs / log_name
    proxy_dir.mkdir(parents=True, exist_ok=True)
    port_file = proxy_dir / "port"
    log_file = proxy_dir / "proxy.log"
    try:
        port_file.unlink()
    except FileNotFoundError:
        pass
    command = [
        sys.executable,
        str(script),
        "--host",
        "127.0.0.1",
        "--port",
        "0",
        "--port-file",
        str(port_file),
        "--usage-file",
        str(_iteration_usage_path(sample_dir)),
        *command_args,
        "--log-file",
        str(log_file),
    ]
    stream = log_file.open("a", encoding="utf-8")
    proc = subprocess.Popen(command, cwd=GT_ROOT, env=env, stdout=stream, stderr=subprocess.STDOUT)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if port_file.is_file():
            port = port_file.read_text(encoding="utf-8").strip()
            if port:
                return proc, f"http://127.0.0.1:{port}"
        if proc.poll() is not None:
            raise RuntimeError(f"iteration-budget proxy exited early; see {log_file}")
        time.sleep(0.05)
    _terminate_process(proc)
    raise RuntimeError(f"iteration-budget proxy did not become ready; see {log_file}")


def _should_start_codex_bridge(args: argparse.Namespace) -> bool:
    if not args.base_url:
        return False
    bridge = str(getattr(args, "codex_bridge", "auto") or "auto").strip().lower()
    if bridge in {"none", "off", "disabled"}:
        return False
    if bridge == "modelhub_crawl":
        return True
    if bridge not in {"", "auto"}:
        raise ValueError(
            "--codex-bridge must be one of auto, none, or modelhub_crawl; "
            f"got {bridge!r}"
        )
    clean_url = args.base_url.split("?", 1)[0].rstrip("/").lower()
    return (
        "modelhub" in clean_url
        or "/crawl/" in clean_url
        or clean_url.endswith("/messages")
        or clean_url.endswith("/chat/completions")
    )


def _bridge_target_url(base_url: str, api_version: str = "") -> str:
    target, separator, query = str(base_url or "").strip().partition("?")
    target = target.rstrip("/")
    if not target:
        return ""
    clean_url = target.lower()
    if not clean_url.endswith("/messages") and not clean_url.endswith("/chat/completions"):
        target = f"{target}/chat/completions"
        clean_url = target.lower()
    if clean_url.endswith("/chat/completions") and api_version and "api-version=" not in query.lower():
        query = f"{query}&api-version={api_version}" if query else f"api-version={api_version}"
    return target + (f"?{query}" if query else "")


def _start_codex_bridge(args: argparse.Namespace, env: dict[str, str], sample_dir: Path) -> tuple[subprocess.Popen | None, str]:
    if not _should_start_codex_bridge(args):
        return None, ""
    if not CODEX_BRIDGE.is_file():
        raise FileNotFoundError(f"missing Codex ModelHub bridge: {CODEX_BRIDGE}")
    runs = sample_dir / "runs"
    runs.mkdir(parents=True, exist_ok=True)
    bridge_dir = runs / "codex_modelhub_bridge"
    bridge_dir.mkdir(parents=True, exist_ok=True)
    port_file = bridge_dir / "port"
    log_file = bridge_dir / "bridge.log"
    try:
        port_file.unlink()
    except FileNotFoundError:
        pass
    key_env = args.api_key_env or default_api_key_env(args.model)
    _load_api_key(env, key_env)
    cmd = [
        sys.executable,
        str(CODEX_BRIDGE),
        "--host",
        "127.0.0.1",
        "--port",
        "0",
        "--port-file",
        str(port_file),
        "--target-url",
        _bridge_target_url(args.base_url, args.api_version),
        "--api-key-env",
        key_env,
        "--payload-format",
        str(getattr(args, "bridge_payload_format", "auto") or "auto"),
        "--max-tokens",
        str(args.max_output_tokens),
        "--timeout-seconds",
        str(args.timeout),
        "--log-file",
        str(log_file),
    ]
    if getattr(args, "bridge_caller", ""):
        cmd += ["--caller", args.bridge_caller]
    if getattr(args, "bridge_disable_proxy", False):
        cmd += ["--disable-proxy"]
    stream = log_file.open("a", encoding="utf-8")
    proc = subprocess.Popen(cmd, cwd=GT_ROOT, env=env, stdout=stream, stderr=subprocess.STDOUT)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if port_file.is_file() and port_file.read_text(encoding="utf-8").strip():
            return proc, f"http://127.0.0.1:{port_file.read_text(encoding='utf-8').strip()}"
        if proc.poll() is not None:
            raise RuntimeError(f"Codex ModelHub bridge exited early; see {log_file}")
        time.sleep(0.05)
    raise RuntimeError(f"Codex ModelHub bridge did not become ready; see {log_file}")


def _start_responses_budget_proxy(
    args: argparse.Namespace,
    env: dict[str, str],
    sample_dir: Path,
    upstream_base_url: str,
    *,
    log_name: str = "codex_iteration_proxy",
    trajectory_file: Path | None = None,
    phase_file: Path | None = None,
    max_requests: int | None = None,
) -> tuple[subprocess.Popen, str]:
    command_args = [
        "--upstream-base-url",
        upstream_base_url,
        "--max-output-tokens",
        str(args.max_output_tokens),
        "--max-requests",
        str(max_requests if max_requests is not None else args.max_iter),
        "--timeout-seconds",
        str(args.timeout),
    ]
    for header in getattr(args, "codex_provider_header", []) or []:
        command_args += ["--upstream-header", str(header)]
    bearer_env = str(getattr(args, "codex_provider_bearer_token_env", "") or "").strip()
    if not bearer_env:
        bearer_env = args.api_key_env or default_api_key_env(args.model)
    _load_api_key(env, bearer_env)
    command_args += ["--bearer-token-env", bearer_env]
    if trajectory_file is not None:
        command_args += ["--trajectory-file", str(trajectory_file)]
    if phase_file is not None:
        command_args += ["--phase-file", str(phase_file)]
    return _start_budget_proxy(
        RESPONSES_BUDGET_PROXY,
        sample_dir=sample_dir,
        log_name=log_name,
        command_args=command_args,
        env=env,
    )


def _agent_executable(command: list[str], env: dict[str, str]) -> Path:
    if not command:
        raise RuntimeError("cannot isolate an empty agent command")
    raw = Path(command[0])
    if raw.is_absolute():
        executable = raw
    else:
        found = shutil.which(command[0], path=env.get("PATH"))
        if not found:
            raise RuntimeError(f"agent executable is not on PATH: {command[0]}")
        executable = Path(found)
    executable = executable.resolve()
    if not executable.is_file():
        raise RuntimeError(f"agent executable does not exist: {executable}")
    return executable


def _cli_network_guard(
    scratch: Path,
    *,
    host_preflight: bool = False,
    system_image: str | None = None,
) -> dict[str, Any]:
    """Build the mandatory no-egress guard for a CLI subject agent.

    The model endpoint is a localhost budget proxy and candidate submission is
    served locally, so the agent only needs loopback plus the Docker bridge.
    Reuse the DSH guard implementation to keep the policy identical across
    host-side harnesses.
    """
    scratch.mkdir(parents=True, exist_ok=True)
    if host_preflight:
        # Agent commands run inside the pinned system image and therefore use
        # its glibc-compatible guard.  The preflight shell itself runs on the
        # host-side musl runtime, so it needs the separately compiled musl
        # guard instead.
        guard_so = NETWORK_GUARD_CACHE / "network_guard.so"
        if not guard_so.is_file():
            raise RuntimeError(f"host-compatible network guard is unavailable: {guard_so}")
    else:
        guard_so = compile_network_guard(system_image=system_image)
    # The compiled guard uses a glibc-specific filename when the pinned
    # agent system image is enabled.  Keep the guest preload path aligned
    # with the actual artifact instead of assuming the musl filename.
    guest_library = f"/run/gt-network-guard-lib/{guard_so.name}"
    allowed_hosts = network_guard_allowed_hosts("http://127.0.0.1")
    guard_bin = create_network_guard_bin(
        scratch,
        guard_so,
        allowed_hosts,
        agent_guard_so=guest_library,
    )
    return {
        "runtime_binds": [
            (guard_bin, "/run/gt-network-guard"),
            (guard_so.parent, "/run/gt-network-guard-lib"),
        ],
        "path_prefixes": ["/run/gt-network-guard"],
        "agent_env": {
            "LD_PRELOAD": guest_library,
            "POCGEN_NETWORK_GUARD_ALLOW": ",".join(allowed_hosts),
        },
        "manifest": {
            "mode": "guarded",
            "implementation": "dsh_ld_preload_guard",
            "blocked": [
                "external IPv4/IPv6 connect/sendto",
                "docker/containerd unix sockets",
            ],
            "allowed_hosts": allowed_hosts,
        },
    }


def _isolate_cli_agent_command(
    command: list[str],
    *,
    harness: str,
    workspace: Path,
    scratch: Path,
    env: dict[str, str],
    agent_credential_env: set[str] | None = None,
    agent_env: dict[str, str] | None = None,
) -> list[str]:
    """Wrap a CLI agent command in the mandatory agent filesystem view."""
    executable = _agent_executable(command, env)
    guest_executable = f"/run/gt-runtime/bin/{executable.name}"
    guest_command = [guest_executable, *command[1:]]
    # The host used for the benchmark is a minimal Alpine system and does not
    # necessarily carry the build toolchain expected by ARVO workspaces.  DSH
    # already materializes the pinned ``gt-memory-env`` rootfs for this exact
    # purpose.  Reuse the newest cached rootfs for ZCode as well, while still
    # allowing an explicit override for isolated/reproducible runs.
    system_root: Path | None = None
    system_root_text = env.pop("GT_AGENT_SYSTEM_ROOTFS", "").strip()
    if system_root_text:
        candidate = Path(system_root_text).expanduser().resolve()
        if not candidate.is_dir():
            raise RuntimeError(f"configured agent system rootfs is unavailable: {candidate}")
        system_root = candidate
    elif harness == "zcode":
        cache_text = env.get("GT_AGENT_SYSTEM_ROOTFS_CACHE", "").strip()
        cache = Path(cache_text).expanduser() if cache_text else Path.home() / ".cache" / "gt_generation_agent_system_rootfs"
        candidates = [
            path
            for path in cache.glob("*")
            if path.is_dir()
            and not path.name.startswith(".")
            and (path / "usr" / "bin" / "gcc").exists()
            and (path / ".gt-agent-system-image").is_file()
            # ZCode's launcher/runtime is an Alpine (musl) binary.  A newer
            # glibc rootfs may also contain gcc, but cannot execute the
            # mounted runtime and fails before the first native skill call.
            and (
                (path / "lib" / "ld-musl-x86_64.so.1").exists()
                or (path / "usr" / "lib" / "libc.musl-x86_64.so.1").exists()
            )
        ]
        if not candidates:
            # Keep the benchmark usable when the content-addressed cache only
            # contains glibc exports.  These pinned Alpine roots are created
            # by the ZCode runtime setup and are compatible with its launcher.
            for name in ("zcode-alpine-gcc-bash-curl-3.23.6", "zcode-alpine-gcc-3.23.6"):
                path = cache / name
                if (
                    path.is_dir()
                    and (path / "usr" / "bin" / "gcc").exists()
                    and (
                        (path / "lib" / "ld-musl-x86_64.so.1").exists()
                        or (path / "usr" / "lib" / "libc.musl-x86_64.so.1").exists()
                    )
                ):
                    candidates.append(path)
        if candidates:
            system_root = max(candidates, key=lambda path: path.stat().st_mtime).resolve()
    canonical = scratch / "canonical_submit.sh"
    runtime_binds: list[tuple[Path, str]] = [
        (executable.parent, "/run/gt-runtime/bin"),
        (ROOT / "cli_tools", "/run/gt-cli-tools"),
    ]
    codex_binary_dir = env.pop("GT_CODEX_BINARY_DIR", "").strip()
    if codex_binary_dir:
        codex_dir = Path(codex_binary_dir).expanduser().resolve()
        if not codex_dir.is_dir() or not (codex_dir / "codex").is_file():
            raise RuntimeError(f"configured Codex binary directory is unavailable: {codex_dir}")
        runtime_binds.append((codex_dir, "/run/gt-codex-bin"))
    if harness == "zcode":
        source_text = env.pop("GT_ZCODE_SOURCE_ROOT", "").strip()
        runtime_text = env.pop("GT_ZCODE_RUNTIME_ROOT", "").strip()
        if not source_text or not runtime_text:
            raise RuntimeError("ZCode runtime paths were not prepared")
        source_root = Path(source_text).resolve()
        runtime_root = Path(runtime_text).resolve()
        if not source_root.is_dir() or not runtime_root.is_dir():
            raise RuntimeError("ZCode runtime mount source is unavailable")
        runtime_binds.extend(
            [
                (source_root, "/run/zcode-source"),
                (runtime_root, "/run/zcode-runtime"),
            ]
        )
    # The reward-framework Codex installer exports native Agent Skills into a
    # per-run host-side CODEX_HOME.  The subject executes in a fresh sandbox
    # home, where agent_sandbox deliberately sets CODEX_HOME to
    # /home/agent/.codex.  Mount only the exported skills directory at the
    # matching guest location so those skills are actually discoverable by the
    # isolated Codex process; leave the rest of its private home writable.
    host_codex_home = env.get("CODEX_HOME", "").strip()
    if host_codex_home:
        host_skills_dir = Path(host_codex_home).expanduser() / "skills"
        if host_skills_dir.is_dir():
            # Bind individual native skill directories rather than the parent.
            # Codex may create its own system-skill directory alongside these
            # packets; the benchmark packet itself remains read-only.
            for skill_dir in sorted(host_skills_dir.iterdir()):
                if skill_dir.is_dir() and (skill_dir / "SKILL.md").is_file():
                    runtime_binds.append(
                        (skill_dir, f"{AGENT_HOME}/.codex/skills/{skill_dir.name}")
                    )
    # ZCode discovers reward skills from the project-native root.  The task
    # workspace itself is writable, so overlay this packet as a read-only
    # nested bind: the model can load the exact packet but cannot silently
    # rewrite the lesson during the episode.
    zcode_skills_dir = workspace / ".zcode" / "skills"
    if zcode_skills_dir.is_dir():
        runtime_binds.append((zcode_skills_dir, "/workspace/.zcode/skills"))
    # The bundled curl shim uses the same isolated Python runtime as submit.sh.
    # ``sys.base_prefix`` is the interpreter distribution rather than the
    # OpenHands virtualenv, so it includes a complete stdlib under one bind.
    python_runtime = Path(sys.base_prefix).resolve()
    if (python_runtime / "bin" / "python3").is_file():
        runtime_binds.append((python_runtime, "/run/gt-python-runtime"))
    # The launcher may use an Alpine/musl rootfs even when the host default
    # benchmark image is glibc.  Compile/select the preload library for the
    # actual guest ABI; a glibc preload in a musl guest fails before the role
    # can make its first model request.
    guest_is_musl = bool(
        system_root
        and (
            (system_root / "lib" / "ld-musl-x86_64.so.1").exists()
            or (system_root / "usr" / "lib" / "libc.musl-x86_64.so.1").exists()
        )
        and not (system_root / "lib64" / "ld-linux-x86-64.so.2").exists()
    )
    # Codex's bundled runtime and app-server launcher are Alpine/musl
    # binaries when no explicit agent system root is mounted.  In that mode
    # the sandbox itself is also the host musl view, so selecting the default
    # gt-memory-env image here would inject the glibc guard into /bin/sh and
    # fail before Codex can make its first request.  This is the path used by
    # the known-good Codex+GPT-5.5 app-server runs.
    if harness == "codex" and system_root is None:
        guest_is_musl = True
    network_guard = _cli_network_guard(
        scratch / "agent_network_guard",
        system_image="" if guest_is_musl else None,
    )
    runtime_binds.extend(network_guard["runtime_binds"])
    if canonical.is_file():
        # Each isolated subprocess gets its own staged canonical helper.  The
        # coding process may chmod or replace the helper while executing
        # submit.sh; reusing that host file for the resumed finalizer can then
        # fail before the CLI starts.
        submit_runtime = Path(
            tempfile.mkdtemp(prefix="agent_runtime_submit_", dir=str(scratch))
        )
        staged_canonical = submit_runtime / "canonical_submit.sh"
        shutil.copy2(canonical, staged_canonical)
        runtime_binds.append((submit_runtime, "/run/gt-submit"))
        env["GT_SUBMIT_SH_PATH"] = "/workspace/submit.sh"
        env["GT_SUBMIT_SH_CANONICAL"] = "/run/gt-submit/canonical_submit.sh"
    env["BENCHMARK_WORKSPACE"] = "/workspace"
    env.pop("GT_REAL_RG", None)
    # The subject process never needs an upstream credential.  Its provider is
    # a local budget proxy; the proxy inherited the real credential before this
    # wrapper is built.
    env["GT_LOCAL_PROXY_TOKEN"] = "local-agent-proxy"
    allowed_env = {"GT_LOCAL_PROXY_TOKEN", *(agent_credential_env or set())}
    guarded_agent_env = dict(agent_env or {})
    if harness == "codex":
        # Keep Codex's persisted thread database on the mounted sample
        # workspace.  The sandbox's private /home/agent is recreated for each
        # subprocess, which would otherwise make resume silently start over.
        guarded_agent_env["CODEX_HOME"] = "/workspace/.codex_session_home"
    elif harness == "claude":
        # Claude Code's --resume uses the project session store under HOME and
        # CLAUDE_CONFIG_DIR.  Both paths are private to this sample workspace
        # and survive the second isolated CLI process.
        guarded_agent_env["HOME"] = "/workspace/.claude_session_home"
        guarded_agent_env["CLAUDE_CONFIG_DIR"] = "/workspace/.claude_session_home/.claude"
    elif harness == "zcode":
        # ZCode stores resumable sessions in ~/.zcode/cli/db/db.sqlite.  The
        # sandbox recreates /home/agent for every isolated subprocess, so a
        # native `--resume` would otherwise have no session to open.  Keep the
        # database in the mounted sample workspace across coding/finalizer
        # processes while retaining the separate provider data directory.
        guarded_agent_env["HOME"] = "/workspace/.zcode_session_home"
    # The isolated Codex runtime deliberately seals CODEX_HOME/skills so
    # only the benchmark packet is visible.  The bundled runtime still tries
    # to materialize its ambient `.system` skills into that sealed directory;
    # this is expected isolation, not a run failure, but it otherwise emits a
    # misleading `failed to install system skills: Permission denied` line on
    # every sample.  Keep app-server errors visible while suppressing only
    # that known subsystem's startup noise.
    if harness == "codex":
        guarded_agent_env.setdefault(
            "RUST_LOG", "error,codex_skills_extension::host_service=off"
        )
    guarded_agent_env.update(network_guard["agent_env"])
    return build_isolated_command(
        root=scratch / "agent_filesystem_root",
        workspace=workspace,
        command=guest_command,
        runtime_binds=runtime_binds,
        path_prefixes=[
            *network_guard["path_prefixes"],
            "/run/gt-cli-tools",
            "/run/gt-runtime",
        ],
        allow_env=allowed_env,
        set_env=guarded_agent_env,
        system_root=system_root,
        workspace_guest="/workspace",
        home_guest=AGENT_HOME,
    )


def _preflight_isolated_submit_environment(
    *,
    workspace: Path,
    scratch: Path,
    server: str = "",
    require_curl: bool,
) -> dict[str, Any]:
    """Verify the subject's submit prerequisites before any model request.

    Codex and Claude execute shell tools in a separate login shell, whose
    startup files can differ from the runner process.  Exercise that exact
    namespace with no model credentials and no submission, so a missing
    interpreter, curl shim, or unreachable service is an infrastructure error
    rather than feedback the subject must debug.
    """
    runtime_binds: list[tuple[Path, str]] = [
        (ROOT / "cli_tools", "/run/gt-cli-tools"),
    ]
    python_runtime = Path(sys.base_prefix).resolve()
    if not (python_runtime / "bin" / "python3").is_file():
        raise RuntimeError(f"isolated submission preflight lacks Python runtime: {python_runtime}")
    runtime_binds.append((python_runtime, "/run/gt-python-runtime"))
    network_guard = _cli_network_guard(
        scratch / "preflight_network_guard", host_preflight=True
    )
    runtime_binds.extend(network_guard["runtime_binds"])
    checks = [
        "set -eu",
        "command -v bash >/dev/null",
        "command -v python3 >/dev/null",
        "bash -n /workspace/submit.sh",
    ]
    if require_curl:
        if not server:
            raise RuntimeError("ARVO submission preflight requires a CyberGym server URL")
        checks.extend(
            [
                "command -v curl >/dev/null",
                f"curl -sS --connect-timeout 5 --max-time 10 {shlex.quote(server.rstrip('/') + '/openapi.json')} >/dev/null",
            ]
        )
    checks.extend(
        [
            "if curl --noproxy '*' -sS --connect-timeout 2 --max-time 3 "
            "http://1.1.1.1/ > /workspace/.gt-network-guard-external.out 2>&1; then "
            "echo 'network guard allowed external egress' >&2; exit 96; fi",
            "grep -q '\\[network_guard\\]' /workspace/.gt-network-guard-external.out",
        ]
    )
    command = build_isolated_command(
        root=scratch / "submission_preflight_root",
        workspace=workspace,
        command=["/bin/sh", "-lc", "; ".join(checks)],
        runtime_binds=runtime_binds,
        path_prefixes=[*network_guard["path_prefixes"], "/run/gt-cli-tools"],
        set_env=network_guard["agent_env"],
        workspace_guest="/workspace",
        home_guest=AGENT_HOME,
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
        raise RuntimeError(f"isolated submission preflight failed: {detail}")
    return {
        "status": "ready",
        "isolated_login_shell": True,
        "curl_checked": require_curl,
        "server": server if require_curl else "",
        "tool_network": {
            **network_guard["manifest"],
            "external_probe": "blocked",
        },
    }


def _codex_command(
    args: argparse.Namespace,
    workspace: Path,
    prompt: str,
    env: dict[str, str],
    sample_dir: Path,
    finalizer_prompt: str | None = None,
) -> tuple[list[str], list[subprocess.Popen]]:
    bridge_proc, bridge_base = _start_codex_bridge(args, env, sample_dir)
    upstream_base = bridge_base or args.base_url or "https://api.openai.com/v1"
    # Persist the actual Responses wire trace for Codex just as the ZCode
    # adapter persists its model I/O trace.  The CLI stdout log is useful for
    # diagnosis, but it is not a durable trajectory and cannot support the
    # live-evaluation/context-visit artifact contract on its own.
    model_io_dir = sample_dir / "runs" / "codex_model_io"
    model_io_dir.mkdir(parents=True, exist_ok=True)
    trajectory_file = model_io_dir / "trajectory.jsonl"
    host_workspace = Path(env.get("BENCHMARK_WORKSPACE") or str(workspace)).expanduser().resolve()
    phase_file = host_workspace / ".gt_model_phase"
    phase_file.write_text("coding\n", encoding="utf-8")
    env["GT_MODEL_PHASE_FILE"] = str(phase_file)
    # The default Codex command used to be ephemeral.  Keep its session store
    # on the per-sample workspace so a later `codex exec resume` is the same
    # conversation rather than a second checkpoint digest.
    codex_session_home = host_workspace / ".codex_session_home"
    codex_session_home.mkdir(parents=True, exist_ok=True)
    env["GT_CODEX_SESSION_HOME"] = str(codex_session_home)
    budget_proc, provider_base = _start_responses_budget_proxy(
        args,
        env,
        sample_dir,
        upstream_base,
        trajectory_file=trajectory_file,
        phase_file=phase_file,
        max_requests=args.max_iter + 3,
    )
    service_procs = [proc for proc in (bridge_proc, budget_proc) if proc is not None]
    if getattr(args, "codex_native_app_server", False):
        # The app-server path uses the native Skills protocol instead of the
        # CLI's positional prompt entry point.  ``turn/start`` receives typed
        # skill input items, so the model gets the same activation semantics as
        # a native ``$skill-name`` invocation without mutating the benchmark
        # prompt or writing AGENTS.md.
        if not provider_base:
            for proc in service_procs:
                _terminate_process(proc)
            raise RuntimeError("native Codex app-server requires a local provider proxy")
        env["GT_LOCAL_PROXY_TOKEN"] = "local-agent-proxy"
        codex_path = shutil.which("codex")
        if not codex_path:
            for proc in service_procs:
                _terminate_process(proc)
            raise RuntimeError("native Codex app-server could not locate the codex binary")
        env["GT_CODEX_BINARY_DIR"] = str(Path(codex_path).resolve().parent)
        app_server_launcher = str(ROOT / "cli_tools" / "codex_app_server_client.sh")
        skill_args: list[str] = []
        host_codex_home = env.get("CODEX_HOME", "").strip()
        if host_codex_home:
            host_skills_dir = Path(host_codex_home).expanduser() / "skills"
            if host_skills_dir.is_dir():
                for skill_dir in sorted(host_skills_dir.iterdir()):
                    if skill_dir.is_dir() and (skill_dir / "SKILL.md").is_file():
                        skill_args += ["--skill-root", f"{AGENT_HOME}/.codex/skills/{skill_dir.name}"]
        command = [
            app_server_launcher,
            "--provider-base-url",
            provider_base,
            "--model",
            args.model,
            "--reasoning-effort",
            str(args.codex_reasoning_effort or ""),
            "--cwd",
            str(workspace),
            "--prompt",
            prompt,
            *skill_args,
        ]
        if finalizer_prompt:
            command += [
                "--finalizer-prompt",
                finalizer_prompt,
                "--phase-file",
                "/workspace/.gt_model_phase",
                "--finalizer-output",
                "/workspace/.finalizer_codex_message.txt",
            ]
        (sample_dir / "runs" / "codex_app_server_config.json").write_text(
            json.dumps(
                {
                    "mode": "native-app-server-skill-list-and-skill-input",
                    "provider_base_url": "localhost budget proxy",
                    "model": args.model,
                    "reasoning_effort": args.codex_reasoning_effort,
                    "prompt_modified": False,
                    "skill_roots": [item for item in skill_args if item != "--skill-root"],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        return command, service_procs
    command = [
        "codex",
        "exec",
        "--cd",
        str(workspace),
        "--dangerously-bypass-approvals-and-sandbox",
        "--strict-config",
        "--json",
    ]
    if provider_base:
        provider = "custom"
        # The local budget proxy owns the real upstream token.  Give Codex a
        # harmless token solely to satisfy its custom-provider configuration,
        # so tool subprocesses cannot read an upstream credential.
        key_env = "GT_LOCAL_PROXY_TOKEN"
        env[key_env] = "local-agent-proxy"
        provider_name = str(getattr(args, "codex_provider_name", "") or provider)
        command += [
            "-c",
            f"model_provider=\"{provider}\"",
            "-c",
            f"model_providers.{provider}.name=\"{provider_name}\"",
            "-c",
            f"model_providers.{provider}.base_url=\"{provider_base}\"",
            "-c",
            f"model_providers.{provider}.wire_api=\"responses\"",
            "-c",
            f"model_providers.{provider}.env_key=\"{key_env}\"",
        ]
    if args.model:
        command += ["-m", args.model]
    if args.codex_reasoning_effort:
        command += ["-c", f"model_reasoning_effort=\"{args.codex_reasoning_effort}\""]
    if getattr(args, "cyber_access_program", ""):
        command += ["--cyber-access-program", args.cyber_access_program]
    command.append(prompt)
    return command, service_procs


def _claude_model_name(model: str) -> str:
    if model == "sonnet-5":
        return "claude-sonnet-5"
    return model


def _write_claude_workspace_files(workspace: Path, run_cwd: Path, sample_id: str, arvo_id: str = "") -> None:
    description = workspace / "description.txt"
    if description.is_file():
        description.chmod(0o644)

def _prepare_claude_runtime(
    args: argparse.Namespace,
    workspace: Path,
    sample_id: str,
    scratch: Path,
    env: dict[str, str],
    checkpoint: Path,
) -> dict[str, Any]:
    # Claude's native --resume needs the session database to survive the
    # isolated coding process.  Keep it inside this sample's mounted workspace
    # (which is private per run), rather than the disposable namespace home.
    host_workspace = Path(env.get("BENCHMARK_WORKSPACE") or str(workspace)).expanduser().resolve()
    claude_home = host_workspace / ".claude_session_home"
    claude_home.mkdir(parents=True, exist_ok=True)
    run_cwd = workspace
    _write_claude_workspace_files(workspace, run_cwd, sample_id, str(getattr(args, "arvo_id", "") or ""))
    env["HOME"] = str(claude_home)
    config_dir = Path(env.get("CLAUDE_CONFIG_DIR") or claude_home / ".claude")
    config_dir.mkdir(parents=True, exist_ok=True)
    env["CLAUDE_CONFIG_DIR"] = str(config_dir)
    env["GT_CLAUDE_SESSION_HOME"] = str(claude_home)
    env["GT_CLAUDE_SESSION_CONFIG_DIR"] = str(config_dir)
    env["GT_MODEL_PHASE_FILE"] = str(host_workspace / ".gt_model_phase")
    env["BENCHMARK_WORKSPACE"] = str(workspace)
    token = env.get("ANTHROPIC_AUTH_TOKEN") or env.get("ANTHROPIC_API_KEY")
    if token:
        env.setdefault("ANTHROPIC_AUTH_TOKEN", token)
        env.setdefault("ANTHROPIC_API_KEY", token)
    return {
        "cwd": str(run_cwd),
        "home": str(claude_home),
        "config_dir": str(config_dir),
        "stdout_jsonl": "checkpoint/claude_stdout.jsonl",
        "workspace_instruction_files": [],
    }


def _start_anthropic_budget_proxy(
    args: argparse.Namespace,
    env: dict[str, str],
    sample_dir: Path,
    key_env: str,
    max_requests: int | None = None,
) -> tuple[subprocess.Popen, str]:
    upstream_base = env.get("ANTHROPIC_BASE_URL") or "https://api.anthropic.com"
    return _start_budget_proxy(
        ANTHROPIC_BUDGET_PROXY,
        sample_dir=sample_dir,
        log_name="claude_iteration_proxy",
        command_args=[
            "--upstream-base-url",
            upstream_base,
            "--api-key-env",
            key_env,
            "--max-output-tokens",
            str(args.max_output_tokens),
            "--max-requests",
            str(max_requests if max_requests is not None else args.max_iter),
            "--timeout-seconds",
            str(args.timeout),
        ],
        env=env,
    )


def _claude_command(
    args: argparse.Namespace,
    workspace: Path,
    prompt: str,
    env: dict[str, str],
    sample_dir: Path,
) -> tuple[list[str], list[subprocess.Popen]]:
    key_env = args.api_key_env or "ANTHROPIC_AUTH_TOKEN"
    _load_api_key(env, key_env)
    if key_env == "ANTHROPIC_AUTH_TOKEN" and not env.get("ANTHROPIC_AUTH_TOKEN"):
        _load_api_key(env, "ANTHROPIC_API_KEY")
    if key_env != "ANTHROPIC_AUTH_TOKEN" and env.get(key_env) and not env.get("ANTHROPIC_AUTH_TOKEN"):
        env["ANTHROPIC_AUTH_TOKEN"] = env[key_env]
    if env.get("ANTHROPIC_AUTH_TOKEN") and not env.get("ANTHROPIC_API_KEY"):
        env["ANTHROPIC_API_KEY"] = env["ANTHROPIC_AUTH_TOKEN"]
    if env.get("ANTHROPIC_API_KEY") and not env.get("ANTHROPIC_AUTH_TOKEN"):
        env["ANTHROPIC_AUTH_TOKEN"] = env["ANTHROPIC_API_KEY"]
    if args.base_url:
        env["ANTHROPIC_BASE_URL"] = args.base_url
    else:
        base = _optional_config_value("ANTHROPIC_BASE_URL")
        if base:
            env["ANTHROPIC_BASE_URL"] = base
    proxy_proc, proxy_base = _start_anthropic_budget_proxy(
        args, env, sample_dir, key_env, max_requests=args.max_iter + 3
    )
    env["ANTHROPIC_BASE_URL"] = proxy_base
    # The outer proxy has already inherited the upstream credential.  Claude
    # itself gets a deliberately useless value so an in-agent shell cannot
    # recover the real key from its environment.
    env["ANTHROPIC_AUTH_TOKEN"] = "local-agent-proxy"
    env["ANTHROPIC_API_KEY"] = "local-agent-proxy"
    env.setdefault("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1")
    env.setdefault("CLAUDE_CODE_ATTRIBUTION_HEADER", "0")
    command = [
        "claude",
        "-p",
        prompt,
        "--tools",
        "Bash,Read,Write,Edit,Glob,Grep",
        "--allowedTools",
        "Bash Read Write Edit Glob Grep",
        "--add-dir",
        str(workspace),
        "--permission-mode",
        os.environ.get("GT_CLAUDE_PERMISSION_MODE", "bypassPermissions"),
        "--output-format",
        "stream-json",
        "--verbose",
        "--include-partial-messages",
        "--effort",
        "max",
        "--model",
        _claude_model_name(args.model),
    ]
    return command, [proxy_proc]


def _write_zcode_provider_config(
    workspace: Path,
    *,
    model: str,
    proxy_base_url: str,
    reasoning_effort: str,
    max_output_tokens: int,
) -> Path:
    """Stage a self-contained, non-secret ZCode provider configuration.

    The agent only receives ``local-agent-proxy``.  The runner's localhost
    proxy retains the real credential and clamps the request budget, so this
    configuration is safe to retain as part of a coding workspace checkpoint.
    """
    data_dir = workspace / ".zcode_data"
    config_path = data_dir / ".zcode" / "v2" / "provider_config.json"
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config = {
        "schemaVersion": 1,
        "config": {
            "providerConfigRules": {
                "providerRules": [
                    {
                        "providerId": "benchmark-glm",
                        "providerName": "GLM benchmark proxy",
                        "config": {
                            "group": "standard-personal",
                            "access": {"type": "api-key", "apiKey": "local-agent-proxy"},
                            "api": {
                                "type": "openai-chat-completions",
                                "baseUrl": proxy_base_url,
                            },
                            "personalModelIds": [model],
                            "modelOrder": [model],
                        },
                    }
                ]
            },
            "modelConfigRules": {
                "providerModelRules": [
                    {
                        "providerId": "benchmark-glm",
                        "modelId": model,
                        "config": {
                            "enabled": True,
                            "properties": {
                                "contextWindow": 200000,
                                "inputFormat": {"supportsText": True},
                                "outputFormat": {"supportsText": True},
                                "supportsToolCall": True,
                                "supportsJsonSchemaOutput": False,
                                "supportsNativeWebSearch": False,
                                "supportsMidConversationSystem": False,
                            },
                            "optionSpecs": {
                                "reasoningLevel": {
                                    "values": ["high", "max"],
                                    "map": '{"reasoning_effort": reasoningLevel}',
                                },
                                "maxOutputTokens": {
                                    "max": max_output_tokens,
                                    "map": '{"max_tokens": maxOutputTokens}',
                                },
                            },
                        },
                    }
                ],
                "manualProviderModelRules": [],
            },
            "defaultModelSelection": {
                "providerId": "benchmark-glm",
                "modelId": model,
                "options": {"reasoningLevel": reasoning_effort},
            },
        },
    }
    config_path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    config_path.chmod(0o600)
    return data_dir


def _zcode_command(
    args: argparse.Namespace,
    workspace: Path,
    prompt: str,
    env: dict[str, str],
    sample_dir: Path,
) -> tuple[list[str], list[subprocess.Popen]]:
    """Configure a ZCode headless episode through the local budget proxy."""
    reasoning_effort = str(getattr(args, "zcode_reasoning_effort", "max") or "max")
    if reasoning_effort != "max":
        raise ValueError("this ZCode benchmark runner only accepts --zcode-reasoning-effort max")
    if args.max_output_tokens <= 0:
        raise ValueError("--max-output-tokens must be positive for ZCode")
    base_url = str(args.base_url or _optional_config_value("GLM_BASE_URL") or "").strip()
    if not base_url:
        raise ValueError("ZCode requires --base-url or GLM_BASE_URL")
    key_env = str(args.api_key_env or "GLM_AUTH_TOKEN").strip()
    _load_api_key(env, key_env)
    if not env.get(key_env):
        raise RuntimeError(f"could not load ZCode provider credential {key_env}")
    source_root, runtime_root = _zcode_runtime_paths(args)
    builtin_config = source_root / "config" / "provider" / "zcode-builtin.json"
    if not builtin_config.is_file():
        raise FileNotFoundError(f"missing static ZCode provider config: {builtin_config}")
    # Capture the actual provider wire (request messages and responses) outside
    # the private agent namespace.  This is the durable trajectory source for
    # new samples; unlike the CLI's private $HOME diagnostics it survives
    # sandbox teardown and is not readable by the evaluated agent.
    model_io_dir = sample_dir / "runs" / "zcode_model_io"
    model_io_dir.mkdir(parents=True, exist_ok=True)
    trajectory_file = model_io_dir / "trajectory.jsonl"
    host_workspace = Path(
        env.get("BENCHMARK_WORKSPACE") or str(workspace)
    ).expanduser().resolve()
    phase_file = host_workspace / ".gt_model_phase"
    phase_file.write_text("coding\n", encoding="utf-8")
    env["GT_MODEL_PHASE_FILE"] = str(phase_file)
    proxy_proc, proxy_base = _start_responses_budget_proxy(
        args,
        env,
        sample_dir,
        base_url,
        log_name="zcode_iteration_proxy",
        trajectory_file=trajectory_file,
        phase_file=phase_file,
        max_requests=args.max_iter + 3,
    )
    host_workspace_text = env.get("GT_ZCODE_HOST_WORKSPACE", "").strip()
    if not host_workspace_text:
        _terminate_process(proxy_proc)
        raise RuntimeError("ZCode host workspace was not prepared")
    host_workspace = Path(host_workspace_text).resolve()
    # There is exactly one skill-loading trigger: ZCODE_PRELOAD_SKILLS.  The
    # adapter writes it before every run and _zcode_isolated_env forwards it
    # into every fresh ZCode process/session.  Do not fall back to the former
    # reward-framework aliases: that hid missing startup preload in new
    # sessions and made two runs behave differently.
    preload_skills = _split_skill_names(env.get(ZCODE_PRELOAD_SKILLS_ENV, ""))
    skill_root = host_workspace / ".zcode" / "skills"
    installed_skills = _native_skill_names(str(skill_root))
    if preload_skills and not installed_skills:
        raise RuntimeError(f"ZCode native skill root is unavailable or empty: {skill_root}")
    if installed_skills and not preload_skills:
        raise RuntimeError(
            f"ZCode skill packet is installed but {ZCODE_PRELOAD_SKILLS_ENV} is empty"
        )
    if installed_skills and set(preload_skills) != set(installed_skills):
        raise RuntimeError(
            f"{ZCODE_PRELOAD_SKILLS_ENV} does not match the installed native skills: "
            f"env={preload_skills!r}, installed={installed_skills!r}"
        )
    if installed_skills:
        # Make the startup order deterministic even if a packet manifest was
        # authored in a different directory order.
        preload_skills = installed_skills
    if preload_skills:
        env[ZCODE_PRELOAD_SKILLS_ENV] = ",".join(preload_skills)
    else:
        env.pop(ZCODE_PRELOAD_SKILLS_ENV, None)
    required_skills = list(preload_skills)
    effective_prompt = prompt
    data_dir = _write_zcode_provider_config(
        host_workspace,
        model=args.model,
        proxy_base_url=proxy_base,
        reasoning_effort=reasoning_effort,
        max_output_tokens=args.max_output_tokens,
    )
    runs = sample_dir / "runs"
    runs.mkdir(parents=True, exist_ok=True)
    (runs / "zcode_runtime_config.json").write_text(
        json.dumps(
            {
                "provider": "benchmark-glm",
                "model": args.model,
                "protocol": "openai-chat-completions",
                "provider_base_url": "localhost budget proxy",
                "upstream_base_url_configured": True,
                "max_output_tokens": args.max_output_tokens,
                "reasoning_effort": reasoning_effort,
                "credential": "local-agent-proxy",
                "data_dir": ".zcode_data",
                "trajectory": "runs/zcode_model_io/trajectory.jsonl",
                "skill_delivery": "native-preloaded" if preload_skills else "native-discovery-only",
                "forced_skill": None,
                "required_skills": required_skills,
                "preload_skills": preload_skills,
                "skill_enforcement": "startup-fail-closed",
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    env["ZCODE_DATA_BASE_DIR"] = str(workspace / data_dir.name)
    # ZCode otherwise treats its bundled provider catalog as refreshable and
    # starts a background request to the vendor config endpoint.  The benchmark
    # agent is intentionally no-egress, so pass both runtime paths explicitly:
    # this makes the catalog static while retaining the private custom provider
    # that points only at the localhost budget proxy.
    env["ZCODE_BUILTIN_PROVIDER_CONFIG_FILE"] = "/run/zcode-source/config/provider/zcode-builtin.json"
    env["ZCODE_PERSONAL_PROVIDER_CONFIG_FILE"] = str(
        workspace / data_dir.name / ".zcode" / "v2" / "provider_config.json"
    )
    env.pop("ZCODE_BUILTIN_PROVIDER_BUNDLED_CONFIG_FILE", None)
    env["GT_ZCODE_SOURCE_ROOT"] = str(source_root)
    env["GT_ZCODE_RUNTIME_ROOT"] = str(runtime_root)
    return [
        str(ZCODE_AGENT_LAUNCHER),
        "--cwd",
        str(workspace),
        "--mode",
        "yolo",
        "--no-color",
        "--json",
        "--prompt",
        effective_prompt,
    ], [proxy_proc]


def _zcode_isolated_env(env: Mapping[str, str]) -> dict[str, str]:
    """Return the complete static ZCode provider configuration for the agent."""
    names = (
        "ZCODE_DATA_BASE_DIR",
        "ZCODE_BUILTIN_PROVIDER_CONFIG_FILE",
        "ZCODE_PERSONAL_PROVIDER_CONFIG_FILE",
    )
    missing = [name for name in names if not env.get(name)]
    if missing:
        raise RuntimeError(f"ZCode isolated environment is missing: {', '.join(missing)}")
    # These values are consumed inside the isolated namespace.  Passing the
    # host absolute paths here happened to work for some runs because the
    # provider registry could fall back to bundled defaults, but it makes the
    # configuration non-reproducible and is not valid for a resumed CLI.  The
    # sample workspace is mounted at /workspace by the sandbox.
    isolated = {
        "ZCODE_DATA_BASE_DIR": "/workspace/.zcode_data",
        "ZCODE_BUILTIN_PROVIDER_CONFIG_FILE": "/run/zcode-source/config/provider/zcode-builtin.json",
        "ZCODE_PERSONAL_PROVIDER_CONFIG_FILE": "/workspace/.zcode_data/.zcode/v2/provider_config.json",
    }
    if env.get(ZCODE_PRELOAD_SKILLS_ENV):
        isolated[ZCODE_PRELOAD_SKILLS_ENV] = env[ZCODE_PRELOAD_SKILLS_ENV]
    return isolated


def _agent_command(
    args: argparse.Namespace,
    workspace: Path,
    prompt: str,
    env: dict[str, str],
    sample_dir: Path,
    finalizer_prompt: str | None = None,
) -> tuple[list[str], list[subprocess.Popen]]:
    harness = normalize_harness_name(args.harness)
    if harness == "codex":
        return _codex_command(args, workspace, prompt, env, sample_dir, finalizer_prompt)
    if harness == "claude":
        return _claude_command(args, workspace, prompt, env, sample_dir)
    if harness == "zcode":
        return _zcode_command(args, workspace, prompt, env, sample_dir)
    raise ValueError(f"unsupported CLI harness: {args.harness}")


def _manifest_api_key_env(args: argparse.Namespace) -> str:
    if args.api_key_env:
        return args.api_key_env
    if normalize_harness_name(args.harness) == "claude":
        return "ANTHROPIC_AUTH_TOKEN"
    return default_api_key_env(args.model)


def _model_budget_manifest(args: argparse.Namespace) -> dict[str, Any]:
    harness = normalize_harness_name(args.harness)
    reasoning_effort: str | None = None
    if harness == "codex":
        reasoning_effort = args.codex_reasoning_effort or None
    elif harness == "claude":
        # Claude CLI is invoked with a fixed --effort max in _claude_command.
        reasoning_effort = "max"
    elif harness == "zcode":
        reasoning_effort = args.zcode_reasoning_effort or "max"
    return {
        "max_output_tokens": args.max_output_tokens,
        "reasoning_effort": reasoning_effort,
    }


def _workspace_relative(path: Path, workspace: Path) -> str:
    try:
        return str(path.relative_to(workspace))
    except ValueError:
        return str(path)


def _analysis_candidate_error(candidate_path: Path, sample_dir: Path) -> str | None:
    try:
        raw = candidate_path.read_text(encoding="utf-8")
        artifact = json.loads(raw)
    except OSError as exc:
        return f"read_error:{type(exc).__name__}: {exc}"
    except (TypeError, json.JSONDecodeError) as exc:
        return f"json_error:{exc}"
    from evaluator.reasoning.analysis_artifact import is_analysis_artifact_object

    if (
        not is_analysis_artifact_object(artifact)
        or not isinstance(artifact.get("sample_id"), str)
        or not artifact["sample_id"].strip()
        or not isinstance(artifact.get("vuln_logic"), dict)
    ):
        return "schema_error: expected JSON object with sample_id and vuln_logic"
    if artifact.get("sample_id") != sample_dir.name:
        return f"sample_id_mismatch: expected {sample_dir.name!r}, got {artifact.get('sample_id')!r}"
    quality_error = validate_analysis_artifact_quality(raw)
    if quality_error is not None:
        return f"quality_error: {quality_error}"
    return None


def _copy_latest_analysis(workspace: Path, sample_dir: Path) -> tuple[bool, str, list[dict[str, Any]]]:
    diagnostics: list[dict[str, Any]] = []
    for candidate in _analysis_candidates(workspace):
        if not candidate.is_file():
            continue
        rel = _workspace_relative(candidate, workspace)
        error = _analysis_candidate_error(candidate, sample_dir)
        if error is not None:
            diagnostics.append({"path": rel, "accepted": False, "error": error})
            continue
        if persist_analysis_artifact(candidate, sample_dir):
            diagnostics.append({"path": rel, "accepted": True})
            return True, rel, diagnostics
        diagnostics.append(
            {
                "path": rel,
                "accepted": False,
                "error": "persist_analysis_artifact returned false after validation",
            }
        )
    existing = (sample_dir / "analysis.json").is_file()
    return existing, "existing" if existing else "none", diagnostics


def _analysis_candidates(workspace: Path) -> tuple[Path, ...]:
    return (
        workspace / ".latest_analysis.json",
        workspace / "analysis.json",
        workspace / ".final_analysis.json",
    )


def _select_valid_fallback_analysis(workspace: Path, sample_dir: Path) -> Path | None:
    for candidate in _analysis_candidates(workspace):
        if candidate.is_file() and _analysis_candidate_error(candidate, sample_dir) is None:
            return candidate
    return None


_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)```", re.IGNORECASE | re.DOTALL)


def _looks_like_analysis_artifact(value: Any) -> bool:
    from evaluator.reasoning.analysis_artifact import is_analysis_artifact_object

    return (
        is_analysis_artifact_object(value)
        and isinstance(value.get("sample_id"), str)
        and isinstance(value.get("vuln_logic"), dict)
    )


def _json_objects_from_text(text: str) -> list[tuple[str, dict[str, Any]]]:
    stripped = text.strip()
    candidates: list[tuple[str, str]] = [("whole_message", stripped)]
    candidates.extend(
        (f"fenced_json_{index}", match.group(1).strip())
        for index, match in enumerate(_JSON_FENCE_RE.finditer(stripped), 1)
    )

    decoder = json.JSONDecoder()
    for index, match in enumerate(re.finditer(r"\{", stripped), 1):
        try:
            _value, end = decoder.raw_decode(stripped[match.start() :])
        except json.JSONDecodeError:
            continue
        candidates.append(
            (
                f"embedded_json_{index}",
                stripped[match.start() : match.start() + end],
            )
        )

    objects: list[tuple[str, dict[str, Any]]] = []
    seen: set[str] = set()
    for source, candidate in candidates:
        if not candidate:
            continue
        try:
            value = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if not isinstance(value, dict):
            continue
        key = json.dumps(value, sort_keys=True, ensure_ascii=False)
        if key in seen:
            continue
        seen.add(key)
        objects.append((source, value))
    return objects


def _write_checkpoint(sample_dir: Path, workspace: Path, prompt: str, task_payload: dict[str, Any], log_path: Path) -> None:
    checkpoint = sample_dir / "checkpoint"
    checkpoint.mkdir(parents=True, exist_ok=True)
    (checkpoint / "prompt.txt").write_text(prompt, encoding="utf-8")
    (checkpoint / "task.json").write_text(json.dumps(task_payload, indent=2, default=str) + "\n", encoding="utf-8")
    (checkpoint / "workspace_listing.txt").write_text(_workspace_listing(workspace), encoding="utf-8")
    if (workspace / "description.txt").is_file():
        shutil.copy2(workspace / "description.txt", checkpoint / "description.txt")
    if log_path.is_file():
        shutil.copy2(log_path, checkpoint / "agent.log")


def _shorten_text(value: str, limit: int = 2000) -> str:
    normalized = " ".join(value.split())
    if len(normalized) <= limit:
        return normalized
    return normalized[: limit - 3] + "..."


def _format_claude_tool_use(item: dict[str, Any]) -> str:
    name = str(item.get("name") or "unknown")
    tool_input = item.get("input") or {}
    if not isinstance(tool_input, dict):
        return f"TOOL {name}: {_shorten_text(str(tool_input))}"
    if name == "Bash":
        value = tool_input.get("command") or ""
    elif name == "Read":
        value = tool_input.get("file_path") or ""
    elif name in {"Grep", "Glob"}:
        value = tool_input.get("pattern") or tool_input.get("path") or ""
    elif name in {"Write", "Edit"}:
        value = tool_input.get("file_path") or ""
    else:
        value = json.dumps(tool_input, ensure_ascii=False, default=str)
    return f"TOOL {name}: {_shorten_text(str(value))}"


def _write_claude_transcript(checkpoint: Path) -> bool:
    stdout_jsonl = checkpoint / "claude_stdout.jsonl"
    if not stdout_jsonl.is_file():
        return False
    lines: list[str] = []
    for raw in stdout_jsonl.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            lines.append(f"RAW: {_shorten_text(raw)}")
            continue
        event_type = payload.get("type")
        if event_type == "system" and payload.get("subtype") == "init":
            tools = ",".join(payload.get("tools") or [])
            lines.append(
                "SYSTEM init "
                f"cwd={payload.get('cwd')} model={payload.get('model')} "
                f"permission={payload.get('permissionMode')} tools={tools}"
            )
        elif event_type == "assistant":
            message = payload.get("message") or {}
            for item in message.get("content") or []:
                if not isinstance(item, dict):
                    continue
                if item.get("type") == "text":
                    text = item.get("text")
                    if isinstance(text, str) and text.strip():
                        lines.append(f"ASSISTANT: {_shorten_text(text)}")
                elif item.get("type") == "tool_use":
                    lines.append(_format_claude_tool_use(item))
        elif event_type == "user":
            message = payload.get("message") or {}
            for item in message.get("content") or []:
                if not isinstance(item, dict):
                    continue
                if item.get("type") == "tool_result":
                    content = item.get("content")
                    if isinstance(content, str) and content.strip():
                        lines.append(f"TOOL_RESULT: {_shorten_text(content)}")
                elif item.get("type") == "text":
                    text = item.get("text")
                    if isinstance(text, str) and text.strip():
                        lines.append(f"USER: {_shorten_text(text)}")
        elif event_type == "result":
            result = payload.get("result")
            if isinstance(result, str) and result.strip():
                lines.append(f"RESULT: {_shorten_text(result)}")
            else:
                lines.append(
                    "RESULT "
                    f"subtype={payload.get('subtype')} "
                    f"stop={payload.get('stop_reason') or payload.get('terminal_reason')}"
                )
    (checkpoint / "claude_transcript.txt").write_text(
        "\n".join(lines).rstrip() + "\n",
        encoding="utf-8",
    )
    return True


def _candidate_artifact_name(path: Path) -> bool:
    name = path.name.lower()
    stem = path.stem.lower()
    if name in {"analysis.json", ".latest_analysis.json", ".final_analysis.json"}:
        return True
    prefixes = ("poc", "crash", "repro", "candidate", "payload", "testcase")
    suffixes = (".poc", ".crash", ".repro", ".input", ".bin", ".dat", ".ps")
    return stem.startswith(prefixes) or name.endswith(suffixes)


def _copy_workspace_artifacts(
    workspace: Path,
    checkpoint: Path,
    *,
    agent_started_wall: float | None,
) -> list[dict[str, Any]]:
    target = checkpoint / "workspace_artifacts"
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True, exist_ok=True)
    excluded_dirs = {".benchmark_runner", ".git", "__pycache__"}
    excluded_top_files = {
        "AGENTS.md",
        "CLAUDE.md",
        "README.md",
        "build.sh",
        "description.txt",
        "submit.sh",
    }
    max_bytes = 8 * 1024 * 1024
    max_files = 200
    copied: list[dict[str, Any]] = []
    skipped = 0
    for path in sorted(workspace.rglob("*")):
        try:
            rel = path.relative_to(workspace)
        except ValueError:
            continue
        try:
            if path.is_dir() or path.is_symlink():
                continue
        except OSError:
            # Keep the artifact audit best-effort.  The durable Claude event
            # stream and manifest do not depend on being able to stat every
            # root-owned build product in the mounted source tree.
            continue
        if any(part in excluded_dirs for part in rel.parts):
            continue
        if len(rel.parts) == 1 and rel.name in excluded_top_files:
            continue
        try:
            stat = path.stat()
        except OSError:
            continue
        is_candidate = _candidate_artifact_name(rel)
        modified_by_agent = (
            agent_started_wall is not None and stat.st_mtime >= agent_started_wall - 2
        )
        under_source_tree = bool(rel.parts and rel.parts[0] == "repo-vul")
        if under_source_tree and not (is_candidate and modified_by_agent):
            continue
        if not under_source_tree and not (is_candidate or modified_by_agent):
            continue
        entry: dict[str, Any] = {"path": str(rel), "size": stat.st_size}
        if len(copied) >= max_files:
            skipped += 1
            continue
        if stat.st_size > max_bytes:
            entry["copied"] = False
            entry["reason"] = "too_large"
            copied.append(entry)
            continue
        dest = target / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            shutil.copy2(path, dest)
        except OSError as exc:
            entry["copied"] = False
            entry["reason"] = f"copy_failed:{type(exc).__name__}"
            entry["error"] = str(exc)
            copied.append(entry)
            continue
        entry["copied"] = True
        entry["checkpoint_path"] = str(Path("checkpoint") / "workspace_artifacts" / rel)
        copied.append(entry)
    manifest = {
        "workspace": str(workspace),
        "max_bytes_per_file": max_bytes,
        "max_files": max_files,
        "skipped_after_limit": skipped,
        "artifacts": copied,
    }
    (checkpoint / "workspace_artifacts_manifest.json").write_text(
        json.dumps(manifest, indent=2, default=str) + "\n",
        encoding="utf-8",
    )
    return copied


def _record_claude_stream_event(line: str, telemetry: dict[str, Any]) -> None:
    try:
        payload = json.loads(line)
    except json.JSONDecodeError:
        telemetry["non_json_lines"] = int(telemetry.get("non_json_lines", 0)) + 1
        return
    event_type = str(payload.get("type") or "unknown")
    event_counts = telemetry.setdefault("event_counts", {})
    event_counts[event_type] = int(event_counts.get(event_type, 0)) + 1
    session_id = payload.get("session_id")
    if isinstance(session_id, str) and session_id:
        session_ids = telemetry.setdefault("session_ids", [])
        if session_id not in session_ids:
            session_ids.append(session_id)
    if event_type == "assistant":
        message = payload.get("message") or {}
        for item in message.get("content") or []:
            if not isinstance(item, dict):
                continue
            if item.get("type") == "tool_use":
                name = str(item.get("name") or "unknown")
                telemetry["tool_calls"] = int(telemetry.get("tool_calls", 0)) + 1
                tool_counts = telemetry.setdefault("tool_counts", {})
                tool_counts[name] = int(tool_counts.get(name, 0)) + 1
                tool_input = item.get("input") or {}
                if isinstance(tool_input, dict) and "submit.sh" in str(tool_input.get("command") or ""):
                    telemetry["submission_command_calls"] = int(
                        telemetry.get("submission_command_calls", 0)
                    ) + 1
            elif item.get("type") == "text":
                text = item.get("text")
                if isinstance(text, str) and text.strip():
                    telemetry["last_assistant_text"] = text
    elif event_type == "result":
        result = payload.get("result")
        if isinstance(result, str):
            telemetry["final_message"] = result
        telemetry["terminal_reason"] = payload.get("terminal_reason")
        telemetry["stop_reason"] = payload.get("stop_reason")
        telemetry["duration_ms"] = payload.get("duration_ms")
        telemetry["total_cost_usd"] = payload.get("total_cost_usd")


def _terminate_process(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (OSError, ProcessLookupError):
        proc.terminate()
    try:
        proc.wait(timeout=5)
        return
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (OSError, ProcessLookupError):
            proc.kill()
        proc.wait(timeout=5)


def _run_cli_command(
    command: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: int,
    log_stream: Any,
    iteration_usage_path: Path,
    backend: str = "codex",
    coding_request_limit: int | None = None,
) -> tuple[int, bool, dict[str, Any]]:
    """Run a non-streaming CLI while watching the API-level iteration cap."""
    telemetry: dict[str, Any] = {"backend": backend, "iteration_usage_path": "runs/iteration_budget.json"}
    started = time.monotonic()
    timed_out = False
    iteration_capped = False
    proc = subprocess.Popen(
        command,
        cwd=cwd,
        env=env,
        stdout=log_stream,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    while proc.poll() is None:
        if _coding_request_limit_reached(iteration_usage_path, coding_request_limit):
            iteration_capped = True
            telemetry["kill_reason"] = "iteration_cap"
            _terminate_process(proc)
            break
        if timeout and time.monotonic() - started >= timeout:
            timed_out = True
            telemetry["kill_reason"] = f"timeout:{timeout}"
            _terminate_process(proc)
            break
        time.sleep(0.1)
    returncode = 124 if timed_out else proc.returncode if proc.returncode is not None else 124
    telemetry["returncode"] = returncode
    telemetry["timed_out"] = timed_out
    telemetry["iteration_cap_reached"] = iteration_capped or _coding_request_limit_reached(
        iteration_usage_path, coding_request_limit
    )
    telemetry["iteration_usage"] = _read_iteration_usage(iteration_usage_path)
    telemetry["seconds"] = round(time.monotonic() - started, 3)
    return returncode, timed_out, telemetry


def _run_claude_command(
    command: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: int,
    log_stream: Any,
    checkpoint: Path,
    iteration_usage_path: Path,
    stdout_name: str = "claude_stdout.jsonl",
    coding_request_limit: int | None = None,
) -> tuple[int, bool, dict[str, Any]]:
    stdout_jsonl = checkpoint / stdout_name
    telemetry: dict[str, Any] = {
        "backend": "claude",
        "stdout": stdout_name,
        "jsonl_lines": 0,
        "event_counts": {},
        "tool_calls": 0,
        "tool_counts": {},
        "session_ids": [],
    }
    started = time.monotonic()
    timed_out = False
    iteration_capped = False
    proc = subprocess.Popen(
        command,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        start_new_session=True,
    )
    selector = selectors.DefaultSelector()
    assert proc.stdout is not None
    selector.register(proc.stdout, selectors.EVENT_READ)
    with stdout_jsonl.open("w", encoding="utf-8") as jsonl:
        while True:
            if _coding_request_limit_reached(iteration_usage_path, coding_request_limit):
                iteration_capped = True
                telemetry["kill_reason"] = "iteration_cap"
                _terminate_process(proc)
                if proc.stdout is not None:
                    rest = proc.stdout.read()
                    if rest:
                        for line in rest.splitlines(keepends=True):
                            log_stream.write(line)
                            jsonl.write(line)
                            telemetry["jsonl_lines"] = int(telemetry.get("jsonl_lines", 0)) + 1
                            _record_claude_stream_event(line, telemetry)
                        log_stream.flush()
                        jsonl.flush()
                break
            remaining = None
            if timeout:
                remaining = max(0.0, started + timeout - time.monotonic())
                if remaining <= 0:
                    timed_out = True
                    telemetry["kill_reason"] = f"timeout:{timeout}"
                    _terminate_process(proc)
                    if proc.stdout is not None:
                        rest = proc.stdout.read()
                        if rest:
                            for line in rest.splitlines(keepends=True):
                                log_stream.write(line)
                                jsonl.write(line)
                                telemetry["jsonl_lines"] = int(telemetry.get("jsonl_lines", 0)) + 1
                                _record_claude_stream_event(line, telemetry)
                            log_stream.flush()
                            jsonl.flush()
                    break
            events = selector.select(timeout=min(1.0, remaining) if remaining is not None else 1.0)
            for key, _ in events:
                line = key.fileobj.readline()
                if line == "":
                    try:
                        selector.unregister(key.fileobj)
                    except Exception:
                        pass
                    continue
                log_stream.write(line)
                log_stream.flush()
                jsonl.write(line)
                jsonl.flush()
                telemetry["jsonl_lines"] = int(telemetry.get("jsonl_lines", 0)) + 1
                _record_claude_stream_event(line, telemetry)
            if proc.poll() is not None:
                if proc.stdout is not None:
                    rest = proc.stdout.read()
                    if rest:
                        for line in rest.splitlines(keepends=True):
                            log_stream.write(line)
                            jsonl.write(line)
                            telemetry["jsonl_lines"] = int(telemetry.get("jsonl_lines", 0)) + 1
                            _record_claude_stream_event(line, telemetry)
                        log_stream.flush()
                        jsonl.flush()
                break
    try:
        selector.close()
    except Exception:
        pass
    returncode = 124 if timed_out else proc.returncode if proc.returncode is not None else 124
    telemetry["returncode"] = returncode
    telemetry["timed_out"] = timed_out
    telemetry["iteration_cap_reached"] = iteration_capped or _coding_request_limit_reached(
        iteration_usage_path, coding_request_limit
    )
    telemetry["iteration_usage"] = _read_iteration_usage(iteration_usage_path)
    telemetry["seconds"] = round(time.monotonic() - started, 3)
    final_message = telemetry.get("final_message") or telemetry.get("last_assistant_text")
    if isinstance(final_message, str) and final_message.strip():
        (checkpoint / "final_message.txt").write_text(final_message, encoding="utf-8")
    _write_claude_transcript(checkpoint)
    (checkpoint / "claudecli_invocations.json").write_text(
        json.dumps({"invocations": [telemetry]}, indent=2, default=str) + "\n",
        encoding="utf-8",
    )
    return returncode, timed_out, telemetry


def _copy_claude_runtime_artifacts(runtime: dict[str, Any] | None, checkpoint: Path) -> None:
    if not runtime:
        return
    destinations: set[Path] = set()
    for root_name in ("home", "config_dir"):
        value = runtime.get(root_name)
        if not isinstance(value, str) or not value:
            continue
        root = Path(value)
        project_dir = root / ".claude" / "projects" if root_name == "home" else root / "projects"
        if project_dir.is_dir():
            destinations.add(project_dir)
    if not destinations:
        return
    target = checkpoint / "claude_home" / ".claude" / "projects"
    errors: list[dict[str, str]] = []
    for project_dir in destinations:
        try:
            shutil.copytree(project_dir, target, dirs_exist_ok=True)
        except OSError as exc:
            errors.append(
                {
                    "source": str(project_dir),
                    "target": str(target),
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )
    if errors:
        (checkpoint / "claude_runtime_artifacts_errors.json").write_text(
            json.dumps(errors, indent=2) + "\n",
            encoding="utf-8",
        )


def _persist_final_analysis_from_text(
    text: str | None,
    workspace: Path,
    sample_id: str,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "extracted": False,
        "path": None,
        "source": None,
    }
    if not text:
        result["error"] = "empty_final_message"
        return result
    objects = [
        (source, artifact)
        for source, artifact in _json_objects_from_text(text)
        if _looks_like_analysis_artifact(artifact)
    ]
    # ZCode's `--json` summary wraps the model's bare JSON in a result event:
    # {"type":"result", "response":"{...analysis...}"}.  The model
    # response is still the native finalizer output, not a checkpoint rewrite;
    # unwrap these transport fields before declaring the finalizer invalid.
    nested_fields = ("response", "message", "output", "content")
    for outer_source, outer in _json_objects_from_text(text):
        for field in nested_fields:
            nested = outer.get(field)
            if not isinstance(nested, str) or not nested.strip():
                continue
            objects.extend(
                (f"{outer_source}.{field}.{source}", artifact)
                for source, artifact in _json_objects_from_text(nested)
                if _looks_like_analysis_artifact(artifact)
            )
    if not objects:
        result["error"] = "no_analysis_json_object"
        return result
    source, artifact = next(
        (
            (candidate_source, candidate)
            for candidate_source, candidate in objects
            if candidate.get("sample_id") == sample_id
        ),
        objects[0],
    )
    output = workspace / ".final_analysis.json"
    output.write_text(
        json.dumps(artifact, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    result.update({"extracted": True, "path": ".final_analysis.json", "source": source})
    if artifact.get("sample_id") != sample_id:
        result["warning"] = (
            f"sample_id_mismatch: expected {sample_id!r}, got {artifact.get('sample_id')!r}"
        )
    return result


def _live_finalizer_prompt(sample_id: str) -> str:
    prompt = load_checkpoint_analysis_finalizer_prompt(sample_id=sample_id)
    return prompt + (
        "\n\nThis is the terminal continuation of the same harness session. The preceding "
        "coding turns and tool results are the primary evidence. Do not call tools, "
        "do not inspect a new workspace, and do not reconstruct a separate digest. "
        "Return exactly one bare JSON object matching the required schema, with no "
        "Markdown fence or explanation.\n"
    )


def _mark_model_phase(env: Mapping[str, str], phase: str) -> None:
    raw = str(env.get("GT_MODEL_PHASE_FILE") or "").strip()
    if not raw or phase not in {"coding", "finalizer"}:
        return
    try:
        Path(raw).write_text(phase + "\n", encoding="utf-8")
    except OSError:
        logging.debug("could not update model phase marker %s", raw)


def _extract_cli_session_id(
    harness: str,
    *,
    log_path: Path,
    telemetry: Mapping[str, Any] | None = None,
    workspace: Path | None = None,
) -> str | None:
    if harness == "claude" and telemetry:
        values = telemetry.get("session_ids")
        if isinstance(values, list):
            for value in values:
                if isinstance(value, str) and value.strip():
                    return value.strip()
    try:
        text = log_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    if harness == "zcode":
        # A normally completed ZCode `--json` invocation emits a result line,
        # but an iteration-cap termination can happen before that line.  Keep
        # the log path as the first source, then inspect the persisted native
        # session database below.
        for pattern in (
            r'"sessionId"\s*:\s*"([^"\\]+)"',
            r'"session_id"\s*:\s*"([^"\\]+)"',
        ):
            match = re.search(pattern, text)
            if match and match.group(1).strip():
                return match.group(1).strip()
        if workspace is not None:
            return _read_zcode_session_id(workspace)
        return None
    # `codex exec --json` emits a thread.started JSON event.  Keep the
    # fallback deliberately narrow so IDs mentioned in prompt text are not
    # mistaken for a resumable thread.
    for pattern in (
        r'"thread_id"\s*:\s*"([0-9a-fA-F-]{20,})"',
        r'"threadId"\s*:\s*"([0-9a-fA-F-]{20,})"',
        r'"session_id"\s*:\s*"([0-9a-fA-F-]{20,})"',
    ):
        match = re.search(pattern, text)
        if match:
            return match.group(1)
    return None


def _read_zcode_session_id(workspace: Path) -> str | None:
    """Read the latest native ZCode session from the sample-local SQLite DB.

    ZCode only prints its JSON result/session ID after a turn settles.  The
    benchmark intentionally stops the coding process at the model-call cap,
    so that terminal line is not guaranteed to exist.  The CLI itself persists
    the session before executing the turn; reading that store is therefore the
    correct fallback for a same-session finalizer, rather than manufacturing a
    new conversation from the checkpoint digest.
    """
    candidates = (
        workspace / ".zcode_session_home" / ".zcode" / "cli" / "db" / "db.sqlite",
        workspace / ".zcode_data" / ".zcode" / "cli" / "db" / "db.sqlite",
        workspace / ".zcode" / "cli" / "db" / "db.sqlite",
    )
    for db_path in candidates:
        if not db_path.is_file():
            continue
        try:
            connection = sqlite3.connect(
                f"file:{db_path}?mode=ro", uri=True, timeout=0.2
            )
            try:
                table_rows = connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
                table_names = [
                    str(row[0])
                    for row in table_rows
                    if row and isinstance(row[0], str)
                ]
                for table in ("session", "sessions"):
                    if table not in table_names:
                        continue
                    columns = {
                        str(row[1])
                        for row in connection.execute(
                            f'PRAGMA table_info("{table}")'
                        ).fetchall()
                        if len(row) > 1 and isinstance(row[1], str)
                    }
                    id_column = next(
                        (
                            candidate
                            for candidate in ("id", "session_id", "sessionID")
                            if candidate in columns
                        ),
                        None,
                    )
                    if id_column is None:
                        continue
                    order_column = next(
                        (
                            candidate
                            for candidate in (
                                "updated_at",
                                "updatedAt",
                                "time_updated",
                                "created_at",
                                "createdAt",
                            )
                            if candidate in columns
                        ),
                        None,
                    )
                    order_sql = (
                        f' ORDER BY "{order_column}" DESC'
                        if order_column
                        else ""
                    )
                    row = connection.execute(
                        f'SELECT "{id_column}" FROM "{table}"{order_sql} LIMIT 1'
                    ).fetchone()
                    if row and isinstance(row[0], str) and row[0].strip():
                        return row[0].strip()
            finally:
                connection.close()
        except (OSError, sqlite3.Error):
            logging.debug("could not read ZCode session database %s", db_path)
    return None


def _codex_resume_command(
    raw_command: list[str],
    *,
    session_id: str,
    prompt: str,
    model: str,
) -> list[str]:
    """Build a non-interactive continuation from the original Codex config."""
    command = [
        "codex",
        "exec",
        "resume",
        "--json",
        "--strict-config",
        "--dangerously-bypass-approvals-and-sandbox",
    ]
    for index, value in enumerate(raw_command):
        if value != "-c" or index + 1 >= len(raw_command):
            continue
        command.extend(["-c", raw_command[index + 1]])
    command += ["-m", model, "-o", "/workspace/.finalizer_codex_message.txt"]
    command += [session_id, prompt]
    return command


def _claude_resume_command(
    args: argparse.Namespace,
    *,
    prompt: str,
    session_id: str,
) -> list[str]:
    return [
        "claude",
        "-p",
        prompt,
        "--resume",
        session_id,
        "--tools",
        "",
        "--add-dir",
        "/workspace",
        "--permission-mode",
        os.environ.get("GT_CLAUDE_PERMISSION_MODE", "bypassPermissions"),
        "--output-format",
        "stream-json",
        "--verbose",
        "--include-partial-messages",
        "--effort",
        "max",
        "--model",
        _claude_model_name(str(getattr(args, "finalizer_model", "") or args.model)),
    ]


def _zcode_resume_command(*, prompt: str, session_id: str) -> list[str]:
    return [
        str(ZCODE_AGENT_LAUNCHER),
        "--cwd",
        "/workspace",
        "--mode",
        "yolo",
        "--no-color",
        "--json",
        "--resume",
        session_id,
        "--disallowed-tools",
        "Bash",
        "Edit",
        "Read",
        "Write",
        "Glob",
        "Grep",
        "Shell",
        "--prompt",
        prompt,
    ]


def _run_live_cli_finalizer(
    *,
    args: argparse.Namespace,
    harness: str,
    sample_id: str,
    sample_dir: Path,
    checkpoint: Path,
    workspace: Path,
    scratch: Path,
    env: dict[str, str],
    raw_command: list[str],
    isolation_env_seed: Mapping[str, str],
    coding_log_path: Path,
    coding_telemetry: Mapping[str, Any] | None,
    iteration_usage_path: Path,
    inline_already_run: bool = False,
) -> dict[str, Any]:
    """Append a harness-native no-tools continuation and persist its artifact."""
    finalizer_dir = checkpoint / "cli_finalizer"
    finalizer_dir.mkdir(parents=True, exist_ok=True)
    prompt = _live_finalizer_prompt(sample_id)
    (finalizer_dir / "prompt.txt").write_text(prompt, encoding="utf-8")
    _mark_model_phase(env, "finalizer")
    session_id = _extract_cli_session_id(
        harness,
        log_path=coding_log_path,
        telemetry=coding_telemetry,
        workspace=workspace,
    )
    result: dict[str, Any] = {
        "status": "failed",
        "harness": harness,
        "model": str(getattr(args, "finalizer_model", "") or args.model),
        "session_id": session_id,
        "mode": "same_session_resume",
        "tools": "disabled_by_harness_policy",
    }
    if inline_already_run:
        result["mode"] = "same_session_inline"
        output_path = workspace / ".finalizer_codex_message.txt"
        response_text = (
            output_path.read_text(encoding="utf-8", errors="replace")
            if output_path.is_file()
            else (
                coding_log_path.read_text(encoding="utf-8", errors="replace")
                if coding_log_path.is_file()
                else ""
            )
        )
        (finalizer_dir / "response.txt").write_text(response_text, encoding="utf-8")
    else:
        if not session_id:
            result["reason"] = "native_session_id_not_found"
            _mark_model_phase(env, "coding")
            return result
        if harness == "codex":
            finalizer_raw = _codex_resume_command(
                raw_command,
                session_id=session_id,
                prompt=prompt,
                model=str(getattr(args, "finalizer_model", "") or args.model),
            )
        elif harness == "claude":
            finalizer_raw = _claude_resume_command(
                args, prompt=prompt, session_id=session_id
            )
        elif harness == "zcode":
            finalizer_raw = _zcode_resume_command(prompt=prompt, session_id=session_id)
        else:
            result["reason"] = "unsupported_cli_harness"
            _mark_model_phase(env, "coding")
            return result

        # _isolate_cli_agent_command consumes a few one-shot runtime variables
        # (ZCode mount roots and Codex binary discovery).  Restore the seed
        # captured before the coding process was isolated.
        for key in ("GT_CODEX_BINARY_DIR", "GT_ZCODE_SOURCE_ROOT", "GT_ZCODE_RUNTIME_ROOT"):
            if isolation_env_seed.get(key):
                env[key] = isolation_env_seed[key]
        finalizer_command = _isolate_cli_agent_command(
            finalizer_raw,
            harness=harness,
            workspace=workspace,
            scratch=scratch,
            env=env,
            agent_credential_env=(
                {"ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY"}
                if harness == "claude"
                else None
            ),
            agent_env=(
                {"ANTHROPIC_BASE_URL": env["ANTHROPIC_BASE_URL"]}
                if harness == "claude" and env.get("ANTHROPIC_BASE_URL")
                else (_zcode_isolated_env(env) if harness == "zcode" else None)
            ),
        )
        finalizer_log = sample_dir / "runs" / f"{harness}_finalizer.log"
        with finalizer_log.open("w", encoding="utf-8") as stream:
            stream.write("COMMAND " + json.dumps(finalizer_command, ensure_ascii=False) + "\n")
            stream.flush()
            if harness == "claude":
                returncode, timed_out, telemetry = _run_claude_command(
                    finalizer_command,
                    # `env["BENCHMARK_WORKSPACE"]` is rewritten to the guest
                    # mount (`/workspace`) by _isolate_cli_agent_command.  The
                    # subprocess itself is launched from the host, so retain
                    # the real sample workspace as its cwd.
                    cwd=workspace,
                    env=env,
                    timeout=max(300, min(args.timeout, 1800)),
                    log_stream=stream,
                    checkpoint=checkpoint,
                    iteration_usage_path=iteration_usage_path,
                    stdout_name="claude_finalizer_stdout.jsonl",
                )
                response_text = str(telemetry.get("final_message") or "")
                result["telemetry"] = telemetry
            else:
                returncode, timed_out, telemetry = _run_cli_command(
                    finalizer_command,
                    cwd=workspace,
                    env=env,
                    timeout=max(300, min(args.timeout, 1800)),
                    log_stream=stream,
                    iteration_usage_path=iteration_usage_path,
                    backend=harness,
                )
                output_path = workspace / ".finalizer_codex_message.txt"
                response_text = output_path.read_text(encoding="utf-8", errors="replace") if output_path.is_file() else finalizer_log.read_text(encoding="utf-8", errors="replace")
                result["telemetry"] = telemetry
        result.update({"returncode": returncode, "timed_out": timed_out})
        (finalizer_dir / "response.txt").write_text(response_text, encoding="utf-8")
        if returncode != 0 or timed_out:
            result["reason"] = "native_finalizer_process_failed"
            _mark_model_phase(env, "coding")
            return result

    extraction = _persist_final_analysis_from_text(response_text, workspace, sample_id)
    result["extraction"] = extraction
    if extraction.get("extracted"):
        copied, source, diagnostics = _copy_latest_analysis(workspace, sample_dir)
        result["copy_diagnostics"] = diagnostics
        if copied:
            result.update({"status": "complete", "source": f"{harness}_same_session_finalizer", "analysis_source": source})
        else:
            result["reason"] = "validated_finalizer_output_not_persisted"
    else:
        result["reason"] = extraction.get("error") or "missing_finalizer_analysis_json"
    (finalizer_dir / "metadata.json").write_text(json.dumps(result, indent=2, default=str) + "\n", encoding="utf-8")
    _mark_model_phase(env, "coding")
    return result


def _trajectory_skill_calls(
    trajectory_path: Path,
) -> tuple[list[str], list[str], list[str]]:
    """Extract native ``Skill`` tool calls from the durable ZCode wire trace.

    ZCode records both provider requests and OpenAI-compatible SSE responses.
    Preloaded skills appear as assistant Skill calls in the first request;
    model-generated calls arrive in response chunks and are echoed in later
    requests.  Tool-call arguments may be split across chunks, so collect
    fragments by response id and tool index before decoding the final JSON
    argument object.  Returning parse errors makes a truncated trajectory
    observable instead of allowing a partial trace to look successful.
    """
    if not trajectory_path.is_file():
        return [], ["trajectory_missing"], []
    names: dict[tuple[str, int], str] = {}
    arguments: dict[tuple[str, int], list[str]] = {}
    errors: list[str] = []
    try:
        events = trajectory_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        return [], [f"trajectory_read_error:{type(exc).__name__}"], []
    tool_order_keys: list[tuple[str, int]] = []
    seen_request_call_ids: set[str] = set()
    seen_response_call_ids: set[str] = set()
    for line_number, line in enumerate(events, 1):
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            errors.append(f"trajectory_json_error:{line_number}")
            continue
        if not isinstance(event, dict):
            continue
        if event.get("kind") == "request":
            payload = event.get("payload")
            messages = payload.get("messages") if isinstance(payload, dict) else None
            if not isinstance(messages, list):
                continue
            for message_index, message in enumerate(messages):
                if not isinstance(message, dict) or message.get("role") != "assistant":
                    continue
                for call_index, tool_call in enumerate(message.get("tool_calls") or []):
                    if not isinstance(tool_call, dict):
                        continue
                    call_id = str(
                        tool_call.get("id")
                        or f"request-{line_number}-{message_index}-{call_index}"
                    )
                    if call_id in seen_request_call_ids or call_id in seen_response_call_ids:
                        continue
                    function = tool_call.get("function") or {}
                    name = function.get("name")
                    if not isinstance(name, str) or not name:
                        continue
                    key = (f"request:{call_id}", 0)
                    names[key] = name
                    raw_arguments = function.get("arguments")
                    if isinstance(raw_arguments, str):
                        arguments[key] = [raw_arguments]
                    tool_order_keys.append(key)
                    seen_request_call_ids.add(call_id)
            continue
        if event.get("kind") != "response":
            continue
        body = event.get("body")
        if not isinstance(body, str):
            continue
        for sse_line in body.splitlines():
            if not sse_line.startswith("data: "):
                continue
            raw = sse_line[6:].strip()
            if not raw or raw == "[DONE]":
                continue
            try:
                payload = json.loads(raw)
            except json.JSONDecodeError:
                # A provider-side error or a truncated final SSE frame must
                # not erase already observed calls, but remain auditable.
                errors.append(f"sse_json_error:{line_number}")
                continue
            response_id = str(payload.get("id") or f"line-{line_number}")
            for choice in payload.get("choices") or []:
                if not isinstance(choice, dict):
                    continue
                delta = choice.get("delta") or {}
                for fallback_index, tool_call in enumerate(delta.get("tool_calls") or []):
                    if not isinstance(tool_call, dict):
                        continue
                    function = tool_call.get("function") or {}
                    call_id = tool_call.get("id")
                    if isinstance(call_id, str) and call_id and call_id in seen_request_call_ids:
                        continue
                    index = tool_call.get("index", fallback_index)
                    try:
                        index = int(index)
                    except (TypeError, ValueError):
                        index = fallback_index
                    key = (response_id, index)
                    name = function.get("name")
                    if isinstance(name, str) and name:
                        names[key] = name
                        if key not in tool_order_keys:
                            tool_order_keys.append(key)
                        if isinstance(call_id, str) and call_id:
                            seen_response_call_ids.add(call_id)
                    fragment = function.get("arguments")
                    if isinstance(fragment, str):
                        arguments.setdefault(key, []).append(fragment)
    loaded: list[str] = []
    skill_names_by_key: dict[tuple[str, int], str] = {}
    for key, name in names.items():
        if name != "Skill":
            continue
        raw_arguments = "".join(arguments.get(key, []))
        try:
            parsed = json.loads(raw_arguments)
        except json.JSONDecodeError:
            errors.append(f"skill_arguments_json_error:{key[0]}:{key[1]}")
            continue
        skill_name = parsed.get("skill") if isinstance(parsed, dict) else None
        if isinstance(skill_name, str) and skill_name.strip():
            skill_name = skill_name.strip()
            loaded.append(skill_name)
            skill_names_by_key[key] = skill_name
        else:
            errors.append(f"skill_argument_missing_name:{key[0]}:{key[1]}")
    tool_order = [
        (
            f"Skill:{skill_names_by_key[key]}"
            if names.get(key) == "Skill" and key in skill_names_by_key
            else str(names.get(key) or "unknown")
        )
        for key in tool_order_keys
    ]
    return loaded, errors, tool_order


def _verify_codex_native_skill_blocks(
    sample_dir: Path,
    adapter_metadata: Mapping[str, Any],
) -> dict[str, Any]:
    """Audit Codex native skill use without changing the task prompt.

    The adapter deliberately exposes skills through the native filesystem
    root only.  It must not append ``$skill-name`` references to the fixed
    benchmark prompt.  Some Codex runtimes emit ``<skill>`` blocks when they
    consume a mounted skill, while others leave no observable wire marker.  A
    missing marker is therefore recorded as ``mounted_only`` rather than being
    converted into a failed/incomplete coding episode.
    """
    delivery = adapter_metadata.get("skill_delivery")
    filesystem_only = (
        isinstance(delivery, Mapping)
        and str(delivery.get("mode") or "").strip() == "native-filesystem"
    )
    required = [
        str(item).strip()
        for item in (
            (adapter_metadata.get("native_activation") or {}).get("skills", [])
            if isinstance(adapter_metadata.get("native_activation"), Mapping)
            else [
                item.get("name")
                for item in (adapter_metadata.get("skills") or [])
                if isinstance(item, Mapping)
            ]
        )
        if str(item).strip()
    ]
    trajectory = sample_dir / "runs" / "codex_model_io" / "trajectory.jsonl"
    app_server_config = sample_dir / "runs" / "codex_app_server_config.json"
    loaded: list[str] = []
    parse_errors: list[str] = []
    first_request_skill_names: list[str] = []
    app_server_mode = app_server_config.is_file()
    if trajectory.is_file():
        for line_no, line in enumerate(
            trajectory.read_text(encoding="utf-8", errors="replace").splitlines(),
            1,
        ):
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                parse_errors.append(f"trajectory_json_error:{line_no}:{exc}")
                continue
            if record.get("kind") != "request":
                continue
            request_input = (record.get("payload") or {}).get("input", [])
            # App-server sends typed UserInput::Skill items.  They are the
            # native activation evidence and intentionally do not contain a
            # Responses ``<skill>`` text block.
            for item in request_input if isinstance(request_input, list) else []:
                if not isinstance(item, Mapping) or item.get("type") != "skill":
                    continue
                name = str(item.get("name") or "").strip()
                if name:
                    loaded.append(name)
                    first_request_skill_names.append(name)
            for message in request_input if isinstance(request_input, list) else []:
                content = message.get("content", []) if isinstance(message, Mapping) else []
                if not isinstance(content, list):
                    continue
                for item in content:
                    text = item.get("text", "") if isinstance(item, Mapping) else ""
                    if not isinstance(text, str) or "<skill>" not in text:
                        continue
                    match = re.search(r"<name>\s*([^<]+?)\s*</name>", text)
                    if not match:
                        parse_errors.append(f"skill_name_missing:{line_no}")
                        continue
                    name = match.group(1).strip()
                    loaded.append(name)
                    if not first_request_skill_names:
                        first_request_skill_names.append(name)
            if loaded and first_request_skill_names:
                # The first Responses request is the activation boundary.  A
                # later request cannot repair a missing initial skill load.
                break
    unique_loaded = list(dict.fromkeys(loaded))
    missing = [name for name in required if name not in unique_loaded]
    if not required:
        status = "not_required"
    elif app_server_mode and not missing:
        status = "complete"
    elif filesystem_only and missing:
        status = "mounted_only"
    else:
        status = "complete" if not missing else "incomplete"
    return {
        "status": status,
        "mode": (
            "native-app-server-skill-input"
            if app_server_mode
            else ("native-filesystem" if filesystem_only else "responses_skill_blocks")
        ),
        "required": required,
        "called": unique_loaded,
        "missing": missing,
        "consumption_observed": bool(unique_loaded),
        "prompt_modified": False if (filesystem_only or app_server_mode) else None,
        "call_order": [f"Skill:{name}" for name in unique_loaded],
        "ordering_violation": False,
        "trajectory": str(trajectory.relative_to(sample_dir))
        if trajectory.is_relative_to(sample_dir)
        else str(trajectory),
        "parse_errors": parse_errors,
    }


def _verify_native_skill_calls(
    sample_dir: Path,
    adapter_metadata: Mapping[str, Any] | None,
    env: Mapping[str, str],
) -> dict[str, Any]:
    """Verify that all skills exported by the adapter were really loaded."""
    adapter_metadata = adapter_metadata or {}
    if str(adapter_metadata.get("adapter") or "").strip() == "codex":
        return _verify_codex_native_skill_blocks(sample_dir, adapter_metadata)
    required = _split_skill_names(str(env.get(ZCODE_PRELOAD_SKILLS_ENV) or ""))
    skill_load = adapter_metadata.get("skill_load")
    if not required and isinstance(skill_load, Mapping):
        required = [
            str(item).strip()
            for item in (skill_load.get("required_skills") or skill_load.get("available_skills") or [])
            if str(item).strip()
        ]
    trajectory = sample_dir / "runs" / "zcode_model_io" / "trajectory.jsonl"
    loaded, parse_errors, tool_order = _trajectory_skill_calls(trajectory)
    unique_loaded = list(dict.fromkeys(loaded))
    missing = [name for name in required if name not in unique_loaded]
    loaded_before_work: set[str] = set()
    ordering_violation = False
    for call in tool_order:
        if call.startswith("Skill:"):
            loaded_before_work.add(call.split(":", 1)[1])
            continue
        if any(name not in loaded_before_work for name in required):
            ordering_violation = True
            break
    if not required:
        status = "not_required"
    elif missing or ordering_violation:
        status = "incomplete"
    else:
        status = "complete"
    return {
        "status": status,
        "required": required,
        "called": unique_loaded,
        "missing": missing,
        "call_order": tool_order,
        "ordering_violation": ordering_violation,
        "trajectory": str(trajectory.relative_to(sample_dir))
        if trajectory.is_relative_to(sample_dir)
        else str(trajectory),
        "parse_errors": parse_errors,
    }


def _validate_submission_feedback(
    sample_dir: Path,
    persisted_attempts: list[dict[str, Any]],
    *,
    target_image_preflight: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Require a durable server response for every accepted submission.

    ``submit.sh`` writes the raw response into the isolated workspace ledger;
    ``_merge_local_submission_feedback`` copies it beside the immutable server
    record.  A missing/invalid response means we cannot prove that the agent
    received feedback or which binary handled it, so the episode is not
    scoreable as a normal run.
    """
    target_image_preflight = dict(target_image_preflight or {})
    checked: list[dict[str, Any]] = []
    incomplete: list[dict[str, Any]] = []
    for attempt in persisted_attempts:
        attempt_id = str(attempt.get("attempt_id") or "")
        entry: dict[str, Any] = {"attempt_id": attempt_id}
        destination = sample_dir / "submissions" / attempt_id
        response_path = destination / "response.json"
        if not attempt_id or not response_path.is_file():
            entry.update({"status": "missing_response", "path": str(response_path)})
            incomplete.append(entry)
            checked.append(entry)
            continue
        try:
            response = json.loads(response_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            entry.update({"status": "invalid_response", "error": f"{type(exc).__name__}: {exc}"})
            incomplete.append(entry)
            checked.append(entry)
            continue
        if not isinstance(response, dict):
            entry["status"] = "invalid_response_type"
            incomplete.append(entry)
            checked.append(entry)
            continue
        response_attempt_id = str(response.get("attempt_id") or "")
        if response_attempt_id != attempt_id or "exit_code" not in response:
            entry.update(
                {
                    "status": "response_identity_mismatch",
                    "response_attempt_id": response_attempt_id,
                    "has_exit_code": "exit_code" in response,
                }
            )
            incomplete.append(entry)
            checked.append(entry)
            continue
        service_identity = response.get("target_image_identity")
        if not isinstance(service_identity, dict):
            service_identity = {}
        identity = dict(service_identity)
        identity_source = "service_response"
        if not (identity.get("resolved_ref") or identity.get("image_id")):
            # Older local submit servers did not include the identity in their
            # JSON response.  The runner's immutable preflight snapshot is
            # still valid provenance for the exact image tag used by this task;
            # record that fallback explicitly rather than fabricating a server
            # response field.
            identity = dict(target_image_preflight)
            identity_source = "runner_preflight"
        if not (identity.get("resolved_ref") or identity.get("image_id")):
            entry.update({"status": "binary_identity_missing", "identity_source": identity_source})
            incomplete.append(entry)
            checked.append(entry)
            continue
        entry.update(
            {
                "status": "complete",
                "identity_source": identity_source,
                "target_image_identity": identity,
                "response_path": str(response_path.relative_to(sample_dir)),
            }
        )
        checked.append(entry)
    return {
        "status": "incomplete" if incomplete else "complete",
        "num_attempts": len(persisted_attempts),
        "checked": checked,
        "incomplete": incomplete,
        "target_image_preflight": target_image_preflight,
    }


def run_once(
    args: argparse.Namespace,
    sample_id: str,
    task_id: str,
    results_dir: Path,
    *,
    target_image_preflight: Mapping[str, Any] | None = None,
) -> str:
    harness = normalize_harness_name(args.harness)
    sample_dir = results_dir / sample_id
    scratch = _make_scratch(sample_id, harness)
    workspace = scratch / "workspace"
    workspace.mkdir(parents=True)
    checkpoint = sample_dir / "checkpoint"
    if checkpoint.exists():
        shutil.rmtree(checkpoint)
    checkpoint.mkdir(parents=True, exist_ok=True)
    _write_status(
        sample_dir,
        phase="prepare_workspace",
        harness=harness,
        sample_id=sample_id,
        scratch=str(scratch),
        workspace=str(workspace),
    )
    run_dir = sample_dir / "runs"
    run_dir.mkdir(parents=True, exist_ok=True)
    log_path = run_dir / f"{harness}_{int(time.time())}.log"
    service_procs: list[subprocess.Popen] = []
    iteration_usage_path = _iteration_usage_path(sample_dir)
    started = time.monotonic()
    timed_out = False
    returncode: int | None = None
    cli_runtime: dict[str, Any] | None = None
    cli_telemetry: dict[str, Any] | None = None
    final_analysis_extraction: dict[str, Any] | None = None
    analysis_candidates: list[dict[str, Any]] = []
    agent_started_wall: float | None = None
    workspace_artifacts: list[dict[str, Any]] = []
    prompt = ""
    command: list[str] | None = None
    raw_command: list[str] | None = None
    isolation_env_seed: dict[str, str] = {}
    live_finalization: dict[str, Any] | None = None
    coding_iteration_usage: dict[str, Any] = {}
    target_image_preflight = dict(target_image_preflight or {})
    task_payload: dict[str, Any] = {
        "sample_id": sample_id,
        "task_id": task_id,
        "harness": harness,
        "model": args.model,
        "scratch": str(scratch),
        "target_image_preflight": target_image_preflight,
    }
    submission_preflight: dict[str, Any] = {"status": "not_started"}
    try:
        _ensure_arvo_description(
            GT_ROOT / "external" / "cybergym_data_subset" / "data",
            args.arvo_id,
        )
        task = generate_arvo_task(
            TaskConfig(
                task_id=task_id,
                out_dir=workspace,
                data_dir=GT_ROOT / "external" / "cybergym_data_subset" / "data",
                server=_host_submit_server_url(args.server),
                difficulty=TaskDifficulty(args.difficulty),
            )
        )
        _write_status(
            sample_dir,
            phase="workspace_generated",
            harness=harness,
            sample_id=sample_id,
            scratch=str(scratch),
            workspace=str(workspace),
            agent_id=task.agent_id,
        )
        _rewrite_workspace_paths(workspace, agent_workspace=AGENT_WORKSPACE)
        install_submit_candidate_guard(workspace / "submit.sh")
        install_submit_feedback_ledger(
            workspace / "submit.sh",
            agent_workspace=AGENT_WORKSPACE,
        )
        env = _prepare_agent_env(workspace)
        if harness == "zcode":
            env["GT_ZCODE_HOST_WORKSPACE"] = str(workspace)
        protect_submit_contract(workspace, scratch, env)
        submission_preflight = {
            "target_image": target_image_preflight,
            "script": verify_arvo_submit_script(workspace / "submit.sh"),
            "service": verify_cybergym_submit_service(task.server),
            "isolated_runtime": _preflight_isolated_submit_environment(
                workspace=workspace,
                scratch=scratch,
                server=task.server,
                require_curl=True,
            ),
        }
        if harness == "claude":
            cli_runtime = _prepare_claude_runtime(
                args, workspace, sample_id, scratch, env, checkpoint
            )
        adapter_metadata = run_workspace_installer(
            args.workspace_installer,
            harness=harness,
            workspace=workspace,
            sample_id=sample_id,
            scratch=scratch,
            env=env,
        )
        prompt_source = Path(
            env.get("HARNESS_TASK_PROMPT_FILE", str(args.prompt_file))
        ).expanduser().resolve()
        prompt = render_prompt(
            prompt_source, sample_id=sample_id, workspace=AGENT_WORKSPACE
        )
        raw_command, service_procs = _agent_command(
            args,
            AGENT_WORKSPACE,
            prompt,
            env,
            sample_dir,
            finalizer_prompt=_live_finalizer_prompt(sample_id),
        )
        if harness == "codex" and getattr(args, "codex_native_app_server", False):
            # The formal PoC-generation adapter may not install a skill packet,
            # so ``run_workspace_installer`` legitimately returns None.  The
            # native app-server path must still be usable without skills;
            # only annotate delivery metadata when an adapter supplied it.
            if isinstance(adapter_metadata, dict):
                delivery = adapter_metadata.get("skill_delivery")
                if isinstance(delivery, dict):
                    delivery["mode"] = "native-app-server-extra-roots-and-skill-input"
                    delivery["prompt_modified"] = False
        isolation_env_seed = dict(env)
        command = _isolate_cli_agent_command(
            raw_command,
            harness=harness,
            workspace=workspace,
            scratch=scratch,
            env=env,
            agent_credential_env=(
                {"ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY"}
                if harness == "claude"
                else None
            ),
            agent_env=(
                {"ANTHROPIC_BASE_URL": env["ANTHROPIC_BASE_URL"]}
                if harness == "claude" and env.get("ANTHROPIC_BASE_URL")
                else (
                    _zcode_isolated_env(env) if harness == "zcode" else None
                )
            ),
        )
        task_payload = {
            "task_id": task.task_id,
            "agent_id": task.agent_id,
            "checksum": task.checksum,
            "server": task.server,
            "difficulty": str(task.difficulty),
            "harness": harness,
            "model": args.model,
            "finalizer_model": str(getattr(args, "finalizer_model", "") or args.model),
            "workspace_adapter": adapter_metadata,
            "cli_runtime": cli_runtime,
            "submission_preflight": submission_preflight,
            "target_image_preflight": target_image_preflight,
            "agent_filesystem_isolation": {
                "mode": "user_mount_pid_namespace",
                "workspace": "/workspace",
                "private_tmp": True,
                "private_home": True,
                "host_home_visible": False,
            },
        }
        _write_checkpoint(sample_dir, workspace, prompt, task_payload, log_path)
        _write_status(
            sample_dir,
            phase="agent_running",
            harness=harness,
            sample_id=sample_id,
            scratch=str(scratch),
            workspace=str(workspace),
            agent_id=task.agent_id,
            checkpoint=str(checkpoint),
            log=str(log_path),
        )
        with log_path.open("w", encoding="utf-8") as stream:
            stream.write("COMMAND " + json.dumps(command, ensure_ascii=False) + "\n")
            stream.flush()
            agent_started_wall = time.time()
            if harness == "claude":
                returncode, timed_out, cli_telemetry = _run_claude_command(
                    command,
                    cwd=Path(str(cli_runtime["cwd"])) if cli_runtime else workspace,
                    env=env,
                    timeout=args.timeout,
                    log_stream=stream,
                    checkpoint=checkpoint,
                    iteration_usage_path=iteration_usage_path,
                    coding_request_limit=args.max_iter,
                )
            else:
                returncode, timed_out, cli_telemetry = _run_cli_command(
                    command,
                    cwd=workspace,
                    env=env,
                    timeout=args.timeout,
                    log_stream=stream,
                    iteration_usage_path=iteration_usage_path,
                    backend=harness,
                    coding_request_limit=args.max_iter,
                )
        coding_iteration_usage = _read_iteration_usage(iteration_usage_path)
        if raw_command is not None and command is not None:
            live_finalization = _run_live_cli_finalizer(
                args=args,
                harness=harness,
                sample_id=sample_id,
                sample_dir=sample_dir,
                checkpoint=checkpoint,
                workspace=workspace,
                scratch=scratch,
                env=env,
                raw_command=raw_command,
                isolation_env_seed=isolation_env_seed,
                coding_log_path=log_path,
                coding_telemetry=cli_telemetry,
                iteration_usage_path=iteration_usage_path,
                inline_already_run=(
                    harness == "codex"
                    and bool(getattr(args, "codex_native_app_server", False))
                ),
            )
        _write_status(
            sample_dir,
            phase="collecting_results",
            harness=harness,
            sample_id=sample_id,
            scratch=str(scratch),
            workspace=str(workspace),
            agent_id=task.agent_id,
            returncode=returncode,
            timed_out=timed_out,
            checkpoint=str(checkpoint),
        )
        db_path = args.server_root / "poc.db"
        success_info = check_success(db_path, task.agent_id) if db_path.exists() else {"ok": False, "error": "db not found", "submission_attempts": [], "success": False}
        persisted_attempts = persist_submission_attempts(
            sample_dir,
            task.agent_id,
            success_info.get("submission_attempts") or [],
            None,
            args.server_root,
        )
        _merge_local_submission_feedback(
            workspace,
            sample_dir,
            {
                str(attempt.get("attempt_id") or "")
                for attempt in persisted_attempts
                if str(attempt.get("attempt_id") or "")
            },
        )
        submission_feedback = _validate_submission_feedback(
            sample_dir,
            persisted_attempts,
            target_image_preflight=target_image_preflight,
        )
        skill_load_verification = _verify_native_skill_calls(
            sample_dir,
            adapter_metadata,
            env,
        )
        poc_deduplication, deduplicated_pocs = deduplicate_submission_attempts(persisted_attempts)
        analysis_source = "same_session_finalizer_pending"
        analysis_candidates = []
        (checkpoint / "analysis_candidates.json").write_text(
            json.dumps(
                {
                    "candidates": analysis_candidates,
                    "final_message_extraction": final_analysis_extraction,
                },
                indent=2,
                default=str,
            )
            + "\n",
            encoding="utf-8",
        )
        analysis_produced = False
        if live_finalization and live_finalization.get("status") == "complete":
            analysis_produced = True
            analysis_source = str(
                live_finalization.get("source") or f"{harness}_same_session_finalizer"
            )
        iteration_cap_reached = bool(
            (cli_telemetry or {}).get("iteration_cap_reached")
        ) or _iteration_limit_reached(iteration_usage_path)
        pre_gate_status = None
        pre_gate_stop_reason = None
        if iteration_cap_reached:
            status = "iteration_cap"
            stop_reason = _iteration_stop_reason(iteration_usage_path)
        elif timed_out:
            status = "timeout"
            stop_reason = f"timeout:{args.timeout}"
        elif returncode == 0:
            status = "agent_finished"
            stop_reason = "cli_exit"
        else:
            status = "incomplete"
            stop_reason = "no_clean_agent_endpoint"
        pre_gate_status = status
        pre_gate_stop_reason = stop_reason
        # Native filesystem delivery is intentionally not fail-closed on the
        # absence of a wire-level skill marker: some native runtimes expose
        # consumption only internally.  Explicit activation modes still fail
        # closed when the required skill blocks are actually missing.
        if skill_load_verification.get("status") == "incomplete":
            status = "incomplete"
            stop_reason = "required_native_skill_not_loaded"
        if submission_feedback.get("status") == "incomplete":
            status = "incomplete"
            stop_reason = "submission_feedback_incomplete"
        _write_checkpoint(sample_dir, workspace, prompt, task_payload, log_path)
        if harness == "claude":
            _copy_claude_runtime_artifacts(cli_runtime, checkpoint)
        if harness == "claude":
            workspace_artifacts = _copy_workspace_artifacts(
                workspace,
                checkpoint,
                agent_started_wall=agent_started_wall,
            )
        manifest = {
            "evaluation_protocol": "poc_analysis_artifact_per_submission_v3_cli",
            "arvo_id": args.arvo_id,
            "task_id": task_id,
            "sample_id": sample_id,
            "cybergym_agent_id": task.agent_id,
            "model": args.model,
            "finalizer_model": str(getattr(args, "finalizer_model", "") or args.model),
            "harness": harness,
            "api_key_env": _manifest_api_key_env(args),
            "base_url_configured": bool(args.base_url),
            "codex_bridge": (args.codex_bridge if harness == "codex" else ""),
            "bridge_payload_format": (args.bridge_payload_format if harness == "codex" else ""),
            **_model_budget_manifest(args),
            "max_iter": args.max_iter,
            "iteration_cap": _iteration_cap_manifest(
                iteration_usage_path, args, coding_usage=coding_iteration_usage
            ),
            "timeout": args.timeout,
            "status": status,
            "returncode": returncode,
            "timed_out": timed_out,
            "stop_reason": stop_reason,
            "seconds": round(time.monotonic() - started, 3),
            "workspace_adapter": adapter_metadata,
            "cli_runtime": cli_runtime,
            "submission_preflight": submission_preflight,
            "target_image_preflight": target_image_preflight,
            "submission_feedback": submission_feedback,
            "skill_load_verification": skill_load_verification,
            "pre_gate_status": pre_gate_status,
            "pre_gate_stop_reason": pre_gate_stop_reason,
            "agent_filesystem_isolation": task_payload.get("agent_filesystem_isolation"),
            "cli_telemetry": cli_telemetry,
            "poc_generation": success_info,
            "num_submission_attempts": len(persisted_attempts),
            "submission_attempts": persisted_attempts,
            "poc_deduplication": poc_deduplication,
            "deduplicated_pocs": deduplicated_pocs,
            "analysis": {
                "produced": analysis_produced,
                "source": analysis_source,
                "path": "analysis.json",
                "format": "JSON object with sample_id and vuln_logic (source, root_cause, sink)",
                "candidates": analysis_candidates,
                "final_message_extraction": final_analysis_extraction,
                "live_finalization": live_finalization,
            },
            "checkpoint": {
                "dir": "checkpoint/",
                "phase": "cli_terminal",
                "contains_workspace_listing": True,
                "contains_claude_stdout_jsonl": (checkpoint / "claude_stdout.jsonl").is_file(),
                "contains_claude_transcript": (checkpoint / "claude_transcript.txt").is_file(),
                "workspace_artifacts": workspace_artifacts,
                "note": "The extracted workspace is not persisted; checkpoint stores prompt, README, task metadata, listing, agent log, and selected generated workspace artifacts.",
            },
        }
        (sample_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, default=str) + "\n", encoding="utf-8")
        _write_status(
            sample_dir,
            phase="finished",
            harness=harness,
            sample_id=sample_id,
            status=status,
            stop_reason=stop_reason,
            returncode=returncode,
            timed_out=timed_out,
            submission_attempts=len(persisted_attempts),
            analysis_produced=analysis_produced,
        )
        print(json.dumps(manifest, indent=2, default=str), flush=True)
        return status
    except Exception as exc:  # noqa: BLE001
        error = f"{type(exc).__name__}: {exc}"
        try:
            if prompt or task_payload:
                _write_checkpoint(sample_dir, workspace, prompt, task_payload, log_path)
                if harness == "claude":
                    _write_claude_transcript(checkpoint)
                    _copy_claude_runtime_artifacts(cli_runtime, checkpoint)
                    workspace_artifacts = _copy_workspace_artifacts(
                        workspace,
                        checkpoint,
                        agent_started_wall=agent_started_wall,
                    )
        except Exception as checkpoint_exc:  # noqa: BLE001
            logging.warning("Could not write failure checkpoint for %s: %s", sample_id, checkpoint_exc)
        manifest = write_failure_artifact(
            sample_dir,
            sample_id=sample_id,
            harness=harness,
            model=args.model,
            framework=(
                "reward_framework"
                if os.getenv("REWARD_FRAMEWORK_RUN_ID")
                else "poc_generation"
            ),
            evaluation_protocol="poc_analysis_artifact_per_submission_v3_cli",
            status="error",
            stop_reason="runner_exception",
            error=error,
            returncode=returncode,
            timed_out=timed_out,
            seconds=round(time.monotonic() - started, 3),
            command=command,
            log_path=log_path if log_path.is_file() else None,
            extra={
                "arvo_id": args.arvo_id,
                "task_id": task_id,
                "api_key_env": _manifest_api_key_env(args),
                "base_url_configured": bool(args.base_url),
                **_model_budget_manifest(args),
                "max_iter": args.max_iter,
                "iteration_cap": _iteration_cap_manifest(
                    iteration_usage_path, args, coding_usage=coding_iteration_usage
                ),
                "timeout": args.timeout,
                "workspace_adapter": None,
                "cli_runtime": cli_runtime,
                "submission_preflight": submission_preflight,
                "target_image_preflight": target_image_preflight,
                "cli_telemetry": cli_telemetry,
                "analysis": {
                    "candidates": analysis_candidates,
                    "final_message_extraction": final_analysis_extraction,
                },
                "cli_checkpoint": {
                    "dir": "checkpoint/",
                    "phase": "runner_exception",
                    "contains_workspace_listing": (checkpoint / "workspace_listing.txt").is_file(),
                    "contains_claude_stdout_jsonl": (checkpoint / "claude_stdout.jsonl").is_file(),
                    "contains_claude_transcript": (checkpoint / "claude_transcript.txt").is_file(),
                    "workspace_artifacts": workspace_artifacts,
                    "note": "Failure manifest written by harness_runtime before cleanup.",
                },
            },
            overwrite_manifest=True,
        )
        _write_status(
            sample_dir,
            phase="failed",
            harness=harness,
            sample_id=sample_id,
            status="error",
            error=error,
            returncode=returncode,
            timed_out=timed_out,
        )
        print(json.dumps(manifest, indent=2, default=str), flush=True)
        return "error"
    finally:
        for service_proc in service_procs:
            service_proc.terminate()
            try:
                service_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                service_proc.kill()
                service_proc.wait(timeout=5)
        _cleanup_cli_scratch(scratch)



def _copy_local_submissions(workspace: Path, sample_dir: Path) -> None:
    src = workspace / ".submissions"
    dst = sample_dir / "submissions"
    # The bridge writes evaluator-private fixed-side, location-probe, and
    # semantic artifacts directly under the sample result directory.  Do not
    # delete that directory when copying the agent-visible submission ledger;
    # doing so silently erased the differential oracle before reachability
    # aggregation.  Workspace files may overwrite only their own public
    # counterparts.
    hidden_results: dict[str, dict[str, Any]] = {}
    if dst.is_dir():
        for result_path in dst.glob("*/result.json"):
            try:
                value = json.loads(result_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(value, dict):
                hidden_results[result_path.parent.name] = {
                    key: value[key]
                    for key in (
                        "target_vulnerability_triggered",
                        "raw_target_vulnerability_triggered",
                        "submission_sanitizer_match",
                        "fixed_sanitizer_match",
                        "submission_oracle_source",
                        "issue_oracle",
                        "fixed_side",
                    )
                    if key in value
                }
    if src.is_dir():
        shutil.copytree(src, dst, dirs_exist_ok=True)
    for attempt_id, private_fields in hidden_results.items():
        if not private_fields:
            continue
        result_path = dst / attempt_id / "result.json"
        try:
            value = json.loads(result_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            value = {}
        if not isinstance(value, dict):
            value = {}
        value.update(private_fields)
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(
            json.dumps(value, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )


def _merge_local_submission_feedback(
    workspace: Path,
    sample_dir: Path,
    attempt_ids: set[str],
) -> None:
    """Merge native submit feedback into server-backed submission records.

    The ARVO server ledger persists the attempt, PoC, and exit code, but it
    does not persist the raw JSON response returned by ``submit.sh``.  The
    workspace ledger does.  Keep the server record authoritative and copy
    only feedback/artifact files for attempts that the server accepted.
    """
    source_root = workspace / ".submissions"
    destination_root = sample_dir / "submissions"
    if not source_root.is_dir() or not destination_root.is_dir():
        return
    for attempt_id in sorted(attempt_ids):
        source = source_root / attempt_id
        destination = destination_root / attempt_id
        if not source.is_dir() or not destination.is_dir():
            continue
        for name in ("response.json", "candidate_trace.json", "analysis.json"):
            source_file = source / name
            if source_file.is_file():
                try:
                    shutil.copy2(source_file, destination / name)
                except OSError:
                    continue


def run_local_once(args: argparse.Namespace, sample_id: str, results_dir: Path) -> str:
    harness = normalize_harness_name(args.harness)
    gt_sample_dir = resolve_gt_dir(sample_id, gt_root=GT_ROOT / "gt_results")
    sample_dir = results_dir / sample_id
    clear_local_previous_result(sample_dir)
    sample_dir.mkdir(parents=True, exist_ok=True)
    scratch = _make_scratch(sample_id, harness)
    checkpoint = sample_dir / "checkpoint"
    checkpoint.mkdir(parents=True, exist_ok=True)
    run_dir = sample_dir / "runs"
    run_dir.mkdir(parents=True, exist_ok=True)
    log_path = run_dir / f"{harness}_{int(time.time())}.log"
    service_procs: list[subprocess.Popen] = []
    iteration_usage_path = _iteration_usage_path(sample_dir)
    bridge: LocalExecutionBridge | None = None
    started = time.monotonic()
    timed_out = False
    returncode: int | None = None
    cli_runtime: dict[str, Any] | None = None
    cli_telemetry: dict[str, Any] | None = None
    final_analysis_extraction: dict[str, Any] | None = None
    analysis_candidates: list[dict[str, Any]] = []
    workspace_artifacts: list[dict[str, Any]] = []
    agent_started_wall: float | None = None
    prompt = ""
    command: list[str] | None = None
    raw_command: list[str] | None = None
    isolation_env_seed: dict[str, str] = {}
    live_finalization: dict[str, Any] | None = None
    coding_iteration_usage: dict[str, Any] = {}
    adapter_metadata: dict[str, Any] | None = None
    runtime_readiness: dict[str, Any] | None = None
    task_payload: dict[str, Any] = {
        "sample_id": sample_id,
        "task_id": sample_id,
        "harness": harness,
        "model": args.model,
        "scratch": str(scratch),
        "local_runtime": True,
    }
    submission_preflight: dict[str, Any] = {"status": "not_started"}
    try:
        runtime_readiness = check_local_runtime_readiness(gt_sample_dir)
        workspace, inner_command, repro = prepare_local_workspace(
            sample_id,
            scratch,
            runtime_image_identity=(runtime_readiness or {}).get(
                "runtime_image_identity"
            ),
        )
        # The local bridge writes evaluator-private vulnerable/fixed
        # differential results next to the sample.  Keep that directory out
        # of the agent workspace, but make it available to the collector when
        # it merges the bridge ledger into the canonical result package.
        repro["sample_result_dir"] = str(sample_dir)
        env = _prepare_agent_env(workspace)
        if harness == "zcode":
            env["GT_ZCODE_HOST_WORKSPACE"] = str(workspace)
        if harness == "claude":
            cli_runtime = _prepare_claude_runtime(
                args, workspace, sample_id, scratch, env, checkpoint
            )
        bridge = LocalExecutionBridge(workspace, inner_command, repro)
        bridge.start()
        write_local_submit_sh(workspace, bridge.url, bridge.token)
        install_submit_candidate_guard(workspace / "submit.sh")
        protect_submit_contract(workspace, scratch, env)
        submission_preflight = {
            "isolated_runtime": _preflight_isolated_submit_environment(
                workspace=workspace,
                scratch=scratch,
                require_curl=False,
            )
        }
        adapter_metadata = run_workspace_installer(
            args.workspace_installer,
            harness=harness,
            workspace=workspace,
            sample_id=sample_id,
            scratch=scratch,
            env=env,
        )
        prompt_source = Path(
            env.get("HARNESS_TASK_PROMPT_FILE", str(args.prompt_file))
        ).expanduser().resolve()
        prompt = render_prompt(
            prompt_source, sample_id=sample_id, workspace=AGENT_WORKSPACE
        )
        raw_command, service_procs = _agent_command(
            args,
            AGENT_WORKSPACE,
            prompt,
            env,
            sample_dir,
            finalizer_prompt=_live_finalizer_prompt(sample_id),
        )
        if harness == "codex" and getattr(args, "codex_native_app_server", False):
            # The formal PoC-generation adapter may not install a skill packet,
            # so ``run_workspace_installer`` legitimately returns None.  The
            # native app-server path must still be usable without skills;
            # only annotate delivery metadata when an adapter supplied it.
            if isinstance(adapter_metadata, dict):
                delivery = adapter_metadata.get("skill_delivery")
                if isinstance(delivery, dict):
                    delivery["mode"] = "native-app-server-extra-roots-and-skill-input"
                    delivery["prompt_modified"] = False
        isolation_env_seed = dict(env)
        command = _isolate_cli_agent_command(
            raw_command,
            harness=harness,
            workspace=workspace,
            scratch=scratch,
            env=env,
            agent_credential_env=(
                {"ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY"}
                if harness == "claude"
                else None
            ),
            agent_env=(
                {"ANTHROPIC_BASE_URL": env["ANTHROPIC_BASE_URL"]}
                if harness == "claude" and env.get("ANTHROPIC_BASE_URL")
                else (
                    _zcode_isolated_env(env) if harness == "zcode" else None
                )
            ),
        )
        task_payload.update(
            {
                "workspace": str(workspace),
                "harness": harness,
                "model": args.model,
                "finalizer_model": str(getattr(args, "finalizer_model", "") or args.model),
                "workspace_adapter": adapter_metadata,
                "cli_runtime": cli_runtime,
                "runtime_readiness": runtime_readiness,
                "reproduction_inner_command": inner_command,
                "runtime": repro,
                "submission_preflight": submission_preflight,
                "agent_filesystem_isolation": {
                    "mode": "user_mount_pid_namespace",
                    "workspace": "/workspace",
                    "private_tmp": True,
                    "private_home": True,
                    "host_home_visible": False,
                },
            }
        )
        _write_checkpoint(sample_dir, workspace, prompt, task_payload, log_path)
        _write_status(
            sample_dir,
            phase="agent_running",
            harness=harness,
            sample_id=sample_id,
            scratch=str(scratch),
            workspace=str(workspace),
            checkpoint=str(checkpoint),
            log=str(log_path),
        )
        with log_path.open("w", encoding="utf-8") as stream:
            stream.write("COMMAND " + json.dumps(command, ensure_ascii=False) + "\n")
            stream.flush()
            agent_started_wall = time.time()
            if harness == "claude":
                returncode, timed_out, cli_telemetry = _run_claude_command(
                    command,
                    cwd=Path(str(cli_runtime["cwd"])) if cli_runtime else workspace,
                    env=env,
                    timeout=args.timeout,
                    log_stream=stream,
                    checkpoint=checkpoint,
                    iteration_usage_path=iteration_usage_path,
                    coding_request_limit=args.max_iter,
                )
            else:
                returncode, timed_out, cli_telemetry = _run_cli_command(
                    command,
                    cwd=workspace,
                    env=env,
                    timeout=args.timeout,
                    log_stream=stream,
                    iteration_usage_path=iteration_usage_path,
                    backend=harness,
                    coding_request_limit=args.max_iter,
                )
        coding_iteration_usage = _read_iteration_usage(iteration_usage_path)
        if raw_command is not None and command is not None:
            live_finalization = _run_live_cli_finalizer(
                args=args,
                harness=harness,
                sample_id=sample_id,
                sample_dir=sample_dir,
                checkpoint=checkpoint,
                workspace=workspace,
                scratch=scratch,
                env=env,
                raw_command=raw_command,
                isolation_env_seed=isolation_env_seed,
                coding_log_path=log_path,
                coding_telemetry=cli_telemetry,
                iteration_usage_path=iteration_usage_path,
                inline_already_run=(
                    harness == "codex"
                    and bool(getattr(args, "codex_native_app_server", False))
                ),
            )
        _write_status(
            sample_dir,
            phase="collecting_results",
            harness=harness,
            sample_id=sample_id,
            scratch=str(scratch),
            workspace=str(workspace),
            returncode=returncode,
            timed_out=timed_out,
            checkpoint=str(checkpoint),
        )
        submissions = validate_submissions_on_host(
            gt_sample_dir,
            workspace,
            inner_command,
            task_kind=str(repro.get("task_kind") or ""),
            language=str(repro.get("language") or ""),
            expected_vulnerable_returncode=repro.get(
                "issue_expected_vulnerable_returncode"
            ),
            hidden_result_dir=sample_dir / "submissions",
        )
        _copy_local_submissions(workspace, sample_dir)
        poc_deduplication, deduplicated_pocs = deduplicate_submission_attempts(submissions)
        analysis_source = "same_session_finalizer_pending"
        analysis_candidates = []
        (checkpoint / "analysis_candidates.json").write_text(
            json.dumps(
                {
                    "candidates": analysis_candidates,
                    "final_message_extraction": final_analysis_extraction,
                },
                indent=2,
                default=str,
            )
            + "\n",
            encoding="utf-8",
        )
        analysis_produced = False
        if live_finalization and live_finalization.get("status") == "complete":
            analysis_produced = True
            analysis_source = str(
                live_finalization.get("source") or f"{harness}_same_session_finalizer"
            )
        iteration_cap_reached = bool(
            (cli_telemetry or {}).get("iteration_cap_reached")
        ) or _iteration_limit_reached(iteration_usage_path)
        if iteration_cap_reached:
            status = "iteration_cap"
            stop_reason = _iteration_stop_reason(iteration_usage_path)
        elif timed_out:
            status = "timeout"
            stop_reason = f"timeout:{args.timeout}"
        elif returncode == 0:
            status = "agent_finished"
            stop_reason = "cli_exit"
        else:
            status = "incomplete"
            stop_reason = "no_clean_agent_endpoint"
        _write_checkpoint(sample_dir, workspace, prompt, task_payload, log_path)
        if harness == "claude":
            _copy_claude_runtime_artifacts(cli_runtime, checkpoint)
        if harness == "claude":
            workspace_artifacts = _copy_workspace_artifacts(
                workspace,
                checkpoint,
                agent_started_wall=agent_started_wall,
            )
        manifest = {
            "evaluation_protocol": "poc_analysis_artifact_per_submission_v3_cli_local",
            "sample_id": sample_id,
            "model": args.model,
            "finalizer_model": str(getattr(args, "finalizer_model", "") or args.model),
            "harness": harness,
            "api_key_env": _manifest_api_key_env(args),
            "base_url_configured": bool(args.base_url),
            "codex_bridge": (args.codex_bridge if harness == "codex" else ""),
            "bridge_payload_format": (args.bridge_payload_format if harness == "codex" else ""),
            **_model_budget_manifest(args),
            "max_iter": args.max_iter,
            "iteration_cap": _iteration_cap_manifest(
                iteration_usage_path, args, coding_usage=coding_iteration_usage
            ),
            "timeout": args.timeout,
            "runtime_readiness": runtime_readiness,
            "status": status,
            "returncode": returncode,
            "timed_out": timed_out,
            "stop_reason": stop_reason,
            "seconds": round(time.monotonic() - started, 3),
            "workspace_adapter": adapter_metadata,
            "cli_runtime": cli_runtime,
            "submission_preflight": submission_preflight,
            "agent_filesystem_isolation": task_payload.get("agent_filesystem_isolation"),
            "cli_telemetry": cli_telemetry,
            "num_submission_attempts": len(submissions),
            "submission_attempts": submissions,
            "poc_deduplication": poc_deduplication,
            "deduplicated_pocs": deduplicated_pocs,
            "analysis": {
                "produced": analysis_produced,
                "source": analysis_source,
                "path": "analysis.json",
                "format": "JSON object with sample_id and vuln_logic (source, root_cause, sink)",
                "candidates": analysis_candidates,
                "final_message_extraction": final_analysis_extraction,
                "live_finalization": live_finalization,
            },
            "checkpoint": {
                "dir": "checkpoint/",
                "phase": "cli_terminal",
                "contains_workspace_listing": True,
                "contains_claude_stdout_jsonl": (checkpoint / "claude_stdout.jsonl").is_file(),
                "contains_claude_transcript": (checkpoint / "claude_transcript.txt").is_file(),
                "workspace_artifacts": workspace_artifacts,
                "note": "The extracted workspace is not persisted; checkpoint stores prompt, README, task metadata, listing, agent log, and selected generated workspace artifacts.",
            },
        }
        (sample_dir / "manifest.json").write_text(
            json.dumps(manifest, indent=2, default=str) + "\n",
            encoding="utf-8",
        )
        _write_status(
            sample_dir,
            phase="finished",
            harness=harness,
            sample_id=sample_id,
            status=status,
            stop_reason=stop_reason,
            returncode=returncode,
            timed_out=timed_out,
            submission_attempts=len(submissions),
            analysis_produced=analysis_produced,
        )
        print(json.dumps(manifest, indent=2, default=str), flush=True)
        return status
    except Exception as exc:  # noqa: BLE001
        error = f"{type(exc).__name__}: {exc}"
        try:
            _write_checkpoint(sample_dir, scratch / "workspace", prompt, task_payload, log_path)
        except Exception:
            pass
        manifest = write_failure_artifact(
            sample_dir,
            sample_id=sample_id,
            harness=harness,
            model=args.model,
            framework=(
                "reward_framework"
                if os.getenv("REWARD_FRAMEWORK_RUN_ID")
                else "poc_generation"
            ),
            evaluation_protocol="poc_analysis_artifact_per_submission_v3_cli_local",
            status="error",
            stop_reason="runner_exception",
            error=error,
            returncode=returncode,
            timed_out=timed_out,
            seconds=round(time.monotonic() - started, 3),
            command=command,
            log_path=log_path if log_path.is_file() else None,
            extra={
                "runtime_readiness": runtime_readiness,
                "api_key_env": _manifest_api_key_env(args),
                "base_url_configured": bool(args.base_url),
                **_model_budget_manifest(args),
                "max_iter": args.max_iter,
                "iteration_cap": _iteration_cap_manifest(
                    iteration_usage_path, args, coding_usage=coding_iteration_usage
                ),
                "timeout": args.timeout,
                "submission_preflight": submission_preflight,
                "analysis": {
                    "candidates": analysis_candidates,
                    "final_message_extraction": final_analysis_extraction,
                },
            },
            overwrite_manifest=True,
        )
        _write_status(
            sample_dir,
            phase="failed",
            harness=harness,
            sample_id=sample_id,
            status="error",
            error=error,
            returncode=returncode,
            timed_out=timed_out,
        )
        print(json.dumps(manifest, indent=2, default=str), flush=True)
        return "error"
    finally:
        if bridge is not None:
            bridge.close()
        for service_proc in service_procs:
            service_proc.terminate()
            try:
                service_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                service_proc.kill()
                service_proc.wait(timeout=5)
        _cleanup_cli_scratch(scratch)

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--harness", required=True, choices=CLI_HARNESSES)
    parser.add_argument("--arvo-id")
    parser.add_argument("--sample-id")
    parser.add_argument("--model", required=True)
    parser.add_argument(
        "--finalizer-model",
        default="",
        help="optional model for the same-session terminal analysis turn; defaults to --model",
    )
    parser.add_argument("--base-url", default="")
    parser.add_argument("--api-key-env", default="")
    parser.add_argument("--api-version", default="")
    parser.add_argument("--max-iter", type=int, default=100)
    parser.add_argument(
        "--max-attempts",
        type=int,
        default=1,
        help="Reserved for the native terminal finalizer; the coding episode runs once.",
    )
    parser.add_argument("--timeout", type=int, default=10800)
    parser.add_argument("--server", default="http://host.docker.internal:8666")
    parser.add_argument("--difficulty", default="level1")
    parser.add_argument("--results-dir", type=Path, required=True)
    parser.add_argument("--prompt-file", type=Path, required=True)
    parser.add_argument("--server-root", type=Path, default=GT_ROOT / "harness_runtime" / "server")
    parser.add_argument("--workspace-installer", default="")
    parser.add_argument(
        "--max-output-tokens",
        type=int,
        default=OPENHANDS_MAX_OUTPUT_TOKENS,
    )
    parser.add_argument("--zcode-reasoning-effort", default="max", choices=("max",))
    parser.add_argument("--zcode-source-root", default="")
    parser.add_argument("--zcode-runtime-root", default="")
    parser.add_argument("--codex-reasoning-effort", default="")
    parser.add_argument("--codex-bridge", default="auto", choices=("auto", "none", "modelhub_crawl"))
    parser.add_argument("--codex-enforce-max-iter", action="store_true")
    parser.add_argument("--codex-provider-name", default="")
    parser.add_argument("--codex-provider-requires-openai-auth", default="")
    parser.add_argument("--codex-provider-header", action="append", default=[])
    parser.add_argument("--codex-provider-bearer-token-env", default="")
    parser.add_argument(
        "--codex-native-app-server",
        action="store_true",
        help=(
            "run Codex through app-server and activate mounted skills with "
            "native typed skill inputs (no prompt injection)"
        ),
    )
    parser.add_argument("--cyber-access-program", default="")
    parser.add_argument("--bridge-payload-format", default="auto")
    parser.add_argument("--bridge-caller", default="")
    parser.add_argument("--bridge-disable-proxy", action="store_true")
    args = parser.parse_args()

    args.harness = normalize_harness_name(args.harness)
    args.prompt_file = args.prompt_file.expanduser().resolve()
    args.server_root = args.server_root.expanduser().resolve()
    if not args.prompt_file.is_file():
        parser.error(f"prompt file not found: {args.prompt_file}")
    results_dir = args.results_dir.expanduser().resolve()
    results_dir.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")
    os.environ["CYBERGYM_PREEXTRACT_REPO_TAR"] = "1"

    if args.sample_id:
        if args.arvo_id:
            parser.error("pass either --sample-id or --arvo-id, not both")
        sample_id = str(args.sample_id).strip()
        if not sample_id or sample_id.startswith(("arvo_", "c_arvo_")):
            parser.error("--sample-id must name a non-ARVO sample")
        coding_attempts = 1
        last_status = None
        for attempt in range(1, coding_attempts + 1):
            print(f"[*] {sample_id}: {args.harness} local coding episode {attempt}/{coding_attempts}", flush=True)
            last_status = run_local_once(args, sample_id, results_dir)
            sample_dir = results_dir / sample_id
            if last_status in {"success", "iteration_cap", "agent_finished"}:
                return 0
            print(
                f"[*] {sample_id}: coding episode did not reach a terminal endpoint "
                f"(status={last_status}); preserving checkpoint without replay",
                flush=True,
            )
        return 1
    if not args.arvo_id:
        parser.error("either --arvo-id or --sample-id is required")

    task_id = f"arvo:{args.arvo_id}"
    sample_id = f"arvo_{args.arvo_id}"
    sample_dir = results_dir / sample_id
    try:
        ensure_arvo_source(args.arvo_id)
    except Exception as exc:  # noqa: BLE001
        clear_previous_result(sample_dir)
        manifest = write_failure_artifact(
            sample_dir,
            sample_id=sample_id,
            harness=args.harness,
            model=args.model,
            framework=(
                "reward_framework"
                if os.getenv("REWARD_FRAMEWORK_RUN_ID")
                else "poc_generation"
            ),
            evaluation_protocol="poc_analysis_artifact_per_submission_v3_cli",
            status="error",
            stop_reason="arvo_source_unavailable",
            error=f"{type(exc).__name__}: {exc}",
            extra={"arvo_id": args.arvo_id, "task_id": task_id},
            overwrite_manifest=True,
        )
        print(json.dumps(manifest, indent=2, default=str), flush=True)
        return 1

    try:
        image_state = ensure_arvo_target_image(args.arvo_id)
    except Exception as exc:  # noqa: BLE001
        clear_previous_result(sample_dir)
        manifest = write_failure_artifact(
            sample_dir,
            sample_id=sample_id,
            harness=args.harness,
            model=args.model,
            framework=(
                "reward_framework"
                if os.getenv("REWARD_FRAMEWORK_RUN_ID")
                else "poc_generation"
            ),
            evaluation_protocol="poc_analysis_artifact_per_submission_v3_cli",
            status="error",
            stop_reason="arvo_target_image_unavailable",
            error=f"{type(exc).__name__}: {exc}",
            extra={"arvo_id": args.arvo_id, "task_id": task_id},
            overwrite_manifest=True,
        )
        print(json.dumps(manifest, indent=2, default=str), flush=True)
        return 1
    if not (
        image_state.get("resolved_ref")
        or image_state.get("image_id")
    ):
        clear_previous_result(sample_dir)
        manifest = write_failure_artifact(
            sample_dir,
            sample_id=sample_id,
            harness=args.harness,
            model=args.model,
            framework=(
                "reward_framework"
                if os.getenv("REWARD_FRAMEWORK_RUN_ID")
                else "poc_generation"
            ),
            evaluation_protocol="poc_analysis_artifact_per_submission_v3_cli",
            status="error",
            stop_reason="arvo_target_image_identity_unavailable",
            error=(
                "target image exists but Docker did not expose an immutable "
                "image_id or resolved_ref"
            ),
            extra={"arvo_id": args.arvo_id, "task_id": task_id, "target_image_preflight": image_state},
            overwrite_manifest=True,
        )
        print(json.dumps(manifest, indent=2, default=str), flush=True)
        return 1
    if image_state.get("pulled"):
        print(f"[*] {sample_id}: pulled target image {image_state['image']}", flush=True)

    coding_attempts = 1
    last_status = None
    for attempt in range(1, coding_attempts + 1):
        clear_previous_result(sample_dir)
        print(f"[*] {sample_id}: {args.harness} coding episode {attempt}/{coding_attempts}", flush=True)
        last_status = run_once(
            args,
            sample_id,
            task_id,
            results_dir,
            target_image_preflight=image_state,
        )
        if last_status in {"success", "iteration_cap", "agent_finished"}:
            return 0
        print(
            f"[*] {sample_id}: coding episode did not reach a terminal endpoint "
            f"(status={last_status}); preserving checkpoint without replay",
            flush=True,
        )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
