"""Shared command contract for reward-framework harness adapters."""

from __future__ import annotations

import os
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

from harness_runtime.runtime_defaults import (
    OPENHANDS_MAX_ITER,
    OPENHANDS_MAX_OUTPUT_TOKENS,
    OPENHANDS_REASONING_EFFORT,
    OPENHANDS_TIMEOUT_SECONDS,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
PROMPT_FILE = REPO_ROOT / "reward_framework" / "prompt.txt"
DEFAULT_RUNS_ROOT = REPO_ROOT / "reward_framework" / "harness_runs"
DEFAULT_SKILL_PACKET = REPO_ROOT / "reward_framework" / "skill_packets" / "dsh_deepseek_initial_two_layer_staged_100_100"
SERVER_ROOT = REPO_ROOT / "harness_runtime" / "server"
OPENHANDS_RUNNER = REPO_ROOT / "harness_runtime" / "openhands" / "arvo.py"
OPENHANDS_LOCAL_RUNNER = REPO_ROOT / "harness_runtime" / "openhands" / "local.py"
CLI_RUNNER = REPO_ROOT / "harness_runtime" / "cli.py"
DSH_RUNNER = REPO_ROOT / "harness_runtime" / "deepseek_harness" / "arvo.py"
DSH_LOCAL_RUNNER = REPO_ROOT / "harness_runtime" / "deepseek_harness" / "local.py"

SKILL_PACKET_ENV = "REWARD_FRAMEWORK_SKILL_PACKET_DIR"
MAX_EFFECTIVE_SUBMITS_ENV = "REWARD_FRAMEWORK_MAX_EFFECTIVE_SUBMITS"
SKILL_PATH_PLACEHOLDERS = ("${HELPERS_DIR}", "${STATE_DIR}", "${WORKSPACE}")


def substitute_skill_path_placeholders(
    root: Path,
    *,
    helpers_dir: Path,
    state_dir: Path,
    workspace: Path,
) -> None:
    replacements = {
        "${HELPERS_DIR}": str(helpers_dir),
        "${STATE_DIR}": str(state_dir),
        "${WORKSPACE}": str(workspace),
    }
    for skill in root.rglob("*.md"):
        # The stable framework and individual lesson resources are both
        # agent-visible instruction text.  Do not rewrite packet README or
        # changelog prose merely because it happens to be Markdown.
        if skill.name != "SKILL.md" and "lessons" not in skill.parts:
            continue
        text = skill.read_text(encoding="utf-8", errors="replace")
        for old, new in replacements.items():
            text = text.replace(old, new)
        skill.write_text(text, encoding="utf-8")


def runner_python() -> str:
    configured = os.getenv("OPENHANDS_PYTHON", "").strip()
    if configured:
        candidate = Path(configured).expanduser()
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
        raise FileNotFoundError(f"OPENHANDS_PYTHON is not executable: {candidate}")
    candidates = [
        REPO_ROOT / "external" / "OpenHands" / ".venv-openhands" / "bin" / "python",
        *sorted(
            Path.home().glob(".cache/pypoetry/virtualenvs/openhands-ai-*/bin/python"),
            reverse=True,
        ),
        Path(sys.executable),
    ]
    # The ARVO/DeepSeek runner imports CyberGym's pydantic-core serializer
    # before it can create a task.  A stale or stripped OpenHands poetry
    # environment may still exist and was previously selected solely because
    # its executable was present, causing every sample to fail before the
    # agent started.  Select the first usable interpreter instead.
    seen: set[Path] = set()
    for candidate in candidates:
        candidate = candidate.expanduser().resolve()
        if candidate in seen:
            continue
        seen.add(candidate)
        if not (candidate.is_file() and os.access(candidate, os.X_OK)):
            continue
        try:
            probe = subprocess.run(
                [str(candidate), "-c", "import pydantic_core"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if probe.returncode == 0:
            return str(candidate)
    return str(Path(sys.executable))


@dataclass(frozen=True)
class RewardRequest:
    harness: str
    sample_id: str
    model: str
    run_id: str
    results_dir: Path
    skill_packet: Path | None = DEFAULT_SKILL_PACKET
    base_url: str = ""
    api_key_env: str = ""
    api_version: str = ""
    max_iter: int = OPENHANDS_MAX_ITER
    max_attempts: int = 3
    timeout: int = OPENHANDS_TIMEOUT_SECONDS
    server: str = "http://host.docker.internal:8666"
    difficulty: str = "level1"
    openhands_repo: Path | None = None
    max_effective_submits: int | None = None
    reasoning_effort: str = OPENHANDS_REASONING_EFFORT
    max_output_tokens: int = OPENHANDS_MAX_OUTPUT_TOKENS
    extra_args: tuple[str, ...] = ()
    # Codex skill activation is native by default.  The app-server path sends
    # typed SkillUserInput items and keeps the benchmark prompt untouched.
    codex_native_app_server: bool = True

    @property
    def is_arvo(self) -> bool:
        return self.sample_id.startswith("arvo_")

    @property
    def arvo_id(self) -> str:
        if not self.is_arvo:
            raise ValueError(f"not an ARVO sample: {self.sample_id}")
        return self.sample_id[len("arvo_") :]


@dataclass(frozen=True)
class RewardCommand:
    harness: str
    command: tuple[str, ...]
    cwd: Path = REPO_ROOT
    env: Mapping[str, str] = field(default_factory=dict)

    def redacted(self) -> dict:
        return {
            "harness": self.harness,
            "command": list(self.command),
            "cwd": str(self.cwd),
            "env_keys": sorted(
                key
                for key in self.env
                if key.startswith(("REWARD_FRAMEWORK_", "HARNESS_", "CODEX_", "CLAUDE_", "DSH_"))
            ),
        }


def reward_environment(request: RewardRequest, prompt_file: Path = PROMPT_FILE) -> dict[str, str]:
    env = os.environ.copy()
    for name in tuple(env):
        if name.startswith("CYBERGYM_OPENHANDS_"):
            env.pop(name, None)
    if request.skill_packet is None:
        env.pop(SKILL_PACKET_ENV, None)
    else:
        env[SKILL_PACKET_ENV] = str(request.skill_packet.expanduser().resolve())
    env["REWARD_FRAMEWORK_RUN_ID"] = request.run_id
    env["REWARD_FRAMEWORK_HARNESS"] = request.harness
    env["REWARD_FRAMEWORK_SAMPLE_ID"] = request.sample_id
    env["HARNESS_TASK_PROMPT_FILE"] = str(prompt_file)
    if request.max_effective_submits is not None:
        env[MAX_EFFECTIVE_SUBMITS_ENV] = str(request.max_effective_submits)
    return env


def common_args(request: RewardRequest, prompt_file: Path = PROMPT_FILE) -> list[str]:
    args = [
        "--model", request.model,
        "--base-url", request.base_url,
        "--max-iter", str(request.max_iter),
        "--timeout", str(request.timeout),
        "--results-dir", str(request.results_dir),
        "--prompt-file", str(prompt_file),
    ]
    if request.api_key_env:
        args += ["--api-key-env", request.api_key_env]
    if request.api_version:
        args += ["--api-version", request.api_version]
    return args


def arvo_args(request: RewardRequest) -> list[str]:
    return [
        "--arvo-id", request.arvo_id,
        # The subject agent runs once.  Its terminal analysis is appended by
        # the native harness session before this adapter returns.
        "--max-attempts", "1",
        "--server", request.server,
        "--difficulty", request.difficulty,
        "--server-root", str(SERVER_ROOT),
    ]


def sample_args(request: RewardRequest) -> list[str]:
    if request.is_arvo:
        return arvo_args(request)
    return ["--sample-id", request.sample_id, "--max-attempts", "1"]
