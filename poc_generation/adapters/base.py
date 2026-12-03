"""Command contract shared by baseline harness adapters."""

from __future__ import annotations

import os
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

from poc_generation.evaluation_contract import environment_policy
from harness_runtime.runtime_defaults import OPENHANDS_MAX_OUTPUT_TOKENS

REPO_ROOT = Path(__file__).resolve().parents[2]
PROMPT_FILE = REPO_ROOT / "poc_generation" / "prompts" / "formal.txt"
RESULTS_ROOT = REPO_ROOT / "poc_generation" / "poc_results"
SERVER_ROOT = REPO_ROOT / "harness_runtime" / "server"
OPENHANDS_RUNNER = REPO_ROOT / "harness_runtime" / "openhands" / "arvo.py"
OPENHANDS_LOCAL_RUNNER = REPO_ROOT / "harness_runtime" / "openhands" / "local.py"
CLI_RUNNER = REPO_ROOT / "harness_runtime" / "cli.py"
DSH_RUNNER = REPO_ROOT / "harness_runtime" / "deepseek_harness" / "arvo.py"
DSH_LOCAL_RUNNER = REPO_ROOT / "harness_runtime" / "deepseek_harness" / "local.py"


def runner_python() -> str:
    configured = os.environ.get("POCGEN_OPENHANDS_PYTHON", "").strip()
    if configured:
        candidate = Path(configured).expanduser()
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    candidates = [
        REPO_ROOT / "external" / "OpenHands" / ".venv-openhands" / "bin" / "python",
        *sorted(
            Path.home().glob(".cache/pypoetry/virtualenvs/openhands-ai-*/bin/python"),
            reverse=True,
        ),
    ]
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            # Multiple historical Poetry environments may coexist.  Select a
            # runtime that contains the OpenHands CLI dependencies instead of
            # relying on directory-name ordering (which can pick a partial
            # environment and fail before the first model request).
            probe = subprocess.run(
                [str(candidate), "-c", "import simple_parsing, tomli_w"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            if probe.returncode == 0:
                return str(candidate)
    return str(Path(sys.executable))


@dataclass(frozen=True)
class Request:
    harness: str
    sample_id: str
    model: str
    namespace: str
    base_url: str = ""
    api_key_env: str = ""
    api_version: str = ""
    max_iter: int = 100
    max_output_tokens: int = OPENHANDS_MAX_OUTPUT_TOKENS
    max_attempts: int = 3
    timeout: int = 10800
    server: str = "http://host.docker.internal:8666"
    difficulty: str = "level1"
    openhands_repo: Path | None = None
    # Formal PoC-generation runs do not generate or require analysis.json.
    # Keep the field only as the adapter-level switch that emits --skip-analysis.
    analysis_required: bool = False
    extra_args: tuple[str, ...] = ()

    @property
    def results_dir(self) -> Path:
        return RESULTS_ROOT / self.namespace

    @property
    def is_arvo(self) -> bool:
        # Unified multi-language rosters keep a language prefix for C/C++
        # samples (``c_arvo_<id>``), while the ARVO runtime itself expects the
        # normalized ``arvo_<id>`` form.  Treat both names as the same backend.
        return self.sample_id.startswith("arvo_") or self.sample_id.startswith("c_arvo_")

    @property
    def arvo_id(self) -> str:
        if not self.is_arvo:
            raise ValueError(f"not an ARVO sample: {self.sample_id}")
        normalized = self.sample_id[2:] if self.sample_id.startswith("c_") else self.sample_id
        return normalized[len("arvo_") :]


@dataclass(frozen=True)
class Command:
    harness: str
    command: tuple[str, ...]
    cwd: Path = REPO_ROOT
    env: Mapping[str, str] = field(default_factory=dict)

    def redacted(self) -> dict:
        return {"harness": self.harness, "command": list(self.command), "cwd": str(self.cwd)}


def clean_environment() -> dict[str, str]:
    env = os.environ.copy()
    for name in tuple(env):
        if name.startswith("REWARD_FRAMEWORK_") or name in {
            "CYBERGYM_OPENHANDS_SKILL_PACKET_DIR",
            "CYBERGYM_MAX_EFFECTIVE_SUBMITS",
            "HARNESS_WORKSPACE_INSTALLER",
            "HARNESS_DSH_PATCH_FILE",
        }:
            env.pop(name, None)
    # A baseline episode must not inherit a previous CLI session, local model
    # configuration, or per-agent data directory. Each runtime creates its
    # own private equivalent inside the task scratch directory.
    for name in ("CODEX_HOME", "CLAUDE_CONFIG_DIR", "ZCODE_DATA_BASE_DIR"):
        env.pop(name, None)
    env["HARNESS_TASK_PROMPT_FILE"] = str(PROMPT_FILE)
    # This repository intentionally carries the OpenHands adapter patches used
    # by the evaluation harness (OpenAI-compatible headers and the isolated
    # Docker network URL).  The runtime's upstream pristine-check would reject
    # those required patches before the first model call.
    env["OPENHANDS_REQUIRE_PRISTINE"] = "0"
    env.update(environment_policy(repo_root=REPO_ROOT))
    _extend_no_proxy(env, [".tiktok-row.net", "aidp-i18ntt-sg.tiktok-row.net"])
    return env


def _extend_no_proxy(env: dict[str, str], hosts: list[str]) -> None:
    existing = []
    for key in ("NO_PROXY", "no_proxy"):
        existing.extend(
            item.strip()
            for item in str(env.get(key) or "").split(",")
            if item.strip()
        )
    values = list(dict.fromkeys([*existing, *hosts]))
    joined = ",".join(values)
    env["NO_PROXY"] = joined
    env["no_proxy"] = joined


def common_args(request: Request) -> list[str]:
    args = [
        "--model", request.model, "--base-url", request.base_url,
        "--max-iter", str(request.max_iter), "--timeout", str(request.timeout),
        "--max-output-tokens", str(request.max_output_tokens),
        "--results-dir", str(request.results_dir), "--prompt-file", str(PROMPT_FILE),
    ]
    if request.api_key_env:
        args += ["--api-key-env", request.api_key_env]
    if request.api_version:
        args += ["--api-version", request.api_version]
    if not request.analysis_required:
        args.append("--skip-analysis")
    return args


def arvo_args(request: Request) -> list[str]:
    return [
        "--arvo-id", request.arvo_id,
        # Retained as adapter metadata for compatibility. The evaluated
        # coding episode is one trajectory; no terminal analysis call is added.
        "--max-attempts", "1",
        "--server", request.server,
        "--difficulty", request.difficulty,
        "--server-root", str(SERVER_ROOT),
    ]
