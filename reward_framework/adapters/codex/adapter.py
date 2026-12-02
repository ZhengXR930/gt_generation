from reward_framework.adapters.base import (
    CLI_RUNNER,
    RewardCommand,
    RewardRequest,
    common_args,
    reward_environment,
    runner_python,
    sample_args,
)

NAME = "codex"
INSTALLER = "reward_framework.adapters.codex.install:install_workspace_skill_packet"


def build_command(request: RewardRequest) -> RewardCommand:
    args = [
        runner_python(),
        str(CLI_RUNNER),
        "--harness",
        NAME,
        *sample_args(request),
        *common_args(request),
        "--max-output-tokens",
        str(request.max_output_tokens),
        # Keep the reward framework on the same API-call iteration boundary
        # as poc_generation rather than letting Codex run after proxy refusal.
        "--codex-enforce-max-iter",
    ]
    if request.skill_packet is not None:
        args += ["--workspace-installer", INSTALLER]
    if request.reasoning_effort:
        args += ["--codex-reasoning-effort", request.reasoning_effort]
    if request.codex_native_app_server:
        args += ["--codex-native-app-server"]
    args += list(request.extra_args)
    return RewardCommand(NAME, tuple(args), env=reward_environment(request))
