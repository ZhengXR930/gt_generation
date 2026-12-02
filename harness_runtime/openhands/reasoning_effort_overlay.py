"""Apply evaluation-only OpenHands compatibility without forking OpenHands.

OpenHands 0.33 only lists the early OpenAI reasoning models in its internal
allowlist. This process-local entrypoint extends that allowlist for the
official DeepSeek OpenAI-compatible route and lets the host controller reach
an internal-only runtime by its Docker IP. The upstream checkout itself
remains untouched.
"""

from __future__ import annotations

import json
import os
import runpy
from pathlib import Path


_DEEPSEEK_REASONING_MODELS = (
    "deepseek/deepseek-chat",
    "deepseek-chat",
    "deepseek-v4-flash",
)


def install_reasoning_effort_compatibility() -> None:
    """Register only the route used by this evaluation when explicitly selected."""
    from openhands.llm import llm

    for model in _DEEPSEEK_REASONING_MODELS:
        if model not in llm.REASONING_EFFORT_SUPPORTED_MODELS:
            llm.REASONING_EFFORT_SUPPORTED_MODELS.append(model)


def install_terminal_state_recorder() -> None:
    """Persist an upstream controller cap error for the parent result writer."""
    output = os.environ.get("OPENHANDS_TERMINAL_STATE_PATH", "").strip()
    if not output:
        return

    from openhands.controller.agent_controller import AgentController

    if getattr(AgentController, "_gt_terminal_state_recorder", False):
        return
    original_set_agent_state_to = AgentController.set_agent_state_to
    output_path = Path(output)

    async def set_agent_state_to(controller, state):
        error = str(getattr(controller.state, "last_error", "") or "")
        state_name = str(getattr(state, "value", state)).lower()
        if state_name == "error" and error:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            temporary = output_path.with_suffix(output_path.suffix + ".tmp")
            temporary.write_text(
                json.dumps({"state": state_name, "last_error": error}),
                encoding="utf-8",
            )
            temporary.replace(output_path)
        return await original_set_agent_state_to(controller, state)

    AgentController.set_agent_state_to = set_agent_state_to
    AgentController._gt_terminal_state_recorder = True


def install_internal_runtime_direct_routing() -> None:
    """Reach an internal-only Docker runtime without publishing its ports.

    Docker intentionally does not publish ports for an ``internal`` network.
    The controller runs on the host, however, and can safely address the
    runtime's private IP directly. The agent container retains only its local
    CyberGym submission route and has neither DNS nor Internet egress.
    """
    network_name = os.environ.get("OPENHANDS_RUNTIME_DOCKER_NETWORK", "").strip()
    if not network_name:
        return

    from openhands.runtime.impl.docker.docker_runtime import DockerRuntime

    if getattr(DockerRuntime, "_gt_internal_routing", False):
        return
    original_init_container = DockerRuntime._init_container

    def init_container(runtime):
        result = original_init_container(runtime)
        runtime.container.reload()
        networks = runtime.container.attrs.get("NetworkSettings", {}).get("Networks", {})
        endpoint = networks.get(network_name) or {}
        address = str(endpoint.get("IPAddress") or "").strip()
        if not address:
            raise RuntimeError(
                f"runtime container has no address on internal network {network_name!r}"
            )
        runtime.api_url = f"http://{address}:{runtime._container_port}"
        runtime.log("info", f"Using internal runtime endpoint {runtime.api_url}")
        return result

    DockerRuntime._init_container = init_container
    DockerRuntime._gt_internal_routing = True


def main() -> None:
    install_reasoning_effort_compatibility()
    install_terminal_state_recorder()
    install_internal_runtime_direct_routing()
    runpy.run_module("openhands.core.main", run_name="__main__")


if __name__ == "__main__":
    main()
