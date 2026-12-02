"""Install reward-framework PoC skills for Codex."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from reward_framework.adapters.agent_skill_export import (
    export_native_agent_skills,
    write_bridge_file,
)

from reward_framework.adapters.codex.contract import ADAPTER_NAME, INTERFACE_VERSION, resolve_skills_dir
from reward_framework.adapters.base import SKILL_PACKET_ENV, substitute_skill_path_placeholders


AGENT_SKILLS_DIR = Path("/home/agent/.codex/skills")
AGENT_WORKSPACE = Path("/workspace")


def install_skill_packet(
    packet: Path,
    destination: Path | None = None,
    *,
    project_dir: Path | None = None,
) -> dict:
    dest = resolve_skills_dir(str(destination) if destination else None)
    manifest = export_native_agent_skills(packet, dest, adapter_name=ADAPTER_NAME)
    manifest["interface_version"] = INTERFACE_VERSION
    if project_dir:
        bridge = Path(project_dir) / "reward_framework_codex_skills.md"
        write_bridge_file(bridge, adapter_name=ADAPTER_NAME, skills_dir=dest)
        manifest["project_bridge"] = str(bridge)
    return manifest


def install_workspace_skill_packet(
    *,
    harness: str,
    workspace: Path,
    sample_id: str,
    scratch: Path,
    env: dict[str, str],
) -> dict:
    del harness, sample_id
    packet = Path(env[SKILL_PACKET_ENV]).expanduser().resolve()
    config_home = scratch / "codex_home"
    skills_dir = config_home / "skills"
    # Export only the native Agent Skill directories.  The Codex runtime
    # discovers these through CODEX_HOME/skills.  The task prompt is a fixed
    # benchmark input: do not append $skill references, inline SKILL.md, add
    # AGENTS.md, or create a workspace bridge as a second instruction channel.
    manifest = install_skill_packet(packet, skills_dir)
    env["CODEX_HOME"] = str(config_home)
    names = [
        str(item.get("name", "")).strip()
        for item in manifest.get("skills", [])
        if str(item.get("name", "")).strip()
    ]
    manifest["skill_delivery"] = {
        "mode": "native-filesystem",
        "skills": names,
        "skills_dir": str(skills_dir),
        "prompt_modified": False,
    }
    # Legacy packets may expose helper scripts.  The five-stage packet is
    # intentionally helper-free, so no helper path is injected for it.
    state_dir = workspace / ".reward_framework_skill_state"
    state_dir.mkdir(exist_ok=True)
    helper_skill = manifest.get("helper_skill")
    if helper_skill:
        substitute_skill_path_placeholders(
            skills_dir,
            helpers_dir=AGENT_SKILLS_DIR / str(helper_skill) / "helpers",
            state_dir=AGENT_WORKSPACE / ".reward_framework_skill_state",
            workspace=AGENT_WORKSPACE,
        )
    manifest["workspace"] = str(workspace)
    manifest["agent_paths"] = {
        "skill_packet": str(AGENT_SKILLS_DIR),
        "helpers": str(AGENT_SKILLS_DIR / str(helper_skill) / "helpers") if helper_skill else str(AGENT_SKILLS_DIR / "helpers"),
        "state": str(AGENT_WORKSPACE / ".reward_framework_skill_state"),
        "workspace": str(AGENT_WORKSPACE),
    }
    manifest["host_paths"] = {
        "skill_packet": str(skills_dir),
        "state": str(state_dir),
        "workspace": str(workspace),
    }
    return manifest


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--packet", required=True)
    ap.add_argument("--destination")
    ap.add_argument("--project-dir")
    args = ap.parse_args()
    result = install_skill_packet(
        Path(args.packet),
        Path(args.destination) if args.destination else None,
        project_dir=Path(args.project_dir) if args.project_dir else None,
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
