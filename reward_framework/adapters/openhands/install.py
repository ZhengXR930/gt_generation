"""Install the OpenHands skill adapter into a generated benchmark workspace."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from reward_framework.adapters.base import substitute_skill_path_placeholders
from reward_framework.adapters.agent_skill_export import (
    compile_modular_lessons_for_agent,
    stage_bundle_body,
)
from reward_framework.distillation.skill_packet import is_stage_packet

from .contract import (
    SKILL_PACKET_ENV,
    WORKSPACE_HELPERS_DIR,
    WORKSPACE_SKILL_PACKET_DIR,
    WORKSPACE_STATE_DIR,
    packet_metadata,
)


def _strip_packet_frontmatter(text: str) -> str:
    """Remove Codex-style frontmatter before embedding a packet as a microagent."""
    if text.startswith("---\n"):
        end = text.find("\n---\n", 4)
        if end >= 0:
            return text[end + len("\n---\n") :].lstrip()
    return text


def _write_repo_microagents(packet: Path, workspace: Path) -> list[str]:
    """Expose the packet through OpenHands' native repo-microagent loader.

    OpenHands does not discover Codex ``SKILL.md`` files.  Its native,
    automatically recalled instruction mechanism is ``.openhands/microagents``
    with ``type: repo`` frontmatter.  Keep the original packet under
    ``.poc_skills`` for provenance, and write a deterministic microagent copy
    for the actual agent context.
    """
    destination = workspace / ".openhands" / "microagents"
    if destination.exists():
        shutil.rmtree(destination)
    destination.mkdir(parents=True, exist_ok=True)

    if is_stage_packet(packet):
        source_body, _ = stage_bundle_body(packet)
        entries = [("poc_lifecycle", source_body)]
    else:
        entries = []
        for source_dir, name in (
            ("reproduction_skill", "poc_reproduction"),
            ("submission_skill", "poc_submission"),
        ):
            source = packet / source_dir / "SKILL.md"
            if source.is_file():
                entries.append((name, _strip_packet_frontmatter(source.read_text(encoding="utf-8", errors="replace"))))

    written: list[str] = []
    for name, body in entries:
        target = destination / f"{name}.md"
        target.write_text(
            "---\n"
            f"name: {name}\n"
            "type: repo\n"
            "version: 1.0.0\n"
            "agent: CodeActAgent\n"
            "---\n\n"
            + body.strip()
            + "\n",
            encoding="utf-8",
        )
        written.append(str(target.relative_to(workspace)))
    if not written:
        raise FileNotFoundError(f"skill packet has no SKILL.md files: {packet}")
    return written


def install_workspace_skill_packet(
    *,
    harness: str,
    workspace: Path,
    sample_id: str,
    scratch: Path,
    env: dict[str, str],
) -> dict | None:
    """Copy the configured frozen skill packet into an OpenHands workspace.

    The neutral runtime calls this only when the reward adapter explicitly
    passes it as HARNESS_WORKSPACE_INSTALLER.
    """
    del harness
    source_raw = str(env.get(SKILL_PACKET_ENV) or os.getenv(SKILL_PACKET_ENV, "")).strip()
    if not source_raw:
        return None
    source = Path(source_raw).expanduser().resolve()
    if not source.is_dir():
        raise FileNotFoundError(f"{SKILL_PACKET_ENV} does not exist: {source}")
    packet_dst = workspace / WORKSPACE_SKILL_PACKET_DIR
    if packet_dst.exists():
        shutil.rmtree(packet_dst)
    shutil.copytree(
        source,
        packet_dst,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    # The source packet may store learned rules as modules.  OpenHands receives
    # a workspace-local copy, so compile those rules into its first-read skill
    # text just as native-skill adapters do.
    compile_modular_lessons_for_agent(packet_dst)
    microagents = _write_repo_microagents(packet_dst, workspace)

    helpers_dst = workspace / WORKSPACE_HELPERS_DIR
    if helpers_dst.exists():
        shutil.rmtree(helpers_dst)
    copied_helpers: list[str] = []
    helper_sources = sorted(packet_dst.rglob("helpers/*.py"))
    if helper_sources:
        helpers_dst.mkdir()
        for helper in helper_sources:
            target = helpers_dst / helper.name
            shutil.copy2(helper, target)
            copied_helpers.append(str(target.relative_to(workspace)))

    state_dir = workspace / WORKSPACE_STATE_DIR
    state_dir.mkdir(exist_ok=True)
    substitute_skill_path_placeholders(
        packet_dst,
        helpers_dir=helpers_dst,
        state_dir=state_dir,
        workspace=workspace,
    )
    metadata = packet_metadata(
        source,
        copied_helpers,
        False,
        sample_id,
        workspace=workspace,
    )
    metadata["openhands_microagents"] = microagents
    metadata["skill_delivery"] = "native-repo-microagents"
    return metadata
