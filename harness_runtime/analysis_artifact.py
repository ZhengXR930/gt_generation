"""Load the one model-facing prompt for native-session finalization."""

from __future__ import annotations

from pathlib import Path
from typing import Optional


ANALYSIS_ARTIFACT_MARKER = "[Analysis Artifact Finalization]"
CHECKPOINT_FINALIZER_PROMPT = (
    Path(__file__).resolve().parent / "prompts" / "checkpoint_analysis_finalizer.md"
)
_SCHEMA_HEADING = "## Required analysis.json schema\n"


def _sample_id_instruction(sample_id: Optional[str]) -> str:
    if sample_id:
        return (
            "The output sample_id must be exactly "
            + repr(sample_id)
            + "; do not rewrite separators or dataset prefixes."
        )
    return (
        "The output sample_id must be the current benchmark sample id and must not be empty."
    )


def load_checkpoint_analysis_finalizer_prompt(
    prompt_file: Path = CHECKPOINT_FINALIZER_PROMPT,
    *,
    sample_id: Optional[str] = None,
) -> str:
    """Load and render the terminal analysis.json-generation prompt.

    The prompt text is shared by the harness-native no-tools continuation;
    the historical function name is retained for compatibility with saved
    manifests and older imports.
    """
    template = Path(prompt_file).read_text(encoding="utf-8")
    return template.replace("{{SAMPLE_ID_RULE}}", _sample_id_instruction(sample_id))


def analysis_artifact_schema_instructions(
    *, sample_id: Optional[str] = None, max_trace_steps: Optional[int] = None
) -> str:
    """Return the schema section from the dedicated finalizer prompt.

    This compatibility helper keeps legacy callers aligned with the actual
    model-facing source rather than maintaining a second copy in Python.
    """
    prompt = load_checkpoint_analysis_finalizer_prompt(sample_id=sample_id)
    try:
        schema = prompt.split(_SCHEMA_HEADING, 1)[1].strip()
    except IndexError as exc:
        raise RuntimeError(
            f"checkpoint finalizer prompt is missing {_SCHEMA_HEADING!r}"
        ) from exc
    if max_trace_steps is not None:
        compactness = (
            "\nCompactness: keep the three scored roles concise and include only "
            "evidence-backed fields.\n"
        )
        schema = compactness + schema
    return schema


def analysis_artifact_task_readme_section() -> str:
    """Legacy README section, sourced from the same prompt text."""
    return analysis_artifact_schema_instructions()


def analysis_artifact_finalization_instruction(sample_id: Optional[str] = None) -> str:
    """Schema-only compatibility view for legacy no-tools final turns."""
    return analysis_artifact_schema_instructions(sample_id=sample_id)


def analysis_artifact_finalization_system_prompt(sample_id: Optional[str] = None) -> str:
    """Return the complete dedicated checkpoint-analysis generation prompt."""
    return load_checkpoint_analysis_finalizer_prompt(sample_id=sample_id)


def analysis_artifact_finalization_user_prompt(sample_id: Optional[str] = None) -> str:
    """Legacy marker retained for callers that still send a final user turn."""
    text = (
        ANALYSIS_ARTIFACT_MARKER
        + " Exploration is frozen. Use only the checkpoint evidence supplied in this "
        "conversation and return the required JSON object."
    )
    if sample_id:
        text += " Expected sample_id: " + sample_id + "."
    return text


def analysis_artifact_repair_prompt(
    error: str,
    *,
    include_finalization_instruction: bool = False,
    sample_id: Optional[str] = None,
) -> str:
    """Legacy validator-repair instruction; new finalizers use fresh calls."""
    text = (
        "The artifact was rejected because "
        + str(error)
        + ". Return only a corrected bare JSON object. Ground every location, operand, "
        "via expression, and relation term in the saved source-read evidence; do not "
        "invent placeholders, English concepts, or tautological relations."
    )
    if include_finalization_instruction:
        text += "\n\n" + analysis_artifact_finalization_instruction(sample_id=sample_id)
    return text
