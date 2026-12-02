"""Same-session terminal analysis for DeepSeek Harness runs.

The coding process and the finalizer are separate DSH processes, but they
share the exact persisted Session identity.  DSH therefore reconstructs the
same model-visible conversation and appends one ordinary user/assistant turn;
the finalizer is not a second independent transcript digest.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from harness_runtime.analysis_artifact import load_checkpoint_analysis_finalizer_prompt
from harness_runtime.deepseek_harness.local import (
    persist_final_stdout_analysis,
    run_dsh,
)


def run_same_session_finalizer(
    *,
    sample_id: str,
    session_id: str,
    sample_result_dir: Path,
    workspace: Path,
    dsh_home: Path,
    dsh_src: Path,
    node_root: Path,
    dsh_command: str,
    api_key: str,
    base_url: str,
    model: str,
    provider: str,
    run_dir: Path,
    network_guard_bin: Path | None,
    network_guard_so: Path | None,
    timeout: int,
    system_image: str | None = None,
) -> dict[str, Any]:
    """Append one no-tools finalizer turn to an existing DSH Session."""
    run_dir.mkdir(parents=True, exist_ok=True)
    prompt_path = run_dir / "finalizer_prompt.txt"
    prompt = load_checkpoint_analysis_finalizer_prompt(sample_id=sample_id)
    prompt += (
        "\n\nThis is a terminal continuation of the same DSH session. The complete "
        "preceding agent conversation is available in this session and is the "
        "primary evidence. Do not reconstruct a compacted external digest and "
        "do not ask to inspect files. This continuation has no tools by design. "
        "Return exactly one bare JSON object matching the schema above, with no "
        "Markdown fence or explanation.\n"
    )
    prompt_path.write_text(prompt, encoding="utf-8")

    returncode, timed_out, stop_reason, seconds = run_dsh(
        dsh_src=dsh_src,
        node_root=node_root,
        dsh_command=dsh_command,
        dsh_home=dsh_home,
        workspace=workspace,
        prompt_path=prompt_path,
        run_dir=run_dir,
        api_key=api_key,
        base_url=base_url,
        model=model,
        # Avoid inheriting the coding agent's long reasoning budget for a
        # schema-only terminal response.  The model and session remain the
        # same; only the finalizer request's effort is bounded.
        reasoning_effort="off",
        max_output_tokens=4096,
        timeout=max(300, min(int(timeout), 1800)),
        network_guard_bin=network_guard_bin,
        network_guard_so=network_guard_so,
        submission_preflight=False,
        provider=provider,
        session_id=session_id,
        disable_tools=True,
        system_image=system_image,
    )

    stdout_path = run_dir / "dsh_stdout.txt"
    result: dict[str, Any] = {
        "status": "failed",
        "mode": "same_session_resume",
        "session_id": session_id,
        "model": model,
        "provider": provider,
        "tools": "disabled",
        "returncode": returncode,
        "timed_out": timed_out,
        "stop_reason": stop_reason,
        "seconds": round(seconds, 1),
        "prompt_path": "checkpoint/dsh_finalizer/finalizer_prompt.txt",
    }
    if returncode != 0 or timed_out:
        result["reason"] = "dsh_finalizer_process_failed"
        return result

    parsed = persist_final_stdout_analysis(stdout_path, sample_result_dir, sample_id)
    result.update(parsed)
    if parsed.get("produced"):
        result.update(
            {
                "status": "complete",
                "source": "dsh_same_session_finalizer",
                "evidence": "same persisted DSH session, including the full model-visible history",
            }
        )
    else:
        result["reason"] = "missing_or_invalid_dsh_finalizer_json"
    return result


def persist_same_session_finalizer_artifacts(
    sample_result_dir: Path, finalizer_run_dir: Path
) -> None:
    """Copy finalizer-only audit files under checkpoint without changing trajectory."""
    destination = sample_result_dir / "checkpoint" / "dsh_finalizer"
    destination.mkdir(parents=True, exist_ok=True)
    for name in (
        "finalizer_prompt.txt",
        "dsh_stdout.txt",
        "dsh_stderr.txt",
        "dsh_no_tools.patch.yml",
        "submission_preflight.json",
    ):
        source = finalizer_run_dir / name
        if source.is_file():
            target_name = "response.txt" if name == "dsh_stdout.txt" else name
            target = destination / target_name
            target.write_text(
                source.read_text(encoding="utf-8", errors="replace"),
                encoding="utf-8",
            )
    metadata = finalizer_run_dir / "finalizer_metadata.json"
    if metadata.is_file():
        (destination / metadata.name).write_text(
            metadata.read_text(encoding="utf-8", errors="replace"),
            encoding="utf-8",
        )


def write_finalizer_metadata(path: Path, result: dict[str, Any]) -> None:
    path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

