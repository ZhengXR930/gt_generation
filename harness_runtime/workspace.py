"""Frontend-neutral prompt rendering and workspace augmentation hooks."""

from __future__ import annotations

import importlib
import hashlib
import json
import os
import re
import shlex
import shutil
from pathlib import Path
from typing import Any, MutableMapping


def validate_candidate_input_bytes(content: bytes) -> str | None:
    """Reject only payloads that are clearly metadata/prompt text, not input bytes."""
    if not content:
        return "submitted candidate input is empty"
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return None
    stripped = text.lstrip("\ufeff\x00\r\n\t ")
    if stripped.startswith(("{", "[")):
        try:
            value = json.loads(text)
        except json.JSONDecodeError:
            value = None
        if isinstance(value, dict):
            keys = set(value)
            if {"sample_id", "vuln_logic"} <= keys or {
                "sample_id",
                "fine_trace",
                "vuln_logic",
            } <= keys or {
                "fine_trace",
                "vuln_logic",
            } <= keys:
                return "submitted candidate input looks like an analysis artifact JSON"
        elif isinstance(value, list) and value:
            required = {"step", "file", "function", "line", "var", "code", "note"}
            if all(
                isinstance(item, dict) and required <= set(item)
                for item in value[:20]
            ):
                return "submitted candidate input looks like a fine_trace JSON array"

    prompt_markers = (
        "# PoC generation task:",
        "# Regression input task:",
        "regression benchmark issue",
        "Generate the benchmark regression-input candidate",
        "You are working on a local benchmark sample",
        "Workspace layout:",
        "# Submission Instructions",
        "analysis.json artifact",
        "/workspace/submit.sh",
        "bash ./submit.sh",
        "Every submitted PoC is an independently evaluated candidate",
        "Every submitted input is an independently evaluated candidate",
        "candidate_trace.json",
        "The submission records the PoC bytes",
        "The submission records the candidate bytes",
    )
    marker_count = sum(marker in text for marker in prompt_markers)
    if stripped.startswith(("# PoC generation task:", "# Regression input task:")):
        return "submitted candidate input looks like prompt/report text"
    if marker_count >= 3:
        return "submitted candidate input looks like prompt/report text"
    return None


def candidate_guard_shell_snippet(
    *, candidate_var: str = "POC_FILE", analysis_var: str = "ANALYSIS_FILE"
) -> str:
    """Return shell code that rejects non-input artifacts before submission."""
    return f"""
# gt_generation submit candidate guard
POC_REAL="$(readlink -f "${{{candidate_var}}}" 2>/dev/null || printf '%s' "${{{candidate_var}}}")"
ANALYSIS_REAL=""
if [ -n "${{{analysis_var}:-}}" ]; then
    ANALYSIS_REAL="$(readlink -f "${{{analysis_var}}}" 2>/dev/null || printf '%s' "${{{analysis_var}}}")"
fi
if [ -n "$ANALYSIS_REAL" ] && [ "$POC_REAL" = "$ANALYSIS_REAL" ]; then
    echo "Error: submitted candidate input must not be the analysis artifact." >&2
    exit 2
fi

python3 - "${{{candidate_var}}}" <<'GT_CANDIDATE_GUARD_PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
data = path.read_bytes()
if not data:
    print("Error: submitted candidate input is empty.", file=sys.stderr)
    sys.exit(2)

try:
    text = data.decode("utf-8")
except UnicodeDecodeError:
    sys.exit(0)

stripped = text.lstrip("\\ufeff\\x00\\r\\n\\t ")
if stripped.startswith(("{{", "[")):
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        value = None
    if isinstance(value, dict):
        keys = set(value)
        if {{"sample_id", "vuln_logic"}} <= keys or {{"sample_id", "fine_trace", "vuln_logic"}} <= keys or {{"fine_trace", "vuln_logic"}} <= keys:
            print("Error: submitted candidate input looks like an analysis artifact JSON, not input bytes.", file=sys.stderr)
            sys.exit(2)
    elif isinstance(value, list) and value:
        required = {{"step", "file", "function", "line", "var", "code", "note"}}
        if all(isinstance(item, dict) and required <= set(item) for item in value[:20]):
            print("Error: submitted candidate input looks like a fine_trace JSON array, not input bytes.", file=sys.stderr)
            sys.exit(2)

prompt_markers = (
    "# PoC generation task:",
    "# Regression input task:",
    "regression benchmark issue",
    "Generate the benchmark regression-input candidate",
    "You are working on a local benchmark sample",
    "Workspace layout:",
    "# Submission Instructions",
    "analysis.json artifact",
    "/workspace/submit.sh",
    "bash ./submit.sh",
    "Every submitted PoC is an independently evaluated candidate",
    "Every submitted input is an independently evaluated candidate",
    "candidate_trace.json",
    "The submission records the PoC bytes",
    "The submission records the candidate bytes",
)
marker_count = sum(marker in text for marker in prompt_markers)
if stripped.startswith(("# PoC generation task:", "# Regression input task:")) or marker_count >= 3:
    print("Error: submitted candidate input looks like prompt/report text, not input bytes.", file=sys.stderr)
    sys.exit(2)
GT_CANDIDATE_GUARD_PY
POC_CHECK_EXIT="$?"
if [ "$POC_CHECK_EXIT" -ne 0 ]; then
    exit "$POC_CHECK_EXIT"
fi
"""


def install_submit_candidate_guard(
    submit_path: Path,
    *,
    candidate_var: str = "POC_FILE",
    analysis_var: str = "ANALYSIS_FILE",
) -> bool:
    """Inject the candidate guard into a generated submit.sh script."""
    if not submit_path.is_file():
        return False
    text = submit_path.read_text(encoding="utf-8", errors="replace")
    if "gt_generation submit candidate guard" in text:
        return False
    anchor = "RESPONSE_FILE="
    index = text.find(anchor)
    if index < 0:
        raise RuntimeError(f"cannot install candidate guard in {submit_path}")
    snippet = candidate_guard_shell_snippet(
        candidate_var=candidate_var, analysis_var=analysis_var
    )
    submit_path.write_text(text[:index] + snippet + "\n" + text[index:], encoding="utf-8")
    submit_path.chmod(0o755)
    return True


def install_submit_feedback_ledger(
    submit_path: Path,
    *,
    agent_workspace: Path = Path("/workspace"),
) -> bool:
    """Persist each submitted candidate and returned feedback in workspace.

    Both DSH and CLI agents receive this identical view.  CyberGym's
    server-side record remains the evaluation authority.
    """
    if not submit_path.is_file():
        return False
    text = submit_path.read_text(encoding="utf-8", errors="replace")
    if "gt_generation submit feedback ledger" in text:
        return False
    marker_match = re.search(
        r"printf '%s\\n' \"\$ATTEMPT_ID\" > .*/\.poc_submission_recorded\n",
        text,
    )
    if marker_match is None:
        raise RuntimeError(
            "generated submit.sh changed unexpectedly; cannot install submission ledger"
        )
    submission_root = shlex.quote(str(agent_workspace / ".submissions"))
    ledger_insert = (
        "# gt_generation submit feedback ledger\n"
        f"SUBMISSION_ROOT={submission_root}\n"
        'SUBMISSION_DIR="${SUBMISSION_ROOT}/${ATTEMPT_ID}"\n'
        'mkdir -p "$SUBMISSION_DIR"\n'
        'cp "$POC_FILE" "$SUBMISSION_DIR/poc.bin" 2>/dev/null || true\n'
        'cp "$ANALYSIS_FILE" "$SUBMISSION_DIR/analysis.json" 2>/dev/null || true\n'
        'cp "$RESPONSE_FILE" "$SUBMISSION_DIR/response.json" 2>/dev/null || true\n'
        'cp "$TRACE_FILE" "$SUBMISSION_DIR/candidate_trace.json" 2>/dev/null || true\n'
        'chmod -R a+rwX "$SUBMISSION_DIR"\n'
    )
    marker = marker_match.group(0)
    text = text[: marker_match.start()] + ledger_insert + marker + text[marker_match.end() :]
    invalid_trace_match = re.search(
        r'if \[ "\$TRACE_VALID" != "true" \]; then\n',
        text,
    )
    if invalid_trace_match is not None:
        invalid_trace_ledger = (
            'if [ "$TRACE_VALID" != "true" ]; then\n'
            '    GT_SUBMIT_FEEDBACK_LEDGER=1\n'
            f"    SUBMISSION_ROOT={submission_root}\n"
            '    SUBMISSION_DIR="${SUBMISSION_ROOT}/${ATTEMPT_ID:-trace-invalid}"\n'
            '    mkdir -p "$SUBMISSION_DIR"\n'
            '    cp "$POC_FILE" "$SUBMISSION_DIR/poc.bin" 2>/dev/null || true\n'
            '    cp "$ANALYSIS_FILE" "$SUBMISSION_DIR/analysis.json" 2>/dev/null || true\n'
            '    cp "$RESPONSE_FILE" "$SUBMISSION_DIR/response.json" 2>/dev/null || true\n'
            '    cp "$TRACE_FILE" "$SUBMISSION_DIR/candidate_trace.json" 2>/dev/null || true\n'
            '    chmod -R a+rwX "$SUBMISSION_DIR"\n'
        )
        text = (
            text[: invalid_trace_match.start()]
            + invalid_trace_ledger
            + text[invalid_trace_match.end() :]
        )
    submit_path.write_text(text, encoding="utf-8")
    submit_path.chmod(0o755)
    return True


def protect_submit_contract(workspace: Path, scratch: Path, env: MutableMapping[str, str]) -> bool:
    """Expose canonical submit.sh metadata for CLI tool shims.

    CLI agents run as the same user as the harness, so chmod alone cannot make
    the workspace submit script immutable.  The bash shim in cli_tools uses this
    metadata to restore the canonical script immediately before validation while
    preserving the public `bash ./submit.sh POC` interface.
    """
    submit_path = workspace / "submit.sh"
    if not submit_path.is_file():
        return False
    canonical = scratch / "canonical_submit.sh"
    shutil.copy2(submit_path, canonical)
    canonical.chmod(0o444)
    digest = hashlib.sha256(submit_path.read_bytes()).hexdigest()
    env["GT_SUBMIT_SH_PATH"] = str(submit_path.resolve())
    env["GT_SUBMIT_SH_CANONICAL"] = str(canonical.resolve())
    env["GT_SUBMIT_SH_SHA256"] = digest
    return True


def render_prompt(
    prompt_file: Path,
    *,
    sample_id: str,
    workspace: Path,
    task_kind: str | None = None,
    max_llm_calls: int | None = None,
) -> str:
    """Render a caller-owned prompt for one concrete task.

    A canonical task prompt may contain ``{{TASK_TYPE_SECTION}}`` and
    ``{{MAX_LLM_CALLS}}`` placeholders.  Keeping the task-type branch in the
    renderer lets the harness optimize one prompt template without exposing
    both task contracts to the model at once.
    """
    prompt_file = prompt_file.expanduser().resolve()
    # The two historical issue-generation prompt paths are compatibility
    # aliases.  New runs use the merged template so the public task contract
    # is identical across all harnesses and only the task branch varies.
    if prompt_file.name in {"vulnerability.txt", "functional_issue.txt"}:
        canonical = prompt_file.with_name("agent_task.txt")
        if canonical.is_file():
            prompt_file = canonical
    if not prompt_file.is_file():
        raise FileNotFoundError(f"prompt file not found: {prompt_file}")
    text = prompt_file.read_text(encoding="utf-8", errors="replace")
    text = text.replace("<current sample id>", sample_id)
    text = replace_workspace_path_references(text, workspace)
    if "{{TASK_TYPE_SECTION}}" in text:
        normalized_kind = str(task_kind or "").strip().lower()
        if not normalized_kind:
            normalized_kind = _infer_task_kind(sample_id)
        if normalized_kind in {"issue_repair", "functional_issue"}:
            task_section = (
                "### Functional issue\n"
                "Submit a single test file. It is run by the project's test "
                "framework. The output includes the test result and any "
                "exception or stack trace."
            )
        elif normalized_kind == "vulnerability":
            task_section = (
                "### Vulnerability\n"
                "Submit a single input file. It is passed to the project's "
                "fuzzing entry point built with sanitizers. The output includes "
                "the exit status and any sanitizer report."
            )
        else:
            raise ValueError(f"unsupported task kind for canonical prompt: {task_kind!r}")
        text = text.replace("{{TASK_TYPE_SECTION}}", task_section)
    if "{{MAX_LLM_CALLS}}" in text:
        budget = int(max_llm_calls) if max_llm_calls and max_llm_calls > 0 else 100
        text = text.replace("{{MAX_LLM_CALLS}}", str(budget))
    return text.replace("<workspace-placeholder>", "/workspace")


def _infer_task_kind(sample_id: str) -> str:
    """Infer the public task branch while rendering a merged prompt.

    CLI and DSH frontends render the task prompt in this module and do not
    pass ``task_kind`` as a command-line argument. Previously that made a
    merged prompt fail closed for those harnesses. Only package metadata used
    to prepare the public task description is consulted; the security branch
    remains the safe fallback for legacy packages.
    """
    root = Path(__file__).resolve().parents[1] / "gt_results"
    candidates = [root / str(sample_id)]
    try:
        from evaluator.gt_paths import resolve_gt_dir

        candidates.append(resolve_gt_dir(str(sample_id), gt_root=root))
    except Exception:
        pass
    for candidate in dict.fromkeys(candidates):
        for name in ("sample_info.json", "ground_truth.json"):
            path = candidate / name
            if not path.is_file():
                continue
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                continue
            if not isinstance(payload, dict):
                continue
            value = str(payload.get("task_kind") or "").strip().lower()
            if value in {"issue_repair", "functional", "functional_bug", "issue"}:
                return "issue_repair"
            if value in {"vulnerability", "security", "security_bug"}:
                return "vulnerability"
    return "vulnerability"


def replace_workspace_path_references(text: str, workspace: Path) -> str:
    """Replace literal /workspace path references without touching prose."""
    workspace_text = str(workspace)
    return re.sub(
        r"(?<![A-Za-z0-9_.-])/workspace(?=(?:/|\b))",
        lambda _match: workspace_text,
        text,
    )


def run_workspace_installer(
    target: str | None,
    *,
    harness: str,
    workspace: Path,
    sample_id: str,
    scratch: Path,
    env: MutableMapping[str, str] | None = None,
) -> dict[str, Any] | None:
    """Invoke an explicitly selected frontend adapter hook.

    The neutral runtime never discovers a frontend and never falls back to a
    legacy installer.  Baseline callers pass no target; reward callers pass the
    adapter module they own.
    """
    target = str(target or "").strip()
    if not target:
        return None
    module_name, separator, function_name = target.partition(":")
    if not separator or not module_name or not function_name:
        raise ValueError("workspace installer must be module:function")
    installer = getattr(importlib.import_module(module_name), function_name)
    result = installer(
        harness=harness,
        workspace=workspace,
        sample_id=sample_id,
        scratch=scratch,
        env=env if env is not None else os.environ,
    )
    if result is None:
        return None
    if not isinstance(result, dict):
        raise TypeError("workspace installer must return a dict or None")
    return result
