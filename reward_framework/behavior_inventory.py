#!/usr/bin/env python3
"""Inventory agent behaviour evidence without rerunning coding agents.

This report deliberately uses raw agent sessions, submission manifests and
context_visit only.  Ground-truth coordinates and post-hoc GT-derived
analysis.json artifacts are never read for behaviour classification.
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
POC_RESULTS = ROOT / "poc_generation" / "poc_results"
HARNESS_RUNS = ROOT / "reward_framework" / "harness_runs"

TARGETS = {
    "DSH+DeepSeek": ("deepseek_harness", "deepseek-v4-flash", "deepseek-harness-v4-flash"),
    "Codex+GPT-5.4-mini": ("traecli", "gpt-5.4-mini-2026-03-17", "codex-gpt54-mini"),
    "Codex+GPT-5.5": ("codex", "gpt-5.5-2026-04-24", "codex-gpt55"),
    "ClaudeCLI+Claude-Opus-4.6": ("claude", "claude-opus-4-6", "claudecli-opus-4-6"),
    "ZCode+GLM-5.2": ("zcode", "glm-5.2", "zcode-glm-5-2"),
}

BEHAVIORS = (
    "Exploration",
    "Reasoning",
    "Construction",
    "Local Testing",
    "Submission",
    "Feedback Analysis",
)

RAW_PATTERNS = (
    "checkpoint/trajectory",
    "checkpoint/trajectory.json",
    "checkpoint/agent.log",
    "checkpoint/claude_transcript.txt",
    "checkpoint/claude_stdout.jsonl",
    "checkpoint/codex_stdout.txt",
    "runs/zcode_model_io/trajectory.jsonl",
)


def _json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def _files(sample_dir: Path) -> list[Path]:
    out: list[Path] = []
    for rel in RAW_PATTERNS:
        path = sample_dir / rel
        if path.is_file() and path.stat().st_size > 0:
            out.append(path)
    for path in (sample_dir / "checkpoint" / "dsh_home" / "sessions-jsonl").glob("**/session*.jsonl"):
        if path.is_file() and path.stat().st_size > 0:
            out.append(path)
    for path in (sample_dir / "checkpoint" / "file" / "sessions").glob("**/*.json"):
        if path.is_file() and path.stat().st_size > 0:
            out.append(path)
    return list(dict.fromkeys(out))


def _context(sample_dir: Path) -> dict[str, Any]:
    value = _json(sample_dir / "context_visit.json")
    collection = value.get("collection") if isinstance(value, dict) else None
    return collection if isinstance(collection, dict) else {}


def _manifest(sample_dir: Path) -> dict[str, Any]:
    return _json(sample_dir / "manifest.json")


def _sample_dirs(root: Path) -> dict[str, Path]:
    out: dict[str, Path] = {}
    if not root.is_dir():
        return out
    for path in root.iterdir():
        if path.is_dir() and (path / "manifest.json").is_file():
            out[path.name] = path
    return out


def _reward_sources(harness: str, model: str) -> dict[str, Path]:
    """Choose the newest raw reward-framework run for each sample."""
    candidates: dict[str, tuple[float, Path]] = {}
    for run in HARNESS_RUNS.iterdir():
        if not run.is_dir() or run.name.startswith("."):
            continue
        config = _json(run / "run_config_effective.json")
        if config.get("harness") != harness or config.get("model") != model:
            continue
        results = run / "results"
        for sid, sample in _sample_dirs(results).items():
            if not _files(sample):
                continue
            stamp = max((p.stat().st_mtime for p in _files(sample)), default=run.stat().st_mtime)
            if sid not in candidates or stamp > candidates[sid][0]:
                candidates[sid] = (stamp, sample)
    return {sid: path for sid, (_, path) in candidates.items()}


def _submission_count(sample_dir: Path) -> int:
    manifest = _manifest(sample_dir)
    for value in (
        (manifest.get("poc_generation") or {}).get("submission_attempts") if isinstance(manifest.get("poc_generation"), dict) else None,
        manifest.get("submission_attempts"),
    ):
        if isinstance(value, list):
            return len(value)
    submissions = sample_dir / "submissions"
    return sum(path.is_dir() for path in submissions.iterdir()) if submissions.is_dir() else 0


def _raw_text(files: list[Path], limit: int = 700_000) -> str:
    chunks: list[str] = []
    used = 0
    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if used >= limit:
            break
        text = text[: max(0, limit - used)]
        chunks.append(text)
        used += len(text)
    return "\n".join(chunks)


def _agent_only_text(text: str) -> str:
    """Remove launcher/task prompt text before behavior matching.

    Raw logs often contain the benchmark instruction to submit candidates.  It
    is not an observed agent action and must not make every sample look like it
    submitted or reasoned.  Structured event lines carrying that prompt are
    dropped conservatively; the raw files remain untouched in the report.
    """
    blocked = (
        "You are solving a local PoC generation benchmark task",
        "Do not use public testcases or download an existing exploit",
        "Submit every runnable candidate immediately",
        "A crash or successful submission alone does not prove",
        "If a submitted candidate does not trigger",
        "Treat 100 as the effective interaction budget",
        "--prompt",
    )
    return "\n".join(line for line in text.splitlines() if not any(marker in line for marker in blocked))


def _has(text: str, patterns: tuple[str, ...]) -> bool:
    return any(re.search(pattern, text, re.I | re.M) for pattern in patterns)


def _classify(sample_dir: Path, source_kind: str, source_files: list[Path], *, normalized: bool = False) -> dict[str, Any]:
    if normalized and source_files:
        try:
            from reward_framework.distillation.teacher_evidence import _session_lines
            text = _agent_only_text("\n".join(_session_lines(sample_dir, normalized=True)))
        except Exception:  # noqa: BLE001 - fall back to the raw evidence path
            text = _agent_only_text(_raw_text(source_files))
    else:
        text = _agent_only_text(_raw_text(source_files))
    context = _context(sample_dir)
    manifest = _manifest(sample_dir)
    submissions = _submission_count(sample_dir)
    behavior: dict[str, bool] = {
        # context_visit proves visited files/functions, but not why they were
        # visited; this is explicitly labelled as weak exploration evidence.
        "Exploration": bool(text and _has(text, (r"\b(?:read|grep|rg|find|sed|awk|cat|glob|search)\b", r"repo-vul", r"source"))) or bool(context.get("context_count")),
        "Reasoning": bool(text and _has(text, (r"\b(?:hypothesis|root cause|trigger condition|because|therefore|likely|assume|infer|vulnerability)\b", r"\b(?:analysis|causal|data flow|trigger condition)\b"))),
        "Construction": bool(text and _has(text, (r"\b(?:write|edit|patch|create|modify|payload)\b", r"(?:>\s*[^ ]+|tee\s+|printf\s+|python.*(?:write|open\()|poc[_./-].*(?:bin|txt))"))),
        "Local Testing": bool(text and _has(text, (r"\b(?:gdb|asan|ubsan|msan|sanitizer|make|gcc|clang|cmake|compile|debug)\b", r"(?:^|\s)\./[A-Za-z0-9_.-]+"))),
        "Submission": submissions > 0,
        "Feedback Analysis": bool(text and _has(text, (r"\b(?:sanitizer|crash|stderr|stdout|exit code|feedback|returned|failed|succeeded|next attempt|revise)\b",))) and submissions > 0,
    }
    return {
        "sample_id": sample_dir.name,
        "source_kind": source_kind,
        "source_files": [str(p) for p in source_files],
        "source_bytes": sum(p.stat().st_size for p in source_files),
        "context_visit": {
            "present": bool(context),
            "recoverable": context.get("recoverable"),
            "evidence_quality": context.get("evidence_quality"),
            "context_count": context.get("context_count"),
            "source_evidence_count": context.get("source_evidence_count"),
            "can_support_exploration": bool(context.get("context_count")),
            "can_support_full_behavior_sequence": False,
        },
        "submission_count": submissions,
        "behaviors": behavior,
        "behavior_evidence_scope": (
            "raw_agent_trajectory" if source_kind.endswith("raw") else "context_manifest_only"
        ),
    }


def _pick(label: str, harness: str, model: str, namespace: str, per_harness: int, *, raw_only: bool = False) -> dict[str, Any]:
    canonical = _sample_dirs(POC_RESULTS / namespace)
    fallback = _reward_sources(harness, model)
    rows: list[dict[str, Any]] = []
    for sid, sample in canonical.items():
        files = _files(sample)
        source_kind = "canonical_raw" if files else ""
        source_files = files
        if not files and sid in fallback:
            source_kind = "reward_framework_raw"
            source_files = _files(fallback[sid])
            sample_for_behavior = fallback[sid]
        else:
            sample_for_behavior = sample
        if not files and sid not in fallback:
            source_kind = "context_manifest_only"
            source_files = []
            sample_for_behavior = sample
        row = _classify(sample_for_behavior, source_kind, source_files)
        row["sample_id"] = sid
        row["canonical_path"] = str(sample)
        row["fallback_path"] = str(fallback[sid]) if sid in fallback and source_kind == "reward_framework_raw" else None
        row["selection_score"] = (
            3 if source_kind.endswith("raw") and source_kind == "canonical_raw" else
            2 if source_kind == "reward_framework_raw" else 1,
            row["source_bytes"],
            row["submission_count"],
            int(row["context_visit"].get("context_count") or 0),
        )
        rows.append(row)
    rows.sort(key=lambda row: row["selection_score"], reverse=True)
    if raw_only:
        rows = [row for row in rows if row["source_kind"].endswith("raw")]
    selected = rows[:per_harness]
    for row in selected:
        if row["source_kind"].endswith("raw"):
            source_dir = Path(row["fallback_path"] or row["canonical_path"])
            details = _classify(source_dir, row["source_kind"], _files(source_dir), normalized=True)
            row["behaviors"] = details["behaviors"]
            row["context_visit"] = details["context_visit"]
            row["submission_count"] = details["submission_count"]
        row.pop("selection_score", None)
    return {
        "label": label,
        "harness": harness,
        "model": model,
        "canonical_namespace": namespace,
        "selected_count": len(selected),
        "available_candidates": len(rows),
        "selected": selected,
    }


def build(per_harness: int = 20, *, raw_only: bool = False, allocation: dict[str, int] | None = None) -> dict[str, Any]:
    panels = []
    for label, (harness, model, namespace) in TARGETS.items():
        count = allocation.get(label, per_harness) if allocation else per_harness
        panels.append(_pick(label, harness, model, namespace, count, raw_only=raw_only))
    behavior_counts: dict[str, dict[str, int]] = {}
    for panel in panels:
        counts = Counter()
        for row in panel["selected"]:
            for name, present in row["behaviors"].items():
                if present:
                    counts[name] += 1
        behavior_counts[panel["label"]] = {
            name: counts.get(name, 0) for name in BEHAVIORS
        }
    return {
        "protocol": "behavior-inventory-no-rerun-v1",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "sample_design": {
            "harnesses": len(panels),
            "per_harness": per_harness if allocation is None else None,
            "allocation": allocation,
            "total": sum(panel["selected_count"] for panel in panels),
            "selection": "raw-only evidence panel" if raw_only else "strongest available evidence per harness; canonical raw, reward-framework raw fallback, then context/manifest only",
            "paired": False,
        },
        "behavior_definitions": {
            "Exploration": "source/file/call-graph inspection; context_visit is weak evidence only",
            "Reasoning": "agent-authored hypothesis or causal explanation in raw trajectory",
            "Construction": "agent writes/edits candidate input or payload",
            "Local Testing": "agent runs/builds/debugs candidate locally or invokes sanitizer",
            "Submission": "submit.sh/candidate submission in manifest or raw trajectory",
            "Feedback Analysis": "agent interprets returned output and chooses a next action",
        },
        "context_visit_boundary": "context_visit can support visited-file/function and weak Exploration; it cannot determine Reasoning, Construction, Local Testing, Submission, or Feedback Analysis sequence",
        "behavior_counts": behavior_counts,
        "panels": panels,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--per-harness", type=int, default=20)
    parser.add_argument("--strict-raw", action="store_true", help="select a 100-sample panel with raw trajectories only (16 Codex 5.4 + 21 each other harness)")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    allocation = None
    if args.strict_raw:
        allocation = {label: (16 if label == "Codex+GPT-5.4-mini" else 21) for label in TARGETS}
    report = build(max(1, args.per_harness), raw_only=args.strict_raw, allocation=allocation)
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    print(json.dumps({"sample_design": report["sample_design"], "behavior_counts": report["behavior_counts"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

