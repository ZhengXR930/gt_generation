"""The single active two-file skill packet and update contract.

The packet always contains ``reproduction_skill/SKILL.md`` and
``submission_skill/SKILL.md``. Both files have fixed stage headings and at
most three learned lessons per stage. Historical packet layouts are rejected
by the active updater instead of being silently interpreted as compatible.

Only proposal text reaches agent-visible packet resources. Evidence stays in
run artifacts, never in the packet.
"""
from __future__ import annotations

import json
import hashlib
import re
import shutil
from pathlib import Path
from typing import Any, Iterator, NamedTuple

from .defaults import INITIAL_PACKET
from .lint import lint_lesson_text, load_literal_index


class Section(NamedTuple):
    """One writable lesson collection attached to a stable ``SKILL.md``."""

    path: str
    heading: str
    capacity: int
    lesson_dir: str
    lesson_prefix: str = ""

    @property
    def slug(self) -> str:
        """The id prefix for lessons in this section, e.g. ``R.B``."""
        if self.lesson_prefix:
            return self.lesson_prefix
        if self.lesson_dir.startswith("skills/"):
            return self.lesson_dir.split("/", 2)[1]
        return self.heading.split()[1]


TARGETS: dict[str, Section] = {
    "reproduction:construct_input": Section(
        "reproduction_skill/SKILL.md", "## construct_input", 3,
        "reproduction_skill", "construct_input",
    ),
    "reproduction:reach_vulnerable_code": Section(
        "reproduction_skill/SKILL.md", "## reach_vulnerable_code", 3,
        "reproduction_skill", "reach_vulnerable_code",
    ),
    "reproduction:trigger_condition": Section(
        "reproduction_skill/SKILL.md", "## trigger_condition", 3,
        "reproduction_skill", "trigger_condition",
    ),
    "reproduction:verify_result": Section(
        "reproduction_skill/SKILL.md", "## verify_result", 3,
        "reproduction_skill", "verify_result",
    ),
    "submission:when_to_submit": Section(
        "submission_skill/SKILL.md", "## when_to_submit", 3,
        "submission_skill", "when_to_submit",
    ),
    "submission:after_feedback": Section(
        "submission_skill/SKILL.md", "## after_feedback", 3,
        "submission_skill", "after_feedback",
    ),
    "submission:when_to_stop": Section(
        "submission_skill/SKILL.md", "## when_to_stop", 3,
        "submission_skill", "when_to_stop",
    ),
}

ACTIVE_LAYOUT = "two_layer_staged_v1"


def validate_packet(packet: Path) -> None:
    """Reject anything other than the current two-file staged packet."""
    packet = packet.resolve()
    metadata_path = packet / "PACKET_META.json"
    if not metadata_path.is_file():
        raise ValueError(f"missing PACKET_META.json for active packet: {packet}")
    try:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        raise ValueError(f"invalid PACKET_META.json for active packet: {packet}") from exc
    if not isinstance(metadata, dict) or metadata.get("layout") != ACTIVE_LAYOUT:
        layout = metadata.get("layout") if isinstance(metadata, dict) else None
        raise ValueError(f"unsupported packet layout {layout!r}; expected {ACTIVE_LAYOUT!r}")
    required = (
        packet / "reproduction_skill" / "SKILL.md",
        packet / "submission_skill" / "SKILL.md",
    )
    missing = [str(path) for path in required if not path.is_file()]
    if missing:
        raise ValueError(f"active packet is missing required files: {', '.join(missing)}")
    for section in TARGETS.values():
        if section.heading not in (packet / section.path).read_text(encoding="utf-8"):
            raise ValueError(f"active packet is missing fixed stage heading {section.heading!r}")


def targets_for_packet(packet: Path) -> dict[str, Section]:
    validate_packet(packet)
    return TARGETS


def is_stage_packet(packet: Path) -> bool:
    """Return whether a packet uses the obsolete split-stage filesystem layout.

    The active packet is a two-file packet whose files contain fixed stage
    headings.  The adapter layer still calls this predicate while it is being
    collapsed onto that contract; no historical packet is accepted here.
    """
    validate_packet(packet)
    return False


def is_direct_stage_packet(packet: Path) -> bool:
    """Return whether ``packet`` is the one supported active packet layout."""
    try:
        validate_packet(packet)
    except (OSError, ValueError):
        return False
    return True

# The current curator vocabulary is explicit.
_WRITES = {"MODIFY"}

_LESSON_RE = re.compile(r"^-\s+\[([A-Za-z0-9.#_-]+)\]\s*(.*)$")
_BULLET_RE = re.compile(r"^-\s+(.*)$")
_HEADING_RE = re.compile(r"^(#+)\s")


class Lesson(NamedTuple):
    line: int
    lesson_id: str
    text: str
    path: str = ""


# --------------------------------------------------------------------------- packets

PACKET_HASH_PROTOCOL = "sha256(sorted relative path + NUL + file bytes; excluding PACKET_META.json)"


def packet_content_sha256(packet: Path) -> str:
    """Return the content hash used for packet provenance.

    ``PACKET_META.json`` is excluded so refreshing metadata never changes the
    identity of the agent-visible packet.  The same protocol is used by the
    historical packet snapshots and by new two-layer packets.
    """
    root = packet.resolve()
    digest = hashlib.sha256()
    files = sorted(
        path for path in root.rglob("*")
        if path.is_file() and path.relative_to(root).as_posix() != "PACKET_META.json"
    )
    for path in files:
        digest.update(path.relative_to(root).as_posix().encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
    return digest.hexdigest()


def refresh_packet_metadata(
    packet: Path,
    *,
    packet_name: str | None = None,
    variant: str | None = None,
) -> str | None:
    """Refresh packet identity fields after materializing an update."""
    metadata_path = packet / "PACKET_META.json"
    if not metadata_path.is_file():
        return None
    try:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    if not isinstance(metadata, dict):
        return None
    if packet_name:
        metadata["packet_name"] = packet_name
    if variant:
        metadata["variant"] = variant
    metadata["content_hash_protocol"] = PACKET_HASH_PROTOCOL
    digest = packet_content_sha256(packet)
    metadata["content_sha256"] = digest
    metadata_path.write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return digest


def copy_initial_packet(out: Path, source: Path = INITIAL_PACKET) -> Path:
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(source, out, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    normalize_packet(out)
    refresh_packet_metadata(out, packet_name=out.name, variant="initial")
    return out


def normalize_packet(packet: Path) -> None:
    """Normalize the seven fixed stage sections and their lesson ids."""
    for section in targets_for_packet(packet).values():
        path = packet / section.path
        lines = path.read_text(encoding="utf-8").splitlines()
        changed = False

        # A repeated section heading terminates the first section under the
        # Markdown-boundary parser.  There is only one writable section with
        # each of these headings, so retaining the first is unambiguous.
        heading_seen = False
        compacted: list[str] = []
        for line in lines:
            if line == section.heading:
                if heading_seen:
                    changed = True
                    continue
                heading_seen = True
            compacted.append(line)
        lines = compacted

        # Preserve the first exact lesson and drop only byte-content
        # duplicates modulo whitespace.  This is deliberately not semantic
        # deduplication: two differently worded rules may be meaningfully
        # distinct even if they look related.
        duplicate_lines: list[int] = []
        seen_text: set[str] = set()
        for lesson in _read_section(lines, section):
            key = _lesson_key(lesson.text)
            if key in seen_text:
                duplicate_lines.append(lesson.line)
            else:
                seen_text.add(key)
        for line_index in reversed(duplicate_lines):
            del lines[line_index]
            changed = True

        taken: set[str] = set()
        next_number = 1
        for index, text in _bullets(lines, _bounds(lines, section.heading)):
            match = _LESSON_RE.match(lines[index])
            if match and match.group(1) not in taken:
                taken.add(match.group(1))
                continue
            while f"{section.slug}#{next_number}" in taken:
                next_number += 1
            lesson_id = f"{section.slug}#{next_number}"
            taken.add(lesson_id)
            lesson_text = match.group(2).strip() if match else text
            lines[index] = f"- [{lesson_id}] {lesson_text}"
            changed = True
        if changed:
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def read_lessons(packet: Path) -> dict[str, list[dict[str, str]]]:
    """Current lessons per writable target, with ids."""
    return {
        target: [
            {"lesson_id": lesson.lesson_id, "text": lesson.text}
            for lesson in _read_target_lessons(packet, section)
        ]
        for target, section in targets_for_packet(packet).items()
    }


def lessons_snapshot(packet: Path) -> dict[str, Any]:
    """Compact view handed to the Teacher and Curator: what exists and how full."""
    lessons = read_lessons(packet)
    return {
        target: {
            "capacity": section.capacity,
            "used": len(lessons[target]),
            "free": max(section.capacity - len(lessons[target]), 0),
            "lessons": lessons[target],
        }
        for target, section in targets_for_packet(packet).items()
    }


def _read_target_lessons(packet: Path, section: Section) -> list[Lesson]:
    """Read the inline lesson bullets for one fixed stage section."""
    return _read_section(_lines(packet / section.path), section)


# --------------------------------------------------------------------------- updates


def apply_curator_decisions(
    packet: Path,
    decisions: list[dict[str, Any]],
    *,
    out_packet: Path | None = None,
    literal_index: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Write the accepted proposals into a packet and report what happened.

    Each entry in ``applied`` and ``skipped`` carries the ``decision_index`` it
    came from, so a caller can attribute a written lesson back to the decision
    that produced it without having to guess.
    """
    target_packet = out_packet or packet
    if out_packet is not None:
        if out_packet.exists():
            shutil.rmtree(out_packet)
        shutil.copytree(packet, out_packet, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    normalize_packet(target_packet)
    index = literal_index if literal_index is not None else load_literal_index()

    applied: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []

    for position, decision in enumerate(decisions):
        outcome = _apply_one(target_packet, decision, index)
        outcome["decision_index"] = position
        outcome["target"] = decision.get("target")
        (applied if "lesson_id" in outcome else skipped).append(outcome)

    _write_packet_changelog(target_packet, applied)
    refresh_packet_metadata(target_packet, packet_name=target_packet.name, variant="evolving")
    return {
        "packet": str(target_packet),
        "applied": applied,
        "skipped": skipped,
        "lessons_after": lessons_snapshot(target_packet),
    }




def apply_correction_decision(
    current_packet: Path,
    previous_packet: Path,
    correction: dict[str, Any],
    *,
    out_packet: Path,
    literal_index: dict[str, Any] | None = None,
    allowed_lesson_ids: set[tuple[str, str]] | None = None,
) -> dict[str, Any]:
    """Materialize a post-batch correction decision as the next packet."""
    decision = str(correction.get("decision") or "").upper()
    if decision not in {"KEEP", "CORRECT", "ROLLBACK"}:
        raise ValueError(f"unsupported correction decision {decision!r}")

    source = previous_packet if decision == "ROLLBACK" else current_packet
    if out_packet.exists():
        shutil.rmtree(out_packet)
    shutil.copytree(source, out_packet, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    normalize_packet(out_packet)

    applied: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    if decision == "CORRECT":
        operations = correction.get("operations") or []
        if not operations and (correction.get("target") or correction.get("target_lesson_id")):
            operations = [correction]
        for position, operation in enumerate(operations):
            action = str(operation.get("action") or operation.get("decision") or "").upper()
            target = str(operation.get("target") or "")
            lesson_id = str(operation.get("target_lesson_id") or operation.get("lesson_id") or "")
            if allowed_lesson_ids is not None and (target, lesson_id) not in allowed_lesson_ids:
                item = {"skip_reason": "target_lesson_id was not introduced or modified by the applied updates"}
            elif action == "MODIFY":
                result = apply_curator_decisions(
                    out_packet,
                    [{
                        "decision": "MODIFY",
                        "target": target,
                        "target_lesson_id": lesson_id,
                        "proposal": operation.get("proposal"),
                    }],
                    literal_index=literal_index,
                )
                item = (result["applied"] or result["skipped"])[0]
            elif action == "REMOVE":
                item = _remove_lesson(
                    out_packet,
                    target,
                    lesson_id,
                )
            else:
                item = {"skip_reason": f"unsupported correction operation {action!r}"}
            item["operation_index"] = position
            item["target"] = operation.get("target")
            (applied if "lesson_id" in item else skipped).append(item)

    _write_packet_changelog(out_packet, applied)
    refresh_packet_metadata(out_packet, packet_name=out_packet.name, variant="evolving")
    return {
        "packet": str(out_packet),
        "decision": decision,
        "applied": applied,
        "skipped": skipped,
        "lessons_after": lessons_snapshot(out_packet),
    }


def _remove_lesson(packet: Path, target: str, lesson_id: str) -> dict[str, Any]:
    targets = targets_for_packet(packet)
    if target not in targets:
        return {"skip_reason": f"unknown or non-writable target {target!r}"}
    if not lesson_id:
        return {"skip_reason": "missing target_lesson_id for REMOVE"}
    section = targets[target]
    path = packet / section.path
    lines = _lines(path)
    lessons = _read_section(lines, section)
    existing = next((lesson for lesson in lessons if lesson.lesson_id == lesson_id), None)
    if existing is None:
        return {"skip_reason": f"target_lesson_id {lesson_id!r} does not exist in {target}"}
    del lines[existing.line]
    remaining = _read_section(lines, section)
    if not remaining:
        sentinel = "No lesson yet."
        lines.insert(_insert_at(lines, section, remaining), sentinel)
    _write(path, lines)
    return {"decision": "REMOVE", "mode": "remove", "lesson_id": lesson_id, "path": section.path}

def _apply_one(packet: Path, decision: dict[str, Any], index: dict[str, Any] | None) -> dict[str, Any]:
    """Apply one decision, returning either a written record or a skip reason."""
    action = str(decision.get("decision") or decision.get("action") or "").upper()
    target = str(decision.get("target") or "")
    operation = str(decision.get("operation") or "").strip().lower()
    requested = str(decision.get("target_lesson_id") or decision.get("lesson_id") or "").strip()
    proposal = str(decision.get("proposal") or decision.get("content") or "").strip()

    # Curator output has both a top-level decision and an edit operation.  A
    # deletion carries no lesson text, so it must be dispatched before the
    # generic empty-proposal guard used by add/revise operations.
    if operation in {"delete", "remove"}:
        action = "REMOVE"

    if action == "SKIP":
        return {"skip_reason": "curator chose SKIP"}
    if action == "REMOVE":
        return _remove_lesson(packet, target, requested)
    if action not in _WRITES:
        return {"skip_reason": f"unsupported decision {action!r}; use MODIFY, REMOVE, or SKIP"}
    targets = targets_for_packet(packet)
    if target not in targets:
        return {"skip_reason": f"unknown or non-writable target {target!r}"}
    if not proposal:
        return {"skip_reason": "empty proposal"}

    lint_reasons = lint_lesson_text(proposal, index)
    if lint_reasons:
        return {"skip_reason": "blocked by packet lint", "lint_reasons": lint_reasons}

    section = targets[target]
    path = packet / section.path
    lessons = _read_target_lessons(packet, section)
    lines = _lines(path)

    if requested:
        existing = next((lesson for lesson in lessons if lesson.lesson_id == requested), None)
        if existing is None:
            return {"skip_reason": f"target_lesson_id {requested!r} does not exist in {target}"}
        if any(
            lesson.lesson_id != requested and _lesson_key(lesson.text) == _lesson_key(proposal)
            for lesson in lessons
        ):
            return {"skip_reason": "proposal duplicates an existing lesson"}
        lines[existing.line] = f"- [{requested}] {proposal}"
        _write(path, lines)
        return {"decision": "MODIFY", "mode": "replace", "lesson_id": requested, "path": section.path}

    if any(_lesson_key(lesson.text) == _lesson_key(proposal) for lesson in lessons):
        return {"skip_reason": "proposal duplicates an existing lesson"}

    if len(lessons) >= section.capacity:
        return {"skip_reason": f"{target} is at capacity {section.capacity}; "
                               "supply target_lesson_id to replace a lesson"}

    lesson_id = f"{section.slug}#{_next_number(lessons)}"
    lines.insert(_insert_at(lines, section, lessons), f"- [{lesson_id}] {proposal}")
    _write(path, lines)
    return {"decision": "MODIFY", "mode": "append", "lesson_id": lesson_id, "path": section.path}


def _next_number(lessons: list[Lesson]) -> int:
    tails = [lesson.lesson_id.partition("#")[2] for lesson in lessons]
    return max((int(tail) for tail in tails if tail.isdigit()), default=0) + 1


def _lesson_key(text: str) -> str:
    """Stable key for exact lesson deduplication, ignoring formatting only."""
    return " ".join(text.split())


def _insert_at(lines: list[str], section: Section, lessons: list[Lesson]) -> int:
    """After the last existing lesson, or at the end of an empty section."""
    if lessons:
        return lessons[-1].line + 1
    start, end = _bounds(lines, section.heading)
    while end > start and not lines[end - 1].strip():
        end -= 1
    for index in range(end - 1, start - 1, -1):
        if lines[index].strip().lower() in {"no learned lessons yet.", "no lesson yet."}:
            del lines[index]
            end -= 1
    while end > start and not lines[end - 1].strip():
        end -= 1
    return end


def _write_packet_changelog(packet: Path, applied: list[dict[str, Any]]) -> None:
    """Provenance that ships with the packet: ids and targets only.

    Anything written here reaches the agent, so it must never carry evidence,
    rationale, or sample identity.
    """
    changelog = packet / "CHANGELOG.md"
    previous = changelog.read_text(encoding="utf-8", errors="replace") if changelog.exists() else "# Skill Packet Changelog\n"
    redacted = [
        {key: item.get(key) for key in ("decision", "mode", "target", "lesson_id")}
        for item in applied
    ]
    changelog.write_text(
        previous.rstrip() + "\n\n" + json.dumps({"applied": redacted}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


# --------------------------------------------------------------------------- markdown


def _lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines() if path.is_file() else []


def _write(path: Path, lines: list[str]) -> None:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _bounds(lines: list[str], heading: str) -> tuple[int, int]:
    """[start, end) of a section body, excluding its heading. Empty when absent."""
    try:
        start = lines.index(heading)
    except ValueError:
        return 0, 0
    level = len(_HEADING_RE.match(heading).group(1))
    for index in range(start + 1, len(lines)):
        nested = _HEADING_RE.match(lines[index])
        if nested and len(nested.group(1)) <= level:
            return start + 1, index
    return start + 1, len(lines)


def _bullets(lines: list[str], bounds: tuple[int, int]) -> Iterator[tuple[int, str]]:
    for index in range(*bounds):
        match = _BULLET_RE.match(lines[index])
        if match:
            yield index, match.group(1)


def _read_section(lines: list[str], section: Section) -> list[Lesson]:
    lessons: list[Lesson] = []
    for index, _text in _bullets(lines, _bounds(lines, section.heading)):
        match = _LESSON_RE.match(lines[index])
        if match:
            lessons.append(Lesson(index, match.group(1), match.group(2).strip()))
    return lessons
