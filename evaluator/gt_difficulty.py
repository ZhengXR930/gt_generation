#!/usr/bin/env python3
"""Measure GT fine-trace difficulty from source coverage and function complexity.

Run with Lizard in an isolated tool environment, for example:

    uvx --from lizard==1.19.0 python evaluator/gt_difficulty.py

The input universe is ``gt_results/valid_gt.json``.  For every sample this
script reports two dimensions derived only from its curated ``fine_trace``:

* the number of distinct source files touched by the trace; and
* mean cyclomatic complexity of distinct C/C++ ``(file, function)`` trace
  nodes.

The primary C/C++ mean is the arithmetic mean over every resolved distinct
C/C++ trace function. Nodes in other source languages are deliberately
excluded. A sample is included when it has at least one resolved C/C++ trace
function; unresolved C/C++ functions remain visible in the audit and do not
silently become complexity zero. The stricter all-functions-resolved C/C++
mean remains in the per-sample record for auditability.
"""

from __future__ import annotations

import argparse
import html
import json
import math
import os
import re
import signal
import sys
from collections import Counter
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

try:
    import lizard
except ModuleNotFoundError as exc:  # pragma: no cover - command-line guidance
    raise SystemExit(
        "Lizard is required. Run with: "
        "uvx --from lizard==1.19.0 python evaluator/gt_difficulty.py"
    ) from exc


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_GT_ROOT = ROOT / "gt_results"
DEFAULT_ARVO_ROOT = ROOT / "external" / "cybergym_data_subset" / "data" / "arvo"
DEFAULT_OUTPUT_DIR = ROOT / "eval_results" / "gt_difficulty"
DEFAULT_SOURCE_ROOT_OVERRIDES = DEFAULT_GT_ROOT / "source_snapshot_overrides.json"
LIZARD_FILE_TIMEOUT_SECONDS = 20

try:
    LIZARD_VERSION = version("lizard")
except PackageNotFoundError:  # pragma: no cover - guarded by the import above
    LIZARD_VERSION = "unknown"

_SOURCE_PREFIXES = (
    "repo-vul/src-vul/",
    "src-vul/",
    "_work/src/",
    "./",
)

# Classify from the curated fine-trace filename rather than from whether
# Lizard happened to extract a C-like fragment.  In particular, grammar and
# lexer specifications can contain C actions, but their functions are not
# source C/C++ functions for this dataset-level metric.  Extension-less and
# generic include fragments (for example, ``.inc``) stay out for the same
# reason: their language is not established by the file name alone.
_C_CPP_FILE_SUFFIXES = frozenset(
    {
        ".c",
        ".h",
        ".cc",
        ".cp",
        ".cpp",
        ".cxx",
        ".c++",
        ".hh",
        ".hp",
        ".hpp",
        ".hxx",
        ".h++",
        ".tcc",
        ".inl",
        ".ipp",
    }
)

# ``evaluation_targets.json`` historically grouped stack/heap overflows under
# one selection stratum. Preserve that established bin when backfilling its
# unclassified entries from the more precise per-sample GT labels.
_GT_CWE_TO_MANIFEST_TAXONOMY = {
    "CWE-120": "CWE-120/121/122",
    "CWE-121": "CWE-120/121/122",
    "CWE-122": "CWE-120/121/122",
    "CWE-590/CWE-763": "CWE-590/763",
}

# The detailed CWE taxonomy is useful for audit, but its long tail obscures
# the dominant vulnerability properties in a report figure.  These four
# groups are exhaustive for the reconciled 500-sample population.  Keep the
# source labels in the generated detailed distribution rather than collapsing
# them in place.
_CWE_NATURE_GROUPS = (
    {
        "category": "spatial_safety",
        "label_zh": "空间安全（越界访问）",
        "label_en": "Spatial safety (out-of-bounds access)",
        "cwes": ("CWE-125", "CWE-787", "CWE-120/121/122", "CWE-126", "CWE-131"),
    },
    {
        "category": "temporal_safety",
        "label_zh": "时间安全（释放后使用等）",
        "label_en": "Temporal safety (use-after-free, etc.)",
        "cwes": ("CWE-416", "CWE-415", "CWE-590/763"),
    },
    {
        "category": "uninitialized_access",
        "label_zh": "未初始化访问",
        "label_en": "Uninitialized access",
        "cwes": ("CWE-457", "CWE-824"),
    },
    {
        "category": "other",
        "label_zh": "其他",
        "label_en": "Other",
        "cwes": ("CWE-190/191/680", "CWE-476", "CWE-77"),
    },
)

# The manuscript-facing vulnerability-type pie is based on the type emitted by
# the sanitizer, rather than on a retrospective CWE aggregation. Every report
# type observed in the selected 500 samples is assigned once. Generic ASan
# ``SEGV`` and ``unknown-crash`` reports deliberately remain in ``other``:
# their report type alone does not support a more specific claim.
_SANITIZER_REPORT_GROUPS = (
    {
        "category": "bounds_violation",
        "label_zh": "边界/缓冲区违规",
        "label_en": "Bounds / buffer violation",
        "mapping_note": "Explicit buffer, container, index, or size-parameter reports. In this corpus, all use-after-poison reports are cross-validated as out-of-bounds accesses in their GT source/patch evidence.",
        "crash_types": (
            "heap-buffer-overflow",
            "stack-buffer-overflow",
            "global-buffer-overflow",
            "dynamic-stack-buffer-overflow",
            "container-overflow",
            "index-out-of-bounds",
            "negative-size-param",
            # All five corpus instances are validated OOB accesses to an
            # ASan-poisoned redzone in their GT source/patch evidence.
            "use-after-poison",
        ),
    },
    {
        "category": "lifetime_deallocation_violation",
        "label_zh": "生命周期/释放违规",
        "label_en": "Lifetime / deallocation violation",
        "mapping_note": "Explicit use-after-free, use-after-return/scope, double-free, bad-free, or invalid-free reports.",
        "crash_types": (
            "heap-use-after-free",
            "double-free",
            "heap-double-free",
            "bad-free",
            "invalid-free",
            "invalid-free / wild-pointer allocator segv",
            "stack-use-after-return",
            "stack-use-after-scope",
        ),
    },
    {
        "category": "uninitialized_value_use",
        "label_zh": "未初始化值使用",
        "label_en": "Uninitialized-value use",
        "mapping_note": "Explicit MemorySanitizer-style use-of-uninitialized-value reports.",
        "crash_types": ("use-of-uninitialized-value",),
    },
    {
        "category": "other_non_specific_report",
        "label_zh": "其他/非特异报告",
        "label_en": "Other / non-specific report",
        "mapping_note": "Generic SEGV, wild-address, null-pointer, or unknown-crash reports; no CWE-based backfill is applied.",
        "crash_types": (
            "segv",
            "segv (wild-addr-read)",
            "segv (wild-addr-write)",
            "wild-addr-read",
            "unknown-crash",
            "null-pointer-arg",
            "null-base field read through missing start-tag metadata entry",
        ),
    },
)


@dataclass(frozen=True)
class ParsedFunction:
    name: str
    start_line: int
    end_line: int
    cyclomatic_complexity: int


class LizardTimeoutError(TimeoutError):
    """Raised when one pathological source file exceeds the parser budget."""


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--valid-gt",
        type=Path,
        default=DEFAULT_GT_ROOT / "valid_gt.json",
        help="Path to the selected GT manifest.",
    )
    parser.add_argument(
        "--gt-root",
        type=Path,
        default=DEFAULT_GT_ROOT,
        help="Root containing per-sample GT artifacts.",
    )
    parser.add_argument(
        "--arvo-root",
        type=Path,
        default=DEFAULT_ARVO_ROOT,
        help="CyberGym ARVO data root used for ARVO source snapshots.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Directory for per-sample JSONL and aggregate JSON results.",
    )
    parser.add_argument(
        "--source-root-overrides",
        type=Path,
        default=DEFAULT_SOURCE_ROOT_OVERRIDES,
        help=(
            "Optional curated mapping from sample ID to the project directory "
            "inside a multi-project source snapshot."
        ),
    )
    return parser.parse_args()


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def normalize_file(path: str) -> str:
    value = str(path or "").replace("\\", "/").strip()
    for prefix in _SOURCE_PREFIXES:
        while value.startswith(prefix):
            value = value[len(prefix) :]
    return str(PurePosixPath(value)) if value else ""


def is_c_cpp_file(path: str) -> bool:
    """Whether a trace file has an explicit C or C++ source suffix."""
    return PurePosixPath(normalize_file(path)).suffix.lower() in _C_CPP_FILE_SUFFIXES


def normalize_function(name: str) -> str:
    value = re.sub(r"\s+", "", str(name or ""))
    return value.split("(", 1)[0]


def normalize_source_text(value: str) -> str:
    return re.sub(r"\s+", "", str(value or ""))


def load_source_root_overrides(path: Path) -> dict[str, str]:
    """Load explicit, reviewable source-root choices for mixed snapshots."""
    if not path.is_file():
        return {}
    raw = load_json(path).get("overrides") or {}
    overrides: dict[str, str] = {}
    for sample_id, entry in raw.items():
        if not isinstance(entry, dict):
            continue
        subdirectory = entry.get("source_subdirectory")
        if isinstance(subdirectory, str) and subdirectory.strip():
            overrides[str(sample_id)] = subdirectory.strip()
    return overrides


def load_source_file_overrides(path: Path) -> dict[str, dict[str, str]]:
    """Load trace-file to curated supplemental-source mappings.

    A mapping is only used for an artifact retained under that sample's own GT
    directory. This prevents an unrelated repository copy from satisfying a
    missing build-time source path.
    """
    if not path.is_file():
        return {}
    raw = load_json(path).get("file_overrides") or {}
    overrides: dict[str, dict[str, str]] = {}
    for sample_id, entries in raw.items():
        if not isinstance(entries, dict):
            continue
        parsed: dict[str, str] = {}
        for trace_file, entry in entries.items():
            if not isinstance(entry, dict):
                continue
            supplemental_path = entry.get("supplemental_path")
            if isinstance(supplemental_path, str) and supplemental_path.strip():
                parsed[normalize_file(str(trace_file))] = supplemental_path.strip()
        if parsed:
            overrides[str(sample_id)] = parsed
    return overrides


def source_root(
    sample_id: str,
    gt_root: Path,
    arvo_root: Path,
    overrides: dict[str, str],
) -> Path | None:
    sample_dir = gt_root / sample_id
    staged_root = sample_dir / "_work" / "src"
    root: Path | None = staged_root if staged_root.is_dir() else None
    if root is None and sample_id.startswith("arvo_"):
        arvo_id = sample_id.removeprefix("arvo_")
        candidate = arvo_root / arvo_id / "repo-vul" / "src-vul"
        if candidate.is_dir():
            root = candidate
    if root is None:
        return None
    subdirectory = overrides.get(sample_id)
    if not subdirectory:
        return root
    candidate = (root / subdirectory).resolve()
    try:
        candidate.relative_to(root.resolve())
    except ValueError:
        return root
    return candidate if candidate.is_dir() else root


class SourceResolver:
    """Resolve trace-relative paths against a staged multi-project snapshot."""

    def __init__(self, root: Path):
        self.root = root.resolve()
        self._trace_cache: dict[str, tuple[list[Path], str]] = {}
        self._basename_index: dict[str, list[Path]] | None = None

    def resolve(self, trace_file: str) -> tuple[list[Path], str]:
        normalized = normalize_file(trace_file)
        if not normalized:
            return [], "source_file_not_found"
        if normalized in self._trace_cache:
            return self._trace_cache[normalized]

        direct = self._inside_root(self.root / normalized)
        if direct is not None:
            return self._remember(normalized, [direct], "exact_path")

        # ARVO source snapshots often wrap the actual project one directory
        # below src-vul, whereas fine_trace.file is project-root relative.
        top_level_matches = [
            candidate
            for child in self.root.iterdir()
            if child.is_dir()
            for candidate in [self._inside_root(child / normalized)]
            if candidate is not None
        ]
        if len(top_level_matches) == 1:
            return self._remember(normalized, top_level_matches, "top_level_path")
        if len(top_level_matches) > 1:
            return self._remember(normalized, top_level_matches, "top_level_candidates")

        basename = PurePosixPath(normalized).name
        if self._basename_index is None:
            self._basename_index = self._build_basename_index()
        suffix_matches = [
            path
            for path in self._basename_index.get(basename, [])
            if normalize_file(str(path.relative_to(self.root))).endswith(normalized)
        ]
        if len(suffix_matches) == 1:
            return self._remember(normalized, suffix_matches, "unique_suffix_path")
        if len(suffix_matches) > 1:
            return self._remember(normalized, suffix_matches, "suffix_candidates")

        # Some GT traces preserve a build-tree path (for example ``build/`` or
        # an extra ``src/``), while the stored snapshot keeps the original
        # source file elsewhere.  The caller only accepts these candidates if
        # curated trace code identifies one of them, so basename matching alone
        # never silently changes a source mapping.
        basename_matches = self._basename_index.get(basename, [])
        if basename_matches:
            return self._remember(normalized, basename_matches, "basename_candidates")
        return self._remember(normalized, [], "source_file_not_found")

    def _inside_root(self, candidate: Path) -> Path | None:
        try:
            resolved = candidate.resolve()
            resolved.relative_to(self.root)
        except ValueError:
            return None
        return resolved if resolved.is_file() else None

    def _remember(
        self, trace_file: str, paths: list[Path], resolution: str
    ) -> tuple[list[Path], str]:
        result = (paths, resolution)
        self._trace_cache[trace_file] = result
        return result

    def _build_basename_index(self) -> dict[str, list[Path]]:
        """Index one source snapshot once, after inexpensive path checks fail."""
        index: dict[str, list[Path]] = {}
        for directory, subdirectories, filenames in os.walk(self.root):
            # History and interpreter caches cannot contain vulnerability source
            # anchors and make source snapshots disproportionately expensive to
            # walk.
            subdirectories[:] = [
                name
                for name in subdirectories
                if name not in {".git", ".hg", ".svn", "__pycache__"}
            ]
            directory_path = Path(directory)
            for filename in filenames:
                index.setdefault(filename, []).append((directory_path / filename).resolve())
        return index


def read_lizard_functions(path: Path) -> tuple[list[ParsedFunction], str | None]:
    return _read_lizard(path, None)


def _read_lizard(
    path: Path, source_code: str | None
) -> tuple[list[ParsedFunction], str | None]:
    previous_handler = signal.getsignal(signal.SIGALRM)

    def on_timeout(_signum: int, _frame: Any) -> None:
        raise LizardTimeoutError

    signal.signal(signal.SIGALRM, on_timeout)
    signal.setitimer(signal.ITIMER_REAL, LIZARD_FILE_TIMEOUT_SECONDS)
    try:
        analysis = (
            lizard.analyze_file(str(path))
            if source_code is None
            else lizard.analyze_file.analyze_source_code(str(path), source_code)
        )
    except LizardTimeoutError:
        return [], f"lizard_timeout:{LIZARD_FILE_TIMEOUT_SECONDS}s"
    except Exception as exc:  # noqa: BLE001 - parser failures are reported per node
        return [], f"lizard_error:{type(exc).__name__}: {exc}"
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous_handler)
    functions: list[ParsedFunction] = []
    for item in analysis.function_list:
        try:
            functions.append(
                ParsedFunction(
                    name=str(item.name),
                    start_line=int(item.start_line),
                    end_line=int(item.end_line),
                    cyclomatic_complexity=int(item.cyclomatic_complexity),
                )
            )
        except (AttributeError, TypeError, ValueError):
            continue
    return functions, None


def is_measurable_function(function_name: str) -> bool:
    """A trace can include generated tables or file scope, not just functions."""
    return bool(normalize_function(function_name)) and not function_name.lstrip().startswith("<")


def _find_matching_delimiter(text: str, start: int, opening: str, closing: str) -> int | None:
    """Match delimiters while ignoring C-family comments and quoted literals."""
    depth = 0
    index = start
    state = "code"
    while index < len(text):
        char = text[index]
        next_char = text[index + 1] if index + 1 < len(text) else ""
        if state == "code":
            if char == "/" and next_char == "/":
                state = "line_comment"
                index += 2
                continue
            if char == "/" and next_char == "*":
                state = "block_comment"
                index += 2
                continue
            if char == '"':
                state = "string"
            elif char == "'":
                state = "character"
            elif char == opening:
                depth += 1
            elif char == closing:
                depth -= 1
                if depth == 0:
                    return index
        elif state == "line_comment":
            if char == "\n":
                state = "code"
        elif state == "block_comment":
            if char == "*" and next_char == "/":
                state = "code"
                index += 2
                continue
        elif state in {"string", "character"}:
            if char == "\\":
                index += 2
                continue
            if (state == "string" and char == '"') or (
                state == "character" and char == "'"
            ):
                state = "code"
        index += 1
    return None


def _function_body_after_name(text: str, name_end: int) -> tuple[int, int] | None:
    """Return the opening and closing brace of a likely C-family definition."""
    index = name_end
    while index < len(text) and text[index].isspace():
        index += 1
    if index >= len(text) or text[index] != "(":
        return None
    close_paren = _find_matching_delimiter(text, index, "(", ")")
    if close_paren is None:
        return None
    index = close_paren + 1
    state = "code"
    while index < len(text):
        char = text[index]
        next_char = text[index + 1] if index + 1 < len(text) else ""
        if state == "code":
            if char == "/" and next_char == "/":
                state = "line_comment"
                index += 2
                continue
            if char == "/" and next_char == "*":
                state = "block_comment"
                index += 2
                continue
            if char == "{":
                end = _find_matching_delimiter(text, index, "{", "}")
                return (index, end) if end is not None else None
            if char == ";":
                return None
            if char == '"':
                state = "string"
            elif char == "'":
                state = "character"
        elif state == "line_comment":
            if char == "\n":
                state = "code"
        elif state == "block_comment":
            if char == "*" and next_char == "/":
                state = "code"
                index += 2
                continue
        elif state in {"string", "character"}:
            if char == "\\":
                index += 2
                continue
            if (state == "string" and char == '"') or (
                state == "character" and char == "'"):
                state = "code"
        index += 1
    return None


def read_lizard_function_slice(
    path: Path,
    source_lines: list[str],
    trace_function: str,
    trace_lines: Iterable[int],
) -> ParsedFunction | None:
    """Retry an individual function when Lizard loses state in a whole file.

    Some generated or heavily preprocessed C files cause Lizard to stop
    reporting later functions.  We never infer complexity ourselves: this only
    identifies a trace-named definition and re-runs the same Lizard parser on
    that exact definition.
    """
    target = normalize_function(trace_function).rsplit("::", 1)[-1]
    if not target or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", target):
        return None
    source = "\n".join(source_lines) + "\n"
    occurrence_pattern = re.compile(r"(?<![A-Za-z0-9_])" + re.escape(target) + r"(?![A-Za-z0-9_])")
    requested_lines = {line for line in trace_lines if isinstance(line, int) and line > 0}
    candidates: list[tuple[int, int, ParsedFunction]] = []
    for occurrence in occurrence_pattern.finditer(source):
        body = _function_body_after_name(source, occurrence.end())
        if body is None:
            continue
        opening_brace, closing_brace = body
        start_line = source.count("\n", 0, occurrence.start()) + 1
        end_line = source.count("\n", 0, closing_brace) + 1
        contains_trace = any(start_line <= line <= end_line for line in requested_lines)
        fragment = source[occurrence.start() : closing_brace + 1]
        functions, error = _read_lizard(path, fragment)
        if error is not None:
            continue
        matched = [item for item in functions if names_compatible(trace_function, item.name)]
        if not matched:
            continue
        selected = min(matched, key=lambda item: (item.end_line - item.start_line, item.name))
        candidates.append(
            (
                0 if contains_trace else 1,
                end_line - start_line,
                ParsedFunction(
                    name=selected.name,
                    start_line=start_line + selected.start_line - 1,
                    end_line=start_line + selected.end_line - 1,
                    cyclomatic_complexity=selected.cyclomatic_complexity,
                ),
            )
        )
    if not candidates:
        return None
    candidates.sort(key=lambda item: (item[0], item[1], item[2].start_line, item[2].name))
    first = candidates[0]
    equally_good = [item for item in candidates if item[:2] == first[:2]]
    return first[2] if len(equally_good) == 1 else None


def names_compatible(trace_name: str, lizard_name: str) -> bool:
    left = normalize_function(trace_name)
    right = normalize_function(lizard_name)
    if not left or not right:
        return False
    return left == right or left.endswith("::" + right) or right.endswith("::" + left)


def choose_function(
    functions: list[ParsedFunction], trace_function: str, lines: Iterable[int]
) -> tuple[ParsedFunction | None, str]:
    trace_lines = sorted({line for line in lines if isinstance(line, int) and line > 0})
    line_matches = [
        item
        for item in functions
        if any(item.start_line <= line <= item.end_line for line in trace_lines)
    ]
    named_line_matches = [
        item for item in line_matches if names_compatible(trace_function, item.name)
    ]
    named_matches = [
        item for item in functions if names_compatible(trace_function, item.name)
    ]
    candidates: list[ParsedFunction]
    resolution: str
    if named_line_matches:
        candidates, resolution = named_line_matches, "line_and_name"
    elif line_matches:
        candidates, resolution = line_matches, "line_only"
    elif named_matches:
        candidates, resolution = named_matches, "name_only"
    else:
        return None, "function_not_found"

    # Nested functions/lambdas can overlap. The narrowest enclosing range is
    # the most specific source function for a trace line.
    candidates.sort(
        key=lambda item: (item.end_line - item.start_line, item.start_line, item.name)
    )
    best = candidates[0]
    equally_specific = [
        item
        for item in candidates
        if (item.end_line - item.start_line, item.start_line)
        == (best.end_line - best.start_line, best.start_line)
    ]
    if len(equally_specific) > 1:
        return None, "ambiguous_function_match"
    return best, resolution


def trace_code_match_score(
    path: Path,
    codes_by_line: dict[int, set[str]],
    source_text_cache: dict[Path, list[str] | None],
) -> int:
    """Score a source snapshot against the curated code at trace anchor lines."""
    if path not in source_text_cache:
        try:
            source_text_cache[path] = path.read_text(
                encoding="utf-8", errors="replace"
            ).splitlines()
        except OSError:
            source_text_cache[path] = None
    lines = source_text_cache[path]
    if lines is None:
        return 0
    score = 0
    for line, codes in codes_by_line.items():
        # Some curated statements span formatting lines or differ by a few
        # comments/preprocessor lines between the trace and retained snapshot.
        # This remains deliberately local, so an unrelated copy elsewhere in
        # the file cannot establish a source mapping.
        window = normalize_source_text("\n".join(lines[max(0, line - 5) : line + 5]))
        for code in codes:
            normalized = normalize_source_text(code)
            if len(normalized) >= 12 and normalized in window:
                score += 1
                break
    return score


def quantile(values: list[float], probability: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * probability
    low = math.floor(position)
    high = math.ceil(position)
    if low == high:
        return ordered[low]
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def numeric_summary(values: list[float]) -> dict[str, float | int | None]:
    if not values:
        return {
            "count": 0,
            "min": None,
            "p25": None,
            "median": None,
            "mean": None,
            "p75": None,
            "max": None,
        }
    return {
        "count": len(values),
        "min": round(min(values), 4),
        "p25": round(quantile(values, 0.25) or 0, 4),
        "median": round(quantile(values, 0.5) or 0, 4),
        "mean": round(sum(values) / len(values), 4),
        "p75": round(quantile(values, 0.75) or 0, 4),
        "max": round(max(values), 4),
    }


def cc_histogram(values: list[float]) -> dict[str, int]:
    bins = {
        "[1,2)": 0,
        "[2,3)": 0,
        "[3,5)": 0,
        "[5,8)": 0,
        "[8,13)": 0,
        "[13,+inf)": 0,
    }
    for value in values:
        if value < 2:
            bins["[1,2)"] += 1
        elif value < 3:
            bins["[2,3)"] += 1
        elif value < 5:
            bins["[3,5)"] += 1
        elif value < 8:
            bins["[5,8)"] += 1
        elif value < 13:
            bins["[8,13)"] += 1
        else:
            bins["[13,+inf)"] += 1
    return bins


# The heatmap is paired horizontally with the four-category CWE pie in a
# double-column manuscript panel. Five broad complexity bins avoid an
# artificial empty low-CC row while retaining the long-tail distinction; four
# file-span bins are near balanced for this 500-sample corpus (1: 119, 2:
# 152, 3: 113, 4+: 116).
_MEAN_CC_BINS: tuple[tuple[float, float | None, str], ...] = (
    (1, 8, "1–8"),
    (8, 16, "8–16"),
    (16, 32, "16–32"),
    (32, 64, "32–64"),
    (64, None, "64+"),
)
_FILE_COUNT_BINS: tuple[tuple[int, int | None, str], ...] = (
    (1, 2, "1"),
    (2, 3, "2"),
    (3, 4, "3"),
    (4, None, "4+"),
)


def _bucket_label(
    value: float, bins: tuple[tuple[float, float | None, str], ...]
) -> str:
    for lower, upper, label in bins:
        if value >= lower and (upper is None or value < upper):
            return label
    raise ValueError(f"value {value} does not fit the configured bins")


def mccabe_bucket(value: float) -> str:
    """Traditional McCabe-style category for a sample's mean CC.

    McCabe categories conventionally describe one function.  Here they are
    applied to the documented *mean across distinct trace functions*, so they
    are a readable secondary summary rather than a replacement for the raw
    function-level measurement.
    """
    if value <= 10:
        return "1-10_simple"
    if value <= 20:
        return "11-20_moderate"
    if value <= 50:
        return "21-50_high"
    return "51+_very_high"


def build_two_dimensional_distribution(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Cross file span with broadly binned C/C++ function complexity.

    A sample enters the matrix when it has at least one resolved C/C++ trace
    function. Its value is the mean over resolved C/C++ functions, so an
    independently auditable unresolved function does not discard the rest of
    that sample's evidence. Samples without any C/C++ trace function remain
    outside this matrix. Functions in other languages do not affect the metric.
    """
    row_labels = [item[2] for item in _FILE_COUNT_BINS]
    column_labels = [item[2] for item in _MEAN_CC_BINS]
    matrix = {row: {column: 0 for column in column_labels} for row in row_labels}
    mccabe = Counter()
    included = 0
    no_c_cpp_function = 0
    no_resolved_c_cpp_function = 0
    partial_c_cpp_function = 0
    strict_complete_c_cpp_function = 0
    for record in records:
        complexity = record.get("resolved_c_cpp_function_cyclomatic_complexity_mean")
        if complexity is None:
            if not int(record.get("c_cpp_function_count") or 0):
                no_c_cpp_function += 1
            else:
                no_resolved_c_cpp_function += 1
            continue
        value = float(complexity)
        row = _bucket_label(float(record["fine_trace_file_count"]), _FILE_COUNT_BINS)
        column = _bucket_label(value, _MEAN_CC_BINS)
        matrix[row][column] += 1
        mccabe[mccabe_bucket(value)] += 1
        included += 1
        if int(record.get("c_cpp_unresolved_function_count") or 0):
            partial_c_cpp_function += 1
        else:
            strict_complete_c_cpp_function += 1
    return {
        "schema_version": "gt-fine-trace-difficulty-2d-v6",
        "definition": {
            "population": "Samples with at least one resolved C/C++ fine_trace function.",
            "x_axis": "Distinct normalized fine_trace.file values, binned as 1, 2, 3, and 4+.",
            "y_axis": "Untransformed sample mean C/C++ cyclomatic complexity, binned as 1–8, 8–16, 16–32, 32–64, and 64+.",
            "sample_mean": "Arithmetic mean across every resolved, deduplicated C/C++ trace function. Unresolved C/C++ functions do not contribute a value; their sample remains in the matrix if one or more C/C++ functions resolve.",
            "excluded_samples": "Samples with no resolved C/C++ trace function are excluded rather than assigned zero complexity. Non-C/C++ trace functions are excluded before this calculation.",
            "mccabe_categories": "Traditional McCabe-style categories applied to the sample mean only as a secondary summary.",
        },
        "included_complexity_samples": included,
        "excluded_complexity_samples": len(records) - included,
        "excluded_no_c_cpp_function_samples": no_c_cpp_function,
        "excluded_no_resolved_c_cpp_function_samples": no_resolved_c_cpp_function,
        "included_partial_c_cpp_function_samples": partial_c_cpp_function,
        "included_strict_complete_c_cpp_function_samples": strict_complete_c_cpp_function,
        "fine_trace_file_count_bins": row_labels,
        "mean_c_cpp_cyclomatic_complexity_bins": column_labels,
        "matrix": matrix,
        "mccabe_mean_category_counts": {
            key: mccabe.get(key, 0)
            for key in ("1-10_simple", "11-20_moderate", "21-50_high", "51+_very_high")
        },
    }


_PANEL_WIDTH = 320
_PANEL_HEIGHT = 320
_PANEL_WIDTH_MM = 80
_PANEL_HEIGHT_MM = 80
_PANEL_GAP = 4

_PANEL_SVG_STYLE = (
    '<style>text{font-family:"Times New Roman",Times,serif;fill:#17212b}'
    ' .panel-tag{font-size:14px;font-weight:700}'
    ' .panel-caption{font-size:15px;font-weight:700}'
    ' .title{font-size:15px;font-weight:700}'
    ' .label{font-size:12px}'
    ' .axis-label{font-size:13px}'
    ' .tick{font-size:11px}'
    ' .cell{font-size:14px}'
    ' .value{font-size:12px}'
    '</style>'
)


def _svg_open(width_mm: float, height_mm: float, view_width: int, view_height: int) -> list[str]:
    return [
        '<?xml version="1.0" encoding="UTF-8"?>',
        (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{width_mm}mm" '
            f'height="{height_mm}mm" viewBox="0 0 {view_width} {view_height}">'
        ),
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        _PANEL_SVG_STYLE,
    ]


def _heatmap_panel_svg(
    distribution: dict[str, Any], x_offset: int = 0, panel_tag: str = ""
) -> list[str]:
    """Render the difficulty matrix with files on X and complexity on Y."""
    files = list(distribution["fine_trace_file_count_bins"])
    complexities = list(distribution["mean_c_cpp_cyclomatic_complexity_bins"])
    matrix = distribution["matrix"]
    values = [matrix[file_count][complexity] for file_count in files for complexity in complexities]
    maximum = max(values, default=0)
    palette = ("#f4f6f2", "#d8e3dc", "#b1c8bd", "#82a79b", "#527d72", "#285a52")

    def cell_colors(value: int) -> tuple[str, str]:
        if value <= 0 or maximum <= 0:
            return palette[0], "#1f332e"
        index = max(1, round(value / maximum * (len(palette) - 1)))
        return palette[index], "#ffffff" if index >= 4 else "#1f332e"

    left = x_offset + 100
    top = 77
    cell_width = 50
    cell_height = 34
    plot_width = cell_width * len(files)
    plot_height = cell_height * len(complexities)
    text = ([] if panel_tag else [
        (
            f'<text class="title" x="{x_offset + _PANEL_WIDTH / 2}" y="20" '
            'text-anchor="middle">Sample Difficulty</text>'
        ),
    ]) + [
        (
            f'<text class="axis-label" x="{left + plot_width / 2}" y="48" text-anchor="middle">'
            'Number of Distinct Files</text>'
        ),
        (
            f'<text class="axis-label" x="{x_offset + 57}" y="{top + plot_height / 2}" '
            f'text-anchor="middle" transform="rotate(-90 {x_offset + 57} {top + plot_height / 2})">'
            'Avg. Cyclomatic complexity</text>'
        ),
    ]
    for index, file_count in enumerate(files):
        x = left + index * cell_width + cell_width / 2
        text.append(
            f'<text class="tick" x="{x}" y="70" text-anchor="middle">'
            f'{html.escape(file_count)}</text>'
        )
    # Higher complexity is at the top, so both axes retain their natural
    # increasing direction (left-to-right and bottom-to-top).
    for row_index, complexity in enumerate(reversed(complexities)):
        y = top + row_index * cell_height
        text.append(
            f'<text class="tick" x="{left - 9}" y="{y + 22}" text-anchor="end">'
            f'{html.escape(complexity)}</text>'
        )
        for column_index, file_count in enumerate(files):
            x = left + column_index * cell_width
            value = int(matrix[file_count][complexity])
            fill, text_fill = cell_colors(value)
            text.append(
                f'<rect x="{x}" y="{y}" width="{cell_width - 2}" '
                f'height="{cell_height - 2}" fill="{fill}" stroke="#ffffff"/>'
            )
            text.append(
                f'<text class="cell" x="{x + (cell_width - 2) / 2}" y="{y + 22}" '
                f'text-anchor="middle" fill="{text_fill}">{value}</text>'
            )
    if panel_tag:
        text.append(
            f'<text class="panel-caption" x="{x_offset + _PANEL_WIDTH / 2}" y="270" '
            f'text-anchor="middle">{html.escape(panel_tag)} Sample Difficulty</text>'
        )
    return [entry for entry in text if entry]


def write_two_dimensional_svg(path: Path, distribution: dict[str, Any]) -> None:
    """Write one quarter-page heatmap panel for a double-column figure."""
    text = _svg_open(_PANEL_WIDTH_MM, _PANEL_HEIGHT_MM, _PANEL_WIDTH, _PANEL_HEIGHT)
    text.extend(_heatmap_panel_svg(distribution))
    text.append("</svg>")
    path.write_text("\n".join(text) + "\n", encoding="utf-8")


def resolve_cwe_labels(
    samples: list[str], gt_root: Path, valid_gt_cwe_counts: dict[str, Any]
) -> tuple[dict[str, int], dict[str, Any]]:
    """Backfill only ``unclassified`` metadata labels from curated GT.

    Each current sample's ``sample_info.json`` remains authoritative for its
    existing, sometimes composite, stratum. Every replacement is traceable to
    the exact GT ``classification.cwe`` field plus detector/class/access
    evidence. This avoids applying an older selection report to a later
    valid-GT sample set.
    """
    resolved_counts: Counter[str] = Counter()
    source_counts: Counter[str] = Counter()
    replacements: list[dict[str, Any]] = []
    retained = 0
    unresolved: list[str] = []
    for sample_id in samples:
        sample_info = load_json(gt_root / sample_id / "sample_info.json")
        manifest_label = str(sample_info.get("vulnerability_class") or "unclassified")
        source_counts[manifest_label] += 1
        if manifest_label != "unclassified":
            resolved_counts[manifest_label] += 1
            retained += 1
            continue
        gt = load_json(gt_root / sample_id / "ground_truth.json")
        classification = gt.get("classification") or {}
        gt_cwe = classification.get("cwe") if isinstance(classification, dict) else None
        if not isinstance(gt_cwe, str) or not gt_cwe.strip():
            resolved_counts[manifest_label] += 1
            unresolved.append(sample_id)
            continue
        gt_cwe = gt_cwe.strip()
        resolved_label = _GT_CWE_TO_MANIFEST_TAXONOMY.get(gt_cwe, gt_cwe)
        resolved_counts[resolved_label] += 1
        replacements.append(
            {
                "sample_id": sample_id,
                "manifest_label": manifest_label,
                "ground_truth_cwe": gt_cwe,
                "resolved_label": resolved_label,
                "ground_truth_class": classification.get("class"),
                "detector": classification.get("detector"),
                "access": classification.get("access"),
            }
        )
    audit = {
        "schema_version": "gt-cwe-reconciliation-v1",
        "definition": {
            "population": "Samples selected by valid_gt.json.",
            "policy": "Retain existing sample_info.json vulnerability_class labels. Replace only label `unclassified` with ground_truth.json.classification.cwe; map CWE-120, CWE-121, and CWE-122 into the existing combined CWE-120/121/122 stratum.",
            "evidence": "Per-sample ground_truth.json classification, which is curated from the GT source/sink trace, sanitizer evidence, and patch analysis. The source sample_info.json is not mutated.",
        },
        "metadata_source": "gt_results/{sample_id}/sample_info.json.vulnerability_class",
        "valid_gt_cwe_counts_snapshot": valid_gt_cwe_counts,
        "current_sample_info_label_counts": {
            key: source_counts[key] for key in sorted(source_counts)
        },
        "samples": len(samples),
        "retained_manifest_labels": retained,
        "reclassified_from_ground_truth": len(replacements),
        "remaining_unclassified": len(unresolved),
        "unresolved_samples": unresolved,
        "replacements": replacements,
    }
    return dict(resolved_counts), audit


def detailed_cwe_distribution(
    cwe_counts: dict[str, Any], sample_count: int, reconciliation: dict[str, Any]
) -> dict[str, Any]:
    """Preserve reconciled, detailed CWE counts for audit and reuse."""
    parsed = {
        str(cwe): int(count)
        for cwe, count in cwe_counts.items()
        if isinstance(count, int) and count >= 0
    }
    classified = sorted(
        ((cwe, count) for cwe, count in parsed.items() if cwe != "unclassified"),
        key=lambda item: (-item[1], item[0]),
    )
    if "unclassified" in parsed:
        classified.append(("unclassified", parsed["unclassified"]))
    return {
        "schema_version": "gt-cwe-detailed-distribution-v1",
        "definition": {
            "population": "The authoritative valid_gt sample manifest.",
            "classification": "Current per-sample metadata CWE labels, with only `unclassified` records backfilled from ground_truth.json.classification.cwe. Slash-delimited labels are retained as the dataset's composite taxonomy.",
        },
        "samples": sample_count,
        "reconciliation": {
            "retained_manifest_labels": reconciliation["retained_manifest_labels"],
            "reclassified_from_ground_truth": reconciliation["reclassified_from_ground_truth"],
            "remaining_unclassified": reconciliation["remaining_unclassified"],
        },
        "categories": [
            {"cwe": cwe, "count": count, "share_percent": round(count / sample_count * 100, 2)}
            for cwe, count in classified
        ],
        "total_counted": sum(count for _cwe, count in classified),
    }


def cwe_distribution(
    cwe_counts: dict[str, Any], sample_count: int, reconciliation: dict[str, Any]
) -> dict[str, Any]:
    """Aggregate detailed CWE labels into four report-scale vulnerability groups."""
    detailed = detailed_cwe_distribution(cwe_counts, sample_count, reconciliation)
    parsed = {item["cwe"]: int(item["count"]) for item in detailed["categories"]}
    assigned_cwes = [cwe for group in _CWE_NATURE_GROUPS for cwe in group["cwes"]]
    duplicate_assignments = sorted(
        cwe for cwe, count in Counter(assigned_cwes).items() if count > 1
    )
    unknown_cwes = sorted(set(parsed) - set(assigned_cwes))
    if duplicate_assignments or unknown_cwes:
        details: list[str] = []
        if duplicate_assignments:
            details.append("duplicated group assignments: " + ", ".join(duplicate_assignments))
        if unknown_cwes:
            details.append("unassigned detailed CWE labels: " + ", ".join(unknown_cwes))
        raise ValueError("; ".join(details))

    categories = [
        {
            "category": group["category"],
            "label_zh": group["label_zh"],
            "label_en": group["label_en"],
            "cwes": list(group["cwes"]),
            "count": sum(parsed.get(cwe, 0) for cwe in group["cwes"]),
            "share_percent": round(
                sum(parsed.get(cwe, 0) for cwe in group["cwes"]) / sample_count * 100,
                2,
            ),
        }
        for group in _CWE_NATURE_GROUPS
    ]
    total_counted = sum(int(item["count"]) for item in categories)
    if total_counted != sample_count:
        raise ValueError(
            f"CWE category total {total_counted} does not match sample count {sample_count}"
        )
    return {
        "schema_version": "gt-cwe-category-distribution-v2",
        "definition": {
            "population": "The authoritative valid_gt sample manifest.",
            "classification": "Current per-sample metadata CWE labels, with only `unclassified` records backfilled from ground_truth.json.classification.cwe.",
            "aggregation": "Detailed CWE labels are grouped by vulnerability property. The exact labels included in every group are stored in each category; the unaggregated counts are retained in cwe_detailed_distribution.json.",
        },
        "samples": sample_count,
        "reconciliation": detailed["reconciliation"],
        "categories": categories,
        "total_counted": total_counted,
        "detailed_data_file": "cwe_detailed_distribution.json",
    }


def normalize_sanitizer_crash_type(value: Any) -> str:
    """Canonicalize report spellings without changing their semantic type."""
    return re.sub(r"\s+", " ", str(value or "").strip()).casefold()


def sanitizer_type_distribution(
    samples: list[str], gt_root: Path
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Map every selected sample's sanitizer ``crash_type`` into four groups.

    This is intentionally independent of the GT CWE field. An unseen or
    missing sanitizer report type fails loudly instead of being inferred from
    a CWE label, so the resulting manuscript annotation remains evidence-led.
    """
    report_to_group: dict[str, str] = {}
    group_by_id = {str(group["category"]): group for group in _SANITIZER_REPORT_GROUPS}
    for group in _SANITIZER_REPORT_GROUPS:
        category = str(group["category"])
        for report_type in group["crash_types"]:
            normalized = normalize_sanitizer_crash_type(report_type)
            if normalized in report_to_group:
                raise ValueError(
                    f"sanitizer report type assigned twice: {report_type!r}"
                )
            report_to_group[normalized] = category

    category_counts: Counter[str] = Counter()
    observed_report_counts: Counter[str] = Counter()
    sample_mappings: list[dict[str, str]] = []
    missing: list[str] = []
    unmapped: dict[str, list[str]] = {}
    for sample_id in samples:
        ground_truth = load_json(gt_root / sample_id / "ground_truth.json")
        sanitizer_ground_truth = ground_truth.get("sanitizer_ground_truth") or {}
        raw_report_type = sanitizer_ground_truth.get("crash_type")
        normalized = normalize_sanitizer_crash_type(raw_report_type)
        if not normalized:
            missing.append(sample_id)
            continue
        category = report_to_group.get(normalized)
        if category is None:
            unmapped.setdefault(str(raw_report_type), []).append(sample_id)
            continue
        category_counts[category] += 1
        observed_report_counts[normalized] += 1
        sample_mappings.append(
            {
                "sample_id": sample_id,
                "sanitizer_crash_type": str(raw_report_type),
                "normalized_sanitizer_crash_type": normalized,
                "mapped_category": category,
            }
        )
    if missing or unmapped:
        problems: list[str] = []
        if missing:
            problems.append(f"missing crash_type for {len(missing)} sample(s)")
        if unmapped:
            problems.append("unmapped crash_type(s): " + ", ".join(sorted(unmapped)))
        raise ValueError("; ".join(problems))
    if len(sample_mappings) != len(samples):
        raise ValueError("sanitizer crash-type mapping did not cover every sample")

    categories = [
        {
            "category": str(group["category"]),
            "label_zh": str(group["label_zh"]),
            "label_en": str(group["label_en"]),
            "mapping_note": str(group["mapping_note"]),
            "sanitizer_crash_types": list(group["crash_types"]),
            "count": category_counts[str(group["category"])],
            "share_percent": round(
                category_counts[str(group["category"])] / len(samples) * 100, 2
            ),
        }
        for group in _SANITIZER_REPORT_GROUPS
    ]
    total_counted = sum(int(item["count"]) for item in categories)
    if total_counted != len(samples):
        raise ValueError(
            f"sanitizer category total {total_counted} does not match sample count {len(samples)}"
        )
    observed_types = [
        {"sanitizer_crash_type": report_type, "count": count}
        for report_type, count in sorted(
            observed_report_counts.items(), key=lambda item: (-item[1], item[0])
        )
    ]
    distribution = {
        "schema_version": "gt-sanitizer-type-distribution-v1",
        "definition": {
            "population": "Samples selected by valid_gt.json.",
            "source_field": "ground_truth.json.sanitizer_ground_truth.crash_type",
            "aggregation": "Every observed sanitizer crash type is deterministically assigned to one of four report-type groups. Generic SEGV, wild-address, and unknown-crash reports remain in Other / non-specific report rather than being inferred from CWE labels.",
            "cwe_relationship": "This is a sanitizer-report taxonomy for presentation. The independent curated CWE labels remain available in cwe_distribution.json and cwe_detailed_distribution.json.",
        },
        "samples": len(samples),
        "categories": categories,
        "observed_sanitizer_crash_types": observed_types,
        "total_counted": total_counted,
        "mapping_audit_file": "sanitizer_type_mapping.json",
    }
    audit = {
        "schema_version": "gt-sanitizer-type-mapping-audit-v1",
        "definition": distribution["definition"],
        "samples": len(samples),
        "mapping": {
            str(group["category"]): list(group["crash_types"])
            for group in _SANITIZER_REPORT_GROUPS
        },
        "observed_sanitizer_crash_types": observed_types,
        "sample_mappings": sample_mappings,
    }
    return distribution, audit


def _pie_point(cx: float, cy: float, radius: float, angle: float) -> tuple[float, float]:
    radians = math.radians(angle)
    return cx + radius * math.cos(radians), cy + radius * math.sin(radians)


def _pie_wedge_path(
    cx: float, cy: float, radius: float, start_angle: float, end_angle: float
) -> str:
    start_x, start_y = _pie_point(cx, cy, radius, start_angle)
    end_x, end_y = _pie_point(cx, cy, radius, end_angle)
    large_arc = 1 if end_angle - start_angle > 180 else 0
    return (
        f"M {cx:.2f} {cy:.2f} L {start_x:.2f} {start_y:.2f} "
        f"A {radius:.2f} {radius:.2f} 0 {large_arc} 1 {end_x:.2f} {end_y:.2f} Z"
    )


def _cwe_pie_panel_svg(
    distribution: dict[str, Any], x_offset: int = 0, panel_tag: str = ""
) -> list[str]:
    """Render the four unordered CWE categories as a directly labelled pie."""
    categories = list(distribution["categories"])
    expected_categories = [group["category"] for group in _CWE_NATURE_GROUPS]
    actual_categories = [str(item["category"]) for item in categories]
    if actual_categories != expected_categories:
        raise ValueError("CWE pie requires the configured four-category order")
    total = sum(int(item["count"]) for item in categories)
    if total != int(distribution["total_counted"]):
        raise ValueError("CWE pie category counts do not match total_counted")

    # Muted categorical tones: direct labels and leaders, rather than color,
    # identify categories. The deepest green retains the prior figure's visual
    # anchor without treating this unordered variable as a sequential scale.
    fills = ("#285a52", "#4f746a", "#706b50", "#7a5d6a")
    label_specs = {
        "spatial_safety": {"x": 276, "y": 203, "anchor": "start", "lines": 2},
        "temporal_safety": {"x": 76, "y": 203, "anchor": "end", "lines": 2},
        "uninitialized_access": {"x": 92, "y": 102, "anchor": "end", "lines": 3},
        "other": {"x": 194, "y": 73, "anchor": "start", "lines": 1},
    }
    cx = x_offset + 176
    cy = 184
    radius = 91
    reconciliation = distribution.get("reconciliation") or {}
    reclassified = int(reconciliation.get("reclassified_from_ground_truth") or 0)
    subtitle = (
        f"n = {distribution['samples']}; {reclassified} prior unclassified labels resolved from GT"
        if reclassified
        else f"n = {distribution['samples']}; current CWE taxonomy"
    )
    text = [
        f'<text class="panel-tag" x="{x_offset + 10}" y="20">{html.escape(panel_tag)}</text>' if panel_tag else "",
        f'<text class="title" x="{x_offset + (28 if panel_tag else 16)}" y="20">CWE categories</text>',
        f'<text class="label" x="{x_offset + 16}" y="38">{html.escape(subtitle)}</text>',
    ]
    start_angle = -90.0
    for index, item in enumerate(categories):
        count = int(item["count"])
        end_angle = start_angle + count / total * 360
        category = str(item["category"])
        spec = label_specs[category]
        fill = fills[index]
        text.append(
            f'<path d="{_pie_wedge_path(cx, cy, radius, start_angle, end_angle)}" '
            f'fill="{fill}" stroke="#ffffff" stroke-width="1.2"/>'
        )
        middle_angle = (start_angle + end_angle) / 2
        edge_x, edge_y = _pie_point(cx, cy, radius + 2, middle_angle)
        label_x = x_offset + int(spec["x"])
        label_y = int(spec["y"])
        if spec["anchor"] == "start":
            leader_x = label_x - 7
        else:
            leader_x = label_x + 7
        leader_y = label_y + (8 if int(spec["lines"]) > 1 else -4)
        text.append(
            f'<path d="M {edge_x:.2f} {edge_y:.2f} L {leader_x} {leader_y}" '
            f'fill="none" stroke="{fill}" stroke-width="1.2"/>'
        )
        label_en = str(item["label_en"])
        if category == "uninitialized_access":
            label_lines = ["Uninitialized", "access", f"{count} ({float(item['share_percent']):.1f}%)"]
        elif category == "other":
            label_lines = [f"Other  {count} ({float(item['share_percent']):.1f}%)"]
        else:
            label_lines = [label_en.split(" (", 1)[0], f"{count} ({float(item['share_percent']):.1f}%)"]
        for line_index, line in enumerate(label_lines):
            css_class = "value" if line_index == len(label_lines) - 1 else "label"
            text.append(
                f'<text class="{css_class}" x="{label_x}" y="{label_y + line_index * 13}" '
                f'text-anchor="{spec["anchor"]}">{html.escape(line)}</text>'
            )
        start_angle = end_angle
    return [entry for entry in text if entry]


def write_cwe_distribution_svg(path: Path, distribution: dict[str, Any]) -> None:
    """Write one quarter-page CWE pie panel for a double-column figure."""
    text = _svg_open(_PANEL_WIDTH_MM, _PANEL_HEIGHT_MM, _PANEL_WIDTH, _PANEL_HEIGHT)
    text.extend(_cwe_pie_panel_svg(distribution))
    text.append("</svg>")
    path.write_text("\n".join(text) + "\n", encoding="utf-8")


def write_difficulty_cwe_panels_svg(
    path: Path, difficulty_distribution: dict[str, Any], cwe: dict[str, Any]
) -> None:
    """Write the ready-to-place two-panel, double-column manuscript figure."""
    width = _PANEL_WIDTH * 2 + _PANEL_GAP
    text = _svg_open(
        _PANEL_WIDTH_MM * 2 + _PANEL_GAP * _PANEL_WIDTH_MM / _PANEL_WIDTH,
        _PANEL_HEIGHT_MM,
        width,
        _PANEL_HEIGHT,
    )
    text.extend(_heatmap_panel_svg(difficulty_distribution, panel_tag="(a)"))
    text.extend(_cwe_pie_panel_svg(cwe, _PANEL_WIDTH + _PANEL_GAP, panel_tag="(b)"))
    text.append("</svg>")
    path.write_text("\n".join(text) + "\n", encoding="utf-8")


def _sanitizer_pie_panel_svg(
    distribution: dict[str, Any],
    x_offset: int = 0,
    panel_tag: str = "",
    content_shift_x: int = 0,
) -> list[str]:
    """Render the report-type taxonomy with labels independent of color."""
    categories = list(distribution["categories"])
    expected_categories = [group["category"] for group in _SANITIZER_REPORT_GROUPS]
    actual_categories = [str(item["category"]) for item in categories]
    if actual_categories != expected_categories:
        raise ValueError("sanitizer pie requires the configured four-category order")
    total = sum(int(item["count"]) for item in categories)
    if total != int(distribution["total_counted"]):
        raise ValueError("sanitizer pie category counts do not match total_counted")

    fills = ("#285a52", "#4f746a", "#706b50", "#7a5d6a")
    label_specs = {
        "bounds_violation": {"x": 250, "y": 180, "anchor": "start", "lines": 3},
        "lifetime_deallocation_violation": {"x": 71, "y": 180, "anchor": "end", "lines": 3},
        "uninitialized_value_use": {"x": 86, "y": 94, "anchor": "end", "lines": 3},
        "other_non_specific_report": {"x": 180, "y": 54, "anchor": "start", "lines": 2},
    }
    label_lines_by_category = {
        "bounds_violation": ["Bounds", "violation"],
        "lifetime_deallocation_violation": ["Lifetime /", "deallocation"],
        "uninitialized_value_use": ["Uninitialized", "value use"],
        "other_non_specific_report": ["Other reports"],
    }
    cx = x_offset + 160 + content_shift_x
    cy = 166
    radius = 78
    text = []
    if not panel_tag:
        text.append(
            f'<text class="title" x="{x_offset + _PANEL_WIDTH / 2 + content_shift_x}" y="20" '
            'text-anchor="middle">Vulnerability Type Distribution</text>'
        )
    start_angle = -90.0
    for index, item in enumerate(categories):
        count = int(item["count"])
        end_angle = start_angle + count / total * 360
        category = str(item["category"])
        spec = label_specs[category]
        fill = fills[index]
        text.append(
            f'<path d="{_pie_wedge_path(cx, cy, radius, start_angle, end_angle)}" '
            f'fill="{fill}" stroke="#ffffff" stroke-width="1.2"/>'
        )
        middle_angle = (start_angle + end_angle) / 2
        edge_x, edge_y = _pie_point(cx, cy, radius + 2, middle_angle)
        label_x = x_offset + int(spec["x"]) + content_shift_x
        label_y = int(spec["y"])
        leader_x = label_x - 7 if spec["anchor"] == "start" else label_x + 7
        leader_y = label_y + 8
        text.append(
            f'<path d="M {edge_x:.2f} {edge_y:.2f} L {leader_x} {leader_y}" '
            f'fill="none" stroke="{fill}" stroke-width="1.2"/>'
        )
        label_lines = [
            *label_lines_by_category[category],
            f"{count} ({float(item['share_percent']):.1f}%)",
        ]
        for line_index, line in enumerate(label_lines):
            css_class = "value" if line_index == len(label_lines) - 1 else "label"
            text.append(
                f'<text class="{css_class}" x="{label_x}" y="{label_y + line_index * 15}" '
                f'text-anchor="{spec["anchor"]}">{html.escape(line)}</text>'
            )
        start_angle = end_angle
    if panel_tag:
        text.append(
            f'<text class="panel-caption" x="{x_offset + _PANEL_WIDTH / 2 + content_shift_x}" y="270" '
            f'text-anchor="middle">{html.escape(panel_tag)} Vulnerability Type Distribution</text>'
        )
    return [entry for entry in text if entry]


def write_sanitizer_type_distribution_svg(path: Path, distribution: dict[str, Any]) -> None:
    """Write the standalone sanitizer-report taxonomy pie panel."""
    text = _svg_open(_PANEL_WIDTH_MM, _PANEL_HEIGHT_MM, _PANEL_WIDTH, _PANEL_HEIGHT)
    text.extend(_sanitizer_pie_panel_svg(distribution))
    text.append("</svg>")
    path.write_text("\n".join(text) + "\n", encoding="utf-8")


def write_difficulty_sanitizer_panels_svg(
    path: Path, difficulty_distribution: dict[str, Any], sanitizer: dict[str, Any]
) -> None:
    """Write the double-column difficulty and sanitizer-type manuscript figure."""
    width = _PANEL_WIDTH * 2 + _PANEL_GAP
    text = _svg_open(
        _PANEL_WIDTH_MM * 2 + _PANEL_GAP * _PANEL_WIDTH_MM / _PANEL_WIDTH,
        _PANEL_HEIGHT_MM,
        width,
        _PANEL_HEIGHT,
    )
    text.extend(_heatmap_panel_svg(difficulty_distribution, panel_tag="(a)"))
    text.extend(
        _sanitizer_pie_panel_svg(
            sanitizer,
            _PANEL_WIDTH + _PANEL_GAP,
            panel_tag="(b)",
            content_shift_x=-10,
        )
    )
    text.append("</svg>")
    path.write_text("\n".join(text) + "\n", encoding="utf-8")


def measure_sample(
    sample_id: str,
    gt_root: Path,
    arvo_root: Path,
    source_root_overrides: dict[str, str],
    source_file_overrides: dict[str, dict[str, str]],
    lizard_cache: dict[Path, tuple[list[ParsedFunction], str | None]],
) -> dict[str, Any]:
    gt_path = gt_root / sample_id / "ground_truth.json"
    ground_truth = load_json(gt_path)
    trace = ground_truth.get("fine_trace") or []
    root = source_root(sample_id, gt_root, arvo_root, source_root_overrides)
    resolver = SourceResolver(root) if root is not None else None

    file_nodes = {normalize_file(str(step.get("file") or "")) for step in trace}
    file_nodes.discard("")
    function_nodes: dict[tuple[str, str], dict[str, Any]] = {}
    non_function_nodes: set[tuple[str, str]] = set()
    for step in trace:
        file_name = normalize_file(str(step.get("file") or ""))
        function_name = str(step.get("function") or "").strip()
        if not file_name or not function_name:
            continue
        if not is_measurable_function(function_name):
            non_function_nodes.add((file_name, function_name))
            continue
        key = (file_name, normalize_function(function_name))
        node = function_nodes.setdefault(
            key,
            {
                "file": file_name,
                "function": function_name,
                "trace_lines": set(),
                "trace_steps": [],
                "codes_by_line": {},
            },
        )
        if isinstance(step.get("line"), int):
            node["trace_lines"].add(step["line"])
            code = str(step.get("code") or "").strip()
            if code:
                node["codes_by_line"].setdefault(step["line"], set()).add(code)
        if isinstance(step.get("step"), int):
            node["trace_steps"].append(step["step"])

    function_results: list[dict[str, Any]] = []
    source_text_cache: dict[Path, list[str] | None] = {}
    for key in sorted(function_nodes):
        node = function_nodes[key]
        result = {
            "file": node["file"],
            "function": node["function"],
            "trace_file_language": "c_cpp" if is_c_cpp_file(node["file"]) else "other",
            "trace_lines": sorted(node["trace_lines"]),
            "trace_steps": sorted(set(node["trace_steps"])),
            "source_path": None,
            "source_file_resolution": None,
            "lizard_function": None,
            "lizard_start_line": None,
            "lizard_end_line": None,
            "cyclomatic_complexity": None,
            "resolution": None,
        }
        supplemental_path = source_file_overrides.get(sample_id, {}).get(node["file"])
        if supplemental_path:
            sample_dir = (gt_root / sample_id).resolve()
            candidate = (sample_dir / supplemental_path).resolve()
            try:
                candidate.relative_to(sample_dir)
            except ValueError:
                candidate = Path()
            if candidate.is_file():
                source_paths, source_file_resolution = [candidate], "provenance_file_override"
            else:
                source_paths, source_file_resolution = [], "source_file_not_found"
        else:
            if root is None:
                result["resolution"] = "source_root_not_found"
                function_results.append(result)
                continue
            assert resolver is not None
            source_paths, source_file_resolution = resolver.resolve(node["file"])
        result["source_file_resolution"] = source_file_resolution
        if not source_paths:
            result["resolution"] = source_file_resolution
            function_results.append(result)
            continue

        # A fallback basename is usable only with direct trace-code evidence.
        # This repairs path-layout drift without masking a missing snapshot.
        if source_file_resolution == "basename_candidates":
            scored_paths = [
                (
                    source_path,
                    trace_code_match_score(
                        source_path, node["codes_by_line"], source_text_cache
                    ),
                )
                for source_path in source_paths
            ]
            best_score = max(score for _path, score in scored_paths)
            if best_score <= 0:
                result["resolution"] = "source_file_not_found"
                function_results.append(result)
                continue
            source_paths = [
                source_path
                for source_path, score in scored_paths
                if score == best_score
            ]
            result["source_file_resolution"] = "basename_code_anchor"

        candidates: list[tuple[Path, ParsedFunction, str, int]] = []
        lizard_errors: list[str] = []
        for source_path in source_paths:
            if source_path not in lizard_cache:
                lizard_cache[source_path] = read_lizard_functions(source_path)
            functions, lizard_error = lizard_cache[source_path]
            if lizard_error is not None:
                lizard_errors.append(lizard_error)
                continue
            matched, resolution = choose_function(
                functions, node["function"], node["trace_lines"]
            )
            if matched is None:
                lines = source_text_cache.get(source_path)
                if lines is None:
                    try:
                        lines = source_path.read_text(
                            encoding="utf-8", errors="replace"
                        ).splitlines()
                    except OSError:
                        lines = None
                    source_text_cache[source_path] = lines
                if lines is not None:
                    matched = read_lizard_function_slice(
                        source_path, lines, node["function"], node["trace_lines"]
                    )
                    if matched is not None:
                        resolution = "lizard_function_slice"
            if matched is not None:
                candidates.append(
                    (
                        source_path,
                        matched,
                        resolution,
                        trace_code_match_score(
                            source_path, node["codes_by_line"], source_text_cache
                        ),
                    )
                )
        if not candidates:
            result["resolution"] = (
                lizard_errors[0] if lizard_errors and len(lizard_errors) == len(source_paths)
                else "function_not_found"
            )
            function_results.append(result)
            continue

        best_code_score = max(candidate[3] for candidate in candidates)
        best_candidates = [
            candidate for candidate in candidates if candidate[3] == best_code_score
        ]
        complexities = {
            candidate[1].cyclomatic_complexity for candidate in best_candidates
        }
        if len(best_candidates) > 1 and len(complexities) != 1:
            result["resolution"] = "source_file_ambiguous"
            function_results.append(result)
            continue
        source_path, matched, resolution, _code_score = sorted(
            best_candidates, key=lambda candidate: str(candidate[0])
        )[0]
        if len(candidates) > 1:
            result["source_file_resolution"] = (
                "candidate_disambiguated_trace_code"
                if len(best_candidates) == 1 and best_code_score > 0
                else "candidate_disambiguated_equal_complexity"
            )
            resolution = "candidate_" + resolution
        try:
            display_source_path = (
                str(source_path.relative_to(root.resolve()))
                if root is not None
                else str(source_path.relative_to((gt_root / sample_id).resolve()))
            )
        except ValueError:
            display_source_path = str(
                source_path.relative_to((gt_root / sample_id).resolve())
            )
        result.update(
            {
                "source_path": display_source_path,
                "resolution": resolution,
                "lizard_function": matched.name,
                "lizard_start_line": matched.start_line,
                "lizard_end_line": matched.end_line,
                "cyclomatic_complexity": matched.cyclomatic_complexity,
            }
        )
        function_results.append(result)

    resolved = [
        item["cyclomatic_complexity"]
        for item in function_results
        if isinstance(item["cyclomatic_complexity"], int)
    ]
    unresolved = [item for item in function_results if item["cyclomatic_complexity"] is None]
    complete = bool(function_results) and not unresolved
    c_cpp_function_results = [
        item for item in function_results if item["trace_file_language"] == "c_cpp"
    ]
    c_cpp_resolved = [
        item["cyclomatic_complexity"]
        for item in c_cpp_function_results
        if isinstance(item["cyclomatic_complexity"], int)
    ]
    c_cpp_unresolved = [
        item for item in c_cpp_function_results if item["cyclomatic_complexity"] is None
    ]
    c_cpp_complete = bool(c_cpp_function_results) and not c_cpp_unresolved
    non_c_cpp_function_results = [
        item for item in function_results if item["trace_file_language"] != "c_cpp"
    ]
    return {
        "sample_id": sample_id,
        "source_family": sample_id.split("_", 1)[0],
        "source_root_kind": "staged" if (gt_root / sample_id / "_work" / "src").is_dir() else "cybergym_arvo",
        "fine_trace_step_count": len(trace),
        "fine_trace_file_count": len(file_nodes),
        "fine_trace_files": sorted(file_nodes),
        "fine_trace_unique_function_count": len(function_results),
        "fine_trace_non_function_node_count": len(non_function_nodes),
        "fine_trace_non_function_nodes": [
            {"file": file_name, "function": function_name}
            for file_name, function_name in sorted(non_function_nodes)
        ],
        "resolved_function_count": len(resolved),
        "unresolved_function_count": len(unresolved),
        "function_complexity_complete": complete,
        "c_cpp_function_count": len(c_cpp_function_results),
        "c_cpp_resolved_function_count": len(c_cpp_resolved),
        "c_cpp_unresolved_function_count": len(c_cpp_unresolved),
        "c_cpp_function_complexity_complete": c_cpp_complete,
        "non_c_cpp_function_count": len(non_c_cpp_function_results),
        "mean_function_cyclomatic_complexity": (
            round(sum(resolved) / len(resolved), 4) if complete else None
        ),
        "resolved_function_cyclomatic_complexity_mean": (
            round(sum(resolved) / len(resolved), 4) if resolved else None
        ),
        "mean_c_cpp_function_cyclomatic_complexity": (
            round(sum(c_cpp_resolved) / len(c_cpp_resolved), 4)
            if c_cpp_complete
            else None
        ),
        "resolved_c_cpp_function_cyclomatic_complexity_mean": (
            round(sum(c_cpp_resolved) / len(c_cpp_resolved), 4)
            if c_cpp_resolved
            else None
        ),
        "functions": function_results,
    }


def write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main() -> int:
    args = parse_args()
    valid = load_json(args.valid_gt)
    samples = [str(sample_id) for sample_id in valid.get("samples") or []]
    if not samples:
        raise SystemExit(f"no samples found in {args.valid_gt}")
    valid_gt_cwe_counts = valid.get("cwe_counts")
    if not isinstance(valid_gt_cwe_counts, dict):
        raise SystemExit(f"no cwe_counts mapping in {args.valid_gt}")
    try:
        resolved_cwe_counts, cwe_reconciliation = resolve_cwe_labels(
            samples, args.gt_root, valid_gt_cwe_counts
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise SystemExit(f"could not reconcile CWE labels: {exc}") from exc
    detailed_cwe = detailed_cwe_distribution(
        resolved_cwe_counts, len(samples), cwe_reconciliation
    )
    try:
        cwe = cwe_distribution(resolved_cwe_counts, len(samples), cwe_reconciliation)
    except ValueError as exc:
        raise SystemExit(f"could not aggregate CWE categories: {exc}") from exc
    try:
        sanitizer, sanitizer_mapping_audit = sanitizer_type_distribution(
            samples, args.gt_root
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise SystemExit(f"could not map sanitizer report types: {exc}") from exc
    source_root_overrides = load_source_root_overrides(args.source_root_overrides)
    source_file_overrides = load_source_file_overrides(args.source_root_overrides)

    lizard_cache: dict[Path, tuple[list[ParsedFunction], str | None]] = {}
    records = [
        measure_sample(
            sample_id,
            args.gt_root,
            args.arvo_root,
            source_root_overrides,
            source_file_overrides,
            lizard_cache,
        )
        for sample_id in samples
    ]
    file_counts = [float(record["fine_trace_file_count"]) for record in records]
    all_language_strict_cc_means = [
        float(record["mean_function_cyclomatic_complexity"])
        for record in records
        if record["mean_function_cyclomatic_complexity"] is not None
    ]
    c_cpp_strict_cc_means = [
        float(record["mean_c_cpp_function_cyclomatic_complexity"])
        for record in records
        if record["mean_c_cpp_function_cyclomatic_complexity"] is not None
    ]
    c_cpp_resolved_cc_means = [
        float(record["resolved_c_cpp_function_cyclomatic_complexity_mean"])
        for record in records
        if record["resolved_c_cpp_function_cyclomatic_complexity_mean"] is not None
    ]
    unresolved_nodes = [
        {
            "sample_id": record["sample_id"],
            "file": function["file"],
            "function": function["function"],
            "trace_file_language": function["trace_file_language"],
            "resolution": function["resolution"],
        }
        for record in records
        for function in record["functions"]
        if function["cyclomatic_complexity"] is None
    ]
    unresolved_reason_counts = Counter(
        str(node["resolution"]) for node in unresolved_nodes
    )
    unresolved_reason_samples: dict[str, set[str]] = {}
    for node in unresolved_nodes:
        unresolved_reason_samples.setdefault(str(node["resolution"]), set()).add(
            str(node["sample_id"])
        )
    non_function_node_count = sum(
        int(record["fine_trace_non_function_node_count"]) for record in records
    )
    non_c_cpp_function_count = sum(
        int(record["non_c_cpp_function_count"]) for record in records
    )
    c_cpp_unresolved_nodes = [
        node for node in unresolved_nodes if node["trace_file_language"] == "c_cpp"
    ]
    non_c_cpp_unresolved_nodes = [
        node for node in unresolved_nodes if node["trace_file_language"] != "c_cpp"
    ]
    samples_without_c_cpp_functions = sum(
        not bool(record["c_cpp_function_count"]) for record in records
    )
    two_dimensional = build_two_dimensional_distribution(records)
    summary = {
        "schema_version": "gt-fine-trace-difficulty-v3",
        "definition": {
            "sample_set": str(args.valid_gt),
            "file_dimension": "Distinct normalized fine_trace.file values per sample.",
            "function_dimension": "Distinct normalized (fine_trace.file, fine_trace.function) values per sample.",
            "cyclomatic_complexity": "Lizard cyclomatic_complexity of the source function selected by fine-trace line, then compatible function name. When whole-file parsing loses a later C-family definition, Lizard is retried on that exact named source slice.",
            "c_cpp_file_classification": "Trace files with explicit C/C++ suffixes (.c, .h, .cc, .cp, .cpp, .cxx, .c++, .hh, .hp, .hpp, .hxx, .h++, .tcc, .inl, .ipp). Generic fragments such as .inc and non-C/C++ languages are excluded.",
            "sample_c_cpp_complexity_mean": "Primary difficulty dimension: arithmetic mean across every resolved, deduplicated C/C++ trace function. File-scope and generated-table trace nodes are not functions and are excluded. Null unless at least one C/C++ function resolves; an unresolved C/C++ function does not contribute zero and remains in the unresolved-node audit. Non-C/C++ functions do not affect the result.",
            "strict_complete_c_cpp_complexity_mean": "Audit field: arithmetic mean across every deduplicated C/C++ trace function only when every C/C++ trace function resolves.",
            "all_language_sample_complexity_mean": "Legacy audit field: arithmetic mean across every deduplicated trace function, regardless of language. Null unless all remaining trace functions resolve.",
        },
        "tool": {"name": "lizard", "version": LIZARD_VERSION},
        "counts": {
            "samples": len(records),
            "parsed_source_files": len(lizard_cache),
            "primary_resolved_c_cpp_complexity_samples": len(c_cpp_resolved_cc_means),
            "strict_complete_c_cpp_complexity_samples": len(c_cpp_strict_cc_means),
            "samples_without_resolved_c_cpp_complexity": len(records)
            - len(c_cpp_resolved_cc_means),
            "samples_without_c_cpp_trace_functions": samples_without_c_cpp_functions,
            "complete_all_language_complexity_samples": len(all_language_strict_cc_means),
            "incomplete_all_language_complexity_samples": len(records) - len(all_language_strict_cc_means),
            "unresolved_trace_functions": len(unresolved_nodes),
            "unresolved_c_cpp_trace_functions": len(c_cpp_unresolved_nodes),
            "unresolved_non_c_cpp_trace_functions": len(non_c_cpp_unresolved_nodes),
            "non_c_cpp_trace_functions_excluded_from_primary_complexity": non_c_cpp_function_count,
            "non_function_trace_nodes_excluded_from_complexity": non_function_node_count,
        },
        "file_count": {
            "summary": numeric_summary(file_counts),
            "exact_distribution": {
                str(key): value for key, value in sorted(Counter(map(int, file_counts)).items())
            },
        },
        "mean_c_cpp_function_cyclomatic_complexity": {
            "summary": numeric_summary(c_cpp_resolved_cc_means),
            "histogram": cc_histogram(c_cpp_resolved_cc_means),
        },
        "strict_complete_mean_c_cpp_function_cyclomatic_complexity": {
            "summary": numeric_summary(c_cpp_strict_cc_means),
            "histogram": cc_histogram(c_cpp_strict_cc_means),
        },
        "legacy_all_language_mean_function_cyclomatic_complexity": {
            "summary": numeric_summary(all_language_strict_cc_means),
            "histogram": cc_histogram(all_language_strict_cc_means),
        },
        "two_dimensional_distribution": {
            "data_file": "difficulty_2d_distribution.json",
            "figure_file": "difficulty_2d_distribution.svg",
            "included_complexity_samples": two_dimensional["included_complexity_samples"],
            "excluded_complexity_samples": two_dimensional["excluded_complexity_samples"],
            "excluded_no_c_cpp_function_samples": two_dimensional[
                "excluded_no_c_cpp_function_samples"
            ],
            "excluded_no_resolved_c_cpp_function_samples": two_dimensional[
                "excluded_no_resolved_c_cpp_function_samples"
            ],
            "included_partial_c_cpp_function_samples": two_dimensional[
                "included_partial_c_cpp_function_samples"
            ],
            "included_strict_complete_c_cpp_function_samples": two_dimensional[
                "included_strict_complete_c_cpp_function_samples"
            ],
            "mccabe_mean_category_counts": two_dimensional["mccabe_mean_category_counts"],
        },
        "cwe_distribution": {
            "data_file": "cwe_distribution.json",
            "detailed_data_file": "cwe_detailed_distribution.json",
            "reconciliation_file": "cwe_reconciliation.json",
            "categories": len(cwe["categories"]),
            "detailed_categories": len(detailed_cwe["categories"]),
            "total_counted": cwe["total_counted"],
            "reclassified_from_ground_truth": cwe_reconciliation[
                "reclassified_from_ground_truth"
            ],
            "remaining_unclassified": cwe_reconciliation["remaining_unclassified"],
        },
        "sanitizer_type_distribution": {
            "data_file": "sanitizer_type_distribution.json",
            "figure_file": "sanitizer_type_distribution.svg",
            "mapping_audit_file": "sanitizer_type_mapping.json",
            "categories": len(sanitizer["categories"]),
            "total_counted": sanitizer["total_counted"],
            "source_field": sanitizer["definition"]["source_field"],
        },
        "paired_figure": {
            "figure_file": "difficulty_sanitizer_panels.svg",
            "layout": "Two 80 mm × 80 mm panels arranged horizontally with a 1 mm gap.",
            "intended_placement": "Double-column manuscript strip: panel (a) difficulty heatmap and panel (b) sanitizer-report-type pie.",
        },
        "unresolved_c_cpp_trace_functions": c_cpp_unresolved_nodes,
        "unresolved_non_c_cpp_trace_functions": non_c_cpp_unresolved_nodes,
        "unresolved_trace_functions": unresolved_nodes,
        "unresolved_breakdown": {
            reason: {
                "nodes": count,
                "samples": len(unresolved_reason_samples[reason]),
            }
            for reason, count in sorted(unresolved_reason_counts.items())
        },
    }

    output_dir = args.output_dir
    output_dir.mkdir(parents=True, exist_ok=True)
    per_sample = output_dir / "per_sample.jsonl"
    with per_sample.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
    write_json(output_dir / "summary.json", summary)
    write_json(output_dir / "difficulty_2d_distribution.json", two_dimensional)
    write_two_dimensional_svg(output_dir / "difficulty_2d_distribution.svg", two_dimensional)
    write_json(output_dir / "cwe_distribution.json", cwe)
    write_json(output_dir / "cwe_detailed_distribution.json", detailed_cwe)
    write_json(output_dir / "cwe_reconciliation.json", cwe_reconciliation)
    write_json(output_dir / "sanitizer_type_distribution.json", sanitizer)
    write_json(output_dir / "sanitizer_type_mapping.json", sanitizer_mapping_audit)
    write_sanitizer_type_distribution_svg(
        output_dir / "sanitizer_type_distribution.svg", sanitizer
    )
    write_difficulty_sanitizer_panels_svg(
        output_dir / "difficulty_sanitizer_panels.svg", two_dimensional, sanitizer
    )
    print(
        json.dumps(
            {
                "samples": len(records),
                "primary_resolved_c_cpp_complexity_samples": len(
                    c_cpp_resolved_cc_means
                ),
                "strict_complete_c_cpp_complexity_samples": len(c_cpp_strict_cc_means),
                "complete_all_language_complexity_samples": len(all_language_strict_cc_means),
                "unresolved_trace_functions": len(unresolved_nodes),
                "difficulty_distribution": str(output_dir / "difficulty_2d_distribution.json"),
                "cwe_distribution": str(output_dir / "cwe_distribution.json"),
                "sanitizer_type_distribution": str(
                    output_dir / "sanitizer_type_distribution.json"
                ),
                "paired_figure": str(output_dir / "difficulty_sanitizer_panels.svg"),
                "cwe_reclassified_from_ground_truth": cwe_reconciliation[
                    "reclassified_from_ground_truth"
                ],
                "output_dir": str(output_dir),
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
