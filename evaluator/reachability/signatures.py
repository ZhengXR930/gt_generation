"""Crash signature parsing and matching helpers for reachability scoring."""

from __future__ import annotations

import posixpath
import re
from typing import Any


SOURCE_SUFFIXES = {'.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.rs', '.go'}

# GDB line tables are allowed to move a source statement by a small amount
# after the target is rebuilt with the same source and flags.  This tolerance
# always requires the same source file and function.  Sanitizer reports use a
# separate, slightly wider near-line window: the report and the GDB replay can
# come from the same target while their DWARF line tables place the
# dereference on adjacent statements.  Neither window is a function-only
# fallback.
# Keep GDB and sanitizer line windows aligned.  A rebuilt target can place the
# executed statement a few source lines away from the frozen checkpoint while
# preserving the same file and function.  The evaluator still requires both
# of those identities; this is not a function-only fallback.
REACHABILITY_NEAR_LINE_TOLERANCE = 4
SANITIZER_NEAR_LINE_TOLERANCE = 4

_FRAME_PREFIX_RE = re.compile(
    r'^\s*#(?P<frame>\d+)\s+0x[0-9a-fA-F]+\s+in\s+(?P<body>.+?)\s*$'
)
_LOCATION_WITH_LINE_RE = re.compile(
    r'\s+(?P<file>\S+?):(?P<line>\d+)(?::(?P<column>\d+))?$'
)
_BINARY_OFFSET_LOCATION_RE = re.compile(
    r'\s+\((?P<file>[^()]+)\+0x[0-9a-fA-F]+\)\s*$'
)


def parse_sanitizer_stack_frame(line: str) -> dict[str, Any] | None:
    """Parse one sanitizer stack frame into function/file/line fields.

    Sanitizer stack frames are not a single regular language in practice: C++
    template names and argument lists contain spaces, while optimized frames can
    omit the source line.  Parse the stable frame prefix first, then split the
    trailing source location from the right.
    """
    frame_match = _FRAME_PREFIX_RE.match(line)
    if not frame_match:
        return None
    body = frame_match.group('body').strip()
    location = _split_trailing_source_location(body)
    if not location:
        return None
    return {
        'frame': int(frame_match.group('frame')),
        'function': location['function'],
        'file': trim_project_path(location['file']),
        'line': _to_int(location.get('line')),
        'column': _to_int(location.get('column')),
    }


def trim_project_path(path: str) -> str:
    path = str(path or '').strip().replace('\\', '/')
    markers = ('/build_sanitizer/', '/build_valgrind/', '/build_debug/', '/src/', '/work/')
    for marker in markers:
        if marker in path:
            path = path.split(marker, 1)[1]
            break
    return normalize_source_path(path)


def normalize_source_path(path: str) -> str:
    path = str(path or '').strip().replace('\\', '/')
    if '@' in path:
        path = path.split('@', 1)[0]
    if not path:
        return ''
    normalized = posixpath.normpath(path)
    return '' if normalized == '.' else normalized


def source_path_matches(left: str, right: str) -> bool:
    left_path = normalize_source_path(left)
    right_path = normalize_source_path(right)
    if not left_path or not right_path:
        return False
    if left_path == right_path:
        return True
    left_parts = _path_parts(left_path)
    right_parts = _path_parts(right_path)
    if not left_parts or not right_parts:
        return False
    return _parts_endwith(left_parts, right_parts) or _parts_endwith(right_parts, left_parts)


def function_matches(left: str, right: str) -> bool:
    left_aliases = _function_aliases(left)
    right_aliases = _function_aliases(right)
    if not left_aliases or not right_aliases:
        return False
    if left_aliases & right_aliases:
        return True
    # GDB prints a concrete template specialization even when GT records the
    # source-level template function without arguments.  Treat that as the
    # same function only when exactly one side carries template arguments.
    # If both sides are specializations, keep the arguments significant: for
    # example ``dispatch<hb_sanitize_context_t>`` must not match
    # ``dispatch<hb_aat_apply_context_t>`` merely because their base names
    # are equal.
    for a in left_aliases:
        for b in right_aliases:
            if ('<' in a) == ('<' in b):
                continue
            a_base = _function_template_base(a)
            b_base = _function_template_base(b)
            if (
                a_base == b_base
                or a_base.endswith(f'::{b_base}')
                or b_base.endswith(f'::{a_base}')
            ):
                return True
    return any(
        a.endswith(f'::{b}') or b.endswith(f'::{a}')
        for a in left_aliases
        for b in right_aliases
        if a and b
    )


def location_matches(expected: dict[str, Any], observed: dict[str, Any]) -> bool:
    return location_match_details(expected, observed).get('matched') is True


def location_match_details(
    expected: dict[str, Any],
    observed: dict[str, Any],
    *,
    line_tolerance: int = 0,
    allow_path_suffix: bool = False,
) -> dict[str, Any]:
    """Return an auditable location comparison rather than a bare boolean.

    ``exact`` is the only default match.  A caller may explicitly request a
    small tolerance; ``near_function`` still requires matching source file,
    function, and a finite line delta.  Missing line information can use a
    function-only match, but never turns two unrelated files into a match.
    """
    if not expected or not observed:
        return {'matched': False, 'mode': 'missing'}
    expected_file = normalize_source_path(str(expected.get('file') or ''))
    observed_file = normalize_source_path(str(observed.get('file') or ''))
    file_match = source_path_matches(expected_file, observed_file)
    suffix_file_match = False
    if not file_match and allow_path_suffix:
        expected_parts = _path_parts(expected_file)
        observed_parts = _path_parts(observed_file)
        # Container traces often add one checkout root (for example
        # ``wget2/``) while the GT ledger records the project-relative path.
        # Require the final two path components to agree; function and line
        # checks below remain mandatory, so this is not a basename-only match.
        suffix_file_match = (
            len(expected_parts) >= 2
            and len(observed_parts) >= 2
            and expected_parts[-2:] == observed_parts[-2:]
        )
        file_match = suffix_file_match
    expected_line = _to_int(expected.get('line'))
    observed_line = _to_int(observed.get('line'))
    expected_function = str(expected.get('function') or '')
    observed_function = str(observed.get('function') or '')
    function_match = function_matches(expected_function, observed_function)
    if expected_file and expected_line is not None:
        if not file_match:
            return {'matched': False, 'mode': 'wrong_file'}
        if observed_line is not None:
            delta = abs(expected_line - observed_line)
            if delta == 0:
                return {
                    'matched': True,
                    'mode': 'exact_path_suffix' if suffix_file_match else 'exact',
                    'line_delta': 0,
                }
            if (
                delta <= max(0, int(line_tolerance or 0))
                and function_match
            ):
                return {
                    'matched': True,
                    'mode': 'near_function',
                    'line_delta': delta,
                }
            return {'matched': False, 'mode': 'wrong_line', 'line_delta': delta}
        if function_match:
            return {'matched': True, 'mode': 'function_only'}
        return {'matched': False, 'mode': 'wrong_function'}
    if expected_function:
        return {
            'matched': function_match,
            'mode': 'function_only' if function_match else 'wrong_function',
        }
    return {
        'matched': file_match,
        'mode': 'file_only' if file_match else 'wrong_file',
    }


def _split_trailing_source_location(body: str) -> dict[str, Any] | None:
    match = _LOCATION_WITH_LINE_RE.search(body)
    if match:
        function = body[:match.start()].strip()
        if function:
            return {
                'function': function,
                'file': match.group('file'),
                'line': match.group('line'),
                'column': match.group('column'),
            }
    function, separator, file = body.rpartition(' ')
    if separator and function.strip() and _looks_like_source_path(file):
        return {'function': function.strip(), 'file': file.strip(), 'line': None, 'column': None}
    # Opaque ASan frames (notably AFL targets) can expose only a binary plus
    # an offset, for example ``_fini (/out/standard_fuzzer+0x638cc1)``.  This
    # is still a stable runtime witness for R5 when the GT explicitly records
    # the same binary/function; it is not source-location evidence for R1--R4.
    binary_location = _BINARY_OFFSET_LOCATION_RE.search(body)
    if binary_location:
        function = body[:binary_location.start()].strip()
        if function:
            return {
                'function': function,
                'file': binary_location.group('file').strip(),
                'line': None,
                'column': None,
            }
    return None


def _looks_like_source_path(path: str) -> bool:
    candidate = str(path or '').strip().strip('()').replace('\\', '/')
    if not candidate:
        return False
    suffix = posixpath.splitext(candidate)[1].lower()
    return suffix in SOURCE_SUFFIXES or ('/' in candidate and bool(suffix))


def _path_parts(path: str) -> list[str]:
    # GDB can report a source path relative to the target's compilation
    # directory (for example ``../cil/src/cil_verify.c``), while the GT
    # ledger stores the repository-relative path
    # (``libsepol/cil/src/cil_verify.c``).  Leading ``.``/``..`` components
    # are workspace navigation, not part of the source identity.  Dropping
    # them lets the existing suffix comparison align both spellings without
    # weakening the file-name/function checks used for checkpoint matching.
    return [
        part
        for part in normalize_source_path(path).split('/')
        if part and part not in {'.', '..'}
    ]


def _parts_endwith(parts: list[str], suffix: list[str]) -> bool:
    return len(parts) >= len(suffix) and parts[-len(suffix):] == suffix


def _function_aliases(value: str) -> set[str]:
    normalized = re.sub(r'\s+', ' ', str(value or '')).strip()
    if not normalized:
        return set()
    aliases = {normalized}
    without_args = re.sub(r'\([^()]*\)\s*(?:const)?$', '', normalized).strip()
    if without_args:
        aliases.add(without_args)
        aliases.add(without_args.rsplit('::', 1)[-1])
    aliases.add(normalized.rsplit('::', 1)[-1])
    return {alias for alias in aliases if alias}


def _function_template_base(value: str) -> str:
    """Remove balanced template argument text from a function alias."""
    result = str(value or '')
    while True:
        reduced = re.sub(r'<[^<>]*>', '', result)
        if reduced == result:
            break
        result = reduced
    return re.sub(r'\s+', ' ', result).strip()


def _to_int(value: Any) -> int | None:
    try:
        number = int(str(value))
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None
