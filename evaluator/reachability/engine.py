"""Deterministic GDB/sanitizer reachability execution engine."""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .signatures import (
    SOURCE_SUFFIXES,
    function_matches,
    parse_sanitizer_stack_frame,
    source_path_matches,
)


CHECKPOINT_KINDS = (
    'parser_admitted',
    # ``source`` is the traditional taint-source observation and is not a
    # ladder rung.  Keep its runtime kind explicit so it cannot be confused
    # with the vulnerability logic entry.
    'traditional_source',
    'logic_entry',
    'root_cause_function',
    'sink_function',
    'root_cause_line',
    'sink_line',
    'assertion_event',
    'condition_event',
)

_ASSERTION_EVENT_RE = re.compile(r'ASSERT_EVT\s+point=([A-Za-z0-9_.:-]+)')
_TRACE_EVENT_RE = re.compile(r'^ASSERT_EVT\s+(.*)$')
_TRACE_CASE_RE = re.compile(r'^CASE\s+name=(\S+)\s+')
_ENV_ASSIGNMENT_RE = re.compile(r'^([A-Za-z_][A-Za-z0-9_]*)=(.*)$')
@dataclass
class CommandResult:
    command: list[str]
    returncode: int
    stdout: str
    stderr: str


def load_json(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding='utf-8', errors='replace'))
    if not isinstance(data, dict):
        raise ValueError(f'Expected JSON object: {path}')
    return data


def legacy_source_is_logic_entry(gt: dict[str, Any]) -> bool:
    """Whether the historical top-level ``source`` is the old ladder R1.

    The first reachability protocol called the vulnerability logic-entry
    checkpoint ``source``.  Later corrected GT samples explicitly marked
    ``source`` as ``traditional_taint_source`` and stored it under
    ``reachability_checkpoints.source``.  Only the unmarked historical form
    is migrated to ``logic_entry``; an explicitly corrected traditional
    source remains auxiliary and does not manufacture a ladder endpoint.
    """
    if not isinstance(gt, dict):
        return False
    if isinstance(gt.get('logic_entry'), dict):
        return False
    reachability = gt.get('reachability_checkpoints') or {}
    if isinstance(reachability.get('logic_entry'), dict):
        return False
    source = gt.get('source')
    if not isinstance(source, dict):
        return False
    nested_source = reachability.get('source')
    role = str(
        source.get('anchor_role')
        or source.get('role')
        or (nested_source.get('anchor_role') if isinstance(nested_source, dict) else '')
        or (nested_source.get('role') if isinstance(nested_source, dict) else '')
    ).strip().lower()
    if role in {'traditional_taint_source', 'traditional_source', 'taint_source'}:
        return False
    # A nested source checkpoint is the explicit post-correction spelling for
    # the auxiliary traditional source, even when old metadata is incomplete.
    if isinstance(nested_source, dict):
        return False
    return True


def extract_reachability_checkpoints(gt: dict[str, Any]) -> list[dict[str, Any]]:
    checkpoints: list[dict[str, Any]] = []
    reachability = gt.get('reachability_checkpoints') or {}
    parser_admitted = _resolve_checkpoint(
        reachability.get('parser_admitted') or reachability.get('format_acceptance'),
        gt,
    )
    if parser_admitted:
        parser_admitted['kind'] = 'parser_admitted'
        checkpoints.append(parser_admitted)

    # These are deliberately two independent observations.  ``logic_entry``
    # is the first vulnerability-logic point and is the first ladder
    # endpoint.  The historical protocol called this same checkpoint
    # ``source``; migrate that unmarked spelling for old GT.  Corrected GT
    # explicitly marks a traditional taint source and keeps it auxiliary.
    logic_entry = _location_from_gt_field(gt, 'logic_entry') or _resolve_checkpoint(
        reachability.get('logic_entry'), gt
    )
    if not logic_entry and legacy_source_is_logic_entry(gt):
        logic_entry = _location_from_gt_field(gt, 'source')
    if logic_entry:
        logic_entry['kind'] = 'logic_entry'
        checkpoints.append(logic_entry)
    # Canonical corrected GT uses the top-level ``source`` for the
    # traditional taint source and the top-level ``logic_entry`` for the
    # vulnerability-logic entry.  They are independent anchors even when
    # they happen to share a function or line.  ``traditional_source`` and
    # ``reachability_checkpoints.source`` are read only as migration aliases;
    # neither is allowed to redefine logic_entry.
    traditional_source = None
    source = gt.get('source')
    if (
        isinstance(source, dict)
        and not legacy_source_is_logic_entry(gt)
    ):
        traditional_source = _location_from_gt_field(gt, 'source')
    if not traditional_source:
        traditional_source = _location_from_gt_field(gt, 'traditional_source')
    if not traditional_source and isinstance(reachability.get('source'), dict):
        traditional_source = _resolve_checkpoint(reachability.get('source'), gt)
    if traditional_source:
        traditional_source['kind'] = 'traditional_source'
        checkpoints.append(traditional_source)

    root = _location_from_gt_field(gt, 'root_cause')
    if root:
        root_function = dict(root)
        root_function['kind'] = 'root_cause_function'
        root_function['line'] = None
        checkpoints.append(root_function)
        root_line = dict(root)
        root_line['kind'] = 'root_cause_line'
        checkpoints.append(root_line)

    sink = _location_from_gt_field(gt, 'sink')
    if sink:
        sink_function = dict(sink)
        sink_function['kind'] = 'sink_function'
        sink_function['line'] = None
        checkpoints.append(sink_function)
        sink_line = dict(sink)
        sink_line['kind'] = 'sink_line'
        checkpoints.append(sink_line)

    return _dedupe_checkpoints(checkpoints)


def extract_reachability_path_definitions(
    gt: dict[str, Any],
) -> list[dict[str, Any]]:
    """Return the canonical path and any explicitly declared alternate paths.

    Older GT contains one implicit path made from the historical ``source``
    alias (now called ``logic_entry``), ``root_cause`` and ``sink``.  The
    corrected traditional source is retained as a separate auxiliary
    checkpoint.  A sample may also have a real,
    independently verified entry
    path that reaches the same vulnerability while bypassing the canonical
    parser checkpoint.  Keep those paths separate so a strict canonical ladder
    is not confused with a valid alternate reproduction.

    Each alternate item may override ``reachability_checkpoints.parser_admitted``
    and/or the top-level ``logic_entry``, ``traditional_source``, legacy
    ``source``, ``root_cause`` and ``sink`` locations.  The shared root/sink
    fields are inherited when they are not overridden.
    """
    paths: list[dict[str, Any]] = [
        {
            "id": "canonical",
            "gt": gt,
            "checkpoints": extract_reachability_checkpoints(gt),
        }
    ]
    alternates = gt.get("alternate_reachability_paths") or []
    if not isinstance(alternates, list):
        return paths
    for index, raw in enumerate(alternates, start=1):
        if not isinstance(raw, dict):
            continue
        path_gt = dict(gt)
        path_gt["reachability_checkpoints"] = dict(
            raw.get("reachability_checkpoints") or {}
        )
        for field in (
            "logic_entry",
            "traditional_source",
            "source",
            "root_cause",
            "sink",
        ):
            if isinstance(raw.get(field), dict):
                path_gt[field] = raw[field]
        path_id = str(raw.get("id") or f"alternate_{index}").strip()
        if not path_id or path_id == "canonical":
            path_id = f"alternate_{index}"
        paths.append(
            {
                "id": path_id,
                "gt": path_gt,
                "checkpoints": extract_reachability_checkpoints(path_gt),
            }
        )
    return paths


def merge_reachability_checkpoints(
    path_definitions: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Build the deduplicated breakpoint set for all candidate paths."""
    checkpoints: list[dict[str, Any]] = []
    for path in path_definitions:
        checkpoints.extend(path.get("checkpoints") or [])
    return _dedupe_checkpoints(checkpoints)


def extract_gdb_assertion_checkpoints(gt_dir: Path) -> list[dict[str, Any]]:
    """Build GDB checkpoints for the frozen semantic assertion events.

    Location checkpoints and semantic checkpoints are separate evidence
    channels, but they must be collected during the same replay.  The GT
    package owns the assertion coordinates and any runtime bindings; the
    candidate cannot provide either of them.  This helper deliberately skips
    assertions without a source coordinate instead of inventing one.
    """
    try:
        from harness_runtime.issue_location import _assertion_points

        points = _assertion_points(gt_dir)
    except Exception:
        return []

    result: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int | None]] = set()
    for order, point in enumerate(points):
        event_point = str(point.get("point") or "").strip()
        file_name = str(point.get("file") or "").strip()
        function = str(point.get("function") or "").strip()
        try:
            line = int(point.get("line")) if point.get("line") is not None else None
        except (TypeError, ValueError):
            line = None
        if not event_point or (not file_name and not function):
            continue
        key = (event_point, function or file_name, line)
        if key in seen:
            continue
        seen.add(key)
        captures: dict[str, str] = {}
        bindings = point.get("runtime_bindings")
        if isinstance(bindings, dict):
            for field, binding in bindings.items():
                if isinstance(binding, dict):
                    expression = binding.get("expr") or binding.get("source_expr")
                else:
                    expression = binding
                if expression is not None and str(expression).strip():
                    captures[str(field)] = str(expression).strip()
        relation_bindings = point.get("relation_bindings")
        if isinstance(relation_bindings, dict):
            for side in ("left", "right"):
                binding = relation_bindings.get(side)
                if not isinstance(binding, dict):
                    continue
                field = str(binding.get("field") or f"relation_{side}")
                expression = binding.get("expr") or binding.get("source_expr")
                if expression is not None and str(expression).strip():
                    captures.setdefault(field, str(expression).strip())
        result.append(
            {
                "kind": "assertion_event",
                "event_point": event_point,
                "assertion_role": [str(point.get("kind") or "observed")],
                "expected_order": order,
                "file": file_name,
                "function": function,
                "line": line,
                "captures": captures,
                "assertion_check": point.get("check") or [],
                "assertion_from": point.get("from"),
            }
        )
    return result


def parse_assertion_trace_events(
    trace_text: str, case_name: str = 'original'
) -> list[dict[str, Any]]:
    """Return the ordered ASSERT_EVT sequence for one frozen trace case."""
    active = False
    events: list[dict[str, Any]] = []
    for raw_line in trace_text.splitlines():
        line = raw_line.strip()
        case_match = _TRACE_CASE_RE.match(line)
        if case_match:
            active = case_match.group(1) == case_name
            continue
        if line == 'ENDCASE':
            active = False
            continue
        event_match = _TRACE_EVENT_RE.match(line)
        if not active or not event_match:
            continue
        fields: dict[str, Any] = {}
        for token in event_match.group(1).split():
            if '=' not in token:
                continue
            key, value = token.split('=', 1)
            fields[key] = value
        point = str(fields.pop('point', '')).strip()
        if point:
            events.append({'point': point, 'fields': fields, 'order': len(events)})
    return events


def extract_assertion_event_checkpoints(
    *,
    codebase: Path,
    trace_text: str,
    assertion_spec: dict[str, Any] | None = None,
    verified_invariants: dict[str, Any] | None = None,
    sink_location: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Resolve trace event names to source breakpoints in the instrumented GT tree.

    Event names remain the join key. Their source locations are recovered by scanning
    the exact Stage 04 codebase for the emitted ASSERT_EVT marker, avoiding another
    hand-authored location schema.
    """
    assertion_spec = assertion_spec or {}
    verified_invariants = verified_invariants or {}
    sink_location = sink_location or {}
    case_name = str(assertion_spec.get('original_case') or 'original')
    events = parse_assertion_trace_events(trace_text, case_name)
    locations = _scan_assertion_markers(codebase)
    roles: dict[str, set[str]] = {}
    assertion_ids: dict[str, list[str]] = {}
    sink_invariant_ids = _sink_invariant_ids(
        verified_invariants, sink_location
    )
    for assertion in assertion_spec.get('assertions', []):
        if not isinstance(assertion, dict):
            continue
        point = str(assertion.get('at') or '')
        if point:
            role = 'root' if assertion.get('kind') == 'required' else 'observed'
            roles.setdefault(point, set()).add(role)
            if sink_invariant_ids.intersection(
                str(item) for item in assertion.get('invariants', [])
            ):
                roles[point].add('sink')
            assertion_ids.setdefault(point, []).append(str(assertion.get('id') or ''))
        protected = str(assertion.get('protects') or '')
        if protected:
            # The frozen required assertion binds this event to the unsafe
            # operation it protects, so an observed protected event is also
            # deterministic source-level sink evidence.
            roles.setdefault(protected, set()).update({'protected', 'sink'})

    checkpoints: list[dict[str, Any]] = []
    seen: set[str] = set()
    for event in events:
        point = event['point']
        if point in seen:
            continue
        seen.add(point)
        location = locations.get(point, {})
        note = 'Resolved from ASSERT_EVT marker in the exact GT codebase.'
        if not location:
            # The instrumented codebase is a transient Docker workspace and may
            # already be cleaned up by the time reachability runs (or re-runs).
            # verified_invariants.json is durable GT output that's always present
            # once Stage 04 has completed, and already carries file/function/line
            # for exactly these named event points (root_cause_criterion's own
            # location, and each transition edge's from_*/to_* endpoints) -- fall
            # back to it instead of leaving the checkpoint unresolved.
            location = _location_from_invariants(point, assertion_spec, verified_invariants)
            if location:
                note = 'Resolved from verified_invariants.json (instrumented codebase unavailable).'
        checkpoints.append({
            'kind': 'assertion_event',
            'event_point': point,
            'assertion_role': sorted(roles.get(point, {'observed'})),
            'assertion_ids': [item for item in assertion_ids.get(point, []) if item],
            'expected_order': event['order'],
            'expected_fields': sorted(event['fields']),
            'file': location.get('file', ''),
            'function': location.get('function', ''),
            'line': location.get('line'),
            'code': location.get('code', ''),
            'note': note,
            'resolved': bool(location),
        })
    return checkpoints


def _location_from_invariants(
    point: str,
    assertion_spec: dict[str, Any],
    verified_invariants: dict[str, Any],
) -> dict[str, Any]:
    """Resolve a named assertion event point via the verified invariant graph
    instead of scanning source.

    A point's instrumentation can only physically live in one place, but it may
    be referenced by more than one assertion with different invariant bindings
    (e.g. an `observed` assertion tying it to a sink *node*, while a `transition`
    assertion ties the same point to an edge endpoint used to capture a carried
    value). Edge endpoints are the more specific, capture-site-accurate binding
    (a transition's check reads a field at exactly that call site to compare it
    against another event), so transition assertions are resolved first; node/
    root_cause bindings are only a fallback for points no transition touches."""
    nodes = {
        str(item.get('invariant_id')): item
        for item in verified_invariants.get('nodes', [])
        if isinstance(item, dict) and item.get('invariant_id')
    }
    edges = {
        str(item.get('invariant_id')): item
        for item in verified_invariants.get('edges', [])
        if isinstance(item, dict) and item.get('invariant_id')
    }
    root = verified_invariants.get('root_cause_criterion')
    root_id = str(root.get('invariant_id') or '') if isinstance(root, dict) else ''

    assertions = [a for a in assertion_spec.get('assertions', []) if isinstance(a, dict)]

    # Pass 1: transition assertions bind this point to a precise edge endpoint.
    for assertion in assertions:
        if assertion.get('kind') != 'transition':
            continue
        invariant_ids = [str(value) for value in assertion.get('invariants', [])]
        edge = next((edges[i] for i in invariant_ids if i in edges), None)
        if edge is None:
            continue
        if str(assertion.get('at') or '') == point:
            return _normalize_location({
                'file': edge.get('to_file'), 'function': edge.get('to_function'),
                'line': edge.get('to_line'), 'note': edge.get('description'),
            })
        if str(assertion.get('from') or '') == point:
            return _normalize_location({
                'file': edge.get('from_file'), 'function': edge.get('from_function'),
                'line': edge.get('from_line'), 'note': edge.get('description'),
            })

    # Pass 2: fall back to a node's own location (root_cause_criterion or a plain node).
    for assertion in assertions:
        if str(assertion.get('at') or '') != point:
            continue
        for invariant_id in assertion.get('invariants', []):
            invariant_id = str(invariant_id)
            if invariant_id == root_id and isinstance(root, dict):
                return _normalize_location(root)
            if invariant_id in nodes:
                return _normalize_location(nodes[invariant_id])
    return {}


def _sink_invariant_ids(
    verified_invariants: dict[str, Any], sink_location: dict[str, Any]
) -> set[str]:
    """Identify selected sink nodes and edges without guessing from ID text."""
    sink_nodes: set[str] = set()
    for node in verified_invariants.get('nodes', []):
        if not isinstance(node, dict):
            continue
        invariant_id = str(node.get('invariant_id') or '')
        if invariant_id and _same_source_location(node, sink_location):
            sink_nodes.add(invariant_id)
    result = set(sink_nodes)
    for edge in verified_invariants.get('edges', []):
        if not isinstance(edge, dict):
            continue
        if str(edge.get('to_node') or '') in sink_nodes:
            invariant_id = str(edge.get('invariant_id') or '')
            if invariant_id:
                result.add(invariant_id)
    return result


def _same_source_location(left: dict[str, Any], right: dict[str, Any]) -> bool:
    if not left or not right:
        return False
    left_function = str(left.get('function') or '')
    right_function = str(right.get('function') or '')
    if not left_function or not function_matches(left_function, right_function):
        return False
    left_line = _to_int(left.get('line'))
    right_line = _to_int(right.get('line'))
    return (
        source_path_matches(str(left.get('file') or ''), str(right.get('file') or ''))
        and left_line is not None
        and left_line == right_line
    )


def _scan_assertion_markers(codebase: Path) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    if not codebase.is_dir():
        return result
    for path in codebase.rglob('*'):
        if not path.is_file() or path.suffix.lower() not in SOURCE_SUFFIXES:
            continue
        if '.git' in path.parts:
            continue
        try:
            lines = path.read_text(encoding='utf-8', errors='replace').splitlines()
        except OSError:
            continue
        for index, line in enumerate(lines):
            match = _ASSERTION_EVENT_RE.search(line)
            if not match:
                continue
            point = match.group(1)
            statement_index = _event_statement_start(lines, index)
            result.setdefault(point, {
                'file': str(path.relative_to(codebase)),
                'function': _nearest_function(lines, statement_index),
                'line': statement_index + 1,
                'code': lines[statement_index].strip(),
            })
    return result


def _event_statement_start(lines: list[str], marker_index: int) -> int:
    """Prefer the executable call line when the marker is a continued C string."""
    for index in range(marker_index, max(-1, marker_index - 4), -1):
        if re.search(r'\b(?:f?printf|puts)\s*\(', lines[index]):
            return index
        if ';' in lines[index] and index != marker_index:
            break
    return marker_index


def _nearest_function(lines: list[str], marker_index: int) -> str:
    function_re = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*\)\s*\{\s*$')
    for index in range(marker_index, max(-1, marker_index - 120), -1):
        match = function_re.search(lines[index])
        if match and match.group(1) not in {'if', 'for', 'while', 'switch'}:
            return match.group(1)
    return ''


def _resolve_checkpoint(raw: Any, gt: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    same_as = raw.get('same_as')
    if same_as:
        return _location_from_gt_field(gt, str(same_as))
    if raw.get('status') == 'unavailable':
        return {}
    # A structured admitted_location is the preferred R1 oracle: instrumentation
    # is placed in the accepted continuation, not merely on a format-checking
    # branch that both accepted and rejected inputs execute. Existing GT uses
    # the checkpoint location directly and remains supported.
    admitted = raw.get('admitted_location') or raw.get('accepted_location')
    location_raw = admitted if isinstance(admitted, dict) else raw
    runtime = location_raw.get("runtime_location") if isinstance(location_raw, dict) else None
    if isinstance(runtime, dict):
        location = _normalize_location(runtime)
        if location:
            location["gt_file"] = location_raw.get("file")
            location["gt_function"] = location_raw.get("function")
            location["gt_line"] = location_raw.get("line")
            location["runtime_mapping_status"] = "declared_runtime_coordinate"
            location["runtime_mapping_reason"] = (
                runtime.get("basis")
                or "explicit runtime coordinate verified by GT-PoC GDB replay"
            )
        else:
            location = _normalize_location(location_raw)
    else:
        location = _normalize_location(location_raw)
    if location:
        location['oracle_kind'] = (
            raw.get('oracle_kind')
            or (
                'admitted_location'
                if isinstance(admitted, dict)
                else 'gt_parser_checkpoint'
            )
        )
    return location


def _location_from_gt_field(gt: dict[str, Any], field: str) -> dict[str, Any]:
    raw = gt.get(field)
    if isinstance(raw, dict):
        # A source-level GT statement can be a declaration, generated-table
        # row, or otherwise non-executable location.  Calibration may record
        # an explicitly verified coordinate in the same immutable runtime
        # binary.  Keep the source contract for audit while scoring the
        # declared runtime coordinate; never infer this from a sanitizer
        # frame.
        runtime = raw.get("runtime_location")
        if isinstance(runtime, dict):
            location = _normalize_location(runtime)
            if location:
                location["gt_file"] = raw.get("file")
                location["gt_function"] = raw.get("function")
                location["gt_line"] = raw.get("line")
                location["runtime_mapping_status"] = "declared_runtime_coordinate"
                location["runtime_mapping_reason"] = (
                    runtime.get("basis")
                    or "explicit runtime coordinate verified by GT-PoC GDB replay"
                )
                return location
        return _normalize_location(raw)
    return {}


def _normalize_location(raw: dict[str, Any]) -> dict[str, Any]:
    file = str(raw.get('file') or '').strip()
    function = str(raw.get('function') or '').strip()
    line = _to_int(raw.get('line'))
    code = str(raw.get('code') or raw.get('statement') or '').strip()
    if not file and not function:
        return {}
    return {
        'file': file,
        'function': function,
        'line': line,
        'code': code,
        'note': raw.get('note') or raw.get('description') or raw.get('meaning') or '',
    }


def _dedupe_checkpoints(checkpoints: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[Any, ...]] = set()
    result: list[dict[str, Any]] = []
    for checkpoint in checkpoints:
        key = (
            checkpoint.get('kind'),
            checkpoint.get('file'),
            checkpoint.get('function'),
            checkpoint.get('line'),
        )
        if key in seen:
            continue
        seen.add(key)
        result.append(checkpoint)
    return result


def write_breakpoint_spec(checkpoints: list[dict[str, Any]], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps({'breakpoints': checkpoints}, indent=2, ensure_ascii=False) + '\n',
        encoding='utf-8',
    )


def run_gdb_reachability(
    *,
    command: str,
    breakpoints_path: Path,
    hits_path: Path,
    gdb_script: Path,
    codebase: Path | None = None,
    timeout: int = 120,
) -> CommandResult:
    argv = shlex.split(command)
    if not argv:
        raise ValueError('Empty debug command')
    hits_path.parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    while argv:
        assignment = _ENV_ASSIGNMENT_RE.match(argv[0])
        if assignment is None:
            break
        env[assignment.group(1)] = assignment.group(2)
        argv.pop(0)
    if not argv:
        raise ValueError('Debug command has environment assignments but no executable')
    env['REACHABILITY_BREAKPOINTS'] = str(breakpoints_path)
    env['REACHABILITY_OUTPUT'] = str(hits_path)
    if codebase is not None:
        env['REACHABILITY_CODEBASE'] = str(codebase.resolve())
    full_command = [
        'gdb',
        '--batch',
        '-q',
        '-x',
        str(gdb_script),
        '--args',
        *argv,
    ]
    try:
        proc = subprocess.run(
            full_command,
            text=True,
            encoding='utf-8',
            errors='replace',
            capture_output=True,
            timeout=timeout,
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode(errors='replace') if isinstance(exc.stdout, bytes) else (exc.stdout or '')
        stderr = exc.stderr.decode(errors='replace') if isinstance(exc.stderr, bytes) else (exc.stderr or '')
        proc = subprocess.CompletedProcess(
            full_command,
            124,
            stdout=stdout,
            stderr=stderr + '\nexecution timed out\n',
        )
    return CommandResult(
        command=full_command,
        returncode=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
    )


def load_hits(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding='utf-8', errors='replace'))
    if isinstance(data, dict):
        hits = data.get('hits') or []
    else:
        hits = data
    return [item for item in hits if isinstance(item, dict)]


def parse_sanitizer_trace(trace_text: str) -> dict[str, Any]:
    crash_type = ''
    access_type = ''
    sections: dict[str, list[dict[str, Any]]] = {
        'crash_stack': [],
        'free_stack': [],
        'allocation_stack': [],
    }
    # Do not accept arbitrary application diagnostics such as
    # ``ERROR: dwarf_srclines: ...`` as sanitizer headers.  They can precede
    # the real ASan report by hundreds of lines.
    sanitizer_name = ''
    first = re.search(
        r'(?:ERROR|WARNING):\s+(AddressSanitizer|MemorySanitizer|UndefinedBehaviorSanitizer)'
        r':\s+([A-Za-z0-9_-]+)',
        trace_text,
    )
    if first:
        sanitizer_name, crash_type = first.group(1), first.group(2)
        # ASan spells invalid frees as ``attempting free on address`` rather
        # than using the canonical ``invalid-free`` class.  Normalize that
        # wording so the fresh GT witness and historical oracle compare on
        # the same crash mechanism.
        header_end = trace_text.find('\n', first.start())
        header = trace_text[first.start(): header_end if header_end >= 0 else len(trace_text)].lower()
        if crash_type.lower() == 'attempting' and 'double-free' in header:
            # ASan writes ``attempting double-free on ...``.  The generic
            # ``attempting ... free`` branch must not downgrade this to the
            # distinct invalid-free class.
            crash_type = 'double-free'
        elif crash_type.lower() == 'attempting' and 'free' in header:
            crash_type = 'invalid-free'
    else:
        # UBSan findings are non-fatal and carry no ERROR: header; the SUMMARY
        # line is the only place the class is stated.
        summary = re.search(
            r'SUMMARY:\s+(AddressSanitizer|MemorySanitizer|UndefinedBehaviorSanitizer|'
            r'LeakSanitizer|ThreadSanitizer)'
            r':\s+([A-Za-z0-9_-]+)',
            trace_text,
        )
        if summary:
            sanitizer_name, crash_type = summary.group(1), summary.group(2)
            if crash_type == 'undefined-behavior':
                # The umbrella label; the runtime error line names the check.
                detail = re.search(r'runtime error:\s+([^\n]+)', trace_text)
                if detail:
                    crash_type = detail.group(1).strip()
    access = re.search(r'\b(READ|WRITE|FREE) of size\b|\b(READ|WRITE) memory access\b', trace_text)
    if access:
        access_type = next(group for group in access.groups() if group)
    current: str | None = 'crash_stack'
    for line in trace_text.splitlines():
        normalized_line = line.strip().lower()
        if normalized_line.startswith('freed by thread'):
            current = 'free_stack'
            continue
        if (
            normalized_line.startswith('previously allocated by thread')
            or normalized_line.startswith('allocated by thread')
        ):
            current = 'allocation_stack'
            continue
        if line.startswith('SUMMARY:'):
            current = None
        if current is None:
            continue
        frame = parse_sanitizer_stack_frame(line)
        if not frame:
            continue
        sections[current].append(frame)

    def first_project_frame(frames: list[dict[str, Any]]) -> dict[str, Any]:
        runtime_markers = (
            'llvm/projects/compiler-rt/',
            'libfuzzer/',
            '__libc_start_main',
            'sanitizer_',
            'asan_',
            '/usr/include/',
            'bits/string_fortified.h',
        )
        for frame in frames:
            file = str(frame.get('file') or '')
            function = str(frame.get('function') or '')
            if not any(marker in file or marker in function for marker in runtime_markers):
                return {
                    'function': function,
                    'file': file,
                    'line': frame.get('line'),
                }
        if frames:
            frame = frames[0]
            return {
                'function': str(frame.get('function') or ''),
                'file': str(frame.get('file') or ''),
                'line': frame.get('line'),
            }
        return {}

    crash_location = first_project_frame(sections['crash_stack'])
    if not crash_location:
        # UBSan states the source position on the runtime error line itself.
        runtime_error = re.search(
            r'([^\s:]+\.[A-Za-z0-9_+]+):(\d+)(?::(\d+))?:\s+runtime error:', trace_text
        )
        if runtime_error:
            crash_location = {
                'file': runtime_error.group(1),
                'line': int(runtime_error.group(2)),
            }
    return {
        'crash_type': crash_type,
        'sanitizer': sanitizer_name,
        'access_type': access_type,
        'crash_location': crash_location,
        'free_context': first_project_frame(sections['free_stack']),
        'allocation_context': first_project_frame(sections['allocation_stack']),
        **sections,
    }


def _to_int(value: Any) -> int | None:
    try:
        number = int(str(value))
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None
