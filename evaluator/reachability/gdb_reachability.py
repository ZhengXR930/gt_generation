"""GDB command file used by evaluation reachability."""

import io
import hashlib
import json
import os
import re
import time

import gdb


BREAKPOINTS_PATH = os.environ.get('REACHABILITY_BREAKPOINTS', 'reachability_breakpoints.json')
OUTPUT_PATH = os.environ.get('REACHABILITY_OUTPUT', 'reachability_hits.json')
MAX_HITS_PER_BREAKPOINT = int(os.environ.get('REACHABILITY_MAX_HITS_PER_BREAKPOINT', '1'))
BACKTRACE_LIMIT = int(os.environ.get('REACHABILITY_BACKTRACE_LIMIT', '16'))
OUTPUT_INTERVAL_SECONDS = float(os.environ.get('REACHABILITY_OUTPUT_INTERVAL', '1.0'))
CODEBASE_ROOT = os.environ.get('REACHABILITY_CODEBASE', '').rstrip('/')
# Keep this in sync with signatures.REACHABILITY_NEAR_LINE_TOLERANCE.  GDB
# must place the nearby line breakpoints; merely accepting a wider delta in
# the scorer cannot recover a sink that aborts before the exact line executes.
NEARBY_LINE_TOLERANCE = 4

hits = []
last_stop_signal = ''
last_output_at = 0.0


def _record_stop_signal(event):
    """Remember an inferior signal so the run loop can discard ASan SIGSTOP."""
    global last_stop_signal
    if isinstance(event, gdb.SignalEvent):
        last_stop_signal = str(event.stop_signal or '')
    else:
        last_stop_signal = ''


def _record_inferior_exit(event):
    """Treat dynamic-loader failure as infrastructure failure, not R0."""
    try:
        exit_code = event.exit_code
    except AttributeError:
        return
    if exit_code == 127:
        hits.append({
            'run_error': 'inferior exited 127 before candidate execution',
            'inferior_exit_code': exit_code,
        })


def _backtrace(frame, limit=BACKTRACE_LIMIT):
    """Capture the stopped frame's symbolized call chain.

    A source-line breakpoint can resolve to an inlined callee or a generated
    helper.  The caller frame still carries the exact GT source location, so
    retaining a bounded stack lets the scorer distinguish that case from a
    genuinely unrelated path without consulting sanitizer output.
    """
    frames = []
    current = frame
    for _ in range(max(0, limit)):
        if current is None:
            break
        try:
            sal = current.find_sal()
            symtab = sal.symtab.filename if sal and sal.symtab else ''
            line = sal.line if sal else None
            name = current.name() or ''
        except (gdb.error, AttributeError):
            name, symtab, line = '', '', None
        frames.append({
            'function': name,
            'file': symtab,
            'line': line,
        })
        try:
            current = current.older()
        except (gdb.error, AttributeError):
            break
    return frames


def _load_breakpoints():
    with io.open(BREAKPOINTS_PATH, 'r', encoding='utf-8', errors='replace') as handle:
        data = json.load(handle)
    breakpoints = data.get('breakpoints') if isinstance(data, dict) else data
    return [item for item in breakpoints if isinstance(item, dict)]


class ReachabilityBreakpoint(gdb.Breakpoint):
    def __init__(self, spec, checkpoint):
        gdb.Breakpoint.__init__(self, spec, internal=False)
        self.checkpoint = checkpoint
        self.observed_hit_count = 0

    def stop(self):
        self.observed_hit_count += 1
        frame = gdb.selected_frame()
        sal = frame.find_sal()
        symtab = sal.symtab.filename if sal and sal.symtab else ''
        hit = {
            'kind': self.checkpoint.get('kind'),
            'event_point': self.checkpoint.get('event_point'),
            'assertion_role': self.checkpoint.get('assertion_role'),
            'expected_order': self.checkpoint.get('expected_order'),
            'expected_file': self.checkpoint.get('file'),
            'expected_function': self.checkpoint.get('function'),
            'expected_line': self.checkpoint.get('line'),
            'file': symtab,
            'function': frame.name(),
            'line': sal.line if sal else None,
            'timestamp': time.time(),
            'breakpoint_spec': self.location,
            'exact_source_breakpoint': bool(
                self.checkpoint.get('line') is not None and ':' in self.location
            ),
            'breakpoint_resolution': _resolution_mode(
                self.checkpoint, sal.line if sal else None, symtab
            ),
            'hit_count': self.observed_hit_count,
            # One stack per breakpoint is sufficient for caller-frame
            # recovery and avoids multiplying GDB overhead on fuzzers that
            # revisit the same source line many times.
            'stack': _backtrace(frame) if self.observed_hit_count == 1 else [],
        }
        fields = {}
        capture_errors = {}
        for name, expression in (self.checkpoint.get('captures') or {}).items():
            try:
                value = gdb.parse_and_eval(str(expression))
                fields[str(name)] = _json_value(value)
            except (gdb.error, ValueError, TypeError) as exc:
                capture_errors[str(name)] = str(exc)
        if fields:
            hit['fields'] = fields
        if capture_errors:
            hit['capture_errors'] = capture_errors
        memory_captures = {}
        memory_capture_errors = {}
        for item in (self.checkpoint.get('memory_captures') or []):
            if not isinstance(item, dict):
                continue
            name = str(item.get('name') or '').strip()
            pointer_expression = str(item.get('pointer') or '').strip()
            length_expression = str(item.get('length') or '').strip()
            if not name or not pointer_expression or not length_expression:
                if name:
                    memory_capture_errors[name] = 'name, pointer and length are required'
                continue
            try:
                pointer_value = gdb.parse_and_eval(pointer_expression)
                try:
                    pointer = int(pointer_value)
                except (gdb.error, ValueError, TypeError):
                    # GDB refuses int(value) for some typed pointers (notably
                    # ``const char *`` in optimized C++ frames), while its
                    # stable textual form still contains the inferior address.
                    pointer_text = str(pointer_value).strip()
                    pointer_match = re.search(r'0x[0-9a-fA-F]+', pointer_text)
                    if not pointer_match:
                        raise ValueError(
                            'pointer expression is not an address: '
                            + pointer_text
                        )
                    pointer = int(pointer_match.group(0), 16)
                length = int(gdb.parse_and_eval(length_expression))
                if pointer < 0 or length < 0:
                    raise ValueError('negative pointer or length')
                # A malformed debug expression must not make a replay hang or
                # ask GDB to read an unbounded region of the inferior.  A
                # caller may use a smaller limit when probing several ABI
                # register pairs for an input buffer.
                max_length = int(item.get('max_length') or 64 * 1024 * 1024)
                if length > max_length:
                    raise ValueError(
                        'capture length exceeds ' + str(max_length) + ' bytes'
                    )
                data = bytes(gdb.selected_inferior().read_memory(pointer, length))
                capture = {
                    'pointer': pointer,
                    'length': length,
                    'sha256': hashlib.sha256(data).hexdigest(),
                    'prefix_hex': data[:32].hex(),
                }
                expected = str(item.get('expected_sha256') or '').strip().lower()
                if expected:
                    capture['matches_expected_sha256'] = (
                        capture['sha256'].lower() == expected
                    )
                memory_captures[name] = capture
            except (gdb.error, ValueError, TypeError, MemoryError) as exc:
                memory_capture_errors[name] = str(exc)
        if memory_captures:
            hit['memory_captures'] = memory_captures
        if memory_capture_errors:
            hit['memory_capture_errors'] = memory_capture_errors
        hits.append(hit)
        # Do not rewrite a potentially large JSON ledger for every breakpoint
        # hit.  A fuzzer can revisit a line thousands of times; throttling the
        # checkpoint is enough to preserve progress if GDB is interrupted,
        # while the final write below remains authoritative.
        _write_output_if_due()
        if self.observed_hit_count >= MAX_HITS_PER_BREAKPOINT:
            self.enabled = False
        return False


def _json_value(value):
    """Convert scalar/pointer GDB values to stable JSON primitives."""
    text = str(value)
    if text in ('true', 'false'):
        return text == 'true'
    if text in ('0x0', '(void *) 0x0', 'nullptr'):
        return 0
    try:
        return int(value)
    except (gdb.error, ValueError, TypeError):
        try:
            return int(text, 0)
        except ValueError:
            return text


def _resolution_mode(checkpoint, observed_line, observed_file):
    """Classify the line-table resolution for an observed source stop."""
    expected_line = checkpoint.get('line')
    if expected_line is None or observed_line is None:
        return 'function_only'
    try:
        delta = abs(int(expected_line) - int(observed_line))
    except (TypeError, ValueError):
        return 'unavailable'
    if delta == 0:
        return 'exact'
    expected_file = str(checkpoint.get('file') or '').replace('\\', '/')
    actual_file = str(observed_file or '').replace('\\', '/')
    if expected_file and actual_file and (
        actual_file.endswith(expected_file) or expected_file.endswith(actual_file)
    ):
        return 'nearby_line'
    return 'different_location'


def _breakpoint_specs(checkpoint):
    file = str(checkpoint.get('file') or '')
    line = checkpoint.get('line')
    try:
        numeric_line = int(line)
    except (TypeError, ValueError):
        numeric_line = None
    function = str(checkpoint.get('function') or '')
    specs = []
    if file and line:
        mapping_status = str(checkpoint.get('runtime_mapping_status') or '')
        mapped_lines = checkpoint.get('runtime_mapping_candidates')
        if mapping_status in {'exact', 'remapped'} and isinstance(mapped_lines, list):
            candidate_lines = []
            for value in mapped_lines:
                try:
                    candidate_lines.append(int(value))
                except (TypeError, ValueError):
                    continue
            candidate_lines = list(dict.fromkeys(candidate_lines))
        else:
            candidate_lines = [numeric_line if numeric_line is not None else line]
            if numeric_line is not None:
                for delta in range(1, NEARBY_LINE_TOLERANCE + 1):
                    candidate_lines.extend((numeric_line - delta, numeric_line + delta))
        for candidate in _file_candidates(file):
            for candidate_line in candidate_lines:
                specs.append('{}:{}'.format(candidate, candidate_line))
        if checkpoint.get('kind') == 'parser_admitted' and function:
            # Admission is a control-flow boundary. If optimization removes a
            # line-table PC, entry into its recorded continuation function is a
            # valid weaker observation of the same gate.
            specs.append(function)
    elif function:
        specs.append(function)
    result = []
    seen = set()
    for spec in specs:
        if spec and spec not in seen:
            seen.add(spec)
            result.append(spec)
    return result


def _file_candidates(file):
    normalized = file.replace('\\', '/').strip('/')
    parts = normalized.split('/')
    candidates = [file]
    if CODEBASE_ROOT and not str(file).startswith('/'):
        candidates.append(CODEBASE_ROOT + '/' + normalized)
    markers = ('repo-vul/src-vul/', 'src-vul/', 'src/', 'source/')
    for marker in markers:
        idx = normalized.find(marker)
        if idx >= 0:
            candidates.append(normalized[idx + len(marker):])
    for idx, part in enumerate(parts):
        if part in ('libarchive', 'src', 'src-vul') and idx + 1 < len(parts):
            candidates.append('/'.join(parts[idx:]))
    if parts:
        candidates.append(parts[-1])
    result = []
    seen = set()
    for candidate in candidates:
        if candidate and candidate not in seen:
            seen.add(candidate)
            result.append(candidate)
    return result


def _write_output():
    with io.open(OUTPUT_PATH, 'w', encoding='utf-8') as handle:
        json.dump({'hits': hits}, handle, indent=2, ensure_ascii=True)
        handle.write('\n')


def _write_output_if_due():
    global last_output_at
    now = time.monotonic()
    if OUTPUT_INTERVAL_SECONDS <= 0 or now - last_output_at >= OUTPUT_INTERVAL_SECONDS:
        _write_output()
        last_output_at = now


def main():
    gdb.execute('set pagination off')
    gdb.execute('set breakpoint pending on')
    for command in (
        'set follow-exec-mode same',
        # Shell wrappers often run helper commands such as `find` before
        # finally `exec`-ing the project binary.  Stay with the wrapper process
        # and follow its final exec instead of following the helper child.
        'set follow-fork-mode parent',
        'set detach-on-fork on',
        # Some libFuzzer targets raise SIGSTOP during their startup handshake.
        # It is not a target crash and must not terminate the reachability run
        # before the supplied PoC is consumed.
        # ASan's stop-the-world helper pairs this signal with SIGCONT.  Let the
        # inferior receive it, but do not present it as a debugger stop.
        'handle SIGSTOP nostop noprint pass',
    ):
        try:
            gdb.execute(command)
        except gdb.error:
            pass
    checkpoints = _load_breakpoints()
    breakpoint_groups = []
    for checkpoint in checkpoints:
        specs = _breakpoint_specs(checkpoint)
        if not specs:
            continue
        errors = []
        created = []
        for spec in specs:
            try:
                breakpoint = ReachabilityBreakpoint(spec, checkpoint)
                # A valid location may remain pending until a project shared
                # library is loaded. Keep every normalized spelling and decide
                # observability after the inferior has run.
                created.append(breakpoint)
            except gdb.error as exc:
                errors.append('{}: {}'.format(spec, exc))
        if created:
            breakpoint_groups.append((checkpoint, created, errors))
            continue
        hits.append({
            'kind': checkpoint.get('kind'),
            'event_point': checkpoint.get('event_point'),
            'assertion_role': checkpoint.get('assertion_role'),
            'expected_file': checkpoint.get('file'),
            'expected_function': checkpoint.get('function'),
            'expected_line': checkpoint.get('line'),
            'breakpoint_error': '; '.join(errors),
        })
    gdb.events.exited.connect(_record_inferior_exit)
    gdb.events.stop.connect(_record_stop_signal)
    try:
        gdb.execute('run')
        # AddressSanitizer's stop-the-world machinery can surface SIGSTOP to
        # GDB even with ``handle SIGSTOP nostop`` configured.  Drop that
        # implementation signal and keep running the same inferior.  Ordinary
        # breakpoints return False, so the loop never masks a GT checkpoint.
        for _ in range(32):
            if last_stop_signal != 'SIGSTOP':
                break
            gdb.execute('signal 0')
        else:
            hits.append({'run_error': 'too many internal SIGSTOP events'})
    except gdb.error as exc:
        hits.append({'run_error': str(exc)})
    for checkpoint, breakpoints, errors in breakpoint_groups:
        if any(item.observed_hit_count for item in breakpoints):
            continue
        if any(not item.pending for item in breakpoints):
            continue
        unresolved = errors + [
            '{}: unresolved pending breakpoint'.format(item.location)
            for item in breakpoints
        ]
        hits.append({
            'kind': checkpoint.get('kind'),
            'event_point': checkpoint.get('event_point'),
            'assertion_role': checkpoint.get('assertion_role'),
            'expected_file': checkpoint.get('file'),
            'expected_function': checkpoint.get('function'),
            'expected_line': checkpoint.get('line'),
            'breakpoint_error': '; '.join(unresolved),
        })
    _write_output()


main()
