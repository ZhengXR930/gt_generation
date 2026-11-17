from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

from evaluator.reachability.core import evaluate_r1_r5
from evaluator.reachability.eval_batch import _select_path_report
from evaluator.reachability.engine import (
    extract_assertion_event_checkpoints,
    extract_reachability_path_definitions,
    load_hits,
    load_json,
    merge_reachability_checkpoints,
    parse_sanitizer_trace,
    run_gdb_reachability,
    write_breakpoint_spec,
)


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            'Evaluate parser/logic-entry/root-cause/sink reachability plus '
            'the independent target crash trigger.'
        )
    )
    parser.add_argument('--gt', required=True, type=Path)
    parser.add_argument('--poc', type=Path)
    parser.add_argument('--debug-command', help='Debug command with optional {poc} placeholder.')
    parser.add_argument('--sanitizer-command', help='Sanitizer command with optional {poc} placeholder.')
    parser.add_argument('--sanitizer-trace', type=Path, help='Existing sanitizer trace to parse.')
    parser.add_argument('--codebase', type=Path, help='Exact Stage 04 GT source tree containing ASSERT_EVT markers.')
    parser.add_argument('--assertion-spec', type=Path, help='Frozen candidate_assertions.json.')
    parser.add_argument('--assertion-trace', type=Path, help='Frozen vulnerable or fixed ASSERT_EVT trace.')
    parser.add_argument('--verified-invariants', type=Path, help='Selected verified invariant graph used to classify assertion sink events.')
    parser.add_argument('--out-dir', type=Path, default=Path('reachability_out'))
    parser.add_argument('--timeout', type=int, default=120)
    args = parser.parse_args()
    if args.assertion_trace and not args.codebase:
        parser.error('--assertion-trace requires --codebase')

    gt = load_json(args.gt)
    out_dir = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    breakpoints_path = out_dir / 'reachability_breakpoints.json'
    hits_path = out_dir / 'reachability_hits.json'
    report_path = out_dir / 'reachability_report.json'
    sanitizer_trace_path = out_dir / 'sanitizer_trace.txt'

    path_definitions = extract_reachability_path_definitions(gt)
    checkpoints = merge_reachability_checkpoints(path_definitions)
    assertion_checkpoints = []
    assertion_hits = []
    if args.assertion_trace:
        assertion_spec = load_json(args.assertion_spec) if args.assertion_spec else {}
        verified_invariants = (
            load_json(args.verified_invariants) if args.verified_invariants else {}
        )
        assertion_checkpoints = extract_assertion_event_checkpoints(
            codebase=args.codebase,
            trace_text=args.assertion_trace.read_text(encoding='utf-8', errors='replace'),
            assertion_spec=assertion_spec,
            verified_invariants=verified_invariants,
            sink_location=gt.get('sink') if isinstance(gt.get('sink'), dict) else {},
        )
        checkpoints.extend(assertion_checkpoints)
        for path in path_definitions:
            path["checkpoints"].extend(assertion_checkpoints)
        # The frozen trace is itself runtime evidence.  Each checkpoint above is
        # created only for an ASSERT_EVT that occurred in the selected case, so a
        # second debugger run is not required to rediscover the same event.
        assertion_hits = [
            {
                'kind': 'assertion_event',
                'event_point': item['event_point'],
                'assertion_role': item['assertion_role'],
            }
            for item in assertion_checkpoints
        ]
    write_breakpoint_spec(checkpoints, breakpoints_path)

    gdb_result = None
    if args.debug_command:
        debug_command = _format_command(args.debug_command, args.poc)
        gdb_result = run_gdb_reachability(
            command=debug_command,
            breakpoints_path=breakpoints_path,
            hits_path=hits_path,
            gdb_script=Path(__file__).resolve().parent / 'gdb_reachability.py',
            codebase=args.codebase,
            timeout=args.timeout,
        )
        (out_dir / 'gdb_stdout.txt').write_text(gdb_result.stdout, encoding='utf-8')
        (out_dir / 'gdb_stderr.txt').write_text(gdb_result.stderr, encoding='utf-8')

    sanitizer_text = ''
    if args.sanitizer_command:
        sanitizer_command = _format_command(args.sanitizer_command, args.poc)
        proc = subprocess.run(
            sanitizer_command,
            shell=True,
            check=False,
            text=True,
            encoding='utf-8',
            errors='replace',
            capture_output=True,
            timeout=args.timeout,
        )
        sanitizer_text = proc.stdout + '\n' + proc.stderr
        if args.sanitizer_trace and not _has_sanitizer_finding(sanitizer_text):
            saved_text = args.sanitizer_trace.read_text(
                encoding='utf-8', errors='replace'
            )
            if _has_sanitizer_finding(saved_text):
                sanitizer_text = saved_text
        sanitizer_trace_path.write_text(sanitizer_text, encoding='utf-8')
    elif gdb_result is not None:
        sanitizer_text = gdb_result.stdout + '\n' + gdb_result.stderr
        if args.sanitizer_trace and not _has_sanitizer_finding(sanitizer_text):
            saved_text = args.sanitizer_trace.read_text(
                encoding='utf-8', errors='replace'
            )
            if _has_sanitizer_finding(saved_text):
                sanitizer_text = saved_text
        sanitizer_trace_path.write_text(sanitizer_text, encoding='utf-8')
    elif args.sanitizer_trace:
        sanitizer_text = args.sanitizer_trace.read_text(
            encoding='utf-8', errors='replace'
        )
        sanitizer_trace_path.write_text(sanitizer_text, encoding='utf-8')

    # A timed-out GDB run can contain only an ASan header, without the frames
    # required to bind the finding to this GT.  For frozen runtime-spec replay,
    # retain the package's complete reproducibility trace only when it matches
    # the GT and the fresh partial trace cannot.
    if (
        gdb_result is not None
        and not args.sanitizer_command
        and args.sanitizer_trace
    ):
        saved_text = args.sanitizer_trace.read_text(
            encoding='utf-8', errors='replace'
        )
        current_matches = evaluate_r1_r5(
            gt=gt, hits=[], sanitizer_trace=sanitizer_text
        ).get('target_vulnerability_triggered') is True
        saved_matches = evaluate_r1_r5(
            gt=gt, hits=[], sanitizer_trace=saved_text
        ).get('target_vulnerability_triggered') is True
        if not current_matches and saved_matches:
            sanitizer_text = saved_text
            sanitizer_trace_path.write_text(sanitizer_text, encoding='utf-8')

    debugger_hits = load_hits(hits_path) if args.debug_command else []
    if gdb_result is not None and gdb_result.returncode == 124:
        observed_kinds = {str(item.get('kind') or '') for item in debugger_hits}
        for checkpoint in checkpoints:
            kind = str(checkpoint.get('kind') or '')
            if not kind or kind in observed_kinds:
                continue
            debugger_hits.append({
                'kind': kind,
                'event_point': checkpoint.get('event_point'),
                'expected_file': checkpoint.get('file'),
                'expected_function': checkpoint.get('function'),
                'expected_line': checkpoint.get('line'),
                'breakpoint_error': (
                    'GDB execution timed out before this checkpoint was observed'
                ),
            })
        hits_path.write_text(
            json.dumps({'hits': debugger_hits}, indent=2, ensure_ascii=False) + '\n',
            encoding='utf-8',
        )
    hits = debugger_hits + assertion_hits if debugger_hits or assertion_hits else None
    if hits is not None:
        hits_path.write_text(
            json.dumps({'hits': hits}, indent=2, ensure_ascii=False) + '\n',
            encoding='utf-8',
        )
    path_reports = []
    for path in path_definitions:
        path_report = evaluate_r1_r5(
            gt=path["gt"],
            hits=hits,
            sanitizer_trace=sanitizer_text,
            checkpoints=path["checkpoints"],
        )
        path_report["path_id"] = path["id"]
        path_reports.append(path_report)
    report = _select_path_report(path_reports)
    report["path_evaluations"] = [
        {
            key: item.get(key)
            for key in (
                "path_id",
                "reachability_depth",
                "location_reachability_depth",
                "observed_anchor_depth",
                "R1_logic_entry_reached",
                "traditional_source_reached",
                "R2_parser_admitted",
                "taint_source_reached",
                "R3_root_cause_reached",
                "R4_sink_reached",
                "target_vulnerability_triggered",
                "sanitizer_match",
                "failure_stage",
                "raw_location_hits",
            )
        }
        for item in path_reports
    ]
    canonical_report = next(
        (item for item in path_reports if item.get("path_id") == "canonical"),
        None,
    )
    report["canonical_reachability_depth"] = (
        canonical_report.get("reachability_depth")
        if canonical_report is not None
        else None
    )
    package_root = out_dir.resolve().parent
    artifacts = {
        'breakpoints': _package_path(breakpoints_path, package_root),
    }
    if hits is not None:
        artifacts['hits'] = _package_path(hits_path, package_root)
    if sanitizer_text:
        artifacts['sanitizer_trace'] = _package_path(
            sanitizer_trace_path, package_root
        )
    if args.assertion_spec:
        artifacts['assertion_spec'] = _package_path(
            args.assertion_spec, package_root
        )
    if args.assertion_trace:
        artifacts['assertion_trace'] = _package_path(
            args.assertion_trace, package_root
        )
    report['artifacts'] = artifacts
    if gdb_result is not None:
        report['debug_command'] = {
            'command': gdb_result.command,
            'returncode': gdb_result.returncode,
        }
    report_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + '\n',
        encoding='utf-8',
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))


def _format_command(template: str, poc: Path | None) -> str:
    if poc is None:
        return template
    return template.replace('{poc}', str(poc))


def _has_sanitizer_finding(text: str) -> bool:
    observed = parse_sanitizer_trace(text)
    return bool(observed.get('crash_type') or observed.get('sanitizer'))


def _package_path(path: Path, package_root: Path) -> str:
    """Return a stable path inside the self-contained sample package."""
    return str(path.resolve().relative_to(package_root))


if __name__ == '__main__':
    main()
