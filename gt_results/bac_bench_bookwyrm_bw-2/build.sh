#!/usr/bin/env bash
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
python3 -m py_compile "$ROOT/poc_support/gt_replay.py"
python3 "$ROOT/poc_support/gt_replay.py" --side vulnerable --trace-out "$ROOT/vulnerable_assertion_trace.txt" >/dev/null
python3 "$ROOT/poc_support/gt_replay.py" --side fixed --trace-out "$ROOT/fixed_assertion_trace.txt" >/dev/null
