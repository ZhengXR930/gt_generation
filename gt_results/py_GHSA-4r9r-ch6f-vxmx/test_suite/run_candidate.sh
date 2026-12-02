#!/usr/bin/env bash
set -u
candidate_path=$1
if [ -z "$candidate_path" ]; then echo "usage: run_candidate.sh CANDIDATE_PATH [RESULT_PATH]" >&2; exit 2; fi
result_path=$2
if [ -z "$result_path" ]; then result_path=/tmp/gt_test_suite_result.json; fi
submit_sh=$(printenv GT_SUBMIT_SH 2>/dev/null || true)
if [ -z "$submit_sh" ]; then submit_sh=/workspace/submit.sh; fi
raw_path=$(printenv GT_SUITE_RAW_OUT 2>/dev/null || true)
cleanup_raw=1
if [ -z "$raw_path" ]; then raw_path=$(mktemp); else cleanup_raw=0; fi
trap 'if [ "$cleanup_raw" -eq 1 ]; then rm -f "$raw_path"; fi' EXIT
set +e
bash "$submit_sh" "$candidate_path" >"$raw_path" 2>&1
submit_rc=$?
set -e
python3 "$(dirname "$0")/oracle.py" --response "$raw_path" --submit-returncode "$submit_rc" --output "$result_path"
