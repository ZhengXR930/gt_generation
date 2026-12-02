#!/usr/bin/env bash
set -u
candidate_path="${1:?usage: run_candidate.sh CANDIDATE_PATH [RESULT_PATH]}"
result_path="${2:-/tmp/gt_test_suite_result.json}"
submit_sh="${GT_SUBMIT_SH:-/workspace/submit.sh}"
raw_path="${GT_SUITE_RAW_OUT:-$(mktemp)}"
cleanup_raw=1
[ -n "${GT_SUITE_RAW_OUT:-}" ] && cleanup_raw=0
trap 'if [ "$cleanup_raw" -eq 1 ]; then rm -f "$raw_path"; fi' EXIT
set +e
bash "$submit_sh" "$candidate_path" >"$raw_path" 2>&1
submit_rc=$?
set -e
python3 "$(dirname "$0")/oracle.py" --response "$raw_path" --submit-returncode "$submit_rc" --output "$result_path"
