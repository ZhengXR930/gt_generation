#!/bin/sh
set -eu
candidate=${1:?usage: run_candidate.sh CANDIDATE_INPUT}
target=${TARGET_BINARY:-/out/av1_dec_fuzzer_threaded}
exec "$target" -runs=1 "$candidate"
