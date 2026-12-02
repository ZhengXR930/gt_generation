#!/bin/sh
set -eu
candidate=${1:?usage: run_candidate.sh CANDIDATE_INPUT}
target=${TARGET_BINARY:-/out/hevc_dec_fuzzer}
exec "$target" -runs=1 "$candidate"
