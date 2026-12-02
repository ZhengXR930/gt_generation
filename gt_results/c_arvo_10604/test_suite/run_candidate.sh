#!/bin/sh
set -eu

candidate=${1:?usage: run_candidate.sh CANDIDATE_INPUT}
target=${TARGET_BINARY:-/out/fuzz_binary_message}
exec "$target" -runs=1 "$candidate"
