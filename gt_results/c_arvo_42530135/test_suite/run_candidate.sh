#!/bin/sh
set -eu
candidate=${1:?usage: run_candidate.sh CANDIDATE_INPUT}
target=${TARGET_BINARY:-/out/fuzz-read-print-write}
exec "$target" "$candidate"
