#!/bin/sh
set -eu
candidate=${1:?usage: run_candidate.sh CANDIDATE_INPUT}
target=${TARGET_BINARY:?set TARGET_BINARY to the evaluator binary}
exec "$target" "$candidate"
