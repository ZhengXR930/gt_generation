#!/bin/sh
set -eu
candidate=${1:?usage: run_candidate.sh CANDIDATE_INPUT}
target=${TARGET_BINARY:-/out/fuzz_process_packet}
exec "$target" "$candidate"
