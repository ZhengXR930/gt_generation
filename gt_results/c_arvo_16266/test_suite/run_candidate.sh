#!/bin/sh
set -eu
candidate=${1:?usage: run_candidate.sh CANDIDATE_INPUT}
target=${TARGET_BINARY:-/out/spng_read_fuzzer_structure_aware}
exec "$target" "$candidate"
