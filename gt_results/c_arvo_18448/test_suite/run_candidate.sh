#!/bin/sh
set -eu
candidate=${1:?usage: run_candidate.sh CANDIDATE_INPUT}
target=${TARGET_BINARY:-/out/config_fuzzer}
exec "$target" "$candidate"
