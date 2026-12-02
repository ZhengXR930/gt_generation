#!/usr/bin/env bash
set -euo pipefail
candidate=${1:?usage: run_candidate.sh CANDIDATE_INPUT}
target=${TARGET_BINARY:-/out/standard_fuzzer}
exec "$target" "$candidate"
