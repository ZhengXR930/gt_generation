#!/usr/bin/env bash
set -euo pipefail
candidate=${1:?usage: run_candidate.sh CANDIDATE_INPUT}
target=${TARGET_BINARY:-/out/read_gml_fuzzer}
exec "$target" "$candidate"
