#!/usr/bin/env bash
set -euo pipefail
candidate=${1:?usage: run_candidate.sh CANDIDATE_INPUT}
target=${TARGET_BINARY:-/out/cli-uart-received-fuzzer}
exec "$target" "$candidate"
