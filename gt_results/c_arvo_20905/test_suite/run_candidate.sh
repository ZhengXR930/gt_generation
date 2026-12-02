#!/usr/bin/env bash
set -euo pipefail
candidate=${1:?usage: run_candidate.sh INPUT_FILE}
target=${TARGET_BINARY:-/out/njs_process_script_fuzzer}
exec "$target" "$candidate"
