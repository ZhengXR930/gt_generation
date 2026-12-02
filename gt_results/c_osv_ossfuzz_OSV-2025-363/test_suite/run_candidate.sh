#!/usr/bin/env bash
set -euo pipefail
candidate="${1:?candidate input is required}"
target="${TARGET_BINARY:-/gt/_out/jq_fuzz_execute}"
exec "$target" "$candidate" 2>&1 | "$(dirname "$0")/oracle.py"
