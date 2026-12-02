#!/usr/bin/env bash
set -euo pipefail
candidate="${1:?candidate executable is required}"
input="${2:?candidate input is required}"
set +e
"$candidate" -t "$input" 2>&1 | "$(dirname "$0")/oracle.py"
rc=${PIPESTATUS[0]}
set -e
exit "$rc"
