#!/usr/bin/env bash
set -euo pipefail
candidate="${1:?candidate input is required}"
target="${TARGET_BINARY:-/gt/_work/runtime/osv_ossfuzz_OSV-2025-230/run_poc.sh}"
exec "$target" "$candidate" 2>&1 | "$(dirname "$0")/oracle.py"
