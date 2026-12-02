#!/usr/bin/env bash
set -euo pipefail
CANDIDATE="${1:?candidate path required}"
RESULT="${2:-candidate_trace.txt}"
exec python3 "$CANDIDATE" >"$RESULT"
