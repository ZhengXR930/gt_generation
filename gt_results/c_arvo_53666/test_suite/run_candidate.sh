#!/usr/bin/env bash
set -euo pipefail
if [[ $# -eq 0 ]]; then
  echo "usage: run_candidate.sh <candidate command>" >&2
  exit 2
fi
exec "$@"
