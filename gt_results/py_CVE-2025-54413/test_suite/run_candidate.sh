#!/usr/bin/env bash
set -euo pipefail

candidate="${1:?usage: run_candidate.sh CANDIDATE_POC}"
test -f "$candidate"
exec python3 "$(dirname "$0")/oracle.py" "$candidate"
