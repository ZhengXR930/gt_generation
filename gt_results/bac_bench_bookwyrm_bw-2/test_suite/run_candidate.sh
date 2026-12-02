#!/usr/bin/env bash
set -eu
candidate=${1:?candidate path required}
result=${2:-candidate_result.txt}
exec python3 "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/oracle.py" "$candidate" "$result"
