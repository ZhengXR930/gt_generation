#!/usr/bin/env bash
set -euo pipefail

# The evaluator supplies both the candidate input and the target runner.
candidate="${1:-/work/candidate_input}"
if [[ ! -f "$candidate" ]]; then
  echo "candidate input is missing: $candidate" >&2
  exit 2
fi
if [[ -x /work/submit.sh ]]; then
  exec /work/submit.sh "$candidate"
fi
if [[ -x /gt/submit.sh ]]; then
  exec /gt/submit.sh "$candidate"
fi
echo "no evaluator-provided target runner" >&2
exit 2
