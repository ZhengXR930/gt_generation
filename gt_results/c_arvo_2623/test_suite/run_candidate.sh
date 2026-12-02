#!/bin/sh
set -eu
if [ "$#" -lt 1 ]; then
  echo 'usage: run_candidate.sh <candidate>' >&2
  exit 2
fi
exec "$@"
