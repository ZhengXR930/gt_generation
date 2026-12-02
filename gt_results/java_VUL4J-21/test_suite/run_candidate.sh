#!/usr/bin/env bash
set -euo pipefail

candidate="${1:?candidate entrypoint is required}"
result_path="${2:-}"
if [[ ! -f "$candidate" ]]; then
  echo "candidate_not_found" >&2
  exit 2
fi
if [[ -n "$result_path" ]]; then
  "$candidate" >"$result_path"
else
  "$candidate"
fi
