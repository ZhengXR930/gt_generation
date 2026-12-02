#!/usr/bin/env bash
set -euo pipefail

candidate="${1:?candidate entrypoint is required}"
output=$("$candidate")
printf '%s\n' "$output"
case "$output" in
  *'RESULT name=original result=triggered'*) echo triggered; exit 0 ;;
  *'RESULT name=original result=clean'*) echo clean; exit 0 ;;
  *) echo invalid >&2; exit 2 ;;
esac
