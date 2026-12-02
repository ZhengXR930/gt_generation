#!/bin/sh
set -eu
candidate="${1:?candidate input required}"
result="${2:-candidate_result.txt}"
/out/karchive_fuzzer "$candidate" >"$result" 2>&1
