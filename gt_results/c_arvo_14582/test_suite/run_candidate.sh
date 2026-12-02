#!/bin/sh
set -eu
candidate=${1:?candidate path required}
result=${2:-candidate_result.txt}
/out/request_fuzzer "$candidate" >"$result" 2>&1
