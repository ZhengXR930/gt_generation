#!/bin/sh
set -eu
candidate=${1:?candidate path required}
result=${2:-candidate_result.txt}
/out/kimgio_tga_fuzzer -runs=1 "$candidate" >"$result" 2>&1
