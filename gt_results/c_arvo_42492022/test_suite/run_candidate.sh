#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${HTSLIB_OPEN_FUZZER:-/out/hts_open_fuzzer}
exec "$target" "$candidate"
