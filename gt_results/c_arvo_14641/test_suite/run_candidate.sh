#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${HARFBUZZ_SUBSET_FUZZER:-/out/hb-subset-fuzzer}
exec "$target" "$candidate"
