#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${HARFBUZZ_SHAPE_FUZZER:-/out/hb-shape-fuzzer}
exec "$target" "$candidate"
