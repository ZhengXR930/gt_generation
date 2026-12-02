#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${GPAC_FUZZ_PARSE:-/out/fuzz_parse}
exec "$target" "$candidate"
