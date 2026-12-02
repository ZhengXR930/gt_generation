#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${PCAPPLUSPLUS_FUZZER:-/out/FuzzTarget}
exec "$target" "$candidate"
