#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${KIMGIO_FUZZER:-/out/kimgio_fuzzer}
exec "$target" "$candidate"
