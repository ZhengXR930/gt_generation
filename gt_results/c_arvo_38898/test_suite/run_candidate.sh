#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${FILE_FUZZ_TARGET:-/out/magic_fuzzer}
exec "$target" "$candidate"
