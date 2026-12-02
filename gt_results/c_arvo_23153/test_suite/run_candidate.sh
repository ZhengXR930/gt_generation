#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${STBI_READ_FUZZER:-/out/stbi_read_fuzzer}
exec "$target" "$candidate"
