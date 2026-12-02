#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${ASSIMP_FUZZER:-/out/assimp_fuzzer}
exec "$target" "$candidate"
