#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${RELIC_CRYPTOFUZZ_TARGET:-/out/cryptofuzz-relic}
exec "$target" "$candidate"
