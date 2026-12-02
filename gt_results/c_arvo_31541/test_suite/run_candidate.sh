#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${LUA_FUZZ_TARGET:-/out/fuzz_lua}
exec "$target" "$candidate"
