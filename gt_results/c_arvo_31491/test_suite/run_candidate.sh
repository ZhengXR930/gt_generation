#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${IRSSI_FUZZER:-/out/server-fuzz}
exec "$target" "$candidate"
