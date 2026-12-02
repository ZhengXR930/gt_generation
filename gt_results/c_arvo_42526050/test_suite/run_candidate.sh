#!/bin/sh
set -eu
[ $# -ge 1 ] || exit 2
candidate="$1"
target="$TARGET_BINARY"
exec "$target" "$candidate"
