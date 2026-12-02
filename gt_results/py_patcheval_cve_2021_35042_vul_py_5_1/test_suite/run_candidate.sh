#!/bin/sh
set -eu
exec python3 "$(dirname "$0")/oracle.py" "${1:-name.foo;DROP_TABLE;--}"
