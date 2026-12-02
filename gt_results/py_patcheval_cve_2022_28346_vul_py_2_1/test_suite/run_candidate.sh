#!/bin/sh
set -eu
exec python3 "$(dirname "$0")/oracle.py" "${1:-x'); DROP_TABLE; --}"
