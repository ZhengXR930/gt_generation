#!/bin/sh
set -eu
test -n "${1:-}"
exec "$1"
