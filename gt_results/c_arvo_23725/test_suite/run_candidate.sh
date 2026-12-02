#!/bin/sh
set -eu
candidate=${1:?candidate input is required}
target=${HERMES_FUZZER:-/out/fuzzer-jsi-entry}
exec "$target" "$candidate"
