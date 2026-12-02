#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${OPEN62541_FUZZER:-/out/fuzz_binary_message}
exec "$target" "$candidate"
