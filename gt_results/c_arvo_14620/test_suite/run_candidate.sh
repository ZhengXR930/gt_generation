#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${OPEN62541_JSON_FUZZER:-/out/fuzz_json_decode}
exec "$target" "$candidate"
