#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${OPEN62541_JSON_ENCODE_FUZZER:-/out/fuzz_json_decode_encode}
exec "$target" "$candidate"
