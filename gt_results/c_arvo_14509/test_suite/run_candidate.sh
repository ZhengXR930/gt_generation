#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${LWAN_REQUEST_FUZZER:-/out/request_fuzzer}
exec "$target" "$candidate"
