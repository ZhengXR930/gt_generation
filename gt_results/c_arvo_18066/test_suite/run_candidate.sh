#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${LIBSASS_DATA_CONTEXT_FUZZER:-/out/data_context_fuzzer}
exec "$target" "$candidate"
