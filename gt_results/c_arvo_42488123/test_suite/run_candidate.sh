#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${FLUENT_BIT_PARSER_FUZZER:-/out/flb-it-fuzz-parser_fuzzer_OSSFUZZ}
exec "$target" "$candidate"
