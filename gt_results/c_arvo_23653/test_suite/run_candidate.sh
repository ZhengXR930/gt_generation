#!/bin/sh
set -eu
candidate=${1:?candidate input is required}
target=${CFG_PARSER_FUZZER:-/out/fuzz_cfg_parser}
exec "$target" "$candidate"
