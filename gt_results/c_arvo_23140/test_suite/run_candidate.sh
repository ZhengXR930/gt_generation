#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${PHP_FUZZ_PARSER:-/out/php-fuzz-parser}
exec "$target" "$candidate"
