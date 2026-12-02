#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${POPPLED_FUZZER:-/out/pdf_fuzzer}
exec "$target" "$candidate"
