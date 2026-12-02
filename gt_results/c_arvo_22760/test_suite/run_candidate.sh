#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${LEPTONICA_FUZZER:-/out/barcode_fuzzer}
exec "$target" "$candidate"
