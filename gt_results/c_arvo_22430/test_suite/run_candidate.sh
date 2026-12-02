#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${POPPLER_FUZZER:-/out/pdf_fuzzer}
exec "$target" "$candidate"
