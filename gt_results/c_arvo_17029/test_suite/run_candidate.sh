#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${LIBHEVC_FUZZER:-/out/hevc_dec_fuzzer}
exec "$target" "$candidate"
