#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${STB_PNG_FUZZER:-/out/stb_png_read_fuzzer}
exec "$target" "$candidate"
