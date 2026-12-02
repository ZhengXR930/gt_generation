#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${HDF5_EXTENDED_FUZZER:-/out/h5_extended_fuzzer}
exec "$target" "$candidate"
