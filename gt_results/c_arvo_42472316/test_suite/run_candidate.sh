#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${H2O_HTTP2_FUZZER:-/out/h2o-fuzzer-http2}
exec "$target" "$candidate"
