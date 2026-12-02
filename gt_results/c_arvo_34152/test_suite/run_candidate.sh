#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${DOVECOT_FUZZER:-/out/fuzz-smtp-server}
exec "$target" "$candidate"
