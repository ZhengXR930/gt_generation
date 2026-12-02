#!/bin/sh
set -eu

candidate=${1:?candidate input is required}
target=${CURL_IMAP_FUZZER:-/out/curl_fuzzer_imap}
exec "$target" "$candidate"
