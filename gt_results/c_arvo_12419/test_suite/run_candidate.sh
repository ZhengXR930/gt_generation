#!/bin/sh
set -eu

candidate=${1:?usage: run_candidate.sh CANDIDATE_INPUT}
target=${TARGET_BINARY:-/out/libxml2_xml_reader_for_file_fuzzer}
exec "$target" "$candidate"
