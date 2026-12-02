#!/bin/sh
set -eu
candidate=${1:?usage: run_candidate.sh CANDIDATE_INPUT}
target=${TARGET_BINARY:-/out/pix_rotate_shear_fuzzer}
exec "$target" "$candidate"
