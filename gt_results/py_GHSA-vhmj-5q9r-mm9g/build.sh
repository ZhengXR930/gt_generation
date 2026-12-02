#!/usr/bin/env bash
set -euo pipefail
ASSET_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="${GT_SRC_ROOT:-${ASSET_DIR}/_work/vuln}"
test -d "${SRC_DIR}/edumfa"
python3 -m compileall -q "${SRC_DIR}/edumfa"
echo "build_ok source=${SRC_DIR}"
