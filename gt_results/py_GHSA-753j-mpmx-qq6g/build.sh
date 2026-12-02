#!/usr/bin/env bash
set -euo pipefail

ASSET_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="${GT_SRC_ROOT:-${ASSET_DIR}/_work/vuln}"
PYTHON_BIN="${PYTHON_BIN:-python3}"

test -d "${SRC_DIR}/tornado"
"${PYTHON_BIN}" -m compileall -q "${SRC_DIR}/tornado"
echo "build_ok source=${SRC_DIR}"
