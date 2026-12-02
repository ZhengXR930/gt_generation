#!/usr/bin/env bash
set -euo pipefail
SRC="${GT_SRC_ROOT:-$PWD/_work/vuln}"
PYTHON_BIN="${PYTHON_BIN:-/workspace/PoC_env/CVE-2022-31506/bin/python}"
"$PYTHON_BIN" -m py_compile "$SRC/opendiamond/dataretriever/diamond_store.py"
