#!/usr/bin/env bash
set -euo pipefail
SRC="${GT_SRC_ROOT:-$PWD/_work/vuln}"
PYTHON_BIN="${PYTHON_BIN:-/workspace/PoC_env/CVE-2021-23727/bin/python}"
"$PYTHON_BIN" -m py_compile "$SRC/celery/backends/base.py"
