#!/usr/bin/env bash
set -euo pipefail
SRC="${GT_SRC_ROOT:-$PWD/_work/vuln}"
PYTHON_BIN="${PYTHON_BIN:-/workspace/PoC_env/CVE-2023-49736/bin/python}"
"$PYTHON_BIN" -m py_compile "$SRC/superset/jinja_context.py"
