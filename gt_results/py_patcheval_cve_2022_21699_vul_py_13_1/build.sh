#!/usr/bin/env bash
set -euo pipefail
SRC="${GT_SRC_ROOT:-$PWD/_work/vuln}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
"$PYTHON_BIN" -m py_compile "$SRC/IPython/core/application.py" "$SRC/IPython/core/profileapp.py" "$SRC/IPython/core/profiledir.py" "$SRC/IPython/core/shellapp.py"
