#!/usr/bin/env bash
set -euo pipefail
SRC="${GT_SRC_ROOT:-$PWD/_work/vuln}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
"$PYTHON_BIN" -m py_compile "$SRC/tcms/kiwi_attachments/validators.py" "$SRC/tcms/kiwi_attachments/apps.py"

