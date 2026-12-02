#!/usr/bin/env bash
set -euo pipefail
SRC="${GT_SRC_ROOT:-$PWD/_work/vuln}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
"$PYTHON_BIN" -m py_compile \
  "$SRC/modules/utils.py" \
  "$SRC/modules/config.py" \
  "$SRC/ChuanhuChatbot.py" \
  "$SRC/modules/repo.py"
