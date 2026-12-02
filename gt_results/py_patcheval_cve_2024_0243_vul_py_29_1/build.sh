#!/usr/bin/env bash
set -euo pipefail
SRC="${GT_SRC_ROOT:-$PWD/_work/vuln}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
"$PYTHON_BIN" -m py_compile "$SRC/libs/core/langchain_core/utils/html.py" "$SRC/libs/community/langchain_community/document_loaders/recursive_url_loader.py"

