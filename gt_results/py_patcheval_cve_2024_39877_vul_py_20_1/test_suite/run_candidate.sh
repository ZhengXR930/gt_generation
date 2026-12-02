#!/usr/bin/env bash
set -euo pipefail
[ -n "${GT_SRC_ROOT:-}" ]
PYTHON_BIN="${PYTHON_BIN:-python3}"
cd "$GT_SRC_ROOT"
PYTHONPATH="$GT_SRC_ROOT${PYTHONPATH:+:$PYTHONPATH}" exec "$PYTHON_BIN" -m pytest tests/models/test_doc_md_security.py -v -p no:warning
