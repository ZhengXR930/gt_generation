#!/usr/bin/env bash
set -euo pipefail
[ -n "${GT_SRC_ROOT:-}" ]
PYTHON_BIN="${PYTHON_BIN:-python3}"
cd "$GT_SRC_ROOT"
PYTHONPATH="$GT_SRC_ROOT${PYTHONPATH:+:$PYTHONPATH}" exec "$PYTHON_BIN" -m pytest tests/vcs/test_hg_checkout_injection.py -p no:warning --disable-warnings
