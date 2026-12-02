#!/usr/bin/env bash
set -euo pipefail
[ -n "${GT_SRC_ROOT:-}" ]
PYTHON_BIN="${PYTHON_BIN:-python3}"
cd "$GT_SRC_ROOT"
export PYTHONPATH="$GT_SRC_ROOT/src${PYTHONPATH:+:$PYTHONPATH}"
exec "$PYTHON_BIN" -m pytest src/twisted/web/test/test_cve_2022_21712_redirect_headers.py -p no:warning --disable-warnings --import-mode=importlib
