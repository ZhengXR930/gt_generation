#!/usr/bin/env bash
set -euo pipefail
root="${GT_SRC_ROOT:?GT_SRC_ROOT is required}"
python_bin="${PYTHON_BIN:-python3}"
PYTHONPATH="$root" "$python_bin" -m py_compile "$root/luigi/contrib/lsf_runner.py" "$root/luigi/contrib/sge_runner.py"

