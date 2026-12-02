#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export GT_SRC_ROOT="${GT_SRC_ROOT:?GT_SRC_ROOT must point to the candidate Django checkout}"
exec "${PYTHON_BIN:-python3}" "$ROOT/oracle.py"
