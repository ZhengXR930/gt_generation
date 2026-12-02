#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="${GT_SRC_ROOT:?GT_SRC_ROOT must point to the candidate OpenDiamond checkout}"
export PYTHONPATH="${SRC}${PYTHONPATH:+:${PYTHONPATH}}"
export GT_EXPECTED="${GT_EXPECTED:-candidate}"
exec /workspace/PoC_env/CVE-2022-31506/bin/python "$ROOT/test_suite/oracle.py"
