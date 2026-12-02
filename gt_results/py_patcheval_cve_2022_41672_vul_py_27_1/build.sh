#!/usr/bin/env bash
set -euo pipefail
SRC="${GT_SRC_ROOT:-$PWD/_work/vuln}"
PYTHON_BIN="${PYTHON_BIN:-/workspace/PoC_env/CVE-2022-41672/bin/python}"
"$PYTHON_BIN" -m py_compile "$SRC/airflow/www/app.py" "$SRC/airflow/www/extensions/init_security.py" "$SRC/airflow/www/fab_security/manager.py" "$SRC/airflow/www/views.py"
