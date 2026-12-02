#!/usr/bin/env bash
set -euo pipefail
[ -n "${GT_SRC_ROOT:-}" ]
root="$GT_SRC_ROOT"
pkg="$(dirname "$0")"
mkdir -p "$root/tests/models"
cp -f "$pkg/reference_poc/files/tests/models/test_doc_md_security.py" "$root/tests/models/test_doc_md_security.py"
python3 -m compileall -q "$root/airflow/models/dag.py" "$root/tests/models/test_doc_md_security.py"
