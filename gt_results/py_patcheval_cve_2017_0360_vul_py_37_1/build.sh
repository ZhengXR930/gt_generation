#!/usr/bin/env bash
set -euo pipefail
[ -n "$GT_SRC_ROOT" ]
root="$GT_SRC_ROOT"
pkg="$(dirname "$0")"
mkdir -p "$root/trytond/tests"
cp -f "$pkg/reference_poc/files/trytond/tests/test_tools.py" "$root/trytond/tests/test_tools.py"
python3 -m compileall -q "$root/trytond/tools/misc.py"
