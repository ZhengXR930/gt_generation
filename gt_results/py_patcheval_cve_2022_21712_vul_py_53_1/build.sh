#!/usr/bin/env bash
set -euo pipefail
[ -n "${GT_SRC_ROOT:-}" ]
root="$GT_SRC_ROOT"
pkg="$(dirname "$0")"
mkdir -p "$root/src/twisted/web/test"
cp -f "$pkg/reference_poc/files/src/twisted/web/test/test_cve_2022_21712_redirect_headers.py" "$root/src/twisted/web/test/test_cve_2022_21712_redirect_headers.py"
python3 -m compileall -q "$root/src/twisted/web/client.py"
