#!/usr/bin/env bash
set -euo pipefail
[ -n "${GT_SRC_ROOT:-}" ]
root="$GT_SRC_ROOT"
pkg="$(dirname "$0")"
mkdir -p "$root/tests/vcs"
cp -f "$pkg/reference_poc/files/tests/vcs/test_hg_checkout_injection.py" "$root/tests/vcs/test_hg_checkout_injection.py"
python3 -m compileall -q "$root/cookiecutter/vcs.py" "$root/tests/vcs/test_hg_checkout_injection.py"
