#!/usr/bin/env bash
set -euo pipefail
root="${GT_SRC_ROOT:?GT_SRC_ROOT must point at the checked-out source}"
cp -f "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/reference_poc/files/runtime_config_command_boundary_poc.py" "$root/runtime_config_command_boundary_poc.py"
python3 -m compileall -q "$root/opencanary"
