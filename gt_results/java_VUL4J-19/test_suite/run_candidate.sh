#!/usr/bin/env bash
set -euo pipefail

candidate="${1:?candidate entrypoint is required}"
GT_SRC_ROOT="${GT_SRC_ROOT:-.}" "$candidate" | "$(dirname "$0")/oracle.py"
