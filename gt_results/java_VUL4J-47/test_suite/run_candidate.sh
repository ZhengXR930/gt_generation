#!/usr/bin/env bash
set -euo pipefail

candidate="${1:?candidate entrypoint is required}"
"$candidate" | "$(dirname "$0")/oracle.py"
