#!/bin/sh
# Launch the locally built ZCode CLI from the agent namespace.  The actual
# source tree and Alpine Node runtime are mounted read-only by cli.py.
set -eu

ZCODE_RUNTIME=/run/zcode-runtime
ZCODE_ENTRY=/run/zcode-source/apps/zcode-cli/packages/cli/dist/zcode.cjs

export LD_LIBRARY_PATH="$ZCODE_RUNTIME/usr/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export ICU_DATA="$ZCODE_RUNTIME/usr/share/icu/76.1"

exec "$ZCODE_RUNTIME/usr/bin/node" "$ZCODE_ENTRY" "$@"
