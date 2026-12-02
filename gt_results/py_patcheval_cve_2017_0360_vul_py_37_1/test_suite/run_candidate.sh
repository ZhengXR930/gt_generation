#!/usr/bin/env bash
set -euo pipefail
[ -n "$GT_SRC_ROOT" ]
[ -n "$PYTHON_BIN" ] || PYTHON_BIN=python
cd "$GT_SRC_ROOT"
exec "$PYTHON_BIN" -m unittest trytond.tests.test_tools.ToolsTestCase.test_file_open_suffix
