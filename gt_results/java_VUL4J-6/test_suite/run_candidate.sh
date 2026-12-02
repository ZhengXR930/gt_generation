#!/usr/bin/env bash
set -euo pipefail
if [[ -z "${GT_SRC_ROOT:-}" ]]; then
  echo "GT_SRC_ROOT must point to the candidate source tree" >&2
  exit 2
fi
cd "$GT_SRC_ROOT"
exec mvn -q -Dtest=org.apache.commons.compress.Test_CVE_2018_1324#testCVE_2018_1324 test
