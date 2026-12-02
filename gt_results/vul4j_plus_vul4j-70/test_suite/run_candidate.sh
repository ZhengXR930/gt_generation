#!/bin/sh
set -eu
BASE=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
"$BASE/build.sh" "${1:-vuln}"
java -cp "$BASE/classes" probe.HttpRangeValidationProbe "${1:-vuln}"
