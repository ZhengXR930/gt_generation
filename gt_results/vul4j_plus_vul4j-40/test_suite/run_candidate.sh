#!/bin/sh
set -eu
BASE=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
mode=${1:-vuln}
"$BASE/build.sh" "$mode"
java -cp "$BASE/classes" probe.ScimUserSelfUpdateAllowedProbe "$mode"
