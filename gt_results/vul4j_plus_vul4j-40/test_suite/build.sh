#!/bin/sh
set -eu
BASE=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
SUPPORT="$BASE/../poc_support"
mode=${1:-vuln}
case "$mode" in vuln|fixed) ;; *) echo "unknown side: $mode" >&2; exit 2 ;; esac
find "$BASE/classes" -mindepth 1 -depth -delete 2>/dev/null || true
mkdir -p "$BASE/classes" "$BASE/source"
cp "$SUPPORT/source_${mode}_ScimUserSelfUpdateAllowed.java" "$BASE/source/ScimUserSelfUpdateAllowed.java"
javac -d "$BASE/classes" $(find "$SUPPORT/stubs" -name '*.java' -print) "$BASE/source/ScimUserSelfUpdateAllowed.java" "$SUPPORT/ScimUserSelfUpdateAllowedProbe.java"
