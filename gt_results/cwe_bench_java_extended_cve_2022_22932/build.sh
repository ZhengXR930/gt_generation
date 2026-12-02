#!/usr/bin/env bash
set -euo pipefail
result_root=${GT_RESULT_ROOT:-/gt}
project_root=${GT_PROJECT_ROOT:-/gt/project}
cd "$project_root"
mkdir -p "$project_root/gt-replay"
javac -source 8 -target 8 -d "$project_root/gt-replay" \
  obr/src/main/java/org/apache/karaf/obr/command/util/FileUtil.java \
  "$result_root/poc_support/ReplayHarness.java"
exec java -cp "$project_root/gt-replay" org.apache.karaf.obr.command.util.ReplayHarness
