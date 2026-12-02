#!/bin/sh
set -eu

result_root=${GT_RESULT_ROOT:-/gt}
project_root=${GT_PROJECT_ROOT:-/gt/project}
cd "$project_root"
mkdir -p "$project_root/target/gt-replay"

javac -cp "$result_root/poc_support/stubs" \
  -d "$project_root/target/gt-replay" \
  "$project_root/src/main/java/com/github/jlangch/venice/impl/util/io/LoadPaths.java" \
  $(find "$result_root/poc_support/stubs" -name '*.java' -print) \
  "$result_root/poc_support/ReplayHarness.java"
exec java -cp "$project_root/target/gt-replay" \
  com.github.jlangch.venice.impl.util.io.ReplayHarness
