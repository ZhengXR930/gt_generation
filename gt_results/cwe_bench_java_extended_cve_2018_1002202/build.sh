#!/usr/bin/env bash
set -euo pipefail
result_root=${GT_RESULT_ROOT:-/gt}
project_root=${GT_PROJECT_ROOT:-/gt/project}
cd "$project_root"
mvn -q -DskipTests package
mkdir -p "$project_root/target/gt-replay"
javac -cp "$project_root/target/classes" -d "$project_root/target/gt-replay" "$result_root/poc_support/ReplayHarness.java"
exec java -cp "$project_root/target/gt-replay:$project_root/target/classes" net.lingala.zip4j.ReplayHarness
