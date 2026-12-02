#!/usr/bin/env bash
set -euo pipefail
result_root=${GT_RESULT_ROOT:-/gt}
project_root=${GT_PROJECT_ROOT:-/gt/project}
cd "$project_root"
mkdir -p "$project_root/target/gt-replay"
javac -source 8 -target 8 -d "$project_root/target/gt-replay" one-java-agent-plugin/src/main/java/com/alibaba/oneagent/utils/IOUtils.java
javac -source 8 -target 8 -cp "$project_root/target/gt-replay" -d "$project_root/target/gt-replay" "$result_root/poc_support/ReplayHarness.java"
exec java -cp "$project_root/target/gt-replay" ReplayHarness
