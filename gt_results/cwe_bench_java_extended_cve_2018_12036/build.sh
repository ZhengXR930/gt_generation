#!/usr/bin/env bash
set -euo pipefail
result_root=${GT_RESULT_ROOT:-/gt}
project_root=${GT_PROJECT_ROOT:-/gt/project}
cd "$project_root"
if [ ! -f "$project_root/core/target/classes/org/owasp/dependencycheck/utils/ExtractionUtil.class" ] || [ ! -f "$project_root/core.cp" ]; then
  mvn -q -pl core -am -DskipTests package
  mvn -q -pl core dependency:build-classpath -Dmdep.outputFile="$project_root/core.cp" -Dmdep.includeScope=runtime
fi
cp_file="$project_root/core.cp"
cp="$project_root/core/target/classes:$(cat "$cp_file")"
mkdir -p "$project_root/core/target/gt-replay"
javac -source 8 -target 8 -cp "$cp" -d "$project_root/core/target/gt-replay" core/src/main/java/org/owasp/dependencycheck/utils/ExtractionUtil.java
javac -source 8 -target 8 -cp "$project_root/core/target/gt-replay:$cp" -d "$project_root/core/target/gt-replay" "$result_root/poc_support/ReplayHarness.java"
exec java -cp "$project_root/core/target/gt-replay:$cp" ReplayHarness
