#!/bin/sh
set -eu

result_root=${GT_RESULT_ROOT:-/gt}
project_root=${GT_PROJECT_ROOT:-/gt/project}

cd "$project_root"
mvn -q -pl kcbq-connector -am \
  -DskipTests -Dcheckstyle.skip=true -Dspotless.check.skip=true -DskipITs install
mvn -q -pl kcbq-connector dependency:build-classpath \
  -Dmdep.outputFile="$project_root/target/gt-replay.cp" \
  -Dmdep.includeScope=runtime

cp_file="$project_root/target/gt-replay.cp"
cp="$project_root/kcbq-connector/target/classes:$project_root/kcbq-api/target/classes:$(cat "$cp_file")"
mkdir -p "$project_root/target/gt-replay"
javac -cp "$cp" -d "$project_root/target/gt-replay" \
  "$result_root/poc_support/ReplayHarness.java"
exec java -cp "$project_root/target/gt-replay:$cp" ReplayHarness
