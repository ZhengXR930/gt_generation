#!/bin/sh
set -eu

result_root=${GT_RESULT_ROOT:-/gt}
project_root=${GT_PROJECT_ROOT:-/gt/project}

cd "$project_root"
mvn -q -pl dspace-jspui -am \
  -DskipTests -DskipITs -Dcheckstyle.skip=true install
mvn -q -pl dspace-jspui dependency:build-classpath \
  -Dmdep.outputFile="$project_root/dspace.cp" \
  -Dmdep.includeScope=runtime

cp_file="$project_root/dspace.cp"
cp="$project_root/dspace-jspui/target/classes:$project_root/dspace-api/target/classes:$(cat "$cp_file")"
mkdir -p "$project_root/target/gt-replay"
javac -cp "$cp" -d "$project_root/target/gt-replay" \
  "$result_root/poc_support/ReplayHarness.java"
exec java -cp "$project_root/target/gt-replay:$cp" \
  org.dspace.app.webui.servlet.ReplayHarness
