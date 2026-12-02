#!/bin/sh
set -eu
project_root=${GT_PROJECT_ROOT:-/gt/project}
m2_repo=${M2_REPO:-/root/.m2/repository}
dependency_cp=$(find "$m2_repo" -name '*.jar' -print | tr '\n' ':')
project_cp="$project_root/target/classes:$project_root/target/test-classes:$dependency_cp"
mkdir -p "$project_root/target/gt-replay"
javac -cp "$project_cp" -d "$project_root/target/gt-replay" /gt/poc_support/ReplayHarness.java
exec java -cp "/gt/poc_support:$project_root/target/gt-replay:$project_cp" ReplayHarness
