#!/bin/sh
set -eu
project_root=${GT_PROJECT_ROOT:-/gt/project}
mkdir -p "$project_root/target/gt-replay"
m2_repo=${M2_REPO:-/root/.m2/repository}
dependency_cp=$(find "$m2_repo" -name '*.jar' -print | tr '\n' ':')
project_cp="$project_root/kubernetes/target/classes:$project_root/proto/target/classes:$project_root/util/target/classes:$dependency_cp"
javac -cp "$project_cp" -d "$project_root/target/gt-replay" /gt/poc_support/ReplayHarness.java
exec java -cp "$project_root/target/gt-replay:$project_cp" ReplayHarness
