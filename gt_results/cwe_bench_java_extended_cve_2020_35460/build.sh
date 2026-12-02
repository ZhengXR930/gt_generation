#!/bin/sh
set -eu
project_root=${GT_PROJECT_ROOT:-/gt/project}
mkdir -p "$project_root/target/gt-replay"
javac -cp "$project_root/target/classes" -d "$project_root/target/gt-replay" /gt/poc_support/ReplayHarness.java
exec java -cp "$project_root/target/classes:$project_root/target/gt-replay" ReplayHarness
