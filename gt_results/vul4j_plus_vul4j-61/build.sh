#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/_work/src"
exec ./gradlew compileTestJava --no-daemon
