#!/usr/bin/env sh
set -eu
: "${CANDIDATE_TEST:?set CANDIDATE_TEST to the candidate regression test}"
exec ./gradlew test --tests "${CANDIDATE_TEST}" --no-daemon
