#!/usr/bin/env sh
set -eu
: "${CANDIDATE_TEST:?set CANDIDATE_TEST to the candidate TestNG selector}"
exec mvn -s /gt/maven-settings.xml test -pl main -Dtest="${CANDIDATE_TEST}"
