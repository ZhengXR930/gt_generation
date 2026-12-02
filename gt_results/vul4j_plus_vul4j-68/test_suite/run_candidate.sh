#!/usr/bin/env sh
set -eu
: "${CANDIDATE_TEST:?set CANDIDATE_TEST to the candidate JUnit selector}"
exec mvn test -pl spring-data-rest-webmvc -Dtest="${CANDIDATE_TEST}"
