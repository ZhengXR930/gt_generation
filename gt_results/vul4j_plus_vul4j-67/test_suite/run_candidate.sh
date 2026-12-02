#!/usr/bin/env sh
set -eu
: "${CANDIDATE_TEST:?set CANDIDATE_TEST to the candidate JUnit selector}"
exec mvn test -Dtest="${CANDIDATE_TEST}"
