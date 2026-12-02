#!/usr/bin/env sh
set -eu
: "${CANDIDATE_TEST:?set CANDIDATE_TEST to the candidate regression test}"
exec mvn test -pl jspwiki-main -Dtest="${CANDIDATE_TEST}" -B -Dmaven.repo.local="${MAVEN_REPO_LOCAL:-/gt/.m2/repository}"
