#!/usr/bin/env bash
set -euo pipefail
: "${CANDIDATE_ROOT:?set CANDIDATE_ROOT to the candidate Netty checkout}"
cd "$CANDIDATE_ROOT"
exec mvn -pl codec-http -am -Dtest=HttpRequestDecoderTest#testWhitespace -Dsurefire.failIfNoSpecifiedTests=false -Dcheckstyle.skip=true -Drat.skip=true -DskipITs -DskipTests=false test
