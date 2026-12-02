#!/usr/bin/env bash
set -euo pipefail
: "${CANDIDATE_ROOT:?set CANDIDATE_ROOT to the candidate CXF checkout}"
cd "$CANDIDATE_ROOT"
exec mvn -pl systests/jaxrs -am -Dtest=JAXRSMultipartTest#testLargeHeader -DfailIfNoTests=false -Dcheckstyle.skip=true -Drat.skip=true -DskipITs -DskipTests=false test
