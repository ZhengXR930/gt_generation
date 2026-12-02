#!/usr/bin/env bash
set -euo pipefail
exec mvn -pl codec-http -am -Dtest=Vul4JContentLengthProbeTest -Dsurefire.failIfNoSpecifiedTests=false -Dcheckstyle.skip=true -Drat.skip=true -DskipITs -DskipTests=false test

