#!/usr/bin/env bash
set -euo pipefail
exec mvn -pl codec-http2 -am -Dtest=Http2EmptyDataFrameListenerTest#testEmptyDataFramesWithEndOfStreamInBetween -Dsurefire.failIfNoSpecifiedTests=false -Dcheckstyle.skip=true -Drat.skip=true -DskipITs -DskipTests=false test
