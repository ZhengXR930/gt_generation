#!/usr/bin/env bash
set -euo pipefail
exec mvn -pl codec-http -am -Dtest=ServerCookieDecoderTest -Dsurefire.failIfNoSpecifiedTests=false -Dcheckstyle.skip=true -Drat.skip=true -DskipITs -DskipTests=false test

