#!/bin/sh
set -eu
mvn -DskipTests=true -Dcheckstyle.skip=true -Dspotbugs.skip=true -Djapicmp.skip=true -Dlicense.skip=true test
