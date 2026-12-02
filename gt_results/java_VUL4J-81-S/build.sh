#!/bin/sh
set -eu
mvn -DskipTests=true -Dcheckstyle.skip=true -Dspotbugs.skip=true -Djacoco.skip=true test
