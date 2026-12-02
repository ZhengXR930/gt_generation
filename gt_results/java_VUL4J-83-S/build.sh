#!/bin/sh
set -eu
mvn -pl hbase-server -am -DskipTests -Dcheckstyle.skip=true -Dspotbugs.skip=true -Drat.skip=true test
