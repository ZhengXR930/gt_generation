#!/bin/sh
set -eu
mvn -pl hbase-server -am -Dtest=TestJMXJsonServlet -DfailIfNoTests=false -DskipITs -Dcheckstyle.skip=true -Dspotbugs.skip=true -Drat.skip=true -Dlicense.skip=true -Dmaven.javadoc.skip=true -DforkCount=0 -DreuseForks=false test
