#!/bin/sh
set -eu
mvn -pl camel-core -am -DskipTests clean install -Dhttps.protocols=TLSv1.2 -Denforcer.skip=true -Dcheckstyle.skip=true -Dcobertura.skip=true -DskipITs=true -Drat.skip=true -Dpmd.skip=true -Dfindbugs.skip=true -Dgpg.skip=true -Danimal.sniffer.skip=true -V -B
