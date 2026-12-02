#!/bin/sh
set -eu
mvn -pl web -am -DskipTests clean install -Dmaven.javadoc.skip=true -Dhttps.protocols=TLSv1.2 -Denforcer.skip=true -Dcheckstyle.skip=true -Dcobertura.skip=true -DskipITs=true -Drat.skip=true -Dlicense.skip=true -Dpmd.skip=true -Dfindbugs.skip=true -Dgpg.skip=true -Dskip.npm=true -Dskip.gulp=true -Danimal.sniffer.skip=true -V -B
