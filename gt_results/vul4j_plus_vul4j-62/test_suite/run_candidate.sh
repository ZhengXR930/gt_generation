#!/usr/bin/env sh
set -eu
: "${CANDIDATE_TEST:?set CANDIDATE_TEST to the candidate integration test}"
exec mvn test -pl enterprise/security -Dtest="${CANDIDATE_TEST}" -Dhttps.protocols=TLSv1.2 -Denforcer.skip=true -Dcheckstyle.skip=true -Dcobertura.skip=true -DskipITs=true -Drat.skip=true -Dlicense.skip=true -Dpmd.skip=true -Dfindbugs.skip=true -Dgpg.skip=true -Dskip.npm=true -Dskip.gulp=true -Dskip.bower=true -Danimal.sniffer.skip=true -V -B
