#!/bin/sh
set -eu
mvn -Dtest=TicketEncapsulationTest -DfailIfNoTests=false -Dcheckstyle.skip=true -Dspotbugs.skip=true -Djacoco.skip=true test
