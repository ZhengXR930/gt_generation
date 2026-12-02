#!/usr/bin/env bash
set -eu
cd "${SAMPLE_ROOT:-.}"
mvn -q -pl tika-parsers -Dtest=org.apache.tika.parser.iptc.IptcParserTest#testCVE_2018_8017 test
