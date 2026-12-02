#!/usr/bin/env bash
set -eu
cd "${SAMPLE_ROOT:-.}"
mvn -q -Dtest=org.apache.sling.xss.impl.XSSAPIImplTest#testGetValidXML test
