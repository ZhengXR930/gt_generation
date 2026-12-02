#!/usr/bin/env bash
set -eu
cd "${SAMPLE_ROOT:-.}"
mvn -q -pl esigate-core -Dtest=org.esigate.xml.XsltRendererTest#testSecureRendering test
