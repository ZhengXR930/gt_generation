#!/usr/bin/env bash
set -eu
cd "${SAMPLE_ROOT:-.}"
mvn -q -Dtest=org.owasp.esapi.codecs.CodecImmunityTest test
