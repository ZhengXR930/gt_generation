#!/usr/bin/env bash
set -eu
cd "${SAMPLE_ROOT:-.}"
mvn -q -pl xwork-core -Dtest=com.opensymphony.xwork2.interceptor.ParametersInterceptorTest#testArrayClassPollutionBlockedByPattern test
