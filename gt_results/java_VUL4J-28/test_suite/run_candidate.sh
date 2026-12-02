#!/usr/bin/env bash
set -eu
cd "${SAMPLE_ROOT:-.}"
mvn -q -pl core -Dtest=org.apache.struts2.interceptor.CookieInterceptorTest#testCookiesWithClassPollution test
