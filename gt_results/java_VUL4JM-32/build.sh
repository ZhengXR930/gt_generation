#!/bin/sh
set -eu
mvn -pl codec-http2 -am -DskipTests test
