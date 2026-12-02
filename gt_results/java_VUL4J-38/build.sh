#!/bin/sh
set -eu
mvn -pl cas-client-core -am -DskipTests clean install
