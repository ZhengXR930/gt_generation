#!/bin/sh
set -eu
mvn -pl container/openejb-core -am -DskipTests clean install
