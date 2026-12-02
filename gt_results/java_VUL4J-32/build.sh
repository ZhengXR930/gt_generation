#!/bin/sh
set -eu
mvn -pl xwork-core -am -DskipTests -DskipAssembly clean install
