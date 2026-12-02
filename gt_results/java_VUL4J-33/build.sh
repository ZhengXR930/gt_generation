#!/bin/sh
set -eu
mvn -pl core -am -DskipTests -DskipAssembly clean install
