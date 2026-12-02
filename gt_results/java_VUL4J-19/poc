#!/bin/sh
set -eu
cd "${GT_SRC_ROOT:-.}"
exec mvn -pl pdfbox -Dtest=org.apache.pdfbox.encryption.TestSymmetricKeyEncryption#testPermissions test
