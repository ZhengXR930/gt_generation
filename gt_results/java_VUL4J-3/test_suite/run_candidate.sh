#!/usr/bin/env bash
set -euo pipefail
if [[ -z "${GT_SRC_ROOT:-}" ]]; then
  echo "GT_SRC_ROOT must point to the candidate source tree" >&2
  exit 2
fi
cd "$GT_SRC_ROOT"
mkdir -p /etc/user
printf 'CAMEL-XXE-WITNESS' >/etc/user/test
exec mvn -q -pl camel-core -Dtest=org.apache.camel.component.xslt.XsltDTDTest#testSendingStringMessage test
