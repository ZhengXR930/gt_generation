#!/usr/bin/env bash
set -euo pipefail
ASSET_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="gt-sample-vul4j-vul4j-15:d9e2a6e7"
if [[ -s "${ASSET_DIR}/runtime_image.json" ]]; then
  IMAGE="$(python3 - "${ASSET_DIR}/runtime_image.json" <<'PY'
import json
import sys
print(json.load(open(sys.argv[1], encoding="utf-8"))["image"])
PY
)"
fi
REPO_ROOT="${GT_REPO_ROOT:-$(cd "${ASSET_DIR}/../.." && pwd)}"
exec docker run --rm --user 0:0 -e HOME=/tmp \
  -v gt-java-maven-cache:/root/.m2 \
  -v "${ASSET_DIR}:/gt" \
  -v "${REPO_ROOT}:/repo:ro" \
  -w /gt/_work/src "${IMAGE}" bash -lc "$*"
