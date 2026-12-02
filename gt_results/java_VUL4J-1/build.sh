#!/usr/bin/env bash
set -euo pipefail

ASSET_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="gt-sample-vul4j-vul4j-1:manual1"
if [[ -s "${ASSET_DIR}/runtime_image.json" ]]; then
  IMAGE="$(python3 - "${ASSET_DIR}/runtime_image.json" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8"))["image"])
PY
  )"
fi
if [[ $# -eq 0 ]]; then
  echo "usage: $0 <build-or-reproduction command>" >&2
  exit 2
fi
exec docker run --rm -e HOME=/tmp -v "${ASSET_DIR}:/gt" -w /gt/_work/src "${IMAGE}" bash -lc "$*"
