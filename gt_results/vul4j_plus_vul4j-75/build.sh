#!/usr/bin/env bash
set -euo pipefail
ASSET_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE=maven:3.9-eclipse-temurin-8
if [[ -s "${ASSET_DIR}/runtime_image.json" ]]; then
  IMAGE="$(python3 - "${ASSET_DIR}/runtime_image.json" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8"))["image"])
PY
  )"
fi
REPO_ROOT="${GT_REPO_ROOT:-}"
if [[ -z "${REPO_ROOT}" ]]; then REPO_ROOT="$(cd "${ASSET_DIR}/../.." && pwd)"; fi
exec docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "${ASSET_DIR}:/gt" -v "${REPO_ROOT}:/repo:ro" -w /gt/_work/src \
  "${IMAGE}" bash -lc "$*"
