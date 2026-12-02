#!/usr/bin/env bash
set -euo pipefail
ASSET_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="maven:3.9-eclipse-temurin-8"
REPO_ROOT="${GT_REPO_ROOT:-$(cd "${ASSET_DIR}/../.." && pwd)}"
exec docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "${ASSET_DIR}:/gt" -v "${REPO_ROOT}:/repo:ro" -w /gt/_work/src \
  "${IMAGE}" bash -lc "if git apply --check /gt/poc_support/retrofit-kotlin-plugin.patch >/dev/null 2>&1; then git apply /gt/poc_support/retrofit-kotlin-plugin.patch; fi; $*"
