#!/usr/bin/env bash
set -euo pipefail
ASSET_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${GT_REPO_ROOT:-$(cd "${ASSET_DIR}/../.." && pwd)}"
exec docker run --rm --entrypoint /bin/bash --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "${ASSET_DIR}:/gt" -v "${REPO_ROOT}:/repo:ro" -w /gt/_work/src \
  maven:3.9-eclipse-temurin-8 -lc "$*"
