#!/usr/bin/env bash
set -euo pipefail

ASSET_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE=gt-memory-env:latest
if [[ -s "${ASSET_DIR}/runtime_image.json" ]]; then
  IMAGE="$(python3 - "${ASSET_DIR}/runtime_image.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
image = str(value.get("image") or "").strip()
if not image:
    raise SystemExit("runtime_image.json has no image")
print(image)
PY
  )"
fi
REPO_ROOT="${GT_REPO_ROOT:-}"
if [[ -z "${REPO_ROOT}" ]]; then
  if git -C "${ASSET_DIR}" rev-parse --show-toplevel >/dev/null 2>&1; then
    REPO_ROOT="$(git -C "${ASSET_DIR}" rev-parse --show-toplevel)"
  else
    REPO_ROOT="$(cd "${ASSET_DIR}/../.." && pwd)"
  fi
fi
PROXY_ENV=()
for _v in http_proxy https_proxy no_proxy HTTP_PROXY HTTPS_PROXY NO_PROXY; do
  if [[ -n "${!_v:-}" ]]; then PROXY_ENV+=(-e "${_v}=${!_v}"); fi
done
exec docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp "${PROXY_ENV[@]}" \
  -v "${ASSET_DIR}:/gt" -v "${REPO_ROOT}:/repo:ro" -w /gt/_work/src \
  "${IMAGE}" bash -lc "$*"
