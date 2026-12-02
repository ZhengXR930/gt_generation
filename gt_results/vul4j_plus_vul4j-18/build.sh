#!/usr/bin/env bash
set -euo pipefail

ASSET_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE=gt-memory-env:latest
if [[ -s "${ASSET_DIR}/runtime_image.json" ]]; then
  _sample_image="$(python3 - "${ASSET_DIR}/runtime_image.json" <<'PY'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
image = str(value.get("image") or "").strip()
if not image:
    raise SystemExit("runtime_image.json has no image")
print(image)
PY
  )"
  [[ -n "${_sample_image}" ]] || { echo "empty sample runtime image" >&2; exit 2; }
  IMAGE="${_sample_image}"
fi
REPO_ROOT="${GT_REPO_ROOT:-}"
if [[ -z "${REPO_ROOT}" ]]; then
  if git -C "${ASSET_DIR}" rev-parse --show-toplevel >/dev/null 2>&1; then
    REPO_ROOT="$(git -C "${ASSET_DIR}" rev-parse --show-toplevel)"
  else
    REPO_ROOT="$(cd "${ASSET_DIR}/../.." && pwd)"
  fi
fi
if [[ ! -d "${REPO_ROOT}/gt_generation" ]]; then
  echo "cannot locate gt_generation repo root; set GT_REPO_ROOT" >&2
  exit 2
fi
if [[ $# -eq 0 ]]; then
  echo "usage: $0 <build-or-reproduction command>" >&2
  exit 2
fi
PROXY_ENV=()
for _v in http_proxy https_proxy no_proxy HTTP_PROXY HTTPS_PROXY NO_PROXY; do
  if [[ -n "${!_v:-}" ]]; then PROXY_ENV+=(-e "${_v}=${!_v}"); fi
done
USER_ENV=(--user "$(id -u):$(id -g)")
if [[ "${GT_BUILD_AS_ROOT:-0}" == "1" ]]; then USER_ENV=(); fi
mkdir -p "${ASSET_DIR}/.m2"
exec docker run --rm "${USER_ENV[@]}" -e HOME=/tmp -e MAVEN_CONFIG=/gt/.m2 -e MAVEN_OPTS="-Dmaven.repo.local=/gt/.m2/repository -Xmx2g" "${PROXY_ENV[@]}" -v "${ASSET_DIR}:/gt" -v "${REPO_ROOT}:/repo:ro" -w /gt/_work/src "${IMAGE}" bash -lc "$*"
