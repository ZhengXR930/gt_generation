#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ -z "${GT_SRC_ROOT:-}" ]]; then
  echo "GT_SRC_ROOT must point to the candidate source tree" >&2
  exit 2
fi
GT_TRACE_OUT="${GT_TRACE_OUT:-$ROOT/candidate_trace.txt}"
GT_TEST_METHOD="${GT_TEST_METHOD:-org.apache.cxf.rs.security.saml.sso.CombinedValidatorTest#testWrappingAttack3}"
GT_SRC_ROOT="$GT_SRC_ROOT" GT_TRACE_OUT="$GT_TRACE_OUT" GT_TEST_METHOD="$GT_TEST_METHOD" \
  bash "$ROOT/runtime_assertion.sh"
