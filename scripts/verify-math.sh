#!/usr/bin/env bash
# Mathematical verification of crypto-core: all proofs (`proofs` and
# `parameter_proofs` modules), including full-domain ones ignored by default
# (2³² inputs and more), compiled in release.
# Usage: scripts/verify-math.sh; non-zero exit code on failure.
set -uo pipefail
cd "$(dirname "$0")/.."
out=$(cargo test -q --release -p crypto-core --lib proofs -- --include-ignored 2>&1)
status=$?
grep -E "^test result|panicked|FAILED|^error" <<<"$out"
exit "$status"
