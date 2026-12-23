#!/usr/bin/env bash
# Tests of the C ABI of the native API (crates/opentls-ffi, decisions.md
# §1.34, docs/specs/opentls-ffi.md §14):
# - builds libopentls.so.0 (debug by default, scripts/build-opentls-ffi.sh);
# - generates an ephemeral test PKI (examples/gen_test_pki.rs, fresh keys);
# - compiles every crates/opentls-ffi/tests/c/*.c with
#   `cc -O1 -Wall -Wextra -Werror` against the header and the library, and
#   runs it;
# - runs the Python binding tests (bindings/python/tests) with `python3 -I`.
#
# Usage: scripts/opentls-ffi-tests.sh [--release]
set -euo pipefail
cd "$(dirname "$0")/.."
tgt=${CARGO_TARGET_DIR:-target}
mode=--debug
[[ "${1:-}" == "--release" ]] && mode=
scripts/build-opentls-ffi.sh $mode
lib="$PWD/$tgt/opentls"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cargo run -q -p opentls-ffi --example gen_test_pki -- "$work/pki"

for src in crates/opentls-ffi/tests/c/test_*.c; do
    name=$(basename "$src" .c)
    cc -O1 -Wall -Wextra -Werror -std=c11 -D_DEFAULT_SOURCE \
        -I "$lib/include" -I crates/opentls-ffi/tests/c \
        -o "$work/$name" "$src" -L"$lib" -l:libopentls.so.0 -lpthread
    LD_LIBRARY_PATH="$lib" "$work/$name" "$work/pki"
done

if command -v python3 > /dev/null; then
    OPENTLS_LIBRARY="$lib/libopentls.so.0" OPENTLS_TEST_PKI="$work/pki" \
        PYTHONPATH="$PWD/bindings/python" \
        python3 -I bindings/python/tests/test_opentls.py
else
    echo "python: binding tests skipped (python3 missing)"
fi
