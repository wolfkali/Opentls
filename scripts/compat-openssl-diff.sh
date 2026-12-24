#!/usr/bin/env bash
# Differential tests of the C ABI (crates/compat-openssl/tests/diff/*.c):
# libcrypto, and libssl for programs whose name contains `ssl` (linked with
# `-lssl -lcrypto`).
#
# Each program is compiled and linked ONCE against OpenSSL 4.0 (system
# headers and libcrypto.so.4), then run twice: with the system libcrypto and
# with OpenTLS's (LD_LIBRARY_PATH, LD_BIND_NOW=1: a missing symbol makes
# loading fail). Both outputs must be identical byte for byte.
#
# The `policy_*.c` programs check policy rejections: they run only with
# OpenTLS and their output is compared with the neighbouring `.expected`
# file.
#
# The libraries are built with the `release-test` profile (optimised, no
# LTO; scripts/build-libcrypto.sh), or in debug with `--debug`.
#
# Usage: scripts/compat-openssl-diff.sh [--debug]
set -euo pipefail
cd "$(dirname "$0")/.."
scripts/build-libssl.sh "${1:---release-test}"
lib=$(realpath -m "${CARGO_TARGET_DIR:-target}/opentls")
work=$lib/diff
mkdir -p "$work"
status=0
# Compilation in parallel (independent programs); runs stay sequential
# (some programs share files under target/opentls/diff).
compile() { # source, output directory
    local name libs
    name=$(basename "$1" .c)
    libs=(-lcrypto)
    if [[ "$name" == *ssl* ]]; then
        libs=(-lssl -lcrypto)
    fi
    cc -O1 -Wall -Wextra -Werror -o "$2/$name" "$1" "${libs[@]}"
}
export -f compile
printf '%s\0' crates/compat-openssl/tests/diff/*.c \
    | xargs -0 -P "${CARGO_BUILD_JOBS:-$(nproc)}" -I{} bash -c 'compile "$1" "$2"' _ {} "$work"
for src in crates/compat-openssl/tests/diff/*.c; do
    name=$(basename "$src" .c)
    bin="$work/$name"
    if [[ "$name" == policy_* ]]; then
        LD_LIBRARY_PATH="$lib" LD_BIND_NOW=1 "$bin" > "$work/$name.opentls"
        if diff -u "${src%.c}.expected" "$work/$name.opentls" > "$work/$name.diff"; then
            rm -f "$work/$name.diff"
            echo "ok   $name (explicit refusals as expected)"
        else
            echo "FAILED $name: see $work/$name.diff"
            status=1
        fi
        continue
    fi
    LD_BIND_NOW=1 "$bin" > "$work/$name.openssl"
    LD_LIBRARY_PATH="$lib" LD_BIND_NOW=1 "$bin" > "$work/$name.opentls"
    if cmp -s "$work/$name.openssl" "$work/$name.opentls"; then
        rm -f "$work/$name.diff"
        echo "ok   $name ($(wc -l < "$work/$name.openssl") identical lines)"
    else
        diff -u "$work/$name.openssl" "$work/$name.opentls" > "$work/$name.diff" || true
        echo "FAILED $name: $(grep -c '^[-+][^-+]' "$work/$name.diff") differing lines, see $work/$name.diff"
        status=1
    fi
done
exit $status
