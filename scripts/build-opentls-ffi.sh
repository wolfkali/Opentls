#!/usr/bin/env bash
# Builds `target/opentls/libopentls.so.0`: the C ABI of the native OpenTLS
# API (`crates/opentls-ffi`, decisions.md §1.34, docs/specs/opentls-ffi.md).
#
# rustc imposes its own version script on a `cdylib`, so the crate is
# compiled as a static archive, then linked here with:
# - the `OPENTLS_0` version script: only the `otls_*` functions are
#   exported, under one symbol version node;
# - the `libopentls.so.0` soname (ABI major version 0);
# - the same hardening flags as libcrypto.so.4.
# Also copies the header to `target/opentls/include/opentls.h`.
#
# Honours CARGO_TARGET_DIR like scripts/build-libcrypto.sh.
#
# `--sanitize=address` / `--sanitize=thread` (scripts/opentls-ffi-tests.sh
# --sanitize) builds an instrumented library instead, in
# `target/opentls-<kind>/`: the Rust code and the standard library itself
# (`-Zbuild-std`, nightly toolchain with the rust-src component, offline)
# are compiled with `-Zsanitizer=<kind>`, optimised with debug assertions
# and overflow checks on, and linked with clang. Programs using it must be
# built with clang `-fsanitize=<kind>` (the runtime comes from them).
#
# `--release-test` builds with the `release-test` profile (optimised, no
# LTO, faster to build) for the tests; the default `release` profile is the
# shipped one.
#
# Usage: scripts/build-opentls-ffi.sh [--debug | --release-test |
#                                     --sanitize=address|thread]
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
tgt=${CARGO_TARGET_DIR:-target}
profile=release
cargo_flags=(--release)
out="$tgt/opentls"
linker=(cc -O2)
case "${1:-}" in
    --debug)
        profile=debug
        cargo_flags=()
        ;;
    --release-test)
        profile=release-test
        cargo_flags=(--profile release-test)
        ;;
    --sanitize=address | --sanitize=thread)
        kind=${1#--sanitize=}
        triple=x86_64-unknown-linux-gnu
        CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true \
            CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true \
            CARGO_PROFILE_RELEASE_DEBUG=line-tables-only \
            RUSTFLAGS="-Zsanitizer=$kind" \
            cargo +nightly build -q --offline -Zbuild-std --target "$triple" \
            --target-dir "$tgt/sanitize-$kind" -p opentls-ffi --lib --release
        profile="sanitize-$kind/$triple/release"
        cargo_flags=(skip)
        out="$tgt/opentls-$kind"
        linker=(clang -O1 -fsanitize="$kind")
        ;;
    "") ;;
    *)
        echo "usage: $0 [--debug | --release-test | --sanitize=address|thread]" >&2
        exit 2
        ;;
esac
if [[ "${cargo_flags[0]:-}" != skip ]]; then
    cargo build -q -p opentls-ffi --lib "${cargo_flags[@]}"
fi
mkdir -p "$out/include"
archive="$tgt/$profile/libopentls_ffi.a"

# Exported symbols: the `otls_*` functions defined by the archive.
syms=$(nm -g --defined-only "$archive" 2>/dev/null \
        | awk '$2 == "T" && $3 ~ /^otls_/ {print $3}' | sort -u)
if [[ -z "$syms" ]]; then
    echo "error: no otls_* symbol in $archive" >&2
    exit 1
fi

map="$out/libopentls.map"
{
    echo "OPENTLS_0 {"
    echo "    global:"
    echo "$syms" | sed 's/^/        /; s/$/;/'
    echo "    local: *;"
    echo "};"
} > "$map"

# OPENTLS_EXTRA_LDFLAGS: extra linker flags, empty by default (the optional
# PGO / BOLT build, scripts/build-pgo.sh, passes the profiler runtime and
# -Wl,--emit-relocs). Placed last so that a static library given here can
# resolve references of the archive.
read -ra extra_ldflags <<< "${OPENTLS_EXTRA_LDFLAGS:-}"
"${linker[@]}" -shared -fPIC -ffile-prefix-map="$root"=. \
    -o "$out/libopentls.so.0" \
    -Wl,--whole-archive "$archive" -Wl,--no-whole-archive \
    -Wl,--version-script="$map" \
    -Wl,-soname,libopentls.so.0 \
    -Wl,--gc-sections -Wl,-z,relro,-z,now -Wl,-z,noexecstack \
    -lpthread -ldl -lm -lgcc_s "${extra_ldflags[@]}"
ln -sf libopentls.so.0 "$out/libopentls.so"
install -p -m 0644 crates/opentls-ffi/include/opentls.h "$out/include/opentls.h"
echo "$out/libopentls.so.0: $(echo "$syms" | wc -l) symbols ($profile)"
