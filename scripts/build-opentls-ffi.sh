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
# Usage: scripts/build-opentls-ffi.sh [--debug]
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
tgt=${CARGO_TARGET_DIR:-target}
profile=release
cargo_flags=(--release)
if [[ "${1:-}" == "--debug" ]]; then
    profile=debug
    cargo_flags=()
fi
cargo build -q -p opentls-ffi --lib "${cargo_flags[@]}"
out="$tgt/opentls"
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

cc -shared -fPIC -O2 -ffile-prefix-map="$root"=. \
    -o "$out/libopentls.so.0" \
    -Wl,--whole-archive "$archive" -Wl,--no-whole-archive \
    -Wl,--version-script="$map" \
    -Wl,-soname,libopentls.so.0 \
    -Wl,--gc-sections -Wl,-z,relro,-z,now -Wl,-z,noexecstack \
    -lpthread -ldl -lm -lgcc_s
ln -sf libopentls.so.0 "$out/libopentls.so"
install -p -m 0644 crates/opentls-ffi/include/opentls.h "$out/include/opentls.h"
echo "$out/libopentls.so.0: $(echo "$syms" | wc -l) symbols ($profile)"
