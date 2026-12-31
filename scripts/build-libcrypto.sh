#!/usr/bin/env bash
# Builds `target/opentls/libcrypto.so.4`: the libcrypto C ABI (OpenSSL 4.0)
# provided by `crates/compat-openssl`.
#
# rustc imposes its own version script on a `cdylib`, so the crate is
# compiled as a static archive, then linked here with:
# - the `OPENSSL_4.0.0` version script (same node as OpenSSL 4.0's
#   libcrypto; only API symbols are exported);
# - `c/varargs.c` (variadic functions, impossible in stable Rust);
# - the `libcrypto.so.4` soname;
# - the `libssl` functions under their private names `opentls_libssl_*`
#   (node `OPENTLS_LIBSSL_PRIVATE`), forwarded by `libssl.so.4`
#   (`scripts/build-libssl.sh`): a single copy of code and state (error
#   stack, `X509` / `EVP_PKEY` / `BIO` objects).
#
# Honours CARGO_TARGET_DIR (output in "$CARGO_TARGET_DIR/opentls"); C
# objects are built with -ffile-prefix-map so that no absolute path is
# embedded (reproducible builds, scripts/build-release.sh).
#
# `--release-test` builds with the `release-test` profile (optimised, no
# LTO, faster to build) for the differential tests; the default `release`
# profile is the shipped one (packages, benchmarks).
#
# Usage: scripts/build-libcrypto.sh [--debug | --release-test]
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
tgt=${CARGO_TARGET_DIR:-target}
profile=release
cargo_flags=(--release)
case "${1:-}" in
    --debug)
        profile=debug
        cargo_flags=()
        ;;
    --release-test)
        profile=release-test
        cargo_flags=(--profile release-test)
        ;;
    "") ;;
    *)
        echo "usage: $0 [--debug | --release-test]" >&2
        exit 2
        ;;
esac
cargo build -q -p compat-openssl "${cargo_flags[@]}"
out="$tgt/opentls"
mkdir -p "$out"
archive="$tgt/$profile/libopentls_crypto.a"

# Exported symbols: C functions defined by the archive (`#[unsafe(no_mangle)]`,
# including macro-generated ones) and by `c/varargs.c`. API names start with
# an uppercase letter, or with `d2i_` / `i2d_` / `i2t_` / `i2a_` / `a2i_`; internal relays
# (`opentls_*`) and Rust standard library symbols stay local.
cc -c -fPIC -O2 -ffile-prefix-map="$root"=. -Wall -Wextra -Werror -o "$out/varargs.o" crates/compat-openssl/c/varargs.c
syms=$(nm -g --defined-only "$archive" "$out/varargs.o" 2>/dev/null \
        | awk '$2 == "T" && $3 ~ /^([A-Z]|d2i_|i2d_|i2t_|i2a_|a2i_|o2i_)/ {print $3}' | sort -u)

# Safeguard: every exported symbol must exist in the OpenSSL 4.0 ABI (if the
# system libcrypto is available for comparison).
ref=$(ls /usr/lib64/libcrypto.so.4 /usr/lib/x86_64-linux-gnu/libcrypto.so.4 2>/dev/null | head -1 || true)
if [[ -n "$ref" ]]; then
    known=$(objdump -T "$ref" | awk 'NF >= 2 && $(NF-1) == "OPENSSL_4.0.0" {print $NF}' | sort -u)
    extra=$(comm -23 <(echo "$syms") <(echo "$known"))
    if [[ -n "$extra" ]]; then
        echo "symbols missing from the OpenSSL 4.0 ABI:" >&2
        echo "$extra" >&2
        exit 1
    fi
fi

# libssl functions (private names): each must exist in the OpenSSL 4.0
# libssl ABI, if available.
ssl_syms=$(nm -g --defined-only "$archive" 2>/dev/null \
        | awk '$2 == "T" && $3 ~ /^opentls_libssl_/ {print $3}' | sort -u)
ssl_ref=$(ls /usr/lib64/libssl.so.4 /usr/lib/x86_64-linux-gnu/libssl.so.4 2>/dev/null | head -1 || true)
if [[ -n "$ssl_ref" ]]; then
    known=$(objdump -T "$ssl_ref" | awk 'NF >= 2 && $(NF-1) == "OPENSSL_4.0.0" {print $NF}' | sort -u)
    extra=$(comm -23 <(echo "$ssl_syms" | sed 's/^opentls_libssl_//') <(echo "$known"))
    if [[ -n "$extra" ]]; then
        echo "symbols missing from the OpenSSL 4.0 libssl ABI:" >&2
        echo "$extra" >&2
        exit 1
    fi
fi
echo "$ssl_syms" > "$out/libssl.syms"

map="$out/libcrypto.map"
{
    echo "OPENSSL_4.0.0 {"
    echo "    global:"
    echo "$syms" | sed 's/^/        /; s/$/;/'
    echo "    local: *;"
    echo "};"
    echo "OPENTLS_LIBSSL_PRIVATE {"
    echo "    global:"
    echo "$ssl_syms" | sed 's/^/        /; s/$/;/'
    echo "};"
} > "$map"

# OPENTLS_EXTRA_LDFLAGS: extra linker flags, empty by default (the optional
# PGO / BOLT build, scripts/build-pgo.sh, passes the profiler runtime and
# -Wl,--emit-relocs). Placed last so that a static library given here can
# resolve references of the archive.
read -ra extra_ldflags <<< "${OPENTLS_EXTRA_LDFLAGS:-}"
cc -shared -fPIC -O2 -ffile-prefix-map="$root"=. -Wall -Wextra -Werror \
    -o "$out/libcrypto.so.4" \
    "$out/varargs.o" \
    -Wl,--whole-archive "$archive" -Wl,--no-whole-archive \
    -Wl,--version-script="$map" \
    -Wl,-soname,libcrypto.so.4 \
    -Wl,--gc-sections -Wl,-z,relro,-z,now -Wl,-z,noexecstack \
    -lpthread -ldl -lm -lgcc_s "${extra_ldflags[@]}"
ln -sf libcrypto.so.4 "$out/libcrypto.so"
echo "$out/libcrypto.so.4: $(echo "$syms" | wc -l) symbols ($profile)"
