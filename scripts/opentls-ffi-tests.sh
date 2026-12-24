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
# `--sanitize` runs the memory-safety and portability validation instead
# (opentls-ffi.md §14.1), each step skipped with a message when its tool is
# missing:
# 1. header: opentls.h compiled as C99 / C11 / C17 with -pedantic -Werror
#    (gcc, clang), and crates/opentls-ffi/tests/cxx/test_header.cpp as
#    C++17 -pedantic -Werror (g++, clang++), linked and run;
# 2. ASan + UBSan + LeakSanitizer: the library built with
#    `-Zsanitizer=address` (nightly, rust-src, -Zbuild-std: std included),
#    every C test built with clang `-fsanitize=address,undefined`; any
#    error or leak fails. Without the nightly toolchain, only the C side is
#    instrumented (the library's heap is still checked by the interceptors);
# 3. TSan: library built with `-Zsanitizer=thread` (std included, so no
#    false positive from an uninstrumented std), the threaded C tests
#    (test_threads.c, test_stream.c) built with clang `-fsanitize=thread`;
# 4. valgrind memcheck on every C test (optimised library, `release-test`
#    profile) and on the Python tests (PYTHONMALLOC=malloc; no suppression
#    needed so far).
#
# `--release` tests the optimised library (`release-test` profile).
#
# Usage: scripts/opentls-ffi-tests.sh [--release | --sanitize]
set -euo pipefail
cd "$(dirname "$0")/.."
tgt=${CARGO_TARGET_DIR:-target}
mode=--debug
sanitize=0
case "${1:-}" in
    --release) mode=--release-test ;;
    --sanitize) sanitize=1 mode=--release-test ;;
    "") ;;
    *)
        echo "usage: $0 [--release | --sanitize]" >&2
        exit 2
        ;;
esac
scripts/build-opentls-ffi.sh $mode
lib="$PWD/$tgt/opentls"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cargo run -q -p opentls-ffi --example gen_test_pki -- "$work/pki"
inc=(-I "$lib/include" -I crates/opentls-ffi/tests/c)
cflags=(-Wall -Wextra -Werror -std=c11 -D_DEFAULT_SOURCE)
tests=(crates/opentls-ffi/tests/c/test_*.c)

# Python binding tests; arguments: wrapper command (valgrind) if any.
# Isolated mode (-I) normally; under valgrind `-s -P` instead, because -I
# also ignores PYTHONMALLOC=malloc (pymalloc's arenas confuse memcheck).
python_tests() {
    local flags=(-I)
    (($#)) && flags=(-s -P)
    OPENTLS_LIBRARY="$lib/libopentls.so.0" OPENTLS_TEST_PKI="$work/pki" \
        PYTHONPATH="$PWD/bindings/python" PYTHONMALLOC=malloc \
        "$@" python3 "${flags[@]}" bindings/python/tests/test_opentls.py
}

if ((!sanitize)); then
    for src in "${tests[@]}"; do
        name=$(basename "$src" .c)
        cc -O1 "${cflags[@]}" "${inc[@]}" -o "$work/$name" "$src" \
            -L"$lib" -l:libopentls.so.0 -lpthread
        LD_LIBRARY_PATH="$lib" "$work/$name" "$work/pki"
    done
    if command -v python3 > /dev/null; then
        python_tests
    else
        echo "python: binding tests skipped (python3 missing)"
    fi
    exit 0
fi

have() { command -v "$1" > /dev/null; }
# Nightly with rust-src (for -Zbuild-std) and clang (sanitizer runtimes).
has_rust_sanitizers() {
    have clang && rustup run nightly rustc --version > /dev/null 2>&1 &&
        [[ -d "$(rustup run nightly rustc --print sysroot)/lib/rustlib/src/rust/library" ]]
}

# 1. Header: C dialects and C++.
echo "== header: C99/C11/C17 and C++17, -pedantic -Werror"
printf '#include "opentls.h"\nint main(void) { return otls_version() == 0; }\n' \
    > "$work/header.c"
for c in gcc clang; do
    if ! have "$c"; then
        echo "header: $c skipped (missing)"
        continue
    fi
    for std in c99 c11 c17; do
        "$c" -std="$std" -pedantic -Wall -Wextra -Werror -Wstrict-prototypes \
            -Wmissing-prototypes -I "$lib/include" -fsyntax-only "$work/header.c"
    done
done
for cxx in g++ clang++; do
    if ! have "$cxx"; then
        echo "header: $cxx skipped (missing)"
        continue
    fi
    "$cxx" -std=c++17 -pedantic -Wall -Wextra -Werror -I "$lib/include" \
        -o "$work/test_header_$cxx" crates/opentls-ffi/tests/cxx/test_header.cpp \
        -L"$lib" -l:libopentls.so.0
    LD_LIBRARY_PATH="$lib" "$work/test_header_$cxx"
done

# 2. ASan + UBSan + LeakSanitizer.
if ! have clang; then
    echo "asan: skipped (clang missing)"
else
    if has_rust_sanitizers; then
        scripts/build-opentls-ffi.sh --sanitize=address
        alib="$PWD/$tgt/opentls-address"
        echo "== asan+ubsan+lsan: library and std instrumented"
    else
        alib=$lib
        echo "== asan+ubsan+lsan: C side only (nightly with rust-src missing)"
    fi
    for src in "${tests[@]}"; do
        name=$(basename "$src" .c)
        clang -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
            -fno-omit-frame-pointer "${cflags[@]}" "${inc[@]}" \
            -o "$work/asan_$name" "$src" -L"$alib" -l:libopentls.so.0 -lpthread
        ASAN_OPTIONS=detect_leaks=1:abort_on_error=0:exitcode=1 \
            UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
            LD_LIBRARY_PATH="$alib" "$work/asan_$name" "$work/pki"
    done
fi

# 3. TSan on the threaded tests.
if ! have clang; then
    echo "tsan: skipped (clang missing)"
elif ! has_rust_sanitizers; then
    # An uninstrumented Rust std gives false positives: no C-side-only run.
    echo "tsan: skipped (nightly with rust-src missing)"
else
    scripts/build-opentls-ffi.sh --sanitize=thread
    tlib="$PWD/$tgt/opentls-thread"
    echo "== tsan: library and std instrumented"
    for name in test_threads test_stream; do
        clang -O1 -g -fsanitize=thread "${cflags[@]}" "${inc[@]}" \
            -o "$work/tsan_$name" "crates/opentls-ffi/tests/c/$name.c" \
            -L"$tlib" -l:libopentls.so.0 -lpthread
        TSAN_OPTIONS=halt_on_error=1:exitcode=1 LD_LIBRARY_PATH="$tlib" \
            "$work/tsan_$name" "$work/pki"
    done
fi

# 4. valgrind memcheck (optimised `release-test` library, no sanitizer).
if ! have valgrind; then
    echo "valgrind: skipped (missing)"
else
    echo "== valgrind memcheck: C tests"
    vg=(valgrind -q --error-exitcode=1 --leak-check=full
        --errors-for-leak-kinds=definite)
    for src in "${tests[@]}"; do
        name=$(basename "$src" .c)
        cc -O1 -g "${cflags[@]}" "${inc[@]}" -o "$work/vg_$name" "$src" \
            -L"$lib" -l:libopentls.so.0 -lpthread
        LD_LIBRARY_PATH="$lib" "${vg[@]}" "$work/vg_$name" "$work/pki"
    done
    if have python3; then
        echo "== valgrind memcheck: Python binding tests"
        python_tests "${vg[@]}"
    else
        echo "valgrind: Python tests skipped (python3 missing)"
    fi
fi
echo "opentls-ffi: sanitizer, valgrind and header checks passed"
