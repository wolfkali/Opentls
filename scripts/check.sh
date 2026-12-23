#!/usr/bin/env bash
# Local / CI checks: format, lints, tests (debug + release), differential
# tests, fuzz crate build and, if installed, Miri on crypto-core's `unsafe`
# modules (decisions.md §1.4).
#
# Heavy steps are opt-in:
#   --fuzz-smoke   run every fuzz target for 10 s (scripts/fuzz.sh 10);
#   --ct-audit     constant-time audit (scripts/ct-audit.sh, decisions.md §1.1;
#                  needs a quiet machine, a lone "PROBABLE LEAK" is re-run);
#   --math         full-domain mathematical proofs (scripts/verify-math.sh);
#   --mathref      independent Python reference: parameters and cross-checks
#                  (scripts/verify-mathref.sh, about 1.5 min + build);
#   --ffi-sanitize C ABI of the native API under ASan / UBSan / LSan, TSan,
#                  valgrind, and the header as C99-C17 / C++17
#                  (scripts/opentls-ffi-tests.sh --sanitize, about 10 min);
#   --all          all of the above.
# Usage: scripts/check.sh [--fuzz-smoke] [--ct-audit] [--math] [--mathref]
#                         [--ffi-sanitize] [--all]
set -euo pipefail
cd "$(dirname "$0")/.."

fuzz_smoke=0 ct_audit=0 math=0 mathref=0 ffi_sanitize=0
for arg in "$@"; do
    case $arg in
        --fuzz-smoke) fuzz_smoke=1 ;;
        --ct-audit) ct_audit=1 ;;
        --math) math=1 ;;
        --mathref) mathref=1 ;;
        --ffi-sanitize) ffi_sanitize=1 ;;
        --all) fuzz_smoke=1 ct_audit=1 math=1 mathref=1 ffi_sanitize=1 ;;
        -h | --help) sed -n '2,18p' "$0"; exit 0 ;;
        *) echo "check.sh: unknown option '$arg'" >&2; exit 2 ;;
    esac
done

has_nightly() { rustup run nightly rustc --version > /dev/null 2>&1; }

cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
# C boundaries (compat-openssl, opentls-ffi): every entry point catches
# panics (CLAUDE.md §0.3); opentls.h matches the exported functions.
python3 scripts/check-ffi-guard.py
# Internal documentation: valid links (decisions.md §1.8).
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items --quiet
cargo test --workspace
cargo test --workspace --release

# Fuzz crate (own workspace, nightly): the targets must keep compiling.
if has_nightly; then
    (cd fuzz && cargo +nightly check --bins --quiet)
else
    echo "fuzz: build check skipped (nightly toolchain missing)"
fi

# Miri on the audited `unsafe` modules of crypto-core (arch/, sys/;
# decisions.md §1.4). Isolation is disabled for the OS entropy source.
if has_nightly && cargo +nightly miri --version > /dev/null 2>&1; then
    MIRIFLAGS="${MIRIFLAGS:--Zmiri-disable-isolation}" \
        cargo +nightly miri test -p crypto-core --lib -- arch:: sys::
else
    echo "miri: skipped (install with 'rustup +nightly component add miri')"
fi

# `opentls` CLI against the `openssl` tools.
if command -v openssl > /dev/null; then
    scripts/cli-diff.sh
else
    echo "cli: differential tests skipped (openssl missing)"
fi
# C ABI (compat-openssl): differential tests against the system OpenSSL 4.0
# libcrypto, if installed with its headers.
if [[ -f /usr/include/openssl/evp.h ]] && command -v cc > /dev/null; then
    scripts/compat-openssl-diff.sh
    # OpenTLS libssl against the `openssl` tools (separate processes).
    if command -v openssl > /dev/null && command -v ss > /dev/null; then
        scripts/libssl-interop.sh
    fi
else
    echo "compat-openssl: differential tests skipped (OpenSSL 4.0 headers or cc missing)"
fi
# C ABI of the native API (opentls-ffi, decisions.md §1.34): C tests
# against libopentls.so.0 and the Python ctypes binding tests.
if command -v cc > /dev/null; then
    scripts/opentls-ffi-tests.sh
else
    echo "opentls-ffi: C and Python tests skipped (cc missing)"
fi

# Frozen public surfaces (decisions.md §1.34): the `opentls` Rust API
# (rustdoc JSON, nightly) and the libopentls.so.0 C ABI (symbols, soname,
# opentls.h) against their committed snapshots; the parsers' unit tests.
python3 -I -m unittest discover -s scripts/tests -p 'test_*.py' -q
if has_nightly; then
    python3 -I scripts/check-api-surface.py
else
    echo "opentls: public API check skipped (nightly toolchain missing)"
fi
if command -v cc > /dev/null && command -v readelf > /dev/null; then
    python3 -I scripts/check-abi-surface.py
else
    echo "opentls-ffi: ABI check skipped (cc or readelf missing)"
fi

# Opt-in heavy steps.
if ((math)); then
    scripts/verify-math.sh
fi
if ((mathref)); then
    scripts/verify-mathref.sh
fi
if ((ct_audit)); then
    scripts/ct-audit.sh
fi
if ((ffi_sanitize)); then
    # Each missing tool (clang, nightly + rust-src, valgrind, g++...) is
    # reported and its step skipped.
    if command -v cc > /dev/null; then
        scripts/opentls-ffi-tests.sh --sanitize
    else
        echo "opentls-ffi: sanitizer checks skipped (cc missing)"
    fi
fi
if ((fuzz_smoke)); then
    if has_nightly && command -v cargo-fuzz > /dev/null; then
        scripts/fuzz.sh 10
    else
        echo "fuzz: smoke run skipped (nightly or cargo-fuzz missing)" >&2
        exit 1
    fi
fi
