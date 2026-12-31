#!/usr/bin/env bash
# Local / CI checks: format, lints, tests (debug + optimised), differential
# tests, fuzz crate build and, if installed, Miri on crypto-core's `unsafe`
# modules (decisions.md §1.4). Each step prints its elapsed time, and a
# summary of all steps closes the run.
#
# Tiers:
#   --quick        fmt, clippy, FFI guard, then the unit tests
#                  (`--lib --bins`) of the crates changed since `main`
#                  (CHECK_BASE to change it) and of the crates that depend
#                  on them; every crate if something outside crates/
#                  changed. No docs, no integration tests, no C, no
#                  optimised build (target: under 3 minutes);
#   (default)      everything a pull request must pass: the quick checks,
#                  docs, all tests in debug and in the `release-test`
#                  profile, fuzz build check, Miri, the CLI / C ABI / FFI
#                  differential tests and the frozen API / ABI surfaces;
#   --all          the default, plus every heavy step below.
#
# Heavy steps (opt-in, added to the default tier):
#   --fuzz-smoke   run every fuzz target for 10 s, 4 at a time
#                  (FUZZ_JOBS=4 scripts/fuzz.sh 10);
#   --ct-audit     constant-time audit (scripts/ct-audit.sh, decisions.md §1.1;
#                  needs a quiet machine, a lone "PROBABLE LEAK" is re-run;
#                  real `release` profile);
#   --math         full-domain mathematical proofs (scripts/verify-math.sh);
#   --mathref      independent Python reference: parameters and cross-checks
#                  (scripts/verify-mathref.sh, about 1.5 min + build);
#   --ffi-sanitize C ABI of the native API under ASan / UBSan / LSan, TSan,
#                  valgrind, and the header as C99-C17 / C++17
#                  (scripts/opentls-ffi-tests.sh --sanitize, about 10 min);
#   --aarch64      crypto-core test suite under QEMU user-mode emulation,
#                  QEMU_CPU=max and cortex-a53 (scripts/test-aarch64.sh,
#                  needs qemu-aarch64; decisions.md §1.38);
#   --all          all of the above.
# Usage: scripts/check.sh [--quick] [--fuzz-smoke] [--ct-audit] [--math]
#                         [--mathref] [--ffi-sanitize] [--aarch64] [--all]
set -euo pipefail
cd "$(dirname "$0")/.."

quick=0 fuzz_smoke=0 ct_audit=0 math=0 mathref=0 ffi_sanitize=0 aarch64=0
for arg in "$@"; do
    case $arg in
        --quick) quick=1 ;;
        --fuzz-smoke) fuzz_smoke=1 ;;
        --ct-audit) ct_audit=1 ;;
        --math) math=1 ;;
        --mathref) mathref=1 ;;
        --ffi-sanitize) ffi_sanitize=1 ;;
        --aarch64) aarch64=1 ;;
        --all) fuzz_smoke=1 ct_audit=1 math=1 mathref=1 ffi_sanitize=1 aarch64=1 ;;
        -h | --help) sed -n '2,37p' "$0"; exit 0 ;;
        *) echo "check.sh: unknown option '$arg'" >&2; exit 2 ;;
    esac
done
if ((quick && (fuzz_smoke || ct_audit || math || mathref || ffi_sanitize || aarch64))); then
    echo "check.sh: --quick cannot be combined with the heavy steps" >&2
    exit 2
fi

has_nightly() { rustup run nightly rustc --version > /dev/null 2>&1; }

# Step timing: `step NAME COMMAND...` runs the command, prints its elapsed
# time and records it for the closing summary.
timings=()
run_start=$SECONDS
step() {
    local name=$1 t0=$SECONDS
    shift
    echo "== $name"
    "$@"
    local line
    line=$(printf '%-24s %5d s' "$name" $((SECONDS - t0)))
    echo "== $line"
    timings+=("$line")
}
summary() {
    echo
    echo "== step times"
    printf '   %s\n' "${timings[@]}"
    printf '   %-24s %5d s\n' total $((SECONDS - run_start))
}

# Crates for `--quick`: those with changes since the merge base with
# CHECK_BASE (committed or not, untracked included), plus their workspace
# dependents; every crate when a file outside crates/ changed (Cargo.toml,
# Cargo.lock, scripts...) or when git cannot tell.
quick_packages() {
    local base changed
    base=$(git merge-base HEAD "${CHECK_BASE:-main}" 2> /dev/null) || return 0
    changed=$({
        git diff --name-only "$base"
        git ls-files --others --exclude-standard
    } 2> /dev/null | sort -u) || return 0
    [[ -n "$changed" ]] || { echo none; return 0; }
    cargo metadata --format-version 1 --no-deps --offline 2> /dev/null \
        | CHANGED="$changed" python3 -I -c '
import json, os, sys
meta = json.load(sys.stdin)
deps = {p["name"]: {d["name"] for d in p["dependencies"]} for p in meta["packages"]}
dirs = {p["manifest_path"].rsplit("/", 2)[-2]: p["name"] for p in meta["packages"]}
hit = set()
for path in os.environ["CHANGED"].split("\n"):
    parts = path.split("/")
    if len(parts) < 3 or parts[0] != "crates" or parts[1] not in dirs:
        sys.exit(0)  # outside a crate: every crate
    hit.add(dirs[parts[1]])
grown = True
while grown:
    more = {p for p, d in deps.items() if d & hit} - hit
    hit |= more
    grown = bool(more)
print(" ".join(sorted(hit)))
'
}

step fmt cargo fmt --all -- --check
step clippy cargo clippy --workspace --all-targets -- -D warnings
# aarch64 backends of crypto-core (decisions.md §1.38): cross lints, no
# linker needed (`rustup target add aarch64-unknown-linux-gnu`).
if rustup target list --installed 2> /dev/null | grep -qx aarch64-unknown-linux-gnu; then
    step clippy-aarch64 cargo clippy --target aarch64-unknown-linux-gnu -p crypto-core --all-targets -- -D warnings
else
    echo "clippy-aarch64: skipped (rustup target add aarch64-unknown-linux-gnu)"
fi
# C boundaries (compat-openssl, opentls-ffi): every entry point catches
# panics (CLAUDE.md §0.3); opentls.h matches the exported functions.
step ffi-guard python3 scripts/check-ffi-guard.py

if ((quick)); then
    packages=$(quick_packages)
    if [[ "$packages" == none ]]; then
        echo "quick: no change since $(git merge-base HEAD "${CHECK_BASE:-main}" | cut -c1-12), unit tests skipped"
    elif [[ -z "$packages" ]]; then
        step unit-tests cargo test --workspace --lib --bins
    else
        args=()
        for p in $packages; do args+=(-p "$p"); done
        echo "quick: unit tests of $packages"
        step unit-tests cargo test --lib --bins "${args[@]}"
    fi
    summary
    exit 0
fi

# Internal documentation: valid links (decisions.md §1.8).
step doc env RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items --quiet
step test-debug cargo test --workspace
# Optimised build without debug assertions or overflow checks, without LTO
# (`release-test` profile, Cargo.toml): catches what only shows when
# optimised, much faster to build than the shipped `release` profile.
step test-release cargo test --workspace --profile release-test
# Secrets left on the stack depend on the optimiser: also checked in the profile
# that ships.
step stack-release cargo test --release -p crypto-core --lib -- on_the_stack

# Fuzz crate (own workspace, nightly): the targets must keep compiling.
fuzz_check() {
    if has_nightly; then
        (cd fuzz && cargo +nightly check --bins --quiet)
    else
        echo "fuzz: build check skipped (nightly toolchain missing)"
    fi
}
step fuzz-build fuzz_check

# Miri on the audited `unsafe` modules of crypto-core (arch/, sys/;
# decisions.md §1.4). Isolation is disabled for the OS entropy source.
miri() {
    if has_nightly && cargo +nightly miri --version > /dev/null 2>&1; then
        MIRIFLAGS="${MIRIFLAGS:--Zmiri-disable-isolation}" \
            cargo +nightly miri test -p crypto-core --lib -- arch:: sys::
    else
        echo "miri: skipped (install with 'rustup +nightly component add miri')"
    fi
}
step miri miri

# `opentls` CLI against the `openssl` tools.
if command -v openssl > /dev/null; then
    step cli-diff scripts/cli-diff.sh
else
    echo "cli: differential tests skipped (openssl missing)"
fi
# C ABI (compat-openssl): differential tests against the system OpenSSL 4.0
# libcrypto, if installed with its headers.
if [[ -f /usr/include/openssl/evp.h ]] && command -v cc > /dev/null; then
    step compat-openssl-diff scripts/compat-openssl-diff.sh
    # OpenTLS libssl against the `openssl` tools (separate processes).
    if command -v openssl > /dev/null && command -v ss > /dev/null; then
        step libssl-interop scripts/libssl-interop.sh
    fi
else
    echo "compat-openssl: differential tests skipped (OpenSSL 4.0 headers or cc missing)"
fi
# C ABI of the native API (opentls-ffi, decisions.md §1.34): C tests
# against libopentls.so.0 and the Python ctypes binding tests.
if command -v cc > /dev/null; then
    step opentls-ffi scripts/opentls-ffi-tests.sh
else
    echo "opentls-ffi: C and Python tests skipped (cc missing)"
fi

# Frozen public surfaces (decisions.md §1.34): the `opentls` Rust API
# (rustdoc JSON, nightly) and the libopentls.so.0 C ABI (symbols, soname,
# opentls.h) against their committed snapshots; the parsers' unit tests.
step script-tests python3 -I -m unittest discover -s scripts/tests -p 'test_*.py' -q
if has_nightly; then
    step api-surface python3 -I scripts/check-api-surface.py
else
    echo "opentls: public API check skipped (nightly toolchain missing)"
fi
if command -v cc > /dev/null && command -v readelf > /dev/null; then
    step abi-surface python3 -I scripts/check-abi-surface.py
else
    echo "opentls-ffi: ABI check skipped (cc or readelf missing)"
fi

# Opt-in heavy steps.
if ((math)); then
    step math scripts/verify-math.sh
fi
if ((mathref)); then
    step mathref scripts/verify-mathref.sh
fi
if ((ct_audit)); then
    step ct-audit scripts/ct-audit.sh
fi
if ((ffi_sanitize)); then
    # Each missing tool (clang, nightly + rust-src, valgrind, g++...) is
    # reported and its step skipped.
    if command -v cc > /dev/null; then
        step ffi-sanitize scripts/opentls-ffi-tests.sh --sanitize
    else
        echo "opentls-ffi: sanitizer checks skipped (cc missing)"
    fi
fi
if ((aarch64)); then
    if command -v qemu-aarch64-static > /dev/null || command -v qemu-aarch64 > /dev/null; then
        step test-aarch64 scripts/test-aarch64.sh --no-clippy
        # Secrets left on the stack: depends on the optimised code.
        step stack-aarch64 scripts/test-aarch64.sh --no-clippy --release --cpu max \
            -- --lib -- on_the_stack
    else
        echo "aarch64: emulated tests skipped (sudo dnf install qemu-user-static-aarch64)"
    fi
fi
if ((fuzz_smoke)); then
    if has_nightly && command -v cargo-fuzz > /dev/null; then
        step fuzz-smoke env FUZZ_JOBS="${FUZZ_JOBS:-4}" scripts/fuzz.sh 10
    else
        echo "fuzz: smoke run skipped (nightly or cargo-fuzz missing)" >&2
        exit 1
    fi
fi
summary
