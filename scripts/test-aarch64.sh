#!/usr/bin/env bash
# aarch64 checks of crypto-core on an x86_64 host (decisions.md §1.38):
# cross clippy, then the tests under QEMU user-mode emulation. Emulation
# validates results only: QEMU timings are not measurements
# (docs/performance-aarch64.md).
#
# Two ways to build the test binaries, neither needing root once the
# packages are installed:
#   (default)  aarch64-unknown-linux-musl, static, linked by the toolchain's
#              own rust-lld with its self-contained musl: needs only
#              `rustup target add aarch64-unknown-linux-musl` and qemu-user
#              (Fedora: `sudo dnf install qemu-user-static-aarch64`);
#   --gnu      aarch64-unknown-linux-gnu, dynamic glibc, linked by the cross
#              gcc against the Fedora sysroot, run with `qemu-aarch64 -L`
#              (Fedora: `sudo dnf install qemu-user-static-aarch64
#              gcc-aarch64-linux-gnu sysroot-aarch64-fc45-glibc`).
# Linker settings go through environment variables only (no
# .cargo/config.toml is written).
#
# The tests run twice: QEMU_CPU=max (AES, PMULL, SHA-256, SHA-512, SHA-3:
# every kernel) and QEMU_CPU=cortex-a53 (Armv8.0 with the Cryptography
# Extensions but without SHA-512 / SHA-3: the fallback dispatch), unless
# --cpu is given.
#
# Usage: scripts/test-aarch64.sh [--gnu] [--release] [--cpu NAME]...
#                                [--no-clippy] [-- cargo-test-args...]
#   e.g. scripts/test-aarch64.sh -- --lib -- arch:: cipher:: mac::polyval
set -euo pipefail
cd "$(dirname "$0")/.."

gnu=0 profile=() cpus=() clippy=1
while (($#)); do
    case $1 in
        --gnu) gnu=1 ;;
        --release) profile=(--release) ;;
        --cpu) shift; cpus+=("${1:?--cpu needs a name}") ;;
        --no-clippy) clippy=0 ;;
        --) shift; break ;;
        -h | --help) sed -n '2,28p' "$0"; exit 0 ;;
        *) echo "test-aarch64.sh: unknown option '$1'" >&2; exit 2 ;;
    esac
    shift
done
((${#cpus[@]})) || cpus=(max cortex-a53)

need_target() {
    rustup target list --installed | grep -qx "$1" || rustup target add "$1"
}

# Cross lints (no linker needed).
need_target aarch64-unknown-linux-gnu
if ((clippy)); then
    echo "== clippy (aarch64-unknown-linux-gnu)"
    cargo clippy --target aarch64-unknown-linux-gnu -p crypto-core --all-targets -- -D warnings
fi

qemu=$(command -v qemu-aarch64-static || command -v qemu-aarch64 || true)
if [[ -z "$qemu" ]]; then
    echo "test-aarch64.sh: qemu-aarch64 missing (sudo dnf install qemu-user-static-aarch64); tests not run" >&2
    exit 3
fi

if ((gnu)); then
    target=aarch64-unknown-linux-gnu
    sysroot=${AARCH64_SYSROOT:-/usr/aarch64-redhat-linux/sys-root/fc45}
    cc=$(command -v aarch64-linux-gnu-gcc || true)
    if [[ -z "$cc" || ! -e "$sysroot/usr/lib/ld-linux-aarch64.so.1" ]]; then
        echo "test-aarch64.sh: --gnu needs aarch64-linux-gnu-gcc and a glibc sysroot in $sysroot" >&2
        echo "  sudo dnf install gcc-aarch64-linux-gnu sysroot-aarch64-fc45-glibc" >&2
        exit 3
    fi
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="$cc"
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C link-arg=--sysroot=$sysroot"
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER="$qemu -L $sysroot"
else
    target=aarch64-unknown-linux-musl
    need_target "$target"
    sysroot_rustc=$(rustc --print sysroot)
    lld=$(find "$sysroot_rustc/lib/rustlib" -path '*/bin/rust-lld' -print -quit)
    if [[ -z "$lld" ]]; then
        echo "test-aarch64.sh: rust-lld not found in the toolchain ($sysroot_rustc)" >&2
        exit 3
    fi
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$lld"
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C linker-flavor=ld.lld -C link-self-contained=yes"
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER="$qemu"
fi

status=0
for cpu in "${cpus[@]}"; do
    echo "== tests ($target, QEMU_CPU=$cpu)"
    QEMU_CPU=$cpu cargo test "${profile[@]}" --target "$target" -p crypto-core "$@" || status=1
done
exit $status
