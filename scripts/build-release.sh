#!/usr/bin/env bash
# Reproducible release build of the shipped artefacts (CLAUDE.md §1):
# `opentls`, `libcrypto.so.4`, `libssl.so.4` and `libopentls.so.0`
# (C ABI of the native API, with `include/opentls.h`), in "$CARGO_TARGET_DIR"
# (default `target/reproducible`, kept apart so that the path-remapping
# RUSTFLAGS do not invalidate the ordinary `target/release` build).
#
# Sources of non-determinism removed:
# - absolute source and toolchain paths (DWARF `DW_AT_comp_dir`, panic
#   locations): `--remap-path-prefix` for rustc, `-ffile-prefix-map` for cc
#   (scripts/build-libcrypto.sh, scripts/build-libssl.sh);
# - timestamps: SOURCE_DATE_EPOCH defaults to the date of the last commit
#   (honoured by packaging tools; nothing in the build embeds the time).
# Same toolchain (rustc, cc, binutils) required for bit-identical output.
# Prints the SHA-256 of the four artefacts.
#
# Usage: scripts/build-release.sh
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 0)}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target/reproducible}"
cargo_home=${CARGO_HOME:-$HOME/.cargo}
rustup_home=${RUSTUP_HOME:-$HOME/.rustup}
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$root=. --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$rustup_home=/rustup"
cargo build -q --release -p cli
scripts/build-libssl.sh
scripts/build-opentls-ffi.sh
out="$CARGO_TARGET_DIR/opentls"
cp "$CARGO_TARGET_DIR/release/opentls" "$out/opentls"
(cd "$out" && sha256sum opentls libcrypto.so.4 libssl.so.4 libopentls.so.0)
