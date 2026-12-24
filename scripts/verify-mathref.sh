#!/usr/bin/env bash
# Independent mathematical reference (tools/mathref/, docs/specs/mathref.md):
# pure Python 3 (standard library only, written from the standards, not
# from the Rust code) that
#   1. validates itself against the published vectors of the repository
#      (NIST ACVP samples, Wycheproof, RFC 7748 / 8032);
#   2. checks the mathematical parameters (primality, curve equations,
#      orders and cofactors, roots of unity, field polynomials) and compares
#      the OpenTLS constant tables with their recomputed definition;
#   3. cross-checks OpenTLS outputs (examples/mathref_oracle, public
#      crypto-core API) against the reference on pseudo-random inputs;
#   4. recomputes the OpenTLS envelope vectors (crates/opentls/src/seal.rs
#      tests) from docs/specs/envelope.md with the reference Argon2id,
#      HMAC-SHA-256 and AES-256-GCM-SIV.
# This is an independent cross-check, not a formal proof. The Rust side is
# compiled optimised (`release-test` profile, shared with scripts/check.sh).
#
# Usage: scripts/verify-mathref.sh [run.py options], e.g. --n-fast 50
#        --n-pqc 6 --quick (faster), --seed X, --only ML-DSA, -v,
#        --slow (adds the 64 / 128 MiB envelope profile vectors, ~4 min).
# Non-zero exit code on failure.
set -euo pipefail
cd "$(dirname "$0")/.."

export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
cargo build -q --profile release-test -p crypto-core --example mathref_oracle
dump=$(mktemp)
trap 'rm -f "$dump"' EXIT
# Internal constant tables (ignored test, not part of the public API).
cargo test -q --profile release-test -p crypto-core --lib mathref_dump -- --ignored --nocapture > "$dump"
grep -q '^MATHREF ' "$dump" || { echo "mathref: empty table dump" >&2; exit 1; }

exec python3 -I tools/mathref/run.py \
    --oracle "${CARGO_TARGET_DIR:-target}/release-test/examples/mathref_oracle" --dump "$dump" "$@"
