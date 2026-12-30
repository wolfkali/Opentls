#!/usr/bin/env bash
# Constant-time audit of crypto-core (dudect, Welch's t-test, threshold
# |t| = 4.5), in release, on a machine as quiet as possible.
#   1. harness controls: positive (early exit detected) and A/A;
#   2. internal probes (`ct_probes` modules): steps on ML-KEM and ML-DSA
#      secrets, FN-DSA sampler / FFT arithmetic / ffSampling / signing,
#      HQC sparse product / sampling / decoding / decapsulation,
#      Classic McEliece decapsulation (valid / rejected) / encoding /
#      control bits / key generation, RSA-OAEP decoding on chosen encoded messages (failure
#      causes, plaintext length), P-256 inversion (`ec::modinv`) and scalar
#      multiplications on every path (`ec::point`), retried
#      up to twice before failing;
#   3. public API (`examples/ct_audit.rs`), section by section (including
#      `bignum` and `ec-lowlevel`, the arithmetic behind the BN_* and
#      EC_POINT_* C entry points); an optional
#      filter restricts the sections (e.g. scripts/ct-audit.sh aead).
# A lone "PROBABLE LEAK" line must be re-run before
# concluding; Argon2id is data-dependent by design (RFC 9106 §3.4).
set -uo pipefail
cd "$(dirname "$0")/.."
filter=${1:-}
status=0
if [[ -z $filter ]]; then
    cargo test -q --release -p crypto-core --lib -- --ignored --nocapture \
        --test-threads=1 harness_ ct_probes 2>&1 | grep -E "\|t\||panicked|leak|^test result" \
        || status=1
    [[ ${PIPESTATUS[0]} -eq 0 ]] || status=1
fi
out=$(cargo run -q --release -p crypto-core --example ct_audit -- "$filter" 2>&1) || status=1
grep "|t|" <<<"$out"
exit "$status"
