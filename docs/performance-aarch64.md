# aarch64 performance — hardware acceleration of `crypto-core`

Report on the aarch64 backends of `crypto-core::arch` (decisions.md §1.38,
`docs/specs/crypto-core.md` §4). Same rules as on x86_64
(`docs/performance-x86_64.md`): every accelerated path has a portable twin
in safe Rust, which stays the reference and the fallback, and bit-for-bit
equality tests; selection once per process at run time
(`std::arch::is_aarch64_feature_detected!`), no `-C target-cpu`.

**Measurements: pending.** No ARM hardware was available. The code was
validated by cross-compilation and QEMU user-mode emulation only; timings
under QEMU measure the emulator (each AES or PMULL instruction becomes a
helper call on the host), not the kernels, and are not reported. The tables
below are to be filled on real hardware.

## Backends

| Primitive | Feature (detection) | Kernel | Fallback |
|---|---|---|---|
| AES-128/192/256 block, CTR32 (GCM), CBC, CBC-MAC (CMAC, AES-SIV), AES-KW/KWP, key schedule | `aes` + `pmull` (FEAT_AES, FEAT_PMULL) | `arch::aarch64::aes_ce`: `AESE`/`AESMC`, `AESD`/`AESIMC`, 8 interleaved blocks; counters incremented in registers; same round-key layout as AES-NI (FIPS 197 bytes, equivalent inverse cipher for decryption); `SubWord` of the key schedule by `AESE` with a zero key | portable fixsliced AES |
| GHASH (AES-GCM), POLYVAL (AES-GCM-SIV) | `aes` + `pmull` | `arch::aarch64::polyval_pmull`: four `PMULL` per product, 8-block aggregation with `H⁸ … H¹`, Montgomery reduction by two `PMULL` by `0xC2…00` | portable `mac::polyval` |
| ChaCha20 (ChaCha20-Poly1305) | `neon` (baseline) | `arch::aarch64::chacha20_neon`: 4 blocks per iteration, word-sliced, `REV32` / `TBL` / `SHL`+`SRI` rotations, `TRN1`/`TRN2` transposition | portable scalar |
| SHA-256 (and HMAC, HKDF, PBKDF2, SLH-DSA-SHA2) | `sha2` (FEAT_SHA256) | `arch::aarch64::sha256_ce`: `SHA256H`/`H2`/`SU0`/`SU1` | portable `digest::sha2::sha256` |
| SHA-384 / SHA-512 | `sha3` (FEAT_SHA512 + FEAT_SHA3) | `arch::aarch64::sha512_ce`: `SHA512H`/`H2`/`SU0`/`SU1` | portable `digest::sha2::sha512` |
| Keccak-f\[1600\] (SHA-3, SHAKE, ML-KEM, ML-DSA, SLH-DSA-SHAKE) | `sha3` | `arch::aarch64::keccak_sha3`: `EOR3`/`RAX1`/`XAR`/`BCAX`, one state in lane 0 | portable scalar |
| Keccak-f\[1600\] ×8 (multi-buffer: SLH-DSA-SHAKE) | `sha3`, else `neon` | four passes of two states (one per 64-bit lane), SHA-3 instructions or plain NEON (`EOR`, `SHL`+`SRI`, `BIC`) | eight scalar permutations |

Not accelerated on aarch64 (portable code): Poly1305 (the scalar 64-bit
code already compiles to `MUL` / `UMULH`), the stitched AES-GCM loop (CTR32
and GHASH run as two passes), multi-buffer SHA-256 / SHA-512, NTTs (ML-KEM,
ML-DSA), Argon2, P-256 / P-384 / X25519 / Ed25519 field arithmetic, RSA. SVE /
SVE2 are not used.

## ML-KEM and ML-DSA polynomial arithmetic (NEON)

| Operation | Feature (detection) | Kernel | Fallback |
|---|---|---|---|
| ML-KEM NTT, inverse NTT, inner product `Σ f∘g` (at most 4 terms) | `neon` (baseline) | `arch::aarch64::mlkem_ntt`: 8 lanes of 16 bits | portable `pqc::mlkem` |
| ML-DSA NTT, inverse NTT, products `Σ a∘b mod q` (at most 8 terms) | `neon` (baseline) | `arch::aarch64::mldsa_ntt`: 4 lanes of 32 bits | portable `pqc::mldsa` |

- **Products by the roots**: Barrett multiplication by a constant (Becker et
  al., "Neon NTT", TCHES 2022(1)): `MUL`, `SQRDMULH`, `MLS`. Exception: the
  ML-KEM inverse NTT, whose portable output is only reduced to `|x| < q`,
  keeps the portable Montgomery product and Barrett reductions so that the
  output is the same integer (`MUL`, two `SQDMULH`, `SHSUB`).
- **Merged levels**: ML-KEM 3 + 4, ML-DSA 4 + 4; each coefficient is loaded
  and stored twice.
- **Reductions**: none inside either forward NTT nor inside the ML-DSA inverse
  NTT (`|x| ≤ 2ᵏ·q` after `k` levels, `256·q < 2³¹`), whose factor `256⁻¹` is
  folded into the last level; one reduction per coefficient for sums of
  products.
- The bounds of every level, the sources and the rejected alternatives are at
  the top of each module; the tests `bounds` recompute them with integers.
- Constant time by construction: the only branches of the generated code are
  the direction of the transform, term counts and loop counters.

**Tests** (`scripts/test-aarch64.sh`, `QEMU_CPU=max` and `cortex-a53`), kernels
against the portable code, exact equality:
`pqc::mlkem::tests::{ntt_hw_matches_portable, ntt_hw_extremes,
inner_hw_matches_portable}`, `pqc::mldsa::tests::{ntt_hw_matches_portable,
ntt_hw_extremes, products_hw_match_portable}` (random inputs; constant and
alternating extremes of the input domain; every single non-zero coefficient;
round trips); `arch::aarch64::mlkem_ntt::tests::products_on_whole_domain` (the
65 536 values of a coefficient), `arch::aarch64::mldsa_ntt::tests::{
barrett_product_bound, reduce64_is_canonical}`; then, through the
dispatcher, the Wycheproof vectors in the repository (ML-KEM-768 decapsulation,
ML-DSA-44 verification, ML-DSA-65 signing) and the comparisons with the
`openssl` tool and the Go standard library (`tests/pqc_mlkem.rs`,
`tests/pqc_mldsa.rs`, `tests/go_oracles.rs`).

**Static estimates, not measurements**: cycles per transform predicted by
`llvm-mca` 23.1.8 from the compiled loops (sum over the loops of cycles per
iteration × iterations; every load hits L1, post-indexed addresses split from
their stores, function entry and exit ignored). They rank code variants and
say nothing certain about real cores; no comparison with the portable code or
OpenSSL is made.

| Transform | Cortex-A53 | Neoverse N1 | Neoverse V2 |
|---|---|---|---|
| ML-KEM NTT | ≈ 1600 | ≈ 820 | ≈ 270 |
| ML-KEM inverse NTT | ≈ 1940 | ≈ 1330 | ≈ 390 |
| ML-DSA NTT | ≈ 4000 | ≈ 1710 | ≈ 700 |
| ML-DSA inverse NTT | ≈ 3900 | ≈ 1670 | ≈ 590 |

## Security

- No secret-dependent branch or memory index in any kernel: the AES, PMULL
  and SHA instructions work on registers without tables; the `TBL` of
  ChaCha20 uses constant indices; rotation amounts are immediates. Whether
  each instruction has data-independent latency is a property of the core
  (Armv8.4 `FEAT_DIT` makes it architectural for the instructions it lists
  when `PSTATE.DIT` is set); OpenTLS does not set `PSTATE.DIT`, as OpenSSL
  does not by default.
- The constant-time audit (`scripts/ct-audit.sh`, dudect) has **not** been run
  on aarch64: under QEMU, timing reflects the emulator's helpers, not the
  hardware. To run on real hardware.
- Miri cannot execute intrinsics: the portable twins stay covered by Miri
  (`scripts/check.sh`), the kernels by the bit-for-bit tests below.

## Validation (what was run)

On the x86_64 development machine (2026-12-26, rustc 1.96.1):

- `cargo clippy --target aarch64-unknown-linux-gnu -p crypto-core --all-targets -- -D warnings`: clean;
- `scripts/test-aarch64.sh` (static `aarch64-unknown-linux-musl` test
  binaries linked by the toolchain's `rust-lld`, run by `qemu-aarch64-static`
  11.1): the whole `crypto-core` test suite (unit tests, integration tests,
  KATs, ACVP and Wycheproof vectors) with `QEMU_CPU=max` (every kernel) and
  `QEMU_CPU=cortex-a53` (no SHA-512 / SHA-3: fallback dispatch). Kernel
  tests (compiled on aarch64 only):
  - `cipher::aes::batch_tests::hardware_matches_portable_bit_for_bit`,
    `hardware_key_schedule_matches_portable`,
    `cmac_and_keywrap_hardware_match_portable` (AES-128/192/256, batches,
    CTR32 near the 2³² wrap, CBC, CMAC, KW/KWP and their inverse variants);
  - `mac::polyval::tests::hardware_matches_portable_bit_for_bit` (POLYVAL and
    GHASH, split updates);
  - `cipher::chacha20::tests::simd_matches_portable_bit_for_bit` (counter
    near 2³², split calls);
  - `arch::tests::sha2_ce_matches_portable_bit_for_bit` (plus the FIPS 180-4
    "abc" vectors), `keccak_aarch64_matches_portable` (single and ×8, SHA-3
    and plain NEON, zero-state vector),
    `aes_polyval_ce_official_vectors` (FIPS 197 appendix C, RFC 8452
    appendix A).

## Results

To be measured on aarch64 hardware (for example a Neoverse N1 / V1 server
or an Apple M-series machine running Linux) with
`python3 -I scripts/bench_vs_openssl.py`, OpenTLS / OpenSSL ratios as in
`docs/performance-x86_64.md`.

| Primitive | OpenTLS | OpenSSL | Ratio |
|---|---|---|---|
| AES-128-GCM seal (16 KiB) | pending | pending | pending |
| AES-256-GCM seal (16 KiB) | pending | pending | pending |
| ChaCha20-Poly1305 seal (16 KiB) | pending | pending | pending |
| SHA-256 (16 KiB) | pending | pending | pending |
| SHA-512 (16 KiB) | pending | pending | pending |
| SHA3-256 (16 KiB) | pending | pending | pending |

Leads once measured: an 8-block (two interleaved groups) ChaCha20 kernel, a
stitched AES-GCM loop, NEON Poly1305 (2²⁶ limbs, as in OpenSSL), NEON NTTs,
and whether the plain NEON Keccak ×2 beats scalar permutations on cores
without SHA-3 (it is selected for the ×8 path without measurement).
