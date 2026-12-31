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
| SHA-256 ×16 (batch hashing, SLH-DSA-SHA2) | `sha2`, else `neon` | eight passes of two interleaved messages (`sha256_ce::compress_x2`); without the SHA-2 instructions, four passes of four NEON lanes (`arch::aarch64::sha256_mb`) | sixteen portable compressions |
| SHA-512 ×8 (batch hashing, SLH-DSA-SHA2 `H` for `n > 16`) | `sha3` | four passes of two interleaved messages (`sha512_ce::compress_x2`) | eight portable compressions |
| Montgomery product and squaring, `L ≥ 8` words, multiple of 4 (RSA 2048 to 8192 bits and CRT halves) | none (base A64) | `arch::aarch64::mont_a64`: radix 2²⁵⁶ digits, `MUL` / `UMULH` / `ADCS` | portable `bigint` (other lengths) |
| SHA-384 / SHA-512 | `sha3` (FEAT_SHA512 + FEAT_SHA3) | `arch::aarch64::sha512_ce`: `SHA512H`/`H2`/`SU0`/`SU1` | portable `digest::sha2::sha512` |
| Keccak-f\[1600\] (SHA-3, SHAKE, ML-KEM, ML-DSA, SLH-DSA-SHAKE) | `sha3` | `arch::aarch64::keccak_sha3`: `EOR3`/`RAX1`/`XAR`/`BCAX`, one state in lane 0 | portable scalar |
| Keccak-f\[1600\] ×8 (multi-buffer: SLH-DSA-SHAKE) | `sha3`, else `neon` | four passes of two states (one per 64-bit lane), SHA-3 instructions or plain NEON (`EOR`, `SHL`+`SRI`, `BIC`) | eight scalar permutations |

Not accelerated on aarch64 (portable code), on static estimates: Argon2 and
multi-buffer SHA-512 without `SHA512H` (section "RSA, multi-buffer SHA-2,
Argon2"). Poly1305 and stitched AES-GCM: section "AEAD kernels";
ML-KEM / ML-DSA: next section; curve fields: section "Field arithmetic";
SVE / SVE2: section "SVE2".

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
- Secrets left on the stack: section "Stack residue".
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

## Field arithmetic (P-256, P-384, Curve25519) and SVE2

### Field arithmetic: what the compiler produces, and the decision per field

Method (2026-12-30): the portable kernels of `ec::field` and
`curve25519::field`, copied verbatim into a file of non-inlined functions, compiled by
rustc 1.96.1 (`aarch64-unknown-linux-gnu`, `-C opt-level=3`); instructions
counted in the assembly (P-384 loops counted over their 6 iterations), then
`llvm-mca` 23.1.8 on 200 iterations. **The cycle figures are static estimates
of a scheduling model, not measurements**, and say nothing about cache or
branch effects; they only support the choice of kernel.

Findings: LLVM does use `MUL` / `UMULH`, but loses the carry chain between
the rows of the `u128` code: carries are rebuilt with `CINC` / `CSET` (31 in
the P-256 product), the flags are saved and restored through `MRS` / `MSR
NZCV`, the 257-bit conditional subtraction becomes a series of `ASR` + `CINC`,
the selection mask goes through memory (`black_box`). The P-256 and P-384
reductions keep 4 `UMULH` (per operation for P-256, per word for P-384) that
shifts replace. In the 5 × 51-bit field the `×19` factors are widened to 128
bits (extra `UMULH` + `MADD`) and the product does not fit in the registers
(52 loads and stores).

| Operation | Instructions, compiler → `asm!` | Multiplications | Estimated cycles per operation, Cortex-A53 | Neoverse N1 | Neoverse V2 |
|---|---|---|---|---|---|
| P-256 product | 175 → 121 | 36 → 32 | 213 → 197 | 137 → 116 | 36 → 28 |
| P-256 square | 161 → 96 | 24 → 20 | 201 → 157 | 96 → 80 | 34 → 29 |
| P-256 addition / subtraction | 56 / 33 → 22 / 17 | – | 77 / 55 → 40 / 35 | 22 / 15 → 15 / 10 | 14 / 7 → 12 / 10 |
| P-256 halving | 19 → 16 | – | 29 → 24 | 11 → 10 | 5 → 4 |
| 4-word product, any modulus (orders of P-256, Ed25519) | 240 → 158 | 68 → 64 | 297 → 246 | 246 → 237 | 57 → 56 |
| P-384 product | 518 → 268 | 96 → 72 | 654 → 454 | 396 → 284 | 90 → 62 |
| P-384 square (portable: the product) | 518 → 212 | 96 → 42 | 654 → 363 | 396 → 176 | 90 → 45 |
| 6-word product, any modulus (order of P-384) | 570 → 336 | 150 → 144 | 729 → 539 | 548 → 506 | 108 → 78 |
| P-384 addition / subtraction | 83 / 61 → 36 / 30 | – | 122 / 97 → 71 / 55 | 34 / 28 → 24 / 18 | 25 / 13 → 9 / 7 |
| `2²⁵⁵ − 19` product, 5 × 51 → 4 × 64 bits | 195 → 98 | 71 → 41 | 215 → 155 | 248 → 155 | 44 → 35 |
| `2²⁵⁵ − 19` square | 136 → 73 | 53 → 29 | 150 → 117 | 183 → 101 | 34 → 20 |
| X25519 ladder step (without the swaps) | 1661 → 866 | 522 → 330 | 2023 → 1409 | 1848 → 1190 | 337 → 214 |

(Counts include the loads and stores of the function wrapper.)

Decision:

- **P-256: assembly** (`arch::aarch64::p256_a64`): product, square, addition,
  subtraction, halving; multiplication-free reduction (Gueron and Krasnov,
  as OpenSSL's `ecp_nistz256-armv8`). The one estimate that goes the wrong
  way is the subtraction on V2 (7 → 10 cycles in throughput; its latency
  drops, 28 → 17). The product for any 4-word modulus gains little on
  N1 / V2 (its cost is the 64 multiplications): kept because the instruction
  count drops by a third and the Cortex-A53 estimate by 17 %.
- **P-384: assembly** (`arch::aarch64::p384_a64`): dedicated product and
  square modulo `p` (multiplication-free reduction), product for any 6-word
  modulus (order `n`), addition and subtraction. Halving is left to the
  compiler (39 instructions, one per doubling).
- **Curve25519: assembly, and 4 × 64 bits instead of 5 × 51**
  (`arch::aarch64::fe25519_a64`), for the X25519 ladder and the Ed25519
  formulas, with the same representation and code path as the MULX/ADX
  backend. A portable product with 64-bit `×19` factors would only go from
  195 to 181 instructions (57 multiplications, N1 estimate 202 cycles).
- Base instructions only: no run-time detection. The point formulas, the
  inversion (`ec::modinv`, portable on aarch64) and the constant-time table
  lookups are unchanged.
- Not retained: Karatsuba and scalar / NEON interleaved products
  (s2n-bignum's kernels for cores with a slow `UMULH`, such as Neoverse N1):
  choosing between them and the plain product needs measurements.

Constant time: no branch and no address depends on a value; selections by
`CSEL` / `CSETM`; the multiplications are the same `MUL` / `UMULH` as in the
portable code (both in the `FEAT_DIT` list). Not audited on hardware.

Validation, under QEMU only: `arch::aarch64::ec_a64::tests` (every pair of
edge values: 0, 1, 2, `p − 2` … `p + 1`, all patterns of limbs all ones or
zero, then 40,000 random values, against `ec::field::mont_mul`; also
moduli next to 2²⁵⁶ and 2³⁸⁴), `arch::aarch64::fe25519_a64::tests` (whole
unreduced range against a `u128` reference), `ec::field::tests`,
`ec::field::proofs` and `curve25519::tests` (also run on aarch64), then the
ECDH, ECDSA, X25519 and Ed25519 vectors, Wycheproof included.

### SVE2: evaluated, not retained (2026-12-30)

Compiler support, by compile tests with the pinned rustc 1.96.1 (stable):

| Item | Result |
|---|---|
| Intrinsics (`svld1_u32`, `svptrue_b32`, `svcntw`) and types (`svuint32_t`, `svbool_t`) in `core::arch::aarch64` | absent (E0425, E0432); no feature gate of that name either (`stdarch_aarch64_sve`: E0635) |
| `#[target_feature(enable = "sve2")]`, `"sve2-aes"`, `"sve2-sha3"` and their run-time detection | accepted |
| `asm!` with SVE2 instructions (`RDVL`, `LD1W`, `XAR`), clobbers `v0`…, `p0` | accepted; `z` / `p` registers cannot be operands, so a kernel must be one `asm!` block from load to store |
| Emulation at several vector lengths | works: `qemu-aarch64-static -cpu max,sve-default-vector-length=N` gives `RDVL` = 128, 256, 512, 1024, 2048 bits for N = 16 … 256 |

An SVE2 kernel is thus possible (assembly only) and testable. What it would
bring at 128 bits, the vector length of Neoverse N2, V2, N3, V3 and
Cortex-A510 (static `llvm-mca` estimates on these five models):

| Kernel | SVE2 against the NEON kernel at 128 bits |
|---|---|
| Keccak (`EOR3`, `RAX1`, `XAR`, `BCAX`) | same four instructions as `FEAT_SHA3`, same estimated throughput on the five cores: no gain |
| AES (`AESE` / `AESMC`) | same width, same estimate: no gain. `PMULL`: same 128-bit operation, not estimated |
| ChaCha20 | 32-bit `XAR` replaces `EOR` + rotation: 112 → 64 instructions per double round of 4 blocks, estimate 56 → 32 cycles on N2 / V2 / N3 / V3, 275 → 131 on Cortex-A510. The NEON figure is bound by dependencies; on N2 and V2 `XAR` runs once per cycle, so 32 cycles is also the SVE2 floor however many blocks are interleaved |
| Field arithmetic | scalar `MUL` / `UMULH`: not concerned |

Conclusion: not implemented. A wider vector would be the real reason for SVE2, and
none of the cores above has one; at 128 bits only ChaCha20 could gain, on
cores that all have the AES instructions as an option and where AES-GCM is
then the faster suite. A whole-loop `asm!` kernel, with a second one to test
per vector length, is not justified by an estimate alone. The item is closed;
reopen it if (a) measurements on an SVE2 machine show ChaCha20-Poly1305
matters there, starting with the `XAR` rotation, or (b) a target with SVE2
vectors of 256 bits or more is to be supported (multi-buffer Keccak and
ChaCha20 first).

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

Leads once measured: an 8-block (two interleaved groups) ChaCha20 kernel,
the length from which NEON Poly1305 pays off,
and whether the plain NEON Keccak ×2 beats scalar permutations on cores
without SHA-3 (it is selected for the ×8 path without measurement).

## AEAD kernels: NEON Poly1305 and stitched AES-GCM

| Primitive | Feature (detection) | Kernel | Fallback |
|---|---|---|---|
| Poly1305 (ChaCha20-Poly1305) | `neon` (baseline) | `arch::aarch64::poly1305_neon`: 26-bit limbs, two lanes, 8 blocks per reduction with `r⁸, r⁶, r⁴, r²`; the last group uses `(r⁸, r⁷) … (r², r)` so that the lanes are simply summed; from 32 blocks (512 bytes) on, as for IFMA | portable 44/44/42 limbs (short messages, tails) |
| AES-128/192/256-GCM **sealing** | `aes` + `pmull` | `arch::aarch64::gcm_stitched` (`asm!`): CTR32 of 8 blocks interleaved with the GHASH of the 8 previous ciphertext blocks, Karatsuba, one reduction per 128 bytes; from 256 bytes on | `aes_ce` CTR32 then `polyval_pmull` (short messages, tails), portable without the extensions |

**Opening is not stitched**: as on x86_64, `aead::gcm` computes GHASH and
compares the tag in constant time first, and only then decrypts in a second
pass; nothing is written when the tag is wrong. The streaming sealer
(`GcmSealer`) also keeps two passes, as on x86_64. The batch API falls back
to one message at a time for Poly1305: there is no multi-message NEON kernel.

**Secrets.** The powers of `r` (26-bit form) and of `H` live in one
structure each, wiped on return. The release assembly (rustc 1.96.1, `-C
lto=off`) was inspected: neither loop nor the Poly1305 kernel function stores
a secret on the stack. A first version of the AES-GCM loop with intrinsics
did (round keys and powers of `H` in spill slots), hence `asm!`.

**Static estimates, not measurements.** `llvm-mca` 23.1.8 on the release
assembly, simulated cycles per 128 bytes of message in the steady state
(`-iterations=200`, all loads hitting L1, setup and tails excluded). The
models are approximate; in particular the Neoverse N1 and Apple M1 models do
not count the fusion of `AESE` / `AESMC`, which inflates both AES columns.

| `-mcpu` | AES-128-GCM, two loops (CTR32 + GHASH) | stitched | Poly1305 scalar | Poly1305 NEON |
|---|---|---|---|---|
| `neoverse-n1` | 157 + 52 = 209 | 190 | 520 | 105 |
| `neoverse-v2` | 51 + 26 = 77 | 69 | 109 | 54 |
| `cortex-a55` | 482 + 171 = 653 | 621 | 704 | 219 |
| `apple-m1` | 160 + 43 = 203 | 179 | 163 | 70 |

These figures only say that the kernels are not expected to be slower than the
code they replace; the published table of OpenSSL's `poly1305-armv8.pl` has
two older cores (X-Gene, ThunderX2) where scalar Poly1305 beats NEON.
Selection and thresholds must be confirmed on hardware.

**Tests** (`scripts/test-aarch64.sh`, QEMU, `max` and `cortex-a53`):

- `mac::poly1305::tests::vector_kernel_every_block_count` (kernel called
  directly for 0 to 41 blocks, extreme `r`, all-ones blocks, accumulators at
  `p − 1`, `p`, `p + 1` and at the limb bounds),
  `vector_final_carry_edge_cases` (sums sweeping across `2¹³⁰ − 5`, expected
  tags computed by hand), `ifma_matches_portable_bit_for_bit` (NEON included);
- `aead::gcm::tests::stitched_matches_fully_portable` (three key sizes,
  every boundary of the 128-byte groups, 16 KiB, unaligned buffers, varied
  AAD), `stitched_matches_two_pass`,
  `stitched_counter_wraps` (32-bit counter wrapping at every block position);
- `long_message_known_answers` and `tampered_messages_write_nothing` in
  `aead::gcm` and `aead::chacha20poly1305`: tags of messages up to 16 KiB
  computed by OpenSSL 4.0.4; every tag bit, ciphertext and AAD tampering
  refused with the buffer unchanged;
- the Wycheproof, ACVP and RFC vectors of `crates/crypto-core/tests/`.

## RSA, multi-buffer SHA-2, Argon2

**Static estimates, not measurements.** One whole call of each function was
traced instruction by instruction under QEMU (release build, `-C lto=off`,
static musl test binary) and the trace given to `llvm-mca` 23.1.8
(8 iterations): simulated cycles per call, all loads hitting L1. The models are
approximate (a call is charged 100 cycles, branches are assumed predicted).

| Call | `cortex-a53` | `cortex-a72` | `neoverse-n1` | `neoverse-v2` | `apple-m1` |
|---|---|---|---|---|---|
| Montgomery product, 16 words: portable | 8824 | 2181 | 3428 | 972 | 1618 |
| ... `mont_a64` | 4614 | 1179 | 3143 | 591 | 1536 |
| ... `mont_a64`, squaring | 4222 | 1151 | 2556 | 619 | 1476 |
| Montgomery product, 32 words: portable | 33730 | 8144 | 13894 | 3459 | 5673 |
| ... `mont_a64` | 17478 | 4300 | 13376 | 2298 | 5091 |
| ... `mont_a64`, squaring | 14280 | 3709 | 10237 | 2037 | 4449 |
| SHA-256, 16 blocks of 16 messages: portable | 22016 | 12743 | 11608 | 6228 | 27953 |
| ... NEON, 4 lanes | 24623 | 8425 | 8550 | 5016 | 5263 |
| ... SHA-2 instructions, one message at a time | 6018 | 2113 | 1938 | 933 | 1376 |
| ... SHA-2 instructions, two messages | 3478 | 1672 | 1260 | 907 | 967 |
| SHA-512, 8 blocks of 8 messages: `SHA512H`, one at a time | 9441 | 2835 | 2181 | 1282 | 1905 |
| ... two messages | 6712 | 2052 | 2040 | 1230 | 1427 |
| Argon2 `G`: portable | 5363 | 2382 | 2818 | 1131 | 2838 |
| ... NEON (discarded) | 9270 | 3118 | 2819 | 1402 | 1877 |

Consequences:

- **RSA**: retained; the estimate is favourable on the five models, by little
  on Neoverse N1 and Apple M1.
- **SHA-512**: the existing single-message kernel shifted arrays at each pair
  of rounds, which the compiler left as register moves (10580 instructions for
  eight blocks, 4124 now that the names rotate at compile time).
- **Two messages with the SHA-2 instructions**: retained. The gain is small on
  wide cores, which already overlap consecutive independent blocks. An idle
  lane costs as much as a busy one, hence the thresholds (13 busy lanes of 16
  for SHA-256, 8 of 8 for SHA-512; 12 of 16 for the NEON kernel).
- **NEON SHA-256**: only selected without the SHA-2 instructions (Cortex-A72
  of the Raspberry Pi 4). On a Cortex-A53 without them (Raspberry Pi 3) the
  model expects a loss of about 12 %: not distinguished, to be measured.
- **Argon2 in NEON**: written, tested, then removed: slower on three models of
  five, equal on one (two vector pipes against three or four integer ones, and
  no 64-bit rotation).
- **SHA-512 in two NEON lanes**: not written; a C prototype gives, per message
  and 16 rounds, 177 cycles against 176 for scalar code on Cortex-A72, 188
  against 185 on Neoverse N1, 408 against 310 on Cortex-A53.

**Tests**: `bigint::tests::mont_hw_matches_portable` (every supported length,
extreme moduli and operands), `arch::tests::sha256_multibuffer_matches_portable`,
`sha512_multibuffer_matches_portable`, `lane_state_kernels_match_portable`,
`pqc::slhdsa::tests::multibuffer_matches_scalar` (the twelve sets), and the
RSA, SHA-2 and SLH-DSA vectors of `crates/crypto-core/tests/`.

## Stack residue

`secret::StackScrub` wipes the stack **below** the function that declares it:
the large local arrays of that function are out of its reach. The tests
`*_on_the_stack` paint the stack, run an operation, then search what is left
for the exact words of the secrets (`sys::stack_probe`, with a control that
sees a planted residue). They run on both architectures and found:

- aarch64: parts of `c·s₁` and `c·s₂` after an ML-DSA signature;
- x86_64: the shared secret after ML-KEM decapsulation and after ECDH;
- aarch64, build with debug assertions: the shared secret after X25519;
- both: the AES round keys, gathered in an array of vectors by the kernels, and
  copied each time an `Aes` context was moved. `aes_ce` and `aes_ni` now load
  them from the context at each round, and the context keeps them on the heap
  (x86_64 figures: `docs/performance-x86_64.md`, "AES round keys").

The others now run inside `secret::scrubbed`, whose guard sits above the
frame of the whole computation. Covered, with nothing found any more: ML-DSA
key generation and signature, ML-KEM decapsulation, ECDH and ECDSA (P-256,
P-384), RSA signature, X25519, X448, Ed25519; AES contexts and
each AES kernel of both architectures (optimised build only: with debug
assertions, the load intrinsics copy round keys through the stack). A test only sees exact
64-bit words of the listed secrets, in the build under test. Not covered: SLH-DSA,
FN-DSA, HQC, Classic McEliece and Ed448.
