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

Poly1305 and the stitched AES-GCM loop: see "AEAD kernels" below.

Not accelerated on aarch64 (portable code): multi-buffer
SHA-256 / SHA-512, NTTs (ML-KEM,
ML-DSA), Argon2, P-256 / P-384 / X25519 / Ed25519 field arithmetic, RSA. SVE /
SVE2 are not used.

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

Leads once measured: an 8-block (two interleaved groups) ChaCha20 kernel,
the length from which NEON Poly1305 pays off, NEON NTTs,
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
