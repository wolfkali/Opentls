//! aarch64 accelerated implementations (decisions.md §1.38): Armv8
//! Cryptography Extensions (AES, PMULL, SHA-256), Armv8.2 SHA-512 and SHA-3
//! extensions, NEON (baseline on aarch64), and the arithmetic of the curve
//! fields and of RSA in base A64 instructions (`ec_a64`, `fe25519_a64`,
//! `mont_a64`: no detection).
//!
//! Each feature is detected at run time (`is_aarch64_feature_detected!`),
//! once, by the dispatcher in `arch`; a kernel is only reached after its
//! feature was detected, which is what the `// SAFETY:` comments of the call
//! sites rely on. Little-endian only (`aarch64-unknown-linux-gnu`): the
//! module is not compiled on `aarch64_be`.
//!
//! Validation: every kernel is compared bit for bit with its portable twin by
//! the tests listed in each module (compiled on aarch64 only, run under
//! `qemu-aarch64` by `scripts/test-aarch64.sh` or on real hardware).

use core::arch::aarch64::{
    uint8x16_t, uint32x4_t, uint64x2_t, vld1q_u8, vld1q_u32, vld1q_u64, vst1q_u8, vst1q_u32,
    vst1q_u64,
};

#[allow(unsafe_code)]
pub(crate) mod aes_ce;
#[allow(unsafe_code)]
pub(crate) mod chacha20_neon;
pub(crate) mod ec_a64;
#[allow(unsafe_code)]
pub(crate) mod fe25519_a64;
#[allow(unsafe_code)]
pub(crate) mod gcm_stitched;
#[allow(unsafe_code)]
pub(crate) mod keccak_sha3;
#[allow(unsafe_code)]
pub(crate) mod mldsa_ntt;
#[allow(unsafe_code)]
pub(crate) mod mlkem_ntt;
#[allow(unsafe_code)]
pub(crate) mod mont_a64;
#[allow(unsafe_code)]
pub(crate) mod p256_a64;
#[allow(unsafe_code)]
pub(crate) mod p384_a64;
pub(crate) mod poly1305_neon;
#[allow(unsafe_code)]
pub(crate) mod polyval_pmull;
#[allow(unsafe_code)]
pub(crate) mod sha256_ce;
pub(crate) mod sha256_mb;
#[allow(unsafe_code)]
pub(crate) mod sha512_ce;

/// Loads 16 bytes (memory order).
#[inline]
#[allow(unsafe_code)]
#[target_feature(enable = "neon")]
pub(crate) fn load(b: &[u8; 16]) -> uint8x16_t {
    // SAFETY: (a) `b` is a reference, hence non-null; `LD1` of bytes needs
    // no alignment beyond 1; (b) it covers exactly the 16 bytes read; (c)
    // shared borrow for the duration of the call.
    unsafe { vld1q_u8(b.as_ptr()) }
}

/// Stores 16 bytes (memory order).
#[inline]
#[allow(unsafe_code)]
#[target_feature(enable = "neon")]
pub(crate) fn store(b: &mut [u8; 16], v: uint8x16_t) {
    // SAFETY: (a) `b` is a reference, non-null, byte alignment; (b) it covers
    // exactly the 16 bytes written; (c) exclusive borrow (`&mut`).
    unsafe { vst1q_u8(b.as_mut_ptr(), v) }
}

/// Loads four 32-bit words.
#[inline]
#[allow(unsafe_code)]
#[target_feature(enable = "neon")]
pub(crate) fn load_u32(w: &[u32; 4]) -> uint32x4_t {
    // SAFETY: (a) reference to `[u32; 4]`: non-null, 4-byte aligned as `LD1`
    // of 32-bit elements requires at most; (b) 16 readable bytes; (c) shared
    // borrow for the call.
    unsafe { vld1q_u32(w.as_ptr()) }
}

/// Stores four 32-bit words.
#[inline]
#[allow(unsafe_code)]
#[target_feature(enable = "neon")]
pub(crate) fn store_u32(w: &mut [u32; 4], v: uint32x4_t) {
    // SAFETY: (a) reference, non-null, 4-byte aligned; (b) 16 writable
    // bytes; (c) exclusive borrow.
    unsafe { vst1q_u32(w.as_mut_ptr(), v) }
}

/// Loads two 64-bit words.
#[inline]
#[allow(unsafe_code)]
#[target_feature(enable = "neon")]
pub(crate) fn load_u64(w: &[u64; 2]) -> uint64x2_t {
    // SAFETY: (a) reference to `[u64; 2]`: non-null, 8-byte aligned; (b) 16
    // readable bytes; (c) shared borrow for the call.
    unsafe { vld1q_u64(w.as_ptr()) }
}

/// Stores two 64-bit words.
#[inline]
#[allow(unsafe_code)]
#[target_feature(enable = "neon")]
pub(crate) fn store_u64(w: &mut [u64; 2], v: uint64x2_t) {
    // SAFETY: (a) reference, non-null, 8-byte aligned; (b) 16 writable
    // bytes; (c) exclusive borrow.
    unsafe { vst1q_u64(w.as_mut_ptr(), v) }
}

/// Does the CPU support Advanced SIMD (NEON)? Always true on
/// `aarch64-unknown-linux-gnu` (baseline feature), detected all the same.
pub(crate) fn has_neon() -> bool {
    std::arch::is_aarch64_feature_detected!("neon")
}

/// Does the CPU support the AES instructions and `PMULL` (`FEAT_AES`,
/// `FEAT_PMULL`)? Both are required by the Rust `aes` target feature.
pub(crate) fn has_aes() -> bool {
    std::arch::is_aarch64_feature_detected!("aes")
        && std::arch::is_aarch64_feature_detected!("pmull")
}

/// Does the CPU support the SHA-256 instructions (`FEAT_SHA256`)?
pub(crate) fn has_sha2() -> bool {
    std::arch::is_aarch64_feature_detected!("sha2")
}

/// Does the CPU support the SHA-512 and SHA-3 instructions (`FEAT_SHA512`
/// and `FEAT_SHA3`, both behind the Rust `sha3` target feature)?
pub(crate) fn has_sha3() -> bool {
    has_sha2() && std::arch::is_aarch64_feature_detected!("sha3")
}

/// SHA-256 compression with the SHA-2 instructions (installed by
/// `arch::sha256_compress` only if [`has_sha2`]).
#[allow(unsafe_code)]
pub(crate) fn sha256_compress_ce(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    // SAFETY: `arch::sha256_compress` only selects this function pointer after
    // `has_sha2() == true` (FEAT_SHA256 on the current CPU).
    unsafe { sha256_ce::compress(state, blocks) }
}

/// SHA-512 compression with the SHA-512 instructions (installed by
/// `arch::sha512_compress` only if [`has_sha3`]).
#[allow(unsafe_code)]
pub(crate) fn sha512_compress_ce(state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    // SAFETY: `arch::sha512_compress` only selects this function pointer after
    // `has_sha3() == true` (FEAT_SHA512 and FEAT_SHA3 on the current CPU).
    unsafe { sha512_ce::compress(state, blocks) }
}

/// Keccak-f\[1600\] with the SHA-3 instructions (installed by
/// `arch::keccak_f1600` only if [`has_sha3`]).
#[allow(unsafe_code)]
pub(crate) fn keccak_f1600_sha3(a: &mut [u64; 25]) {
    // SAFETY: NEON is a baseline feature of every aarch64 Linux target (and
    // `has_sha3` implies it); the SHA-3 kernel itself is only entered after
    // its own detection inside `keccak_sha3::f1600`.
    unsafe { keccak_sha3::f1600(a, true) }
}
