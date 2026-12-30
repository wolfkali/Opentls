//! x86-64 accelerated implementations.
//!
//! Validation: see `arch` (bit-for-bit equality with the portable twins).

#[allow(unsafe_code)]
pub(crate) mod aes_ni;
#[allow(unsafe_code)]
pub(crate) mod chacha20_simd;
#[allow(unsafe_code)]
pub(crate) mod ct_select;
/// Packed Bernstein–Yang divsteps (`CMOV`) for the P-256 inversions.
#[allow(unsafe_code)]
pub(crate) mod divsteps;
#[allow(unsafe_code)]
pub(crate) mod fe25519_adx;
#[allow(unsafe_code)]
pub(crate) mod gcm_stitched;
#[allow(unsafe_code)]
pub(crate) mod keccak_avx512;
#[allow(unsafe_code)]
pub(crate) mod keccak_x8;
#[allow(unsafe_code)]
pub(crate) mod mldsa_ntt;
#[allow(unsafe_code)]
pub(crate) mod mlkem_ntt;
#[allow(unsafe_code)]
pub(crate) mod modexp_ifma;

/// Argon2 G compression in AVX2.
#[allow(unsafe_code)]
pub(crate) mod argon2_avx2;
/// Ed25519 Edwards formulas in 4-lane AVX-512 IFMA.
#[allow(unsafe_code)]
pub(crate) mod ed25519_ifma;
/// Four Keccak permutations in AVX2 (without AVX-512).
#[allow(unsafe_code)]
pub(crate) mod keccak_x4_avx2;
/// ML-DSA NTT and products in AVX2 (without AVX-512).
#[allow(unsafe_code)]
pub(crate) mod mldsa_ntt_avx2;
#[allow(unsafe_code)]
pub(crate) mod mont6_adx;
#[allow(unsafe_code)]
pub(crate) mod p256_adx;
#[allow(unsafe_code)]
pub(crate) mod p256_ifma;
#[allow(unsafe_code)]
pub(crate) mod poly1305_ifma;
#[allow(unsafe_code)]
pub(crate) mod polyval_clmul;
/// Multi-buffer SHA-256 (16 lanes AVX-512F, 8 lanes AVX2).
#[allow(unsafe_code)]
pub(crate) mod sha256_mb;
pub(crate) mod sha256_shani;
#[allow(unsafe_code)]
pub(crate) mod sha512_avx2;
#[allow(unsafe_code)]
pub(crate) mod sha512_avx512;
/// Multi-buffer SHA-512 (8 lanes AVX-512F/BW).
#[allow(unsafe_code)]
pub(crate) mod sha512_mb;
#[allow(unsafe_code)]
pub(crate) mod x25519_ifma;

/// SHA-NI entry point, installed by the dispatcher only if the CPU reports
/// SHA, SSE2, SSSE3 and SSE4.1 (see [`has_sha_ni`]).
#[allow(unsafe_code)]
pub(crate) fn sha256_compress_shani(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    // SAFETY: `arch::sha256_compress` only selects this function pointer after
    // `has_sha_ni() == true`, so the current CPU executes the required SHA,
    // SSE2, SSSE3 and SSE4.1 instructions.
    unsafe { sha256_shani::compress(state, blocks) }
}

/// Can the current CPU use [`sha256_compress_shani`]?
pub(crate) fn has_sha_ni() -> bool {
    std::is_x86_feature_detected!("sha")
        && std::is_x86_feature_detected!("sse2")
        && std::is_x86_feature_detected!("ssse3")
        && std::is_x86_feature_detected!("sse4.1")
}

/// Does the CPU support AES-NI (with SSE2)?
pub(crate) fn has_aes_ni() -> bool {
    std::is_x86_feature_detected!("aes")
        && std::is_x86_feature_detected!("sse2")
        && std::is_x86_feature_detected!("ssse3")
}

/// Does the CPU support 512-bit VAES (in addition to AES-NI)?
pub(crate) fn has_vaes512() -> bool {
    has_aes_ni()
        && std::is_x86_feature_detected!("avx512f")
        && std::is_x86_feature_detected!("avx512bw")
        && std::is_x86_feature_detected!("vaes")
}

/// Does the CPU support PCLMULQDQ (with SSE4.1 and SSSE3)?
pub(crate) fn has_pclmul() -> bool {
    std::is_x86_feature_detected!("pclmulqdq")
        && std::is_x86_feature_detected!("sse2")
        && std::is_x86_feature_detected!("ssse3")
        && std::is_x86_feature_detected!("sse4.1")
}

/// Does the CPU support 512-bit VPCLMULQDQ (in addition to PCLMULQDQ)?
pub(crate) fn has_vpclmul512() -> bool {
    has_pclmul()
        && std::is_x86_feature_detected!("avx2")
        && std::is_x86_feature_detected!("avx512f")
        && std::is_x86_feature_detected!("avx512bw")
        && std::is_x86_feature_detected!("vpclmulqdq")
}

/// Does the CPU support the stitched AES-GCM loop (`gcm_stitched`: 512-bit
/// VAES and VPCLMULQDQ, accumulator in `xmm31`, hence AVX-512VL)?
pub(crate) fn has_gcm_stitched() -> bool {
    has_vaes512() && has_vpclmul512() && std::is_x86_feature_detected!("avx512vl")
}

/// Does the CPU support AVX2?
pub(crate) fn has_avx2() -> bool {
    std::is_x86_feature_detected!("avx2")
}

/// Does the CPU support AVX-512F (with AVX2)?
pub(crate) fn has_avx512f() -> bool {
    has_avx2() && std::is_x86_feature_detected!("avx512f")
}

/// Does the CPU support AVX-512 IFMA (with AVX-512F)?
pub(crate) fn has_avx512ifma() -> bool {
    std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512ifma")
}

/// Does the CPU support the vector SHA-512 message schedule (AVX2, SSSE3) and
/// `RORX` (BMI2)?
pub(crate) fn has_sha512_avx2() -> bool {
    has_avx2() && std::is_x86_feature_detected!("bmi2") && std::is_x86_feature_detected!("ssse3")
}

/// Vectorized SHA-512 compression (selected only if
/// [`has_sha512_avx2`]).
#[allow(unsafe_code)]
pub(crate) fn sha512_compress_avx2(state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    // SAFETY: `arch::sha512_compress` only installs this function after
    // `has_sha512_avx2() == true` (AVX2, AVX, SSSE3, SSE2, BMI2).
    unsafe { sha512_avx2::compress(state, blocks) }
}

/// Does the CPU support AVX-512 SHA-512 compression (AVX-512F/BW, BMI2)?
pub(crate) fn has_sha512_avx512() -> bool {
    has_avx512f()
        && std::is_x86_feature_detected!("avx512bw")
        && std::is_x86_feature_detected!("bmi2")
}

/// AVX-512 SHA-512 compression (selected only if
/// [`has_sha512_avx512`]).
#[allow(unsafe_code)]
pub(crate) fn sha512_compress_avx512(state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    // SAFETY: `arch::sha512_compress` only installs this function after
    // `has_sha512_avx512() == true` (AVX-512F, AVX-512BW, BMI2).
    unsafe { sha512_avx512::compress(state, blocks) }
}

/// Does the CPU support 256-bit VAES (with AES-NI and AVX2)?
pub(crate) fn has_vaes256() -> bool {
    has_aes_ni() && has_avx2() && std::is_x86_feature_detected!("vaes")
}

/// Does the CPU support MULX (BMI2) and ADCX/ADOX (ADX)?
pub(crate) fn has_adx() -> bool {
    std::is_x86_feature_detected!("bmi2") && std::is_x86_feature_detected!("adx")
}

/// Keccak-f\[1600\] compiled with BMI1 (`ANDN`: χ in one instruction) and
/// BMI2 (`RORX`: three-operand rotations); same source as the portable version
/// (`digest::sha3::keccak::f1600_body`), selected only if [`has_bmi12`].
#[allow(unsafe_code)]
pub(crate) fn keccak_f1600_bmi(a: &mut [u64; 25]) {
    #[target_feature(enable = "bmi1,bmi2")]
    fn inner(a: &mut [u64; 25]) {
        crate::digest::sha3::keccak::f1600_body(a);
    }
    // SAFETY: installed by `arch::keccak_f1600` only after
    // `has_bmi12() == true`.
    unsafe { inner(a) }
}

/// Does the CPU support AVX-512F and AVX-512BW?
pub(crate) fn has_avx512bw() -> bool {
    has_avx512f() && std::is_x86_feature_detected!("avx512bw")
}

/// Does the CPU support AVX-512F and AVX-512VL?
pub(crate) fn has_avx512vl() -> bool {
    has_avx512f() && std::is_x86_feature_detected!("avx512vl")
}

/// Keccak-f\[1600\] on one state, one lane per `xmm` register
/// (selected only if [`has_avx512vl`]).
#[allow(unsafe_code)]
pub(crate) fn keccak_f1600_avx512(a: &mut [u64; 25]) {
    // SAFETY: installed by `arch::keccak_f1600` only after
    // `has_avx512vl() == true` (AVX-512F and AVX-512VL).
    unsafe { keccak_avx512::f1600(a) }
}

/// Does the CPU support BMI1 and BMI2?
pub(crate) fn has_bmi12() -> bool {
    std::is_x86_feature_detected!("bmi1") && std::is_x86_feature_detected!("bmi2")
}
