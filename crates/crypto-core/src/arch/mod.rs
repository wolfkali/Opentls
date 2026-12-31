//! CPU-dependent implementation selection.
//!
//! Detection runs **once** per primitive and is then frozen in a `OnceLock`
//! (read-only afterwards, no lock on the hot path). The resulting function
//! pointer is stored in each hash context: the algorithm is data, not an
//! object hierarchy.
//!
//! Every accelerated variant must produce output bit-identical to its portable
//! twin (kept with the algorithm: `digest::sha2`, `digest::sha3::keccak`,
//! `cipher::aes::portable`…); this module's tests check it.
//!
//! Validation: test `sha_ni_matches_portable_bit_for_bit` (portable twin,
//! §1.4); constant time: `examples/ct_audit` (`hw-` section).

use std::sync::OnceLock;

use crate::digest::sha2::{sha256, sha512};
use crate::digest::sha3::keccak;

#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
mod aarch64;

/// SHA-256 compression of a batch of 64-byte blocks.
pub(crate) type Sha256Compress = fn(&mut [u32; 8], &[[u8; 64]]);
/// SHA-512 compression of a batch of 128-byte blocks.
pub(crate) type Sha512Compress = fn(&mut [u64; 8], &[[u8; 128]]);

/// SHA-256 compression implementation selected for this process.
#[inline]
pub(crate) fn sha256_compress() -> Sha256Compress {
    static IMPL: OnceLock<Sha256Compress> = OnceLock::new();
    *IMPL.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        if x86_64::has_sha_ni() {
            return x86_64::sha256_compress_shani;
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if aarch64::has_sha2() {
            return aarch64::sha256_compress_ce;
        }
        sha256::compress
    })
}

/// SHA-512 compression implementation selected for this process.
#[inline]
pub(crate) fn sha512_compress() -> Sha512Compress {
    static IMPL: OnceLock<Sha512Compress> = OnceLock::new();
    *IMPL.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        if x86_64::has_sha512_avx512() {
            return x86_64::sha512_compress_avx512;
        }
        #[cfg(target_arch = "x86_64")]
        if x86_64::has_sha512_avx2() {
            return x86_64::sha512_compress_avx2;
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if aarch64::has_sha3() {
            return aarch64::sha512_compress_ce;
        }
        sha512::compress
    })
}

/// Multi-buffer SHA-256 backend ([`sha256_x16`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sha256Mb {
    /// Sixteen portable compressions (reference, and CPUs without AVX2).
    Portable,
    /// Two passes of the 8-lane AVX2 kernel.
    #[cfg(target_arch = "x86_64")]
    Avx2,
    /// One pass of the 16-lane AVX-512F kernel.
    #[cfg(target_arch = "x86_64")]
    Avx512,
    /// Four passes of the 4-lane NEON kernel.
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    Neon,
    /// Eight passes of the two-message kernel with the SHA-2 instructions.
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    Ce,
}

/// Multi-buffer SHA-256 backend for this process (detected once): AVX-512F,
/// else AVX2; on aarch64 the SHA-2 instructions, else NEON; else portable.
/// Whether it beats one compression per block is the caller's choice ([`sha256_mb_preferred`]).
pub(crate) fn sha256_mb() -> Sha256Mb {
    static IMPL: OnceLock<Sha256Mb> = OnceLock::new();
    *IMPL.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        if x86_64::has_avx512f() {
            return Sha256Mb::Avx512;
        }
        #[cfg(target_arch = "x86_64")]
        if x86_64::has_avx2() {
            return Sha256Mb::Avx2;
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if aarch64::has_sha2() {
            return Sha256Mb::Ce;
        } else if aarch64::has_neon() {
            return Sha256Mb::Neon;
        }
        Sha256Mb::Portable
    })
}

/// Is the multi-buffer path faster than one compression per block on this
/// CPU? AVX-512F (16 lanes): yes; AVX2 (8 lanes): only without SHA-NI
/// (measured: one SHA-NI block costs about as much as one AVX2 lane);
/// aarch64: yes (static estimates, `docs/performance-aarch64.md`); portable:
/// no.
pub(crate) fn sha256_mb_preferred() -> bool {
    match sha256_mb() {
        Sha256Mb::Portable => false,
        #[cfg(target_arch = "x86_64")]
        Sha256Mb::Avx512 => true,
        #[cfg(target_arch = "x86_64")]
        Sha256Mb::Avx2 => !x86_64::has_sha_ni(),
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        Sha256Mb::Neon | Sha256Mb::Ce => true,
    }
}

/// Minimum number of useful lanes for which one [`sha256_x16`] call beats
/// one compression per block (measured on an AVX-512F CPU with SHA-NI: a
/// 16-lane call costs about six SHA-NI blocks; without SHA-NI, the portable
/// compression costs more than half an AVX2 call; aarch64: static estimates,
/// `docs/performance-aarch64.md`).
pub(crate) fn sha256_mb_breakeven() -> usize {
    #[cfg(target_arch = "x86_64")]
    if x86_64::has_sha_ni() {
        return match sha256_mb() {
            Sha256Mb::Avx512 => 6,
            _ => 9,
        };
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    match sha256_mb() {
        Sha256Mb::Ce => return 13,
        Sha256Mb::Neon => return 12,
        Sha256Mb::Portable => {}
    }
    2
}

/// One SHA-256 block for each of 16 independent messages (word-interleaved
/// layout: `state[i][l]` = state word `i` of lane `l`, `w[j][l]` = message
/// word `j`, decoded big-endian, of lane `l`), with the backend `imp`. Same
/// result, lane by lane, whatever the backend.
#[allow(unsafe_code)]
pub(crate) fn sha256_x16(imp: Sha256Mb, state: &mut [[u32; 16]; 8], w: &[[u32; 16]; 16]) {
    match imp {
        #[cfg(target_arch = "x86_64")]
        Sha256Mb::Avx512 if x86_64::has_avx512f() => {
            // SAFETY: AVX-512F detected just above.
            unsafe { x86_64::sha256_mb::compress_x16(state, w) };
        }
        #[cfg(target_arch = "x86_64")]
        Sha256Mb::Avx2 | Sha256Mb::Avx512 if x86_64::has_avx2() => {
            for half in 0..2 {
                let at = 8 * half;
                let pick = |x: &[u32; 16]| -> [u32; 8] {
                    core::array::from_fn(|l| x.get(at + l).copied().unwrap_or(0))
                };
                let mut st: [[u32; 8]; 8] = state.each_ref().map(pick);
                let wh: [[u32; 8]; 16] = w.each_ref().map(pick);
                // SAFETY: AVX2 detected just above.
                unsafe { x86_64::sha256_mb::compress_x8(&mut st, &wh) };
                for (dst, src) in state.iter_mut().zip(&st) {
                    if let Some(d) = dst.get_mut(at..at + 8) {
                        d.copy_from_slice(src);
                    }
                }
            }
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        Sha256Mb::Neon => {
            // SAFETY: only yielded by `sha256_mb` after detecting NEON, a
            // baseline feature of every aarch64 Linux target anyway.
            unsafe { aarch64::sha256_mb::compress_x16(state, w) };
        }
        // `Ce` works on byte blocks (`sha256_x16_blocks`, `sha256_x16_lanes`).
        _ => sha256_x16_portable(state, w),
    }
}

/// One SHA-256 block for each of 16 independent messages, all starting from
/// the state `init`, blocks given as bytes; `out[l]` = new state of lane `l`.
/// AVX-512F/BW: decoding and interleaving in registers; otherwise through
/// [`sha256_x16`]. Same result, lane by lane, whatever the backend.
#[allow(unsafe_code)]
pub(crate) fn sha256_x16_blocks(
    imp: Sha256Mb,
    init: &[u32; 8],
    blocks: &[[u8; 64]; 16],
    out: &mut [[u32; 8]; 16],
) {
    #[cfg(target_arch = "x86_64")]
    if imp == Sha256Mb::Avx512 && x86_64::has_avx512bw() {
        // SAFETY: AVX-512F and AVX-512BW detected just above.
        unsafe { x86_64::sha256_mb::compress_x16_blocks(init, blocks, out) };
        return;
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if imp == Sha256Mb::Ce {
        *out = [*init; 16];
        sha256_x16_lanes(imp, out, blocks);
        return;
    }
    let mut st: [[u32; 16]; 8] = init.map(|v| [v; 16]);
    let mut w = [[0u32; 16]; 16];
    for (l, b) in blocks.iter().enumerate() {
        for (row, c) in w.iter_mut().zip(b.as_chunks::<4>().0) {
            if let Some(x) = row.get_mut(l) {
                *x = u32::from_be_bytes(*c);
            }
        }
    }
    sha256_x16(imp, &mut st, &w);
    for (l, o) in out.iter_mut().enumerate() {
        for (x, row) in o.iter_mut().zip(&st) {
            *x = row.get(l).copied().unwrap_or(0);
        }
    }
    crate::sys::zeroize(w.as_flattened_mut());
    crate::sys::zeroize(st.as_flattened_mut());
}

/// Is a multi-buffer SHA-512 kernel ([`sha512_x8_blocks`]) available
/// (AVX-512F and AVX-512BW; FEAT_SHA512 on aarch64, two messages at a time)?
pub(crate) fn sha512_mb_available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        {
            x86_64::has_avx512bw()
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        {
            aarch64::has_sha3()
        }
        #[cfg(not(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        )))]
        {
            false
        }
    })
}

/// Fewest useful lanes for which one 8-lane SHA-512 call beats one
/// compression per block, for a caller whose other costs do not depend on it:
/// 2 with AVX-512 (measured); 8 on aarch64, where eight lanes cost four
/// two-message passes (static estimates, `docs/performance-aarch64.md`).
pub(crate) const SHA512_MB_BREAKEVEN: usize = if cfg!(target_arch = "aarch64") { 8 } else { 2 };

/// One SHA-512 block for each of 8 independent messages, all starting from
/// the state `init`, blocks given as bytes; `out[l]` = new state of lane `l`.
/// Multi-buffer kernel if [`sha512_mb_available`], else eight calls of the
/// selected compression (same result).
#[allow(unsafe_code)]
pub(crate) fn sha512_x8_blocks(init: &[u64; 8], blocks: &[[u8; 128]; 8], out: &mut [[u64; 8]; 8]) {
    #[cfg(target_arch = "x86_64")]
    if sha512_mb_available() {
        // SAFETY: AVX-512F and AVX-512BW detected (`sha512_mb_available`).
        unsafe { x86_64::sha512_mb::compress_x8_blocks(init, blocks, out) };
        return;
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if sha512_mb_available() {
        *out = [*init; 8];
        sha512_x8_lanes(out, blocks);
        return;
    }
    let c = sha512_compress();
    for (o, b) in out.iter_mut().zip(blocks) {
        *o = *init;
        c(o, core::slice::from_ref(b));
    }
}

/// One SHA-256 block for each of 16 independent messages, each from its own
/// state (`state[l]` = state of lane `l`, updated in place; batch hashing,
/// decisions.md §1.38). AVX-512F/BW: interleaving in registers; AVX2:
/// through [`sha256_x16`]; otherwise one compression per lane. Same result,
/// lane by lane, whatever the backend.
#[allow(unsafe_code)]
pub(crate) fn sha256_x16_lanes(imp: Sha256Mb, state: &mut [[u32; 8]; 16], blocks: &[[u8; 64]; 16]) {
    #[cfg(target_arch = "x86_64")]
    if imp == Sha256Mb::Avx512 && x86_64::has_avx512bw() {
        // SAFETY: AVX-512F and AVX-512BW detected just above.
        unsafe { x86_64::sha256_mb::compress_x16_lanes(state, blocks) };
        return;
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if imp == Sha256Mb::Ce && aarch64::has_sha2() {
        let pairs = state.as_chunks_mut::<2>().0.iter_mut();
        for (s, b) in pairs.zip(blocks.as_chunks::<2>().0) {
            // SAFETY: FEAT_SHA256 detected just above.
            unsafe { aarch64::sha256_ce::compress_x2(s, b) };
        }
        return;
    }
    if imp == Sha256Mb::Portable {
        let c = sha256_compress();
        for (s, b) in state.iter_mut().zip(blocks) {
            c(s, core::slice::from_ref(b));
        }
        return;
    }
    let mut st = [[0u32; 16]; 8];
    let mut w = [[0u32; 16]; 16];
    for (l, (s, b)) in state.iter().zip(blocks).enumerate() {
        for (row, x) in st.iter_mut().zip(s) {
            if let Some(d) = row.get_mut(l) {
                *d = *x;
            }
        }
        for (row, c) in w.iter_mut().zip(b.as_chunks::<4>().0) {
            if let Some(d) = row.get_mut(l) {
                *d = u32::from_be_bytes(*c);
            }
        }
    }
    sha256_x16(imp, &mut st, &w);
    for (l, s) in state.iter_mut().enumerate() {
        for (x, row) in s.iter_mut().zip(&st) {
            *x = row.get(l).copied().unwrap_or(0);
        }
    }
    crate::sys::zeroize(w.as_flattened_mut());
    crate::sys::zeroize(st.as_flattened_mut());
}

/// One SHA-512 block for each of 8 independent messages, each from its own
/// state (`state[l]` = state of lane `l`, updated in place; batch hashing,
/// decisions.md §1.38): multi-buffer kernel if [`sha512_mb_available`], else
/// one compression per lane (same result).
#[allow(unsafe_code)]
pub(crate) fn sha512_x8_lanes(state: &mut [[u64; 8]; 8], blocks: &[[u8; 128]; 8]) {
    #[cfg(target_arch = "x86_64")]
    if sha512_mb_available() {
        // SAFETY: AVX-512F and AVX-512BW detected (`sha512_mb_available`).
        unsafe { x86_64::sha512_mb::compress_x8_lanes(state, blocks) };
        return;
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if sha512_mb_available() {
        let pairs = state.as_chunks_mut::<2>().0.iter_mut();
        for (s, b) in pairs.zip(blocks.as_chunks::<2>().0) {
            // SAFETY: FEAT_SHA512 detected (`sha512_mb_available`).
            unsafe { aarch64::sha512_ce::compress_x2(s, b) };
        }
        return;
    }
    let c = sha512_compress();
    for (s, b) in state.iter_mut().zip(blocks) {
        c(s, core::slice::from_ref(b));
    }
}

/// Portable twin of [`sha256_x16`]: sixteen calls of the portable
/// compression.
pub(crate) fn sha256_x16_portable(state: &mut [[u32; 16]; 8], w: &[[u32; 16]; 16]) {
    for l in 0..16 {
        let mut st: [u32; 8] =
            core::array::from_fn(|i| state.get(i).and_then(|x| x.get(l)).copied().unwrap_or(0));
        let mut blk = [0u8; 64];
        for (b, x) in blk.chunks_mut(4).zip(w) {
            b.copy_from_slice(&x.get(l).copied().unwrap_or(0).to_be_bytes());
        }
        sha256::compress(&mut st, &[blk]);
        for (x, v) in state.iter_mut().zip(st) {
            if let Some(d) = x.get_mut(l) {
                *d = v;
            }
        }
    }
}

/// AES implementation selected for this process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AesImpl {
    /// Portable fixsliced core (`cipher::aes::portable`).
    Portable,
    /// AES-NI, 8 interleaved blocks.
    #[cfg(target_arch = "x86_64")]
    Ni,
    /// 256-bit VAES (AVX2, no AVX-512), 16 blocks per iteration.
    #[cfg(target_arch = "x86_64")]
    Vaes256,
    /// AVX-512 VAES (16 blocks per iteration), AES-NI fallback.
    #[cfg(target_arch = "x86_64")]
    Vaes512,
    /// Armv8 Cryptography Extensions (`AESE`/`AESMC`), 8 interleaved blocks.
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    Ce,
}

/// Selected AES implementation (detected once).
pub(crate) fn aes_impl() -> AesImpl {
    static IMPL: OnceLock<AesImpl> = OnceLock::new();
    *IMPL.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        {
            if x86_64::has_vaes512() {
                return AesImpl::Vaes512;
            }
            if x86_64::has_vaes256() {
                return AesImpl::Vaes256;
            }
            if x86_64::has_aes_ni() {
                return AesImpl::Ni;
            }
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if aarch64::has_aes() {
            return AesImpl::Ce;
        }
        AesImpl::Portable
    })
}

/// Round keys in AES-instruction layout.
pub(crate) type AesRoundKeys = [[u8; 16]; 15];

/// Decryption keys (equivalent inverse form) for a hardware implementation;
/// `None` for [`AesImpl::Portable`].
#[allow(unsafe_code)]
pub(crate) fn aes_dec_keys(imp: AesImpl, ek: &AesRoundKeys, rounds: usize) -> Option<AesRoundKeys> {
    match imp {
        AesImpl::Portable => None,
        #[cfg(target_arch = "x86_64")]
        AesImpl::Ni | AesImpl::Vaes256 | AesImpl::Vaes512 => {
            // SAFETY: `aes_impl` only yields a hardware `imp` after detecting
            // AES-NI and SSE2 on the current CPU.
            Some(unsafe { x86_64::aes_ni::dec_keys(ek, rounds) })
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        AesImpl::Ce => {
            // SAFETY: `aes_impl` only yields `Ce` after detecting FEAT_AES
            // and FEAT_PMULL (`aarch64::has_aes`).
            Some(unsafe { aarch64::aes_ce::dec_keys(ek, rounds) })
        }
    }
}

/// Encrypts (or decrypts, `decrypt`) a batch of blocks with a hardware
/// implementation; no-op for [`AesImpl::Portable`].
#[allow(unsafe_code)]
pub(crate) fn aes_hw(
    imp: AesImpl,
    rk: &AesRoundKeys,
    rounds: usize,
    blocks: &mut [[u8; 16]],
    decrypt: bool,
) {
    match (imp, decrypt) {
        (AesImpl::Portable, _) => {}
        #[cfg(target_arch = "x86_64")]
        (AesImpl::Ni, false) => {
            // SAFETY: yielded by `aes_impl` after detecting AES-NI/SSE2.
            unsafe { x86_64::aes_ni::encrypt(rk, rounds, blocks) }
        }
        #[cfg(target_arch = "x86_64")]
        (AesImpl::Ni, true) => {
            // SAFETY: yielded by `aes_impl` after detecting AES-NI/SSE2.
            unsafe { x86_64::aes_ni::decrypt(rk, rounds, blocks) }
        }
        #[cfg(target_arch = "x86_64")]
        (AesImpl::Vaes256, false) => {
            // SAFETY: yielded by `aes_impl` after detecting AES-NI,
            // SSE2, SSSE3, AVX2 and VAES (`has_vaes256`).
            unsafe { x86_64::aes_ni::encrypt_vaes256(rk, rounds, blocks) }
        }
        #[cfg(target_arch = "x86_64")]
        (AesImpl::Vaes256, true) => {
            // SAFETY: idem.
            unsafe { x86_64::aes_ni::decrypt_vaes256(rk, rounds, blocks) }
        }
        #[cfg(target_arch = "x86_64")]
        (AesImpl::Vaes512, false) => {
            // SAFETY: yielded by `aes_impl` after detecting AES-NI,
            // SSE2, AVX-512F and VAES.
            unsafe { x86_64::aes_ni::encrypt_vaes(rk, rounds, blocks) }
        }
        #[cfg(target_arch = "x86_64")]
        (AesImpl::Vaes512, true) => {
            // SAFETY: yielded by `aes_impl` after detecting AES-NI,
            // SSE2, AVX-512F and VAES.
            unsafe { x86_64::aes_ni::decrypt_vaes(rk, rounds, blocks) }
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        (AesImpl::Ce, false) => {
            // SAFETY: yielded by `aes_impl` after detecting FEAT_AES.
            unsafe { aarch64::aes_ce::encrypt(rk, rounds, blocks) }
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        (AesImpl::Ce, true) => {
            // SAFETY: yielded by `aes_impl` after detecting FEAT_AES.
            unsafe { aarch64::aes_ce::decrypt(rk, rounds, blocks) }
        }
    }
}

/// XORs the CTR32 (GCM) keystream into `buf` with a hardware implementation;
/// returns `false` (doing nothing) for [`AesImpl::Portable`].
#[allow(unsafe_code)]
pub(crate) fn aes_ctr32_hw(
    imp: AesImpl,
    rk: &AesRoundKeys,
    rounds: usize,
    ctr: &mut [u8; 16],
    buf: &mut [u8],
) -> bool {
    match imp {
        AesImpl::Portable => false,
        #[cfg(target_arch = "x86_64")]
        AesImpl::Ni => {
            // SAFETY: yielded by `aes_impl` after detecting AES-NI,
            // SSE2 and SSSE3 (`has_aes_ni`).
            unsafe { x86_64::aes_ni::ctr32_xor(rk, rounds, ctr, buf) };
            true
        }
        #[cfg(target_arch = "x86_64")]
        AesImpl::Vaes256 => {
            // SAFETY: yielded by `aes_impl` after detecting AES-NI,
            // SSE2, SSSE3, AVX2 and VAES (`has_vaes256`).
            unsafe { x86_64::aes_ni::ctr32_xor_vaes256(rk, rounds, ctr, buf) };
            true
        }
        #[cfg(target_arch = "x86_64")]
        AesImpl::Vaes512 => {
            // SAFETY: yielded by `aes_impl` after detecting AES-NI,
            // SSE2, SSSE3, AVX-512F, AVX-512BW and VAES (`has_vaes512`).
            unsafe { x86_64::aes_ni::ctr32_xor_vaes(rk, rounds, ctr, buf) };
            true
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        AesImpl::Ce => {
            // SAFETY: yielded by `aes_impl` after detecting FEAT_AES.
            unsafe { aarch64::aes_ce::ctr32_xor(rk, rounds, ctr, buf) };
            true
        }
    }
}

/// Encrypts `blocks[i]` with its own key schedule `keys[i]` (all with
/// `rounds` rounds), eight keys interleaved (batch API, decisions.md §1.38);
/// returns `false` doing nothing for [`AesImpl::Portable`] or if `keys` and
/// `blocks` differ in length.
#[allow(unsafe_code)]
pub(crate) fn aes_encrypt_multi_key(
    imp: AesImpl,
    keys: &[&AesRoundKeys],
    rounds: usize,
    blocks: &mut [[u8; 16]],
) -> bool {
    if keys.len() != blocks.len() || !(10..=14).contains(&rounds) {
        return false;
    }
    match imp {
        AesImpl::Portable => false,
        #[cfg(target_arch = "x86_64")]
        AesImpl::Ni | AesImpl::Vaes256 | AesImpl::Vaes512 => {
            // SAFETY: yielded by `aes_impl` after detecting AES-NI and
            // SSE2 (required by every hardware variant).
            unsafe { x86_64::aes_ni::encrypt_multi_key(keys, rounds, blocks) };
            true
        }
        // No multi-key kernel on aarch64 yet: the batch path loops.
        #[cfg(target_arch = "aarch64")]
        AesImpl::Ce => false,
    }
}

/// Does the CPU support the stitched AES-GCM loop?
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) fn gcm_stitched_available() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        static OK: OnceLock<bool> = OnceLock::new();
        *OK.get_or_init(x86_64::has_gcm_stitched)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        aes_impl() != AesImpl::Portable
    }
}

/// Stitched AES-GCM (encryption): CTR32 keystream and GHASH over the 256-byte
/// groups of `buf` in one pass (`x86_64::gcm_stitched`; 128-byte groups in
/// `aarch64::gcm_stitched`); advances `ctr` and the GHASH accumulator `s`
/// (powers `pow`). Returns the number of bytes processed (0 without a stitched
/// path or for fewer than two groups: the caller then does the two passes).
#[allow(unsafe_code)]
pub(crate) fn aes_gcm_seal_hw(
    imp: AesImpl,
    rk: &AesRoundKeys,
    rounds: usize,
    ctr: &mut [u8; 16],
    pow: &PolyvalPowers,
    s: &mut (u64, u64),
    buf: &mut [u8],
) -> usize {
    match imp {
        AesImpl::Portable => 0,
        #[cfg(target_arch = "x86_64")]
        AesImpl::Ni | AesImpl::Vaes256 | AesImpl::Vaes512 => {
            if !gcm_stitched_available() {
                return 0;
            }
            // SAFETY: `has_gcm_stitched` confirmed AES-NI, SSE2, SSSE3,
            // SSE4.1, PCLMULQDQ, AVX2, AVX-512F/BW/VL, VAES and VPCLMULQDQ.
            unsafe { x86_64::gcm_stitched::seal(rk, rounds, ctr, pow, s, buf) }
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        AesImpl::Ce => {
            // SAFETY: yielded by `aes_impl` after detecting FEAT_AES and
            // FEAT_PMULL (`aarch64::has_aes`).
            unsafe { aarch64::gcm_stitched::seal(rk, rounds, ctr, pow, s, buf) }
        }
    }
}

/// Hardware CBC-MAC (`state ← E(state ⊕ bᵢ)`, keys held in registers);
/// returns `false` doing nothing for [`AesImpl::Portable`].
#[allow(unsafe_code)]
pub(crate) fn aes_cbc_mac_hw(
    imp: AesImpl,
    rk: &AesRoundKeys,
    rounds: usize,
    state: &mut [u8; 16],
    blocks: &[[u8; 16]],
) -> bool {
    match imp {
        AesImpl::Portable => false,
        #[cfg(target_arch = "x86_64")]
        AesImpl::Ni | AesImpl::Vaes256 | AesImpl::Vaes512 => {
            // SAFETY: yielded by `aes_impl` after detecting AES-NI and
            // SSE2 (required by every hardware variant).
            unsafe { x86_64::aes_ni::cbc_mac(rk, rounds, state, blocks) };
            true
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        AesImpl::Ce => {
            // SAFETY: yielded by `aes_impl` after detecting FEAT_AES.
            unsafe { aarch64::aes_ce::cbc_mac(rk, rounds, state, blocks) };
            true
        }
    }
}

/// Hardware AES-KW W loop (`unwrap` false) or W⁻¹ loop, keys `rk`
/// (decryption keys if `dec`); returns `false` doing nothing for
/// [`AesImpl::Portable`].
#[allow(unsafe_code)]
pub(crate) fn aes_kw_hw(
    imp: AesImpl,
    rk: &AesRoundKeys,
    rounds: usize,
    dec: bool,
    unwrap: bool,
    a: &mut [u8; 8],
    r: &mut [[u8; 8]],
) -> bool {
    match imp {
        AesImpl::Portable => false,
        #[cfg(target_arch = "x86_64")]
        AesImpl::Ni | AesImpl::Vaes256 | AesImpl::Vaes512 => {
            if unwrap {
                // SAFETY: AES-NI and SSE2 detected (see `aes_cbc_mac_hw`).
                unsafe { x86_64::aes_ni::kw_unwrap(rk, rounds, dec, a, r) };
            } else {
                // SAFETY: idem.
                unsafe { x86_64::aes_ni::kw_wrap(rk, rounds, dec, a, r) };
            }
            true
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        AesImpl::Ce => {
            if unwrap {
                // SAFETY: yielded by `aes_impl` after detecting FEAT_AES.
                unsafe { aarch64::aes_ce::kw_unwrap(rk, rounds, dec, a, r) };
            } else {
                // SAFETY: idem.
                unsafe { aarch64::aes_ce::kw_wrap(rk, rounds, dec, a, r) };
            }
            true
        }
    }
}

/// Hardware AES-128/192/256 key schedule (`AESKEYGENASSIST`) into `rk`;
/// returns `false` writing nothing for [`AesImpl::Portable`] or any other
/// key length.
#[allow(unsafe_code)]
pub(crate) fn aes_expand_key_hw(imp: AesImpl, key: &[u8], rk: &mut AesRoundKeys) -> bool {
    match imp {
        AesImpl::Portable => false,
        #[cfg(target_arch = "x86_64")]
        AesImpl::Ni | AesImpl::Vaes256 | AesImpl::Vaes512 => {
            // SAFETY: yielded by `aes_impl` after detecting AES-NI and
            // SSE2.
            unsafe { x86_64::aes_ni::expand_key(key, rk) }
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        AesImpl::Ce => {
            // SAFETY: yielded by `aes_impl` after detecting FEAT_AES.
            unsafe { aarch64::aes_ce::expand_key(key, rk) }
        }
    }
}

/// CBC encryption with a hardware implementation; returns `false`
/// (doing nothing) for [`AesImpl::Portable`].
#[allow(unsafe_code)]
pub(crate) fn aes_cbc_encrypt_hw(
    imp: AesImpl,
    rk: &AesRoundKeys,
    rounds: usize,
    iv: &mut [u8; 16],
    blocks: &mut [[u8; 16]],
) -> bool {
    match imp {
        AesImpl::Portable => false,
        #[cfg(target_arch = "x86_64")]
        AesImpl::Ni | AesImpl::Vaes256 | AesImpl::Vaes512 => {
            // SAFETY: yielded by `aes_impl` after detecting AES-NI and
            // SSE2.
            unsafe { x86_64::aes_ni::cbc_encrypt(rk, rounds, iv, blocks) };
            true
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        AesImpl::Ce => {
            // SAFETY: yielded by `aes_impl` after detecting FEAT_AES.
            unsafe { aarch64::aes_ce::cbc_encrypt(rk, rounds, iv, blocks) };
            true
        }
    }
}

/// CBC decryption with a hardware implementation (decryption keys); returns
/// `false` (doing nothing) for [`AesImpl::Portable`].
#[allow(unsafe_code)]
pub(crate) fn aes_cbc_decrypt_hw(
    imp: AesImpl,
    dk: &AesRoundKeys,
    rounds: usize,
    iv: &mut [u8; 16],
    blocks: &mut [[u8; 16]],
) -> bool {
    match imp {
        AesImpl::Portable => false,
        #[cfg(target_arch = "x86_64")]
        AesImpl::Ni => {
            // SAFETY: yielded by `aes_impl` after detecting AES-NI and
            // SSE2.
            unsafe { x86_64::aes_ni::cbc_decrypt(dk, rounds, iv, blocks) };
            true
        }
        #[cfg(target_arch = "x86_64")]
        AesImpl::Vaes256 => {
            // SAFETY: yielded by `aes_impl` after detecting AES-NI,
            // SSE2, SSSE3, AVX2 and VAES (`has_vaes256`).
            unsafe { x86_64::aes_ni::cbc_decrypt_vaes256(dk, rounds, iv, blocks) };
            true
        }
        #[cfg(target_arch = "x86_64")]
        AesImpl::Vaes512 => {
            // SAFETY: yielded by `aes_impl` after detecting AES-NI,
            // SSE2, AVX-512F and VAES.
            unsafe { x86_64::aes_ni::cbc_decrypt_vaes(dk, rounds, iv, blocks) };
            true
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        AesImpl::Ce => {
            // SAFETY: yielded by `aes_impl` after detecting FEAT_AES.
            unsafe { aarch64::aes_ce::cbc_decrypt(dk, rounds, iv, blocks) };
            true
        }
    }
}

/// POLYVAL/GHASH implementation selected for this process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClmulImpl {
    /// Multiplication portable (`mac::polyval`).
    Portable,
    /// PCLMULQDQ, groups of 8 blocks.
    #[cfg(target_arch = "x86_64")]
    Pclmul,
    /// VPCLMULQDQ AVX-512, groups of 16 blocks.
    #[cfg(target_arch = "x86_64")]
    Vpclmul512,
    /// Armv8 `PMULL` / `PMULL2`, groups of 8 blocks.
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    Pmull,
}

/// Selected POLYVAL implementation (detected once).
pub(crate) fn clmul_impl() -> ClmulImpl {
    static IMPL: OnceLock<ClmulImpl> = OnceLock::new();
    *IMPL.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        {
            if x86_64::has_vpclmul512() {
                return ClmulImpl::Vpclmul512;
            }
            if x86_64::has_pclmul() {
                return ClmulImpl::Pclmul;
            }
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if aarch64::has_aes() {
            return ClmulImpl::Pmull;
        }
        ClmulImpl::Portable
    })
}

/// Powers `H₁₆ … H₁` of the POLYVAL key (descending order).
pub(crate) type PolyvalPowers = [[u64; 2]; 16];

/// Powers `H₁₆ … H₁` via PCLMULQDQ; `None` for
/// [`ClmulImpl::Portable`].
#[allow(unsafe_code)]
pub(crate) fn polyval_powers_hw(imp: ClmulImpl, h: (u64, u64)) -> Option<PolyvalPowers> {
    match imp {
        ClmulImpl::Portable => None,
        #[cfg(target_arch = "x86_64")]
        ClmulImpl::Pclmul | ClmulImpl::Vpclmul512 => {
            // SAFETY: `clmul_impl` only yields a hardware `imp` after detecting
            // PCLMULQDQ, SSE2 and SSE4.1 (`has_pclmul`).
            Some(unsafe { x86_64::polyval_clmul::powers(h) })
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        ClmulImpl::Pmull => {
            // SAFETY: `clmul_impl` only yields `Pmull` after detecting
            // FEAT_AES and FEAT_PMULL (`aarch64::has_aes`).
            Some(unsafe { aarch64::polyval_pmull::powers(h) })
        }
    }
}

/// Absorbs blocks with a hardware implementation (`be`: big-endian GHASH
/// blocks); no-op for [`ClmulImpl::Portable`].
#[allow(unsafe_code)]
pub(crate) fn polyval_hw(
    imp: ClmulImpl,
    pow: &PolyvalPowers,
    s: &mut (u64, u64),
    data: &[[u8; 16]],
    be: bool,
) {
    match imp {
        ClmulImpl::Portable => {}
        #[cfg(target_arch = "x86_64")]
        ClmulImpl::Pclmul => {
            // SAFETY: yielded by `clmul_impl` after detecting
            // PCLMULQDQ, SSE2, SSSE3 and SSE4.1.
            unsafe { x86_64::polyval_clmul::blocks(pow, s, data, be) }
        }
        #[cfg(target_arch = "x86_64")]
        ClmulImpl::Vpclmul512 => {
            // SAFETY: yielded by `clmul_impl` after detecting
            // PCLMULQDQ, SSE2/SSSE3/SSE4.1, AVX2, AVX-512F/BW and VPCLMULQDQ.
            unsafe { x86_64::polyval_clmul::blocks_vpclmul(pow, s, data, be) }
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        ClmulImpl::Pmull => {
            // SAFETY: yielded by `clmul_impl` after detecting FEAT_PMULL.
            unsafe { aarch64::polyval_pmull::blocks(pow, s, data, be) }
        }
    }
}

/// Vector ChaCha20 implementation selected for this process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChaChaImpl {
    /// Portable scalar form (`cipher::chacha20`).
    Portable,
    /// AVX2, 8 blocks per iteration.
    #[cfg(target_arch = "x86_64")]
    Avx2,
    /// AVX-512F, 16 blocks per iteration (then AVX2).
    #[cfg(target_arch = "x86_64")]
    Avx512,
    /// NEON (baseline on aarch64), 4 blocks per iteration.
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    Neon,
}

/// Selected ChaCha20 implementation (detected once).
pub(crate) fn chacha_impl() -> ChaChaImpl {
    static IMPL: OnceLock<ChaChaImpl> = OnceLock::new();
    *IMPL.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        {
            if x86_64::has_avx512f() {
                return ChaChaImpl::Avx512;
            }
            if x86_64::has_avx2() {
                return ChaChaImpl::Avx2;
            }
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if aarch64::has_neon() {
            return ChaChaImpl::Neon;
        }
        ChaChaImpl::Portable
    })
}

/// XORs the ChaCha20 keystream of `state` into the start of `data` (whole
/// blocks, in groups of 16 then 8); returns the number of blocks processed,
/// which the caller adds to the counter. No path overflows the 32-bit counter
/// (`state[12]`): blocks beyond that are left to the portable version, which
/// propagates the carry like OpenSSL.
#[allow(unsafe_code)]
pub(crate) fn chacha20_xor_hw(imp: ChaChaImpl, state: &[u32; 16], data: &mut [u8]) -> usize {
    // Blocks usable without overflow: counters state[12] + 0 … + n−1.
    let room = (u64::from(u32::MAX) - u64::from(state[12]) + 1).min(usize::MAX as u64) as usize;
    let limit = data.len().min(room.saturating_mul(64));
    let data = data.get_mut(..limit).unwrap_or_default();
    match imp {
        ChaChaImpl::Portable => 0,
        #[cfg(target_arch = "x86_64")]
        ChaChaImpl::Avx2 => {
            // SAFETY: yielded by `chacha_impl` after detecting AVX2.
            unsafe { x86_64::chacha20_simd::xor_blocks_avx2(state, data) }
        }
        #[cfg(target_arch = "x86_64")]
        ChaChaImpl::Avx512 => {
            // SAFETY: yielded by `chacha_impl` after detecting AVX2 and
            // AVX-512F.
            let n = unsafe { x86_64::chacha20_simd::xor_blocks_avx512(state, data) };
            let mut st = *state;
            st[12] = st[12].wrapping_add(n as u32);
            let rest = data.get_mut(64 * n..).unwrap_or_default();
            // SAFETY: AVX2 is checked by `has_avx512f` (same detection).
            let m = unsafe { x86_64::chacha20_simd::xor_blocks_avx2(&st, rest) };
            crate::sys::zeroize(&mut st);
            n + m
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        ChaChaImpl::Neon => {
            // SAFETY: `chacha_impl` only yields `Neon` after detecting NEON
            // (`aarch64::has_neon`).
            unsafe { aarch64::chacha20_neon::xor_blocks(state, data) }
        }
    }
}

/// ChaCha20 keystream of 8 blocks (512 bytes) for `state` via the AVX2
/// kernel; returns `false` doing nothing for [`ChaChaImpl::Portable`] or if any
/// of the 8 counters would overflow (left to the portable version).
#[allow(unsafe_code)]
pub(crate) fn chacha20_keystream8(imp: ChaChaImpl, state: &[u32; 16], out: &mut [u8; 512]) -> bool {
    if state[12] > u32::MAX - 7 {
        return false;
    }
    match imp {
        ChaChaImpl::Portable => false,
        #[cfg(target_arch = "x86_64")]
        ChaChaImpl::Avx2 | ChaChaImpl::Avx512 => {
            out.fill(0);
            // SAFETY: `chacha_impl` only yields `Avx2` and `Avx512` after
            // detecting AVX2.
            unsafe { x86_64::chacha20_simd::xor_blocks_avx2(state, out) == 8 }
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        ChaChaImpl::Neon => {
            out.fill(0);
            // SAFETY: yielded by `chacha_impl` after detecting NEON.
            unsafe { aarch64::chacha20_neon::xor_blocks(state, out) == 8 }
        }
    }
}

/// Number of independent ChaCha20 states one [`chacha20_blocks_multi`] call
/// handles (16 in AVX-512, 8 in AVX2, 0 without a vector path).
pub(crate) fn chacha20_multi_lanes(imp: ChaChaImpl) -> usize {
    match imp {
        ChaChaImpl::Portable => 0,
        #[cfg(target_arch = "x86_64")]
        ChaChaImpl::Avx2 => 8,
        #[cfg(target_arch = "x86_64")]
        ChaChaImpl::Avx512 => 16,
        // No multi-state kernel on aarch64 yet: the batch path loops.
        #[cfg(target_arch = "aarch64")]
        ChaChaImpl::Neon => 0,
    }
}

/// One keystream block for each of up to [`chacha20_multi_lanes`]
/// independent states (batch API, decisions.md §1.38): `out[l]` = block of
/// `states[l]`, same bytes as `cipher::chacha20::block`. Returns `false`
/// doing nothing for [`ChaChaImpl::Portable`] or if there are more states
/// than lanes. The interleaved copies of the states are wiped.
#[allow(unsafe_code)]
pub(crate) fn chacha20_blocks_multi(
    imp: ChaChaImpl,
    states: &[[u32; 16]],
    out: &mut [[u8; 64]],
) -> bool {
    if states.len() > chacha20_multi_lanes(imp) || out.len() < states.len() {
        return false;
    }
    match imp {
        ChaChaImpl::Portable => false,
        #[cfg(target_arch = "x86_64")]
        ChaChaImpl::Avx2 => {
            let mut cols = [[0u32; 8]; 16];
            for (l, st) in states.iter().enumerate() {
                for (c, w) in cols.iter_mut().zip(st) {
                    if let Some(x) = c.get_mut(l) {
                        *x = *w;
                    }
                }
            }
            let mut ks = [[0u8; 64]; 8];
            // SAFETY: yielded by `chacha_impl` after detecting AVX2.
            unsafe { x86_64::chacha20_simd::blocks_multi_avx2(&cols, &mut ks) };
            for (o, k) in out.iter_mut().zip(&ks).take(states.len()) {
                *o = *k;
            }
            crate::sys::zeroize(cols.as_flattened_mut());
            crate::sys::zeroize(ks.as_flattened_mut());
            true
        }
        #[cfg(target_arch = "x86_64")]
        ChaChaImpl::Avx512 => {
            let mut cols = [[0u32; 16]; 16];
            for (l, st) in states.iter().enumerate() {
                for (c, w) in cols.iter_mut().zip(st) {
                    if let Some(x) = c.get_mut(l) {
                        *x = *w;
                    }
                }
            }
            let mut ks = [[0u8; 64]; 16];
            // SAFETY: yielded by `chacha_impl` after detecting AVX2 and
            // AVX-512F.
            unsafe { x86_64::chacha20_simd::blocks_multi_avx512(&cols, &mut ks) };
            for (o, k) in out.iter_mut().zip(&ks).take(states.len()) {
                *o = *k;
            }
            crate::sys::zeroize(cols.as_flattened_mut());
            crate::sys::zeroize(ks.as_flattened_mut());
            true
        }
        #[cfg(target_arch = "aarch64")]
        ChaChaImpl::Neon => false,
    }
}

/// Poly1305 implementation selected for this process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Poly1305Impl {
    /// Scalar 44/44/42 limbs (`mac::poly1305`).
    Portable,
    /// AVX-512 IFMA, 8 blocks per iteration.
    #[cfg(target_arch = "x86_64")]
    Ifma,
    /// NEON (baseline on aarch64), 26-bit limbs, 8 blocks per iteration.
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    Neon,
}

impl Poly1305Impl {
    /// Does [`poly1305_multi_steps`] have a kernel for this implementation?
    pub(crate) fn has_multi(self) -> bool {
        match self {
            Self::Portable => false,
            #[cfg(target_arch = "x86_64")]
            Self::Ifma => true,
            // No multi-message kernel on aarch64 yet: the batch path loops.
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            Self::Neon => false,
        }
    }
}

/// Selected Poly1305 implementation (detected once).
pub(crate) fn poly1305_impl() -> Poly1305Impl {
    static IMPL: OnceLock<Poly1305Impl> = OnceLock::new();
    *IMPL.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        {
            if x86_64::has_avx512ifma() {
                return Poly1305Impl::Ifma;
            }
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if aarch64::has_neon() {
            return Poly1305Impl::Neon;
        }
        Poly1305Impl::Portable
    })
}

/// Absorbs groups of 8 full Poly1305 blocks (`pow[i]` = `rⁱ⁺¹`); returns the
/// unreduced limbs of `h` and the number of blocks absorbed (`(h, 0)` for
/// [`Poly1305Impl::Portable`]).
#[allow(unsafe_code)]
pub(crate) fn poly1305_hw(
    imp: Poly1305Impl,
    h: [u64; 3],
    pow: &[[u64; 5]; 9],
    data: &[[u8; 16]],
) -> ([u64; 3], usize) {
    match imp {
        Poly1305Impl::Portable => {
            let _ = (pow, data);
            (h, 0)
        }
        #[cfg(target_arch = "x86_64")]
        Poly1305Impl::Ifma => {
            // SAFETY: yielded by `poly1305_impl` after detecting
            // AVX-512F and AVX-512 IFMA.
            unsafe { x86_64::poly1305_ifma::blocks(h, pow, data) }
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        Poly1305Impl::Neon => {
            // SAFETY: yielded by `poly1305_impl` after detecting NEON
            // (`aarch64::has_neon`).
            unsafe { aarch64::poly1305_neon::blocks(h, pow, data) }
        }
    }
}

/// One Horner step per lane on 8 independent Poly1305 messages, `lo.len()`
/// times (batch API, decisions.md §1.38; layout in
/// `x86_64::poly1305_ifma::multi_steps`); returns `false` doing nothing for
/// an implementation without a multi-message kernel
/// ([`Poly1305Impl::has_multi`]) or if the step slices differ in length.
#[allow(unsafe_code)]
#[cfg_attr(not(target_arch = "x86_64"), allow(unused_variables))]
pub(crate) fn poly1305_multi_steps(
    imp: Poly1305Impl,
    h: &mut [[u64; 8]; 3],
    r: &[[u64; 8]; 5],
    lo: &[[u64; 8]],
    hi: &[[u64; 8]],
    active: &[u8],
) -> bool {
    if lo.len() != hi.len() || lo.len() != active.len() {
        return false;
    }
    match imp {
        Poly1305Impl::Portable => false,
        #[cfg(target_arch = "x86_64")]
        Poly1305Impl::Ifma => {
            // SAFETY: yielded by `poly1305_impl` after detecting
            // AVX-512F and AVX-512 IFMA.
            unsafe { x86_64::poly1305_ifma::multi_steps(h, r, lo, hi, active) };
            true
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        Poly1305Impl::Neon => false,
    }
}

/// ML-KEM NTT (`inverse` false) or inverse NTT in AVX-512BW or NEON, same
/// result as `pqc::mlkem`; returns `false` doing nothing with neither.
#[allow(unsafe_code)]
pub(crate) fn mlkem_ntt_hw(f: &mut [i16; 256], inverse: bool) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        static OK: OnceLock<bool> = OnceLock::new();
        if *OK.get_or_init(|| x86_64::has_avx512f() && std::is_x86_feature_detected!("avx512bw")) {
            if inverse {
                // SAFETY: AVX-512F and AVX-512BW detected above.
                unsafe { x86_64::mlkem_ntt::inv_ntt(f) };
            } else {
                // SAFETY: AVX-512F and AVX-512BW detected above.
                unsafe { x86_64::mlkem_ntt::ntt(f) };
            }
            return true;
        }
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if aarch64::has_neon() {
        if inverse {
            // SAFETY: NEON detected above.
            unsafe { aarch64::mlkem_ntt::inv_ntt(f) };
        } else {
            // SAFETY: NEON detected above.
            unsafe { aarch64::mlkem_ntt::ntt(f) };
        }
        return true;
    }
    let _ = (f, inverse);
    false
}

/// ML-KEM `Σⱼ f[j] ∘ g[j]` (NTT domain, at most 4 terms) in NEON, centred
/// representative like `pqc::mlkem`; `None` elsewhere (portable code).
#[allow(unsafe_code)]
pub(crate) fn mlkem_inner_hw(f: &[[i16; 256]], g: &[[i16; 256]]) -> Option<[i16; 256]> {
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if aarch64::has_neon() {
        // SAFETY: NEON detected above.
        return unsafe { aarch64::mlkem_ntt::inner(f, g) };
    }
    let _ = (f, g);
    None
}

/// ML-DSA NTT (`inverse` false) or inverse NTT in AVX-512, else AVX2, or in
/// NEON, same result as `pqc::mldsa`; returns `false` doing nothing with none.
#[allow(unsafe_code)]
pub(crate) fn mldsa_ntt_hw(w: &mut [u32; 256], inverse: bool) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        static OK: OnceLock<bool> = OnceLock::new();
        if *OK.get_or_init(x86_64::has_avx512f) {
            if inverse {
                // SAFETY: AVX-512F detected above.
                unsafe { x86_64::mldsa_ntt::inv_ntt(w) };
            } else {
                // SAFETY: AVX-512F detected above.
                unsafe { x86_64::mldsa_ntt::ntt(w) };
            }
            return true;
        }
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if aarch64::has_neon() {
        if inverse {
            // SAFETY: NEON detected above.
            unsafe { aarch64::mldsa_ntt::inv_ntt(w) };
        } else {
            // SAFETY: NEON detected above.
            unsafe { aarch64::mldsa_ntt::ntt(w) };
        }
        return true;
    }
    mldsa_ntt_avx2(w, inverse)
}

/// Argon2 compression `G` in AVX2 (`next ← G(prev, reference)`, or
/// `next ⊕ G(…)` if `xor`); returns `false` doing nothing without AVX2.
#[allow(unsafe_code)]
pub(crate) fn argon2_fill_block_hw(
    prev: &[u64; 128],
    reference: &[u64; 128],
    next: &mut [u64; 128],
    xor: bool,
) -> bool {
    #[cfg(target_arch = "x86_64")]
    if avx2_available() {
        // SAFETY: AVX2 detected.
        unsafe { x86_64::argon2_avx2::fill_block(prev, reference, next, xor) };
        return true;
    }
    let _ = (prev, reference, next, xor);
    false
}

/// Is there a dedicated Montgomery kernel ([`mont_mul_hw`], [`mont_sqr_hw`])
/// for moduli of `len` words? aarch64 only: x86_64 has its own exponentiation
/// path ([`modexp_hw`]).
pub(crate) const fn mont_hw(len: usize) -> bool {
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        aarch64::mont_a64::supported(len)
    }
    #[cfg(not(all(target_arch = "aarch64", target_endian = "little")))]
    {
        let _ = len;
        false
    }
}

/// `out ← a·b·2^(−64·L) mod n`, `nn = −n⁻¹ mod 2²⁵⁶`, `scratch` of at least
/// `2L` words (secret on return, wiped by the caller); `false` doing nothing
/// unless [`mont_hw`] and equal lengths.
pub(crate) fn mont_mul_hw(
    a: &[u64],
    b: &[u64],
    n: &[u64],
    nn: &[u64; 4],
    out: &mut [u64],
    scratch: &mut [u64],
) -> bool {
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        aarch64::mont_a64::mul(a, b, n, nn, out, scratch)
    }
    #[cfg(not(all(target_arch = "aarch64", target_endian = "little")))]
    {
        let _ = (a, b, n, nn, out, scratch);
        false
    }
}

/// `out ← a²·2^(−64·L) mod n`, same conventions as [`mont_mul_hw`].
pub(crate) fn mont_sqr_hw(
    a: &[u64],
    n: &[u64],
    nn: &[u64; 4],
    out: &mut [u64],
    scratch: &mut [u64],
) -> bool {
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        aarch64::mont_a64::sqr(a, n, nn, out, scratch)
    }
    #[cfg(not(all(target_arch = "aarch64", target_endian = "little")))]
    {
        let _ = (a, n, nn, out, scratch);
        false
    }
}

/// ML-DSA NTT via the AVX2 kernel (fallback without AVX-512, and tests of this
/// kernel); `false` without AVX2.
#[allow(unsafe_code)]
pub(crate) fn mldsa_ntt_avx2(w: &mut [u32; 256], inverse: bool) -> bool {
    #[cfg(target_arch = "x86_64")]
    if avx2_available() {
        if inverse {
            // SAFETY: AVX2 detected.
            unsafe { x86_64::mldsa_ntt_avx2::inv_ntt(w) };
        } else {
            // SAFETY: AVX2 detected.
            unsafe { x86_64::mldsa_ntt_avx2::ntt(w) };
        }
        return true;
    }
    let _ = (w, inverse);
    false
}

/// ML-DSA `Σⱼ a[j] ∘ b[j] mod q` (NTT domain, at most 8 terms) in AVX-512,
/// else AVX2, or in NEON, canonical remainder like `pqc::mldsa`; `None` with
/// none.
#[allow(unsafe_code)]
pub(crate) fn mldsa_products_hw(a: &[[u32; 256]], b: &[[u32; 256]]) -> Option<[u32; 256]> {
    #[cfg(target_arch = "x86_64")]
    {
        static OK: OnceLock<bool> = OnceLock::new();
        if *OK.get_or_init(x86_64::has_avx512f) {
            // SAFETY: AVX-512F detected above.
            return unsafe { x86_64::mldsa_ntt::products(a, b) };
        }
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if aarch64::has_neon() {
        // SAFETY: NEON detected above.
        return unsafe { aarch64::mldsa_ntt::products(a, b) };
    }
    mldsa_products_avx2(a, b)
}

/// ML-DSA products via the AVX2 kernel (fallback and tests); `None` without
/// AVX2.
#[allow(unsafe_code)]
pub(crate) fn mldsa_products_avx2(a: &[[u32; 256]], b: &[[u32; 256]]) -> Option<[u32; 256]> {
    #[cfg(target_arch = "x86_64")]
    if avx2_available() {
        // SAFETY: AVX2 detected.
        return unsafe { x86_64::mldsa_ntt_avx2::products(a, b) };
    }
    let _ = (a, b);
    None
}

/// One modular exponentiation `out ← base^exp mod n` handed to a hardware
/// path.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) struct ModexpJob<'a> {
    /// Odd modulus (base 2⁶⁴).
    pub(crate) n: &'a [u64],
    /// `2^(104·L) mod n` (base 2⁶⁴, same length as `n`), `L` given by
    /// [`modexp_lanes`].
    pub(crate) rr: &'a [u64],
    /// Base `< n`.
    pub(crate) base: &'a [u64],
    /// Exponent (public length).
    pub(crate) exp: &'a [u64],
    /// Result (same length as `n`).
    pub(crate) out: &'a mut [u64],
}

/// Is the hardware exponentiation path (AVX-512 IFMA) available?
pub(crate) fn modexp_hw_available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        {
            x86_64::has_avx512ifma()
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            false
        }
    })
}

/// Number of 52-bit lanes of the hardware path for a modulus of `len` limbs, if
/// that length is supported (1,024 to 4,096 bits).
pub(crate) fn modexp_lanes(len: usize) -> Option<usize> {
    if !modexp_hw_available() {
        return None;
    }
    #[cfg(target_arch = "x86_64")]
    {
        x86_64::modexp_ifma::lanes_for(len)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = len;
        None
    }
}

/// Exponentiation with a **public** exponent (variable time in the exponent)
/// via the hardware path; returns `false` doing nothing if the path is
/// unavailable or does not support this length.
#[allow(unsafe_code)]
pub(crate) fn modexp_vartime_hw(job: &mut ModexpJob<'_>) -> bool {
    if !modexp_hw_available() {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: `modexp_hw_available()` guarantees AVX-512F and
        // AVX-512 IFMA were detected on the current CPU.
        unsafe { x86_64::modexp_ifma::pow_vartime(job) }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = job;
        false
    }
}

/// One or two exponentiations (same modulus and exponent length) via the
/// hardware path; returns `false` doing nothing if the path is unavailable or
/// does not support these lengths.
#[allow(unsafe_code)]
pub(crate) fn modexp_hw(jobs: &mut [ModexpJob<'_>]) -> bool {
    if !modexp_hw_available() {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: `modexp_hw_available()` guarantees AVX-512F and
        // AVX-512 IFMA were detected on the current CPU.
        unsafe { x86_64::modexp_ifma::pow(jobs) }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = jobs;
        false
    }
}

/// Register-only optimisation barrier: returns `x` unchanged, but the
/// compiler can no longer reason about the value (e.g. that it is a 0 / all-ones
/// mask), so it cannot turn mask arithmetic on secrets into a branch. Unlike
/// [`core::hint::black_box`], the value does not go through memory (no
/// store/load on the critical path of tight loops such as the *divsteps* of
/// `ec::modinv`). Portable fallback: `black_box`.
#[inline(always)]
#[allow(unsafe_code)]
pub(crate) fn opaque_u64(mut x: u64) -> u64 {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        // SAFETY: empty assembly template: no instruction is executed, no
        // memory is accessed, the stack and the flags are untouched; the only
        // effect is that `x` is seen as an opaque register value.
        unsafe {
            core::arch::asm!("/* {0} */", inout(reg) x, options(pure, nomem, nostack, preserves_flags));
        }
        x
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        core::hint::black_box(x)
    }
}

/// P-256 addition, subtraction and halving modulo `p` in assembly (base x86_64
/// instructions, always available).
#[cfg(target_arch = "x86_64")]
pub(crate) use x86_64::p256_adx::{add as p256_add, half as p256_half, sub as p256_sub};

/// aarch64 field arithmetic (base A64 instructions, no detection), under the
/// names of the MULX/ADX items below, which it replaces: P-256 and P-384
/// kernels behind the [`EcAdx`] token, `2²⁵⁵ − 19` in 4 × 64 bits.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
pub(crate) use aarch64::{
    ec_a64::EcAdx,
    fe25519_a64::{
        Fe64 as Fe25519Adx, add as fe25519_add, sub as fe25519_sub, to_bytes as fe25519_to_bytes,
    },
    p256_a64::{add as p256_add, half as p256_half, sub as p256_sub},
    p384_a64::{add as mont6_add, sub as mont6_sub},
};

/// 4 × 64-bit field operations of `2²⁵⁵ − 19` (always available).
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[allow(clippy::unnecessary_wraps)] // same signature as on x86_64
pub(crate) fn fe25519_adx() -> Option<Fe25519Adx> {
    Some(Fe25519Adx::new())
}

/// X25519 Montgomery ladder in 4 × 64 bits for an already clamped scalar.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[allow(clippy::unnecessary_wraps)] // same signature as on x86_64
pub(crate) fn x25519_ladder_hw(k: &[u8; 32], u: &[u8; 32]) -> Option<[u8; 32]> {
    Some(aarch64::fe25519_a64::x25519_ladder(k, u))
}

/// Result of [`p256_mul_windows_ifma`]: accumulator `[X, Y, Z]` and last table
/// entry `[X, Y, Z, Z³]` (Jacobian, Montgomery form of `ec::field`, `< p`).
pub(crate) type P256Windows = ([[u64; 4]; 3], [[u64; 4]; 4]);

/// P-256 variable-point multiplication in 4-lane AVX-512 IFMA, all windows but
/// the last (`x86_64::p256_ifma::mul_windows`: contract of `base` and
/// `digits`, meaning of the result); `None` without AVX-512F/VL/IFMA.
#[allow(unsafe_code)]
pub(crate) fn p256_mul_windows_ifma(
    base: &[[u64; 4]; 3],
    digits: &[(u64, u64)],
) -> Option<P256Windows> {
    #[cfg(target_arch = "x86_64")]
    if ed25519_ifma_available() {
        // SAFETY: AVX2 (implied by AVX-512F), AVX-512F, VL and IFMA detected.
        return Some(unsafe { x86_64::p256_ifma::mul_windows(base, digits) });
    }
    let _ = (base, digits);
    None
}

/// 20 packed divsteps of the 256-bit constant-time inversion
/// (`ec::modinv`), `CMOV` selections (base x86_64 instructions).
#[cfg(target_arch = "x86_64")]
pub(crate) use x86_64::divsteps::divsteps_20 as divsteps_20_packed;

/// Does the CPU have MULX and ADCX/ADOX (detected once)?
#[cfg(not(all(target_arch = "aarch64", target_endian = "little")))]
pub(crate) fn adx_available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        {
            x86_64::has_adx()
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            false
        }
    })
}

/// Is AVX2 available (detected once)?
pub(crate) fn avx2_available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        {
            x86_64::has_avx2()
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            false
        }
    })
}

/// Constant-time table lookup (4-limb coordinates) in AVX2; `None` if AVX2 is
/// absent (the caller keeps its scalar version).
#[allow(unsafe_code)]
pub(crate) fn ct_lookup4<const C: usize>(
    idx: u64,
    entries: &[[&[u64; 4]; C]],
) -> Option<[[u64; 4]; C]> {
    if !avx2_available() {
        return None;
    }
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: `avx2_available()` guarantees AVX2 was detected.
        Some(unsafe { x86_64::ct_select::lookup(idx, entries) })
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (idx, entries);
        None
    }
}

/// X25519 Montgomery ladder in 4 × 64 bits (MULX/ADX) for an already clamped
/// scalar; `None` without BMI2/ADX (the caller keeps the portable 5 × 51-bit
/// ladder).
#[cfg(not(all(target_arch = "aarch64", target_endian = "little")))]
#[allow(unsafe_code)]
pub(crate) fn x25519_ladder_hw(k: &[u8; 32], u: &[u8; 32]) -> Option<[u8; 32]> {
    if !adx_available() {
        return None;
    }
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: `adx_available()` guarantees BMI2 and ADX were detected.
        Some(unsafe { x86_64::fe25519_adx::x25519_ladder(k, u) })
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (k, u);
        None
    }
}

/// 4-lane AVX-512 IFMA X25519 ladder (clamped scalar): `(x₂, z₂)` to combine
/// into `x₂/z₂`; `None` without AVX-512F/VL/IFMA.
#[allow(unsafe_code)]
pub(crate) fn x25519_ladder_ifma(k: &[u8; 32], u: &[u8; 32]) -> Option<([u8; 32], [u8; 32])> {
    #[cfg(target_arch = "x86_64")]
    {
        static OK: OnceLock<bool> = OnceLock::new();
        if *OK.get_or_init(|| x86_64::has_avx512ifma() && std::is_x86_feature_detected!("avx512vl"))
        {
            // SAFETY: AVX2 (implied by AVX-512F), AVX-512F, VL and IFMA
            // detected above.
            return Some(unsafe { x86_64::x25519_ifma::ladder(k, u) });
        }
    }
    let _ = (k, u);
    None
}

/// Lanes of the Ed25519 IFMA Edwards formulas, and conversions.
#[cfg(target_arch = "x86_64")]
pub(crate) use x86_64::ed25519_ifma::{
    Lanes as Ed25519Lanes, lane_bytes as ed25519_lane_bytes, lanes_of as ed25519_lanes_of,
};

/// Are AVX-512F, VL and IFMA present (4-lane Edwards formulas)?
#[cfg(target_arch = "x86_64")]
pub(crate) fn ed25519_ifma_available() -> bool {
    static OK: OnceLock<bool> = OnceLock::new();
    *OK.get_or_init(|| x86_64::has_avx512ifma() && std::is_x86_feature_detected!("avx512vl"))
}

/// Ed25519 `k·B` in 4-lane IFMA (constant time); `None` without
/// AVX-512F/VL/IFMA. See `x86_64::ed25519_ifma::mul_base`.
#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
pub(crate) fn ed25519_mul_base_ifma(
    btab: &[[Ed25519Lanes; 16]],
    digits: &[(u64, u64)],
    lambda: &[u64; 5],
) -> Option<Ed25519Lanes> {
    // SAFETY: AVX2 (implied by AVX-512F), AVX-512F, VL and IFMA detected.
    ed25519_ifma_available()
        .then(|| unsafe { x86_64::ed25519_ifma::mul_base(btab, digits, lambda) })
}

/// Ed25519 `[S]B − [k]P` in 4-lane IFMA (variable time); `None`
/// without AVX-512F/VL/IFMA. See `x86_64::ed25519_ifma::straus`.
#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
pub(crate) fn ed25519_straus_ifma(
    vtab: &[Ed25519Lanes],
    k2: &Ed25519Lanes,
    p: &Ed25519Lanes,
    ds: &[i8],
    dk: &[i8],
) -> Option<Ed25519Lanes> {
    // SAFETY: idem.
    ed25519_ifma_available().then(|| unsafe { x86_64::ed25519_ifma::straus(vtab, k2, p, ds, dk) })
}

/// MULX/ADX token for the field `2²⁵⁵ − 19` in 4 × 64 bits (operations are
/// safe once the token is obtained) and operations with no prerequisite.
#[cfg(target_arch = "x86_64")]
pub(crate) use x86_64::fe25519_adx::{
    Adx as Fe25519Adx, add as fe25519_add, sub as fe25519_sub, to_bytes as fe25519_to_bytes,
};

/// [`Fe25519Adx`] token if BMI2 and ADX are present.
#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
pub(crate) fn fe25519_adx() -> Option<Fe25519Adx> {
    // SAFETY: the token is only created after detecting BMI2 and ADX.
    adx_available().then(|| unsafe { Fe25519Adx::new() })
}

/// Token proving BMI2 and ADX are present, for the elliptic-curve field
/// kernels (P-256 product and square, 4- and 6-word Montgomery products):
/// only [`EcAdx::detect`] creates it, after which its operations are safe and
/// inlinable (the kernels carry no `#[target_feature]`).
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct EcAdx(());

/// Uninhabited on other architectures (except aarch64, see
/// `aarch64::ec_a64`): the MULX/ADX variants are never built.
#[cfg(not(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_endian = "little")
)))]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum EcAdx {}

#[cfg(not(all(target_arch = "aarch64", target_endian = "little")))]
impl EcAdx {
    /// The token if the CPU has BMI2 and ADX (detected once).
    pub(crate) fn detect() -> Option<Self> {
        #[cfg(target_arch = "x86_64")]
        {
            adx_available().then_some(Self(()))
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            None
        }
    }

    /// P-256 Montgomery product modulo `p`.
    #[inline(always)]
    #[allow(unsafe_code)]
    pub(crate) fn p256_mul(self, a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: the token only exists after BMI2 and ADX were detected.
            unsafe { x86_64::p256_adx::mul(a, b) }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (a, b);
            match self {}
        }
    }

    /// P-256 Montgomery square modulo `p`.
    #[inline(always)]
    #[allow(unsafe_code)]
    pub(crate) fn p256_sqr(self, a: &[u64; 4]) -> [u64; 4] {
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: the token only exists after BMI2 and ADX were detected.
            unsafe { x86_64::p256_adx::sqr(a) }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = a;
            match self {}
        }
    }

    /// Montgomery product for an arbitrary odd 4-word modulus;
    /// `nn = [−m⁻¹ mod 2⁶⁴, m₀, m₁, m₂, m₃]`.
    #[inline(always)]
    #[allow(unsafe_code)]
    pub(crate) fn mont4_mul(self, a: &[u64; 4], b: &[u64; 4], nn: &[u64; 5]) -> [u64; 4] {
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: the token only exists after BMI2 and ADX were detected.
            unsafe { x86_64::p256_adx::mul_any(a, b, nn) }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (a, b, nn);
            match self {}
        }
    }

    /// Montgomery product for an arbitrary odd 6-word modulus;
    /// `nn = [−m⁻¹ mod 2⁶⁴, m₀, …, m₅]`.
    #[inline(always)]
    #[allow(unsafe_code)]
    pub(crate) fn mont6_mul(self, a: &[u64; 6], b: &[u64; 6], nn: &[u64; 7]) -> [u64; 6] {
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: the token only exists after BMI2 and ADX were detected.
            unsafe { x86_64::mont6_adx::mul(a, b, nn) }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (a, b, nn);
            match self {}
        }
    }
}

/// Keccak-f\[1600\] via the selected implementation (detected once):
/// AVX-512VL (one lane per `xmm` register), else the BMI1/BMI2 variant of the
/// portable code, else portable.
#[inline]
pub(crate) fn keccak_f1600(a: &mut [u64; 25]) {
    type F = fn(&mut [u64; 25]);
    static IMPL: OnceLock<F> = OnceLock::new();
    let f = *IMPL.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        if x86_64::has_avx512vl() {
            return x86_64::keccak_f1600_avx512 as F;
        }
        #[cfg(target_arch = "x86_64")]
        if x86_64::has_bmi12() {
            return x86_64::keccak_f1600_bmi as F;
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if aarch64::has_sha3() {
            return aarch64::keccak_f1600_sha3 as F;
        }
        keccak::f1600_body as F
    });
    f(a);
}

/// Eight permutations by two passes of the 4-state AVX2 kernel (fallback
/// without AVX-512, and tests of this kernel); `false` without AVX2.
#[allow(unsafe_code)]
pub(crate) fn keccak_f1600_x8_avx2(st: &mut [[u64; 8]; 25]) -> bool {
    #[cfg(target_arch = "x86_64")]
    if avx2_available() {
        for half in 0..2 {
            // SAFETY: AVX2 detected.
            unsafe { x86_64::keccak_x4_avx2::f1600_x4(st, half) };
        }
        return true;
    }
    let _ = st;
    false
}

/// Eight Keccak-f\[1600\] permutations (word-interleaved layout:
/// `st[j][i]` = word `j` of state `i`): AVX-512F if available, else AVX2
/// (two times four states), else eight single permutations (same result).
#[allow(unsafe_code)]
pub(crate) fn keccak_f1600_x8(st: &mut [[u64; 8]; 25]) {
    static AVX512: OnceLock<bool> = OnceLock::new();
    let fast = *AVX512.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        {
            x86_64::has_avx512f()
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            false
        }
    });
    #[cfg(target_arch = "x86_64")]
    if fast {
        // SAFETY: AVX-512F detected above.
        unsafe { x86_64::keccak_x8::f1600_x8(st) };
        return;
    }
    let _ = fast;
    if keccak_f1600_x8_avx2(st) {
        return;
    }
    // aarch64: four passes of two states (SHA-3 instructions if present,
    // plain NEON otherwise).
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if aarch64::has_neon() {
        // SAFETY: NEON detected just above; the SHA-3 kernel is only entered
        // after its own detection inside `f1600_x8`.
        unsafe { aarch64::keccak_sha3::f1600_x8(st, true) };
        return;
    }
    for i in 0..8 {
        let mut one: [u64; 25] =
            core::array::from_fn(|j| st.get(j).and_then(|w| w.get(i)).copied().unwrap_or(0));
        keccak_f1600(&mut one);
        for (w, v) in st.iter_mut().zip(one) {
            if let Some(x) = w.get_mut(i) {
                *x = v;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::digest::sha2::{sha256, sha512};
    use crate::digest::sha3::keccak;

    /// Deterministic pseudo-random bytes (xorshift64*).
    fn test_blocks(n: usize, seed: u64) -> Vec<[u8; 64]> {
        let mut x = seed | 1;
        (0..n)
            .map(|_| {
                core::array::from_fn(|_| {
                    x ^= x >> 12;
                    x ^= x << 25;
                    x ^= x >> 27;
                    (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
                })
            })
            .collect()
    }

    /// AVX2 constant-time table lookup ≡ scalar selection: every index of
    /// the table, 0 and out-of-range indices give zeros (without AVX2:
    /// `None`, nothing to compare).
    #[test]
    fn ct_select_matches_scalar() {
        let mut x = 0x0123_4567_89ab_cdefu64;
        let table: Vec<[[u64; 4]; 3]> = (0..16)
            .map(|_| {
                core::array::from_fn(|_| {
                    core::array::from_fn(|_| {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        x
                    })
                })
            })
            .collect();
        let ents: Vec<[&[u64; 4]; 3]> = table.iter().map(|e| [&e[0], &e[1], &e[2]]).collect();
        for idx in 0..=20u64 {
            let Some(got) = super::ct_lookup4(idx, &ents) else {
                return;
            };
            let want = usize::try_from(idx)
                .ok()
                .and_then(|i| i.checked_sub(1))
                .and_then(|i| table.get(i).copied())
                .unwrap_or([[0; 4]; 3]);
            assert_eq!(got, want, "{idx}");
        }
    }

    /// Multi-buffer SHA-256 (every kernel of this CPU) ≡ sixteen portable
    /// compressions, on random states and blocks.
    #[test]
    fn sha256_multibuffer_matches_portable() {
        use super::Sha256Mb;
        let mut imps = vec![Sha256Mb::Portable];
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        imps.extend([Sha256Mb::Neon, Sha256Mb::Ce]);
        #[cfg(target_arch = "x86_64")]
        {
            if super::x86_64::has_avx2() {
                imps.push(Sha256Mb::Avx2);
            }
            if super::x86_64::has_avx512f() {
                imps.push(Sha256Mb::Avx512);
            }
        }
        for seed in 1..20u64 {
            let bytes = test_blocks(9, seed);
            let words: Vec<u32> = bytes
                .iter()
                .flat_map(|b| {
                    b.chunks(4)
                        .map(|c| u32::from_be_bytes(c.try_into().unwrap()))
                })
                .collect();
            let mut it = words.iter().copied().cycle();
            let st0: [[u32; 16]; 8] =
                core::array::from_fn(|_| core::array::from_fn(|_| it.next().unwrap()));
            let w: [[u32; 16]; 16] =
                core::array::from_fn(|_| core::array::from_fn(|_| it.next().unwrap()));
            let mut reference = st0;
            for l in 0..16 {
                let mut st: [u32; 8] = core::array::from_fn(|i| st0[i][l]);
                let mut blk = [0u8; 64];
                for j in 0..16 {
                    blk[4 * j..4 * j + 4].copy_from_slice(&w[j][l].to_be_bytes());
                }
                sha256::compress(&mut st, &[blk]);
                for i in 0..8 {
                    reference[i][l] = st[i];
                }
            }
            for &imp in &imps {
                let mut st = st0;
                super::sha256_x16(imp, &mut st, &w);
                assert_eq!(st, reference, "{imp:?}");
            }
            // Byte-block interface, common initial state.
            let init: [u32; 8] = core::array::from_fn(|i| st0[i][0]);
            let blocks: [[u8; 64]; 16] = core::array::from_fn(|l| {
                let mut b = [0u8; 64];
                for j in 0..16 {
                    b[4 * j..4 * j + 4].copy_from_slice(&w[j][l].to_be_bytes());
                }
                b
            });
            let expect: [[u32; 8]; 16] = core::array::from_fn(|l| {
                let mut st = init;
                sha256::compress(&mut st, &[blocks[l]]);
                st
            });
            for &imp in &imps {
                let mut out = [[0u32; 8]; 16];
                super::sha256_x16_blocks(imp, &init, &blocks, &mut out);
                assert_eq!(out, expect, "blocks {imp:?}");
            }
        }
    }

    /// Multi-buffer SHA-512 ≡ eight portable compressions.
    #[test]
    fn sha512_multibuffer_matches_portable() {
        for seed in 1..20u64 {
            let bytes = test_blocks(17, seed);
            let flat: Vec<u8> = bytes.iter().flatten().copied().collect();
            let init: [u64; 8] = core::array::from_fn(|i| {
                u64::from_be_bytes(flat[8 * i..8 * i + 8].try_into().unwrap())
            });
            let blocks: [[u8; 128]; 8] = core::array::from_fn(|l| {
                flat[64 + 128 * l..64 + 128 * (l + 1)].try_into().unwrap()
            });
            let expect: [[u64; 8]; 8] = core::array::from_fn(|l| {
                let mut st = init;
                sha512::compress(&mut st, &[blocks[l]]);
                st
            });
            let mut out = [[0u64; 8]; 8];
            super::sha512_x8_blocks(&init, &blocks, &mut out);
            assert_eq!(out, expect);
        }
    }

    /// Batch kernels with one state per lane ≡ one compression per lane,
    /// for every backend available on this CPU.
    #[test]
    fn lane_state_kernels_match_portable() {
        for seed in 1..12u64 {
            let bytes = test_blocks(64, seed);
            let flat: Vec<u8> = bytes.iter().flatten().copied().collect();
            let st256: [[u32; 8]; 16] = core::array::from_fn(|l| {
                core::array::from_fn(|i| {
                    u32::from_be_bytes(flat[32 * l + 4 * i..32 * l + 4 * i + 4].try_into().unwrap())
                })
            });
            let blk256: [[u8; 64]; 16] =
                core::array::from_fn(|l| flat[1024 + 64 * l..1088 + 64 * l].try_into().unwrap());
            let expect: [[u32; 8]; 16] = core::array::from_fn(|l| {
                let mut s = st256[l];
                sha256::compress(&mut s, &[blk256[l]]);
                s
            });
            #[cfg_attr(
                not(any(target_arch = "x86_64", target_arch = "aarch64")),
                allow(unused_mut)
            )]
            let mut imps = vec![super::Sha256Mb::Portable];
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            imps.extend([super::Sha256Mb::Neon, super::Sha256Mb::Ce]);
            #[cfg(target_arch = "x86_64")]
            {
                if super::x86_64::has_avx2() {
                    imps.push(super::Sha256Mb::Avx2);
                }
                if super::x86_64::has_avx512bw() {
                    imps.push(super::Sha256Mb::Avx512);
                }
            }
            for imp in imps {
                let mut s = st256;
                super::sha256_x16_lanes(imp, &mut s, &blk256);
                assert_eq!(s, expect, "{imp:?}");
            }
            let st512: [[u64; 8]; 8] = core::array::from_fn(|l| {
                core::array::from_fn(|i| {
                    u64::from_be_bytes(flat[64 * l + 8 * i..64 * l + 8 * i + 8].try_into().unwrap())
                })
            });
            let blk512: [[u8; 128]; 8] =
                core::array::from_fn(|l| flat[2048 + 128 * l..2176 + 128 * l].try_into().unwrap());
            let mut s = st512;
            super::sha512_x8_lanes(&mut s, &blk512);
            for l in 0..8 {
                let mut e = st512[l];
                sha512::compress(&mut e, &[blk512[l]]);
                assert_eq!(s[l], e);
            }
        }
    }

    /// Multi-key AES ≡ one key at a time, for 1 to 17 blocks and every key
    /// size (each block with its own key).
    #[test]
    fn aes_multi_key_matches_single() {
        let imp = super::aes_impl();
        // Only x86_64 has a multi-key kernel; elsewhere the batch path loops
        // and the dispatcher declines.
        if imp == super::AesImpl::Portable || cfg!(not(target_arch = "x86_64")) {
            assert!(!super::aes_encrypt_multi_key(imp, &[], 10, &mut []));
            return;
        }
        for (klen, rounds) in [(16usize, 10usize), (24, 12), (32, 14)] {
            let raw = test_blocks(17, klen as u64);
            let rks: Vec<super::AesRoundKeys> = raw
                .iter()
                .map(|b| {
                    let mut rk = [[0u8; 16]; 15];
                    assert!(super::aes_expand_key_hw(imp, &b[..klen], &mut rk));
                    rk
                })
                .collect();
            for n in 1..=17 {
                let keys: Vec<&super::AesRoundKeys> = rks.iter().take(n).collect();
                let pts: Vec<[u8; 16]> = raw
                    .iter()
                    .take(n)
                    .map(|b| b[16..32].try_into().unwrap())
                    .collect();
                let mut got = pts.clone();
                assert!(super::aes_encrypt_multi_key(imp, &keys, rounds, &mut got));
                for ((g, p), k) in got.iter().zip(&pts).zip(&keys) {
                    let mut e = [*p];
                    super::aes_hw(imp, k, rounds, &mut e, false);
                    assert_eq!(*g, e[0], "klen={klen} n={n}");
                }
            }
        }
    }

    /// Multi-state ChaCha20 blocks ≡ the portable block function, for every
    /// lane count up to the kernel width and every vector backend.
    #[test]
    fn chacha_multi_matches_portable() {
        use crate::cipher::chacha20::{block, initial_state};
        let bytes = test_blocks(16, 99);
        #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut))]
        let mut imps = Vec::new();
        #[cfg(target_arch = "x86_64")]
        {
            if super::x86_64::has_avx2() {
                imps.push(super::ChaChaImpl::Avx2);
            }
            if super::x86_64::has_avx512f() {
                imps.push(super::ChaChaImpl::Avx512);
            }
        }
        for imp in imps {
            let lanes = super::chacha20_multi_lanes(imp);
            for n in 0..=lanes {
                let states: Vec<[u32; 16]> = (0..n)
                    .map(|l| {
                        let b = &bytes[l];
                        initial_state(
                            b[..32].try_into().unwrap(),
                            u32::from_le_bytes(b[32..36].try_into().unwrap()),
                            b[36..48].try_into().unwrap(),
                        )
                    })
                    .collect();
                let mut out = vec![[0u8; 64]; n];
                assert!(super::chacha20_blocks_multi(imp, &states, &mut out));
                for (o, st) in out.iter().zip(&states) {
                    assert_eq!(*o, block(st), "{imp:?} n={n}");
                }
            }
            let too_many = vec![[0u32; 16]; lanes + 1];
            let mut out = vec![[0u8; 64]; lanes + 1];
            assert!(!super::chacha20_blocks_multi(imp, &too_many, &mut out));
        }
        assert!(!super::chacha20_blocks_multi(
            super::ChaChaImpl::Portable,
            &[],
            &mut []
        ));
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn sha_ni_matches_portable_bit_for_bit() {
        if !super::x86_64::has_sha_ni() {
            eprintln!("SHA-NI absent: test skipped");
            return;
        }
        for (i, n) in (0..40).chain([255, 1024]).enumerate() {
            let blocks = test_blocks(n, i as u64 + 1);
            let start = [
                0x6a09e667u32 ^ i as u32,
                0xbb67ae85,
                0x3c6ef372,
                0xa54ff53a,
                0x510e527f,
                0x9b05688c,
                0x1f83d9ab,
                0x5be0cd19,
            ];
            let mut a = start;
            let mut b = start;
            sha256::compress(&mut a, &blocks);
            super::x86_64::sha256_compress_shani(&mut b, &blocks);
            assert_eq!(a, b, "{n} blocks");
        }
    }

    /// Vectorized SHA-512 compression bit-identical to the portable version
    /// (varied initial states, 0 to 40 blocks, then 255 and 1,024).
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn sha512_avx2_matches_portable_bit_for_bit() {
        if !super::x86_64::has_sha512_avx2() {
            eprintln!("AVX2/BMI2 absent: test skipped");
            return;
        }
        for (i, n) in (0..40).chain([255, 1024]).enumerate() {
            let raw = test_blocks(2 * n, i as u64 + 7);
            let blocks: Vec<[u8; 128]> = raw
                .chunks_exact(2)
                .map(|p| core::array::from_fn(|j| p[j / 64][j % 64]))
                .collect();
            let start: [u64; 8] = core::array::from_fn(|j| {
                0x6a09_e667_f3bc_c908u64.rotate_left(j as u32 * 7) ^ i as u64
            });
            let mut a = start;
            let mut b = start;
            sha512::compress(&mut a, &blocks);
            super::x86_64::sha512_compress_avx2(&mut b, &blocks);
            assert_eq!(a, b, "{n} blocks");
        }
    }

    /// AVX-512 SHA-512 compression bit-identical to the portable version
    /// (0 to 40 blocks: every remainder mod 4, then 255 and 1,024).
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn sha512_avx512_matches_portable_bit_for_bit() {
        if !super::x86_64::has_sha512_avx512() {
            eprintln!("AVX-512F/BW/BMI2 absent: test skipped");
            return;
        }
        for (i, n) in (0..40).chain([255, 1024]).enumerate() {
            let raw = test_blocks(2 * n, i as u64 + 11);
            let blocks: Vec<[u8; 128]> = raw
                .chunks_exact(2)
                .map(|p| core::array::from_fn(|j| p[j / 64][j % 64]))
                .collect();
            let start: [u64; 8] = core::array::from_fn(|j| {
                0x6a09_e667_f3bc_c908u64.rotate_left(j as u32 * 5) ^ i as u64
            });
            let mut a = start;
            let mut b = start;
            sha512::compress(&mut a, &blocks);
            super::x86_64::sha512_compress_avx512(&mut b, &blocks);
            assert_eq!(a, b, "{n} blocks");
        }
    }

    /// AVX-512 Keccak-f[1600] (one state) bit-identical to the portable
    /// function, on chained pseudo-random states.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn keccak_avx512_matches_portable() {
        if !super::x86_64::has_avx512vl() {
            eprintln!("AVX-512F/VL absent: test skipped");
            return;
        }
        let mut seed = 0x0123_4567_89ab_cdefu64;
        let mut a = [0u64; 25];
        for _ in 0..200 {
            for w in &mut a {
                seed = seed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                *w ^= seed;
            }
            let mut b = a;
            keccak::f1600_body(&mut a);
            super::x86_64::keccak_f1600_avx512(&mut b);
            assert_eq!(a, b);
        }
    }

    /// BMI1/BMI2 Keccak-f[1600] bit-identical to the portable function.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn keccak_bmi_matches_portable() {
        if !super::x86_64::has_bmi12() {
            return;
        }
        let mut x = 0x0123_4567_89ab_cdefu64;
        for _ in 0..50 {
            let st: [u64; 25] = core::array::from_fn(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x
            });
            let (mut a, mut b) = (st, st);
            keccak::f1600_body(&mut a);
            super::x86_64::keccak_f1600_bmi(&mut b);
            assert_eq!(a, b);
        }
    }

    /// Hex string to bytes (tests only).
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// aarch64 SHA-256 / SHA-512 kernels: bit-identical to the portable
    /// compressions (varied initial states, 0 to 40 blocks, then 255 and
    /// 1,024), plus the FIPS 180-4 "abc" vectors on one padded block.
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    #[test]
    fn sha2_ce_matches_portable_bit_for_bit() {
        use super::aarch64;
        let mut abc = [0u8; 128];
        abc[..3].copy_from_slice(b"abc");
        abc[3] = 0x80;
        if aarch64::has_sha2() {
            for (i, n) in (0..40).chain([255, 1024]).enumerate() {
                let blocks = test_blocks(n, i as u64 + 7);
                let mut a = [0x6a09e667u32 ^ i as u32, 1, 2, 3, 4, 5, 6, 0x5be0cd19];
                let mut b = a;
                sha256::compress(&mut a, &blocks);
                aarch64::sha256_compress_ce(&mut b, &blocks);
                assert_eq!(a, b, "SHA-256, {n} blocks");
            }
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&abc[..64]);
            blk[63] = 24;
            let mut st = [
                0x6a09e667u32,
                0xbb67ae85,
                0x3c6ef372,
                0xa54ff53a,
                0x510e527f,
                0x9b05688c,
                0x1f83d9ab,
                0x5be0cd19,
            ];
            aarch64::sha256_compress_ce(&mut st, &[blk]);
            let got: Vec<u8> = st.iter().flat_map(|w| w.to_be_bytes()).collect();
            assert_eq!(
                got,
                hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
            );
        } else {
            eprintln!("SHA-2 extension absent: SHA-256 part skipped");
        }
        if aarch64::has_sha3() {
            for (i, n) in (0..40usize).chain([255]).enumerate() {
                let flat = test_blocks(2 * n, i as u64 + 11);
                let blocks: Vec<[u8; 128]> = flat
                    .chunks(2)
                    .map(|p| core::array::from_fn(|j| p[j / 64][j % 64]))
                    .collect();
                let mut a = [0x6a09e667f3bcc908u64 ^ i as u64, 1, 2, 3, 4, 5, 6, 7];
                let mut b = a;
                sha512::compress(&mut a, &blocks);
                aarch64::sha512_compress_ce(&mut b, &blocks);
                assert_eq!(a, b, "SHA-512, {n} blocks");
            }
            let mut blk = abc;
            blk[127] = 24;
            let mut st = [
                0x6a09e667f3bcc908u64,
                0xbb67ae8584caa73b,
                0x3c6ef372fe94f82b,
                0xa54ff53a5f1d36f1,
                0x510e527fade682d1,
                0x9b05688c2b3e6c1f,
                0x1f83d9abfb41bd6b,
                0x5be0cd19137e2179,
            ];
            aarch64::sha512_compress_ce(&mut st, &[blk]);
            let got: Vec<u8> = st.iter().flat_map(|w| w.to_be_bytes()).collect();
            assert_eq!(
                got,
                hex(concat!(
                    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a",
                    "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
                ))
            );
        } else {
            eprintln!("SHA-512 extension absent: SHA-512 part skipped");
        }
    }

    /// aarch64 Keccak: single state (SHA-3 instructions, and the plain NEON
    /// fallback) and eight states, against the portable permutation; plus the
    /// known first lane of Keccak-f[1600] on the zero state.
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    #[test]
    #[allow(unsafe_code)]
    fn keccak_aarch64_matches_portable() {
        use super::aarch64::keccak_sha3;
        let mut x = 0x0123_4567_89ab_cdefu64;
        let mut rnd = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for sha3 in [false, true] {
            let mut z = [0u64; 25];
            // SAFETY: NEON is a baseline feature on aarch64 Linux; SHA-3 is
            // detected inside `f1600`.
            unsafe { keccak_sha3::f1600(&mut z, sha3) };
            assert_eq!(z[0], 0xF125_8F79_40E1_DDE7, "zero state, sha3 = {sha3}");
            for _ in 0..50 {
                let st: [u64; 25] = core::array::from_fn(|_| rnd());
                let (mut a, mut b) = (st, st);
                keccak::f1600_body(&mut a);
                // SAFETY: idem.
                unsafe { keccak_sha3::f1600(&mut b, sha3) };
                assert_eq!(a, b, "sha3 = {sha3}");
            }
            let st: [[u64; 8]; 25] = core::array::from_fn(|_| core::array::from_fn(|_| rnd()));
            let mut v = st;
            // SAFETY: idem.
            unsafe { keccak_sha3::f1600_x8(&mut v, sha3) };
            for i in 0..8 {
                let mut one: [u64; 25] = core::array::from_fn(|j| st[j][i]);
                keccak::f1600_body(&mut one);
                let got: [u64; 25] = core::array::from_fn(|j| v[j][i]);
                assert_eq!(one, got, "x8 lane {i}, sha3 = {sha3}");
            }
        }
        let mut a = [7u64; 25];
        let mut b = a;
        super::keccak_f1600(&mut a);
        keccak::f1600_body(&mut b);
        assert_eq!(a, b, "dispatched permutation");
    }

    /// aarch64 AES and POLYVAL kernels on official vectors: FIPS 197
    /// appendix C (AES-128 / 192 / 256 encryption and decryption) and
    /// RFC 8452 appendix A (POLYVAL of two blocks). The bit-for-bit comparison
    /// with the portable code is in `cipher::aes` and `mac::polyval`.
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    #[test]
    #[allow(unsafe_code)]
    fn aes_polyval_ce_official_vectors() {
        use super::aarch64::{self, aes_ce, polyval_pmull};
        if !aarch64::has_aes() {
            eprintln!("AES / PMULL extension absent: test skipped");
            return;
        }
        let pt: [u8; 16] = hex("00112233445566778899aabbccddeeff").try_into().unwrap();
        for (klen, ct) in [
            (16usize, "69c4e0d86a7b0430d8cdb78070b4c55a"),
            (24, "dda97ca4864cdfe06eaf70a0ec0d7191"),
            (32, "8ea2b7ca516745bfeafc49904b496089"),
        ] {
            let key: Vec<u8> = (0..klen as u8).collect();
            let rounds = klen / 4 + 6;
            let mut rk = [[0u8; 16]; 15];
            // SAFETY: FEAT_AES detected above (`has_aes`).
            assert!(unsafe { aes_ce::expand_key(&key, &mut rk) });
            let mut b = [pt; 3];
            // SAFETY: idem.
            unsafe { aes_ce::encrypt(&rk, rounds, &mut b) };
            assert_eq!(b[2].to_vec(), hex(ct), "AES-{}", klen * 8);
            // SAFETY: idem.
            let dk = unsafe { aes_ce::dec_keys(&rk, rounds) };
            // SAFETY: idem.
            unsafe { aes_ce::decrypt(&dk, rounds, &mut b) };
            assert_eq!(b, [pt; 3], "AES-{} decryption", klen * 8);
        }
        let h: [u8; 16] = hex("25629347589242761d31f826ba4b757b").try_into().unwrap();
        let x1: [u8; 16] = hex("4f4f95668c83dfb6401762bb2d01a262").try_into().unwrap();
        let x2: [u8; 16] = hex("d1a24ddd2721d006bbe45f20d3c9f362").try_into().unwrap();
        let hw = u128::from_le_bytes(h);
        // SAFETY: FEAT_PMULL detected above (`has_aes`).
        let pow = unsafe { polyval_pmull::powers((hw as u64, (hw >> 64) as u64)) };
        let mut s = (0u64, 0u64);
        // SAFETY: idem.
        unsafe { polyval_pmull::blocks(&pow, &mut s, &[x1, x2], false) };
        let out = (u128::from(s.1) << 64 | u128::from(s.0)).to_le_bytes();
        assert_eq!(out.to_vec(), hex("f7a3b47b846119fae5b7866cf5e5b77e"));
    }
}
