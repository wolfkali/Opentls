//! POLYVAL (RFC 8452) and GHASH (NIST SP 800-38D), in constant time.
//!
//! The GF(2^128) product is computed with 64-bit integer multiplications on
//! "holey" operands (one bit in four), BearSSL's method (`ghash_ctmul64`):
//! no table, no data-dependent branch. GHASH is derived from POLYVAL via the
//! RFC 8452 appendix A relation (byte-order reversal).
//!
//! Implementation choice (§1.7): BearSSL `ghash_ctmul64` (Pornin), portable
//! constant-time state of the art; 3-product 64-bit Karatsuba per block.
//! Rejected: 4-block aggregation with `H²…H⁴` (one reduction per group) — no
//! measured gain, the cost is in `bmul64`'s 96 integer multiplications per
//! block, not the reduction; 4- or 8-bit tables (portable OpenSSL C: cache
//! leak), bitwise multiplication (slow). Checked by `examples/ct_audit`.
//!
//! **Hardware paths** (chosen once, `arch::clmul_impl`): PCLMULQDQ (groups
//! of 8 blocks) and AVX-512 VPCLMULQDQ (groups of 16), aggregating with the
//! powers `H₁ … H₁₆` precomputed at key setup and a single reduction per
//! group (see `arch::x86_64::polyval_clmul`); bit-for-bit identical to the
//! portable version above, which remains the reference and the fallback.
//!
//! Tests: `tests/aes_aead.rs` (via AES-GCM-SIV);
//! `arch::tests::polyval_hw_matches_portable_bit_for_bit`; constant time:
//! `examples/ct_audit` (sections `ghash`, `ghash-zero`).

use crate::arch::{self, ClmulImpl, PolyvalPowers};
use crate::sys::zeroize;

/// Carry-less product of two 64-bit words, truncated to the low 64 bits.
#[inline(always)]
const fn bmul64(x: u64, y: u64) -> u64 {
    const M0: u64 = 0x1111_1111_1111_1111;
    const M1: u64 = 0x2222_2222_2222_2222;
    const M2: u64 = 0x4444_4444_4444_4444;
    const M3: u64 = 0x8888_8888_8888_8888;
    let (x0, x1, x2, x3) = (x & M0, x & M1, x & M2, x & M3);
    let (y0, y1, y2, y3) = (y & M0, y & M1, y & M2, y & M3);
    let z0 = x0.wrapping_mul(y0) ^ x1.wrapping_mul(y3) ^ x2.wrapping_mul(y2) ^ x3.wrapping_mul(y1);
    let z1 = x0.wrapping_mul(y1) ^ x1.wrapping_mul(y0) ^ x2.wrapping_mul(y3) ^ x3.wrapping_mul(y2);
    let z2 = x0.wrapping_mul(y2) ^ x1.wrapping_mul(y1) ^ x2.wrapping_mul(y0) ^ x3.wrapping_mul(y3);
    let z3 = x0.wrapping_mul(y3) ^ x1.wrapping_mul(y2) ^ x2.wrapping_mul(y1) ^ x3.wrapping_mul(y0);
    (z0 & M0) | (z1 & M1) | (z2 & M2) | (z3 & M3)
}

/// `dot(a, b) = a · b · x^-128 mod P(x)` (POLYVAL), little-endian
/// representation (`lo`, `hi`).
#[inline]
fn polyval_mul(x: (u64, u64), h: (u64, u64)) -> (u64, u64) {
    let (h0, h1) = h;
    let (h0r, h1r) = (h0.reverse_bits(), h1.reverse_bits());
    let (h2, h2r) = (h0 ^ h1, h0r ^ h1r);
    let (y0, y1) = x;
    let (y0r, y1r) = (y0.reverse_bits(), y1.reverse_bits());
    let (y2, y2r) = (y0 ^ y1, y0r ^ y1r);

    let z0 = bmul64(y0, h0);
    let z1 = bmul64(y1, h1);
    let mut z2 = bmul64(y2, h2);
    let mut z0h = bmul64(y0r, h0r);
    let mut z1h = bmul64(y1r, h1r);
    let mut z2h = bmul64(y2r, h2r);
    z2 ^= z0 ^ z1;
    z2h ^= z0h ^ z1h;
    z0h = z0h.reverse_bits() >> 1;
    z1h = z1h.reverse_bits() >> 1;
    z2h = z2h.reverse_bits() >> 1;

    let v0 = z0;
    let mut v1 = z0h ^ z2;
    let mut v2 = z1 ^ z2h;
    let mut v3 = z1h;

    // Montgomery reduction modulo x^128 + x^127 + x^126 + x^121 + 1.
    v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7);
    v1 ^= (v0 << 63) ^ (v0 << 62) ^ (v0 << 57);
    v3 ^= v1 ^ (v1 >> 1) ^ (v1 >> 2) ^ (v1 >> 7);
    v2 ^= (v1 << 63) ^ (v1 << 62) ^ (v1 << 57);
    (v2, v3)
}

/// `u128` → (high, low).
#[inline(always)]
fn split(x: u128) -> (u64, u64) {
    (x as u64, (x >> 64) as u64)
}

/// (high, low) → `u128`.
#[inline(always)]
fn join(x: (u64, u64)) -> u128 {
    u128::from(x.0) | (u128::from(x.1) << 64)
}

/// Multiplication by `x` in the POLYVAL convention (`mulX_POLYVAL`).
#[inline]
fn mul_x_polyval(v: u128) -> u128 {
    // 128-bit mask (all ones if bit 127 is set).
    let mask = 0u128.wrapping_sub(v >> 127);
    (v << 1) ^ (mask & 0xc200_0000_0000_0000_0000_0000_0000_0001)
}

/// Hardware key powers and selected implementation.
#[derive(Clone)]
struct HwKey {
    /// Implementation (PCLMULQDQ or VPCLMULQDQ).
    imp: ClmulImpl,
    /// `H₁₆ … H₁` (secret, wiped on `Drop`).
    pow: PolyvalPowers,
}

/// POLYVAL accumulator (RFC 8452 §3).
#[derive(Clone)]
pub(crate) struct Polyval {
    /// Key `H` (secret).
    h: (u64, u64),
    /// Accumulator.
    s: (u64, u64),
    /// Hardware path, if any.
    hw: Option<Box<HwKey>>,
}

impl Polyval {
    /// Creates an accumulator for key `h` (16 bytes).
    #[must_use]
    pub(crate) fn new(h: &[u8; 16]) -> Self {
        Self::from_key(split(u128::from_le_bytes(*h)), arch::clmul_impl())
    }

    /// Accumulator for key `h` (POLYVAL words) and implementation `imp`; the
    /// powers `Hᵢ = dot(Hᵢ₋₁, H)` are precomputed (via PCLMULQDQ) for a
    /// hardware path.
    fn from_key(h: (u64, u64), imp: ClmulImpl) -> Self {
        let hw = arch::polyval_powers_hw(imp, h).map(|pow| Box::new(HwKey { imp, pow }));
        Self { h, s: (0, 0), hw }
    }

    /// Absorbs blocks, bytes as-is (`be` false) or reversed (GHASH).
    fn absorb(&mut self, blocks: &[[u8; 16]], be: bool) {
        absorb_into(self.h, self.hw.as_deref(), &mut self.s, blocks, be);
    }

    /// Absorbs full 16-byte blocks.
    pub(crate) fn update_blocks(&mut self, blocks: &[[u8; 16]]) {
        self.absorb(blocks, false);
    }

    /// Absorbs `data`, zero-padded to a multiple of 16.
    pub(crate) fn update_padded(&mut self, data: &[u8]) {
        let (blocks, tail) = data.as_chunks::<16>();
        self.update_blocks(blocks);
        if !tail.is_empty() {
            let mut last = [0u8; 16];
            crate::util::copy_at(&mut last, 0, tail);
            self.update_blocks(core::slice::from_ref(&last));
        }
    }

    /// Current value of the accumulator.
    #[must_use]
    pub(crate) fn finalize(self) -> [u8; 16] {
        join(self.s).to_le_bytes()
    }
}

/// Absorbs `blocks` into the accumulator `s` with key `h` (hardware powers
/// `hw` if any), bytes as-is (`be` false) or reversed (GHASH).
fn absorb_into(
    h: (u64, u64),
    hw: Option<&HwKey>,
    s: &mut (u64, u64),
    blocks: &[[u8; 16]],
    be: bool,
) {
    if let Some(k) = hw {
        arch::polyval_hw(k.imp, &k.pow, s, blocks, be);
        return;
    }
    for b in blocks {
        let x = split(if be {
            u128::from_be_bytes(*b)
        } else {
            u128::from_le_bytes(*b)
        });
        *s = polyval_mul((s.0 ^ x.0, s.1 ^ x.1), h);
    }
}

/// GHASH accumulator (SP 800-38D §6.4).
#[derive(Clone)]
pub(crate) struct GHash(Polyval);

impl GHash {
    /// Creates an accumulator for key `h` (= E_K(0^128)).
    #[must_use]
    pub(crate) fn new(h: &[u8; 16]) -> Self {
        Self::with_impl(h, arch::clmul_impl())
    }

    /// Accumulator for implementation `imp`.
    pub(crate) fn with_impl(h: &[u8; 16], imp: ClmulImpl) -> Self {
        let hp = mul_x_polyval(u128::from_be_bytes(*h));
        Self(Polyval::from_key(split(hp), imp))
    }

    /// Absorbs full 16-byte blocks.
    pub(crate) fn update_blocks(&mut self, blocks: &[[u8; 16]]) {
        self.0.absorb(blocks, true);
    }

    /// Hardware key powers and accumulator, for a stitched GCM path
    /// (`BlockCipher::gcm_seal_stitched`); `None` without a hardware path.
    pub(crate) fn stitch_parts(&mut self) -> Option<(&PolyvalPowers, &mut (u64, u64))> {
        let Polyval { s, hw, .. } = &mut self.0;
        hw.as_deref().map(|k| (&k.pow, s))
    }

    /// Absorbs `data`, zero-padded to a multiple of 16.
    pub(crate) fn update_padded(&mut self, data: &[u8]) {
        let (blocks, tail) = data.as_chunks::<16>();
        self.update_blocks(blocks);
        if !tail.is_empty() {
            let mut last = [0u8; 16];
            crate::util::copy_at(&mut last, 0, tail);
            self.update_blocks(core::slice::from_ref(&last));
        }
    }

    /// Current value of the accumulator.
    #[must_use]
    pub(crate) fn finalize(self) -> [u8; 16] {
        join(self.0.s).to_be_bytes()
    }

    /// `GHASH(H, A, C)` of the GCM construction (AAD and ciphertext each
    /// zero-padded, then the lengths block) from a fresh accumulator, using
    /// this key without cloning its precomputed powers (batch API,
    /// `crate::batch`). `self` is left unchanged.
    pub(crate) fn gcm_digest(&self, aad: &[u8], ct: &[u8]) -> [u8; 16] {
        let Polyval { h, hw, .. } = &self.0;
        let mut s = (0u64, 0u64);
        for data in [aad, ct] {
            let (blocks, tail) = data.as_chunks::<16>();
            absorb_into(*h, hw.as_deref(), &mut s, blocks, true);
            if !tail.is_empty() {
                let mut last = [0u8; 16];
                crate::util::copy_at(&mut last, 0, tail);
                absorb_into(
                    *h,
                    hw.as_deref(),
                    &mut s,
                    core::slice::from_ref(&last),
                    true,
                );
            }
        }
        let mut len_block = [0u8; 16];
        crate::util::copy_at(&mut len_block, 0, &((aad.len() as u64) << 3).to_be_bytes());
        crate::util::copy_at(&mut len_block, 8, &((ct.len() as u64) << 3).to_be_bytes());
        absorb_into(
            *h,
            hw.as_deref(),
            &mut s,
            core::slice::from_ref(&len_block),
            true,
        );
        join(s).to_be_bytes()
    }
}

impl Drop for Polyval {
    fn drop(&mut self) {
        let mut w = [self.h.0, self.h.1, self.s.0, self.s.1];
        zeroize(&mut w);
        self.h = (0, 0);
        self.s = (0, 0);
        if let Some(k) = &mut self.hw {
            zeroize(k.pow.as_flattened_mut());
        }
    }
}

impl core::fmt::Debug for Polyval {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Polyval { .. }")
    }
}

impl core::fmt::Debug for GHash {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("GHash { .. }")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PCLMULQDQ and VPCLMULQDQ paths (if present on this CPU) are bit-for-bit
    /// identical to the portable computation, for POLYVAL and GHASH, on lengths
    /// covering groups of 16, of 8 and a remainder, over several successive
    /// calls.
    #[test]
    fn hardware_matches_portable_bit_for_bit() {
        let mut imps = Vec::new();
        #[cfg(target_arch = "x86_64")]
        {
            let pcl = std::is_x86_feature_detected!("pclmulqdq")
                && std::is_x86_feature_detected!("ssse3")
                && std::is_x86_feature_detected!("sse4.1");
            if pcl {
                imps.push(ClmulImpl::Pclmul);
            }
            if pcl
                && std::is_x86_feature_detected!("avx2")
                && std::is_x86_feature_detected!("avx512f")
                && std::is_x86_feature_detected!("avx512bw")
                && std::is_x86_feature_detected!("vpclmulqdq")
            {
                imps.push(ClmulImpl::Vpclmul512);
            }
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
        {
            imps.push(ClmulImpl::Pmull);
        }
        let mut st = 0x2545_f491_4f6c_dd1du64;
        let mut rnd = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st as u8
        };
        for _ in 0..8 {
            let key: [u8; 16] = core::array::from_fn(|_| rnd());
            for n in (0..=40usize).chain([47, 48, 49, 100, 257]) {
                let data: Vec<[u8; 16]> = (0..n).map(|_| core::array::from_fn(|_| rnd())).collect();
                let cut = n / 3;
                let (a, b) = data.split_at(cut);
                let mut pv =
                    Polyval::from_key(split(u128::from_le_bytes(key)), ClmulImpl::Portable);
                let mut gh = GHash::with_impl(&key, ClmulImpl::Portable);
                for part in [a, b] {
                    pv.update_blocks(part);
                    gh.update_blocks(part);
                }
                let (want_p, want_g) = (pv.finalize(), gh.finalize());
                for imp in &imps {
                    let mut pv = Polyval::from_key(split(u128::from_le_bytes(key)), *imp);
                    let mut gh = GHash::with_impl(&key, *imp);
                    for part in [a, b] {
                        pv.update_blocks(part);
                        gh.update_blocks(part);
                    }
                    assert_eq!(pv.finalize(), want_p, "{imp:?} POLYVAL, {n} blocks");
                    assert_eq!(gh.finalize(), want_g, "{imp:?} GHASH, {n} blocks");
                }
            }
        }
    }
}
