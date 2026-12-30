//! Poly1305 (RFC 8439 §2.5), arithmetic modulo 2^130 − 5 in three limbs of
//! 44/44/42 bits with 128-bit products, in constant time (final reduction by
//! masks, no data-dependent branch).
//!
//! Implementation choice (§1.7): "donna-64" scheme (A. Moon), the same as
//! libsodium, BoringSSL and the verified HACL* version; final reduction by
//! masks; **4 blocks per Horner step** with precomputed `r², r³, r⁴`
//! (independent products, one reduction per group).
//!
//! **Vector path** (chosen once, `arch::poly1305_impl`): AVX-512 IFMA,
//! 8 Horner lanes in `r⁸` (`arch::x86_64::poly1305_ifma`), for messages of
//! at least [`HW_MIN_BLOCKS`] blocks; on aarch64, NEON in 26-bit limbs, 8
//! blocks per reduction (`arch::aarch64::poly1305_neon`), same threshold. The
//! tag is identical to the portable version, which remains the reference and
//! the fallback.
//!
//! Tests: through the AEAD, `tests/chacha_poly.rs`
//! (`chacha20poly1305_matches_cryptography`);
//! `tests::ifma_matches_portable_bit_for_bit`,
//! `tests::vector_kernel_every_block_count`,
//! `tests::vector_final_carry_edge_cases`; constant time:
//! `examples/ct_audit` (section `poly1305`).

use crate::arch::{self, Poly1305Impl};
use crate::ct;
use crate::sys::zeroize;
use crate::util::copy_at;

/// 44-bit mask (poly1305-donna 44/44/42 representation).
const M44: u64 = 0xfff_ffff_ffff;
/// 42-bit mask.
const M42: u64 = 0x3ff_ffff_ffff;

/// Block count from which the vector path is used (below it, computing the
/// powers `r⁵ … r⁸` and recombining the lanes costs more than it saves).
const HW_MIN_BLOCKS: usize = 32;

/// Unreduced product `h·r` (three 128-bit sums), `p = [r₀, r₁, r₂,
/// 20·r₁, 20·r₂]` (folding of `2¹³⁰ ≡ 5`, shifted by the 44/44/42
/// representation).
#[inline(always)]
fn mul_wide(h: [u64; 3], p: [u64; 5]) -> [u128; 3] {
    let [h0, h1, h2] = h.map(u128::from);
    let [r0, r1, r2, s1, s2] = p.map(u128::from);
    [
        h0 * r0 + h1 * s2 + h2 * s1,
        h0 * r1 + h1 * r0 + h2 * s2,
        h0 * r2 + h1 * r1 + h2 * r0,
    ]
}

/// Carry propagation of an unreduced product to 44/44/42 bits (partial
/// reduction: `h₀ < 2⁴⁴`, `h₁ < 2⁴⁴ + 2¹⁴`, `h₂ < 2⁴²`).
#[inline(always)]
fn carry(d: [u128; 3]) -> [u64; 3] {
    let [d0, mut d1, mut d2] = d;
    let c = (d0 >> 44) as u64;
    let mut h0 = d0 as u64 & M44;
    d1 += u128::from(c);
    let c = (d1 >> 44) as u64;
    let mut h1 = d1 as u64 & M44;
    d2 += u128::from(c);
    let c = (d2 >> 42) as u64;
    let h2 = d2 as u64 & M42;
    h0 += c * 5;
    let c = h0 >> 44;
    h0 &= M44;
    h1 += c;
    [h0, h1, h2]
}

/// Reduced `h·r` (computing powers of `r`).
fn mul_reduce(h: [u64; 3], r: [u64; 3], s: [u64; 2]) -> [u64; 3] {
    carry(mul_wide(h, [r[0], r[1], r[2], s[0], s[1]]))
}

/// Poly1305 one-time authenticator (32-byte key = r ‖ s).
///
/// **A key must never be used for two messages.**
#[derive(Clone)]
pub(crate) struct Poly1305 {
    /// Clamped key `r`, in 44/44/42 bits (secret).
    r: [u64; 3],
    /// Precomputed `20·r₁`, `20·r₂` (folding of `2¹³⁰ ≡ 5`, shifted by 2 bits
    /// by the 44/44/42 representation).
    s: [u64; 2],
    /// Powers `r², r³, r⁴` (44/44/42 bits, secret) and their `20·rᵢ`
    /// multiples: 4 blocks per Horner step.
    pow: [[u64; 5]; 3],
    /// Key `s` added at the end (secret).
    pad: [u64; 2],
    /// Accumulator `h`.
    h: [u64; 3],
    /// Pending block.
    buf: [u8; 16],
    /// Pending bytes.
    buffered: usize,
    /// Selected implementation.
    imp: Poly1305Impl,
}

impl Poly1305 {
    /// Creates a context with the one-time key `key`.
    #[must_use]
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        let (r, [p0, p1]) = clamp(key);
        let [r0, r1, r2] = r;
        let sr = [r1 * (5 << 2), r2 * (5 << 2)];
        let r2p = mul_reduce([r0, r1, r2], r, sr);
        let r3p = mul_reduce(r2p, r, sr);
        let r4p = mul_reduce(r3p, r, sr);
        let with_s = |x: [u64; 3]| [x[0], x[1], x[2], x[1] * (5 << 2), x[2] * (5 << 2)];
        Self {
            r,
            s: sr,
            pow: [with_s(r2p), with_s(r3p), with_s(r4p)],
            pad: [p0, p1],
            h: [0; 3],
            buf: [0; 16],
            buffered: 0,
            imp: arch::poly1305_impl(),
        }
    }

    /// Context forced onto one implementation (equality tests).
    #[cfg(test)]
    fn with_impl(key: &[u8; 32], imp: Poly1305Impl) -> Self {
        Self {
            imp,
            ..Self::new(key)
        }
    }

    /// Powers `r¹ … r⁸`, then `r¹⁶`, with their `20·rᵢ` multiples (vector
    /// path; secret, to be wiped by the caller).
    fn powers8(&self) -> [[u64; 5]; 9] {
        let with_s = |x: [u64; 3]| [x[0], x[1], x[2], x[1] * (5 << 2), x[2] * (5 << 2)];
        let [r0, r1, r2] = self.r;
        let mut out = [[0u64; 5]; 9];
        let mut x = [r0, r1, r2];
        let mut r8 = x;
        for slot in out.iter_mut().take(8) {
            *slot = with_s(x);
            r8 = x;
            x = mul_reduce(x, self.r, self.s);
        }
        // r¹⁶ = r⁸ · r⁸.
        let mut r16 = mul_reduce(r8, r8, [r8[1] * (5 << 2), r8[2] * (5 << 2)]);
        if let Some(slot) = out.get_mut(8) {
            *slot = with_s(r16);
        }
        zeroize(&mut x);
        zeroize(&mut r8);
        zeroize(&mut r16);
        out
    }

    /// Processes 16-byte blocks; `hibit` is 2^40 (bit 128) for a full block,
    /// 0 for the last block already padded with `0x01`.
    ///
    /// In groups of 4 blocks, 4-step Horner:
    /// `h ← (h + m₁)·r⁴ + m₂·r³ + m₃·r² + m₄·r` — four independent products
    /// (instruction-level parallelism) and a single reduction, instead of four
    /// chained products and reductions ("multi-block" poly1305-donna technique,
    /// OpenSSL, BoringSSL). Bounds: input limbs < 2⁴⁵, each term < 2⁹⁵, sum of
    /// 4 products < 2⁹⁸.
    #[inline]
    fn blocks(&mut self, mut blocks: &[[u8; 16]], hibit: u64) {
        if hibit != 0 && blocks.len() >= HW_MIN_BLOCKS && self.imp != Poly1305Impl::Portable {
            let mut pow = self.powers8();
            let (h, n) = arch::poly1305_hw(self.imp, self.h, &pow, blocks);
            zeroize(pow.as_flattened_mut());
            if n > 0 {
                self.h = carry(h.map(u128::from));
                blocks = blocks.get(n..).unwrap_or(&[]);
            }
        }
        let [r0, r1, r2] = self.r;
        let [s1, s2] = self.s;
        let mut h = self.h;
        let limbs = |b: &[u8; 16]| -> [u64; 3] {
            let (w, _) = b.as_chunks::<8>();
            let (t0, t1) = match w {
                [a, c] => (u64::from_le_bytes(*a), u64::from_le_bytes(*c)),
                _ => (0, 0),
            };
            [
                t0 & M44,
                ((t0 >> 44) | (t1 << 20)) & M44,
                ((t1 >> 24) & M42) | hibit,
            ]
        };
        let (quads, rest) = blocks.as_chunks::<4>();
        let one = [r0, r1, r2, s1, s2];
        let [p2, p3, p4] = self.pow;
        for q in quads {
            let [b1, b2, b3, b4] = q;
            let m1 = limbs(b1);
            let x1 = [h[0] + m1[0], h[1] + m1[1], h[2] + m1[2]];
            let mut d = mul_wide(x1, p4);
            for (m, p) in [(limbs(b2), p3), (limbs(b3), p2), (limbs(b4), one)] {
                let e = mul_wide(m, p);
                d = [d[0] + e[0], d[1] + e[1], d[2] + e[2]];
            }
            h = carry(d);
        }
        for b in rest {
            let m = limbs(b);
            let x = [h[0] + m[0], h[1] + m[1], h[2] + m[2]];
            h = carry(mul_wide(x, one));
        }
        self.h = h;
    }

    /// Feeds data.
    pub(crate) fn update(&mut self, mut data: &[u8]) {
        if self.buffered != 0 {
            let n = copy_at(&mut self.buf, self.buffered, data);
            self.buffered += n;
            data = data.get(n..).unwrap_or(&[]);
            if self.buffered < 16 {
                return;
            }
            let b = self.buf;
            self.blocks(core::slice::from_ref(&b), 1 << 40);
            self.buffered = 0;
        }
        let (blocks, tail) = data.as_chunks::<16>();
        self.blocks(blocks, 1 << 40);
        self.buffered = copy_at(&mut self.buf, 0, tail);
    }

    /// Pads with zeros up to the next 16-byte boundary (RFC 8439 AEAD
    /// construction).
    pub(crate) fn pad16(&mut self) {
        if self.buffered != 0 {
            let zeros = [0u8; 16];
            self.update(zeros.get(self.buffered..).unwrap_or(&[]));
        }
    }

    /// Finishes and returns the 16-byte tag.
    #[must_use]
    pub(crate) fn finalize(mut self) -> [u8; 16] {
        if self.buffered != 0 {
            let mut last = [0u8; 16];
            copy_at(&mut last, 0, self.buf.get(..self.buffered).unwrap_or(&[]));
            if let Some(b) = last.get_mut(self.buffered) {
                *b = 1;
            }
            self.blocks(core::slice::from_ref(&last), 0);
        }
        tag_from_limbs(self.h, self.pad)
    }
}

/// Clamped `r` of `key` as `[r₀, r₁, r₂, 20·r₁, 20·r₂]` (44/44/42 bits) and
/// the pad `s` (batch API, `crate::batch`: one lane per message). Secret:
/// the caller wipes both.
pub(crate) fn key_limbs(key: &[u8; 32]) -> ([u64; 5], [u64; 2]) {
    let ([r0, r1, r2], pad) = clamp(key);
    ([r0, r1, r2, r1 * (5 << 2), r2 * (5 << 2)], pad)
}

/// Clamped `r` (RFC 8439 §2.5, 44/44/42-bit limbs) and pad `s` of `key`.
fn clamp(key: &[u8; 32]) -> ([u64; 3], [u64; 2]) {
    let (k, _) = key.as_chunks::<8>();
    let [t0, t1, p0, p1] = match k {
        [a, b, c, d] => [
            u64::from_le_bytes(*a),
            u64::from_le_bytes(*b),
            u64::from_le_bytes(*c),
            u64::from_le_bytes(*d),
        ],
        _ => [0; 4],
    };
    let r0 = t0 & 0xffc_0fff_ffff;
    let r1 = ((t0 >> 44) | (t1 << 20)) & 0xfff_ffc0_ffff;
    let r2 = (t1 >> 24) & 0x00f_ffff_fc0f;
    ([r0, r1, r2], [p0, p1])
}

/// Tag from an accumulator `h` (limbs as left by a Horner step, < 2⁴⁵) and
/// the pad: canonical reduction mod `2¹³⁰ − 5`, then `+ s mod 2¹²⁸`.
pub(crate) fn tag_from_limbs(h: [u64; 3], pad: [u64; 2]) -> [u8; 16] {
    {
        let [mut h0, mut h1, mut h2] = h;

        // Full carry propagation.
        let mut c = h1 >> 44;
        h1 &= M44;
        h2 += c;
        c = h2 >> 42;
        h2 &= M42;
        h0 += c * 5;
        c = h0 >> 44;
        h0 &= M44;
        h1 += c;
        c = h1 >> 44;
        h1 &= M44;
        h2 += c;
        c = h2 >> 42;
        h2 &= M42;
        h0 += c * 5;
        c = h0 >> 44;
        h0 &= M44;
        h1 += c;

        // g = h + 5 − 2^130; keep g if h ≥ p, else h (branchless).
        let mut g0 = h0 + 5;
        c = g0 >> 44;
        g0 &= M44;
        let mut g1 = h1 + c;
        c = g1 >> 44;
        g1 &= M44;
        let g2 = (h2 + c).wrapping_sub(1 << 42);
        let use_g = ct::mask_u64((g2 >> 63) ^ 1);
        h0 = ct::select_u64(use_g, h0, g0);
        h1 = ct::select_u64(use_g, h1, g1);
        h2 = ct::select_u64(use_g, h2, g2 & M42);

        // h + s mod 2^128.
        let [p0, p1] = pad;
        h0 += p0 & M44;
        c = h0 >> 44;
        h0 &= M44;
        h1 += (((p0 >> 44) | (p1 << 20)) & M44) + c;
        c = h1 >> 44;
        h1 &= M44;
        h2 += ((p1 >> 24) & M42) + c;
        h2 &= M42;

        let lo = h0 | (h1 << 44);
        let hi = (h1 >> 20) | (h2 << 24);
        let mut tag = [0u8; 16];
        copy_at(&mut tag, 0, &lo.to_le_bytes());
        copy_at(&mut tag, 8, &hi.to_le_bytes());
        tag
    }
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        zeroize(&mut self.r);
        zeroize(self.pow.as_flattened_mut());
        zeroize(&mut self.s);
        zeroize(&mut self.pad);
        zeroize(&mut self.h);
        zeroize(&mut self.buf);
    }
}

impl core::fmt::Debug for Poly1305 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Poly1305 { .. }")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Vector implementations usable on this CPU.
    fn vector_impls() -> Vec<Poly1305Impl> {
        #[allow(unused_mut)]
        let mut imps = Vec::new();
        #[cfg(target_arch = "x86_64")]
        {
            if std::is_x86_feature_detected!("avx512f")
                && std::is_x86_feature_detected!("avx512ifma")
            {
                imps.push(Poly1305Impl::Ifma);
            }
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if std::arch::is_aarch64_feature_detected!("neon") {
            imps.push(Poly1305Impl::Neon);
        }
        imps
    }

    /// The vector kernel called directly (no length threshold) for every
    /// block count from 0 to 41, on extreme keys, blocks and starting
    /// accumulators (every limb full, `h` just below and above `p`), gives the
    /// portable tag.
    #[test]
    fn vector_kernel_every_block_count() {
        // r: all clamped bits set, zero, one, single high bits, alternating.
        let mut keys = vec![[0xffu8; 32], [0; 32], [0x55; 32], [0xaa; 32]];
        for i in [0usize, 7, 8, 15] {
            let mut k = [0u8; 32];
            k[i] = 0x0c;
            keys.push(k);
        }
        let mut one = [0u8; 32];
        one[0] = 1;
        keys.push(one);
        // Starting accumulators within the bounds left by `carry`.
        let starts = [
            [0, 0, 0],
            [M44, M44 + (1 << 14) - 1, M42],
            [M44 - 5, M44, M42], // p − 1
            [M44 - 4, M44, M42], // p
            [M44 - 3, M44, M42], // p + 1
            [0, 1 << 44, 0],
        ];
        let mix: Vec<[u8; 16]> = (0..41u8)
            .map(|i| core::array::from_fn(|j| (i ^ j as u8).wrapping_mul(0x9d).wrapping_add(i)))
            .collect();
        let patterns = [
            vec![[0xffu8; 16]; 41],
            vec![[0u8; 16]; 41],
            (0..41).map(|i| [[0xff, 0][i % 2]; 16]).collect(),
            (0..41).map(|i| [[0, 0xff][i % 2]; 16]).collect(),
            mix,
        ];
        for imp in vector_impls() {
            for key in &keys {
                for h in starts {
                    for data in &patterns {
                        for n in 0..=data.len() {
                            let blocks = &data[..n];
                            let mut want = Poly1305::with_impl(key, Poly1305Impl::Portable);
                            want.h = h;
                            want.blocks(blocks, 1 << 40);
                            let mut got = Poly1305::with_impl(key, Poly1305Impl::Portable);
                            let pow = got.powers8();
                            let (x, done) = arch::poly1305_hw(imp, h, &pow, blocks);
                            assert_eq!(done, n - n % 8);
                            got.h = if done == 0 {
                                x
                            } else {
                                carry(x.map(u128::from))
                            };
                            got.blocks(&blocks[done..], 1 << 40);
                            assert_eq!(got.finalize(), want.finalize(), "{imp:?} {n} {key:x?}");
                        }
                    }
                }
            }
        }
    }

    /// Final sums sweeping across `p = 2¹³⁰ − 5` and `2¹³⁰`, with the expected
    /// tag computed by hand: with `r = 1` and `s = 0` the tag is the sum of the
    /// blocks (bit 128 included) mod `p`, mod `2¹²⁸`. 63 all-ones blocks sum to
    /// `63·(2¹²⁹ − 1) ≡ 2¹²⁹ + 92`; the last block `2¹²⁸ − 1 − k` brings the
    /// total to `2¹³⁰ + 91 − k`.
    #[test]
    fn vector_final_carry_edge_cases() {
        let mut key = [0u8; 32];
        key[0] = 1;
        let mut imps = vector_impls();
        imps.push(Poly1305Impl::Portable);
        for imp in imps {
            for k in 0..=200u128 {
                let mut data = vec![0xffu8; 1024];
                data[1008..].copy_from_slice(&(u128::MAX - k).to_le_bytes());
                // Total − p = 96 − k if that is not negative.
                let want = 96u128
                    .checked_sub(k)
                    .unwrap_or_else(|| 91u128.wrapping_sub(k));
                let mut p = Poly1305::with_impl(&key, imp);
                p.update(&data);
                assert_eq!(u128::from_le_bytes(p.finalize()), want, "{imp:?} k={k}");
            }
        }
    }

    /// AVX-512 IFMA or NEON (if present on this CPU): tag identical to the
    /// portable version, for lengths around the thresholds and splits across
    /// several calls.
    #[test]
    fn ifma_matches_portable_bit_for_bit() {
        let imps = vector_impls();
        let mut st = 0x0bad_5eed_1234_9876u64;
        let mut rnd = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st as u8
        };
        for _ in 0..20 {
            // Random keys, plus maximal r and s (limb bounds).
            let mut keys = vec![[0xffu8; 32]];
            keys.push(core::array::from_fn(|_| rnd()));
            for key in keys {
                for len in [
                    0usize, 16, 511, 512, 513, 527, 1000, 4096, 4111, 16384, 16399,
                ] {
                    let data: Vec<u8> = (0..len).map(|_| rnd()).collect();
                    let cut = len / 5 + 3;
                    let run = |imp| {
                        let mut p = Poly1305::with_impl(&key, imp);
                        let (a, b) = data.split_at(cut.min(len));
                        p.update(a);
                        p.update(b);
                        p.finalize()
                    };
                    let want = run(Poly1305Impl::Portable);
                    for imp in &imps {
                        assert_eq!(run(*imp), want, "{imp:?} {len} bytes");
                    }
                }
                // Single call, chosen number of 8-block groups: 4 to 9 groups cover both
                // r¹⁶ chains with or without a leftover group; 3 groups stay below the
                // vector-path threshold (`HW_MIN_BLOCKS`).
                for groups in [3usize, 4, 5, 6, 7, 9] {
                    let data: Vec<u8> = (0..128 * groups + 5).map(|_| rnd()).collect();
                    let run = |imp| {
                        let mut p = Poly1305::with_impl(&key, imp);
                        p.update(&data);
                        p.finalize()
                    };
                    let want = run(Poly1305Impl::Portable);
                    for imp in &imps {
                        assert_eq!(run(*imp), want, "{imp:?} {groups} groupes");
                    }
                }
            }
        }
    }
}
