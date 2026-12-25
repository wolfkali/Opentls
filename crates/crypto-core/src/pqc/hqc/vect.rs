//! Vectors of `R = F2[X] / (X^n − 1)` (specification v5.1 §3.3, §3.4):
//! sampling, conversions and the sparse × dense product.
//!
//! Vectors are little-endian `u64` words (bit `i` of the vector is bit
//! `i mod 64` of word `i / 64`), which is the byte layout of the
//! reference once serialised little-endian.
//!
//! # Fixed-weight sampling (translated from `src/ref/vector.c`, v5.1.1)
//!
//! - `SampleSupport1` (`SampleFixedWeightVect$`, key generation): 24-bit
//!   candidates, rejection above `rejection_threshold_n`, Barrett reduction
//!   modulo `n`, duplicate check over all previous positions with masks.
//!   The number of XOF draws depends on the XOF output (rejections), as in
//!   the specification; nothing else does.
//! - `SampleSupport2` (`SampleFixedWeightVect`, encryption): Lemire
//!   reduction `i + ⌊r·(n−i) / 2^32⌋`, then the backwards duplicate
//!   replacement by `i`, all with masks and fixed loop bounds.
//!
//! Both produce **distinct** positions (rejection for the first; for the
//! second every later position is `> i`, so the replacement `i` is
//! fresh): the vector is the XOR of the unit vectors of its support.
//!
//! # Product (rejected alternative: the reference's dense Karatsuba)
//!
//! Every product of HQC has one operand of small fixed weight whose support
//! is known (`y`, `r2`), and one public or dense operand (`h`, `s`, `u`).
//! `a · b` is computed as `Σ_{p ∈ supp(b)} X^p · a`: each cyclic rotation
//! by the secret `p` is a barrel shifter over the doubled vector
//! `D = a ‖ a` (16 conditional shifts by public amounts `2^j`, selected by
//! masks from the bits of `n − p`), so the memory access pattern and the
//! instruction stream are independent of `p`. Cost `O(ω · 16 · n / 64)`
//! word operations; a dense Karatsuba would need a constant-time carry-less
//! multiplication, which portable Rust only offers as a slow bit-serial
//! loop, and the gain would not change the constant-time argument.

use super::{HqcParams, rd, wr};
use crate::ct::{mask_u64, select_u64};
use crate::digest::XofReader;
use crate::secret::{SecretLimbs, Wiped};
use crate::util::SliceExt;

/// Largest weight (`ω_r = ω_e` of HQC-5).
pub(super) const W_MAX: usize = 150;

/// Support of a fixed-weight vector (secret), wiped on drop.
pub(super) struct Support {
    /// Positions (`len` first entries used).
    pos: Wiped<u32, W_MAX>,
    /// Weight.
    len: usize,
}

impl Support {
    /// Positions.
    pub(super) fn positions(&self) -> &[u32] {
        self.pos.0.get(..self.len).unwrap_or_default()
    }

    /// Overwrites one position (tests only).
    #[cfg(test)]
    pub(super) fn set_for_test(&mut self, i: usize, pos: u32) {
        wr(&mut self.pos.0, i, pos);
    }
}

/// `1` if `a == b`, else `0` (values `< 2^31`).
#[inline]
fn is_equal(a: u32, b: u32) -> u32 {
    1 ^ ((a.wrapping_sub(b) | b.wrapping_sub(a)) >> 31)
}

/// `1` if `a < b`, else `0` (values `< 2^31`).
#[inline]
fn is_less(a: u32, b: u32) -> u32 {
    a.wrapping_sub(b) >> 31
}

/// `x mod n` for `x < 2^24` (Barrett, `μ = ⌊2^32 / n⌋`), constant time.
#[inline]
fn barrett(p: HqcParams, x: u32) -> u32 {
    let n = p.n() as u32;
    let q = (u64::from(x) * p.barrett_mu()) >> 32;
    let mut r = x.wrapping_sub((q as u32).wrapping_mul(n));
    let ge = (r.wrapping_sub(n) >> 31) ^ 1;
    r = r.wrapping_sub(ge.wrapping_neg() & n);
    r
}

/// `SampleSupport1` (uniform, rejection sampling).
pub(super) fn support1(p: HqcParams, xof: &mut XofReader<136>, w: usize) -> Support {
    let mut s = Support {
        pos: Wiped::new([0u32; W_MAX]),
        len: w.min(W_MAX),
    };
    let thr = p.rejection_threshold();
    let mut i = 0;
    let mut buf = Wiped::new([0u8; 3]);
    while i < s.len {
        xof.read(&mut buf.0);
        let [b0, b1, b2] = buf.0;
        let cand = u32::from(b0) | u32::from(b1) << 8 | u32::from(b2) << 16;
        let mut accept = is_less(cand, thr);
        let cand = barrett(p, cand);
        let mut found = 0;
        for &x in s.pos.0.iter().take(i) {
            found |= is_equal(x, cand);
        }
        accept &= found ^ 1;
        wr(&mut s.pos.0, i, cand);
        i += accept as usize;
    }
    s
}

/// `SampleSupport2` (Lemire reduction, no rejection).
pub(super) fn support2(p: HqcParams, xof: &mut XofReader<136>, w: usize) -> Support {
    let w = w.min(W_MAX);
    let mut s = Support {
        pos: Wiped::new([0u32; W_MAX]),
        len: w,
    };
    let mut rnd = Wiped::new([0u8; 4 * W_MAX]);
    let bytes = rnd.0.get_mut(..4 * w).unwrap_or_default();
    xof.read(bytes);
    let n = p.n() as u64;
    let (words, _) = bytes.as_chunks::<4>();
    for (i, (d, r)) in s.pos.0.iter_mut().zip(words).enumerate() {
        let r = u64::from(u32::from_le_bytes(*r));
        *d = (i as u64 + ((r * (n - i as u64)) >> 32)) as u32;
    }
    for i in (0..w.saturating_sub(1)).rev() {
        let cur = rd(&s.pos.0, i);
        let mut found = 0;
        for &x in s.pos.0.iter().take(w).skip(i + 1) {
            found |= is_equal(x, cur);
        }
        let m = found.wrapping_neg();
        wr(&mut s.pos.0, i, (m & i as u32) ^ (!m & cur));
    }
    s
}

/// Dense vector of `n` bits (`out`, zeroed by the caller) from a support,
/// scanning every word for every position (reference
/// `vect_write_support_to_vector`).
pub(super) fn from_support(s: &Support, out: &mut [u64]) {
    for (i, o) in out.iter_mut().enumerate() {
        let mut v = 0u64;
        for &pos in s.positions() {
            let diff = (i as u32) ^ (pos >> 6);
            let hit = core::hint::black_box(mask_u64(u64::from(is_equal(diff, 0))));
            v |= hit & (1u64 << (pos & 63));
        }
        *o |= v;
    }
}

/// `SampleVect`: `n` uniform bits (unused bits cleared).
pub(super) fn sample_vect(p: HqcParams, xof: &mut XofReader<136>, out: &mut [u64]) {
    let mut bytes = vec![0u8; p.n_bytes()];
    xof.read(&mut bytes);
    load(&bytes, out);
    truncate(out, p.n());
}

/// Little-endian bytes to words (`out` fully overwritten; missing bytes
/// are zero).
pub(super) fn load(bytes: &[u8], out: &mut [u64]) {
    for (i, w) in out.iter_mut().enumerate() {
        let mut b = [0u8; 8];
        if let Some(src) = bytes.get(i * 8..) {
            for (d, &s) in b.iter_mut().zip(src) {
                *d = s;
            }
        }
        *w = u64::from_le_bytes(b);
    }
}

/// Words to little-endian bytes (`out.len()` bytes written).
pub(super) fn store(words: &[u64], out: &mut [u8]) {
    for (chunk, w) in out.chunks_mut(8).zip(words) {
        for (d, s) in chunk.iter_mut().zip(w.to_le_bytes()) {
            *d = s;
        }
    }
}

/// Clears the bits at positions `≥ bits` (vector of `out.len()` words).
pub(super) fn truncate(v: &mut [u64], bits: usize) {
    for (i, w) in v.iter_mut().enumerate() {
        let lo = i * 64;
        if lo >= bits {
            *w = 0;
        } else if bits - lo < 64 {
            *w &= (1u64 << (bits - lo)) - 1;
        }
    }
}

/// `acc ^= a · b mod (X^n − 1)` where `a` is dense (`n` bits, unused bits
/// zero) and `b` has support `supp` (distinct positions `< n`).
pub(super) fn mul_sparse_acc(p: HqcParams, a: &[u64], supp: &Support, acc: &mut [u64]) {
    let n = p.n();
    let wn = p.n_words();
    // D = a ‖ a on 2n bits.
    let len = (2 * n).div_ceil(64) + 1;
    let mut d = SecretLimbs::zeroed(len);
    for (x, &y) in d.iter_mut().zip(a) {
        *x = y;
    }
    xor_shl(&mut d, a, n);
    let mut cur = SecretLimbs::zeroed(len);
    let mut nxt = SecretLimbs::zeroed(len);
    for &pos in supp.positions() {
        // X^p · a = bits [n − p, 2n − p) of D: shift right by t = n − p.
        let t = (n as u32).wrapping_sub(pos);
        cur.copy_clamped(&d);
        for j in (0..16).rev() {
            let s = 1usize << j;
            // Words still needed once the shifts by 2^j..2^15 are done.
            let keep = (wn + (s >> 6) + 2).min(len);
            let m = mask_u64(u64::from((t >> j) & 1));
            shr_select(&cur, &mut nxt, keep, s, m);
            core::mem::swap(&mut cur, &mut nxt);
        }
        for (o, &x) in acc.iter_mut().zip(cur.iter()).take(wn) {
            *o ^= x;
        }
    }
    truncate(acc, n);
}

/// `dst ^= src << shift` (bits), bounded by `dst.len()`.
fn xor_shl(dst: &mut [u64], src: &[u64], shift: usize) {
    let ws = shift / 64;
    let bs = shift % 64;
    for (i, &w) in src.iter().enumerate() {
        let j = i + ws;
        wr(dst, j, rd(dst, j) ^ (w << bs));
        if bs != 0 {
            wr(dst, j + 1, rd(dst, j + 1) ^ (w >> (64 - bs)));
        }
    }
}

/// `dst[i] = mask ? (src >> s)[i] : src[i]` for `i < keep` (public `s`).
fn shr_select(src: &[u64], dst: &mut [u64], keep: usize, s: usize, mask: u64) {
    let ws = s / 64;
    let bs = s % 64;
    let hi = src.get(ws..).unwrap_or_default();
    for (i, (d, &orig)) in dst.iter_mut().zip(src).take(keep).enumerate() {
        let w0 = hi.get(i).copied().unwrap_or(0);
        let shifted = if bs == 0 {
            w0
        } else {
            (w0 >> bs) | (hi.get(i + 1).copied().unwrap_or(0) << (64 - bs))
        };
        *d = select_u64(mask, orig, shifted);
    }
}
