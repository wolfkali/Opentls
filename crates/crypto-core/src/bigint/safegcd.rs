//! Constant-time optimized binary GCD and modular inverse (T. Pornin,
//! "Optimized Binary GCD for Modular Inversion", ePrint 2020/972,
//! algorithm 2 — Bernstein–Yang *safegcd* family).
//!
//! Each outer iteration runs 31 binary-GCD steps on 64-bit approximations
//! (`ā`, `b̄`: 33 top bits and 31 bottom bits), accumulates a transition
//! matrix `[[f0, g0], [f1, g1]]` with signed coefficients bounded by 2³¹, then
//! applies it **once** to the big integers. The resulting division by 2³¹ is
//! carried over to the Bézout coefficients `(u, v)` by a 31-bit Montgomery
//! reduction, which keeps the invariant `a ≡ u·y`, `b ≡ v·y (mod m)`.
//!
//! Iteration count fixed by the (public) modulus length:
//! `⌈(2·64·L − 1)/31⌉`. No branch or memory access depends on the values.
//!
//! Validation: `bigint` inversion tests (`small_inverse_and_pow`) and
//! `oracle_tests`.

use super::{adc, mac, mask_bit, mask_nonzero, sbb, select};
use crate::secret::SecretLimbs;
use crate::util::SliceExt;

/// Stack buffer size: covers the fields of the active curves (P-256, P-384:
/// at most 6 limbs) with headroom (original size, sized for 9 limbs and a
/// sign limb).
const SMALL: usize = 10;

/// Secret limb buffer on the stack up to [`SMALL`] limbs (no allocation for
/// curve inversions, called on every point operation), on the heap beyond
/// (RSA, DH); wiped on `Drop` in both cases.
struct Limbs {
    /// Stack storage.
    small: [u64; SMALL],
    /// Heap storage (large sizes).
    big: Option<SecretLimbs>,
    /// Useful length.
    len: usize,
}

impl Limbs {
    /// `len` zero words.
    fn zeroed(len: usize) -> Self {
        Self {
            small: [0; SMALL],
            big: (len > SMALL).then(|| SecretLimbs::zeroed(len)),
            len,
        }
    }
    /// Copy of `src` onto `len` limbs (zero-padded).
    fn resized(src: &[u64], len: usize) -> Self {
        let mut l = Self::zeroed(len);
        for (d, s) in l.iter_mut().zip(src) {
            *d = *s;
        }
        l
    }
}

impl core::ops::Deref for Limbs {
    type Target = [u64];
    fn deref(&self) -> &[u64] {
        match &self.big {
            Some(b) => b,
            None => self.small.get(..self.len).unwrap_or(&[]),
        }
    }
}

impl core::ops::DerefMut for Limbs {
    fn deref_mut(&mut self) -> &mut [u64] {
        match &mut self.big {
            Some(b) => b,
            None => self.small.get_mut(..self.len).unwrap_or(&mut []),
        }
    }
}

impl Clone for Limbs {
    fn clone(&self) -> Self {
        Self::resized(self, self.len)
    }
}

impl Drop for Limbs {
    fn drop(&mut self) {
        crate::sys::zeroize(&mut self.small);
    }
}

/// Inner iterations per outer iteration (matrix coefficients < 2³¹, Pornin
/// 2020 §3).
const K: u32 = 31;
/// Mask of the `K` low bits.
const LOW: u64 = (1 << K) - 1;

/// 64-bit mask "`a < b`".
#[inline(always)]
fn lt64(a: u64, b: u64) -> u64 {
    let (_, borrow) = sbb(a, b, 0);
    mask_bit(borrow)
}

/// Conditional swap of two scalars.
#[inline(always)]
fn cswap64(a: &mut u64, b: &mut u64, m: u64) {
    let d = (*a ^ *b) & m;
    *a ^= d;
    *b ^= d;
}

/// Bit length of `x`, in constant time.
fn bit_len_ct(x: &[u64]) -> u64 {
    let mut len = 0u64;
    for (i, &w) in x.iter().enumerate() {
        let nz = mask_nonzero(w);
        let l = 64 * i as u64 + 64 - u64::from(w.leading_zeros());
        len = (len & !nz) | (l & nz);
    }
    len
}

/// Bits `[s, s + 33)` of `x`, `s` secret, scanning every limb.
fn extract33(x: &[u64], s: u64) -> u64 {
    let wi = s / 64;
    let off = s % 64;
    let mut lo = 0u64;
    let mut hi = 0u64;
    for (i, &w) in x.iter().enumerate() {
        let i = i as u64;
        lo |= w & !mask_nonzero(i ^ wi);
        hi |= w & !mask_nonzero(i ^ (wi + 1));
    }
    // (hi << (64 − off)) without a 64-bit shift when off = 0.
    let v = (lo >> off) | ((hi << 1) << (63 - off));
    v & ((1u64 << 33) - 1)
}

/// `out ← x·f + y·g` (two's complement on `L + 1` limbs), `|f|, |g| ≤ 2³¹`.
fn lin_comb(x: &[u64], y: &[u64], f: i64, g: i64, out: &mut [u64]) {
    let mut tx = Limbs::zeroed(out.len());
    let mut ty = Limbs::zeroed(out.len());
    mul_small_signed(x, f, &mut tx);
    mul_small_signed(y, g, &mut ty);
    let mut c = 0;
    for ((o, &a), &b) in out.iter_mut().zip(tx.iter()).zip(ty.iter()) {
        (*o, c) = adc(a, b, c);
    }
}

/// `out ← x·f` in two's complement (`out`: `x.len() + 1` limbs).
fn mul_small_signed(x: &[u64], f: i64, out: &mut [u64]) {
    let neg = 0u64.wrapping_sub((f as u64) >> 63);
    let mag = ((f as u64) ^ neg).wrapping_sub(neg);
    let mut c = 0;
    let mut xs = x.iter();
    for o in out.iter_mut() {
        let w = xs.next().copied().unwrap_or(0);
        (*o, c) = mac(0, w, mag, c);
    }
    cond_negate(out, neg);
}

/// Conditional two's-complement negation.
fn cond_negate(x: &mut [u64], m: u64) {
    let mut c = m & 1;
    for w in x.iter_mut() {
        (*w, c) = adc(*w ^ m, 0, c);
    }
}

/// Arithmetic right shift by `K` bits (sign preserved).
fn sar_k(x: &mut [u64]) {
    let sign = 0u64.wrapping_sub(x.last().copied().unwrap_or(0) >> 63);
    let mut carry = sign << (64 - K);
    for w in x.iter_mut().rev() {
        let next = *w << (64 - K);
        *w = (*w >> K) | carry;
        carry = next;
    }
}

/// Update `x ← (x·f + y·g) / 2³¹` on the big integers `a`, `b` (exact
/// division); returns the "result was negative" mask after making it
/// positive.
fn update_ab(x: &[u64], y: &[u64], f: i64, g: i64, out: &mut [u64]) -> u64 {
    let len = x.len();
    let mut w = Limbs::zeroed(len + 1);
    lin_comb(x, y, f, g, &mut w);
    sar_k(&mut w);
    let neg = 0u64.wrapping_sub(w.last().copied().unwrap_or(0) >> 63);
    cond_negate(&mut w, neg);
    for (o, &v) in out.iter_mut().zip(w.iter()) {
        *o = v;
    }
    neg
}

/// Update `x ← (x·f + y·g) / 2³¹ mod m` for the Bézout coefficients: 31-bit
/// Montgomery reduction then normalization into `[0, m)`.
fn update_uv(x: &[u64], y: &[u64], f: i64, g: i64, m: &[u64], m0inv: u64, out: &mut [u64]) {
    let len = m.len();
    let mut w = Limbs::zeroed(len + 1);
    lin_comb(x, y, f, g, &mut w);
    // k = −w·m⁻¹ mod 2³¹: w + k·m is divisible by 2³¹.
    let k = w
        .first()
        .copied()
        .unwrap_or(0)
        .wrapping_mul(m0inv)
        .wrapping_neg()
        & LOW;
    let mut c = 0;
    let mut ms = m.iter();
    for o in w.iter_mut() {
        let mi = ms.next().copied().unwrap_or(0);
        let (lo, hi) = mac(*o, mi, k, c);
        *o = lo;
        c = hi;
    }
    sar_k(&mut w);
    // |w| < 3m: two conditional additions if negative, two conditional
    // subtractions if ≥ m.
    for _ in 0..2 {
        let neg = 0u64.wrapping_sub(w.last().copied().unwrap_or(0) >> 63);
        add_masked(&mut w, m, neg);
    }
    for _ in 0..2 {
        let mut t = w.clone();
        let borrow = sub_full(&mut t, m);
        select(&mut w, &t, !mask_bit(borrow));
    }
    for (o, &v) in out.iter_mut().zip(w.iter()) {
        *o = v;
    }
}

/// `x ← x + (y & m)` (conditional addition by mask).
fn add_masked(x: &mut [u64], y: &[u64], m: u64) {
    let mut c = 0;
    let mut ys = y.iter();
    for w in x.iter_mut() {
        let v = ys.next().copied().unwrap_or(0) & m;
        (*w, c) = adc(*w, v, c);
    }
}

/// `x ← x − y` over the full length of `x`; returns the borrow.
fn sub_full(x: &mut [u64], y: &[u64]) -> u64 {
    let mut b = 0;
    let mut ys = y.iter();
    for w in x.iter_mut() {
        let v = ys.next().copied().unwrap_or(0);
        (*w, b) = sbb(*w, v, b);
    }
    b
}

/// Optimized binary GCD of `y` and odd `m` (`y < m`, same length or shorter).
/// Writes the GCD into `gcd` and, if it is 1, the inverse of `y` mod `m` into
/// `inv` (otherwise a meaningless value). Returns the "GCD = 1" mask.
pub(crate) fn bingcd(y: &[u64], m: &[u64], gcd: &mut [u64], inv: &mut [u64]) -> u64 {
    let len = m.len();
    let m0inv = super::inv_mod_2_64(m.first().copied().unwrap_or(1));
    let mut a = Limbs::resized(y, len);
    let mut b = Limbs::resized(m, len);
    let mut u = Limbs::zeroed(len);
    let mut v = Limbs::zeroed(len);
    if let Some(w) = u.first_mut() {
        *w = 1;
    }
    let mut na = Limbs::zeroed(len);
    let mut nb = Limbs::zeroed(len);
    let iters = (2 * 64 * len as u64 - 1).div_ceil(u64::from(K));
    for _ in 0..iters {
        // 64-bit approximations.
        let mut or = Limbs::zeroed(len);
        for ((o, &x), &z) in or.iter_mut().zip(a.iter()).zip(b.iter()) {
            *o = x | z;
        }
        let n = bit_len_ct(&or);
        let n = n ^ ((n ^ 64) & lt64(n, 64)); // max(n, 64)
        let s = n - 33;
        let mut ab = (a.first().copied().unwrap_or(0) & LOW) | (extract33(&a, s) << K);
        let mut bb = (b.first().copied().unwrap_or(0) & LOW) | (extract33(&b, s) << K);
        // Transition matrix (signed coefficients in two's complement).
        let (mut f0, mut g0, mut f1, mut g1) = (1u64, 0u64, 0u64, 1u64);
        for _ in 0..K {
            let odd = mask_bit(ab);
            let swap = odd & lt64(ab, bb);
            cswap64(&mut ab, &mut bb, swap);
            cswap64(&mut f0, &mut f1, swap);
            cswap64(&mut g0, &mut g1, swap);
            ab = ab.wrapping_sub(bb & odd);
            f0 = f0.wrapping_sub(f1 & odd);
            g0 = g0.wrapping_sub(g1 & odd);
            ab >>= 1;
            f1 <<= 1;
            g1 <<= 1;
        }
        let (mut f0, mut g0, mut f1, mut g1) = (f0 as i64, g0 as i64, f1 as i64, g1 as i64);
        let neg_a = update_ab(&a, &b, f0, g0, &mut na);
        let neg_b = update_ab(&a, &b, f1, g1, &mut nb);
        a.copy_clamped(&na);
        b.copy_clamped(&nb);
        // If a result was negative, its coefficients change sign.
        let flip = |x: i64, m: u64| ((x as u64 ^ m).wrapping_sub(m)) as i64;
        f0 = flip(f0, neg_a);
        g0 = flip(g0, neg_a);
        f1 = flip(f1, neg_b);
        g1 = flip(g1, neg_b);
        update_uv(&u, &v, f0, g0, m, m0inv, &mut na);
        update_uv(&u, &v, f1, g1, m, m0inv, &mut nb);
        u.copy_clamped(&na);
        v.copy_clamped(&nb);
    }
    let mut one = Limbs::zeroed(len);
    if let Some(w) = one.first_mut() {
        *w = 1;
    }
    let ok = super::eq_mask(&b, &one);
    for (o, &x) in gcd.iter_mut().zip(b.iter()) {
        *o = x;
    }
    for (o, &x) in inv.iter_mut().zip(v.iter()) {
        *o = x;
    }
    ok
}
