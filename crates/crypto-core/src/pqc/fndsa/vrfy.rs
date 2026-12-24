//! Arithmetic modulo `q = 12289` (`vrfy.c` and `common.c` of the
//! reference): NTT with Montgomery multiplication (`R = 2¹⁶`), signature
//! verification, public key computation, recomputation of `G`, hashing to
//! a point and the norm bound.
//!
//! Every operation is branch-free on the values (the same code serves the
//! private key `f, g, F`); only [`hash_to_point`] runs in variable time, on
//! the (public) salted message.

use super::tables::{GMB, IGMB};
use super::{Q, rd, wr};
use crate::digest::XofReader;

/// `−1/q mod 2¹⁶`.
const Q0I: u32 = 12287;
/// `2¹⁶ mod q`.
const R: u32 = 4091;
/// `2³² mod q`.
const R2: u32 = 10952;

/// Signed value in `(−q/2, q/2)` to `[0, q)`.
#[inline]
fn conv_small(x: i32) -> u32 {
    let y = x as u32;
    y.wrapping_add(Q & (y >> 31).wrapping_neg())
}

/// `x + y mod q`.
#[inline]
fn mq_add(x: u32, y: u32) -> u32 {
    let d = x.wrapping_add(y).wrapping_sub(Q);
    d.wrapping_add(Q & (d >> 31).wrapping_neg())
}

/// `x − y mod q`.
#[inline]
fn mq_sub(x: u32, y: u32) -> u32 {
    let d = x.wrapping_sub(y);
    d.wrapping_add(Q & (d >> 31).wrapping_neg())
}

/// `x/2 mod q`.
#[inline]
fn mq_rshift1(x: u32) -> u32 {
    x.wrapping_add(Q & (x & 1).wrapping_neg()) >> 1
}

/// Montgomery product `x·y/R mod q`.
#[inline]
fn mq_montymul(x: u32, y: u32) -> u32 {
    let z = x * y;
    let w = ((z.wrapping_mul(Q0I)) & 0xFFFF) * Q;
    let z = ((z + w) >> 16).wrapping_sub(Q);
    z.wrapping_add(Q & (z >> 31).wrapping_neg())
}

/// `x/y mod q` by Fermat inversion with a fixed addition chain
/// (`mq_div_12289`); 0 if `y = 0`.
fn mq_div(x: u32, y: u32) -> u32 {
    let y0 = mq_montymul(y, R2);
    let y1 = mq_montymul(y0, y0);
    let y2 = mq_montymul(y1, y0);
    let y3 = mq_montymul(y2, y1);
    let y4 = mq_montymul(y3, y3);
    let y5 = mq_montymul(y4, y4);
    let y6 = mq_montymul(y5, y5);
    let y7 = mq_montymul(y6, y6);
    let y8 = mq_montymul(y7, y7);
    let y9 = mq_montymul(y8, y2);
    let y10 = mq_montymul(y9, y8);
    let y11 = mq_montymul(y10, y10);
    let y12 = mq_montymul(y11, y11);
    let y13 = mq_montymul(y12, y9);
    let y14 = mq_montymul(y13, y13);
    let y15 = mq_montymul(y14, y14);
    let y16 = mq_montymul(y15, y10);
    let y17 = mq_montymul(y16, y16);
    let y18 = mq_montymul(y17, y0);
    mq_montymul(y18, x)
}

/// In-place NTT (`mq_NTT`).
pub(super) fn ntt(a: &mut [u16], logn: u32) {
    let n = 1usize << logn;
    let mut t = n;
    let mut m = 1usize;
    while m < n {
        let ht = t >> 1;
        let mut j1 = 0;
        for i in 0..m {
            let s = u32::from(rd(&GMB, m + i));
            for j in j1..j1 + ht {
                let u = u32::from(rd(a, j));
                let v = mq_montymul(u32::from(rd(a, j + ht)), s);
                wr(a, j, mq_add(u, v) as u16);
                wr(a, j + ht, mq_sub(u, v) as u16);
            }
            j1 += t;
        }
        t = ht;
        m <<= 1;
    }
}

/// In-place inverse NTT (`mq_iNTT`), division by `n` included.
pub(super) fn intt(a: &mut [u16], logn: u32) {
    let n = 1usize << logn;
    let mut t = 1usize;
    let mut m = n;
    while m > 1 {
        let hm = m >> 1;
        let dt = t << 1;
        let mut j1 = 0;
        for i in 0..hm {
            let s = u32::from(rd(&IGMB, hm + i));
            for j in j1..j1 + t {
                let u = u32::from(rd(a, j));
                let v = u32::from(rd(a, j + t));
                wr(a, j, mq_add(u, v) as u16);
                wr(a, j + t, mq_montymul(mq_sub(u, v), s) as u16);
            }
            j1 += dt;
        }
        t = dt;
        m = hm;
    }
    let mut ni = R;
    let mut m = n;
    while m > 1 {
        ni = mq_rshift1(ni);
        m >>= 1;
    }
    for x in a.iter_mut().take(n) {
        *x = mq_montymul(u32::from(*x), ni) as u16;
    }
}

/// Public key to NTT form in Montgomery representation (`to_ntt_monty`).
pub(super) fn to_ntt_monty(h: &mut [u16], logn: u32) {
    ntt(h, logn);
    for x in h.iter_mut() {
        *x = mq_montymul(u32::from(*x), R2) as u16;
    }
}

/// Acceptance bounds `⌊β²⌋` by `logn` (inclusive).
const L2BOUND: [u32; 11] = [
    0, 101_498, 208_714, 428_865, 892_039, 1_852_696, 3_842_630, 7_959_734, 16_468_416, 34_034_726,
    70_265_242,
];

/// `‖(s₁, s₂)‖² ≤ ⌊β²⌋`, with saturation (`is_short`).
pub(super) fn is_short(s1: &[i16], s2: &[i16], logn: u32) -> bool {
    let (mut s, mut ng) = (0u32, 0u32);
    for (&a, &b) in s1.iter().zip(s2) {
        let z = i32::from(a);
        s = s.wrapping_add((z * z) as u32);
        ng |= s;
        let z = i32::from(b);
        s = s.wrapping_add((z * z) as u32);
        ng |= s;
    }
    s |= (ng >> 31).wrapping_neg();
    s <= rd(&L2BOUND, logn as usize)
}

/// Same bound, `‖s₁‖²` already computed (`is_short_half`).
pub(super) fn is_short_half(mut sqn: u32, s2: &[i16], logn: u32) -> bool {
    let mut ng = (sqn >> 31).wrapping_neg();
    for &b in s2 {
        let z = i32::from(b);
        sqn = sqn.wrapping_add((z * z) as u32);
        ng |= sqn;
    }
    sqn |= (ng >> 31).wrapping_neg();
    sqn <= rd(&L2BOUND, logn as usize)
}

/// `HashToPoint` (specification algorithm 3, `hash_to_point_vartime`):
/// 16-bit big-endian samples below `5q`, reduced mod `q`.
pub(super) fn hash_to_point(sc: &mut XofReader<136>, x: &mut [u16]) {
    let mut u = 0;
    while u < x.len() {
        let mut buf = [0u8; 2];
        sc.read(&mut buf);
        let w = u32::from(u16::from_be_bytes(buf));
        if w < 61_445 {
            wr(x, u, (w % Q) as u16);
            u += 1;
        }
    }
}

/// Verification core (`verify_raw`): `c0` hashed message, `s2` decoded
/// signature, `h` public key in NTT Montgomery form.
pub(super) fn verify_raw(c0: &[u16], s2: &[i16], h: &[u16], logn: u32) -> bool {
    let n = 1usize << logn;
    let mut tt = vec![0u16; n];
    for (t, &s) in tt.iter_mut().zip(s2) {
        *t = conv_small(i32::from(s)) as u16;
    }
    ntt(&mut tt, logn);
    for (t, &hv) in tt.iter_mut().zip(h) {
        *t = mq_montymul(u32::from(*t), u32::from(hv)) as u16;
    }
    intt(&mut tt, logn);
    let mut s1 = vec![0i16; n];
    for ((d, &t), &c) in s1.iter_mut().zip(&tt).zip(c0) {
        let w = mq_sub(u32::from(t), u32::from(c)) as i32;
        let w = w - (Q & (((Q >> 1).wrapping_sub(w as u32)) >> 31).wrapping_neg()) as i32;
        *d = w as i16;
    }
    is_short(&s1, s2, logn)
}

/// `h = g/f mod q` (`compute_public`); `None` if `f` is not invertible
/// mod `(q, Xⁿ + 1)`. Branch-free on `f, g`.
pub(super) fn compute_public(f: &[i8], g: &[i8], logn: u32) -> Option<Vec<u16>> {
    let n = 1usize << logn;
    let mut tt = vec![0u16; n];
    let mut h = vec![0u16; n];
    for ((t, hv), (&fv, &gv)) in tt.iter_mut().zip(h.iter_mut()).zip(f.iter().zip(g)) {
        *t = conv_small(i32::from(fv)) as u16;
        *hv = conv_small(i32::from(gv)) as u16;
    }
    ntt(&mut h, logn);
    ntt(&mut tt, logn);
    let mut zero = 0u32;
    for (hv, &t) in h.iter_mut().zip(&tt) {
        zero |= u32::from(t).wrapping_sub(1) >> 31;
        *hv = mq_div(u32::from(*hv), u32::from(t)) as u16;
    }
    crate::sys::zeroize(&mut tt);
    intt(&mut h, logn);
    if zero != 0 { None } else { Some(h) }
}

/// `G = g·F/f mod q` (`complete_private`, NTRU equation `fG − gF = q`);
/// `None` if `f` is not invertible or a coefficient of `G` falls outside
/// `[−127, 127]`. Branch-free on the key.
pub(super) fn complete_private(f: &[i8], g: &[i8], ff: &[i8], logn: u32) -> Option<Vec<i8>> {
    let n = 1usize << logn;
    let mut t1 = vec![0u16; n];
    let mut t2 = vec![0u16; n];
    for ((a, b), (&gv, &fv)) in t1.iter_mut().zip(t2.iter_mut()).zip(g.iter().zip(ff)) {
        *a = conv_small(i32::from(gv)) as u16;
        *b = conv_small(i32::from(fv)) as u16;
    }
    ntt(&mut t1, logn);
    ntt(&mut t2, logn);
    for (a, &b) in t1.iter_mut().zip(&t2) {
        *a = mq_montymul(mq_montymul(u32::from(*a), R2), u32::from(b)) as u16;
    }
    for (b, &fv) in t2.iter_mut().zip(f) {
        *b = conv_small(i32::from(fv)) as u16;
    }
    ntt(&mut t2, logn);
    let mut bad = 0u32;
    for (a, &b) in t1.iter_mut().zip(&t2) {
        bad |= u32::from(b).wrapping_sub(1) >> 31;
        *a = mq_div(u32::from(*a), u32::from(b)) as u16;
    }
    intt(&mut t1, logn);
    let mut out = vec![0i8; n];
    for (o, &a) in out.iter_mut().zip(&t1) {
        let w = u32::from(a);
        let w = w.wrapping_sub(Q & !((w.wrapping_sub(Q >> 1)) >> 31).wrapping_neg());
        let gi = w as i32;
        bad |= ((gi + 127) as u32 | (127 - gi) as u32) >> 31;
        *o = gi as i8;
    }
    crate::sys::zeroize(&mut t1);
    crate::sys::zeroize(&mut t2);
    if bad != 0 {
        crate::sys::zeroize(&mut out);
        None
    } else {
        Some(out)
    }
}
