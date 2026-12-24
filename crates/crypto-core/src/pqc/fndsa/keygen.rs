//! Key generation (`keygen.c` of the reference): sampling of `f, g`,
//! checks, then NTRUSolve to find `F, G` with `fG − gF = q`.
//!
//! The solver works on big integers in 31-bit limbs, represented in RNS
//! (residues modulo the 31-bit primes of [`super::tables::PRIMES`]) and
//! rebuilt by CRT, with a Babai reduction step at each depth in emulated
//! floating point. All arithmetic (modular, big-integer, binary GCD
//! `zint_bezout`) runs without data-dependent branch or index; candidates
//! rejected along the way (norms, non-invertible `f`, failed reduction)
//! only reveal that a discarded `(f, g)` was discarded.
//!
//! Integer data lives in one working buffer (`b`, 31-bit words) designated
//! by offset, as the C code's pointers into its temporary area; the
//! floating-point polynomials of the reduction steps live in a second
//! buffer (`fb`). Both are wiped on drop.

use super::fft::{
    fft, ifft, mv, poly_add, poly_add_muladj_fft, poly_adj_fft, poly_div_autoadj_fft,
    poly_invnorm2_fft, poly_mul_autoadj_fft, poly_mul_fft, poly_mulconst, poly_sub,
};
use super::fpr::{self, Fpr};
use super::tables::{GAUSS_1024_12289, PRIMES, REV10};
use super::{rd, vrfy, wr};
use crate::digest::XofReader;
use crate::secret::WipedVec;
use crate::sys::zeroize;

/// Prime `i` of the table: `(p, g, s)`.
#[inline]
fn prime(i: usize) -> (u32, u32, u32) {
    PRIMES.get(i).copied().unwrap_or((0, 0, 0))
}

// ---------------------------------------------------------------------------
// Arithmetic modulo a 31-bit prime p (Montgomery, R = 2³¹)
// ---------------------------------------------------------------------------

/// Signed `x` (`|x| < p`) to `[0, p)`.
#[inline]
fn modp_set(x: i32, p: u32) -> u32 {
    let w = x as u32;
    w.wrapping_add(p & (w >> 31).wrapping_neg())
}

/// `[0, p)` to the signed representative in `(−p/2, p/2]`.
#[inline]
fn modp_norm(x: u32, p: u32) -> i32 {
    x.wrapping_sub(p & ((x.wrapping_sub((p + 1) >> 1)) >> 31).wrapping_sub(1)) as i32
}

/// `−1/p mod 2³¹`.
fn modp_ninv31(p: u32) -> u32 {
    let mut y = 2u32.wrapping_sub(p);
    for _ in 0..4 {
        y = y.wrapping_mul(2u32.wrapping_sub(p.wrapping_mul(y)));
    }
    0x7FFF_FFFF & y.wrapping_neg()
}

/// `R = 2³¹ mod p`.
#[inline]
fn modp_r(p: u32) -> u32 {
    (1u32 << 31).wrapping_sub(p)
}

/// `a + b mod p`.
#[inline]
fn modp_add(a: u32, b: u32, p: u32) -> u32 {
    let d = a.wrapping_add(b).wrapping_sub(p);
    d.wrapping_add(p & (d >> 31).wrapping_neg())
}

/// `a − b mod p`.
#[inline]
fn modp_sub(a: u32, b: u32, p: u32) -> u32 {
    let d = a.wrapping_sub(b);
    d.wrapping_add(p & (d >> 31).wrapping_neg())
}

/// Montgomery product `a·b/R mod p`.
#[inline]
fn modp_montymul(a: u32, b: u32, p: u32, p0i: u32) -> u32 {
    let z = u64::from(a) * u64::from(b);
    let w = (z.wrapping_mul(u64::from(p0i)) & 0x7FFF_FFFF) * u64::from(p);
    let d = (((z + w) >> 31) as u32).wrapping_sub(p);
    d.wrapping_add(p & (d >> 31).wrapping_neg())
}

/// `R² mod p`.
fn modp_r2(p: u32, p0i: u32) -> u32 {
    let mut z = modp_r(p);
    z = modp_add(z, z, p);
    for _ in 0..5 {
        z = modp_montymul(z, z, p, p0i);
    }
    (z.wrapping_add(p & (z & 1).wrapping_neg())) >> 1
}

/// `2^(31·x) mod p` in Montgomery form (`x` public, ≥ 1).
fn modp_rx(x: u32, p: u32, p0i: u32, r2: u32) -> u32 {
    let x = x.wrapping_sub(1);
    let mut r = r2;
    let mut z = modp_r(p);
    let mut i = 0u32;
    while i < 32 && (1u32 << i) <= x {
        if x & (1u32 << i) != 0 {
            z = modp_montymul(z, r, p, p0i);
        }
        r = modp_montymul(r, r, p, p0i);
        i += 1;
    }
    z
}

/// `a/b mod p` (Fermat, fixed exponent `p − 2`, constant time).
fn modp_div(a: u32, b: u32, p: u32, p0i: u32, r: u32) -> u32 {
    let e = p.wrapping_sub(2);
    let mut z = r;
    for i in (0..=30).rev() {
        z = modp_montymul(z, z, p, p0i);
        let z2 = modp_montymul(z, b, p, p0i);
        z ^= (z ^ z2) & ((e >> i) & 1).wrapping_neg();
    }
    z = modp_montymul(z, 1, p, p0i);
    modp_montymul(a, z, p, p0i)
}

/// NTT root tables `gm`, `igm` (Montgomery, bit-reversed order) for
/// degree `2^logn` (`modp_mkgm2`).
#[allow(clippy::too_many_arguments)]
fn modp_mkgm2(b: &mut [u32], gm: usize, igm: usize, logn: u32, g: u32, p: u32, p0i: u32) {
    let n = 1usize << logn;
    let r2 = modp_r2(p, p0i);
    let mut g = modp_montymul(g, r2, p, p0i);
    for _ in logn..10 {
        g = modp_montymul(g, g, p, p0i);
    }
    let ig = modp_div(r2, g, p, p0i, modp_r(p));
    let k = 10 - logn;
    let mut x1 = modp_r(p);
    let mut x2 = x1;
    for u in 0..n {
        let v = usize::from(rd(&REV10, u << k));
        wr(b, gm + v, x1);
        wr(b, igm + v, x2);
        x1 = modp_montymul(x1, g, p, p0i);
        x2 = modp_montymul(x2, ig, p, p0i);
    }
}

/// NTT of the polynomial at `a` with stride `stride` (`modp_NTT2_ext`).
#[allow(clippy::too_many_arguments)]
fn ntt2_ext(b: &mut [u32], a: usize, stride: usize, gm: usize, logn: u32, p: u32, p0i: u32) {
    if logn == 0 {
        return;
    }
    let n = 1usize << logn;
    let mut t = n;
    let mut m = 1usize;
    while m < n {
        let ht = t >> 1;
        let mut v1 = 0;
        for u in 0..m {
            let s = rd(b, gm + m + u);
            let mut r1 = a + v1 * stride;
            let mut r2 = r1 + ht * stride;
            for _ in 0..ht {
                let x = rd(b, r1);
                let y = modp_montymul(rd(b, r2), s, p, p0i);
                wr(b, r1, modp_add(x, y, p));
                wr(b, r2, modp_sub(x, y, p));
                r1 += stride;
                r2 += stride;
            }
            v1 += t;
        }
        t = ht;
        m <<= 1;
    }
}

/// Inverse NTT, division by `n` included (`modp_iNTT2_ext`).
#[allow(clippy::too_many_arguments)]
fn intt2_ext(b: &mut [u32], a: usize, stride: usize, igm: usize, logn: u32, p: u32, p0i: u32) {
    if logn == 0 {
        return;
    }
    let n = 1usize << logn;
    let mut t = 1usize;
    let mut m = n;
    while m > 1 {
        let hm = m >> 1;
        let dt = t << 1;
        let mut v1 = 0;
        for u in 0..hm {
            let s = rd(b, igm + hm + u);
            let mut r1 = a + v1 * stride;
            let mut r2 = r1 + t * stride;
            for _ in 0..t {
                let x = rd(b, r1);
                let y = rd(b, r2);
                wr(b, r1, modp_add(x, y, p));
                wr(b, r2, modp_montymul(modp_sub(x, y, p), s, p, p0i));
                r1 += stride;
                r2 += stride;
            }
            v1 += dt;
        }
        t = dt;
        m >>= 1;
    }
    let ni = 1u32 << (31 - logn);
    let mut r = a;
    for _ in 0..n {
        wr(b, r, modp_montymul(rd(b, r), ni, p, p0i));
        r += stride;
    }
}

/// [`ntt2_ext`] with stride 1.
#[inline]
fn ntt2(b: &mut [u32], a: usize, gm: usize, logn: u32, p: u32, p0i: u32) {
    ntt2_ext(b, a, 1, gm, logn, p, p0i);
}

/// [`intt2_ext`] with stride 1.
#[inline]
fn intt2(b: &mut [u32], a: usize, igm: usize, logn: u32, p: u32, p0i: u32) {
    intt2_ext(b, a, 1, igm, logn, p, p0i);
}

/// Norm `N(f)` of a polynomial in NTT form, degree `2^logn` to
/// `2^(logn−1)` (`modp_poly_rec_res`).
fn modp_poly_rec_res(b: &mut [u32], f: usize, logn: u32, p: u32, p0i: u32, r2: u32) {
    let hn = 1usize << (logn - 1);
    for u in 0..hn {
        let w0 = rd(b, f + (u << 1));
        let w1 = rd(b, f + (u << 1) + 1);
        wr(
            b,
            f + u,
            modp_montymul(modp_montymul(w0, w1, p, p0i), r2, p, p0i),
        );
    }
}

// ---------------------------------------------------------------------------
// Big integers: 31-bit limbs, little-endian, two's complement when signed
// ---------------------------------------------------------------------------

/// `a ← a − b` if `ctl = 1` (always computed); returns the borrow.
fn zint_sub(bf: &mut [u32], a: usize, b: usize, len: usize, ctl: u32) -> u32 {
    let mut cc = 0u32;
    let m = ctl.wrapping_neg();
    for u in 0..len {
        let mut aw = rd(bf, a + u);
        let w = aw.wrapping_sub(rd(bf, b + u)).wrapping_sub(cc);
        cc = w >> 31;
        aw ^= ((w & 0x7FFF_FFFF) ^ aw) & m;
        wr(bf, a + u, aw);
    }
    cc
}

/// `m ← m·x`, returns the carry word.
fn zint_mul_small(b: &mut [u32], m: usize, mlen: usize, x: u32) -> u32 {
    let mut cc = 0u32;
    for u in 0..mlen {
        let z = u64::from(rd(b, m + u)) * u64::from(x) + u64::from(cc);
        wr(b, m + u, (z as u32) & 0x7FFF_FFFF);
        cc = (z >> 31) as u32;
    }
    cc
}

/// Unsigned `d mod p` (Montgomery).
fn zint_mod_small_unsigned(b: &[u32], d: usize, dlen: usize, p: u32, p0i: u32, r2: u32) -> u32 {
    let mut x = 0u32;
    for u in (0..dlen).rev() {
        x = modp_montymul(x, r2, p, p0i);
        let mut w = rd(b, d + u).wrapping_sub(p);
        w = w.wrapping_add(p & (w >> 31).wrapping_neg());
        x = modp_add(x, w, p);
    }
    x
}

/// Signed `d mod p`; `rx = 2^(31·dlen) mod p`.
#[allow(clippy::too_many_arguments)]
fn zint_mod_small_signed(
    b: &[u32],
    d: usize,
    dlen: usize,
    p: u32,
    p0i: u32,
    r2: u32,
    rx: u32,
) -> u32 {
    if dlen == 0 {
        return 0;
    }
    let z = zint_mod_small_unsigned(b, d, dlen, p, p0i, r2);
    modp_sub(z, rx & (rd(b, d + dlen - 1) >> 30).wrapping_neg(), p)
}

/// `x ← x + s·y`, `x` has `len + 1` words (carry in the last).
fn zint_add_mul_small(b: &mut [u32], x: usize, y: usize, len: usize, s: u32) {
    let mut cc = 0u32;
    for u in 0..len {
        let z = u64::from(rd(b, y + u)) * u64::from(s) + u64::from(rd(b, x + u)) + u64::from(cc);
        wr(b, x + u, (z as u32) & 0x7FFF_FFFF);
        cc = (z >> 31) as u32;
    }
    wr(b, x + len, cc);
}

/// Normalises `x` (in `[0, p)`) to the signed representative
/// (`zint_norm_zero`).
fn zint_norm_zero(b: &mut [u32], x: usize, p: usize, len: usize) {
    let (mut r, mut bb) = (0u32, 0u32);
    for u in (0..len).rev() {
        let wx = rd(b, x + u);
        let pu = rd(b, p + u);
        let wp = (pu >> 1) | (bb << 30);
        bb = pu & 1;
        let mut cc = wp.wrapping_sub(wx);
        cc = (cc.wrapping_neg() >> 31) | (cc >> 31).wrapping_neg();
        r |= cc & (r & 1).wrapping_sub(1);
    }
    zint_sub(b, x, p, len, r >> 31);
}

/// CRT rebuild of `num` integers of `xlen` words at `xx` (stride
/// `xstride`) from their residues (`zint_rebuild_CRT`); `tmp`: `xlen`
/// words.
#[allow(clippy::too_many_arguments)]
fn zint_rebuild_crt(
    b: &mut [u32],
    xx: usize,
    xlen: usize,
    xstride: usize,
    num: usize,
    normalize_signed: bool,
    tmp: usize,
) {
    wr(b, tmp, prime(0).0);
    for u in 1..xlen {
        let (p, _, s) = prime(u);
        let p0i = modp_ninv31(p);
        let r2 = modp_r2(p, p0i);
        let mut x = xx;
        for _ in 0..num {
            let xp = rd(b, x + u);
            let xq = zint_mod_small_unsigned(b, x, u, p, p0i, r2);
            let xr = modp_montymul(s, modp_sub(xp, xq, p), p, p0i);
            zint_add_mul_small(b, x, tmp, u, xr);
            x += xstride;
        }
        let c = zint_mul_small(b, tmp, u, p);
        wr(b, tmp + u, c);
    }
    if normalize_signed {
        let mut x = xx;
        for _ in 0..num {
            zint_norm_zero(b, x, tmp, xlen);
            x += xstride;
        }
    }
}

/// `a ← −a` if `ctl = 1`.
fn zint_negate(b: &mut [u32], a: usize, len: usize, ctl: u32) {
    let mut cc = ctl;
    let m = ctl.wrapping_neg() >> 1;
    for u in 0..len {
        let aw = (rd(b, a + u) ^ m).wrapping_add(cc);
        wr(b, a + u, aw & 0x7FFF_FFFF);
        cc = aw >> 31;
    }
}

/// `(a, b) ← ((a·xa + b·xb)/2³¹, (a·ya + b·yb)/2³¹)`, made non-negative;
/// returns the negation flags (`zint_co_reduce`).
#[allow(clippy::too_many_arguments)]
fn zint_co_reduce(
    bf: &mut [u32],
    a: usize,
    b: usize,
    len: usize,
    xa: i64,
    xb: i64,
    ya: i64,
    yb: i64,
) -> u32 {
    let (mut cca, mut ccb) = (0i64, 0i64);
    for u in 0..len {
        let wa = u64::from(rd(bf, a + u));
        let wb = u64::from(rd(bf, b + u));
        let za = wa
            .wrapping_mul(xa as u64)
            .wrapping_add(wb.wrapping_mul(xb as u64))
            .wrapping_add(cca as u64);
        let zb = wa
            .wrapping_mul(ya as u64)
            .wrapping_add(wb.wrapping_mul(yb as u64))
            .wrapping_add(ccb as u64);
        if u > 0 {
            wr(bf, a + u - 1, (za as u32) & 0x7FFF_FFFF);
            wr(bf, b + u - 1, (zb as u32) & 0x7FFF_FFFF);
        }
        cca = (za as i64) >> 31;
        ccb = (zb as i64) >> 31;
    }
    wr(bf, a + len - 1, cca as u32);
    wr(bf, b + len - 1, ccb as u32);
    let nega = ((cca as u64) >> 63) as u32;
    let negb = ((ccb as u64) >> 63) as u32;
    zint_negate(bf, a, len, nega);
    zint_negate(bf, b, len, negb);
    nega | (negb << 1)
}

/// Final reduction of `a` in `(−m, 2m)` to `[0, m)` (`zint_finish_mod`).
fn zint_finish_mod(b: &mut [u32], a: usize, len: usize, m: usize, neg: u32) {
    let mut cc = 0u32;
    for u in 0..len {
        cc = rd(b, a + u).wrapping_sub(rd(b, m + u)).wrapping_sub(cc) >> 31;
    }
    let xm = neg.wrapping_neg() >> 1;
    let ym = (neg | (1u32.wrapping_sub(cc))).wrapping_neg();
    cc = neg;
    for u in 0..len {
        let mw = (rd(b, m + u) ^ xm) & ym;
        let aw = rd(b, a + u).wrapping_sub(mw).wrapping_sub(cc);
        wr(b, a + u, aw & 0x7FFF_FFFF);
        cc = aw >> 31;
    }
}

/// Same as [`zint_co_reduce`] modulo `m` (Montgomery division by 2³¹,
/// `zint_co_reduce_mod`).
#[allow(clippy::too_many_arguments)]
fn zint_co_reduce_mod(
    bf: &mut [u32],
    a: usize,
    b: usize,
    m: usize,
    len: usize,
    m0i: u32,
    xa: i64,
    xb: i64,
    ya: i64,
    yb: i64,
) {
    let (mut cca, mut ccb) = (0i64, 0i64);
    let a0 = rd(bf, a);
    let b0 = rd(bf, b);
    let fa = (a0
        .wrapping_mul(xa as u32)
        .wrapping_add(b0.wrapping_mul(xb as u32)))
    .wrapping_mul(m0i)
        & 0x7FFF_FFFF;
    let fb = (a0
        .wrapping_mul(ya as u32)
        .wrapping_add(b0.wrapping_mul(yb as u32)))
    .wrapping_mul(m0i)
        & 0x7FFF_FFFF;
    for u in 0..len {
        let wa = u64::from(rd(bf, a + u));
        let wb = u64::from(rd(bf, b + u));
        let mu = u64::from(rd(bf, m + u));
        let za = wa
            .wrapping_mul(xa as u64)
            .wrapping_add(wb.wrapping_mul(xb as u64))
            .wrapping_add(mu.wrapping_mul(u64::from(fa)))
            .wrapping_add(cca as u64);
        let zb = wa
            .wrapping_mul(ya as u64)
            .wrapping_add(wb.wrapping_mul(yb as u64))
            .wrapping_add(mu.wrapping_mul(u64::from(fb)))
            .wrapping_add(ccb as u64);
        if u > 0 {
            wr(bf, a + u - 1, (za as u32) & 0x7FFF_FFFF);
            wr(bf, b + u - 1, (zb as u32) & 0x7FFF_FFFF);
        }
        cca = (za as i64) >> 31;
        ccb = (zb as i64) >> 31;
    }
    wr(bf, a + len - 1, cca as u32);
    wr(bf, b + len - 1, ccb as u32);
    zint_finish_mod(bf, a, len, m, ((cca as u64) >> 63) as u32);
    zint_finish_mod(bf, b, len, m, ((ccb as u64) >> 63) as u32);
}

/// Extended binary GCD (`zint_bezout`): for odd `x, y`, finds `u, v` with
/// `x·u − y·v = 1`; returns `false` if `gcd(x, y) ≠ 1` or an input is even.
/// Fixed iteration count (`62·len + 30` bits), no data-dependent branch.
/// `tmp`: `4·len` words.
#[allow(clippy::too_many_arguments)]
fn zint_bezout(
    bf: &mut [u32],
    u: usize,
    v: usize,
    x: usize,
    y: usize,
    len: usize,
    tmp: usize,
) -> bool {
    if len == 0 {
        return false;
    }
    let (u0, v0) = (u, v);
    let u1 = tmp;
    let v1 = u1 + len;
    let a = v1 + len;
    let b = a + len;

    let x0i = modp_ninv31(rd(bf, x));
    let y0i = modp_ninv31(rd(bf, y));

    mv(bf, a, x, len);
    mv(bf, b, y, len);
    wr(bf, u0, 1);
    for j in 1..len {
        wr(bf, u0 + j, 0);
    }
    for j in 0..len {
        wr(bf, v0 + j, 0);
    }
    mv(bf, u1, y, len);
    mv(bf, v1, x, len);
    wr(bf, v1, rd(bf, v1).wrapping_sub(1));

    let mut num = 62 * len as u32 + 30;
    while num >= 30 {
        let (mut c0, mut c1) = (u32::MAX, u32::MAX);
        let (mut a0, mut a1, mut b0, mut b1) = (0u32, 0u32, 0u32, 0u32);
        for j in (0..len).rev() {
            let aw = rd(bf, a + j);
            let bw = rd(bf, b + j);
            a0 ^= (a0 ^ aw) & c0;
            a1 ^= (a1 ^ aw) & c1;
            b0 ^= (b0 ^ bw) & c0;
            b1 ^= (b1 ^ bw) & c1;
            c1 = c0;
            c0 &= (((aw | bw).wrapping_add(0x7FFF_FFFF)) >> 31).wrapping_sub(1);
        }
        a1 |= a0 & c1;
        a0 &= !c1;
        b1 |= b0 & c1;
        b0 &= !c1;
        let mut a_hi = (u64::from(a0) << 31).wrapping_add(u64::from(a1));
        let mut b_hi = (u64::from(b0) << 31).wrapping_add(u64::from(b1));
        let mut a_lo = rd(bf, a);
        let mut b_lo = rd(bf, b);

        let (mut pa, mut pb, mut qa, mut qb) = (1i64, 0i64, 0i64, 1i64);
        for i in 0..31 {
            let rz = b_hi.wrapping_sub(a_hi);
            let rt = ((rz ^ ((a_hi ^ b_hi) & (a_hi ^ rz))) >> 63) as u32;
            let oa = (a_lo >> i) & 1;
            let ob = (b_lo >> i) & 1;
            let c_ab = oa & ob & rt;
            let c_ba = oa & ob & !rt;
            let c_a = c_ab | (oa ^ 1);

            a_lo = a_lo.wrapping_sub(b_lo & c_ab.wrapping_neg());
            a_hi = a_hi.wrapping_sub(b_hi & u64::from(c_ab).wrapping_neg());
            pa = pa.wrapping_sub(qa & i64::from(c_ab).wrapping_neg());
            pb = pb.wrapping_sub(qb & i64::from(c_ab).wrapping_neg());
            b_lo = b_lo.wrapping_sub(a_lo & c_ba.wrapping_neg());
            b_hi = b_hi.wrapping_sub(a_hi & u64::from(c_ba).wrapping_neg());
            qa = qa.wrapping_sub(pa & i64::from(c_ba).wrapping_neg());
            qb = qb.wrapping_sub(pb & i64::from(c_ba).wrapping_neg());

            a_lo = a_lo.wrapping_add(a_lo & c_a.wrapping_sub(1));
            pa = pa.wrapping_add(pa & i64::from(c_a).wrapping_sub(1));
            pb = pb.wrapping_add(pb & i64::from(c_a).wrapping_sub(1));
            a_hi ^= (a_hi ^ (a_hi >> 1)) & u64::from(c_a).wrapping_neg();
            b_lo = b_lo.wrapping_add(b_lo & c_a.wrapping_neg());
            qa = qa.wrapping_add(qa & i64::from(c_a).wrapping_neg());
            qb = qb.wrapping_add(qb & i64::from(c_a).wrapping_neg());
            b_hi ^= (b_hi ^ (b_hi >> 1)) & u64::from(c_a).wrapping_sub(1);
        }

        let r = zint_co_reduce(bf, a, b, len, pa, pb, qa, qb);
        pa = pa.wrapping_sub(pa.wrapping_add(pa) & i64::from(r & 1).wrapping_neg());
        pb = pb.wrapping_sub(pb.wrapping_add(pb) & i64::from(r & 1).wrapping_neg());
        qa = qa.wrapping_sub(qa.wrapping_add(qa) & i64::from(r >> 1).wrapping_neg());
        qb = qb.wrapping_sub(qb.wrapping_add(qb) & i64::from(r >> 1).wrapping_neg());
        zint_co_reduce_mod(bf, u0, u1, y, len, y0i, pa, pb, qa, qb);
        zint_co_reduce_mod(bf, v0, v1, x, len, x0i, pa, pb, qa, qb);
        num -= 30;
    }

    let mut rc = rd(bf, a) ^ 1;
    for j in 1..len {
        rc |= rd(bf, a + j);
    }
    (1u32.wrapping_sub((rc | rc.wrapping_neg()) >> 31) & rd(bf, x) & rd(bf, y)) != 0
}

/// `x ← x + k·y·2^(31·sch + scl)` (`zint_add_scaled_mul_small`); `y` is a
/// separate slice.
#[allow(clippy::too_many_arguments)]
fn zint_add_scaled_mul_small(
    xb: &mut [u32],
    x: usize,
    xlen: usize,
    yb: &[u32],
    y: usize,
    ylen: usize,
    k: i32,
    sch: usize,
    scl: u32,
) {
    if ylen == 0 {
        return;
    }
    let ysign = (rd(yb, y + ylen - 1) >> 30).wrapping_neg() >> 1;
    let mut tw = 0u32;
    let mut cc = 0i32;
    for u in sch..xlen {
        let v = u - sch;
        let wy = if v < ylen { rd(yb, y + v) } else { ysign };
        let wys = ((wy << scl) & 0x7FFF_FFFF) | tw;
        tw = wy >> (31 - scl);
        let z = (i64::from(wys) * i64::from(k))
            .wrapping_add(i64::from(rd(xb, x + u)))
            .wrapping_add(i64::from(cc)) as u64;
        wr(xb, x + u, (z as u32) & 0x7FFF_FFFF);
        cc = ((z >> 31) as u32) as i32;
    }
}

/// `x ← x − y·2^(31·sch + scl)` (`zint_sub_scaled`); `y` is a separate
/// slice.
#[allow(clippy::too_many_arguments)]
fn zint_sub_scaled(
    xb: &mut [u32],
    x: usize,
    xlen: usize,
    yb: &[u32],
    y: usize,
    ylen: usize,
    sch: usize,
    scl: u32,
) {
    if ylen == 0 {
        return;
    }
    let ysign = (rd(yb, y + ylen - 1) >> 30).wrapping_neg() >> 1;
    let mut tw = 0u32;
    let mut cc = 0u32;
    for u in sch..xlen {
        let v = u - sch;
        let wy = if v < ylen { rd(yb, y + v) } else { ysign };
        let wys = ((wy << scl) & 0x7FFF_FFFF) | tw;
        tw = wy >> (31 - scl);
        let w = rd(xb, x + u).wrapping_sub(wys).wrapping_sub(cc);
        wr(xb, x + u, w & 0x7FFF_FFFF);
        cc = w >> 31;
    }
}

/// One-word signed integer to plain `i32`.
#[inline]
fn zint_one_to_plain(w: u32) -> i32 {
    (w | ((w & 0x4000_0000) << 1)) as i32
}

/// Big-integer polynomial (`flen` words, stride `fstride`) to floating
/// point (`poly_big_to_fp`).
#[allow(clippy::too_many_arguments)]
fn poly_big_to_fp(
    d: &mut [Fpr],
    doff: usize,
    b: &[u32],
    f: usize,
    flen: usize,
    fstride: usize,
    logn: u32,
) {
    let n = 1usize << logn;
    if flen == 0 {
        for u in 0..n {
            wr(d, doff + u, fpr::ZERO);
        }
        return;
    }
    let mut fo = f;
    for u in 0..n {
        let neg = (rd(b, fo + flen - 1) >> 30).wrapping_neg();
        let xm = neg >> 1;
        let mut cc = neg & 1;
        let mut x = fpr::ZERO;
        let mut fsc = fpr::ONE;
        for v in 0..flen {
            let mut w = (rd(b, fo + v) ^ xm).wrapping_add(cc);
            cc = w >> 31;
            w &= 0x7FFF_FFFF;
            w = w.wrapping_sub((w << 1) & neg);
            x = fpr::add(x, fpr::mul(fpr::of(i64::from(w as i32)), fsc));
            fsc = fpr::mul(fsc, fpr::PTWO31);
        }
        wr(d, doff + u, x);
        fo += fstride;
    }
}

/// One-word polynomial to `i8` in `[−lim, lim]` (`poly_big_to_small`);
/// constant time, `false` if a value is out of range.
fn poly_big_to_small(d: &mut [i8], b: &[u32], s: usize, lim: i32) -> bool {
    let mut bad = 0u32;
    for (u, x) in d.iter_mut().enumerate() {
        let z = zint_one_to_plain(rd(b, s + u));
        bad |= (z.wrapping_add(lim) as u32 | lim.wrapping_sub(z) as u32) >> 31;
        *x = z as i8;
    }
    bad == 0
}

/// `F ← F − k·f·2^(31·sch + scl)` by schoolbook product modulo `Xⁿ + 1`
/// (`poly_sub_scaled`, deep levels).
#[allow(clippy::too_many_arguments)]
fn poly_sub_scaled(
    b: &mut [u32],
    ff: usize,
    fflen: usize,
    ffstride: usize,
    f: usize,
    flen: usize,
    fstride: usize,
    k: &[i32],
    sch: usize,
    scl: u32,
    logn: u32,
) {
    let n = 1usize << logn;
    let mut fsrc = WipedVec::<u32, 1>(vec![[0]; n * fstride]);
    for (i, w) in fsrc.0.iter_mut().enumerate() {
        w[0] = rd(b, f + i);
    }
    let fsrc = fsrc.0.as_flattened();
    for u in 0..n {
        let mut kf = rd(k, u).wrapping_neg();
        let mut x = ff + u * ffstride;
        let mut y = 0;
        for v in 0..n {
            zint_add_scaled_mul_small(b, x, fflen, fsrc, y, flen, kf, sch, scl);
            if u + v == n - 1 {
                x = ff;
                kf = kf.wrapping_neg();
            } else {
                x += ffstride;
            }
            y += fstride;
        }
    }
}

/// Same product through NTTs modulo `flen + 1` small primes
/// (`poly_sub_scaled_ntt`); `sc`: scratch buffer.
#[allow(clippy::too_many_arguments)]
fn poly_sub_scaled_ntt(
    b: &mut [u32],
    ff: usize,
    fflen: usize,
    ffstride: usize,
    f: usize,
    flen: usize,
    fstride: usize,
    k: &[i32],
    sch: usize,
    scl: u32,
    logn: u32,
    sc: &mut [u32],
) {
    let n = 1usize << logn;
    let tlen = flen + 1;
    let gm = 0;
    let igm = gm + n;
    let fk = igm + n;
    let t1 = fk + n * tlen;
    for u in 0..tlen {
        let (p, g, _) = prime(u);
        let p0i = modp_ninv31(p);
        let r2 = modp_r2(p, p0i);
        let rx = modp_rx(flen as u32, p, p0i, r2);
        modp_mkgm2(sc, gm, igm, logn, g, p, p0i);
        for v in 0..n {
            wr(sc, t1 + v, modp_set(rd(k, v), p));
        }
        ntt2(sc, t1, gm, logn, p, p0i);
        for v in 0..n {
            let r = zint_mod_small_signed(b, f + v * fstride, flen, p, p0i, r2, rx);
            wr(sc, fk + u + v * tlen, r);
        }
        ntt2_ext(sc, fk + u, tlen, gm, logn, p, p0i);
        for v in 0..n {
            let x = fk + u + v * tlen;
            let r = modp_montymul(modp_montymul(rd(sc, t1 + v), rd(sc, x), p, p0i), r2, p, p0i);
            wr(sc, x, r);
        }
        intt2_ext(sc, fk + u, tlen, igm, logn, p, p0i);
    }
    zint_rebuild_crt(sc, fk, tlen, tlen, n, true, t1);
    for u in 0..n {
        zint_sub_scaled(
            b,
            ff + u * ffstride,
            fflen,
            sc,
            fk + u * tlen,
            tlen,
            sch,
            scl,
        );
    }
}

// ---------------------------------------------------------------------------
// Sampling of f, g
// ---------------------------------------------------------------------------

/// 64-bit little-endian word from the SHAKE256 stream.
fn get_rng_u64(rng: &mut XofReader<136>) -> u64 {
    let mut t = [0u8; 8];
    rng.read(&mut t);
    u64::from_le_bytes(t)
}

/// Sum of `2^(10−logn)` samples of the Gaussian of standard deviation
/// `1.17·√(q/2048)` (`mkgauss`), table scanned entirely.
fn mkgauss(rng: &mut XofReader<136>, logn: u32) -> i32 {
    let g = 1u32 << (10 - logn);
    let mut val = 0i32;
    for _ in 0..g {
        let mut r = get_rng_u64(rng);
        let neg = (r >> 63) as u32;
        r &= !(1u64 << 63);
        let mut f = (r.wrapping_sub(rd(&GAUSS_1024_12289, 0)) >> 63) as u32;
        let mut v = 0u32;
        r = get_rng_u64(rng);
        r &= !(1u64 << 63);
        for (k, &c) in GAUSS_1024_12289.iter().enumerate().skip(1) {
            let t = ((r.wrapping_sub(c) >> 63) as u32) ^ 1;
            v |= (k as u32) & (t & (f ^ 1)).wrapping_neg();
            f |= t;
        }
        v = (v ^ neg.wrapping_neg()).wrapping_add(neg);
        val = val.wrapping_add(v as i32);
    }
    val
}

/// Polynomial with Gaussian coefficients in `[−127, 127]` and odd sum
/// (`poly_small_mkgauss`, so that the resultant is odd).
fn poly_small_mkgauss(rng: &mut XofReader<136>, f: &mut [i8], logn: u32) {
    let n = 1usize << logn;
    let mut mod2 = 0u32;
    for u in 0..n {
        loop {
            let s = mkgauss(rng, logn);
            if !(-127..=127).contains(&s) {
                continue;
            }
            if u == n - 1 {
                if (mod2 ^ (s & 1) as u32) == 0 {
                    continue;
                }
            } else {
                mod2 ^= (s & 1) as u32;
            }
            wr(f, u, s as i8);
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// NTRUSolve
// ---------------------------------------------------------------------------

/// Maximum size (31-bit words) of `f, g` at each depth.
const MAX_BL_SMALL: [usize; 11] = [1, 1, 2, 2, 4, 7, 14, 27, 53, 106, 209];
/// Maximum size (31-bit words) of `F, G` at each depth.
const MAX_BL_LARGE: [usize; 10] = [2, 2, 5, 7, 12, 21, 40, 78, 157, 308];
/// Average and standard deviation of the bit length of `f, g` at each
/// depth.
const BITLENGTH: [(i32, i32); 11] = [
    (4, 0),
    (11, 1),
    (24, 1),
    (50, 1),
    (102, 1),
    (202, 2),
    (401, 4),
    (794, 5),
    (1577, 8),
    (3138, 13),
    (6308, 25),
];
/// Depth up to which `poly_sub_scaled_ntt` is used.
const DEPTH_INT_FG: u32 = 4;

/// Computes `f, g` reduced to depth `depth` (field norms) at `data`, in
/// RNS (`make_fg_step`).
fn make_fg_step(b: &mut [u32], data: usize, logn: u32, depth: usize, in_ntt: bool, out_ntt: bool) {
    let n = 1usize << logn;
    let hn = n >> 1;
    let slen = rd(&MAX_BL_SMALL, depth);
    let tlen = rd(&MAX_BL_SMALL, depth + 1);

    let fd = data;
    let gd = fd + hn * tlen;
    let fs = gd + hn * tlen;
    let gs = fs + n * slen;
    let gm = gs + n * slen;
    let igm = gm + n;
    let t1 = igm + n;
    mv(b, fs, data, 2 * n * slen);

    for u in 0..slen {
        let (p, g, _) = prime(u);
        let p0i = modp_ninv31(p);
        let r2 = modp_r2(p, p0i);
        modp_mkgm2(b, gm, igm, logn, g, p, p0i);

        for (src, dst) in [(fs, fd), (gs, gd)] {
            for v in 0..n {
                wr(b, t1 + v, rd(b, src + u + v * slen));
            }
            if !in_ntt {
                ntt2(b, t1, gm, logn, p, p0i);
            }
            for v in 0..hn {
                let w0 = rd(b, t1 + (v << 1));
                let w1 = rd(b, t1 + (v << 1) + 1);
                wr(
                    b,
                    dst + u + v * tlen,
                    modp_montymul(modp_montymul(w0, w1, p, p0i), r2, p, p0i),
                );
            }
            if in_ntt {
                intt2_ext(b, src + u, slen, igm, logn, p, p0i);
            }
        }

        if !out_ntt {
            intt2_ext(b, fd + u, tlen, igm, logn - 1, p, p0i);
            intt2_ext(b, gd + u, tlen, igm, logn - 1, p, p0i);
        }
    }

    zint_rebuild_crt(b, fs, slen, slen, n, true, gm);
    zint_rebuild_crt(b, gs, slen, slen, n, true, gm);

    for u in slen..tlen {
        let (p, g, _) = prime(u);
        let p0i = modp_ninv31(p);
        let r2 = modp_r2(p, p0i);
        let rx = modp_rx(slen as u32, p, p0i, r2);
        modp_mkgm2(b, gm, igm, logn, g, p, p0i);
        for (src, dst) in [(fs, fd), (gs, gd)] {
            for v in 0..n {
                let r = zint_mod_small_signed(b, src + v * slen, slen, p, p0i, r2, rx);
                wr(b, t1 + v, r);
            }
            ntt2(b, t1, gm, logn, p, p0i);
            for v in 0..hn {
                let w0 = rd(b, t1 + (v << 1));
                let w1 = rd(b, t1 + (v << 1) + 1);
                wr(
                    b,
                    dst + u + v * tlen,
                    modp_montymul(modp_montymul(w0, w1, p, p0i), r2, p, p0i),
                );
            }
        }
        if !out_ntt {
            intt2_ext(b, fd + u, tlen, igm, logn - 1, p, p0i);
            intt2_ext(b, gd + u, tlen, igm, logn - 1, p, p0i);
        }
    }
}

/// `f, g` at depth `depth` (`make_fg`), written at `data`.
fn make_fg(b: &mut [u32], data: usize, f: &[i8], g: &[i8], logn: u32, depth: u32, out_ntt: bool) {
    let n = 1usize << logn;
    let ft = data;
    let gt = ft + n;
    let (p0, g0, _) = prime(0);
    for u in 0..n {
        wr(b, ft + u, modp_set(i32::from(rd(f, u)), p0));
        wr(b, gt + u, modp_set(i32::from(rd(g, u)), p0));
    }
    if depth == 0 && out_ntt {
        let p0i = modp_ninv31(p0);
        let gm = gt + n;
        let igm = gm + n;
        modp_mkgm2(b, gm, igm, logn, g0, p0, p0i);
        ntt2(b, ft, gm, logn, p0, p0i);
        ntt2(b, gt, gm, logn, p0, p0i);
        return;
    }
    for d in 0..depth {
        make_fg_step(
            b,
            data,
            logn - d,
            d as usize,
            d != 0,
            (d + 1) < depth || out_ntt,
        );
    }
}

/// Deepest level (degree 1): Bézout on the resultants (`solve_NTRU_deepest`).
fn solve_deepest(b: &mut [u32], logn_top: u32, f: &[i8], g: &[i8]) -> bool {
    let len = rd(&MAX_BL_SMALL, logn_top as usize);
    let fp_ = 0;
    let gp_ = fp_ + len;
    let fp = gp_ + len;
    let gp = fp + len;
    let t1 = gp + len;

    make_fg(b, fp, f, g, logn_top, logn_top, false);
    zint_rebuild_crt(b, fp, len, len, 2, false, t1);
    if !zint_bezout(b, gp_, fp_, fp, gp, len, t1) {
        return false;
    }
    let c1 = zint_mul_small(b, fp_, len, 12289);
    let c2 = zint_mul_small(b, gp_, len, 12289);
    (c1 | c2) == 0
}

/// Intermediate level (`solve_NTRU_intermediate`): lifts `(F, G)` from
/// depth `depth + 1` and reduces it against `(f, g)` (Babai).
#[allow(clippy::too_many_lines)]
fn solve_intermediate(
    b: &mut [u32],
    fb: &mut [Fpr],
    logn_top: u32,
    f: &[i8],
    g: &[i8],
    depth: u32,
) -> bool {
    let logn = logn_top - depth;
    let n = 1usize << logn;
    let hn = n >> 1;
    let d = depth as usize;
    let slen = rd(&MAX_BL_SMALL, d);
    let dlen = rd(&MAX_BL_SMALL, d + 1);
    let llen = rd(&MAX_BL_LARGE, d);

    let fd0 = 0;
    let gd0 = fd0 + dlen * hn;
    let ft0 = gd0 + dlen * hn;
    make_fg(b, ft0, f, g, logn_top, depth, true);

    let fbig = 0;
    let gbig = fbig + n * llen;
    let mut t1 = gbig + n * llen;
    mv(b, t1, ft0, 2 * n * slen);
    let ft = t1;
    let gt = ft + slen * n;
    t1 = gt + slen * n;
    mv(b, t1, fd0, 2 * hn * dlen);
    let fd = t1;
    let gd = fd + hn * dlen;

    for u in 0..llen {
        let (p, _, _) = prime(u);
        let p0i = modp_ninv31(p);
        let r2 = modp_r2(p, p0i);
        let rx = modp_rx(dlen as u32, p, p0i, r2);
        for v in 0..hn {
            let x = zint_mod_small_signed(b, fd + v * dlen, dlen, p, p0i, r2, rx);
            let y = zint_mod_small_signed(b, gd + v * dlen, dlen, p, p0i, r2, rx);
            wr(b, fbig + u + v * llen, x);
            wr(b, gbig + u + v * llen, y);
        }
    }

    for u in 0..llen {
        let (p, root, _) = prime(u);
        let p0i = modp_ninv31(p);
        let r2 = modp_r2(p, p0i);

        if u == slen {
            zint_rebuild_crt(b, ft, slen, slen, n, true, t1);
            zint_rebuild_crt(b, gt, slen, slen, n, true, t1);
        }

        let gm = t1;
        let igm = gm + n;
        let fx = igm + n;
        let gx = fx + n;
        modp_mkgm2(b, gm, igm, logn, root, p, p0i);

        if u < slen {
            for v in 0..n {
                wr(b, fx + v, rd(b, ft + u + v * slen));
                wr(b, gx + v, rd(b, gt + u + v * slen));
            }
            intt2_ext(b, ft + u, slen, igm, logn, p, p0i);
            intt2_ext(b, gt + u, slen, igm, logn, p, p0i);
        } else {
            let rx = modp_rx(slen as u32, p, p0i, r2);
            for v in 0..n {
                let x = zint_mod_small_signed(b, ft + v * slen, slen, p, p0i, r2, rx);
                let y = zint_mod_small_signed(b, gt + v * slen, slen, p, p0i, r2, rx);
                wr(b, fx + v, x);
                wr(b, gx + v, y);
            }
            ntt2(b, fx, gm, logn, p, p0i);
            ntt2(b, gx, gm, logn, p, p0i);
        }

        let fp = gx + n;
        let gp = fp + hn;
        for v in 0..hn {
            wr(b, fp + v, rd(b, fbig + u + v * llen));
            wr(b, gp + v, rd(b, gbig + u + v * llen));
        }
        ntt2(b, fp, gm, logn - 1, p, p0i);
        ntt2(b, gp, gm, logn - 1, p, p0i);

        lift_step(b, fbig + u, gbig + u, llen, fx, gx, fp, gp, hn, p, p0i, r2);
        intt2_ext(b, fbig + u, llen, igm, logn, p, p0i);
        intt2_ext(b, gbig + u, llen, igm, logn, p, p0i);
    }

    zint_rebuild_crt(b, fbig, llen, llen, n, true, t1);
    zint_rebuild_crt(b, gbig, llen, llen, n, true, t1);

    // Babai reduction in floating point.
    let rt3 = 0;
    let rt4 = rt3 + n;
    let rt5 = rt4 + n;
    let rt1 = rt5 + (n >> 1);
    let rt2 = rt1 + n;
    let mut k = WipedVec::<i32, 1>(vec![[0]; n]);
    let mut sc = WipedVec::<u32, 1>(vec![[0]; 3 * n + n * (slen + 1) + slen + 2]);

    let rlen = slen.min(10);
    poly_big_to_fp(fb, rt3, b, ft + slen - rlen, rlen, slen, logn);
    poly_big_to_fp(fb, rt4, b, gt + slen - rlen, rlen, slen, logn);
    let scale_fg = 31 * (slen - rlen) as i32;
    let (avg, std) = rd(&BITLENGTH, d);
    let minbl_fg = avg - 6 * std;
    let maxbl_fg = avg + 6 * std;

    fft(fb, rt3, logn);
    fft(fb, rt4, logn);
    poly_invnorm2_fft(fb, rt5, rt3, rt4, logn);
    poly_adj_fft(fb, rt3, logn);
    poly_adj_fft(fb, rt4, logn);

    let mut fglen = llen;
    let mut maxbl_fg_big = 31 * llen as i32;
    let mut scale_k = maxbl_fg_big - minbl_fg;

    loop {
        let rlen = fglen.min(10);
        let scale_fg_big = 31 * (fglen - rlen) as i32;
        poly_big_to_fp(fb, rt1, b, fbig + fglen - rlen, rlen, llen, logn);
        poly_big_to_fp(fb, rt2, b, gbig + fglen - rlen, rlen, llen, logn);

        fft(fb, rt1, logn);
        fft(fb, rt2, logn);
        poly_mul_fft(fb, rt1, rt3, logn);
        poly_mul_fft(fb, rt2, rt4, logn);
        poly_add(fb, rt2, rt1, logn);
        poly_mul_autoadj_fft(fb, rt2, rt5, logn);
        ifft(fb, rt2, logn);

        let mut dc = scale_k - scale_fg_big + scale_fg;
        let mut pt = if dc < 0 {
            dc = -dc;
            fpr::TWO
        } else {
            fpr::ONEHALF
        };
        let mut pdc = fpr::ONE;
        while dc != 0 {
            if dc & 1 != 0 {
                pdc = fpr::mul(pdc, pt);
            }
            dc >>= 1;
            pt = fpr::sqr(pt);
        }

        let mut bad = 0i32;
        for (u, kv) in k.0.iter_mut().enumerate() {
            let xv = fpr::mul(rd(fb, rt2 + u), pdc);
            bad |= (fpr::lt(fpr::MTWO31M1, xv) & fpr::lt(xv, fpr::PTWO31M1)) ^ 1;
            kv[0] = fpr::rint(xv) as i32;
        }
        if bad != 0 {
            return false;
        }

        let sch = (scale_k / 31) as usize;
        let scl = (scale_k % 31) as u32;
        let kk = k.0.as_flattened();
        if depth <= DEPTH_INT_FG {
            let s = sc.0.as_flattened_mut();
            poly_sub_scaled_ntt(b, fbig, fglen, llen, ft, slen, slen, kk, sch, scl, logn, s);
            poly_sub_scaled_ntt(b, gbig, fglen, llen, gt, slen, slen, kk, sch, scl, logn, s);
        } else {
            poly_sub_scaled(b, fbig, fglen, llen, ft, slen, slen, kk, sch, scl, logn);
            poly_sub_scaled(b, gbig, fglen, llen, gt, slen, slen, kk, sch, scl, logn);
        }

        let new_maxbl = scale_k + maxbl_fg + 10;
        if new_maxbl < maxbl_fg_big {
            maxbl_fg_big = new_maxbl;
            if fglen as i32 * 31 >= maxbl_fg_big + 31 {
                fglen -= 1;
            }
        }

        if scale_k <= 0 {
            break;
        }
        scale_k = (scale_k - 25).max(0);
    }

    if fglen < slen {
        for u in 0..n {
            for base in [fbig + u * llen, gbig + u * llen] {
                let sw = (rd(b, base + fglen - 1) >> 30).wrapping_neg() >> 1;
                for v in fglen..slen {
                    wr(b, base + v, sw);
                }
            }
        }
    }

    for u in 0..(n << 1) {
        mv(b, u * slen, u * llen, slen);
    }
    true
}

/// Lifting step shared by the intermediate levels: from `(F', G')` at the
/// lower degree (NTT, at `fp`, `gp`) and `f, g` (NTT, at `fx`, `gx`),
/// `F ← F'(x²)·g(−x)`, `G ← G'(x²)·f(−x)` in NTT form, written with stride
/// `llen` at `fd`, `gd`.
#[allow(clippy::too_many_arguments)]
fn lift_step(
    b: &mut [u32],
    fd: usize,
    gd: usize,
    llen: usize,
    fx: usize,
    gx: usize,
    fp: usize,
    gp: usize,
    hn: usize,
    p: u32,
    p0i: u32,
    r2: u32,
) {
    for v in 0..hn {
        let x = fd + (v << 1) * llen;
        let y = gd + (v << 1) * llen;
        let ft_a = rd(b, fx + (v << 1));
        let ft_b = rd(b, fx + (v << 1) + 1);
        let gt_a = rd(b, gx + (v << 1));
        let gt_b = rd(b, gx + (v << 1) + 1);
        let m_fp = modp_montymul(rd(b, fp + v), r2, p, p0i);
        let m_gp = modp_montymul(rd(b, gp + v), r2, p, p0i);
        wr(b, x, modp_montymul(gt_b, m_fp, p, p0i));
        wr(b, x + llen, modp_montymul(gt_a, m_fp, p, p0i));
        wr(b, y, modp_montymul(ft_b, m_gp, p, p0i));
        wr(b, y + llen, modp_montymul(ft_a, m_gp, p, p0i));
    }
}

/// Depth 1, binary case (`solve_NTRU_binary_depth1`).
#[allow(clippy::too_many_lines)]
fn solve_depth1(b: &mut [u32], fb: &mut [Fpr], logn_top: u32, f: &[i8], g: &[i8]) -> bool {
    let depth = 1usize;
    let n_top = 1usize << logn_top;
    let logn = logn_top - 1;
    let n = 1usize << logn;
    let hn = n >> 1;
    let slen = rd(&MAX_BL_SMALL, depth);
    let dlen = rd(&MAX_BL_SMALL, depth + 1);
    let llen = rd(&MAX_BL_LARGE, depth);

    let fd = 0;
    let gd = fd + dlen * hn;
    let fbig0 = gd + dlen * hn;
    let gbig0 = fbig0 + llen * n;

    for u in 0..llen {
        let (p, _, _) = prime(u);
        let p0i = modp_ninv31(p);
        let r2 = modp_r2(p, p0i);
        let rx = modp_rx(dlen as u32, p, p0i, r2);
        for v in 0..hn {
            let x = zint_mod_small_signed(b, fd + v * dlen, dlen, p, p0i, r2, rx);
            let y = zint_mod_small_signed(b, gd + v * dlen, dlen, p, p0i, r2, rx);
            wr(b, fbig0 + u + v * llen, x);
            wr(b, gbig0 + u + v * llen, y);
        }
    }

    mv(b, 0, fbig0, llen * n);
    let fbig = 0;
    mv(b, fbig + llen * n, gbig0, llen * n);
    let gbig = fbig + llen * n;
    let ft = gbig + llen * n;
    let gt = ft + slen * n;
    let t1 = gt + slen * n;

    for u in 0..llen {
        let (p, root, _) = prime(u);
        let p0i = modp_ninv31(p);
        let r2 = modp_r2(p, p0i);

        let gm = t1;
        let mut igm = gm + n_top;
        let mut fx = igm + n;
        let mut gx = fx + n_top;
        modp_mkgm2(b, gm, igm, logn_top, root, p, p0i);

        for v in 0..n_top {
            wr(b, fx + v, modp_set(i32::from(rd(f, v)), p));
            wr(b, gx + v, modp_set(i32::from(rd(g, v)), p));
        }
        ntt2(b, fx, gm, logn_top, p, p0i);
        ntt2(b, gx, gm, logn_top, p, p0i);
        for e in (logn + 1..=logn_top).rev() {
            modp_poly_rec_res(b, fx, e, p, p0i, r2);
            modp_poly_rec_res(b, gx, e, p, p0i, r2);
        }

        mv(b, gm + n, igm, n);
        igm = gm + n;
        mv(b, igm + n, fx, n);
        fx = igm + n;
        mv(b, fx + n, gx, n);
        gx = fx + n;

        let fp = gx + n;
        let gp = fp + hn;
        for v in 0..hn {
            wr(b, fp + v, rd(b, fbig + u + v * llen));
            wr(b, gp + v, rd(b, gbig + u + v * llen));
        }
        ntt2(b, fp, gm, logn - 1, p, p0i);
        ntt2(b, gp, gm, logn - 1, p, p0i);

        lift_step(b, fbig + u, gbig + u, llen, fx, gx, fp, gp, hn, p, p0i, r2);
        intt2_ext(b, fbig + u, llen, igm, logn, p, p0i);
        intt2_ext(b, gbig + u, llen, igm, logn, p, p0i);

        if u < slen {
            intt2(b, fx, igm, logn, p, p0i);
            intt2(b, gx, igm, logn, p, p0i);
            for v in 0..n {
                wr(b, ft + u + v * slen, rd(b, fx + v));
                wr(b, gt + u + v * slen, rd(b, gx + v));
            }
        }
    }

    zint_rebuild_crt(b, fbig, llen, llen, n << 1, true, t1);
    zint_rebuild_crt(b, ft, slen, slen, n << 1, true, t1);

    let (rt1, rt2, rt3, rt4, rt5, rt6) = (0, n, 2 * n, 3 * n, 4 * n, 5 * n);
    poly_big_to_fp(fb, rt1, b, fbig, llen, llen, logn);
    poly_big_to_fp(fb, rt2, b, gbig, llen, llen, logn);
    poly_big_to_fp(fb, rt3, b, ft, slen, slen, logn);
    poly_big_to_fp(fb, rt4, b, gt, slen, slen, logn);

    fft(fb, rt1, logn);
    fft(fb, rt2, logn);
    fft(fb, rt3, logn);
    fft(fb, rt4, logn);

    poly_add_muladj_fft(fb, rt5, rt1, rt2, rt3, rt4, logn);
    poly_invnorm2_fft(fb, rt6, rt3, rt4, logn);
    poly_mul_autoadj_fft(fb, rt5, rt6, logn);
    ifft(fb, rt5, logn);
    let mut bad = 0i32;
    for u in 0..n {
        let z = rd(fb, rt5 + u);
        bad |= (fpr::lt(z, fpr::PTWO63M1) & fpr::lt(fpr::MTWO63M1, z)) ^ 1;
        wr(fb, rt5 + u, fpr::of(fpr::rint(z)));
    }
    if bad != 0 {
        return false;
    }
    fft(fb, rt5, logn);

    poly_mul_fft(fb, rt3, rt5, logn);
    poly_mul_fft(fb, rt4, rt5, logn);
    poly_sub(fb, rt1, rt3, logn);
    poly_sub(fb, rt2, rt4, logn);
    ifft(fb, rt1, logn);
    ifft(fb, rt2, logn);

    for u in 0..n {
        wr(b, u, fpr::rint(rd(fb, rt1 + u)) as u32);
        wr(b, n + u, fpr::rint(rd(fb, rt2 + u)) as u32);
    }
    true
}

/// Depth 0, binary case (`solve_NTRU_binary_depth0`): lifting and final
/// reduction modulo a single prime.
#[allow(clippy::too_many_lines)]
fn solve_depth0(b: &mut [u32], fb: &mut [Fpr], logn: u32, f: &[i8], g: &[i8]) -> bool {
    let n = 1usize << logn;
    let hn = n >> 1;
    let (p, root, _) = prime(0);
    let p0i = modp_ninv31(p);
    let r2 = modp_r2(p, p0i);

    let fp = 0;
    let gp = fp + hn;
    let ft = gp + hn;
    let gt = ft + n;
    let gm = gt + n;
    let igm = gm + n;

    modp_mkgm2(b, gm, igm, logn, root, p, p0i);
    for u in 0..hn {
        wr(b, fp + u, modp_set(zint_one_to_plain(rd(b, fp + u)), p));
        wr(b, gp + u, modp_set(zint_one_to_plain(rd(b, gp + u)), p));
    }
    ntt2(b, fp, gm, logn - 1, p, p0i);
    ntt2(b, gp, gm, logn - 1, p, p0i);
    for u in 0..n {
        wr(b, ft + u, modp_set(i32::from(rd(f, u)), p));
        wr(b, gt + u, modp_set(i32::from(rd(g, u)), p));
    }
    ntt2(b, ft, gm, logn, p, p0i);
    ntt2(b, gt, gm, logn, p, p0i);
    for u in (0..n).step_by(2) {
        let ft_a = rd(b, ft + u);
        let ft_b = rd(b, ft + u + 1);
        let gt_a = rd(b, gt + u);
        let gt_b = rd(b, gt + u + 1);
        let m_fp = modp_montymul(rd(b, fp + (u >> 1)), r2, p, p0i);
        let m_gp = modp_montymul(rd(b, gp + (u >> 1)), r2, p, p0i);
        wr(b, ft + u, modp_montymul(gt_b, m_fp, p, p0i));
        wr(b, ft + u + 1, modp_montymul(gt_a, m_fp, p, p0i));
        wr(b, gt + u, modp_montymul(ft_b, m_gp, p, p0i));
        wr(b, gt + u + 1, modp_montymul(ft_a, m_gp, p, p0i));
    }
    intt2(b, ft, igm, logn, p, p0i);
    intt2(b, gt, igm, logn, p, p0i);

    let gp = fp + n;
    let t1 = gp + n;
    mv(b, fp, ft, 2 * n);

    let t2 = t1 + n;
    let t3 = t2 + n;
    let t4 = t3 + n;
    let t5 = t4 + n;

    modp_mkgm2(b, t1, t2, logn, root, p, p0i);
    ntt2(b, fp, t1, logn, p, p0i);
    ntt2(b, gp, t1, logn, p, p0i);

    // t2 ← F·adj(f) + G·adj(g), t3 ← f·adj(f) + g·adj(g) (NTT form).
    for (first, src, big) in [(true, f, fp), (false, g, gp)] {
        let s0 = modp_set(i32::from(rd(src, 0)), p);
        wr(b, t4, s0);
        wr(b, t5, s0);
        for u in 1..n {
            wr(b, t4 + u, modp_set(i32::from(rd(src, u)), p));
            wr(b, t5 + n - u, modp_set(-i32::from(rd(src, u)), p));
        }
        ntt2(b, t4, t1, logn, p, p0i);
        ntt2(b, t5, t1, logn, p, p0i);
        for u in 0..n {
            let w = modp_montymul(rd(b, t5 + u), r2, p, p0i);
            let x = modp_montymul(w, rd(b, big + u), p, p0i);
            let y = modp_montymul(w, rd(b, t4 + u), p, p0i);
            if first {
                wr(b, t2 + u, x);
                wr(b, t3 + u, y);
            } else {
                wr(b, t2 + u, modp_add(rd(b, t2 + u), x, p));
                wr(b, t3 + u, modp_add(rd(b, t3 + u), y, p));
            }
        }
    }

    modp_mkgm2(b, t1, t4, logn, root, p, p0i);
    intt2(b, t2, t4, logn, p, p0i);
    intt2(b, t3, t4, logn, p, p0i);
    for u in 0..n {
        wr(b, t1 + u, modp_norm(rd(b, t2 + u), p) as u32);
        wr(b, t2 + u, modp_norm(rd(b, t3 + u), p) as u32);
    }

    // k = round((F·adj(f) + G·adj(g)) / (f·adj(f) + g·adj(g))).
    let (ra, rt2, rt3) = (0, n, n + (n >> 1));
    for u in 0..n {
        wr(fb, ra + u, fpr::of(i64::from(rd(b, t2 + u) as i32)));
    }
    fft(fb, ra, logn);
    mv(fb, rt2, ra, hn);
    for u in 0..n {
        wr(fb, rt3 + u, fpr::of(i64::from(rd(b, t1 + u) as i32)));
    }
    fft(fb, rt3, logn);
    poly_div_autoadj_fft(fb, rt3, rt2, logn);
    ifft(fb, rt3, logn);
    for u in 0..n {
        wr(b, t1 + u, modp_set(fpr::rint(rd(fb, rt3 + u)) as i32, p));
    }

    let t2 = t1 + n;
    let t3 = t2 + n;
    let t4 = t3 + n;
    let t5 = t4 + n;
    modp_mkgm2(b, t2, t3, logn, root, p, p0i);
    for u in 0..n {
        wr(b, t4 + u, modp_set(i32::from(rd(f, u)), p));
        wr(b, t5 + u, modp_set(i32::from(rd(g, u)), p));
    }
    ntt2(b, t1, t2, logn, p, p0i);
    ntt2(b, t4, t2, logn, p, p0i);
    ntt2(b, t5, t2, logn, p, p0i);
    for u in 0..n {
        let kw = modp_montymul(rd(b, t1 + u), r2, p, p0i);
        let x = modp_sub(rd(b, fp + u), modp_montymul(kw, rd(b, t4 + u), p, p0i), p);
        let y = modp_sub(rd(b, gp + u), modp_montymul(kw, rd(b, t5 + u), p, p0i), p);
        wr(b, fp + u, x);
        wr(b, gp + u, y);
    }
    intt2(b, fp, t3, logn, p, p0i);
    intt2(b, gp, t3, logn, p, p0i);
    for u in 0..n {
        wr(b, fp + u, modp_norm(rd(b, fp + u), p) as u32);
        wr(b, gp + u, modp_norm(rd(b, gp + u), p) as u32);
    }
    true
}

/// NTRUSolve (`solve_NTRU`): `F, G` with `fG − gF = q`, coefficients in
/// `[−lim, lim]`; `None` if the candidate `(f, g)` must be discarded.
fn solve_ntru(
    b: &mut [u32],
    fb: &mut [Fpr],
    logn: u32,
    f: &[i8],
    g: &[i8],
    lim: i32,
) -> Option<(Vec<i8>, Vec<i8>)> {
    let n = 1usize << logn;
    if !solve_deepest(b, logn, f, g) {
        return None;
    }
    if logn <= 2 {
        let mut depth = logn;
        while depth > 0 {
            depth -= 1;
            if !solve_intermediate(b, fb, logn, f, g, depth) {
                return None;
            }
        }
    } else {
        let mut depth = logn;
        while depth > 2 {
            depth -= 1;
            if !solve_intermediate(b, fb, logn, f, g, depth) {
                return None;
            }
        }
        if !solve_depth1(b, fb, logn, f, g) || !solve_depth0(b, fb, logn, f, g) {
            return None;
        }
    }

    let mut ff = vec![0i8; n];
    let mut gg = vec![0i8; n];
    let ok = poly_big_to_small(&mut ff, b, 0, lim) & poly_big_to_small(&mut gg, b, n, lim);

    // Check of the NTRU equation modulo the first prime.
    let gt = 0;
    let ft = gt + n;
    let gtt = ft + n;
    let fbig = gtt + n;
    let gm = fbig + n;
    let (p, root, _) = prime(0);
    let p0i = modp_ninv31(p);
    modp_mkgm2(b, gm, 0, logn, root, p, p0i);
    for u in 0..n {
        wr(b, gt + u, modp_set(i32::from(rd(&gg, u)), p));
    }
    for u in 0..n {
        wr(b, ft + u, modp_set(i32::from(rd(f, u)), p));
        wr(b, gtt + u, modp_set(i32::from(rd(g, u)), p));
        wr(b, fbig + u, modp_set(i32::from(rd(&ff, u)), p));
    }
    ntt2(b, ft, gm, logn, p, p0i);
    ntt2(b, gtt, gm, logn, p, p0i);
    ntt2(b, fbig, gm, logn, p, p0i);
    ntt2(b, gt, gm, logn, p, p0i);
    let r = modp_montymul(12289, 1, p, p0i);
    let mut diff = 0u32;
    for u in 0..n {
        let z = modp_sub(
            modp_montymul(rd(b, ft + u), rd(b, gt + u), p, p0i),
            modp_montymul(rd(b, gtt + u), rd(b, fbig + u), p, p0i),
            p,
        );
        diff |= z ^ r;
    }
    if !ok || diff != 0 {
        zeroize(&mut ff);
        zeroize(&mut gg);
        return None;
    }
    Some((ff, gg))
}

/// Maximum bits of `f, g` coefficients by `logn` (`max_fg_bits`).
pub(super) const MAX_FG_BITS: [u32; 11] = [0, 8, 8, 8, 8, 8, 7, 7, 6, 6, 5];
/// Maximum bits of `F, G` coefficients by `logn` (`max_FG_bits`).
pub(super) const MAX_FFGG_BITS: [u32; 11] = [0, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8];

/// Generated key `(f, g, F, G, h)`, secret parts wiped on drop.
pub(super) struct KeyPair {
    /// `f`.
    pub(super) f: Vec<i8>,
    /// `g`.
    pub(super) g: Vec<i8>,
    /// `F`.
    pub(super) ff: Vec<i8>,
    /// `G`.
    pub(super) gg: Vec<i8>,
    /// Public key `h = g/f mod q`.
    pub(super) h: Vec<u16>,
}

impl Drop for KeyPair {
    fn drop(&mut self) {
        zeroize(&mut self.f);
        zeroize(&mut self.g);
        zeroize(&mut self.ff);
        zeroize(&mut self.gg);
    }
}

/// Key generation (`keygen`) from a SHAKE256 stream.
pub(super) fn keygen(rng: &mut XofReader<136>, logn: u32) -> KeyPair {
    let n = 1usize << logn;
    let mut b = WipedVec::<u32, 1>(vec![[0]; 8 * n + 64]);
    let mut fb = WipedVec::<Fpr, 1>(vec![[0]; 6 * n + 8]);
    let mut kp = KeyPair {
        f: vec![0; n],
        g: vec![0; n],
        ff: Vec::new(),
        gg: Vec::new(),
        h: Vec::new(),
    };
    loop {
        poly_small_mkgauss(rng, &mut kp.f, logn);
        poly_small_mkgauss(rng, &mut kp.g, logn);

        let lim = 1i32 << (rd(&MAX_FG_BITS, logn as usize) - 1);
        let mut bad = 0u32;
        for (&a, &c) in kp.f.iter().zip(&kp.g) {
            for v in [i32::from(a), i32::from(c)] {
                bad |= ((lim - 1 - v) as u32 | (v + lim - 1) as u32) >> 31;
            }
        }
        if bad != 0 {
            continue;
        }

        let normf = sqnorm(&kp.f);
        let normg = sqnorm(&kp.g);
        let norm = normf.wrapping_add(normg) | ((normf | normg) >> 31).wrapping_neg();
        if norm >= 16823 {
            continue;
        }

        let t = fb.0.as_flattened_mut();
        let (rt1, rt2, rt3) = (0, n, 2 * n);
        for u in 0..n {
            wr(t, rt1 + u, fpr::of(i64::from(rd(&kp.f, u))));
            wr(t, rt2 + u, fpr::of(i64::from(rd(&kp.g, u))));
        }
        fft(t, rt1, logn);
        fft(t, rt2, logn);
        poly_invnorm2_fft(t, rt3, rt1, rt2, logn);
        poly_adj_fft(t, rt1, logn);
        poly_adj_fft(t, rt2, logn);
        poly_mulconst(t, rt1, fpr::Q, logn);
        poly_mulconst(t, rt2, fpr::Q, logn);
        poly_mul_autoadj_fft(t, rt1, rt3, logn);
        poly_mul_autoadj_fft(t, rt2, rt3, logn);
        ifft(t, rt1, logn);
        ifft(t, rt2, logn);
        let mut bnorm = fpr::ZERO;
        for u in 0..n {
            bnorm = fpr::add(bnorm, fpr::sqr(rd(t, rt1 + u)));
            bnorm = fpr::add(bnorm, fpr::sqr(rd(t, rt2 + u)));
        }
        if fpr::lt(bnorm, fpr::BNORM_MAX) == 0 {
            continue;
        }

        let Some(h) = vrfy::compute_public(&kp.f, &kp.g, logn) else {
            continue;
        };

        let lim = (1i32 << (rd(&MAX_FFGG_BITS, logn as usize) - 1)) - 1;
        let Some((ff, gg)) = solve_ntru(
            b.0.as_flattened_mut(),
            fb.0.as_flattened_mut(),
            logn,
            &kp.f,
            &kp.g,
            lim,
        ) else {
            continue;
        };
        kp.ff = ff;
        kp.gg = gg;
        kp.h = h;
        return kp;
    }
}

/// Squared norm with saturation (`poly_small_sqnorm`).
fn sqnorm(f: &[i8]) -> u32 {
    let (mut s, mut ng) = (0u32, 0u32);
    for &v in f {
        let z = i32::from(v);
        s = s.wrapping_add((z * z) as u32);
        ng |= s;
    }
    s | (ng >> 31).wrapping_neg()
}
