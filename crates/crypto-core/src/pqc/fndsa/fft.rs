//! FFT over `R[X]/(Xⁿ + 1)` and polynomial operations in FFT form
//! (`fft.c` of the reference), on emulated floating point.
//!
//! Every polynomial lives in one working buffer `t` and is designated by
//! its offset (the C code's pointer arithmetic). An FFT-form polynomial of
//! degree `n` holds the real parts in `[0, n/2)` and the imaginary parts in
//! `[n/2, n)`. All loops and indices depend only on `logn` (public), never
//! on the (secret) values.

use super::fpr::{self, Fpr};
use super::tables::GM_TAB;
use super::{rd, wr};

/// Complex product `(a_re + i·a_im)(b_re + i·b_im)`.
#[inline]
pub(super) fn cmul(a_re: Fpr, a_im: Fpr, b_re: Fpr, b_im: Fpr) -> (Fpr, Fpr) {
    (
        fpr::sub(fpr::mul(a_re, b_re), fpr::mul(a_im, b_im)),
        fpr::add(fpr::mul(a_re, b_im), fpr::mul(a_im, b_re)),
    )
}

/// Complex quotient `a / b` (`FPC_DIV`).
#[inline]
fn cdiv(a_re: Fpr, a_im: Fpr, b_re: Fpr, b_im: Fpr) -> (Fpr, Fpr) {
    let m = fpr::inv(fpr::add(fpr::sqr(b_re), fpr::sqr(b_im)));
    let b_re = fpr::mul(b_re, m);
    let b_im = fpr::mul(fpr::neg(b_im), m);
    cmul(a_re, a_im, b_re, b_im)
}

/// Root `k` of the FFT table: `(re, im)`.
#[inline]
fn gm(k: usize) -> (Fpr, Fpr) {
    (rd(&GM_TAB, k << 1), rd(&GM_TAB, (k << 1) + 1))
}

/// In-place FFT of the polynomial at `f` (`FFT`).
pub(super) fn fft(t: &mut [Fpr], f: usize, logn: u32) {
    let n = 1usize << logn;
    let hn = n >> 1;
    let mut tt = hn;
    let mut m = 2usize;
    for _ in 1..logn {
        let ht = tt >> 1;
        let hm = m >> 1;
        let mut j1 = 0;
        for i1 in 0..hm {
            let j2 = j1 + ht;
            let (s_re, s_im) = gm(m + i1);
            for j in j1..j2 {
                let x_re = rd(t, f + j);
                let x_im = rd(t, f + j + hn);
                let (y_re, y_im) = cmul(rd(t, f + j + ht), rd(t, f + j + ht + hn), s_re, s_im);
                wr(t, f + j, fpr::add(x_re, y_re));
                wr(t, f + j + hn, fpr::add(x_im, y_im));
                wr(t, f + j + ht, fpr::sub(x_re, y_re));
                wr(t, f + j + ht + hn, fpr::sub(x_im, y_im));
            }
            j1 += tt;
        }
        tt = ht;
        m <<= 1;
    }
}

/// In-place inverse FFT (`iFFT`), scaling by `1/n` included.
pub(super) fn ifft(t: &mut [Fpr], f: usize, logn: u32) {
    let n = 1usize << logn;
    let mut tt = 1usize;
    let mut m = n;
    let hn = n >> 1;
    for _ in (2..=logn).rev() {
        let hm = m >> 1;
        let dt = tt << 1;
        let mut i1 = 0;
        let mut j1 = 0;
        while j1 < hn {
            let j2 = j1 + tt;
            let (s_re, s_im) = gm(hm + i1);
            let s_im = fpr::neg(s_im);
            for j in j1..j2 {
                let x_re = rd(t, f + j);
                let x_im = rd(t, f + j + hn);
                let y_re = rd(t, f + j + tt);
                let y_im = rd(t, f + j + tt + hn);
                wr(t, f + j, fpr::add(x_re, y_re));
                wr(t, f + j + hn, fpr::add(x_im, y_im));
                let (d_re, d_im) = cmul(fpr::sub(x_re, y_re), fpr::sub(x_im, y_im), s_re, s_im);
                wr(t, f + j + tt, d_re);
                wr(t, f + j + tt + hn, d_im);
            }
            i1 += 1;
            j1 += dt;
        }
        tt = dt;
        m = hm;
    }
    if logn > 0 {
        let ni = rd(&fpr::P2_TAB, logn as usize);
        for u in 0..n {
            wr(t, f + u, fpr::mul(rd(t, f + u), ni));
        }
    }
}

/// `a ← a + b`.
pub(super) fn poly_add(t: &mut [Fpr], a: usize, b: usize, logn: u32) {
    for u in 0..1usize << logn {
        wr(t, a + u, fpr::add(rd(t, a + u), rd(t, b + u)));
    }
}

/// `a ← a − b`.
pub(super) fn poly_sub(t: &mut [Fpr], a: usize, b: usize, logn: u32) {
    for u in 0..1usize << logn {
        wr(t, a + u, fpr::sub(rd(t, a + u), rd(t, b + u)));
    }
}

/// `a ← −a`.
pub(super) fn poly_neg(t: &mut [Fpr], a: usize, logn: u32) {
    for u in 0..1usize << logn {
        wr(t, a + u, fpr::neg(rd(t, a + u)));
    }
}

/// `a ← adj(a)` (FFT form: conjugation).
pub(super) fn poly_adj_fft(t: &mut [Fpr], a: usize, logn: u32) {
    let n = 1usize << logn;
    for u in n >> 1..n {
        wr(t, a + u, fpr::neg(rd(t, a + u)));
    }
}

/// `a ← a·b` (FFT form).
pub(super) fn poly_mul_fft(t: &mut [Fpr], a: usize, b: usize, logn: u32) {
    let hn = (1usize << logn) >> 1;
    for u in 0..hn {
        let (re, im) = cmul(
            rd(t, a + u),
            rd(t, a + u + hn),
            rd(t, b + u),
            rd(t, b + u + hn),
        );
        wr(t, a + u, re);
        wr(t, a + u + hn, im);
    }
}

/// `a ← a·adj(b)` (FFT form).
pub(super) fn poly_muladj_fft(t: &mut [Fpr], a: usize, b: usize, logn: u32) {
    let hn = (1usize << logn) >> 1;
    for u in 0..hn {
        let (re, im) = cmul(
            rd(t, a + u),
            rd(t, a + u + hn),
            rd(t, b + u),
            fpr::neg(rd(t, b + u + hn)),
        );
        wr(t, a + u, re);
        wr(t, a + u + hn, im);
    }
}

/// `a ← a·adj(a)` (FFT form, real result).
pub(super) fn poly_mulselfadj_fft(t: &mut [Fpr], a: usize, logn: u32) {
    let hn = (1usize << logn) >> 1;
    for u in 0..hn {
        let (re, im) = (rd(t, a + u), rd(t, a + u + hn));
        wr(t, a + u, fpr::add(fpr::sqr(re), fpr::sqr(im)));
        wr(t, a + u + hn, fpr::ZERO);
    }
}

/// `a ← a·x` for a constant `x`.
pub(super) fn poly_mulconst(t: &mut [Fpr], a: usize, x: Fpr, logn: u32) {
    for u in 0..1usize << logn {
        wr(t, a + u, fpr::mul(rd(t, a + u), x));
    }
}

/// `d ← 1/(|a|² + |b|²)` (FFT form, real result: `n/2` values).
pub(super) fn poly_invnorm2_fft(t: &mut [Fpr], d: usize, a: usize, b: usize, logn: u32) {
    let hn = (1usize << logn) >> 1;
    for u in 0..hn {
        let (a_re, a_im) = (rd(t, a + u), rd(t, a + u + hn));
        let (b_re, b_im) = (rd(t, b + u), rd(t, b + u + hn));
        wr(
            t,
            d + u,
            fpr::inv(fpr::add(
                fpr::add(fpr::sqr(a_re), fpr::sqr(a_im)),
                fpr::add(fpr::sqr(b_re), fpr::sqr(b_im)),
            )),
        );
    }
}

/// `d ← F·adj(f) + G·adj(g)` (FFT form).
pub(super) fn poly_add_muladj_fft(
    t: &mut [Fpr],
    d: usize,
    ff: usize,
    gg: usize,
    f: usize,
    g: usize,
    logn: u32,
) {
    let hn = (1usize << logn) >> 1;
    for u in 0..hn {
        let (a_re, a_im) = cmul(
            rd(t, ff + u),
            rd(t, ff + u + hn),
            rd(t, f + u),
            fpr::neg(rd(t, f + u + hn)),
        );
        let (b_re, b_im) = cmul(
            rd(t, gg + u),
            rd(t, gg + u + hn),
            rd(t, g + u),
            fpr::neg(rd(t, g + u + hn)),
        );
        wr(t, d + u, fpr::add(a_re, b_re));
        wr(t, d + u + hn, fpr::add(a_im, b_im));
    }
}

/// `a ← a·b` where `b` is auto-adjoint (only its `n/2` real values used).
pub(super) fn poly_mul_autoadj_fft(t: &mut [Fpr], a: usize, b: usize, logn: u32) {
    let hn = (1usize << logn) >> 1;
    for u in 0..hn {
        let bu = rd(t, b + u);
        wr(t, a + u, fpr::mul(rd(t, a + u), bu));
        wr(t, a + u + hn, fpr::mul(rd(t, a + u + hn), bu));
    }
}

/// `a ← a/b` where `b` is auto-adjoint.
pub(super) fn poly_div_autoadj_fft(t: &mut [Fpr], a: usize, b: usize, logn: u32) {
    let hn = (1usize << logn) >> 1;
    for u in 0..hn {
        let ib = fpr::inv(rd(t, b + u));
        wr(t, a + u, fpr::mul(rd(t, a + u), ib));
        wr(t, a + u + hn, fpr::mul(rd(t, a + u + hn), ib));
    }
}

/// LDL decomposition of the auto-adjoint 2 × 2 matrix
/// `[[g00, g01], [adj(g01), g11]]` in place: `g01 ← l10`, `g11 ← d11`
/// (`poly_LDL_fft`).
pub(super) fn poly_ldl_fft(t: &mut [Fpr], g00: usize, g01: usize, g11: usize, logn: u32) {
    let hn = (1usize << logn) >> 1;
    for u in 0..hn {
        let (g00_re, g00_im) = (rd(t, g00 + u), rd(t, g00 + u + hn));
        let (g01_re, g01_im) = (rd(t, g01 + u), rd(t, g01 + u + hn));
        let (g11_re, g11_im) = (rd(t, g11 + u), rd(t, g11 + u + hn));
        let (mu_re, mu_im) = cdiv(g01_re, g01_im, g00_re, g00_im);
        let (p_re, p_im) = cmul(mu_re, mu_im, g01_re, fpr::neg(g01_im));
        wr(t, g11 + u, fpr::sub(g11_re, p_re));
        wr(t, g11 + u + hn, fpr::sub(g11_im, p_im));
        wr(t, g01 + u, mu_re);
        wr(t, g01 + u + hn, fpr::neg(mu_im));
    }
}

/// Splits `f` into `f0, f1` with `f(x) = f0(x²) + x·f1(x²)` (FFT form,
/// `poly_split_fft`).
pub(super) fn poly_split_fft(t: &mut [Fpr], f0: usize, f1: usize, f: usize, logn: u32) {
    let n = 1usize << logn;
    let hn = n >> 1;
    let qn = hn >> 1;
    wr(t, f0, rd(t, f));
    wr(t, f1, rd(t, f + hn));
    for u in 0..qn {
        let a_re = rd(t, f + (u << 1));
        let a_im = rd(t, f + (u << 1) + hn);
        let b_re = rd(t, f + (u << 1) + 1);
        let b_im = rd(t, f + (u << 1) + 1 + hn);
        wr(t, f0 + u, fpr::half(fpr::add(a_re, b_re)));
        wr(t, f0 + u + qn, fpr::half(fpr::add(a_im, b_im)));
        let (s_re, s_im) = gm(u + hn);
        let (t_re, t_im) = cmul(
            fpr::sub(a_re, b_re),
            fpr::sub(a_im, b_im),
            s_re,
            fpr::neg(s_im),
        );
        wr(t, f1 + u, fpr::half(t_re));
        wr(t, f1 + u + qn, fpr::half(t_im));
    }
}

/// Inverse of [`poly_split_fft`] (`poly_merge_fft`).
pub(super) fn poly_merge_fft(t: &mut [Fpr], f: usize, f0: usize, f1: usize, logn: u32) {
    let n = 1usize << logn;
    let hn = n >> 1;
    let qn = hn >> 1;
    wr(t, f, rd(t, f0));
    wr(t, f + hn, rd(t, f1));
    for u in 0..qn {
        let a_re = rd(t, f0 + u);
        let a_im = rd(t, f0 + u + qn);
        let (s_re, s_im) = gm(u + hn);
        let (b_re, b_im) = cmul(rd(t, f1 + u), rd(t, f1 + u + qn), s_re, s_im);
        wr(t, f + (u << 1), fpr::add(a_re, b_re));
        wr(t, f + (u << 1) + hn, fpr::add(a_im, b_im));
        wr(t, f + (u << 1) + 1, fpr::sub(a_re, b_re));
        wr(t, f + (u << 1) + 1 + hn, fpr::sub(a_im, b_im));
    }
}

/// Copy of `n` values from `src` to `dst` within the buffer (`memmove`).
pub(super) fn mv<T: Copy>(t: &mut [T], dst: usize, src: usize, len: usize) {
    if src.checked_add(len).is_some_and(|e| e <= t.len())
        && dst.checked_add(len).is_some_and(|e| e <= t.len())
    {
        t.copy_within(src..src + len, dst);
    }
}
