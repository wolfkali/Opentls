//! Goppa decoding (`Decode`, specification §2.2.4 / ISO 7.4), as in the
//! reference implementation (`decrypt.c`, `synd.c`, `bm.c`, `root.c`).
//!
//! Steps: recover the support `α_0 … α_{n−1}` from the Beneš control bits,
//! compute the `2t` syndromes of the received word over the Goppa code
//! with `g²`, find the error locator by Berlekamp–Massey, evaluate it at
//! every support element, then accept the error vector only if it has
//! weight `t` and reproduces the syndromes.
//!
//! Constant time: every support element is processed (no early exit, no
//! branch on a bit of the ciphertext or the key); Berlekamp–Massey updates
//! by masks, with loop bounds that depend on the public iteration index
//! only; the root search evaluates the locator everywhere by Horner's rule
//! (the reference's choice; the optimised implementations use an additive
//! FFT, which computes the same values); the final check accumulates
//! differences and returns a mask.

use super::benes;
use super::gf::{Field, Gf};
use super::{Buf, McElieceParams, rd, wr};
use crate::Error;

/// Support `α_i = bitrev(π(i))`, `i < n`, from the control bits `cb`.
pub(super) fn support(p: McElieceParams, cb: &[u8], l: &mut [Gf]) -> Result<(), Error> {
    let fld = p.field();
    let q = 1usize << p.m();
    let mut pi = Buf::<i16>::new(q)?;
    for (i, v) in pi.iter_mut().enumerate() {
        *v = i as i16;
    }
    benes::apply(&mut pi, cb, p.m() as u32);
    for (o, &v) in l.iter_mut().zip(pi.iter()) {
        *o = fld.bitrev(v as Gf & fld.mask());
    }
    Ok(())
}

/// Syndromes `out_j = Σ_i r_i α_i^j / g(α_i)²`, `j < 2t`, of the `n`-bit
/// word `r`.
fn synd(fld: Field, out: &mut [Gf], g: &[Gf], l: &[Gf], r: &[u8]) {
    out.iter_mut().for_each(|o| *o = 0);
    for (i, &a) in l.iter().enumerate() {
        // Bit i of r as a mask (no branch on the received word).
        let c = Gf::from((rd(r, i / 8) >> (i % 8)) & 1).wrapping_neg();
        let e = fld.eval(g, a);
        let mut e_inv = fld.inv(fld.mul(e, e)) & c;
        for o in out.iter_mut() {
            *o ^= e_inv;
            e_inv = fld.mul(e_inv, a);
        }
    }
}

/// Berlekamp–Massey: error locator of the syndromes `s` (`2t` values),
/// written reversed (`out_i = C_{t−i}`) so that its roots are the error
/// positions' support elements.
fn bm(fld: Field, out: &mut [Gf], s: &[Gf], t: usize) -> Result<(), Error> {
    let mut tt = Buf::<Gf>::new(t + 1)?;
    let mut c = Buf::<Gf>::new(t + 1)?;
    let mut b = Buf::<Gf>::new(t + 1)?;
    let mut ll: u16 = 0;
    let mut bb: Gf = 1;
    wr(&mut b, 1, 1);
    wr(&mut c, 0, 1);
    for nn in 0..2 * t {
        let mut d: Gf = 0;
        for i in 0..=nn.min(t) {
            d ^= fld.mul(rd(&c, i), rd(s, nn - i));
        }
        // mne = 0xFFFF iff d ≠ 0; mle = 0xFFFF iff d ≠ 0 and N ≥ 2L.
        let mne = (d.wrapping_sub(1) >> 15).wrapping_sub(1);
        let n16 = nn as u16;
        let mut mle = (n16.wrapping_sub(ll.wrapping_mul(2)) >> 15).wrapping_sub(1);
        mle &= mne;
        tt.copy_from_slice(&c);
        let f = fld.frac(bb, d);
        for (ci, &bi) in c.iter_mut().zip(b.iter()) {
            *ci ^= fld.mul(f, bi) & mne;
        }
        ll = (ll & !mle) | (n16.wrapping_add(1).wrapping_sub(ll) & mle);
        for (bi, &ti) in b.iter_mut().zip(tt.iter()) {
            *bi = (*bi & !mle) | (ti & mle);
        }
        bb = (bb & !mle) | (d & mle);
        for i in (1..=t).rev() {
            let v = rd(&b, i - 1);
            wr(&mut b, i, v);
        }
        wr(&mut b, 0, 0);
    }
    for (i, o) in out.iter_mut().enumerate().take(t + 1) {
        *o = rd(&c, t - i);
    }
    Ok(())
}

/// Decodes the syndrome `c` (`mt` bits, padding already checked) with the
/// private key parts `g` (`t` low coefficients) and `cb` (control bits):
/// writes the error vector into `e` (`n/8` bytes) and returns `0xFF` on
/// success (weight `t` and matching syndromes), `0x00` otherwise.
pub(super) fn decrypt(
    p: McElieceParams,
    g_low: &[Gf],
    cb: &[u8],
    c: &[u8],
    e: &mut [u8],
) -> Result<u8, Error> {
    let fld = p.field();
    let (n, t) = (p.n(), p.t());
    let mut g = Buf::<Gf>::new(t + 1)?;
    for (o, &v) in g.iter_mut().zip(g_low) {
        *o = v;
    }
    wr(&mut g, t, 1);
    let mut l = Buf::<Gf>::new(n)?;
    support(p, cb, &mut l)?;

    // Received word: c followed by zeros.
    let mut r = Buf::<u8>::new(n / 8)?;
    for (o, &v) in r.iter_mut().zip(c) {
        *o = v;
    }
    let mut s = Buf::<Gf>::new(2 * t)?;
    synd(fld, &mut s, &g, &l, &r);
    let mut loc = Buf::<Gf>::new(t + 1)?;
    bm(fld, &mut loc, &s, t)?;

    e.iter_mut().for_each(|b| *b = 0);
    let mut w: u32 = 0;
    for (i, &a) in l.iter().enumerate() {
        let z = Field::is_zero_mask(fld.eval(&loc, a)) & 1;
        let idx = i / 8;
        wr(e, idx, rd(e, idx) | ((z as u8) << (i % 8)));
        w += u32::from(z);
    }

    let mut s_cmp = Buf::<Gf>::new(2 * t)?;
    synd(fld, &mut s_cmp, &g, &l, e);
    // Accumulate without early exit: `check` is 0 iff the weight is t and
    // all syndromes match (every term is below 2^13).
    let mut check = w ^ t as u32;
    for (&a, &b) in s.iter().zip(s_cmp.iter()) {
        check |= u32::from(a ^ b);
    }
    Ok(((check.wrapping_sub(1) >> 31) as u8).wrapping_neg())
}
