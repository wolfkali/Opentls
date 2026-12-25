//! Key generation (specification §2.2–§2.4, §3; ISO draft 7.1–7.2,
//! 8.1–8.3): irreducible polynomial, field ordering, parity-check matrix
//! in systematic or semi-systematic form, and the seeded generation loop.
//!
//! Constant time, as in the reference implementation (`sk_gen.c`,
//! `pk_gen.c`): Gaussian eliminations select rows by masks, the field
//! ordering is sorted by a sorting network, the semi-systematic column
//! moves use a constant-time `ctz` and masked swaps. The only branches on
//! secret-derived data are the success tests of each attempt (singular
//! matrix, repeated `perm` value); a failed attempt is discarded and the
//! next one starts from an independent seed, so they reveal nothing about
//! the key finally produced (the reference "declassifies" the same bits).

use super::benes::controlbits;
use super::gf::{Field, Gf, ext_mul};
use super::sort::sort_u64;
use super::{Buf, McElieceParams, rd, upd, wr};
use crate::Error;
use crate::digest::Shake256;

/// Bound on key generation attempts. Each attempt succeeds with
/// probability about 0.29 (systematic form; higher for the `f` sets): the
/// bound is never reached in practice (`0.71^256 < 2^-126`), it only turns
/// an unbounded loop into an error.
const MAX_ATTEMPTS: usize = 256;

/// Minimal polynomial over `F_q` of the element `f ∈ F_{q^t}` (the
/// reference's `genpoly_gen`): Gaussian elimination on the powers
/// `1, f, …, f^t`. Writes the `t` low coefficients of the monic `g`;
/// `false` if `f` has degree `< t` (the attempt is retried).
fn irreducible(p: McElieceParams, f: &[Gf], out: &mut [Gf]) -> Result<bool, Error> {
    let fld = p.field();
    let t = p.t();
    let red = p.ext_reduction();
    // mat[c][r] at c·t + r: column c holds the coefficients of f^c.
    let mut mat = Buf::<Gf>::new((t + 1) * t)?;
    wr(&mut mat, 0, 1);
    for (dst, &src) in mat.get_mut(t..2 * t).unwrap_or(&mut []).iter_mut().zip(f) {
        *dst = src;
    }
    let mut prev = Buf::<Gf>::new(t)?;
    for j in 2..=t {
        prev.copy_from_slice(mat.get((j - 1) * t..j * t).unwrap_or(&[]));
        let dst = mat.get_mut(j * t..(j + 1) * t).unwrap_or(&mut []);
        ext_mul(fld, red, dst, &prev, f);
    }
    let at = |c: usize, r: usize| c * t + r;
    for j in 0..t {
        for k in j + 1..t {
            let mask = Field::is_zero_mask(rd(&mat, at(j, j)));
            for c in j..=t {
                let v = rd(&mat, at(c, j)) ^ (rd(&mat, at(c, k)) & mask);
                wr(&mut mat, at(c, j), v);
            }
        }
        // Not full rank: f does not generate F_{q^t} (public retry).
        if rd(&mat, at(j, j)) == 0 {
            return Ok(false);
        }
        let inv = fld.inv(rd(&mat, at(j, j)));
        for c in j..=t {
            upd(&mut mat, at(c, j), |v| fld.mul(v, inv));
        }
        for k in 0..t {
            if k != j {
                let tk = rd(&mat, at(j, k));
                for c in j..=t {
                    let v = rd(&mat, at(c, k)) ^ fld.mul(rd(&mat, at(c, j)), tk);
                    wr(&mut mat, at(c, k), v);
                }
            }
        }
    }
    for (i, o) in out.iter_mut().enumerate() {
        *o = rd(&mat, at(t, i));
    }
    Ok(true)
}

/// Constant-time count of trailing zeros of a non-zero word (64 if 0).
fn ctz(x: u64) -> u32 {
    let mut m = 0u64;
    let mut r = 0u64;
    for i in 0..64 {
        let b = (x >> i) & 1;
        m |= b;
        r += (m ^ 1) & (b ^ 1);
    }
    r as u32
}

/// Binary parity-check matrix: `rows × n` bits, row-major, 64-bit words
/// (bit `j` of a row is bit `j % 64` of word `j / 64`, the little-endian
/// layout of the specification's bit vectors).
struct Matrix {
    /// Words per row.
    w: usize,
    /// Rows.
    data: Buf<u64>,
}

impl Matrix {
    /// 64 columns starting at column `off` of `row`.
    fn window(&self, row: usize, off: usize) -> u64 {
        let base = row * self.w + off / 64;
        let sh = off % 64;
        let lo = rd(&self.data, base) >> sh;
        if sh == 0 {
            lo
        } else {
            lo | (rd(&self.data, base + 1) << (64 - sh))
        }
    }

    /// Replaces the 64 columns starting at column `off` of `row`.
    fn set_window(&mut self, row: usize, off: usize, v: u64) {
        let base = row * self.w + off / 64;
        let sh = off % 64;
        if sh == 0 {
            wr(&mut self.data, base, v);
        } else {
            let low = (1u64 << sh) - 1;
            let a = (rd(&self.data, base) & low) | (v << sh);
            let b = (rd(&self.data, base + 1) & !low) | (v >> (64 - sh));
            wr(&mut self.data, base, a);
            wr(&mut self.data, base + 1, b);
        }
    }
}

/// Semi-systematic column selection (the reference's `mov_columns`,
/// specification §2.2.1 with `(µ, ν) = (32, 64)`): finds 32 pivot columns
/// among the 64 starting at `mt − 32`, moves them to positions
/// `mt − 32 …`, applies the same swaps to `pi`. Returns the pivot set `c`
/// (bit `i` = column `mt − 32 + i`), or `None` if the 32 × 64 block is not
/// of full rank.
fn mov_columns(mat: &mut Matrix, mt: usize, pi: &mut [i16]) -> Option<u64> {
    let row0 = mt - 32;
    let mut buf = [0u64; 32];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = mat.window(row0 + i, row0);
    }
    let mut pivots = 0u64;
    let mut ctz_list = [0u32; 32];
    for i in 0..32 {
        let t = buf.iter().skip(i).fold(0, |acc, &x| acc | x);
        if t == 0 {
            return None;
        }
        let s = ctz(t);
        wr(&mut ctz_list, i, s);
        pivots |= 1u64 << s;
        for j in i + 1..32 {
            let mask = ((rd(&buf, i) >> s) & 1).wrapping_sub(1);
            let bj = rd(&buf, j);
            upd(&mut buf, i, |v| v ^ (bj & mask));
        }
        for j in i + 1..32 {
            let mask = ((rd(&buf, j) >> s) & 1).wrapping_neg();
            let bi = rd(&buf, i);
            upd(&mut buf, j, |v| v ^ (bi & mask));
        }
    }
    // Same column swaps on the field ordering.
    for (j, &cj) in ctz_list.iter().enumerate() {
        for k in j + 1..64 {
            let same = ((k as u64 ^ u64::from(cj)).wrapping_sub(1) >> 63) as i16;
            let d = (rd(pi, row0 + j) ^ rd(pi, row0 + k)) & same.wrapping_neg();
            wr(pi, row0 + j, rd(pi, row0 + j) ^ d);
            wr(pi, row0 + k, rd(pi, row0 + k) ^ d);
        }
    }
    let rows = mat.data.len() / mat.w.max(1);
    for r in 0..rows {
        let mut t = mat.window(r, row0);
        for (j, &cj) in ctz_list.iter().enumerate() {
            let d = ((t >> j) ^ (t >> cj)) & 1;
            t ^= d << cj;
            t ^= d << j;
        }
        mat.set_window(r, row0, t);
    }
    Some(pivots)
}

/// Builds the parity-check matrix of `Γ = (g, L)` and reduces it
/// (`MatGen`, specification §2.2.2): systematic form, or semi-systematic
/// when `pi` is given (`f` sets; `pi` is then updated with the column
/// moves). Writes `T` (the `mt × k` right block) into `pk`. Returns the
/// column selection `c` (`2^32 − 1` in systematic form), or `None` if the
/// form does not exist.
pub(super) fn matgen(
    p: McElieceParams,
    g: &[Gf],
    l: &[Gf],
    pi: Option<&mut [i16]>,
    pk: &mut [u8],
) -> Result<Option<u64>, Error> {
    let fld = p.field();
    let (m, n, t) = (p.m(), p.n(), p.t());
    let mt = m * t;
    let w = n.div_ceil(64);
    let mut mat = Matrix {
        w,
        data: Buf::new(mt * w)?,
    };

    // Rows i·m + k: bit k of α_j^i / g(α_j).
    let mut inv = Buf::<Gf>::new(n)?;
    for (v, &a) in inv.iter_mut().zip(l) {
        *v = fld.inv(fld.eval(g, a));
    }
    for i in 0..t {
        for (j, &v) in inv.iter().enumerate() {
            for k in 0..m {
                let idx = (i * m + k) * w + j / 64;
                let bit = u64::from((v >> k) & 1) << (j % 64);
                upd(&mut mat.data, idx, |w| w | bit);
            }
        }
        for (v, &a) in inv.iter_mut().zip(l) {
            *v = fld.mul(*v, a);
        }
    }

    // Gauss–Jordan elimination by masks. Columns left of `row` are already
    // reduced (zero outside the identity), so each row operation starts at
    // the word holding column `row`: the skipped words are zero in every
    // operand.
    let mut pivots = 0xFFFF_FFFFu64;
    let mut pi = pi;
    for row in 0..mt {
        if row + 32 == mt
            && let Some(pi) = pi.as_deref_mut()
        {
            match mov_columns(&mut mat, mt, pi) {
                Some(c) => pivots = c,
                None => return Ok(None),
            }
        }
        let wi = row / 64;
        let sh = row % 64;
        let Some((before, rest)) = mat.data.split_at_mut_checked(row * w) else {
            return Ok(None);
        };
        let Some((prow, after)) = rest.split_at_mut_checked(w) else {
            return Ok(None);
        };
        let prow = prow.get_mut(wi..).unwrap_or(&mut []);
        for krow in after.chunks_exact(w) {
            let krow = krow.get(wi..).unwrap_or(&[]);
            let mask = (((rd(prow, 0) ^ rd(krow, 0)) >> sh) & 1).wrapping_neg();
            for (a, &b) in prow.iter_mut().zip(krow) {
                *a ^= b & mask;
            }
        }
        // Singular: not in systematic form (public retry).
        if (rd(prow, 0) >> sh) & 1 == 0 {
            return Ok(None);
        }
        for krow in before.chunks_exact_mut(w).chain(after.chunks_exact_mut(w)) {
            let krow = krow.get_mut(wi..).unwrap_or(&mut []);
            let mask = ((rd(krow, 0) >> sh) & 1).wrapping_neg();
            for (a, &b) in krow.iter_mut().zip(prow.iter()) {
                *a ^= b & mask;
            }
        }
    }

    // T: columns mt … n − 1 of each row, packed little-endian (the padding
    // bits past column n − 1 are zero: no row ever has bits there).
    let rb = p.pk_row_bytes();
    for (r, out) in pk.chunks_exact_mut(rb).enumerate().take(mt) {
        let row = mat.data.get(r * w..(r + 1) * w).unwrap_or(&[]);
        for (b, o) in out.iter_mut().enumerate() {
            let bit = mt + 8 * b;
            let (wd, s) = (bit / 64, bit % 64);
            let mut v = rd(row, wd) >> s;
            if s > 56 {
                v |= row.get(wd + 1).copied().unwrap_or(0) << (64 - s);
            }
            *o = v as u8;
        }
    }
    Ok(Some(pivots))
}

/// Field ordering from `2^m` random 32-bit values (`FieldOrdering`,
/// specification §2.4.3): sorts `(perm_i, i)` in constant time, fails on a
/// repeated value. Writes the permutation `pi` and `α_i = bitrev(π(i))`.
fn field_ordering(
    p: McElieceParams,
    perm: &[u8],
    pi: &mut [i16],
    l: &mut [Gf],
) -> Result<bool, Error> {
    let fld = p.field();
    let q = 1usize << p.m();
    let mut buf = Buf::<u64>::new(q)?;
    for (i, (b, c)) in buf.iter_mut().zip(perm.chunks_exact(4)).enumerate() {
        let v = u32::from_le_bytes([rd(c, 0), rd(c, 1), rd(c, 2), rd(c, 3)]);
        *b = (u64::from(v) << 31) | i as u64;
    }
    sort_u64(&mut buf);
    let mut dup = 0u64;
    for i in 1..q {
        let x = (rd(&buf, i - 1) >> 31) ^ (rd(&buf, i) >> 31);
        dup |= (x.wrapping_sub(1) >> 63) & 1;
    }
    // Repeated value: the ordering would be biased (public retry).
    if dup != 0 {
        return Ok(false);
    }
    for (o, &b) in pi.iter_mut().zip(buf.iter()) {
        *o = (b & u64::from(fld.mask())) as i16;
    }
    for (o, &v) in l.iter_mut().zip(pi.iter()) {
        *o = fld.bitrev(v as Gf);
    }
    Ok(true)
}

/// `SeededKeyGen(δ)` (specification §2.4.6, ISO 8.3): writes the private
/// key `δ ‖ c ‖ g ‖ α (control bits) ‖ s` and the public key `T`.
///
/// # Errors
///
/// [`Error::InvalidParameter`] if a working buffer cannot be allocated;
/// [`Error::FaultDetected`] after [`MAX_ATTEMPTS`] failed attempts (never
/// in practice) or if the control bits do not realise the ordering.
pub(super) fn keygen(
    p: McElieceParams,
    delta: &[u8; 32],
    sk: &mut [u8],
    pk: &mut [u8],
) -> Result<(), Error> {
    let (m, n, t) = (p.m(), p.n(), p.t());
    let q = 1usize << m;
    let fld = p.field();
    // E = PRG(δ) = SHAKE256(64 ‖ δ): s (n bits), perm (32·q bits), f (16·t
    // bits), δ' (256 bits).
    let rlen = n / 8 + 4 * q + 2 * t + 32;
    let mut r = Buf::<u8>::new(rlen)?;
    let mut seed = Buf::<u8>::new(33)?;
    wr(&mut seed, 0, 64);
    seed.get_mut(1..).unwrap_or(&mut []).copy_from_slice(delta);
    let mut f = Buf::<Gf>::new(t)?;
    let mut g = Buf::<Gf>::new(t + 1)?;
    let mut pi = Buf::<i16>::new(q)?;
    let mut l = Buf::<Gf>::new(q)?;

    let (sk_delta, rest) = sk.split_at_mut_checked(32).ok_or(Error::InvalidLength)?;
    let (sk_c, rest) = rest.split_at_mut_checked(8).ok_or(Error::InvalidLength)?;
    let (sk_g, rest) = rest
        .split_at_mut_checked(2 * t)
        .ok_or(Error::InvalidLength)?;
    let (sk_cb, sk_s) = rest
        .split_at_mut_checked(p.cond_bytes())
        .ok_or(Error::InvalidLength)?;

    for _ in 0..MAX_ATTEMPTS {
        let mut h = Shake256::new();
        h.update(&seed);
        h.finalize_xof_into(&mut r);
        sk_delta.copy_from_slice(seed.get(1..).unwrap_or(&[]));
        let (r_s, r_rest) = r.split_at(n / 8);
        let (r_perm, r_rest) = r_rest.split_at(4 * q);
        let (r_f, r_next) = r_rest.split_at(2 * t);
        seed.get_mut(1..).unwrap_or(&mut []).copy_from_slice(r_next);

        for (o, c) in f.iter_mut().zip(r_f.chunks_exact(2)) {
            *o = u16::from_le_bytes([rd(c, 0), rd(c, 1)]) & fld.mask();
        }
        if !irreducible(p, &f, g.get_mut(..t).unwrap_or(&mut []))? {
            continue;
        }
        wr(&mut g, t, 1);
        if !field_ordering(p, r_perm, &mut pi, &mut l)? {
            continue;
        }
        let semi = p.semi_systematic().then_some(&mut pi[..]);
        let Some(c) = matgen(p, &g, l.get(..n).unwrap_or(&[]), semi, pk)? else {
            continue;
        };
        for (o, &v) in sk_g.chunks_exact_mut(2).zip(g.iter()) {
            o.copy_from_slice(&v.to_le_bytes());
        }
        controlbits(sk_cb, &pi, m as u32)?;
        sk_s.copy_from_slice(r_s);
        sk_c.copy_from_slice(&c.to_le_bytes());
        return Ok(());
    }
    Err(Error::FaultDetected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctz_is_exact() {
        for s in 0..64 {
            assert_eq!(ctz(1u64 << s), s);
            assert_eq!(ctz(u64::MAX << s), s);
        }
        assert_eq!(ctz(0), 64);
    }
}
