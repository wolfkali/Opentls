//! Concatenated code `C` of HQC (specification v5.1 §3.5): an outer
//! shortened Reed–Solomon code `[n1, k, 2δ+1]` over `GF(2^8)` and an inner
//! duplicated Reed–Muller code `RM(1, 7)` (each RS symbol becomes a 128-bit
//! codeword repeated `n2 / 128` times).
//!
//! Translated from the reference implementation (`src/ref/reed_solomon.c`,
//! `src/ref/reed_muller.c`, HQC v5.1.1, public domain):
//! - RS encoding: the systematic LFSR encoder (parity symbols first, the
//!   message in the last `k` positions);
//! - RS decoding: syndromes, Berlekamp's algorithm in the reference's
//!   branch-free form (every update selected by masks, fixed iteration
//!   counts), then the error locator and Forney's formula evaluated **only
//!   at the `k` message positions** as the reference does; correction by
//!   mask. Inversions are individual `a^254` instead of the reference's
//!   batch inversion: same corrections (an entry whose denominator is zero
//!   is never applied in either version);
//! - RM decoding: sum of the duplicated copies, fast Hadamard transform,
//!   peak search by masked updates (first maximum of `|·|` kept, ties
//!   resolved as the reference does), bit 7 from the sign.
//!
//! Every loop bound depends only on the parameter set; data-dependent
//! choices are masks. No table is indexed by a secret value.

use super::gf::{self, alpha_pow};
use super::{HqcParams, rd, wr};
use crate::secret::Wiped;

/// Largest `n1` (HQC-5).
const N1_MAX: usize = 90;
/// Largest `k` in bytes (HQC-5).
const K_MAX: usize = 32;
/// Largest `δ` (HQC-5).
const T_MAX: usize = 29;

/// RS generator polynomials (`2δ + 1` coefficients, low degree first).
static RS_GEN_1: [u8; 31] = gf::rs_generator::<31>();
/// HQC-3.
static RS_GEN_3: [u8; 33] = gf::rs_generator::<33>();
/// HQC-5.
static RS_GEN_5: [u8; 59] = gf::rs_generator::<59>();

/// Generator polynomial of the parameter set.
pub(super) fn rs_generator(p: HqcParams) -> &'static [u8] {
    match p {
        HqcParams::Hqc1 => &RS_GEN_1,
        HqcParams::Hqc3 => &RS_GEN_3,
        HqcParams::Hqc5 => &RS_GEN_5,
    }
}

// ---------------------------------------------------------------------------
// Reed–Solomon
// ---------------------------------------------------------------------------

/// Systematic RS encoding of `msg` (`k` bytes) into `cdw` (`n1` bytes).
fn rs_encode(p: HqcParams, msg: &[u8], cdw: &mut [u8]) {
    let g = rs_generator(p);
    let k = p.k();
    let nk = p.n1() - k;
    cdw.fill(0);
    for i in 0..k {
        let gate = rd(msg, k - 1 - i) ^ rd(cdw, nk - 1);
        for j in (1..nk).rev() {
            let v = rd(cdw, j - 1) ^ gf::mul(gate, rd(g, j));
            wr(cdw, j, v);
        }
        wr(cdw, 0, gf::mul(gate, rd(g, 0)));
    }
    if let Some(tail) = cdw.get_mut(nk..) {
        for (d, &m) in tail.iter_mut().zip(msg) {
            *d = m;
        }
    }
}

/// `0xFFFF` if `x ≠ 0`, else `0`.
#[inline]
fn nonzero_mask16(x: u16) -> u16 {
    ((x | x.wrapping_neg()) >> 15).wrapping_neg()
}

/// Evaluates `poly[0] + Σ_{j=1}^{δ} poly[j]·β^j` with `β = α^e` (`e`
/// public).
fn eval_at(poly: &[u8], e: usize, t: usize) -> u8 {
    let mut out = rd(poly, 0);
    for j in 1..=t {
        out ^= gf::mul(rd(poly, j), alpha_pow(e * j));
    }
    out
}

/// RS decoding of `cdw` (`n1` bytes) into `msg` (`k` bytes), constant
/// time; up to `δ` symbol errors are corrected.
fn rs_decode(p: HqcParams, cdw: &[u8], msg: &mut [u8]) {
    let n1 = p.n1();
    let k = p.k();
    let t = p.delta();
    let two_t = 2 * t;

    // Syndromes S_i = c(α^{i+1}), i < 2δ.
    let mut syn = Wiped::new([0u8; 2 * T_MAX]);
    for (i, s) in syn.iter_mut().take(two_t).enumerate() {
        let mut acc = rd(cdw, 0);
        for j in 1..n1 {
            acc ^= gf::mul(rd(cdw, j), alpha_pow((i + 1) * j));
        }
        *s = acc;
    }

    // Berlekamp (reference `compute_error_locator_polynomial`).
    let mut sigma = Wiped::new([0u8; T_MAX + 1]);
    let mut sigma_mu = Wiped::new([0u8; T_MAX + 1]);
    let mut xsr = Wiped::new([0u8; T_MAX + 1]);
    wr(&mut sigma.0, 0, 1);
    wr(&mut xsr.0, 1, 1);
    let mut deg_sigma: u16 = 0;
    let mut deg_sigma_rho: u16 = 0;
    let mut rho: u16 = u16::MAX;
    let mut d_rho: u8 = 1;
    let mut d_mu: u8 = rd(&syn.0, 0);
    for mu in 0..two_t {
        let mu16 = mu as u16;
        let d_nonzero = nonzero_mask16(u16::from(d_mu));
        sigma_mu.0 = sigma.0;
        let deg_sigma_mu = deg_sigma;
        let q = gf::mul(d_mu, gf::inv(d_rho));
        for i in 1..=(mu + 1).min(t) {
            let v = rd(&sigma.0, i) ^ gf::mul(q, rd(&xsr.0, i));
            wr(&mut sigma.0, i, v);
        }
        let deg_x_sigma_rho = mu16.wrapping_sub(rho).wrapping_add(deg_sigma_rho);
        let grow = (deg_sigma_mu.wrapping_sub(deg_x_sigma_rho) >> 15).wrapping_neg();
        let promote = core::hint::black_box(d_nonzero & grow);
        deg_sigma ^= promote & (deg_x_sigma_rho ^ deg_sigma);
        let pm8 = promote as u8;
        for i in (1..=t).rev() {
            let keep = rd(&xsr.0, i - 1);
            let take = rd(&sigma_mu.0, i - 1);
            wr(&mut xsr.0, i, keep ^ (pm8 & (keep ^ take)));
        }
        deg_sigma_rho ^= promote & (deg_sigma_mu ^ deg_sigma_rho);
        rho ^= promote & (mu16 ^ rho);
        d_rho ^= pm8 & (d_mu ^ d_rho);
        if mu + 1 < two_t {
            let mut d = rd(&syn.0, mu + 1);
            for i in 1..=(mu + 1).min(t) {
                d ^= gf::mul(rd(&sigma.0, i), rd(&syn.0, mu + 1 - i));
            }
            d_mu = d;
        }
    }

    // Error evaluator z(x) (reference `correct_errors`).
    let mut z = Wiped::new([0u8; T_MAX + 1]);
    wr(&mut z.0, 0, 1);
    for i in 0..t {
        let mut acc = rd(&syn.0, i);
        for j in 0..i {
            acc ^= gf::mul(rd(&sigma.0, j + 1), rd(&syn.0, i - 1 - j));
        }
        acc ^= rd(&sigma.0, i + 1);
        wr(&mut z.0, i + 1, acc);
    }
    let mut sigma_odd = Wiped::new([0u8; T_MAX + 1]);
    for i in (1..=t).step_by(2) {
        wr(&mut sigma_odd.0, i, rd(&sigma.0, i));
    }

    // Message positions n1 − k + i are evaluated at β = α^{−(n1−k+i)}.
    for i in 0..k {
        let e = gf::ORDER - (n1 - k + i);
        let loc = eval_at(&sigma.0, e, t);
        let num = eval_at(&z.0, e, t);
        let den = eval_at(&sigma_odd.0, e, t);
        let has_error = !nonzero_mask16(u16::from(loc));
        let valid = (has_error & nonzero_mask16(u16::from(den))) as u8;
        let mag = gf::mul(num, gf::inv(den));
        wr(msg, i, rd(cdw, n1 - k + i) ^ (valid & mag));
    }
}

// ---------------------------------------------------------------------------
// Duplicated Reed–Muller RM(1, 7)
// ---------------------------------------------------------------------------

/// RM(1, 7) codeword of one byte, as four 32-bit words (reference
/// `encode`, v5.1 generator matrix).
fn rm_encode_byte(m: u8) -> [u32; 4] {
    let bit = |s: u32| (u32::from(m) >> s & 1).wrapping_neg();
    let mut w = bit(7);
    w ^= bit(0) & 0x5555_5555;
    w ^= bit(1) & 0x3333_3333;
    w ^= bit(2) & 0x0f0f_0f0f;
    w ^= bit(3) & 0xff00_ff00;
    w ^= bit(4) & 0xffff_0000;
    let a0 = w;
    w ^= bit(5);
    let a1 = w;
    w ^= bit(6);
    let a3 = w;
    w ^= bit(5);
    let a2 = w;
    [a0, a1, a2, a3]
}

/// RM(1, 7) decoding of the `mult` copies in `block` (`2·mult` words).
fn rm_decode_block(block: &[u64], mult: usize) -> u8 {
    // Sum of the copies, one counter per codeword bit (bit order of the
    // reference: `bit ^ 7` within each 32-bit word).
    let mut a = Wiped::new([0i32; 128]);
    for copy in block.chunks_exact(2) {
        let words = copy.iter().flat_map(|&w| [w as u32, (w >> 32) as u32]);
        for (part, word) in words.enumerate() {
            for bit in 0..32 {
                let idx = part * 32 + bit;
                let v = rd(&a.0, idx) + ((word >> (bit ^ 7)) & 1) as i32;
                wr(&mut a.0, idx, v);
            }
        }
    }
    // Fast Hadamard transform (7 passes).
    let mut b = Wiped::new([0i32; 128]);
    for _ in 0..7 {
        {
            let (lo, hi) = b.0.split_at_mut(64);
            let (pairs, _) = a.0.as_chunks::<2>();
            for ((l, h), &[x, y]) in lo.iter_mut().zip(hi.iter_mut()).zip(pairs) {
                *l = x + y;
                *h = x - y;
            }
        }
        core::mem::swap(&mut a.0, &mut b.0);
    }
    let first = rd(&a.0, 0) - 64 * mult as i32;
    wr(&mut a.0, 0, first);
    // Peak search (first strict maximum of |·|).
    let mut peak_abs: i32 = 0;
    let mut peak_val: i32 = 0;
    let mut peak_pos: i32 = 0;
    for (i, &t) in a.iter().enumerate() {
        let pos_mask = -(((t.wrapping_neg() as u32) >> 31) as i32);
        let abs = (pos_mask & t) | (!pos_mask & t.wrapping_neg());
        let upd = core::hint::black_box(-((peak_abs.wrapping_sub(abs) as u32 >> 31) as i32));
        peak_val ^= upd & (peak_val ^ t);
        peak_pos ^= upd & (peak_pos ^ i as i32);
        peak_abs ^= upd & (peak_abs ^ abs);
    }
    peak_pos |= ((peak_val.wrapping_neg() as u32 >> 31) << 7) as i32;
    peak_pos as u8
}

// ---------------------------------------------------------------------------
// Concatenated code
// ---------------------------------------------------------------------------

/// `C.Encode(m)`: `n1·n2` bits written to `out` (`n1·n2 / 64` words).
pub(super) fn encode(p: HqcParams, m: &[u8], out: &mut [u64]) {
    let mut rs = Wiped::new([0u8; N1_MAX]);
    let n1 = p.n1();
    rs_encode(p, m, rs.0.get_mut(..n1).unwrap_or_default());
    let mult = p.mult();
    for (block, &sym) in out.chunks_exact_mut(2 * mult).zip(rs.iter()) {
        let [a0, a1, a2, a3] = rm_encode_byte(sym);
        let w0 = u64::from(a0) | u64::from(a1) << 32;
        let w1 = u64::from(a2) | u64::from(a3) << 32;
        for pair in block.chunks_exact_mut(2) {
            if let [x, y] = pair {
                *x = w0;
                *y = w1;
            }
        }
    }
}

/// `C.Decode(v)`: `v` holds `n1·n2` bits; writes `k` bytes to `m`.
pub(super) fn decode(p: HqcParams, v: &[u64], m: &mut [u8]) {
    let mut rs = Wiped::new([0u8; N1_MAX]);
    let n1 = p.n1();
    let mult = p.mult();
    for (sym, block) in rs.0.iter_mut().take(n1).zip(v.chunks_exact(2 * mult)) {
        *sym = rm_decode_block(block, mult);
    }
    let mut out = Wiped::new([0u8; K_MAX]);
    rs_decode(p, rs.0.get(..n1).unwrap_or_default(), &mut out.0);
    for (d, &s) in m.iter_mut().zip(out.iter()) {
        *d = s;
    }
}
