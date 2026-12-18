//! Points of a short Weierstrass curve `y² = x³ + a·x + b` over
//! `GF(p)`, in homogeneous projective coordinates, with the **complete
//! addition formulas** of Renes, Costello and Batina ("Complete addition
//! formulas for prime order elliptic curves", EUROCRYPT 2016): a single
//! formula, with no special case (doubling, negation, point at infinity),
//! hence no data-dependent branch.
//!
//! Scalar multiplications (§1.7):
//! - **secret, variable point** (ECDH): signed Booth recoding
//!   in 5-bit windows (digits in `[−16, 16]`, as in
//!   `ecp_nistz256` and BoringSSL), table of 16 multiples read **in
//!   full** at each window, conditional negation by mask;
//! - **secret, generator** (key generation, signing): fixed *affine*
//!   table with one row per window (`j·64ⁱ·G`, `j = 1..32`, 6-bit windows), no
//!   multiplication by 32 at run time, **mixed addition** (`Z₂ = 1`,
//!   11 products instead of 12) obtained by specialising the complete formula
//!   — so it remains complete, including from the point at infinity;
//! - **public** (signature verification): width-5 NAF, variable
//!   time, reserved for public scalars and points; `u₁·G` through the fixed
//!   table read directly (zero digits skipped);
//! - **projective randomisation** (classic DPA countermeasure, Coron
//!   1999): the input point, or the initial accumulator `(0 : λ : 0)`,
//!   is multiplied by a random non-zero `λ`; since the formulas are
//!   homogeneous, all intermediate coordinates are masked;
//! - **membership test of the result** ([`Curve::on_curve_proj`]) after
//!   each secret multiplication: a fault (hardware or software)
//!   that would leave the curve is detected before any disclosure.
//!
//! - **Jacobian doublings** ([`Curve::double_run`]) for runs of
//!   doublings between two additions: 8 operations instead of 13 for
//!   `a = −3`, with no exceptional case on a prime-order curve; only
//!   the representation changes around the additions, which remain complete.
//!
//! Rejected: Jacobian additions (incomplete: exceptional cases to
//! handle in constant time), sliding windows with a table indexed by the
//! secret (cache attacks). Only the `a = −3` curves of the base
//! (P-256, P-384) are supported (`docs/specs/decisions.md` §1.12).
//!
//! Validation: test `scalar_multiplications_are_consistent` (Booth, fixed
//! table, NAF and mixed addition against a naive double-and-add, off-curve
//! points detected); constant time: `examples/ct_audit` (section `ec`).

use super::field::{Fe, Field};
use super::recode::{TBL, W, booth_recode, booth_recode_w, eq_small, wnaf5};

/// Width of the Booth windows of the generator's **fixed table**:
/// 6 bits (43 mixed additions for 256 bits instead of 52 with 5 bits), at
/// the cost of 32-point rows scanned in full.
const WB: usize = 6;
/// Points per row of the fixed table (`2^(WB−1)`).
const TBLB: usize = 1 << (WB - 1);
use super::CurveParams;
use crate::secret::WipedCell;
use crate::sys::zeroize;

/// View of a coordinate as 4 words (P-256); `None` for another size.
#[inline(always)]
fn fe4<const L: usize>(x: &Fe<L>) -> Option<&[u64; 4]> {
    <&[u64; 4]>::try_from(x.as_slice()).ok()
}

/// `L`-word coordinate from 4 words (`L = 4`; zeros elsewhere).
#[inline(always)]
fn from4<const L: usize>(x: &[u64; 4]) -> Fe<L> {
    let mut o = [0u64; L];
    for (o, v) in o.iter_mut().zip(x) {
        *o = *v;
    }
    o
}

/// Projective point `(X : Y : Z)`, coordinates in Montgomery form;
/// the point at infinity is `(0 : Y : 0)`, `Y ≠ 0`.
#[derive(Clone, Copy)]
pub(crate) struct Point<const L: usize> {
    /// `X`.
    pub(crate) x: Fe<L>,
    /// `Y`.
    pub(crate) y: Fe<L>,
    /// `Z` (zero for the point at infinity).
    pub(crate) z: Fe<L>,
}

impl<const L: usize> Default for Point<L> {
    fn default() -> Self {
        Self {
            x: [0; L],
            y: [0; L],
            z: [0; L],
        }
    }
}

/// Point in **Jacobian** coordinates `(X : Y : Z)`, `x = X/Z²`,
/// `y = Y/Z³`, used only for runs of doublings (see
/// [`Curve::double_run`]).
#[derive(Clone, Copy)]
pub(crate) struct Jac<const L: usize> {
    /// `X`.
    x: Fe<L>,
    /// `Y` (never zero, including for the point at infinity).
    y: Fe<L>,
    /// `Z` (zero for the point at infinity).
    z: Fe<L>,
}

impl<const L: usize> Default for Jac<L> {
    fn default() -> Self {
        Self {
            x: [0; L],
            y: [0; L],
            z: [0; L],
        }
    }
}

/// Finite affine point (Montgomery) of a fixed table.
#[derive(Clone, Copy)]
pub(crate) struct Affine<const L: usize> {
    /// `x`.
    x: Fe<L>,
    /// `y`.
    y: Fe<L>,
}

impl<const L: usize> Default for Affine<L> {
    fn default() -> Self {
        Self {
            x: [0; L],
            y: [0; L],
        }
    }
}

/// One row of the generator's fixed table (`j·64ⁱ·G`, `j = 1..32`),
/// aligned on a cache line.
#[derive(Clone, Copy)]
#[repr(C, align(64))]
pub(crate) struct BaseRow<const L: usize>([Affine<L>; TBLB]);

/// Precomputed context of a curve (field, constants in Montgomery
/// form, generator).
pub(crate) struct Curve<const L: usize> {
    /// Base field `GF(p)`.
    pub(crate) fp: Field<L>,
    /// Scalar field `GF(n)`.
    pub(crate) fn_: Field<L>,
    /// `b` (Montgomery).
    pub(crate) b: Fe<L>,
    /// `3b` (RCB formulas).
    b3: Fe<L>,
    /// Generator `G`.
    pub(crate) g: Point<L>,
    /// Fixed table of the generator, one row per Booth window.
    gtab: Vec<BaseRow<L>>,
    /// Original parameters.
    pub(crate) params: &'static CurveParams<L>,
}

/// Working scalar: `L` words and a top word (for `k + n`, `k + 2n`).
#[derive(Clone, Copy)]
pub(crate) struct Scalar<const L: usize> {
    /// Low-order words.
    w: [u64; L],
    /// Top word (carry of `k + n` or `k + 2n`).
    top: u64,
}

impl<const L: usize> Default for Scalar<L> {
    fn default() -> Self {
        Self { w: [0; L], top: 0 }
    }
}

impl<const L: usize> Scalar<L> {
    /// Word `i` of the extended scalar (word `L` is the top word).
    #[inline(always)]
    fn word(&self, i: usize) -> u64 {
        match self.w.get(i) {
            Some(&x) => x,
            None if i == L => self.top,
            None => 0,
        }
    }

    /// Bits `[pos, pos + width)` (`pos` public, `width ≤ 64`).
    #[inline(always)]
    fn bits_at(&self, pos: usize, width: usize) -> u64 {
        let (wi, off) = (pos / 64, pos % 64);
        let lo = self.word(wi) >> off;
        let hi = if off == 0 {
            0
        } else {
            self.word(wi + 1) << (64 - off)
        };
        (lo | hi) & ((1u64 << width) - 1)
    }
}

/// Booth digit of window `i` of the working scalar.
#[inline(always)]
fn booth_digit<const L: usize>(k: &Scalar<L>, i: usize) -> (u64, u64) {
    let v = if i == 0 {
        (k.bits_at(0, W) << 1) & ((1 << (W + 1)) - 1)
    } else {
        k.bits_at(W * i - 1, W + 1)
    };
    booth_recode(v)
}

/// Booth digit of width [`WB`] (generator's fixed table).
#[inline(always)]
fn booth_digit_b<const L: usize>(k: &Scalar<L>, i: usize) -> (u64, u64) {
    let v = if i == 0 {
        (k.bits_at(0, WB) << 1) & ((1 << (WB + 1)) - 1)
    } else {
        k.bits_at(WB * i - 1, WB + 1)
    };
    booth_recode_w::<WB>(v)
}

impl<const L: usize> Curve<L> {
    /// Builds the context (one-off computation, cached by the caller).
    pub(crate) fn new(params: &'static CurveParams<L>) -> Self {
        let fp = Field::new(params.p);
        let fn_ = Field::new(params.n);
        let b = fp.enter(&params.b);
        let b3 = fp.add(&fp.add(&b, &b), &b);
        let g = Point {
            x: fp.enter(&params.gx),
            y: fp.enter(&params.gy),
            z: fp.one,
        };
        let mut c = Self {
            fp,
            fn_,
            b,
            b3,
            g,
            gtab: Vec::new(),
            params,
        };
        c.gtab = c.base_table();
        c
    }

    /// Number of Booth windows for a scalar `< 2^(n_bits + 1)`.
    fn windows(&self) -> usize {
        (self.params.n_bits + 1) / W + 1
    }

    /// `k' = k + n` or `k + 2n` (`k < n`), chosen in constant time to
    /// have **exactly** `n_bits + 1` bits (bit `n_bits` set); same
    /// result since `n·P = O`. A small scalar therefore never has
    /// zero leading windows: neither the scalar length nor a long
    /// run of computations on the point at infinity (zero coordinates)
    /// shows through. Technique from OpenSSL (`ec_scalar_mul_ladder`) and
    /// BoringSSL; checked by `examples/ct_audit` (section `ec`, d = 1
    /// versus random d).
    pub(crate) fn fixed_length(&self, k: &[u64; L]) -> Scalar<L> {
        use crate::bigint::adc;
        let n = &self.params.n;
        let mut a = Scalar::default();
        let mut c = 0;
        for ((o, &x), &y) in a.w.iter_mut().zip(k).zip(n) {
            (*o, c) = adc(x, y, c);
        }
        a.top = c;
        let mut b = a;
        let mut c = 0;
        for (o, &y) in b.w.iter_mut().zip(n) {
            (*o, c) = adc(*o, y, c);
        }
        b.top = a.top + c;
        let bit = a.bits_at(self.params.n_bits, 1);
        let keep_a = bit.wrapping_neg();
        for (x, &y) in b.w.iter_mut().zip(&a.w) {
            *x ^= (*x ^ y) & keep_a;
        }
        b.top ^= (b.top ^ a.top) & keep_a;
        zeroize(core::slice::from_mut(&mut a));
        b
    }

    /// Point at infinity.
    pub(crate) fn identity(&self) -> Point<L> {
        Point {
            x: [0; L],
            y: self.fp.one,
            z: [0; L],
        }
    }

    /// `a·t` for `a = −3` (P-256 and P-384): `−3t`, without multiplication.
    #[inline(always)]
    fn mul_a(&self, t: &Fe<L>) -> Fe<L> {
        let f = &self.fp;
        let t3 = f.add(&f.add(t, t), t);
        f.neg(&t3)
    }

    /// End of the complete addition (RCB 2016, algorithm 1) from
    /// `t0 = X1X2`, `t1 = Y1Y2`, `t2 = Z1Z2`, `t3 = X1Y2 + X2Y1`,
    /// `t4 = X1Z2 + X2Z1`, `t5 = Y1Z2 + Y2Z1`.
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn add_tail(
        &self,
        mut t0: Fe<L>,
        mut t1: Fe<L>,
        mut t2: Fe<L>,
        t3: Fe<L>,
        mut t4: Fe<L>,
        t5: Fe<L>,
    ) -> Point<L> {
        let f = &self.fp;
        let mut z3 = self.mul_a(&t4);
        let mut x3 = f.mul(&self.b3, &t2);
        z3 = f.add(&x3, &z3);
        x3 = f.sub(&t1, &z3);
        z3 = f.add(&t1, &z3);
        let mut y3 = f.mul(&x3, &z3);
        t1 = f.add(&t0, &t0);
        t1 = f.add(&t1, &t0);
        t2 = self.mul_a(&t2);
        t4 = f.mul(&self.b3, &t4);
        t1 = f.add(&t1, &t2);
        t2 = f.sub(&t0, &t2);
        t2 = self.mul_a(&t2);
        t4 = f.add(&t4, &t2);
        t0 = f.mul(&t1, &t4);
        y3 = f.add(&y3, &t0);
        t0 = f.mul(&t5, &t4);
        x3 = f.mul(&t3, &x3);
        x3 = f.sub(&x3, &t0);
        t0 = f.mul(&t3, &t1);
        z3 = f.mul(&t5, &z3);
        z3 = f.add(&z3, &t0);
        Point {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Complete addition (RCB 2016, algorithm 1; 12 products).
    pub(crate) fn add(&self, p: &Point<L>, q: &Point<L>) -> Point<L> {
        let f = &self.fp;
        let t0 = f.mul(&p.x, &q.x);
        let t1 = f.mul(&p.y, &q.y);
        let t2 = f.mul(&p.z, &q.z);
        let t3 = f.sub(
            &f.mul(&f.add(&p.x, &p.y), &f.add(&q.x, &q.y)),
            &f.add(&t0, &t1),
        );
        let t4 = f.sub(
            &f.mul(&f.add(&p.x, &p.z), &f.add(&q.x, &q.z)),
            &f.add(&t0, &t2),
        );
        let t5 = f.sub(
            &f.mul(&f.add(&p.y, &p.z), &f.add(&q.y, &q.z)),
            &f.add(&t1, &t2),
        );
        self.add_tail(t0, t1, t2, t3, t4, t5)
    }

    /// Mixed addition `P + Q`, `Q = (x, y)` finite affine: the complete
    /// formula with `Z₂ = 1` (11 products). Complete in `P` (including
    /// infinity and `P = ±Q`).
    pub(crate) fn add_mixed(&self, p: &Point<L>, q: &Affine<L>) -> Point<L> {
        let f = &self.fp;
        let t0 = f.mul(&p.x, &q.x);
        let t1 = f.mul(&p.y, &q.y);
        let t2 = p.z;
        let t3 = f.sub(
            &f.mul(&f.add(&p.x, &p.y), &f.add(&q.x, &q.y)),
            &f.add(&t0, &t1),
        );
        let t4 = f.add(&f.mul(&q.x, &p.z), &p.x);
        let t5 = f.add(&f.mul(&q.y, &p.z), &p.y);
        self.add_tail(t0, t1, t2, t3, t4, t5)
    }

    /// Complete doubling for `a = −3` (RCB 2016, algorithm 6), cheaper
    /// than `add(P, P)`.
    pub(crate) fn double(&self, p: &Point<L>) -> Point<L> {
        let f = &self.fp;
        let (x, y, z) = (&p.x, &p.y, &p.z);
        let b = &self.b;
        let t0 = f.sqr(x);
        let t1 = f.sqr(y);
        let mut t2 = f.sqr(z);
        let mut t3 = f.mul(x, y);
        t3 = f.add(&t3, &t3);
        let mut z3 = f.mul(x, z);
        z3 = f.add(&z3, &z3);
        let mut y3 = f.mul(b, &t2);
        y3 = f.sub(&y3, &z3);
        let mut x3 = f.add(&y3, &y3);
        y3 = f.add(&x3, &y3);
        x3 = f.sub(&t1, &y3);
        y3 = f.add(&t1, &y3);
        y3 = f.mul(&x3, &y3);
        x3 = f.mul(&x3, &t3);
        t3 = f.add(&t2, &t2);
        t2 = f.add(&t2, &t3);
        z3 = f.mul(b, &z3);
        z3 = f.sub(&z3, &t2);
        z3 = f.sub(&z3, &t0);
        t3 = f.add(&z3, &z3);
        z3 = f.add(&z3, &t3);
        t3 = f.add(&t0, &t0);
        let mut t0 = f.add(&t3, &t0);
        t0 = f.sub(&t0, &t2);
        t0 = f.mul(&t0, &z3);
        y3 = f.add(&y3, &t0);
        t0 = f.mul(y, z);
        t0 = f.add(&t0, &t0);
        z3 = f.mul(&t0, &z3);
        x3 = f.sub(&x3, &z3);
        z3 = f.mul(&t0, &t1);
        z3 = f.add(&z3, &z3);
        z3 = f.add(&z3, &z3);
        Point {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Homogeneous `(X : Y : Z)` → Jacobian `(XZ : YZ² : Z)` (1S + 2M). For
    /// the point at infinity (`Z = 0`), `Y` is kept by masked selection
    /// so that the Jacobian representation stays valid (`Y ≠ 0`): no
    /// exceptional case, no branch.
    #[inline(always)]
    fn homogeneous_to_jac(&self, p: &Point<L>) -> Jac<L> {
        let f = &self.fp;
        let zz = f.sqr(&p.z);
        let y = f.mul(&p.y, &zz);
        Jac {
            x: f.mul(&p.x, &p.z),
            y: f.select(&y, &p.y, f.is_zero(&p.z)),
            z: p.z,
        }
    }

    /// Jacobian `(X : Y : Z)` → homogeneous `(XZ : Y : Z³)` (1S + 2M).
    #[inline(always)]
    fn jac_to_homogeneous(&self, j: &Jac<L>) -> Point<L> {
        let f = &self.fp;
        let zz = f.sqr(&j.z);
        Point {
            x: f.mul(&j.x, &j.z),
            y: j.y,
            z: f.mul(&zz, &j.z),
        }
    }

    /// Jacobian doubling (EFD) `dbl-2001-b` for `a = −3` (3M + 5S). On a prime-order curve it has no
    /// exceptional case: no point of order 2 (`Y ≠ 0` for every finite point)
    /// and infinity `(X : Y : 0)`, `Y ≠ 0`, stays infinity.
    #[inline(always)]
    fn double_jac(&self, p: &Jac<L>) -> Jac<L> {
        let f = &self.fp;
        let (x, y, z) = (&p.x, &p.y, &p.z);
        let delta = f.sqr(z);
        let gamma = f.sqr(y);
        let beta = f.mul(x, &gamma);
        let t = f.mul(&f.sub(x, &delta), &f.add(x, &delta));
        let alpha = f.add(&f.add(&t, &t), &t);
        let beta2 = f.add(&beta, &beta);
        let beta4 = f.add(&beta2, &beta2);
        let beta8 = f.add(&beta4, &beta4);
        let x3 = f.sub(&f.sqr(&alpha), &beta8);
        let z3 = f.sub(&f.sub(&f.sqr(&f.add(y, z)), &gamma), &delta);
        let g2 = f.sqr(&gamma);
        let g4 = f.add(&g2, &g2);
        let g8 = f.add(&g4, &g4);
        let g8 = f.add(&g8, &g8);
        let y3 = f.sub(&f.mul(&alpha, &f.sub(&beta4, &x3)), &g8);
        Jac {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// `2ⁿ·P`: `n` Jacobian doublings surrounded by two conversions
    /// (2S + 4M in total), much cheaper than `n` complete homogeneous
    /// doublings as soon as `n ≥ 2`. No branch and no exceptional case.
    pub(crate) fn double_run(&self, p: &Point<L>, n: usize) -> Point<L> {
        let mut j = WipedCell(self.homogeneous_to_jac(p));
        for _ in 0..n {
            j.0 = self.double_jac(&j.0);
        }
        self.jac_to_homogeneous(&j.0)
    }

    /// Negation.
    pub(crate) fn neg(&self, p: &Point<L>) -> Point<L> {
        Point {
            x: p.x,
            y: self.fp.neg(&p.y),
            z: p.z,
        }
    }

    /// Constant-time selection (`mask ? b : a`).
    fn select(&self, a: &Point<L>, b: &Point<L>, mask: u64) -> Point<L> {
        let f = &self.fp;
        Point {
            x: f.select(&a.x, &b.x, mask),
            y: f.select(&a.y, &b.y, mask),
            z: f.select(&a.z, &b.z, mask),
        }
    }

    /// `(λX : λY : λZ)` — same point, masked representation.
    fn rescale(&self, p: &Point<L>, lambda: &Fe<L>) -> Point<L> {
        let f = &self.fp;
        Point {
            x: f.mul(&p.x, lambda),
            y: f.mul(&p.y, lambda),
            z: f.mul(&p.z, lambda),
        }
    }

    /// Entry `|d|` (`1..=16`) of `table` (multiples `1..16` of `P`) with
    /// conditional negation; infinity if `d = 0`. Table read in full.
    fn lookup(&self, table: &[Point<L>; TBL], mag: u64, sign: u64) -> Point<L> {
        let mut e = self.identity();
        // P-256: AVX2 scan (same full read, vector masks).
        let mut ents = [[&[0u64; 4]; 3]; TBL];
        let mut vec_ok = true;
        for (d, t) in ents.iter_mut().zip(table.iter()) {
            match (fe4(&t.x), fe4(&t.y), fe4(&t.z)) {
                (Some(x), Some(y), Some(z)) => *d = [x, y, z],
                _ => vec_ok = false,
            }
        }
        if let Some([x, y, z]) = vec_ok
            .then(|| crate::arch::ct_lookup4(mag, &ents))
            .flatten()
        {
            let found = Point {
                x: from4(&x),
                y: from4(&y),
                z: from4(&z),
            };
            // d = 0: infinity (no entry selected, zero coordinates).
            e = self.select(&found, &e, eq_small(mag, 0));
        } else {
            for (j, t) in (1u64..).zip(table.iter()) {
                e = self.select(&e, t, eq_small(j, mag));
            }
        }
        e.y = self.fp.select(&e.y, &self.fp.neg(&e.y), sign);
        e
    }

    /// `k·P` in constant time (`k < 2^n_bits`): Booth w = 5, table of 16
    /// multiples read in full at each window. `blind`: random non-zero `λ`
    /// for projective randomisation (`None`: no masking).
    pub(crate) fn mul(&self, p: &Point<L>, k: &[u64; L], blind: Option<&Fe<L>>) -> Point<L> {
        let k = WipedCell(self.fixed_length(k));
        let k = &k.0;
        let base = match blind {
            Some(l) => self.rescale(p, l),
            None => *p,
        };
        let mut table = WipedCell([Point::default(); TBL]);
        table.0[0] = base;
        for j in 1..TBL {
            // (j+1)·P: doubling for even values, addition otherwise.
            let v = if j % 2 == 1 {
                table.0.get(j / 2).map(|h| self.double(h))
            } else {
                table.0.get(j - 1).map(|q| self.add(q, &base))
            };
            if let (Some(v), Some(t)) = (v, table.0.get_mut(j)) {
                *t = v;
            }
        }
        let nw = self.windows();
        let (mag, sign) = booth_digit(k, nw - 1);
        let mut acc = WipedCell(self.lookup(&table.0, mag, sign));
        let mut e = WipedCell(Point::default());
        for i in (0..nw - 1).rev() {
            acc.0 = self.double_run(&acc.0, W);
            let (mag, sign) = booth_digit(k, i);
            e.0 = self.lookup(&table.0, mag, sign);
            acc.0 = self.add(&acc.0, &e.0);
        }
        acc.0
    }

    /// Fixed table of the generator: row `i` = `j·64ⁱ·G` (`j = 1..32`) in
    /// affine form. One-off computation; batched inversion (Montgomery's trick:
    /// a single inversion for the whole table).
    fn base_table(&self) -> Vec<BaseRow<L>> {
        let f = &self.fp;
        let nw = (self.params.n_bits + 1) / WB + 1;
        let mut proj = Vec::with_capacity(nw * TBLB);
        let mut base = self.g;
        for _ in 0..nw {
            let mut cur = base;
            proj.push(cur);
            for _ in 1..TBLB {
                cur = self.add(&cur, &base);
                proj.push(cur);
            }
            // 64·base = 2·(32·base).
            base = self.double(&cur);
        }
        // Batched inversion of the Z (all non-zero: j·2^(5i) is never a
        // multiple of the prime order n > 16).
        let mut prefix = Vec::with_capacity(proj.len());
        let mut acc = f.one;
        for p in &proj {
            prefix.push(acc);
            acc = f.mul(&acc, &p.z);
        }
        let mut inv = f.inv(&acc);
        let mut aff = vec![Affine::default(); proj.len()];
        for ((p, pre), out) in proj.iter().zip(&prefix).zip(aff.iter_mut()).rev() {
            let zi = f.mul(&inv, pre);
            inv = f.mul(&inv, &p.z);
            *out = Affine {
                x: f.mul(&p.x, &zi),
                y: f.mul(&p.y, &zi),
            };
        }
        aff.chunks_exact(TBLB)
            .map(|row| {
                let mut r = BaseRow([Affine::default(); TBLB]);
                for (o, a) in r.0.iter_mut().zip(row) {
                    *o = *a;
                }
                r
            })
            .collect()
    }

    /// `k·G` in constant time (`k < 2^n_bits`): one mixed addition per
    /// Booth window, no multiplication by 64; each row of the
    /// table is read in full. `blind`: initial accumulator `(0 : λ : 0)`.
    pub(crate) fn mul_g(&self, k: &[u64; L], blind: Option<&Fe<L>>) -> Point<L> {
        let k = WipedCell(self.fixed_length(k));
        let k = &k.0;
        let f = &self.fp;
        let mut acc = WipedCell(self.identity());
        if let Some(l) = blind {
            acc.0.y = *l;
        }
        let mut e = WipedCell(Affine::default());
        for (i, row) in self.gtab.iter().enumerate() {
            let (mag, sign) = booth_digit_b(k, i);
            e.0 = Affine::default();
            // P-256: AVX2 scan of the row (full read).
            let mut ents = [[&[0u64; 4]; 2]; TBLB];
            let mut vec_ok = true;
            for (d, t) in ents.iter_mut().zip(row.0.iter()) {
                match (fe4(&t.x), fe4(&t.y)) {
                    (Some(x), Some(y)) => *d = [x, y],
                    _ => vec_ok = false,
                }
            }
            if let Some([x, y]) = vec_ok
                .then(|| crate::arch::ct_lookup4(mag, &ents))
                .flatten()
            {
                e.0.x = from4(&x);
                e.0.y = from4(&y);
            } else {
                for (j, t) in (1u64..).zip(row.0.iter()) {
                    let m = eq_small(j, mag);
                    e.0.x = f.select(&e.0.x, &t.x, m);
                    e.0.y = f.select(&e.0.y, &t.y, m);
                }
            }
            e.0.y = f.select(&e.0.y, &f.neg(&e.0.y), sign);
            let s = self.add_mixed(&acc.0, &e.0);
            // Zero digit: entry (0, 0) is not a point, acc is kept.
            acc.0 = self.select(&s, &acc.0, eq_small(mag, 0));
        }
        acc.0
    }

    /// `k·G` in **variable time** (`k < n` **public**: signature
    /// verification): same fixed table as [`Curve::mul_g`], but each
    /// Booth digit reads its entry directly (no scan of the
    /// row) and zero digits are skipped. No doubling.
    pub(crate) fn mul_g_vartime(&self, k: &[u64; L]) -> Point<L> {
        let f = &self.fp;
        let s = Scalar { w: *k, top: 0 };
        let mut acc = self.identity();
        for (i, row) in self.gtab.iter().enumerate() {
            let (mag, sign) = booth_digit_b(&s, i);
            let Some(t) = usize::try_from(mag)
                .ok()
                .and_then(|m| m.checked_sub(1))
                .and_then(|m| row.0.get(m))
            else {
                continue;
            };
            let e = if sign != 0 {
                Affine {
                    x: t.x,
                    y: f.neg(&t.y),
                }
            } else {
                *t
            };
            acc = self.add_mixed(&acc, &e);
        }
        acc
    }

    /// `k·P` in **variable time** (width-5 NAF): **public** scalar and point
    /// only (signature verification).
    pub(crate) fn mul_vartime(&self, p: &Point<L>, k: &[u64; L]) -> Point<L> {
        // Odd multiples P, 3P, …, 15P.
        let mut odd = [*p; 8];
        let p2 = self.double(p);
        for j in 1..8 {
            let next = odd.get(j - 1).map(|prev| self.add(prev, &p2));
            if let (Some(v), Some(o)) = (next, odd.get_mut(j)) {
                *o = v;
            }
        }
        let mut digits = [0i8; 64 * 9 + 1];
        let i = wnaf5(k, &mut digits);
        // Doublings grouped between two non-zero digits (Jacobian
        // runs); public data, variable time allowed.
        let mut acc = self.identity();
        let mut pending = 0usize;
        let mut started = false;
        for &d in digits.iter().take(i).rev() {
            if started {
                pending += 1;
            }
            if d != 0 {
                let idx = usize::from(d.unsigned_abs() / 2);
                if let Some(t) = odd.get(idx) {
                    if pending > 0 {
                        acc = self.double_run(&acc, pending);
                        pending = 0;
                    }
                    let t = if d < 0 { self.neg(t) } else { *t };
                    acc = self.add(&acc, &t);
                    started = true;
                }
            }
        }
        if pending > 0 {
            acc = self.double_run(&acc, pending);
        }
        acc
    }

    /// Affine coordinates in normal form; `None` for infinity.
    pub(crate) fn to_affine(&self, p: &Point<L>) -> Option<([u64; L], [u64; L])> {
        let f = &self.fp;
        if f.is_zero(&p.z) != 0 {
            return None;
        }
        let zi = f.inv(&p.z);
        let x = f.leave(&f.mul(&p.x, &zi));
        let y = f.leave(&f.mul(&p.y, &zi));
        Some((x, y))
    }

    /// Mask "(x, y) affine (Montgomery) is on the curve".
    pub(crate) fn on_curve(&self, x: &Fe<L>, y: &Fe<L>) -> u64 {
        let f = &self.fp;
        f.eq(&f.sqr(y), &self.rhs(x))
    }

    /// Mask "`(X : Y : Z)` satisfies `Y²Z = X³ + aXZ² + bZ³`" (also true
    /// for infinity). Fault countermeasure, constant time.
    pub(crate) fn on_curve_proj(&self, p: &Point<L>) -> u64 {
        let f = &self.fp;
        let z2 = f.sqr(&p.z);
        let lhs = f.mul(&f.sqr(&p.y), &p.z);
        let x3 = f.mul(&f.sqr(&p.x), &p.x);
        let axz2 = f.mul(&self.mul_a(&p.x), &z2);
        let bz3 = f.mul(&self.b, &f.mul(&z2, &p.z));
        let rhs = f.add(&f.add(&x3, &axz2), &bz3);
        f.eq(&lhs, &rhs) & !(f.is_zero(&p.x) & f.is_zero(&p.y) & f.is_zero(&p.z))
    }

    /// `x³ + a·x + b` (Montgomery).
    pub(crate) fn rhs(&self, x: &Fe<L>) -> Fe<L> {
        let f = &self.fp;
        let x3 = f.mul(&f.sqr(x), x);
        f.add(&f.add(&x3, &self.mul_a(x)), &self.b)
    }

    /// `x(P) mod n == r` without inversion (**public** data): tests
    /// `X == r·Z` and, if `r + n < p`, `X == (r + n)·Z`. False for infinity.
    pub(crate) fn x_mod_n_equals(&self, p: &Point<L>, r: &[u64; L]) -> bool {
        let f = &self.fp;
        if f.is_zero(&p.z) != 0 || f.lt_modulus(r) == 0 {
            return false;
        }
        if f.eq(&p.x, &f.mul(&f.enter(r), &p.z)) != 0 {
            return true;
        }
        let mut rn = *r;
        let carry = crate::bigint::add_assign(&mut rn, &self.params.n);
        carry == 0 && f.lt_modulus(&rn) != 0 && f.eq(&p.x, &f.mul(&f.enter(&rn), &p.z)) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::super::curves;
    use super::*;

    fn scalars<const L: usize>(c: &Curve<L>) -> Vec<[u64; L]> {
        let mut out = Vec::new();
        let mut st = 0x1234_5678_9abc_def1u64;
        let bits = c.params.n_bits - 1;
        for _ in 0..8 {
            let mut k = [0u64; L];
            for (i, w) in k.iter_mut().enumerate() {
                st ^= st << 13;
                st ^= st >> 7;
                st ^= st << 17;
                *w = if 64 * i >= bits {
                    0
                } else if 64 * (i + 1) > bits {
                    st & ((1u64 << (bits - 64 * i)) - 1)
                } else {
                    st
                };
            }
            out.push(k);
        }
        // Edge cases: 0, 1, 2, 16, 17, n − 1.
        for v in [0u64, 1, 2, 16, 17, 31, 32, 33] {
            let mut k = [0u64; L];
            k[0] = v;
            out.push(k);
        }
        let mut nm1 = c.params.n;
        nm1[0] -= 1;
        out.push(nm1);
        out
    }

    /// Naive reference: double-and-add with the complete addition.
    fn naive<const L: usize>(c: &Curve<L>, p: &Point<L>, k: &[u64; L]) -> Point<L> {
        let mut acc = c.identity();
        for i in (0..64 * L).rev() {
            acc = c.add(&acc, &acc);
            if (k[i / 64] >> (i % 64)) & 1 == 1 {
                acc = c.add(&acc, p);
            }
        }
        acc
    }

    fn same<const L: usize>(c: &Curve<L>, a: &Point<L>, b: &Point<L>) -> bool {
        c.to_affine(a) == c.to_affine(b)
    }

    /// All scalar multiplications ≡ naive reference; dedicated
    /// doubling ≡ addition; mixed addition ≡ addition; neutral masking.
    fn check<const L: usize>(params: &'static CurveParams<L>) {
        let c = Curve::new(params);
        let lambda = c.fp.enter(&{
            let mut l = [0u64; L];
            l[0] = 0xdead_beef;
            l
        });
        let p = c.mul(&c.g, &scalars(&c)[0], None);
        for k in scalars(&c) {
            let r = naive(&c, &c.g, &k);
            assert!(same(&c, &c.mul_g(&k, None), &r));
            assert!(same(&c, &c.mul_g(&k, Some(&lambda)), &r));
            assert!(same(&c, &c.mul(&c.g, &k, None), &r));
            assert!(same(&c, &c.mul_vartime(&c.g, &k), &r));
            assert!(same(&c, &c.mul_g_vartime(&k), &r));
            let rp = naive(&c, &p, &k);
            assert!(same(&c, &c.mul(&p, &k, Some(&lambda)), &rp));
            assert!(same(&c, &c.mul_vartime(&p, &k), &rp));
            assert!(c.on_curve_proj(&c.mul(&p, &k, Some(&lambda))) != 0);
            assert!(same(&c, &c.double(&r), &c.add(&r, &r)));
            if let Some((x, y)) = c.to_affine(&p) {
                let q = Affine {
                    x: c.fp.enter(&x),
                    y: c.fp.enter(&y),
                };
                assert!(same(&c, &c.add_mixed(&r, &q), &c.add(&r, &p)));
                // P + P and P + (−P) through the mixed addition.
                assert!(same(&c, &c.add_mixed(&p, &q), &c.double(&p)));
                assert!(c.to_affine(&c.add_mixed(&c.neg(&p), &q)).is_none());
            }
        }
        assert!(c.to_affine(&c.double(&c.identity())).is_none());
        // Jacobian doublings ≡ complete doublings, infinity included.
        let mut q = p;
        for n in 1..=6 {
            let mut r = q;
            for _ in 0..n {
                r = c.double(&r);
            }
            assert!(same(&c, &c.double_run(&q, n), &r));
            q = c.add(&q, &c.g);
        }
        let inf = c.double_run(&c.identity(), 5);
        assert!(c.to_affine(&inf).is_none());
        assert!(same(&c, &c.add(&inf, &p), &p));
        // An off-curve point is detected.
        let mut bad = p;
        bad.x = c.fp.add(&bad.x, &c.fp.one);
        assert_eq!(c.on_curve_proj(&bad), 0);
    }

    #[test]
    fn scalar_multiplications_are_consistent() {
        check(&curves::P256);
        check(&curves::P384);
    }
}
