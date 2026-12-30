//! Points of a short Weierstrass curve `y² = x³ + a·x + b` over
//! `GF(p)`, `a = −3`, prime order `n` (P-256 and P-384), and their scalar
//! multiplications.
//!
//! # Formulas
//!
//! - **Complete** homogeneous additions of Renes, Costello and Batina
//!   ("Complete addition formulas for prime order elliptic curves",
//!   EUROCRYPT 2016), algorithm 4, and algorithm 5 for `Z₂ = 1` (12 or 11
//!   products, 2 products by `b`, 29 or 23 modular additions): one formula with
//!   no special case (doubling, negation, infinity). Used wherever an
//!   exceptional case can occur, i.e. for the **last** addition of each secret
//!   multiplication and for the sums of arbitrary points.
//! - **Jacobian** additions (11M + 3S with `Z₂²`, `Z₂³` cached, 8M + 3S for
//!   `Z₂ = 1`): cheaper but **incomplete**, wrong if an operand is infinity
//!   or if `P = ±Q`. Used in secret multiplications only where the analysis
//!   below **proves** that none of these cases exists, for every scalar and
//!   every point: no probabilistic argument is involved.
//! - **Jacobian doublings** ([`Curve::double_run`]): 4M + 4S, the
//!   `ecp_nistz256` sequence, with no exceptional case (no point of order 2;
//!   infinity `(0 : Y : 0)` stays infinity).
//!
//! # Scalar multiplications (§1.7)
//!
//! - **secret, variable point** ([`Curve::mul`], ECDH): signed Booth recoding
//!   in 5-bit windows (digits in `[−16, 16]`, as in `ecp_nistz256` and
//!   BoringSSL), table of 16 Jacobian multiples read **in full** at each
//!   window, conditional negation and zero digits by mask. For P-256, 4-lane
//!   AVX-512 IFMA version of all windows but the last one
//!   (`arch::x86_64::p256_ifma`), same algorithm;
//! - **secret, generator** ([`Curve::mul_g`], key generation, signing): regular
//!   recoding into **odd** digits (Joye–Tunstall 2009), fixed *affine* table
//!   with one row per 6-bit window (`(2j + 1)·64ⁱ·G`), no doubling at run time;
//! - **public** (signature verification, [`Curve::mul2_vartime`]): variable
//!   time, reserved for public scalars and points; `u₁·G + u₂·Q` by
//!   interleaved NAFs (Shamir's trick: one chain of Jacobian doublings),
//!   width 7 over a fixed affine table of odd multiples of `G`, width 5
//!   over the odd multiples of `Q` brought to affine form with a single
//!   inversion, Jacobian–affine mixed additions whose exceptional cases
//!   (`P = ±Q`) are handled by branches — allowed on public data only;
//! - **projective randomisation** (classic DPA countermeasure, Coron
//!   1999): the input point, or the first point read from the generator
//!   table, gets a random non-zero `λ` as `Z`: every intermediate coordinate
//!   is masked;
//! - **membership test of the result** ([`Curve::on_curve_proj`]) after
//!   each secret multiplication: a fault (hardware or software)
//!   that would leave the curve is detected before any disclosure.
//!
//! # Exceptional cases of the Jacobian additions
//!
//! Every finite point `P` has order exactly `n` (prime, cofactor 1), so
//! `a·P = b·P` if and only if `a ≡ b mod n`, and a Jacobian addition
//! `a·P + d·P` is valid if and only if none of `a`, `d`, `a − d`, `a + d` is
//! a multiple of `n`. It is enough to show that these four integers are non-zero
//! and below `n` in absolute value. Let `N = n_bits`: `2^(N−1) < n < 2^N`.
//!
//! **Variable point** ([`Curve::mul`]), any `k ∈ [0, n − 1]`, `P` finite.
//! [`Curve::fixed_length`] replaces `k` with `k' ≡ k`, `2^N ≤ k' < 2^(N+1)`.
//! Let `A₀ = k'` and `Aᵢ = ⌊(k' + 2^(5i−1))/2^(5i)⌋`: the Booth digits are
//! `dᵢ = Aᵢ − 32·Aᵢ₊₁ ∈ [−16, 16]` and the accumulator is `Aᵢ·P` after window
//! `i`. There are `nw = ⌊(N + 1)/5⌋ + 1` windows, hence
//! `5(nw − 1) − 1 ≤ N` and `Aᵢ ≥ 1` for every `i ≤ nw − 1`.
//!
//! - *Top window* (`nw − 1`): `d = A ≥ 1` (2 to 4 for P-256, 1 for P-384); the
//!   accumulator is read from the table and finite.
//! - *Table*: `2j·P` by doubling, `(2j + 1)·P = 2j·P + P` with
//!   `2 ≤ 2j ≤ 14`: the four integers are in `[1, 15]`.
//! - *Windows `nw − 2` to 1*: the addition is `a·P + dᵢ·P` with
//!   `a = 32·Aᵢ₊₁`, so `a ≥ 32 > 16 ≥ |dᵢ|`, and
//!   `a ≤ k'/2^(5i) + 16 < 2^(N−4) + 16`. Hence
//!   `16 ≤ a ± dᵢ < 2^(N−4) + 32 < n`: never exceptional if `dᵢ ≠ 0`. If
//!   `dᵢ = 0`, the sum (computed from an all-zero entry) is discarded by a
//!   masked selection and the finite accumulator is kept.
//! - *Window 0*: `a = 32·A₁ = k' − d₀` is **not** below `n`, and exceptional
//!   cases do exist: `k = 0` (sum at infinity) and `k' ≡ 2·d₀ mod n`; for
//!   P-256, `k = n − 4` gives `k' = 2n − 4`, `d₀ = −2` and
//!   `a ≡ −2`: the last addition is a doubling. This addition is therefore the
//!   **complete** one.
//!
//! **Generator** ([`Curve::mul_g`]), any `k ∈ [0, n − 1]`. `k'` is `k` if `k` is
//! odd, `n − k` otherwise (`n` is odd; the result is then negated): `k'` is odd
//! and `1 ≤ k' ≤ n`. With `nw = ⌈N/6⌉` windows, it is written
//! `k' = Σ dᵢ·64ⁱ`, every `dᵢ` **odd**, `|dᵢ| ≤ 63`. The accumulator before
//! window `i` is `Sᵢ·G`, `Sᵢ = Σ_{j<i} dⱼ·64ʲ`: odd, hence non-zero, and
//! `|Sᵢ| ≤ 64ⁱ − 1 < 64ⁱ ≤ |dᵢ|·64ⁱ`.
//!
//! - *Window 0*: `S₁ = d₀ ≠ 0`, read from the table: finite.
//! - *Windows 1 to `nw − 2`*: the four integers are non-zero (inequality
//!   above) and below `64^(i+1) ≤ 2^(6(nw−1)) ≤ 2^(N−1) < n` in absolute
//!   value: never exceptional. No digit is zero: no selection is needed.
//! - *Window `nw − 1`*: exceptional cases exist (`k = 0`: `k' = n`, sum at
//!   infinity; P-256, `k' = 30·2²⁵² − n`: `d₄₂ = 15` and
//!   `S₄₂ ≡ 15·2²⁵² mod n`, a doubling): **complete** mixed addition.
//!
//! # Rejected
//!
//! Jacobian additions with an exceptional case left to a "negligible
//! probability" (scalars are chosen by callers and peers choose points);
//! sliding windows with a table indexed by the secret (cache attacks). Only
//! the `a = −3` curves of the base (P-256, P-384) are supported
//! (`docs/specs/decisions.md` §1.12).
//!
//! # Validation
//!
//! `jacobian_multiplications_match_complete` (portable and vector paths against
//! the complete formulas alone, random and edge scalars: `±j`, window
//! boundaries, runs of bits, the exceptional last additions above),
//! `scalar_multiplications_are_consistent` (naive double-and-add, NAFs
//! including the doubling and infinity cases, off-curve points detected),
//! `a3_additions_match_algorithm_1` (algorithms 4 / 5 against algorithm 1 over
//! random representations and every exceptional pair); constant time:
//! `examples/ct_audit` (section `ec`).

use super::field::{Fe, Field};
use super::recode::{TBL, W, booth_recode, eq_small, wnaf, wnaf5};

/// Width of the Booth windows of the generator's **fixed table**:
/// 6 bits (43 mixed additions for 256 bits instead of 52 with 5 bits), at
/// the cost of 32-point rows scanned in full.
const WB: usize = 6;
/// Points per row of the fixed table (`2^(WB−1)`).
const TBLB: usize = 1 << (WB - 1);
/// Upper bound on the number of width-[`W`] Booth windows (P-384: 78).
const MAXW: usize = (384 + 1) / W + 1;
/// Width of the NAF of `u₁` in signature verification (`u₁·G` with a fixed
/// affine table of odd multiples of `G`).
const WG: u32 = 7;
/// Odd multiples `G, 3G, …, (2^(WG−1) − 1)·G` of the verification table.
const GODD: usize = 1 << (WG - 2);
/// Odd multiples `Q, 3Q, …, 15Q` of the public point (width-5 NAF).
const QODD: usize = 8;
use super::CurveParams;
use crate::secret::{Wiped, WipedCell};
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

/// Entry of the variable-point table: a finite Jacobian point with `Z²` and
/// `Z³`, which every addition of the entry needs ([`Curve::add_jac`]).
#[derive(Clone, Copy)]
pub(crate) struct JacEntry<const L: usize> {
    /// `X`.
    x: Fe<L>,
    /// `Y`.
    y: Fe<L>,
    /// `Z`.
    z: Fe<L>,
    /// `Z²`.
    zz: Fe<L>,
    /// `Z³`.
    zzz: Fe<L>,
}

impl<const L: usize> JacEntry<L> {
    /// The point without its cached powers of `Z`.
    #[inline(always)]
    fn jac(&self) -> Jac<L> {
        Jac {
            x: self.x,
            y: self.y,
            z: self.z,
        }
    }
}

impl<const L: usize> Default for JacEntry<L> {
    fn default() -> Self {
        Self {
            x: [0; L],
            y: [0; L],
            z: [0; L],
            zz: [0; L],
            zzz: [0; L],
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

/// One row of the generator's fixed table (`(2j + 1)·64ⁱ·G`, `j = 0..31`),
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
    /// `3b` (algorithm 1 of RCB, test reference only).
    #[cfg(test)]
    b3: Fe<L>,
    /// Generator `G`.
    pub(crate) g: Point<L>,
    /// Fixed table of the generator, one row per Booth window.
    gtab: Vec<BaseRow<L>>,
    /// Odd multiples of the generator in affine form (`G, 3G, …, 63G`), for
    /// the variable-time verification ([`Curve::mul2_vartime`]).
    godd: [Affine<L>; GODD],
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

/// Digit `i` of the regular odd recoding (fixed table, module documentation)
/// from `e = ⌊k'/2⌋ + 2^(WB·nw − 1)`: with `w` the window of `e`, the digit is
/// `2w − 63`, odd, never zero. Returns the 1-based index of `|digit|` among
/// the odd multiples (`(|digit| + 1)/2`) and the sign mask.
#[inline(always)]
fn odd_digit<const L: usize>(e: &Scalar<L>, i: usize) -> (u64, u64) {
    let w = e.bits_at(WB * i, WB);
    // Top bit clear: negative digit, magnitude 63 − 2w.
    let neg = core::hint::black_box((w >> (WB - 1)).wrapping_sub(1));
    (((w ^ neg) & (TBLB as u64 - 1)) + 1, neg)
}

impl<const L: usize> Curve<L> {
    /// Builds the context (one-off computation, cached by the caller).
    pub(crate) fn new(params: &'static CurveParams<L>) -> Self {
        let fp = Field::new(params.p);
        let fn_ = Field::new(params.n);
        let b = fp.enter(&params.b);
        #[cfg(test)]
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
            #[cfg(test)]
            b3,
            g,
            gtab: Vec::new(),
            godd: [Affine::default(); GODD],
            params,
        };
        c.gtab = c.base_table();
        c.godd = c.odd_multiples_affine(&c.g);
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

    /// End of the complete addition for a=-3 (RCB 2016, algorithms 4 and 5,
    /// lines 19-43 / 12-36) from `t0 = X1X2`, `t1 = Y1Y2`, `t2 = Z1Z2`,
    /// `t3 = X1Y2 + X2Y1`, `t4 = Y1Z2 + Y2Z1`, `u = X1Z2 + X2Z1`: the
    /// multiplications by `a` of algorithm 1 become additions (29 additions in
    /// total instead of 32), 2 products by `b` instead of `3b`.
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn add_tail_a3(
        &self,
        mut t0: Fe<L>,
        mut t1: Fe<L>,
        mut t2: Fe<L>,
        t3: Fe<L>,
        t4: Fe<L>,
        u: Fe<L>,
    ) -> Point<L> {
        let f = &self.fp;
        let mut z3 = f.mul(&self.b, &t2);
        let mut x3 = f.sub(&u, &z3);
        z3 = f.add(&x3, &x3);
        x3 = f.add(&x3, &z3);
        z3 = f.sub(&t1, &x3);
        x3 = f.add(&t1, &x3);
        let mut y3 = f.mul(&self.b, &u);
        t1 = f.add(&t2, &t2);
        t2 = f.add(&t1, &t2);
        y3 = f.sub(&y3, &t2);
        y3 = f.sub(&y3, &t0);
        t1 = f.add(&y3, &y3);
        y3 = f.add(&t1, &y3);
        t1 = f.add(&t0, &t0);
        t0 = f.add(&t1, &t0);
        t0 = f.sub(&t0, &t2);
        t1 = f.mul(&t4, &y3);
        t2 = f.mul(&t0, &y3);
        y3 = f.mul(&x3, &z3);
        y3 = f.add(&y3, &t2);
        x3 = f.mul(&t3, &x3);
        x3 = f.sub(&x3, &t1);
        z3 = f.mul(&t4, &z3);
        t1 = f.mul(&t3, &t0);
        z3 = f.add(&z3, &t1);
        Point {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Complete addition for `a = −3` (RCB 2016, algorithm 4: 12 products,
    /// 2 products by `b`, 29 additions).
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
            &f.mul(&f.add(&p.y, &p.z), &f.add(&q.y, &q.z)),
            &f.add(&t1, &t2),
        );
        let u = f.sub(
            &f.mul(&f.add(&p.x, &p.z), &f.add(&q.x, &q.z)),
            &f.add(&t0, &t2),
        );
        self.add_tail_a3(t0, t1, t2, t3, t4, u)
    }

    /// Mixed addition `P + Q`, `Q = (x, y)` finite affine (RCB 2016,
    /// algorithm 5: algorithm 4 with `Z₂ = 1`, 11 products). Complete in `P`
    /// (including infinity and `P = ±Q`).
    pub(crate) fn add_mixed(&self, p: &Point<L>, q: &Affine<L>) -> Point<L> {
        let f = &self.fp;
        let t0 = f.mul(&p.x, &q.x);
        let t1 = f.mul(&p.y, &q.y);
        let t3 = f.sub(
            &f.mul(&f.add(&q.x, &q.y), &f.add(&p.x, &p.y)),
            &f.add(&t0, &t1),
        );
        let t4 = f.add(&f.mul(&q.y, &p.z), &p.y);
        let u = f.add(&f.mul(&q.x, &p.z), &p.x);
        self.add_tail_a3(t0, t1, p.z, t3, t4, u)
    }

    /// End of the complete addition (RCB 2016, algorithm 1) from
    /// `t0 = X1X2`, `t1 = Y1Y2`, `t2 = Z1Z2`, `t3 = X1Y2 + X2Y1`,
    /// `t4 = X1Z2 + X2Z1`, `t5 = Y1Z2 + Y2Z1`. Test reference.
    #[cfg(test)]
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

    /// Complete addition (RCB 2016, algorithm 1, any `a`; 12 products). Test
    /// reference for [`Curve::add`].
    #[cfg(test)]
    pub(crate) fn add_alg1(&self, p: &Point<L>, q: &Point<L>) -> Point<L> {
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

    /// Mixed addition by algorithm 1 with `Z₂ = 1`. Test reference for
    /// [`Curve::add_mixed`].
    #[cfg(test)]
    pub(crate) fn add_mixed_alg1(&self, p: &Point<L>, q: &Affine<L>) -> Point<L> {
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

    /// Homogeneous `(X : Y : Z)` → Jacobian `(XZ : YZ² : Z)` (2M), `zz = Z²`
    /// being supplied by the caller (it is also the `Z²` of the first Jacobian
    /// doubling, see [`Curve::double_run`]). For the point at infinity
    /// (`Z = 0`), `Y` is kept by masked selection so that the Jacobian
    /// representation stays valid (`Y ≠ 0`): no exceptional case, no branch.
    #[inline(always)]
    fn homogeneous_to_jac(&self, p: &Point<L>, zz: &Fe<L>) -> Jac<L> {
        let f = &self.fp;
        let y = f.mul(&p.y, zz);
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

    /// Jacobian doubling for `a = −3` (4M + 4S, 10 additions and one
    /// halving), the sequence of OpenSSL's `ecp_nistz256_point_double`:
    /// `M = 3(X − Z²)(X + Z²)`, `S = X·(2Y)²`, `X₃ = M² − 2S`,
    /// `Y₃ = M(S − X₃) − ((2Y)²)²/2`, `Z₃ = 2YZ`. Compared with EFD
    /// `dbl-2001-b` (3M + 5S), one squaring becomes a product but five
    /// modular additions disappear (`4β` and `8Y⁴` come out of the products,
    /// `2YZ` replaces `(Y + Z)² − Y² − Z²`). On a prime-order curve it has
    /// no exceptional case: no point of order 2 (`Y ≠ 0` for every finite
    /// point) and infinity `(0 : Y : 0)`, `Y ≠ 0`, stays infinity
    /// (`Y₃ = −8Y⁴`).
    #[inline(always)]
    fn double_jac(&self, p: &Jac<L>) -> Jac<L> {
        self.double_jac_zz(p, &self.fp.sqr(&p.z))
    }

    /// [`Curve::double_jac`] with `zz = Z²` supplied by the caller.
    #[inline(always)]
    fn double_jac_zz(&self, p: &Jac<L>, zz: &Fe<L>) -> Jac<L> {
        let f = &self.fp;
        let (x, y, z) = (&p.x, &p.y, &p.z);
        let y2 = f.add(y, y);
        let yz = f.mul(y, z);
        let z3 = f.add(&yz, &yz);
        let m = f.mul(&f.sub(x, zz), &f.add(x, zz));
        let alpha = f.add(&f.add(&m, &m), &m);
        let s4 = f.sqr(&y2);
        let s = f.mul(x, &s4);
        let y8 = f.half(&f.sqr(&s4));
        let x3 = f.sub(&f.sqr(&alpha), &f.add(&s, &s));
        let y3 = f.sub(&f.mul(&alpha, &f.sub(&s, &x3)), &y8);
        Jac {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// `2ⁿ·P`: `n` Jacobian doublings surrounded by two conversions
    /// (1S + 4M in total, the first doubling reusing the `Z²` of the
    /// conversion), much cheaper than `n` complete homogeneous
    /// doublings as soon as `n ≥ 2`. No branch and no exceptional case.
    pub(crate) fn double_run(&self, p: &Point<L>, n: usize) -> Point<L> {
        // `Z²` serves both the conversion and the first doubling (same `Z`).
        let zz = Wiped::new(self.fp.sqr(&p.z));
        let mut j = WipedCell(self.homogeneous_to_jac(p, &zz.0));
        if n > 0 {
            j.0 = self.double_jac_zz(&j.0, &zz.0);
        }
        for _ in 1..n {
            j.0 = self.double_jac(&j.0);
        }
        self.jac_to_homogeneous(&j.0)
    }

    /// Negation.
    #[cfg(test)]
    pub(crate) fn neg(&self, p: &Point<L>) -> Point<L> {
        Point {
            x: p.x,
            y: self.fp.neg(&p.y),
            z: p.z,
        }
    }

    /// Constant-time selection (`mask ? b : a`). Test reference path.
    #[cfg(test)]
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

    /// Entry `mag` (`1..=16`) of the variable-point table, `Y` negated if `sign`
    /// is all ones; all-zero words if `mag = 0`. Table read in full.
    #[inline(always)]
    fn lookup(&self, table: &[JacEntry<L>; TBL], mag: u64, sign: u64) -> JacEntry<L> {
        let f = &self.fp;
        let mut e = JacEntry::default();
        // P-256: AVX2 scan (same full read, vector masks).
        let mut ents = [[&[0u64; 4]; 5]; TBL];
        let mut vec_ok = true;
        for (d, t) in ents.iter_mut().zip(table.iter()) {
            match (fe4(&t.x), fe4(&t.y), fe4(&t.z), fe4(&t.zz), fe4(&t.zzz)) {
                (Some(x), Some(y), Some(z), Some(zz), Some(zzz)) => *d = [x, y, z, zz, zzz],
                _ => vec_ok = false,
            }
        }
        if let Some([x, y, z, zz, zzz]) = vec_ok
            .then(|| crate::arch::ct_lookup4(mag, &ents))
            .flatten()
        {
            e = JacEntry {
                x: from4(&x),
                y: from4(&y),
                z: from4(&z),
                zz: from4(&zz),
                zzz: from4(&zzz),
            };
        } else {
            for (j, t) in (1u64..).zip(table.iter()) {
                let m = eq_small(j, mag);
                e.x = f.select(&e.x, &t.x, m);
                e.y = f.select(&e.y, &t.y, m);
                e.z = f.select(&e.z, &t.z, m);
                e.zz = f.select(&e.zz, &t.zz, m);
                e.zzz = f.select(&e.zzz, &t.zzz, m);
            }
        }
        e.y = f.select(&e.y, &f.neg(&e.y), sign);
        e
    }

    /// Jacobian point → table entry (1M + 1S).
    #[inline(always)]
    fn jac_entry(&self, p: &Jac<L>) -> JacEntry<L> {
        let zz = self.fp.sqr(&p.z);
        JacEntry {
            x: p.x,
            y: p.y,
            z: p.z,
            zz,
            zzz: self.fp.mul(&zz, &p.z),
        }
    }

    /// Jacobian addition `P + Q` (11M + 3S, `add-1998-cmo-2` with `Z₂²` and
    /// `Z₂³` cached). **Incomplete**: valid only for finite `P`, `Q` with
    /// `P ≠ ±Q`, which every caller must prove (module documentation). No
    /// branch: outside its domain it returns a wrong point, never a panic.
    #[inline(always)]
    fn add_jac(&self, p: &Jac<L>, q: &JacEntry<L>) -> Jac<L> {
        let f = &self.fp;
        let z1z1 = f.sqr(&p.z);
        let u1 = f.mul(&p.x, &q.zz);
        let z1c = f.mul(&z1z1, &p.z);
        let u2 = f.mul(&q.x, &z1z1);
        let s1 = f.mul(&p.y, &q.zzz);
        let s2 = f.mul(&q.y, &z1c);
        let zz = f.mul(&p.z, &q.z);
        let h = f.sub(&u2, &u1);
        let r = f.sub(&s2, &s1);
        self.add_jac_tail(&u1, &s1, &h, &r, &zz)
    }

    /// Jacobian–affine addition `P + Q` (8M + 3S). **Incomplete**, same domain
    /// as [`Curve::add_jac`]: finite `P ≠ ±Q`.
    #[inline(always)]
    fn add_jac_affine(&self, p: &Jac<L>, q: &Affine<L>) -> Jac<L> {
        let f = &self.fp;
        let z1z1 = f.sqr(&p.z);
        let u2 = f.mul(&q.x, &z1z1);
        let s2 = f.mul(&q.y, &f.mul(&p.z, &z1z1));
        let h = f.sub(&u2, &p.x);
        let r = f.sub(&s2, &p.y);
        self.add_jac_tail(&p.x, &p.y, &h, &r, &p.z)
    }

    /// End of a Jacobian addition from `U₁`, `S₁`, `H = U₂ − U₁`,
    /// `R = S₂ − S₁` and `Z₁Z₂`: `X₃ = R² − H³ − 2U₁H²`,
    /// `Y₃ = R(U₁H² − X₃) − S₁H³`, `Z₃ = Z₁Z₂H` (5M + 2S).
    #[inline(always)]
    fn add_jac_tail(&self, u1: &Fe<L>, s1: &Fe<L>, h: &Fe<L>, r: &Fe<L>, zz: &Fe<L>) -> Jac<L> {
        let f = &self.fp;
        let hh = f.sqr(h);
        let rr = f.sqr(r);
        let hhh = f.mul(h, &hh);
        let v = f.mul(u1, &hh);
        let z = f.mul(zz, h);
        let x = f.sub(&f.sub(&rr, &hhh), &f.add(&v, &v));
        let t = f.mul(s1, &hhh);
        let y = f.sub(&f.mul(r, &f.sub(&v, &x)), &t);
        Jac { x, y, z }
    }

    /// `k·P` in constant time, `P` **finite** and `k < n`: Booth w = 5, table of
    /// 16 Jacobian multiples read in full at each window, Jacobian additions
    /// proven free of exceptional cases and one complete addition for the last
    /// window (module documentation). `blind`: random non-zero `λ` for
    /// projective randomisation (`None`: no masking).
    pub(crate) fn mul(&self, p: &Point<L>, k: &[u64; L], blind: Option<&Fe<L>>) -> Point<L> {
        self.mul_with(p, k, blind, true)
    }

    /// [`Curve::mul`]; `hw = false` (tests) excludes the vector path.
    fn mul_with(&self, p: &Point<L>, k: &[u64; L], blind: Option<&Fe<L>>, hw: bool) -> Point<L> {
        let f = &self.fp;
        let k = WipedCell(self.fixed_length(k));
        let base = match blind {
            Some(l) => self.rescale(p, l),
            None => *p,
        };
        let base = WipedCell(self.homogeneous_to_jac(&base, &f.sqr(&base.z)));
        let mut digits = Wiped::new([(0u64, 0u64); MAXW]);
        let nw = self.windows();
        for (i, d) in digits.0.iter_mut().take(nw).enumerate() {
            *d = booth_digit(&k.0, i);
        }
        let digits = digits.0.get(..nw).unwrap_or(&[]);
        let (acc, last) = hw
            .then(|| self.main_windows_hw(&base.0, digits))
            .flatten()
            .unwrap_or_else(|| self.main_windows(&base.0, digits));
        // Last window: complete addition (`acc = ±d·P` and a result at
        // infinity are possible here).
        let acc = WipedCell(self.jac_to_homogeneous(&acc.0));
        self.add(&acc.0, &last.0)
    }

    /// Windows `nw − 1` to 1 of [`Curve::mul`] and the five doublings of window
    /// 0: returns `32·A₁·P` and `d₀·P` (homogeneous, sign applied, infinity for
    /// a zero digit). `digits`: least significant window first.
    fn main_windows(
        &self,
        base: &Jac<L>,
        digits: &[(u64, u64)],
    ) -> (WipedCell<Jac<L>>, WipedCell<Point<L>>) {
        let f = &self.fp;
        let base = WipedCell(self.jac_entry(base));
        let mut table = WipedCell([JacEntry::default(); TBL]);
        table.0[0] = base.0;
        for j in 1..TBL {
            // (j+1)·P: doubling for even values, addition `j·P + P` otherwise
            // (`2 ≤ j ≤ 14`: never exceptional).
            let v = if j % 2 == 1 {
                table
                    .0
                    .get(j / 2)
                    .map(|h| self.double_jac_zz(&h.jac(), &h.zz))
            } else {
                table.0.get(j - 1).map(|q| self.add_jac(&q.jac(), &base.0))
            };
            if let (Some(v), Some(t)) = (v, table.0.get_mut(j)) {
                *t = self.jac_entry(&v);
            }
        }
        // Top digit: 1 to 4 (module documentation), hence a finite point.
        let mut rest = digits.iter().rev();
        let (mag, sign) = rest.next().copied().unwrap_or((1, 0));
        let mut e = WipedCell(self.lookup(&table.0, mag, sign));
        let mut acc = WipedCell(e.0.jac());
        let n = rest.len();
        for (i, &(mag, sign)) in rest.enumerate() {
            for _ in 0..W {
                acc.0 = self.double_jac(&acc.0);
            }
            e.0 = self.lookup(&table.0, mag, sign);
            // Zero digit: the sum is meaningless, `acc` is kept.
            let zero = eq_small(mag, 0);
            // `i` and `n` are public.
            if i + 1 < n {
                let s = self.add_jac(&acc.0, &e.0);
                acc.0 = Jac {
                    x: f.select(&s.x, &acc.0.x, zero),
                    y: f.select(&s.y, &acc.0.y, zero),
                    z: f.select(&s.z, &acc.0.z, zero),
                };
            } else {
                e.0.y = f.select(&e.0.y, &f.one, zero);
            }
        }
        let last = WipedCell(self.entry_to_homogeneous(&e.0.x, &e.0.y, &e.0.z, &e.0.zzz));
        (acc, last)
    }

    /// Jacobian `(X : Y : Z)` with `Z³` known → homogeneous `(XZ : Y : Z³)`.
    #[inline(always)]
    fn entry_to_homogeneous(&self, x: &Fe<L>, y: &Fe<L>, z: &Fe<L>, zzz: &Fe<L>) -> Point<L> {
        Point {
            x: self.fp.mul(x, z),
            y: *y,
            z: *zzz,
        }
    }

    /// [`Curve::main_windows`] in 4-lane AVX-512 IFMA for P-256
    /// (`arch::x86_64::p256_ifma`); `None` for another curve or CPU.
    fn main_windows_hw(
        &self,
        base: &Jac<L>,
        digits: &[(u64, u64)],
    ) -> Option<(WipedCell<Jac<L>>, WipedCell<Point<L>>)> {
        let f = &self.fp;
        let b = WipedCell([*fe4(&base.x)?, *fe4(&base.y)?, *fe4(&base.z)?]);
        let (a, e) = crate::arch::p256_mul_windows_ifma(&b.0, digits)?;
        let (a, e) = (WipedCell(a), WipedCell(e));
        let [ax, ay, az] = &a.0;
        let acc = WipedCell(Jac {
            x: from4(ax),
            y: from4(ay),
            z: from4(az),
        });
        let [x, y, z, zzz] = &e.0;
        let (mag, sign) = digits.first().copied()?;
        let y: Fe<L> = from4(y);
        let y = f.select(&y, &f.neg(&y), sign);
        let y = f.select(&y, &f.one, eq_small(mag, 0));
        let last = self.entry_to_homogeneous(&from4(x), &y, &from4(z), &from4(zzz));
        Some((acc, WipedCell(last)))
    }

    /// Fixed table of the generator: row `i` = `(2j + 1)·64ⁱ·G`
    /// (`j = 0..31`) in affine form. One-off computation; batched inversion
    /// (Montgomery's trick: a single inversion for the whole table).
    fn base_table(&self) -> Vec<BaseRow<L>> {
        let f = &self.fp;
        let nw = self.params.n_bits.div_ceil(WB);
        let mut proj = Vec::with_capacity(nw * TBLB);
        let mut base = self.g;
        for _ in 0..nw {
            let twice = self.double(&base);
            let mut cur = base;
            proj.push(cur);
            for _ in 1..TBLB {
                cur = self.add(&cur, &twice);
                proj.push(cur);
            }
            base = self.double_run(&base, WB);
        }
        // Batched inversion of the Z (all non-zero: an odd digit times 64ⁱ is never a
        // multiple of the prime order n > 63).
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

    /// `k·G` in constant time (`k < n`): regular recoding into odd digits, one
    /// Jacobian mixed addition per window (exceptional cases proven impossible)
    /// and one complete mixed addition for the last window (module
    /// documentation); no doubling, each row of the table read in full.
    /// `blind`: random non-zero `λ`, the `Z` of the first point.
    pub(crate) fn mul_g(&self, k: &[u64; L], blind: Option<&Fe<L>>) -> Point<L> {
        let f = &self.fp;
        let nw = self.gtab.len();
        // k' = k if odd, n − k if even (n odd): k' is odd, k'·G = ±k·G.
        let even = crate::arch::opaque_u64((k.first().copied().unwrap_or(0) & 1).wrapping_sub(1));
        let mut kp = WipedCell(Scalar {
            w: self.params.n,
            top: 0,
        });
        crate::bigint::sub_assign(&mut kp.0.w, k);
        kp.0.w = f.select(k, &kp.0.w, even);
        // e = ⌊k'/2⌋ + 2^(WB·nw − 1).
        let mut hi = 0;
        for w in kp.0.w.iter_mut().rev() {
            let low = *w & 1;
            *w = (*w >> 1) | (hi << 63);
            hi = low;
        }
        let pos = WB * nw - 1;
        match kp.0.w.get_mut(pos / 64) {
            Some(w) => *w |= 1 << (pos % 64),
            None => kp.0.top |= 1 << (pos % 64),
        }
        let mut acc = WipedCell(Jac::default());
        let mut e = WipedCell(Affine::default());
        let mut out = self.identity();
        for (i, row) in self.gtab.iter().enumerate() {
            let (idx, sign) = odd_digit(&kp.0, i);
            e.0 = self.lookup_base(row, idx, sign);
            // `i` and `nw` are public.
            if i == 0 {
                let l = blind.copied().unwrap_or(f.one);
                let l2 = f.sqr(&l);
                acc.0 = Jac {
                    x: f.mul(&e.0.x, &l2),
                    y: f.mul(&e.0.y, &f.mul(&l2, &l)),
                    z: l,
                };
            } else if i + 1 < nw {
                acc.0 = self.add_jac_affine(&acc.0, &e.0);
            } else {
                let a = WipedCell(self.jac_to_homogeneous(&acc.0));
                out = self.add_mixed(&a.0, &e.0);
            }
        }
        out.y = f.select(&out.y, &f.neg(&out.y), even);
        out
    }

    /// Entry `idx` (`1..=32`) of a row of the fixed table, `y` negated if `sign`
    /// is all ones. Row read in full.
    #[inline(always)]
    fn lookup_base(&self, row: &BaseRow<L>, idx: u64, sign: u64) -> Affine<L> {
        let f = &self.fp;
        let mut e = Affine::default();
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
            .then(|| crate::arch::ct_lookup4(idx, &ents))
            .flatten()
        {
            e.x = from4(&x);
            e.y = from4(&y);
        } else {
            for (j, t) in (1u64..).zip(row.0.iter()) {
                let m = eq_small(j, idx);
                e.x = f.select(&e.x, &t.x, m);
                e.y = f.select(&e.y, &t.y, m);
            }
        }
        e.y = f.select(&e.y, &f.neg(&e.y), sign);
        e
    }

    /// Odd multiples `P, 3P, …, (2N − 1)·P` of a finite point `P` (of prime
    /// order `> 2N`, hence all finite), in affine form: one inversion for the
    /// whole table (Montgomery's trick). Public data only (verification
    /// tables): the table is not wiped.
    fn odd_multiples_affine<const N: usize>(&self, p: &Point<L>) -> [Affine<L>; N] {
        let f = &self.fp;
        let mut proj = [*p; N];
        let p2 = self.double(p);
        for j in 1..N {
            let next = proj.get(j - 1).map(|prev| self.add(prev, &p2));
            if let (Some(v), Some(o)) = (next, proj.get_mut(j)) {
                *o = v;
            }
        }
        let mut prefix = [f.one; N];
        let mut acc = f.one;
        for (pre, q) in prefix.iter_mut().zip(&proj) {
            *pre = acc;
            acc = f.mul(&acc, &q.z);
        }
        let mut inv = f.inv_vartime(&acc);
        let mut out = [Affine::default(); N];
        for ((q, pre), o) in proj.iter().zip(&prefix).zip(out.iter_mut()).rev() {
            let zi = f.mul(&inv, pre);
            inv = f.mul(&inv, &q.z);
            *o = Affine {
                x: f.mul(&q.x, &zi),
                y: f.mul(&q.y, &zi),
            };
        }
        out
    }

    /// Jacobian `P` (finite) plus affine `Q`, **variable time** (public data
    /// only): 8M + 3S, with the exceptional cases handled by branches —
    /// `P = Q` (doubling) and `P = −Q` (`None`: point at infinity).
    fn add_affine_vartime(&self, p: &Jac<L>, q: &Affine<L>) -> Option<Jac<L>> {
        let f = &self.fp;
        let z1z1 = f.sqr(&p.z);
        let u2 = f.mul(&q.x, &z1z1);
        let s2 = f.mul(&q.y, &f.mul(&p.z, &z1z1));
        let h = f.sub(&u2, &p.x);
        let r = f.sub(&s2, &p.y);
        if f.is_zero(&h) != 0 {
            if f.is_zero(&r) != 0 {
                return Some(self.double_jac(p));
            }
            return None;
        }
        Some(self.add_jac_tail(&p.x, &p.y, &h, &r, &p.z))
    }

    /// `u₁·G + u₂·Q` in **variable time** (signature verification: `u₁`,
    /// `u₂` and `Q` **public** only). Interleaved NAFs (Shamir's trick):
    /// a single chain of Jacobian doublings, width-7 NAF of `u₁` over the
    /// fixed affine table of odd multiples of `G`, width-5 NAF of `u₂` over
    /// the odd multiples of `Q` brought to affine form (one inversion), mixed
    /// Jacobian–affine additions. `Q` must be finite (validated point).
    pub(crate) fn mul2_vartime(&self, u1: &[u64; L], q: &Point<L>, u2: &[u64; L]) -> Point<L> {
        let f = &self.fp;
        let qodd = self.odd_multiples_affine::<QODD>(q);
        let mut d1 = [0i8; 64 * 9 + 1];
        let mut d2 = [0i8; 64 * 9 + 1];
        let n1 = wnaf::<WG>(u1, &mut d1);
        let n2 = wnaf5(u2, &mut d2);
        let mut acc: Option<Jac<L>> = None;
        for i in (0..n1.max(n2)).rev() {
            if let Some(a) = &acc {
                acc = Some(self.double_jac(a));
            }
            let digits = [
                (d2.get(i).copied().unwrap_or(0), qodd.as_slice()),
                (d1.get(i).copied().unwrap_or(0), self.godd.as_slice()),
            ];
            for (d, table) in digits {
                let Some(t) = table.get(usize::from(d.unsigned_abs() / 2)) else {
                    continue;
                };
                if d == 0 {
                    continue;
                }
                let t = if d < 0 {
                    Affine {
                        x: t.x,
                        y: f.neg(&t.y),
                    }
                } else {
                    *t
                };
                acc = match &acc {
                    None => Some(Jac {
                        x: t.x,
                        y: t.y,
                        z: f.one,
                    }),
                    Some(a) => self.add_affine_vartime(a, &t),
                };
            }
        }
        match acc {
            Some(j) => self.jac_to_homogeneous(&j),
            None => self.identity(),
        }
    }

    /// Entry `|d|` (`1..=16`) of `table` (multiples `1..16` of `P`) with
    /// conditional negation; infinity if `d = 0`. Table read in full.
    #[cfg(test)]
    fn lookup_complete(&self, table: &[Point<L>; TBL], mag: u64, sign: u64) -> Point<L> {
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

    /// `k·P` with complete additions only (`k < 2^n_bits`), test reference for
    /// [`Curve::mul`] and [`Curve::mul_g`]: Booth w = 5, table of 16
    /// multiples read in full at each window. `blind`: random non-zero `λ`
    /// for projective randomisation (`None`: no masking).
    #[cfg(test)]
    pub(crate) fn mul_complete(
        &self,
        p: &Point<L>,
        k: &[u64; L],
        blind: Option<&Fe<L>>,
    ) -> Point<L> {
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
        let mut acc = WipedCell(self.lookup_complete(&table.0, mag, sign));
        let mut e = WipedCell(Point::default());
        for i in (0..nw - 1).rev() {
            acc.0 = self.double_run(&acc.0, W);
            let (mag, sign) = booth_digit(k, i);
            e.0 = self.lookup_complete(&table.0, mag, sign);
            acc.0 = self.add(&acc.0, &e.0);
        }
        acc.0
    }

    /// `k·P` in **variable time** (width-5 NAF): **public** scalar and point
    /// only. Test reference for [`Curve::mul2_vartime`].
    #[cfg(test)]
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
            assert!(same(&c, &c.mul_with(&c.g, &k, None, false), &r));
            assert!(same(&c, &c.mul_vartime(&c.g, &k), &r));
            assert!(same(&c, &c.mul_complete(&c.g, &k, Some(&lambda)), &r));
            // u₁·G + u₂·P (interleaved NAFs) ≡ references.
            let k2 = scalars(&c)[3];
            let want = c.add(&r, &naive(&c, &p, &k2));
            assert!(same(&c, &c.mul2_vartime(&k, &p, &k2), &want));
            assert!(same(
                &c,
                &c.mul2_vartime(&k2, &p, &k),
                &c.add(&naive(&c, &c.g, &k2), &naive(&c, &p, &k))
            ));
            // Q = G: doubling (u₁ = u₂) and infinity (u₂ = n − u₁) cases inside.
            assert!(same(&c, &c.mul2_vartime(&k, &c.g, &k), &c.double(&r)));
            let mut nk = c.params.n;
            crate::bigint::sub_assign(&mut nk, &k);
            if k != [0; L] {
                assert!(c.to_affine(&c.mul2_vartime(&k, &c.g, &nk)).is_none());
            }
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

    /// Valid representation: on the curve, and `Y ≠ 0` for the point at
    /// infinity (`(0 : 0 : 0)` is not a point).
    fn valid<const L: usize>(c: &Curve<L>, p: &Point<L>) -> bool {
        let f = &c.fp;
        c.on_curve_proj(p) != 0 && !(f.is_zero(&p.z) != 0 && f.is_zero(&p.y) != 0)
    }

    /// Algorithms 4 / 5 (`a = −3`) ≡ algorithm 1 on random points (random
    /// projective representations) and on every exceptional pair: `O + O`,
    /// `O + P`, `P + O`, `P + P`, `P + (−P)`.
    fn check_a3<const L: usize>(params: &'static CurveParams<L>) {
        let c = Curve::new(params);
        let f = &c.fp;
        let mut pts = vec![c.identity(), c.g];
        let mut lam = f.enter(&{
            let mut l = [0u64; L];
            l[0] = 0x1357_9bdf_0246_8ace;
            l
        });
        for k in scalars(&c) {
            let p = c.mul(&c.g, &k, None);
            pts.push(p);
            pts.push(c.neg(&p));
            pts.push(c.rescale(&p, &lam));
            lam = f.sqr(&lam);
        }
        for p in &pts {
            for q in &pts {
                let r = c.add(p, q);
                assert!(valid(&c, &r));
                assert!(same(&c, &r, &c.add_alg1(p, q)));
                if let Some((x, y)) = c.to_affine(q) {
                    let qa = Affine {
                        x: f.enter(&x),
                        y: f.enter(&y),
                    };
                    let m = c.add_mixed(p, &qa);
                    assert!(valid(&c, &m));
                    assert!(same(&c, &m, &c.add_mixed_alg1(p, &qa)));
                    assert!(same(&c, &m, &r));
                }
            }
        }
    }

    /// Little-endian `2^i` on `L` words (`0` if out of range).
    fn pow2<const L: usize>(i: usize) -> [u64; L] {
        let mut k = [0u64; L];
        if let Some(w) = k.get_mut(i / 64) {
            *w = 1 << (i % 64);
        }
        k
    }

    /// Edge scalars in `[0, n − 1]`: `j` and `n − j`, neighbours of the window
    /// boundaries (widths 5 and 6, digits 1 and 16 / 32), runs of 0 and 1 bits.
    fn edge_scalars<const L: usize>(c: &Curve<L>) -> Vec<[u64; L]> {
        use crate::bigint::{add_assign, sub_assign};
        let mut raw: Vec<[u64; L]> = Vec::new();
        for j in 0..70u64 {
            let mut k = [0u64; L];
            k[0] = j;
            raw.push(k);
        }
        for i in 3..c.params.n_bits {
            if i % W == 0 || i % W == W - 1 || i % WB == 0 || i % WB == WB - 1 {
                let k = pow2::<L>(i);
                let (mut lo, mut hi) = (k, k);
                sub_assign(&mut lo, &pow2::<L>(0));
                add_assign(&mut hi, &pow2::<L>(0));
                raw.extend([k, lo, hi]);
            }
        }
        // Runs of ones [a, b), blocks of 32 alternating bits.
        for (a, b) in [
            (1, 255),
            (64, 192),
            (100, 130),
            (5, 250),
            (0, 128),
            (128, 256),
        ] {
            let mut k = pow2::<L>(b);
            sub_assign(&mut k, &pow2::<L>(a));
            raw.push(k);
        }
        raw.push([0x0000_0000_ffff_ffff; L]);
        raw.push([0xffff_ffff_0000_0000; L]);
        raw.push([0x5555_5555_5555_5555; L]);
        raw.push([0xaaaa_aaaa_aaaa_aaaa; L]);
        let mut out = Vec::new();
        for k in raw {
            let mut k = k;
            if crate::bigint::lt_mask(&k, &c.params.n) == 0 {
                sub_assign(&mut k, &c.params.n);
            }
            if crate::bigint::lt_mask(&k, &c.params.n) == 0 {
                continue;
            }
            out.push(k);
            if k != [0; L] {
                let mut m = c.params.n;
                sub_assign(&mut m, &k);
                out.push(m);
            }
        }
        out
    }

    /// Jacobian paths (portable, vector if the CPU has it, generator) ≡ complete
    /// formulas alone, over `rounds` random scalars and every edge scalar.
    fn check_jacobian<const L: usize>(params: &'static CurveParams<L>, rounds: usize) {
        let c = Curve::new(params);
        let f = &c.fp;
        let mut st = 0x0123_4567_89ab_cdefu64;
        let mut next = || {
            let mut k = [0u64; L];
            for w in &mut k {
                st ^= st << 13;
                st ^= st >> 7;
                st ^= st << 17;
                *w = st;
            }
            if crate::bigint::lt_mask(&k, &c.params.n) == 0 {
                crate::bigint::sub_assign(&mut k, &c.params.n);
            }
            k
        };
        // G, −G, small multiples, −2G.
        let g2 = c.double(&c.g);
        let g3 = c.add(&g2, &c.g);
        let points = [c.g, c.neg(&c.g), g2, g3, c.neg(&g2), c.double(&g2)];
        let one = |p: &Point<L>, k: &[u64; L], l: &Fe<L>| {
            let want = c.to_affine(&c.mul_complete(p, k, None));
            for hw in [false, true] {
                let r = c.mul_with(p, k, Some(l), hw);
                assert!(valid(&c, &r), "k = {k:x?}");
                assert_eq!(c.to_affine(&r), want, "k = {k:x?}, hw = {hw}");
            }
        };
        for k in edge_scalars(&c) {
            let l = f.enter(&next());
            for p in &points {
                one(p, &k, &l);
            }
            let r = c.mul_g(&k, Some(&l));
            assert!(valid(&c, &r));
            assert!(same(&c, &r, &c.mul_complete(&c.g, &k, None)));
        }
        let mut p = g3;
        for _ in 0..rounds {
            let (k, l) = (next(), f.enter(&next()));
            one(&p, &k, &l);
            let r = c.mul_g(&k, Some(&l));
            assert!(valid(&c, &r));
            assert!(same(&c, &r, &c.mul_complete(&c.g, &k, None)));
            p = c.add(&r, &p);
        }
    }

    #[test]
    fn jacobian_multiplications_match_complete() {
        check_jacobian(&curves::P256, 1500);
        check_jacobian(&curves::P384, 100);
    }

    /// The exceptional last additions named in the module documentation exist
    /// (the complete formula is needed there) and give the right point.
    #[test]
    fn last_window_exceptional_cases() {
        use crate::bigint::sub_assign;
        let c = Curve::new(&curves::P256);
        let small = |j: u64| [j, 0, 0, 0];
        // k = n − 4: d₀ = −2 and 32·A₁ ≡ −2, i.e. k' + 2 ≡ −2.
        let mut k = c.params.n;
        sub_assign(&mut k, &small(4));
        let (mag, sign) = booth_digit(&c.fixed_length(&k), 0);
        assert_eq!((mag, sign), (2, u64::MAX));
        let want = c.neg(&naive(&c, &c.g, &small(4)));
        for hw in [false, true] {
            assert!(same(&c, &c.mul_with(&c.g, &k, None, hw), &want));
        }
        // Generator: k = 30·2²⁵² − n (odd).
        let mut k = [0, 0, 0, 0xe << 60];
        sub_assign(&mut k, &c.params.n);
        assert_eq!(k[0] & 1, 1);
        assert!(crate::bigint::lt_mask(&k, &c.params.n) != 0);
        assert!(same(&c, &c.mul_g(&k, None), &naive(&c, &c.g, &k)));
        // k = 0: infinity, valid representation.
        for r in [
            c.mul_g(&[0; 4], None),
            c.mul(&c.g, &[0; 4], None),
            c.mul_with(&c.g, &[0; 4], None, false),
        ] {
            assert!(valid(&c, &r) && c.to_affine(&r).is_none());
        }
    }

    #[test]
    fn a3_additions_match_algorithm_1() {
        check_a3(&curves::P256);
        check_a3(&curves::P384);
    }

    #[test]
    fn scalar_multiplications_are_consistent() {
        check(&curves::P256);
        check(&curves::P384);
    }
}

/// Constant-time probes (dudect), run by `scripts/ct-audit.sh`: the public API
/// only reaches the vector path on a CPU with AVX-512 IFMA; these reach both.
#[cfg(test)]
mod ct_probes {
    use super::super::curves;
    use super::*;
    use crate::testkit::assert_constant_time;
    use std::hint::black_box;

    /// `k·P` (portable / ADX and vector paths) and `k·G` on P-256: `k = 1`
    /// (nearly all Booth digits zero) and `k = n − 4` (last addition equal to a
    /// doubling) against random scalars.
    #[test]
    #[ignore = "dudect: scripts/ct-audit.sh"]
    fn ct_p256_multiplications() {
        let c = Curve::new(&curves::P256);
        let mut nm4 = c.params.n;
        nm4[0] -= 4;
        let blind = c.fp.enter(&[0x1234_5678_9abc_def1; 4]);
        for (what, fixed) in [("k = 1", [1, 0, 0, 0]), ("k = n - 4", nm4)] {
            for (path, op) in [("mul scalar path", 0), ("mul vector path", 1), ("mul_g", 2)] {
                assert_constant_time(
                    &format!("P-256 {path} ({what} / random)"),
                    20_000,
                    1,
                    |class, r| {
                        if class == 0 {
                            fixed
                        } else {
                            // < 2²⁵⁵ < n.
                            [r.next(), r.next(), r.next(), r.next() >> 1]
                        }
                    },
                    |k| {
                        let r = if op == 2 {
                            c.mul_g(k, Some(&blind))
                        } else {
                            c.mul_with(&c.g, k, Some(&blind), op == 1)
                        };
                        black_box(r.x);
                    },
                );
            }
        }
    }
}
