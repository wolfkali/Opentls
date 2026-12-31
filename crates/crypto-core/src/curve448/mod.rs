//! X448 (RFC 7748) and Ed448 (RFC 8032, optional context), like OpenSSL's
//! `EVP_PKEY_X448` / `EVP_PKEY_ED448`. Ed448ph is retired
//! (`docs/specs/decisions.md` §1.12).
//!
//! Implementation choices (§1.7):
//! - Goldilocks field in 8 × 56 bits (Hamburg; OpenSSL, libdecaf);
//! - X448: Montgomery ladder with conditional swap, 448 fixed iterations;
//!   zero shared secret refused like OpenSSL;
//! - Ed448: projective coordinates and the complete formulas of RFC 8032
//!   §5.2.4 (`a = 1`, `d` non-square; `d·x` computed by multiplication by
//!   the small constant 39 081); base point and order checked offline
//!   (`L·B = O`);
//! - secret `k·B` (public key, signature `R`): **on the 4-isogenous twisted
//!   curve** (`a = −1`, `d − 1`; Hamburg, like OpenSSL and libdecaf):
//!   `(k/4)·φ(B)` via a **fixed Booth table** in Niels coordinates (90 rows
//!   of 16 points, batched inversion at construction), extended mixed
//!   addition with 7 products instead of 9 + 1 square, then back through
//!   the dual isogeny `φ̂` (≈ 10 % less, measured); one mixed addition per
//!   window, rows read in full, negation by mask, masks opaque to the
//!   optimizer, accumulator blinded by projective randomization — no
//!   multiplication by 32 at run time;
//! - verification: `[S]B` via the table, `[k]A` via width-5 NAF in
//!   **variable time** (public data only); after signing, the scalars are
//!   split at 2²²⁴ with per-key tables of `φ(A)` and `2²²⁴·φ(A)` (224
//!   doublings instead of 446, `verify_split`);
//! - **fault countermeasure**: each signature is verified before being
//!   returned ([`Error::FaultDetected`] otherwise). EdDSA being
//!   deterministic, a fault during signing, compared with the correct
//!   signature of the same message, would leak the key (Ambrose et al.
//!   2017, Poddebniak et al. 2018: *Rowhammer*). Accepted cost (§1.1);
//! - verification **equivalent to OpenSSL**: `S < L`, canonical decoding of
//!   `A` and `R` (`y < p`, reserved bits zero; `x = 0` with sign 1 accepted
//!   like `decode_like_eddsa`), then equality **modulo 4-torsion** (OpenSSL
//!   compares images under a degree-4 isogeny):
//!   `[4]([S]B − [k]A − R) = O`.
//!
//! Rejected: batch verification (Bos–Coster) — with random coefficients, a
//! batch equation is not equivalent to OpenSSL's strict (cofactorless)
//! verification: a small-torsion component passes with non-negligible
//! probability and chosen signatures can cancel each other out (§1.1,
//! §1.2).
//!
//! Validation: tests `isogeny_round_trip`, `twisted_mul_base_matches`;
//! `tests/curve448.rs` (`rfc7748_x448`, `rfc8032_ed448`,
//! `ed448_verification_rules`, `ed448_signatures_are_identical_to_openssl`,
//! `x448_matches_openssl`); constant time: `examples/ct_audit` (section
//! `edwards`).

mod field;

use crate::util::SliceExt;
use std::sync::OnceLock;

use field::Fe;

use crate::Error;
use crate::bigint::Monty;
use crate::digest::Shake256;
use crate::ec::field::Field;
use crate::ec::recode::{TBL, booth_digit, booth_windows, eq_small, wnaf, wnaf5};
use crate::secret::{SecretArray, Wiped, WipedCell};

// ---------------------------------------------------------------------------
// X448
// ---------------------------------------------------------------------------

/// X448 Montgomery ladder (RFC 7748 §5): 448 fixed iterations, conditional
/// swaps by opaque mask; clamped scalar (bits 0–1 cleared, bit 447 set).
fn x448_ladder(scalar: &[u8; 56], u: &[u8; 56]) -> [u8; 56] {
    let mut k = Wiped::new(*scalar);
    k.0[0] &= 252;
    k.0[55] |= 128;
    let x1 = Fe::from_bytes(u);
    let (mut x2, mut z2, mut x3, mut z3) = (Fe::ONE, Fe::ZERO, x1, Fe::ONE);
    let mut swap = 0u64;
    for t in (0..448).rev() {
        let bit = u64::from((k.0.get(t / 8).copied().unwrap_or(0) >> (t % 8)) & 1);
        swap ^= bit;
        let m = core::hint::black_box(0u64.wrapping_sub(swap));
        Fe::cswap(&mut x2, &mut x3, m);
        Fe::cswap(&mut z2, &mut z3, m);
        swap = bit;
        let a = x2.add(&z2);
        let aa = a.sqr();
        let b = x2.sub(&z2);
        let bb = b.sqr();
        let e = aa.sub(&bb);
        let c = x3.add(&z3);
        let d = x3.sub(&z3);
        let da = d.mul(&a);
        let cb = c.mul(&b);
        x3 = da.add(&cb).sqr();
        z3 = x1.mul(&da.sub(&cb).sqr());
        x2 = aa.mul(&bb);
        z2 = e.mul(&aa.add(&e.mul_small(39_081)));
    }
    let m = core::hint::black_box(0u64.wrapping_sub(swap));
    Fe::cswap(&mut x2, &mut x3, m);
    Fe::cswap(&mut z2, &mut z3, m);
    x2.mul(&z2.invert()).to_bytes()
}

/// X448 private key.
pub struct X448PrivateKey {
    /// Raw scalar (clamped on use, RFC 7748 §5).
    k: SecretArray<56>,
    /// Public key `k·5`.
    public: [u8; 56],
}

impl X448PrivateKey {
    /// Generates a key.
    ///
    /// # Errors
    ///
    /// Random generator errors.
    pub fn generate() -> Result<Self, Error> {
        crate::selftest::gate(crate::selftest::Family::Xdh)?;
        let mut k = SecretArray::<56>::zeroed();
        crate::rand::priv_bytes(k.expose_secret_mut())?;
        let key = Self::from_bytes(k.expose_secret());
        if crate::selftest::full_pct() {
            // PCT (key agreement): independent recomputation of the public key.
            let again = Self::from_bytes(key.to_bytes().expose_secret());
            crate::selftest::pct(again.public_key() == key.public_key())?;
        }
        Ok(key)
    }

    /// Imports a raw key (56 bytes).
    #[must_use]
    pub fn from_bytes(k: &[u8; 56]) -> Self {
        // Stack of the secret calls wiped on exit (all paths).
        let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_SMALL }>;
        let mut base = [0u8; 56];
        base[0] = 5;
        Self {
            public: x448_ladder(k, &base),
            k: SecretArray::new(*k),
        }
    }

    /// Public key (56 bytes).
    #[must_use]
    pub fn public_key(&self) -> [u8; 56] {
        self.public
    }

    /// Raw private key.
    #[must_use]
    pub fn to_bytes(&self) -> SecretArray<56> {
        self.k.duplicate()
    }

    /// X448 shared secret.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] if the result is zero (small-order point).
    pub fn diffie_hellman(&self, peer: &[u8; 56]) -> Result<SecretArray<56>, Error> {
        // Stack wiped on exit (all paths), the frame of the closure included.
        // The result goes through a capture (see `scrubbed`).
        let mut out = SecretArray::zeroed();
        crate::secret::scrubbed::<{ crate::secret::SCRUB_SMALL }, _>(|| {
            crate::selftest::gate(crate::selftest::Family::Xdh)?;
            *out.expose_secret_mut() = x448_ladder(self.k.expose_secret(), peer);
            if crate::ct::eq(out.expose_secret(), &[0u8; 56]) {
                return Err(Error::InvalidInput);
            }
            Ok(())
        })?;
        Ok(out)
    }
}

impl core::fmt::Debug for X448PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("X448PrivateKey(..)")
    }
}

// ---------------------------------------------------------------------------
// edwards448 group
// ---------------------------------------------------------------------------

/// `L = 2⁴⁴⁶ − 13818066809895115352007386748515426880336692474882178609894547503885`.
const L: [u64; 7] = [
    0x2378_c292_ab58_44f3,
    0x216c_c272_8dc5_8f55,
    0xc44e_db49_aed6_3690,
    0xffff_ffff_7cca_23e9,
    u64::MAX,
    u64::MAX,
    0x3fff_ffff_ffff_ffff,
];

/// Base point `x` coordinate (RFC 8032 §5.2), little-endian.
const BX: [u8; 56] = [
    0x5e, 0xc0, 0x0c, 0xc7, 0x2b, 0xa8, 0x26, 0x26, 0x8e, 0x93, 0x00, 0x8b, 0xe1, 0x80, 0x3b, 0x43,
    0x11, 0x65, 0xb6, 0x2a, 0xf7, 0x1a, 0xae, 0x12, 0x64, 0xa4, 0xd3, 0xa3, 0x24, 0xe3, 0x6d, 0xea,
    0x67, 0x17, 0x0f, 0x47, 0x70, 0x65, 0x14, 0x9e, 0xda, 0x36, 0xbf, 0x22, 0xa6, 0x15, 0x1d, 0x22,
    0xed, 0x0d, 0xed, 0x6b, 0xc6, 0x70, 0x19, 0x4f,
];
/// Base point `y` coordinate (RFC 8032 §5.2), little-endian.
const BY: [u8; 56] = [
    0x14, 0xfa, 0x30, 0xf2, 0x5b, 0x79, 0x08, 0x98, 0xad, 0xc8, 0xd7, 0x4e, 0x2c, 0x13, 0xbd, 0xfd,
    0xc4, 0x39, 0x7c, 0xe6, 0x1c, 0xff, 0xd3, 0x3a, 0xd7, 0xc2, 0xa0, 0x05, 0x1e, 0x9c, 0x78, 0x87,
    0x40, 0x98, 0xa3, 0x6c, 0x73, 0x73, 0xea, 0x4b, 0x62, 0xc7, 0xc9, 0x56, 0x37, 0x20, 0x76, 0x88,
    0x24, 0xbc, 0xb6, 0x6e, 0x71, 0x46, 0x3f, 0x69,
];

/// Projective point `(X : Y : Z)`.
#[derive(Clone, Copy, Default)]
struct Ge {
    /// `X`.
    x: Fe,
    /// `Y`.
    y: Fe,
    /// `Z` (non-zero).
    z: Fe,
}

/// Affine point `(x, y)` of a fixed table.
#[derive(Clone, Copy, Default)]
struct Affine {
    /// `x`.
    x: Fe,
    /// `y`.
    y: Fe,
}

/// Bit count of the scalars multiplied by `B` (clamped seed: bit 447 set;
/// reduced scalars: `< L < 2⁴⁴⁶`).
const SCALAR_BITS: usize = 448;
/// Fixed-table rows.
const ROWS: usize = booth_windows(SCALAR_BITS);

/// Curve constants and fixed table of `B`, computed once.
struct Consts {
    /// `d = −39081`.
    d: Fe,
    /// Base point `B` (RFC 8032 §5.2).
    base: Ge,
    /// Fixed table of `B`: row `i` = `j·32ⁱ·B`, `j = 1..16`.
    btab: Vec<[Affine; TBL]>,
    /// Scalar field modulo `L`.
    sc: Field<7>,
    /// Montgomery context for `L` (reduction of 114-byte digests).
    sc_monty: Monty,
    /// **Twisted** fixed table: `φ(j·32ⁱ·B)` in Niels coordinates.
    ttab: Vec<[TNiels; TBL]>,
    /// `ISO⁻¹ mod L` in the Montgomery form of `sc` (see [`mul_base`]).
    inv_iso: [u64; 7],
    /// Verification (variable time): `(2j + 1)·φ(B)`, `j < 64`, in Niels form
    /// (width-8 NAF of `S`).
    vbtab: Vec<TNiels>,
    /// Same for `2²²⁴·φ(B)` (high half of `S`, verification after signing,
    /// [`verify_split`]).
    vbtab_hi: Vec<TNiels>,
}

/// Shared context, initialized once (`OnceLock`, read-only).
fn consts() -> &'static Consts {
    static C: OnceLock<Consts> = OnceLock::new();
    C.get_or_init(|| {
        let mut c = Consts {
            d: Fe::ONE.mul_small(39_081).neg(),
            base: Ge {
                x: Fe::from_bytes(&BX),
                y: Fe::from_bytes(&BY),
                z: Fe::ONE,
            },
            btab: Vec::new(),
            sc: Field::new(L),
            // L is an odd prime: the context always builds.
            sc_monty: Monty::new(&L).unwrap_or_else(|_| fallback_monty()),
            ttab: Vec::new(),
            inv_iso: [0; 7],
            vbtab: Vec::new(),
            vbtab_hi: Vec::new(),
        };
        c.btab = base_table(&c);
        c.ttab = twisted_table(&c.btab);
        if let Some(pb) = phi_ext(&c.base) {
            c.vbtab = odd_multiples_table(&pb);
            c.vbtab_hi = odd_multiples_table(&shl_split(&pb));
        }
        let mut iso = [0u64; 7];
        iso[0] = ISO;
        c.inv_iso = c.sc.inv(&c.sc.enter(&iso));
        c
    })
}

/// Fixed table of `B` (one-off computation; a single inversion).
fn base_table(c: &Consts) -> Vec<[Affine; TBL]> {
    let mut proj = Vec::with_capacity(ROWS * TBL);
    let mut base = c.base;
    for _ in 0..ROWS {
        let mut cur = base;
        proj.push(cur);
        for _ in 1..TBL {
            cur = cur.add(&base, c);
            proj.push(cur);
        }
        base = cur.double();
    }
    let mut prefix = Vec::with_capacity(proj.len());
    let mut acc = Fe::ONE;
    for p in &proj {
        prefix.push(acc);
        acc = acc.mul(&p.z);
    }
    let mut inv = acc.invert();
    let mut aff = vec![Affine::default(); proj.len()];
    for ((p, pre), out) in proj.iter().zip(&prefix).zip(aff.iter_mut()).rev() {
        let zi = inv.mul(pre);
        inv = inv.mul(&p.z);
        *out = Affine {
            x: p.x.mul(&zi),
            y: p.y.mul(&zi),
        };
    }
    aff.chunks_exact(TBL)
        .map(|row| {
            let mut r = [Affine::default(); TBL];
            for (o, a) in r.iter_mut().zip(row) {
                *o = *a;
            }
            r
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Isogenous twisted curve (secret k·B)
// ---------------------------------------------------------------------------
//
// edwards448 (`a = 1`, `d`) is isogenous to the twisted curve `a = −1`,
// `d' = d − 1` (Hamburg, "Decaf", 2015; OpenSSL `curve448` and libdecaf
// compute `k·B` this way):
//   φ(x, y) = (2xy / (y² − x²), (y² + x²) / (2 − y² − x²))   (to the twist)
//   φ̂(x, y) = (2xy / (y² + x²), (y² − x²) / (2 − y² + x²))   (back)
// with `φ̂ ∘ φ = [ISO]`. On the twist, mixed addition in extended
// coordinates with a Niels point `(y + x, y − x, 2d'xy)` costs 7 products
// (Hisil–Wong–Carter–Dawson 2008), versus 9 products and a square for the
// RFC 8032 formula on `a = 1`. So `Q = (k/ISO)·φ(B)` is computed via the
// twisted fixed table, then `φ̂(Q) = k·B`.

/// Degree of `φ̂ ∘ φ` (checked by test `isogeny_round_trip`).
const ISO: u64 = 4;

/// Affine point of the twisted curve in Niels coordinates.
#[derive(Clone, Copy, Default)]
struct TNiels {
    /// `y + x`.
    ypx: Fe,
    /// `y − x`.
    ymx: Fe,
    /// `2d'·x·y`, `d' = −39082`.
    xy2d: Fe,
}

/// Extended point `(X : Y : Z : T)` of the twisted curve, `T = XY/Z`.
#[derive(Clone, Copy, Default)]
struct TGe {
    /// `X`.
    x: Fe,
    /// `Y`.
    y: Fe,
    /// `Z`.
    z: Fe,
    /// `T`.
    t: Fe,
}

impl TGe {
    /// Complete mixed addition with a Niels point (`a = −1`, 7 products).
    fn add_niels(&self, q: &TNiels) -> Self {
        self.add_niels_t(q, true)
    }

    /// [`Self::add_niels`]; `T` (one product) only if `with_t`, otherwise
    /// left zero and **must not** be used (next operation: a doubling).
    #[inline(always)]
    fn add_niels_t(&self, q: &TNiels, with_t: bool) -> Self {
        let a = self.y.sub(&self.x).mul(&q.ymx);
        let b = self.y.add(&self.x).mul(&q.ypx);
        let cc = self.t.mul(&q.xy2d);
        let d = self.z.add(&self.z);
        let (e, f, g, h) = (b.sub(&a), d.sub(&cc), d.add(&cc), b.add(&a));
        Self {
            x: e.mul(&f),
            y: g.mul(&h),
            t: if with_t { e.mul(&h) } else { Fe::ZERO },
            z: f.mul(&g),
        }
    }

    /// Neutral element `(0 : 1 : 1 : 0)`.
    fn identity() -> Self {
        Self {
            x: Fe::ZERO,
            y: Fe::ONE,
            z: Fe::ONE,
            t: Fe::ZERO,
        }
    }

    /// Doubling (`a = −1`, Hisil–Wong–Carter–Dawson 2008, dbl-2008-hwcd):
    /// 3 products and 4 squares, plus `T` (one product) if `with_t`; otherwise
    /// `T` is left zero and **must not** be used (next operation: a doubling).
    ///
    /// With `A = X²`, `B = Y²`, `C = 2Z²`, the formula gives `(EF, GH, FG, EH)`
    /// for `E = (X + Y)² − A − B`, `G = B − A`, `F = G − C`, `H = −A − B`; the
    /// negation of each factor is computed instead (`E' = −E`, `G' = −G`,
    /// `F' = −F`, `H' = −H`), giving the same products without negation: 6
    /// additions or subtractions instead of 8.
    fn double(&self, with_t: bool) -> Self {
        let a = self.x.sqr();
        let b = self.y.sqr();
        let zz = self.z.sqr();
        let h = a.add(&b);
        let e = h.sub(&self.x.add(&self.y).sqr());
        let g = a.sub(&b);
        let f = zz.add(&zz).add(&g);
        Self {
            x: e.mul(&f),
            y: g.mul(&h),
            z: f.mul(&g),
            t: if with_t { e.mul(&h) } else { Fe::ZERO },
        }
    }

    /// "Cached" form `(Y + X, Y − X, 2d'·T, 2Z)` for [`Self::add_cached`].
    fn to_cached(self) -> TCached {
        TCached {
            ypx: self.y.add(&self.x),
            ymx: self.y.sub(&self.x),
            t2d: self.t.mul_small(78_164).neg(),
            z2: self.z.add(&self.z),
        }
    }

    /// Complete addition with a cached point (`a = −1`, 8 products).
    fn add_cached(&self, q: &TCached) -> Self {
        self.add_cached_t(q, true)
    }

    /// [`Self::add_cached`]; `T` only if `with_t` (same contract as
    /// [`Self::add_niels_t`]).
    #[inline(always)]
    fn add_cached_t(&self, q: &TCached, with_t: bool) -> Self {
        let a = self.y.sub(&self.x).mul(&q.ymx);
        let b = self.y.add(&self.x).mul(&q.ypx);
        let cc = self.t.mul(&q.t2d);
        let d = self.z.mul(&q.z2);
        let (e, f, g, h) = (b.sub(&a), d.sub(&cc), d.add(&cc), b.add(&a));
        Self {
            x: e.mul(&f),
            y: g.mul(&h),
            t: if with_t { e.mul(&h) } else { Fe::ZERO },
            z: f.mul(&g),
        }
    }

    /// Negation `(−X : Y : Z : −T)`.
    fn neg(&self) -> Self {
        Self {
            x: self.x.neg(),
            y: self.y,
            z: self.z,
            t: self.t.neg(),
        }
    }

    /// `P = O` (`X = 0` and `Y = Z`); public data (verification).
    fn is_identity(&self) -> bool {
        self.x.is_zero() != 0 && self.y.eq(&self.z) != 0
    }

    /// `φ̂` to edwards448, projective (no inversion):
    /// `X' = 2XY·(2Z² − Y² + X²)`, `Y' = (Y² − X²)(X² + Y²)`,
    /// `Z' = (X² + Y²)(2Z² − Y² + X²)`.
    fn to_edwards(self) -> Ge {
        let (xx, yy, zz) = (self.x.sqr(), self.y.sqr(), self.z.sqr());
        let s = xx.add(&yy);
        let den = zz.add(&zz).sub(&yy).add(&xx);
        let xy = self.x.mul(&self.y);
        Ge {
            x: xy.add(&xy).mul(&den),
            y: yy.sub(&xx).mul(&s),
            z: s.mul(&den),
        }
    }
}

/// Twisted-curve point in "cached" form `(Y + X, Y − X, 2d'T, 2Z)`
/// (8-product addition, [`TGe::add_cached`]).
#[derive(Clone, Copy, Default)]
struct TCached {
    /// `Y + X`.
    ypx: Fe,
    /// `Y − X`.
    ymx: Fe,
    /// `2d'·T`.
    t2d: Fe,
    /// `2Z`.
    z2: Fe,
}

impl TCached {
    /// Negation: swap `Y ± X`, negate `2d'T`.
    fn neg(&self) -> Self {
        Self {
            ypx: self.ymx,
            ymx: self.ypx,
            t2d: self.t2d.neg(),
            z2: self.z2,
        }
    }
}

impl TNiels {
    /// Negation: swap `y ± x`, negate `2d'xy`.
    fn neg(&self) -> Self {
        Self {
            ypx: self.ymx,
            ymx: self.ypx,
            xy2d: self.xy2d.neg(),
        }
    }
}

/// `φ(P)` in twisted extended coordinates for an **affine** edwards448
/// point (`Z = 1`, from [`Ge::decode`]): `X = 2xy·d₂`, `Y = (y² + x²)·d₁`,
/// `Z = d₁·d₂`, `T = 2xy·(y² + x²)` with `d₁ = y² − x²`,
/// `d₂ = 2 − y² − x²`. `None` if `d₁·d₂ = 0` (the projective form is then
/// undefined; impossible on the prime-order subgroup, the caller falls back
/// to computing on edwards448).
fn phi_ext(p: &Ge) -> Option<TGe> {
    let (nx, d1, ny, d2) = phi_proj(&Affine { x: p.x, y: p.y });
    let z = d1.mul(&d2);
    if z.is_zero() != 0 {
        return None;
    }
    Some(TGe {
        x: nx.mul(&d2),
        y: ny.mul(&d1),
        z,
        t: nx.mul(&ny),
    })
}

/// `(2j + 1)·P`, `j < 64`, in Niels form, for a twisted point `P` (one-off
/// computation; one batched inversion): `P = φ(B)` and `P = 2²²⁴·φ(B)`.
fn odd_multiples_table(p: &TGe) -> Vec<TNiels> {
    let p = *p;
    let p2 = p.double(true).to_cached();
    let mut pts = Vec::with_capacity(64);
    let mut cur = p;
    for _ in 0..64 {
        pts.push(cur);
        cur = cur.add_cached(&p2);
    }
    let mut prefix = Vec::with_capacity(pts.len());
    let mut acc = Fe::ONE;
    for q in &pts {
        prefix.push(acc);
        acc = acc.mul(&q.z);
    }
    let mut inv = acc.invert();
    let mut out = vec![TNiels::default(); pts.len()];
    for ((q, pre), o) in pts.iter().zip(&prefix).zip(out.iter_mut()).rev() {
        let zi = inv.mul(pre);
        inv = inv.mul(&q.z);
        let (x, y) = (q.x.mul(&zi), q.y.mul(&zi));
        *o = TNiels {
            ypx: y.add(&x),
            ymx: y.sub(&x),
            xy2d: x.mul(&y).mul_small(78_164).neg(),
        };
    }
    out
}

/// Verification equation on the twisted curve, **variable time** (public
/// data): `[S]φ(B) − [k]φ(A) − φ(R) = O` via Straus's method (shared
/// doublings), width-8 NAF for `S` (fixed table [`odd_multiples_table`])
/// and width-5 for `k`. Equivalent to `[4]([S]B − [k]A − R) = O`: `φ` is a
/// group morphism whose kernel, of order 4, is exactly the rational
/// 4-torsion of edwards448 (`(0, ±1)`, `(±1, 0)`). `None` if `φ(A)` or
/// `φ(R)` is undefined.
fn verify_twisted(c: &Consts, a: &Ge, r: &Ge, s: &[u64], k: &[u64]) -> Option<bool> {
    let pa = phi_ext(a)?;
    let pr = phi_ext(r)?;
    if c.vbtab.len() != 64 {
        return None;
    }
    let atab = neg_odd_multiples(&pa);
    let mut ds = [0i8; 64 * 8 + 1];
    let mut dk = [0i8; 64 * 8 + 1];
    let ns = wnaf::<8>(s, &mut ds);
    let nk = wnaf::<5>(k, &mut dk);
    Some(straus(
        &[(ds.get(..ns).unwrap_or(&[]), &c.vbtab)],
        &[(dk.get(..nk).unwrap_or(&[]), &atab)],
        &pr,
    ))
}

/// Split point of the scalars in [`verify_split`]: `x = x₀ + 2²²⁴·x₁`.
const SPLIT: u32 = 224;

/// `2²²⁴·P` (224 doublings, `T` kept; public data).
fn shl_split(p: &TGe) -> TGe {
    let mut q = *p;
    for _ in 0..SPLIT {
        q = q.double(true);
    }
    q
}

/// `(2j + 1)·(−P)`, `j < 8`, in cached form (width-5 NAF digits).
fn neg_odd_multiples(p: &TGe) -> [TCached; 8] {
    let np = p.neg();
    let np2 = np.double(true).to_cached();
    let mut tab = [TCached::default(); 8];
    let mut cur = np;
    for slot in &mut tab {
        *slot = cur.to_cached();
        cur = cur.add_cached(&np2);
    }
    tab
}

/// Straus's method, **variable time** (public data): returns whether
/// `Σ dᵢ·Pᵢ − R' = O` for NAF digit strings `dᵢ` (weight `2^j` at index `j`)
/// over odd-multiple tables (`Niels` or cached, digit `±(2m + 1)` reads entry
/// `m`, negated if the digit is negative) and `R'` (`pr`). Doublings are
/// shared; `T` is only computed when the next operation is an addition.
fn straus(niels: &[(&[i8], &[TNiels])], cached: &[(&[i8], &[TCached])], pr: &TGe) -> bool {
    let n = niels
        .iter()
        .map(|(d, _)| d.len())
        .chain(cached.iter().map(|(d, _)| d.len()))
        .max()
        .unwrap_or(0);
    let digit = |d: &[i8], i: usize| d.get(i).copied().unwrap_or(0);
    let mut acc = TGe::identity();
    for i in (0..n).rev() {
        let mut left = niels.iter().filter(|(d, _)| digit(d, i) != 0).count()
            + cached.iter().filter(|(d, _)| digit(d, i) != 0).count();
        // After the last position, the final addition of −R' needs `T`.
        acc = acc.double(left != 0 || i == 0);
        for (d, tab) in niels {
            let u = digit(d, i);
            if u != 0
                && let Some(t) = tab.get(usize::from(u.unsigned_abs() / 2))
            {
                left -= 1;
                let q = if u < 0 { t.neg() } else { *t };
                acc = acc.add_niels_t(&q, left != 0 || i == 0);
            }
        }
        for (d, tab) in cached {
            let v = digit(d, i);
            if v != 0
                && let Some(t) = tab.get(usize::from(v.unsigned_abs() / 2))
            {
                left -= 1;
                let q = if v < 0 { t.neg() } else { *t };
                acc = acc.add_cached_t(&q, left != 0 || i == 0);
            }
        }
    }
    acc.add_cached_t(&pr.neg().to_cached(), false).is_identity()
}

/// Public-key tables for the verification that follows each signature
/// (fault countermeasure): `(2j + 1)·(−φ(A))` and `(2j + 1)·(−2²²⁴·φ(A))`,
/// `j < 8`. Public data, computed once per key (first signature).
struct SignTables {
    /// Odd multiples of `−φ(A)`.
    lo: [TCached; 8],
    /// Odd multiples of `−2²²⁴·φ(A)`.
    hi: [TCached; 8],
}

impl SignTables {
    /// Tables of the affine point `a`; `None` if `φ(A)` is undefined.
    fn new(a: &Ge) -> Option<Self> {
        let pa = phi_ext(a)?;
        Some(Self {
            lo: neg_odd_multiples(&pa),
            hi: neg_odd_multiples(&shl_split(&pa)),
        })
    }
}

/// `x mod 2²²⁴` and `x >> 224` (`x < 2⁴⁴⁸`, little-endian words).
fn split224(x: &[u64; 8]) -> ([u64; 4], [u64; 4]) {
    let w = |i: usize| x.get(i).copied().unwrap_or(0);
    let lo = [w(0), w(1), w(2), w(3) & 0xffff_ffff];
    let hi = [
        (w(3) >> 32) | (w(4) << 32),
        (w(4) >> 32) | (w(5) << 32),
        (w(5) >> 32) | (w(6) << 32),
        (w(6) >> 32) | (w(7) << 32),
    ];
    (lo, hi)
}

/// [`verify_twisted`] with precomputed public-key tables: both scalars are
/// split at 2²²⁴ (`S = S₀ + 2²²⁴S₁`, `k = k₀ + 2²²⁴k₁`), so that the
/// four-term Straus sum `[S₀]φ(B) + [S₁]2²²⁴φ(B) − [k₀]φ(A) − [k₁]2²²⁴φ(A)`
/// needs 224 doublings instead of 446 — the same group element as
/// `[S]φ(B) − [k]φ(A)`, hence the same decision. `None` if `φ(R)` is
/// undefined.
fn verify_split(c: &Consts, t: &SignTables, r: &Ge, s: &[u64; 8], k: &[u64; 8]) -> Option<bool> {
    let pr = phi_ext(r)?;
    if c.vbtab.len() != 64 || c.vbtab_hi.len() != 64 {
        return None;
    }
    let (s0, s1) = split224(s);
    let (k0, k1) = split224(k);
    let mut d = [[0i8; 64 * 4 + 1]; 4];
    let [d0, d1, d2, d3] = &mut d;
    let n0 = wnaf::<8>(&s0, d0);
    let n1 = wnaf::<8>(&s1, d1);
    let n2 = wnaf::<5>(&k0, d2);
    let n3 = wnaf::<5>(&k1, d3);
    Some(straus(
        &[
            (d0.get(..n0).unwrap_or(&[]), &c.vbtab),
            (d1.get(..n1).unwrap_or(&[]), &c.vbtab_hi),
        ],
        &[
            (d2.get(..n2).unwrap_or(&[]), &t.lo),
            (d3.get(..n3).unwrap_or(&[]), &t.hi),
        ],
        &pr,
    ))
}

/// `φ` of an affine edwards448 point, projective: numerators and
/// denominators of `x'` and `y'`.
fn phi_proj(p: &Affine) -> (Fe, Fe, Fe, Fe) {
    let (xx, yy) = (p.x.sqr(), p.y.sqr());
    let xy = p.x.mul(&p.y);
    let two = Fe::ONE.add(&Fe::ONE);
    (xy.add(&xy), yy.sub(&xx), yy.add(&xx), two.sub(&yy).sub(&xx))
}

/// Twisted fixed table: `φ` of each point of the edwards448 table, in Niels
/// form (one-off computation; batched inversion of all denominators).
fn twisted_table(btab: &[[Affine; TBL]]) -> Vec<[TNiels; TBL]> {
    let pts: Vec<(Fe, Fe, Fe, Fe)> = btab.iter().flatten().map(phi_proj).collect();
    // Denominators: d₁ = y² − x², d₂ = 2 − y² − x² (nonzero on the
    // prime-order subgroup, except the identity, which is not in the table).
    let mut prefix = Vec::with_capacity(2 * pts.len());
    let mut acc = Fe::ONE;
    for (_, d1, _, d2) in &pts {
        prefix.push(acc);
        acc = acc.mul(d1);
        prefix.push(acc);
        acc = acc.mul(d2);
    }
    let mut inv = acc.invert();
    let mut invs = vec![Fe::ZERO; 2 * pts.len()];
    let dens: Vec<Fe> = pts.iter().flat_map(|(_, d1, _, d2)| [*d1, *d2]).collect();
    for ((d, pre), out) in dens.iter().zip(&prefix).zip(invs.iter_mut()).rev() {
        *out = inv.mul(pre);
        inv = inv.mul(d);
    }
    let niels: Vec<TNiels> = pts
        .iter()
        .zip(invs.chunks_exact(2))
        .map(|((nx, _, ny, _), iv)| {
            let x = nx.mul(iv.first().unwrap_or(&Fe::ZERO));
            let y = ny.mul(iv.get(1).unwrap_or(&Fe::ZERO));
            TNiels {
                ypx: y.add(&x),
                ymx: y.sub(&x),
                xy2d: x.mul(&y).mul_small(78_164).neg(),
            }
        })
        .collect();
    niels
        .chunks_exact(TBL)
        .map(|row| {
            let mut r = [TNiels::default(); TBL];
            for (o, a) in r.iter_mut().zip(row) {
                *o = *a;
            }
            r
        })
        .collect()
}

/// Blinded identity `(0 : λ : λ)`, `λ` random and nonzero: since the
/// formulas are homogeneous, all intermediate coordinates of `k·B` are
/// multiplied by a power of `λ` (projective randomization, Coron 1999,
/// against power analysis). The result is unchanged; if the generator is
/// unavailable, `λ = 1` (EdDSA's deterministic contract preserved, only the
/// countermeasure is lost).
fn blinded_identity() -> Ge {
    let mut b = Wiped::new([0u8; 56]);
    let lambda = match crate::rand::priv_bytes(&mut b.0) {
        Ok(()) => {
            let l = Fe::from_bytes(&b.0);
            Fe::select(&l, &Fe::ONE, l.is_zero())
        }
        Err(_) => Fe::ONE,
    };
    Ge {
        x: Fe::ZERO,
        y: lambda,
        z: lambda,
    }
}

/// Constant-time `k·B` (`k < 2^SCALAR_BITS`, little-endian words), via the
/// isogenous twisted curve: `k' = k/ISO mod L`, `Q = k'·φ(B)` via the
/// twisted fixed table (one 7-product mixed addition per Booth window, rows
/// read in full, negation by mask, accumulator blinded by projective
/// randomization), then `φ̂(Q) = k·B`.
fn mul_base(k: &[u64], c: &Consts) -> Ge {
    // k' = k·ISO⁻¹ mod L (k < 2⁴⁴⁸: 7 words).
    let mut k7 = Wiped::new([0u64; 7]);
    for (d, s) in k7.0.iter_mut().zip(k) {
        *d = *s;
    }
    let kp = Wiped::new(c.sc.leave(&c.sc.mul(&c.sc.enter(&k7.0), &c.inv_iso)));
    let b = blinded_identity();
    let mut acc = WipedCell(TGe {
        x: Fe::ZERO,
        y: b.y,
        z: b.z,
        t: Fe::ZERO,
    });
    let mut e = WipedCell(TNiels::default());
    for (i, row) in c.ttab.iter().enumerate() {
        let (mag, sign) = booth_digit(&kp.0, i);
        // Zero digit: the identity (1, 1, 0).
        e.0 = TNiels {
            ypx: Fe::ONE,
            ymx: Fe::ONE,
            xy2d: Fe::ZERO,
        };
        for (j, t) in (1u64..).zip(row.iter()) {
            let m = eq_small(j, mag);
            e.0.ypx = Fe::select(&e.0.ypx, &t.ypx, m);
            e.0.ymx = Fe::select(&e.0.ymx, &t.ymx, m);
            e.0.xy2d = Fe::select(&e.0.xy2d, &t.xy2d, m);
        }
        // −(x, y): swap y+x and y−x, negate 2d'xy.
        Fe::cswap(&mut e.0.ypx, &mut e.0.ymx, sign);
        e.0.xy2d = Fe::select(&e.0.xy2d, &e.0.xy2d.neg(), sign);
        acc.0 = acc.0.add_niels(&e.0);
    }
    acc.0.to_edwards()
}

/// `k·B` via the edwards448 table (test reference for [`mul_base`]).
#[cfg(test)]
fn mul_base_untwisted(k: &[u64], c: &Consts) -> Ge {
    let mut acc = Ge::identity();
    for (i, row) in c.btab.iter().enumerate() {
        let (mag, sign) = booth_digit(k, i);
        let mut e = Affine {
            x: Fe::ZERO,
            y: Fe::ONE,
        };
        for (j, t) in (1u64..).zip(row.iter()) {
            let m = eq_small(j, mag);
            e.x = Fe::select(&e.x, &t.x, m);
            e.y = Fe::select(&e.y, &t.y, m);
        }
        e.x = Fe::select(&e.x, &e.x.neg(), sign);
        acc = acc.add_affine(&e);
    }
    acc
}

/// 57-byte scalar → words.
fn words57(b: &[u8; 57]) -> [u64; 8] {
    let mut w = [0u64; 8];
    for (i, &x) in b.iter().enumerate() {
        if let Some(l) = w.get_mut(i / 8) {
            *l |= u64::from(x) << (8 * (i % 8));
        }
    }
    w
}

/// Unreachable fallback (`L` is an odd prime) that avoids any panic in
/// `consts`.
#[cold]
fn fallback_monty() -> Monty {
    match Monty::new(&[3]) {
        Ok(m) => m,
        Err(_) => fallback_monty(),
    }
}

impl Ge {
    /// Neutral element `(0 : 1 : 1)`.
    fn identity() -> Self {
        Self {
            x: Fe::ZERO,
            y: Fe::ONE,
            z: Fe::ONE,
        }
    }

    /// Complete addition (RFC 8032 §5.2.4), `d = −39081`.
    fn add(&self, q: &Self, _c: &Consts) -> Self {
        let a = self.z.mul(&q.z);
        self.add_tail(&a, &q.x, &q.y)
    }

    /// Mixed addition (`Z₂ = 1`): same complete formula, `A = Z₁`.
    #[cfg(test)]
    fn add_affine(&self, q: &Affine) -> Self {
        self.add_tail(&self.z, &q.x, &q.y)
    }

    /// Common tail: `A = Z₁Z₂` given.
    #[inline(always)]
    fn add_tail(&self, a: &Fe, qx: &Fe, qy: &Fe) -> Self {
        let b = a.sqr();
        let cc = self.x.mul(qx);
        let d = self.y.mul(qy);
        // E = d·C·D = −39081·C·D: F = B − E = B + e', G = B + E = B − e'.
        let e = cc.mul(&d).mul_small(39_081);
        let f = b.add(&e);
        let g = b.sub(&e);
        let h = self.x.add(&self.y).mul(&qx.add(qy));
        Self {
            x: a.mul(&f).mul(&h.sub(&cc).sub(&d)),
            y: a.mul(&g).mul(&d.sub(&cc)),
            z: f.mul(&g),
        }
    }

    /// Doubling (RFC 8032 §5.2.4).
    fn double(&self) -> Self {
        let b = self.x.add(&self.y).sqr();
        let c = self.x.sqr();
        let d = self.y.sqr();
        let e = c.add(&d);
        let h = self.z.sqr();
        let j = e.sub(&h.add(&h));
        Self {
            x: b.sub(&e).mul(&j),
            y: e.mul(&c.sub(&d)),
            z: e.mul(&j),
        }
    }

    /// Negation `(−X : Y : Z)`.
    fn neg(&self) -> Self {
        Self {
            x: self.x.neg(),
            y: self.y,
            z: self.z,
        }
    }

    /// `k·P` in **variable time** (width-5 NAF): `k` and `P` public.
    fn mul_vartime(&self, k: &[u64], c: &Consts) -> Self {
        let mut odd = [*self; 8];
        let p2 = self.double();
        for j in 1..8 {
            let next = odd.get(j - 1).map(|prev| prev.add(&p2, c));
            if let (Some(v), Some(o)) = (next, odd.get_mut(j)) {
                *o = v;
            }
        }
        let mut digits = [0i8; 64 * 8 + 1];
        let n = wnaf5(k, &mut digits);
        let mut acc = Self::identity();
        for &d in digits.iter().take(n).rev() {
            acc = acc.double();
            if d != 0
                && let Some(t) = odd.get(usize::from(d.unsigned_abs() / 2))
            {
                let t = if d < 0 { t.neg() } else { *t };
                acc = acc.add(&t, c);
            }
        }
        acc
    }

    /// RFC 8032 §5.2.2 encoding: `y` on 56 bytes, sign bit of `x`.
    fn encode(&self) -> [u8; 57] {
        self.encode_affine().0
    }

    /// Encoding and affine form `(x : y : 1)` (a single inversion).
    fn encode_affine(&self) -> ([u8; 57], Self) {
        let zi = self.z.invert();
        let x = self.x.mul(&zi);
        let y = self.y.mul(&zi);
        let mut out = [0u8; 57];
        out[..56].copy_clamped(&y.to_bytes());
        out[56] = x.is_negative() << 7;
        (out, Self { x, y, z: Fe::ONE })
    }

    /// Decoding with OpenSSL's rules (`y < p`, reserved bits zero, `x = 0` with
    /// sign 1 accepted).
    fn decode(b: &[u8; 57], c: &Consts) -> Option<Self> {
        if b[56] & 0x7f != 0 {
            return None;
        }
        let mut yb = [0u8; 56];
        yb.copy_clamped(&b[..56]);
        let y = Fe::from_bytes(&yb);
        if y.to_bytes() != yb {
            return None; // non-canonical
        }
        let sign = b[56] >> 7;
        // x² = (y² − 1)/(d·y² − 1)
        let yy = y.sqr();
        let u = yy.sub(&Fe::ONE);
        let v = c.d.mul(&yy).sub(&Fe::ONE);
        // x = u³·v·(u⁵·v³)^((p−3)/4)
        let u2 = u.sqr();
        let u3 = u2.mul(&u);
        let u5 = u3.mul(&u2);
        let v3 = v.sqr().mul(&v);
        let mut x = u3.mul(&v).mul(&u5.mul(&v3).pow_p34());
        if v.mul(&x.sqr()).eq(&u) == 0 {
            return None;
        }
        if x.is_negative() != sign {
            x = x.neg();
        }
        Some(Self { x, y, z: Fe::ONE })
    }

    /// `P = O` (`X = 0` and `Y = Z`); public data (verification).
    fn is_identity(&self) -> bool {
        self.x.is_zero() != 0 && self.y.eq(&self.z) != 0
    }
}

/// Verification equation on edwards448: `[4]([S]B − [k]A − R) = O` (`[S]B`
/// via the fixed table, `[k]A` via width-5 NAF, variable time). Fallback
/// for [`verify_twisted`] and reference for its tests.
fn verify_untwisted(c: &Consts, a: &Ge, r: &Ge, s: &[u8; 57], k: &[u8; 57]) -> bool {
    let lhs = mul_base(&words57(s), c)
        .add(&a.neg().mul_vartime(&words57(k), c), c)
        .add(&r.neg(), c);
    lhs.double().double().is_identity()
}

/// Reduction modulo L of a 114-byte little-endian integer; result on 57
/// bytes.
fn sc_reduce(c: &Consts, h: &[u8]) -> [u8; 57] {
    let mut w = vec![0u64; h.len().div_ceil(8)];
    for (i, &b) in h.iter().enumerate() {
        if let Some(x) = w.get_mut(i / 8) {
            *x |= u64::from(b) << (8 * (i % 8));
        }
    }
    let mut r = [0u64; 7];
    c.sc_monty.reduce(&w, &mut r);
    crate::sys::zeroize(&mut w);
    limbs_to_57(&r)
}

/// Scalar (7 words) → 57 little-endian bytes.
fn limbs_to_57(r: &[u64; 7]) -> [u8; 57] {
    let mut out = [0u8; 57];
    for (i, o) in out.iter_mut().enumerate() {
        *o = (r.get(i / 8).copied().unwrap_or(0) >> (8 * (i % 8))) as u8;
    }
    out
}

/// 57 little-endian bytes → 7 words (byte 57 must be zero, checked by the
/// caller).
fn bytes57_to_limbs(b: &[u8; 57]) -> [u64; 7] {
    let mut w = [0u64; 7];
    for (i, &x) in b.iter().enumerate().take(56) {
        if let Some(l) = w.get_mut(i / 8) {
            *l |= u64::from(x) << (8 * (i % 8));
        }
    }
    w
}

/// Ed448 variant: only Ed448 (optional context) is supported (Ed448ph
/// retired, §1.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ed448Variant<'a> {
    /// Ed448 (optional context, ≤ 255 bytes).
    Pure(&'a [u8]),
}

/// `SHAKE256(dom4(0, C) ‖ parties, 114)`.
fn hash_dom4(variant: Ed448Variant<'_>, parts: &[&[u8]]) -> Result<[u8; 114], Error> {
    let Ed448Variant::Pure(ctx) = variant;
    let len = u8::try_from(ctx.len()).map_err(|_| Error::InvalidLength)?;
    let mut h = Shake256::new();
    h.update(b"SigEd448");
    h.update(&[0, len]);
    h.update(ctx);
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 114];
    h.finalize_xof_into(&mut out);
    Ok(out)
}

/// Ed448 public key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Ed448PublicKey([u8; 57]);

impl Ed448PublicKey {
    /// Raw public key (57 bytes).
    #[must_use]
    pub fn from_bytes(b: &[u8; 57]) -> Self {
        Self(*b)
    }

    /// Raw bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 57] {
        self.0
    }

    /// Verifies a signature (`ossl_c448_ed448_verify` rules).
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] if the signature is invalid.
    pub fn verify(
        &self,
        msg: &[u8],
        sig: &[u8; 114],
        variant: Ed448Variant<'_>,
    ) -> Result<(), Error> {
        crate::selftest::gate(crate::selftest::Family::EdDsa)?;
        let a = Ge::decode(&self.0, consts()).ok_or(Error::VerificationFailed)?;
        verify_with(&self.0, &a, None, msg, sig, variant)
    }
}

/// RFC 8032 §5.2.7 verification (OpenSSL rules) for the public key with
/// encoding `pk` and decoded point `a`.
fn verify_with(
    pk: &[u8; 57],
    a: &Ge,
    tables: Option<&SignTables>,
    msg: &[u8],
    sig: &[u8; 114],
    variant: Ed448Variant<'_>,
) -> Result<(), Error> {
    let fail = Error::VerificationFailed;
    let c = consts();
    let mut r = [0u8; 57];
    r.copy_clamped(&sig[..57]);
    let mut s = [0u8; 57];
    s.copy_clamped(&sig[57..]);
    if s[56] != 0 || crate::bigint::lt_mask(&bytes57_to_limbs(&s), &L) == 0 {
        return Err(fail);
    }
    let big_r = Ge::decode(&r, c).ok_or(fail)?;
    // `R` must be the canonical encoding of its point: `decode` accepts
    // `x = 0` with the sign bit set (OpenSSL's rule for public keys), which
    // RFC 8032 §5.2.3 step 4 refuses and which OpenSSL's verification never
    // matches, since it compares encodings (Wycheproof ed448 tcId 87).
    if big_r.x.is_zero() != 0 && r[56] != 0 {
        return Err(fail);
    }
    let h = hash_dom4(variant, &[&r, pk, msg]).map_err(|_| fail)?;
    let k = sc_reduce(c, &h);
    // Public data: variable time allowed. Twisted curve (Straus), otherwise
    // (φ undefined: point outside the prime-order subgroup) direct computation
    // on edwards448.
    let (sw, kw) = (words57(&s), words57(&k));
    let ok = match tables {
        Some(t) => verify_split(c, t, &big_r, &sw, &kw),
        None => verify_twisted(c, a, &big_r, &sw, &kw),
    }
    .unwrap_or_else(|| verify_untwisted(c, a, &big_r, &s, &k));
    if ok { Ok(()) } else { Err(fail) }
}

impl core::fmt::Debug for Ed448PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Ed448PublicKey(..)")
    }
}

/// Ed448 private key (57-byte seed).
pub struct Ed448PrivateKey {
    /// Seed (exportable, wiped on `Drop`).
    seed: SecretArray<57>,
    /// Clamped scalar `s` (secret).
    s: SecretArray<57>,
    /// Nonce derivation prefix (secret).
    prefix: SecretArray<57>,
    /// Public key `A = s·B`.
    public: Ed448PublicKey,
    /// `A` in affine form (`Z = 1`), public data: verifying each signature
    /// (fault countermeasure) does not decode it again. A corrupted value could
    /// only cause correct signatures to be rejected, since `R` is always
    /// decoded from the produced signature.
    public_point: Ge,
    /// Precomputed tables of `A` for the verification after signing
    /// ([`verify_split`]), built on first use. Public data; the same
    /// reasoning as for `public_point` applies (`None`: φ(A) undefined,
    /// impossible for `A = s·B`, plain verification then).
    sign_tables: OnceLock<Option<Box<SignTables>>>,
}

impl Ed448PrivateKey {
    /// Generates a key.
    ///
    /// # Errors
    ///
    /// Random generator errors.
    pub fn generate() -> Result<Self, Error> {
        crate::selftest::gate(crate::selftest::Family::EdDsa)?;
        let mut seed = SecretArray::<57>::zeroed();
        crate::rand::priv_bytes(seed.expose_secret_mut())?;
        let key = Self::from_seed(seed.expose_secret());
        // PCT (IG 10.3.A): sign, then verify.
        let sig = key.sign(crate::selftest::PCT_MSG, Ed448Variant::Pure(&[]))?;
        crate::selftest::pct(
            key.public_key()
                .verify(crate::selftest::PCT_MSG, &sig, Ed448Variant::Pure(&[]))
                .is_ok(),
        )?;
        Ok(key)
    }

    /// Imports a seed (57 bytes).
    #[must_use]
    pub fn from_seed(seed: &[u8; 57]) -> Self {
        // Stack of the secret calls wiped on exit (all paths).
        let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_MEDIUM }>;
        let c = consts();
        let mut h = Wiped::new([0u8; 114]);
        Shake256::digest_xof(seed, &mut h.0);
        let mut s = SecretArray::<57>::zeroed();
        s.expose_secret_mut().copy_clamped(&h.0[..57]);
        let sb = s.expose_secret_mut();
        sb[0] &= 0xfc;
        sb[56] = 0;
        sb[55] |= 0x80;
        let mut prefix = SecretArray::<57>::zeroed();
        prefix.expose_secret_mut().copy_clamped(&h.0[57..]);
        let a = Wiped::new(words57(s.expose_secret()));
        let (enc, public_point) = WipedCell(mul_base(&a.0, c)).encode_affine();
        Self {
            seed: SecretArray::new(*seed),
            s,
            prefix,
            public: Ed448PublicKey(enc),
            public_point,
            sign_tables: OnceLock::new(),
        }
    }

    /// Public key.
    #[must_use]
    pub fn public_key(&self) -> Ed448PublicKey {
        self.public
    }

    /// Raw seed.
    #[must_use]
    pub fn seed(&self) -> SecretArray<57> {
        self.seed.duplicate()
    }

    /// Signs `msg` (Ed448, optional context). Deterministic, identical to
    /// OpenSSL.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if the context exceeds 255 bytes.
    pub fn sign(&self, msg: &[u8], variant: Ed448Variant<'_>) -> Result<[u8; 114], Error> {
        // Stack of the secret calls wiped on exit (all paths).
        let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_MEDIUM }>;
        crate::selftest::gate(crate::selftest::Family::EdDsa)?;
        let c = consts();
        let rh = Wiped::new(hash_dom4(variant, &[self.prefix.expose_secret(), msg])?);
        let r = Wiped::new(sc_reduce(c, &rh.0));
        let rw = Wiped::new(words57(&r.0));
        let big_r = WipedCell(mul_base(&rw.0, c)).encode();
        let kh = hash_dom4(variant, &[&big_r, &self.public.0, msg])?;
        let k = sc_reduce(c, &kh);
        let f = &c.sc;
        let sm = f.add(
            &f.enter(&bytes57_to_limbs(&r.0)),
            &f.mul(
                &f.enter(&bytes57_to_limbs(&k)),
                &f.enter(&bytes57_to_limbs(self.s.expose_secret())),
            ),
        );
        let s_out = limbs_to_57(&f.leave(&sm));
        let mut sig = [0u8; 114];
        sig[..57].copy_clamped(&big_r);
        sig[57..].copy_clamped(&s_out);
        // Fault countermeasure (deterministic signature): verify before returning
        // (same equation as `Ed448PublicKey::verify`, `A` already decoded).
        let tables = self
            .sign_tables
            .get_or_init(|| SignTables::new(&self.public_point).map(Box::new))
            .as_deref();
        verify_with(
            &self.public.0,
            &self.public_point,
            tables,
            msg,
            &sig,
            variant,
        )
        .map_err(|_| Error::FaultDetected)?;
        Ok(sig)
    }
}

impl core::fmt::Debug for Ed448PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Ed448PrivateKey(..)")
    }
}

#[cfg(test)]
mod iso_tests {
    use super::*;

    /// The twisted equation (Straus, `φ`) decides like the direct equation
    /// `[4]([S]B − [k]A − R) = O`: valid signatures, `R` shifted by a 4-torsion
    /// point (accepted by both, like OpenSSL), `A` with a torsion component,
    /// arbitrary `R` (refused), extreme scalars. The split form used after
    /// signing ([`verify_split`], precomputed tables of `A`) decides the same.
    #[test]
    fn twisted_verification_matches_direct() {
        let c = consts();
        let t4 = Ge {
            x: Fe::ONE,
            y: Fe::ZERO,
            z: Fe::ONE,
        };
        let t2 = Ge {
            x: Fe::ZERO,
            y: Fe::ONE.neg(),
            z: Fe::ONE,
        };
        let mut st = 0x5eed_0fed_4480_u64;
        let mut bytes = move |top: u8| -> [u8; 57] {
            core::array::from_fn(|i| {
                st ^= st << 13;
                st ^= st >> 7;
                st ^= st << 17;
                if i == 56 {
                    0
                } else if i == 55 {
                    (st as u8) & top
                } else {
                    st as u8
                }
            })
        };
        let mut seen = [0usize; 2];
        for t in 0..40 {
            let (s, k, ka) = (bytes(0x3f), bytes(0x3f), bytes(0xff));
            let mut a = mul_base(&words57(&ka), c);
            if t % 3 == 1 {
                a = a.add(&t4, c);
            }
            let a = a.encode_affine().1;
            let good = mul_base(&words57(&s), c).add(&a.neg().mul_vartime(&words57(&k), c), c);
            let r = match t % 4 {
                0 => good,
                1 => good.add(&t4, c),
                2 => good.add(&t2, c),
                _ => good.add(&c.base, c),
            }
            .encode_affine()
            .1;
            let want = verify_untwisted(c, &a, &r, &s, &k);
            assert_eq!(
                verify_twisted(c, &a, &r, &words57(&s), &words57(&k)),
                Some(want),
                "t = {t}"
            );
            let tables = SignTables::new(&a).unwrap();
            assert_eq!(
                verify_split(c, &tables, &r, &words57(&s), &words57(&k)),
                Some(want),
                "split, t = {t}"
            );
            seen[usize::from(want)] += 1;
        }
        // Zero scalars and S = L − 1.
        let a = c.base.double().encode_affine().1;
        let zero = [0u8; 57];
        let mut lm1 = limbs_to_57(&L);
        lm1[0] -= 1;
        for (s, k) in [(zero, zero), (lm1, zero), (zero, lm1), (lm1, lm1)] {
            let r = mul_base(&words57(&s), c)
                .add(&a.neg().mul_vartime(&words57(&k), c), c)
                .add(&t4, c)
                .encode_affine()
                .1;
            let want = verify_untwisted(c, &a, &r, &s, &k);
            assert!(want);
            assert_eq!(
                verify_twisted(c, &a, &r, &words57(&s), &words57(&k)),
                Some(want)
            );
            assert_eq!(
                verify_split(
                    c,
                    &SignTables::new(&a).unwrap(),
                    &r,
                    &words57(&s),
                    &words57(&k)
                ),
                Some(want)
            );
        }
        assert!(seen[0] > 0 && seen[1] > 0);
    }

    /// Projective equality `(X₁ : Y₁ : Z₁) = (X₂ : Y₂ : Z₂)`.
    fn same(a: &Ge, b: &Ge) -> bool {
        a.x.mul(&b.z).eq(&b.x.mul(&a.z)) != 0 && a.y.mul(&b.z).eq(&b.y.mul(&a.z)) != 0
    }

    /// φ(B) lies on the twisted curve `−x² + y² = 1 + d'x²y²` and
    /// `φ̂(φ(B)) = [ISO]·B`.
    #[test]
    fn isogeny_round_trip() {
        let c = consts();
        let b = Affine {
            x: c.base.x,
            y: c.base.y,
        };
        let (nx, dx, ny, dy) = phi_proj(&b);
        let x = nx.mul(&dx.invert());
        let y = ny.mul(&dy.invert());
        let (xx, yy) = (x.sqr(), y.sqr());
        let lhs = yy.sub(&xx);
        let rhs = Fe::ONE.sub(&xx.mul(&yy).mul_small(39_082));
        assert!(lhs.eq(&rhs) != 0, "φ(B) off the twisted curve");
        let t = TGe {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(&y),
        };
        let mut want = c.base;
        for _ in 0..ISO.trailing_zeros() {
            want = want.double();
        }
        assert!(same(&t.to_edwards(), &want));
    }

    /// `k·B` via the twist ≡ `k·B` via the edwards448 table.
    #[test]
    fn twisted_mul_base_matches() {
        let c = consts();
        let mut st = 0x1234_5678_9abc_def1u64;
        for i in 0..64 {
            let mut k = [0u64; 7];
            for w in &mut k {
                st ^= st << 13;
                st ^= st >> 7;
                st ^= st << 17;
                *w = st;
            }
            if i == 0 {
                k = [0; 7];
            } else if i == 1 {
                k = [0, 0, 0, 0, 0, 0, 1 << 63];
            }
            assert!(
                same(&mul_base(&k, c), &mul_base_untwisted(&k, c)),
                "k n° {i}"
            );
        }
    }
}

/// Group order (scalar field), for the `ec::field` proofs.
#[cfg(test)]
pub(crate) const fn scalar_order() -> [u64; 7] {
    L
}

/// Edwards448 parameters (RFC 8032 §5.2, `a = 1`, `d = −39081`): base point
/// on the curve and of prime order `ℓ`, cofactor 4 (Hasse), independent
/// check (Python).
#[cfg(test)]
mod parameter_proofs {
    use super::*;
    use crate::testkit::{CURVE_SCRIPT, le_hex, python, words_hex};

    #[test]
    fn proof_edwards448_parameters() {
        let c = consts();
        let p = "0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        let d = le_hex(&c.d.to_bytes());
        assert_eq!(c.d.add(&Fe::ONE.mul_small(39_081)).is_zero(), u64::MAX);
        let line = format!(
            "e1 {p} {d} {} {} {} 0x4\n",
            le_hex(&BX),
            le_hex(&BY),
            words_hex(&L)
        );
        assert_eq!(python(CURVE_SCRIPT, &line), ["ok"]);
    }
}

#[cfg(test)]
mod tests {
    /// After an X448 exchange, the stack holds no word of the private key nor
    /// of the shared secret.
    #[test]
    fn exchange_leaves_no_secret_on_the_stack() {
        let sk: [u8; 56] = core::array::from_fn(|i| (i as u8).wrapping_mul(0x4d) ^ 0x91);
        let x = super::X448PrivateKey::from_bytes(&sk);
        let peer = super::X448PrivateKey::from_bytes(&[0x42; 56]).public_key();
        let left = crate::sys::stack_probe::residue(|| {
            assert!(x.diffie_hellman(&peer).is_ok());
        });
        let ss = x.diffie_hellman(&peer).unwrap();
        let found = |b: &[u8]| {
            let w = b.as_chunks::<8>().0;
            w.iter()
                .filter(|w| left.contains(&u64::from_le_bytes(**w)))
                .count()
        };
        assert_eq!([found(&sk), found(ss.expose_secret())], [0; 2]);
    }
}
