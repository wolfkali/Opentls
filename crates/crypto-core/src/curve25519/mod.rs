//! X25519 (RFC 7748) and pure Ed25519 (RFC 8032), like OpenSSL's
//! `EVP_PKEY_X25519` / `EVP_PKEY_ED25519`. Ed25519ctx and Ed25519ph are
//! retired (`docs/specs/decisions.md` §1.12).
//!
//! Implementation choices (§1.7):
//! - field `2²⁵⁵ − 19` in 5 × 51 bits (donna-64: libsodium, BoringSSL,
//!   HACL*); inversions via ref10's addition chains;
//! - X25519: Montgomery ladder with conditional swap (RFC 7748 §5), 255
//!   fixed iterations, deferred carries and fused product by 121666; zero
//!   shared secret refused like OpenSSL (small-order point);
//! - X25519 public key (`k·9`) via Ed25519's **fixed table**, then
//!   `u = (Z + Y)/(Z − Y)` (birational equivalence, RFC 7748 §4.1): 3 to 4
//!   times fewer products than the ladder, like OpenSSL/BoringSSL;
//! - field: dedicated square (15 products instead of 25);
//! - on x86_64 with BMI2 and ADX: X25519 ladder **and** Edwards formulas in
//!   4 × 64 bits (`arch::x86_64::fe25519_adx`, monomorphized `Arith` trait,
//!   chosen once per public call), fixed table converted once and read with
//!   AVX2; decoding (square root) in 5 × 51 bits;
//! - on aarch64: the same 4 × 64-bit ladder and formulas over A64 assembly
//!   (`arch::aarch64::fe25519_a64`), without detection;
//! - with AVX-512 IFMA: `k·B` and Straus via **4-lane Edwards formulas**
//!   (`arch::x86_64::ed25519_ifma`, Hisil et al. §3.1/§3.3, curve25519-dalek
//!   approach): `(X, Y, Z, T)` in the 4 lanes, 2 vector products per
//!   addition or doubling; same tables, same recoding, same blinded
//!   identity, identical encodings (signing +26 %, verification +20 %,
//!   `docs/performance-x86_64.md`, batch 14);
//! - Ed25519: extended coordinates (Hisil–Wong–Carter–Dawson 2008), unified
//!   and complete addition for `a = −1`; constants (`d`, `√−1`, base point)
//!   **computed** at initialization, not hard-coded;
//! - secret `k·B`: **fixed Booth table** (52 rows of 16 points in Niels
//!   coordinates `(y+x, y−x, 2dxy)`, like ref10/BoringSSL, but with 5-bit
//!   windows and no doubling), one 7-product mixed addition per window,
//!   rows read in full, negation by mask, masks opaque to the optimizer
//!   (`black_box`), accumulator blinded by projective randomization;
//! - verification: `[S]B` via the table, `[k]A` via width-5 NAF in
//!   **variable time** (public data only);
//! - **fault countermeasure**: each signature is verified before being
//!   returned ([`Error::FaultDetected`] otherwise) — deterministic
//!   signature: a fault would leak the key (Ambrose et al. 2017, Poddebniak
//!   et al. 2018). Accepted cost (§1.1);
//! - **strict** verification identical to OpenSSL: `S < L`, then
//!   `ENC([h](−A) + [S]B) == R` byte for byte; same context rules.
//!   Rejected: "cofactored" verification (`[8]...`), not used by OpenSSL;
//! - batch verification (`batch`, decisions.md §1.38): one-by-one
//!   verification sharing key decoding and the final inversions (default),
//!   or a random linear combination made exact by per-item checks (`S < L`,
//!   canonical `R`, torsion-free `A` and `R`), slower here because of the
//!   per-item torsion check `[L]R` (re-examined 2026-12-26: a plain batch
//!   equation is not equivalent to strict cofactorless verification).
//!
//! Validation: `tests/curve25519.rs` (`rfc7748_vectors`, `rfc8032_vectors`,
//! `verification_rules`, `ed25519_signatures_are_identical_to_openssl`,
//! `x25519_matches_openssl`), unit tests `base_table_matches_ladder`,
//! `ladder64_matches_portable`, `edwards64_matches_portable`; constant
//! time: `examples/ct_audit` (section `edwards`).

mod field;

use crate::util::SliceExt;
use std::sync::OnceLock;

use field::Fe;

use crate::Error;
use crate::digest::Sha512;
use crate::ec::field::Field;
use crate::ec::recode::{TBL, booth_digit, booth_windows, eq_small, wnaf};
use crate::secret::{SecretArray, Wiped, WipedCell};

/// Applies `$f` with the selected arithmetic (MULX/ADX if available,
/// otherwise portable): `$f(arith, tables)`.
macro_rules! with_arith {
    ($c:expr, |$a:ident, $t:ident| $body:expr) => {{
        let c: &Consts = $c;
        #[cfg(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        ))]
        let done = c.adx.as_ref().map(|(a, t)| {
            let ($a, $t) = (*a, t);
            $body
        });
        #[cfg(not(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        )))]
        let done = None;
        match done {
            Some(v) => v,
            None => {
                let ($a, $t) = (Port, &c.port);
                $body
            }
        }
    }};
}

mod batch;
pub use batch::{Ed25519BatchItem, ed25519_verify_batch, ed25519_verify_batch_with};

// ---------------------------------------------------------------------------
// X25519
// ---------------------------------------------------------------------------

/// Clamps the X25519 scalar (RFC 7748 §5).
fn clamp(k: &[u8; 32]) -> [u8; 32] {
    let mut e = *k;
    e[0] &= 248;
    e[31] &= 127;
    e[31] |= 64;
    e
}

/// `scalar · u` via the Montgomery ladder.
///
/// Deferred carries (donna-64, libsodium `fe51`): sums and differences
/// that feed a product directly do not propagate their carries
/// ([`Fe::add_lazy`], [`Fe::sub_lazy`]); the product by `121665` is fused
/// with the addition that follows it ([`Fe::add_mul_small`]). Limb bounds:
/// see those functions.
fn x25519_ladder(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    let k = Wiped::new(clamp(scalar));
    // 4-lane AVX-512 IFMA ladder, then `x₂/z₂` with the selected arithmetic;
    // otherwise 4 × 64-bit ladder (MULX/ADX), otherwise portable.
    if let Some(r) = x25519_ladder_ifma(&k.0, u) {
        return r;
    }
    if let Some(r) = crate::arch::x25519_ladder_hw(&k.0, u) {
        return r;
    }
    x25519_ladder_portable(&k.0, u)
}

/// IFMA ladder (clamped scalar) and final division; `None` without IFMA.
fn x25519_ladder_ifma(k: &[u8; 32], u: &[u8; 32]) -> Option<[u8; 32]> {
    let (x2, z2) = crate::arch::x25519_ladder_ifma(k, u)?;
    let (x2, z2) = (Wiped::new(x2), Wiped::new(z2));
    Some(with_arith!(consts(), |a, _t| {
        let x = WipedCell(a.lift(&Fe::from_bytes(&x2.0)));
        let z = WipedCell(a.lift(&Fe::from_bytes(&z2.0)));
        a.to_bytes(&a.mul(&x.0, &a.invert(&z.0)))
    }))
}

/// Portable ladder (5 × 51 bits) for an already clamped scalar; reference
/// for equality tests against the MULX/ADX ladder.
fn x25519_ladder_portable(k: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    let k = Wiped::new(*k);
    let x1 = Fe::from_bytes(u);
    let (mut x2, mut z2, mut x3, mut z3) = (Fe::ONE, Fe::ZERO, x1, Fe::ONE);
    let mut swap = 0u64;
    for t in (0..255).rev() {
        let bit = u64::from((k.0.get(t / 8).copied().unwrap_or(0) >> (t % 8)) & 1);
        swap ^= bit;
        let m = core::hint::black_box(0u64.wrapping_sub(swap));
        Fe::cswap(&mut x2, &mut x3, m);
        Fe::cswap(&mut z2, &mut z3, m);
        swap = bit;
        // x2, z2, x3, z3: product outputs (words ≤ 2⁵¹ + 2¹⁵).
        let a = x2.add_lazy(&z2);
        let aa = a.sqr();
        let b = x2.sub_lazy(&z2);
        let bb = b.sqr();
        let e = aa.sub_lazy(&bb);
        let c = x3.add_lazy(&z3);
        let d = x3.sub_lazy(&z3);
        let da = d.mul(&a);
        let cb = c.mul(&b);
        x3 = da.add_lazy(&cb).sqr();
        z3 = x1.mul(&da.sub_lazy(&cb).sqr());
        x2 = aa.mul(&bb);
        // aa + 121665·e = bb + 121666·e (aa = bb + e).
        z2 = e.mul(&bb.add_mul_small(&e, 121_666));
    }
    let m = core::hint::black_box(0u64.wrapping_sub(swap));
    Fe::cswap(&mut x2, &mut x3, m);
    Fe::cswap(&mut z2, &mut z3, m);
    x2.mul(&z2.invert()).to_bytes()
}

/// Public key `scalar · 9` via the **fixed table** of the Ed25519 base
/// point: Curve25519 and edwards25519 are birationally equivalent
/// (RFC 7748 §4.1), `u = (1 + y)/(1 − y) = (Z + Y)/(Z − Y)`, and the base
/// point `u = 9` maps to Ed25519's base point `B`. Same result as the
/// ladder (the clamped scalar is < 2²⁵⁵, a multiple of 8 and nonzero modulo
/// `L`: `Z ≠ Y`), but 3 to 4 times fewer products; the approach of OpenSSL
/// (`ossl_x25519_public_from_private`) and BoringSSL. Constant time and
/// projective randomization inherited from [`mul_base`].
fn x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    let k = Wiped::new(clamp(scalar));
    let w = Wiped::new(words32(&k.0));
    let c = consts();
    if let Some(p) = mul_base_ifma(c, &w.0) {
        let p = WipedCell(p);
        return with_arith!(c, |a, _t| montgomery_u(a, &WipedCell(lift_ge(&p.0, a)).0));
    }
    with_arith!(c, |a, t| montgomery_u(
        a,
        &WipedCell(mul_base(a, t, &w.0)).0
    ))
}

/// `u = (Z + Y)/(Z − Y)` of an Edwards point (RFC 7748 §4.1).
fn montgomery_u<A: Arith>(a: A, p: &Ge<A::E>) -> [u8; 32] {
    let num = a.add(&p.z, &p.y);
    let den = a.sub(&p.z, &p.y);
    a.to_bytes(&a.mul(&num, &a.invert(&den)))
}

/// X25519 private key.
pub struct X25519PrivateKey {
    /// Raw scalar (clamped on use, RFC 7748 §5).
    k: SecretArray<32>,
    /// Public key `k·9`.
    public: [u8; 32],
}

impl X25519PrivateKey {
    /// Generates a key (32 random bytes).
    ///
    /// # Errors
    ///
    /// Random generator errors.
    pub fn generate() -> Result<Self, Error> {
        crate::selftest::gate(crate::selftest::Family::Xdh)?;
        let mut k = SecretArray::<32>::zeroed();
        crate::rand::priv_bytes(k.expose_secret_mut())?;
        let key = Self::from_bytes(k.expose_secret());
        if crate::selftest::full_pct() {
            // PCT (key agreement): independent recomputation of the public key.
            let again = Self::from_bytes(key.to_bytes().expose_secret());
            crate::selftest::pct(again.public_key() == key.public_key())?;
        }
        Ok(key)
    }

    /// Imports a key (32 raw bytes, `RAW PRIVATE KEY`).
    #[must_use]
    pub fn from_bytes(k: &[u8; 32]) -> Self {
        // Stack of the secret calls wiped on exit (all paths).
        let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_SMALL }>;
        Self {
            public: x25519_base(k),
            k: SecretArray::new(*k),
        }
    }

    /// Public key (32 bytes).
    #[must_use]
    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }

    /// Raw private key (32 bytes).
    #[must_use]
    pub fn to_bytes(&self) -> SecretArray<32> {
        self.k.duplicate()
    }

    /// X25519 shared secret.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] if the result is zero (small-order peer key),
    /// like `ossl_x25519`.
    pub fn diffie_hellman(&self, peer: &[u8; 32]) -> Result<SecretArray<32>, Error> {
        // Stack wiped on exit (all paths), the frame of the closure included.
        // The result goes through a capture (see `scrubbed`).
        let mut out = SecretArray::zeroed();
        crate::secret::scrubbed::<{ crate::secret::SCRUB_SMALL }, _>(|| {
            crate::selftest::gate(crate::selftest::Family::Xdh)?;
            *out.expose_secret_mut() = x25519_ladder(self.k.expose_secret(), peer);
            if crate::ct::eq(out.expose_secret(), &[0u8; 32]) {
                return Err(Error::InvalidInput);
            }
            Ok(())
        })?;
        Ok(out)
    }
}

impl core::fmt::Debug for X25519PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("X25519PrivateKey(..)")
    }
}

// ---------------------------------------------------------------------------
// Edwards group
// ---------------------------------------------------------------------------

/// Field arithmetic used by the Edwards formulas: portable (5 × 51 bits,
/// [`Port`]) or MULX/ADX (4 × 64 bits, `Adx64`, x86_64). Point functions
/// are monomorphized: no per-operation dispatch, the choice is made once
/// per public call.
trait Arith: Copy {
    /// Field element.
    type E: Copy + Default;
    /// `a + b`.
    fn add(self, a: &Self::E, b: &Self::E) -> Self::E;
    /// `a − b`.
    fn sub(self, a: &Self::E, b: &Self::E) -> Self::E;
    /// `−a`.
    fn neg(self, a: &Self::E) -> Self::E;
    /// `a·b`.
    fn mul(self, a: &Self::E, b: &Self::E) -> Self::E;
    /// `a²`.
    fn sqr(self, a: &Self::E) -> Self::E;
    /// `a⁻¹` (`0 ↦ 0`).
    fn invert(self, a: &Self::E) -> Self::E;
    /// Conversion from the portable representation.
    fn lift(self, x: &Fe) -> Self::E;
    /// Canonical encoding (32 little-endian bytes).
    fn to_bytes(self, a: &Self::E) -> [u8; 32];
    /// `mask ? b : a` (mask 0 or 2⁶⁴ − 1).
    fn select(self, a: &Self::E, b: &Self::E, mask: u64) -> Self::E;
    /// Conditional swap.
    fn cswap(self, a: &mut Self::E, b: &mut Self::E, mask: u64);
    /// Entry `mag` (1 to 16) of a fixed-table row, all entries read; identity
    /// `(1, 1, 0)` if `mag = 0`.
    fn lookup(self, row: &[Niels<Self::E>; TBL], mag: u64) -> Niels<Self::E> {
        let one = self.lift(&Fe::ONE);
        let mut e = Niels {
            ypx: one,
            ymx: one,
            xy2d: self.lift(&Fe::ZERO),
        };
        for (j, t) in (1u64..).zip(row.iter()) {
            let m = eq_small(j, mag);
            e.ypx = self.select(&e.ypx, &t.ypx, m);
            e.ymx = self.select(&e.ymx, &t.ymx, m);
            e.xy2d = self.select(&e.xy2d, &t.xy2d, m);
        }
        e
    }
}

/// Portable field (5 × 51 bits).
#[derive(Clone, Copy)]
struct Port;

impl Arith for Port {
    type E = Fe;
    #[inline(always)]
    fn add(self, a: &Fe, b: &Fe) -> Fe {
        a.add(b)
    }
    #[inline(always)]
    fn sub(self, a: &Fe, b: &Fe) -> Fe {
        a.sub(b)
    }
    #[inline(always)]
    fn neg(self, a: &Fe) -> Fe {
        a.neg()
    }
    #[inline(always)]
    fn mul(self, a: &Fe, b: &Fe) -> Fe {
        a.mul(b)
    }
    #[inline(always)]
    fn sqr(self, a: &Fe) -> Fe {
        a.sqr()
    }
    fn invert(self, a: &Fe) -> Fe {
        a.invert()
    }
    #[inline(always)]
    fn lift(self, x: &Fe) -> Fe {
        *x
    }
    fn to_bytes(self, a: &Fe) -> [u8; 32] {
        a.to_bytes()
    }
    #[inline(always)]
    fn select(self, a: &Fe, b: &Fe, mask: u64) -> Fe {
        Fe::select(a, b, mask)
    }
    #[inline(always)]
    fn cswap(self, a: &mut Fe, b: &mut Fe, mask: u64) {
        Fe::cswap(a, b, mask);
    }
}

/// 4 × 64-bit field: MULX/ADX (token created after detection), or A64
/// assembly on aarch64.
#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_endian = "little")
))]
#[derive(Clone, Copy)]
struct Adx64(crate::arch::Fe25519Adx);

#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_endian = "little")
))]
impl Arith for Adx64 {
    type E = [u64; 4];
    #[inline(always)]
    fn add(self, a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        crate::arch::fe25519_add(a, b)
    }
    #[inline(always)]
    fn sub(self, a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        crate::arch::fe25519_sub(a, b)
    }
    #[inline(always)]
    fn neg(self, a: &[u64; 4]) -> [u64; 4] {
        crate::arch::fe25519_sub(&[0; 4], a)
    }
    #[inline(always)]
    fn mul(self, a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        self.0.mul(a, b)
    }
    #[inline(always)]
    fn sqr(self, a: &[u64; 4]) -> [u64; 4] {
        self.0.sqr(a)
    }
    fn invert(self, a: &[u64; 4]) -> [u64; 4] {
        self.0.invert(a)
    }
    fn lift(self, x: &Fe) -> [u64; 4] {
        words32(&x.to_bytes())
    }
    fn to_bytes(self, a: &[u64; 4]) -> [u8; 32] {
        crate::arch::fe25519_to_bytes(a)
    }
    #[inline(always)]
    fn select(self, a: &[u64; 4], b: &[u64; 4], mask: u64) -> [u64; 4] {
        let mut r = *a;
        for (x, y) in r.iter_mut().zip(b) {
            *x ^= (*x ^ y) & mask;
        }
        r
    }
    #[inline(always)]
    fn cswap(self, a: &mut [u64; 4], b: &mut [u64; 4], mask: u64) {
        for (x, y) in a.iter_mut().zip(b.iter_mut()) {
            let t = (*x ^ *y) & mask;
            *x ^= t;
            *y ^= t;
        }
    }
    /// AVX2 lookup (`VPCMPEQQ`, `AND`/`OR`) if available, otherwise scalar
    /// masks.
    fn lookup(self, row: &[Niels<[u64; 4]>; TBL], mag: u64) -> Niels<[u64; 4]> {
        let ents: [[&[u64; 4]; 3]; TBL] = core::array::from_fn(|j| {
            row.get(j)
                .map_or([&[0u64; 4]; 3], |t| [&t.ypx, &t.ymx, &t.xy2d])
        });
        let neutral = Niels {
            ypx: [1, 0, 0, 0],
            ymx: [1, 0, 0, 0],
            xy2d: [0; 4],
        };
        let Some([ypx, ymx, xy2d]) = crate::arch::ct_lookup4(mag, &ents) else {
            let mut e = neutral;
            for (j, t) in (1u64..).zip(row.iter()) {
                let m = eq_small(j, mag);
                e.ypx = self.select(&e.ypx, &t.ypx, m);
                e.ymx = self.select(&e.ymx, &t.ymx, m);
                e.xy2d = self.select(&e.xy2d, &t.xy2d, m);
            }
            return e;
        };
        // mag = 0: no entry selected (zeros), hence the identity.
        let z = eq_small(mag, 0);
        Niels {
            ypx: self.select(&ypx, &neutral.ypx, z),
            ymx: self.select(&ymx, &neutral.ymx, z),
            xy2d,
        }
    }
}

/// Point in extended coordinates `(X : Y : Z : T)`, `x = X/Z`, `y = Y/Z`,
/// `xy = T/Z`.
#[derive(Clone, Copy, Default)]
struct Ge<E> {
    /// `X`.
    x: E,
    /// `Y`.
    y: E,
    /// `Z` (non-zero).
    z: E,
    /// `T = XY/Z`.
    t: E,
}

/// Affine point in Niels coordinates `(y + x, y − x, 2d·x·y)`.
#[derive(Clone, Copy, Default)]
struct Niels<E> {
    /// `y + x`.
    ypx: E,
    /// `y − x`.
    ymx: E,
    /// `2d·x·y`.
    xy2d: E,
}

/// Fixed-table rows (scalars `< 2²⁵⁵`).
const ROWS: usize = booth_windows(255);

/// Data that depend on the field representation.
struct Tables<E> {
    /// Fixed table of `B`: row `i` = `j·32ⁱ·B`, `j = 1..16`.
    btab: Vec<[Niels<E>; TBL]>,
    /// Verification (variable time): `(2j + 1)·B`, `j < 64` (width-8 NAF of
    /// `S`).
    vtab: Vec<Niels<E>>,
    /// `2d`.
    d2: E,
}

/// Curve constants computed once (see `consts`).
struct Consts {
    /// Table and `2d` in portable representation.
    port: Tables<Fe>,
    /// Token, table and `2d` in 4 × 64 bits (x86_64 with BMI2 and ADX, or
    /// aarch64).
    #[cfg(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_endian = "little")
    ))]
    adx: Option<(Adx64, Tables<[u64; 4]>)>,
    /// Tables for the 4-lane Edwards formulas (if AVX-512 IFMA).
    #[cfg(target_arch = "x86_64")]
    ifma: Option<IfmaTables>,
    /// `d = −121665/121666`.
    d: Fe,
    /// `√−1 = 2^((p−1)/4)`.
    sqrt_m1: Fe,
    /// Base point `B` (RFC 8032 §5.1).
    base: Ge<Fe>,
    /// Order `L` of the prime subgroup (scalar field).
    sc: Field<4>,
}

/// `L = 2²⁵² + 27742317777372353535851937790883648493`.
const L: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0,
    0x1000_0000_0000_0000,
];

/// Shared context, initialized once (`OnceLock`, read-only).
fn consts() -> &'static Consts {
    static C: OnceLock<Consts> = OnceLock::new();
    C.get_or_init(|| {
        // d = −121665/121666; √−1 = 2^((p−1)/4); B: y = 4/5, x even.
        let d = Fe::ONE
            .mul_small(121_665)
            .neg()
            .mul(&Fe::ONE.mul_small(121_666).invert());
        let two = Fe::ONE.mul_small(2);
        // 2^((p−1)/4) = 2^(2²⁵³ − 5) = (2^(2²⁵² − 3))² · 2 … direct computation:
        let sqrt_m1 = pow_p_minus_1_over_4(&two);
        let y = Fe::ONE.mul_small(4).mul(&Fe::ONE.mul_small(5).invert());
        let mut c = Consts {
            port: Tables {
                btab: Vec::new(),
                vtab: Vec::new(),
                d2: d.add(&d),
            },
            #[cfg(any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", target_endian = "little")
            ))]
            adx: None,
            #[cfg(target_arch = "x86_64")]
            ifma: None,
            d,
            sqrt_m1,
            base: Ge::identity(Port),
            sc: Field::new(L),
        };
        let x = recover_x(&c, &y, 0).unwrap_or(Fe::ZERO);
        c.base = Ge {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(&y),
        };
        c.port.btab = base_table(&c);
        c.port.vtab = odd_multiples_table(&c);
        #[cfg(target_arch = "x86_64")]
        {
            c.ifma = crate::arch::ed25519_ifma_available().then(|| IfmaTables::new(&c.port));
        }
        #[cfg(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        ))]
        {
            c.adx = crate::arch::fe25519_adx().map(|t| {
                let a = Adx64(t);
                let lift = |n: &Niels<Fe>| Niels {
                    ypx: a.lift(&n.ypx),
                    ymx: a.lift(&n.ymx),
                    xy2d: a.lift(&n.xy2d),
                };
                let btab = c
                    .port
                    .btab
                    .iter()
                    .map(|row| row.each_ref().map(lift))
                    .collect();
                let vtab = c.port.vtab.iter().map(lift).collect();
                (
                    a,
                    Tables {
                        btab,
                        vtab,
                        d2: a.lift(&c.port.d2),
                    },
                )
            });
        }
        c
    })
}

/// Tables for the 4-lane Edwards formulas (`arch::x86_64::ed25519_ifma`):
/// Niels points stored as cached points `[y − x, y + x, 2, 2dxy]`.
#[cfg(target_arch = "x86_64")]
struct IfmaTables {
    /// Fixed table of `B` (same rows as [`Tables::btab`]).
    btab: Vec<[crate::arch::Ed25519Lanes; TBL]>,
    /// Odd multiples `(2j + 1)·B` (same entries as [`Tables::vtab`]).
    vtab: Vec<crate::arch::Ed25519Lanes>,
    /// Constants `[1, 1, 2, 2d]` of the cached form.
    k2: crate::arch::Ed25519Lanes,
}

#[cfg(target_arch = "x86_64")]
impl IfmaTables {
    /// Conversion of the portable tables.
    fn new(port: &Tables<Fe>) -> Self {
        let two = Fe::ONE.mul_small(2).to_bytes();
        let lanes = |n: &Niels<Fe>| {
            crate::arch::ed25519_lanes_of(&[
                n.ymx.to_bytes(),
                n.ypx.to_bytes(),
                two,
                n.xy2d.to_bytes(),
            ])
        };
        Self {
            btab: port
                .btab
                .iter()
                .map(|row| row.each_ref().map(lanes))
                .collect(),
            vtab: port.vtab.iter().map(lanes).collect(),
            k2: crate::arch::ed25519_lanes_of(&[
                Fe::ONE.to_bytes(),
                Fe::ONE.to_bytes(),
                two,
                port.d2.to_bytes(),
            ]),
        }
    }
}

/// Point `[X, Y, Z, T]` returned by the 4-lane kernel, in portable
/// representation.
#[cfg(target_arch = "x86_64")]
fn ge_of_lanes(v: &crate::arch::Ed25519Lanes) -> Ge<Fe> {
    let fe = |j: usize| Fe::from_bytes(&Wiped::new(crate::arch::ed25519_lane_bytes(v, j)).0);
    Ge {
        x: fe(0),
        y: fe(1),
        z: fe(2),
        t: fe(3),
    }
}

/// Constant-time `k·B` via the 4-lane IFMA kernel (same table, same Booth
/// recoding, same blinded identity as [`mul_base`]); `None` without
/// AVX-512 IFMA.
#[cfg(target_arch = "x86_64")]
fn mul_base_ifma(c: &Consts, k: &[u64]) -> Option<Ge<Fe>> {
    let t = c.ifma.as_ref()?;
    let mut digits = Wiped::new([(0u64, 0u64); ROWS]);
    for (i, d) in digits.0.iter_mut().enumerate() {
        *d = booth_digit(k, i);
    }
    let l = blinding_factor();
    let lv = Wiped::new(crate::arch::ed25519_lanes_of(&[l.0.to_bytes(); 4]));
    let lambda = Wiped::new(lv.0.map(|x| x[0]));
    let out = Wiped::new(crate::arch::ed25519_mul_base_ifma(
        &t.btab, &digits.0, &lambda.0,
    )?);
    Some(ge_of_lanes(&out.0))
}

/// Without x86_64: no 4-lane kernel.
#[cfg(not(target_arch = "x86_64"))]
fn mul_base_ifma(_c: &Consts, _k: &[u64]) -> Option<Ge<Fe>> {
    None
}

/// `[S]B − [k]A` via the 4-lane IFMA kernel (variable time, public data;
/// same NAFs as [`Ge::straus_vartime`]); `None` without AVX-512 IFMA.
#[cfg(target_arch = "x86_64")]
fn straus_ifma(c: &Consts, a_pt: &Ge<Fe>, k: &[u64], s: &[u64]) -> Option<Ge<Fe>> {
    let t = c.ifma.as_ref()?;
    let mut ds = [0i8; 64 * 4 + 1];
    let mut dk = [0i8; 64 * 4 + 1];
    let ns = wnaf::<8>(s, &mut ds);
    let nk = wnaf::<5>(k, &mut dk);
    let p = crate::arch::ed25519_lanes_of(&[
        a_pt.x.to_bytes(),
        a_pt.y.to_bytes(),
        a_pt.z.to_bytes(),
        a_pt.t.to_bytes(),
    ]);
    let out = crate::arch::ed25519_straus_ifma(&t.vtab, &t.k2, &p, ds.get(..ns)?, dk.get(..nk)?)?;
    Some(ge_of_lanes(&out))
}

/// Without x86_64: no 4-lane kernel.
#[cfg(not(target_arch = "x86_64"))]
fn straus_ifma(_c: &Consts, _a_pt: &Ge<Fe>, _k: &[u64], _s: &[u64]) -> Option<Ge<Fe>> {
    None
}

/// Fixed table of `B` (one-off computation; a single inversion).
fn base_table(c: &Consts) -> Vec<[Niels<Fe>; TBL]> {
    let d2 = &c.port.d2;
    let mut proj = Vec::with_capacity(ROWS * TBL);
    let mut base = c.base;
    for _ in 0..ROWS {
        let mut cur = base;
        proj.push(cur);
        for _ in 1..TBL {
            cur = cur.add(&base, Port, d2);
            proj.push(cur);
        }
        base = cur.double(Port);
    }
    let mut prefix = Vec::with_capacity(proj.len());
    let mut acc = Fe::ONE;
    for p in &proj {
        prefix.push(acc);
        acc = acc.mul(&p.z);
    }
    let mut inv = acc.invert();
    let mut out = vec![Niels::default(); proj.len()];
    for ((p, pre), o) in proj.iter().zip(&prefix).zip(out.iter_mut()).rev() {
        let zi = inv.mul(pre);
        inv = inv.mul(&p.z);
        let (x, y) = (p.x.mul(&zi), p.y.mul(&zi));
        *o = Niels {
            ypx: y.add(&x),
            ymx: y.sub(&x),
            xy2d: x.mul(&y).mul(d2),
        };
    }
    out.chunks_exact(TBL)
        .map(|row| {
            let mut r = [Niels::default(); TBL];
            for (o, a) in r.iter_mut().zip(row) {
                *o = *a;
            }
            r
        })
        .collect()
}

/// `(2j + 1)·B`, `j < 64`, in Niels form (one-off computation; one batched
/// inversion).
fn odd_multiples_table(c: &Consts) -> Vec<Niels<Fe>> {
    let d2 = &c.port.d2;
    let b2 = c.base.double(Port);
    let mut proj = Vec::with_capacity(64);
    let mut cur = c.base;
    for _ in 0..64 {
        proj.push(cur);
        cur = cur.add(&b2, Port, d2);
    }
    let mut prefix = Vec::with_capacity(proj.len());
    let mut acc = Fe::ONE;
    for p in &proj {
        prefix.push(acc);
        acc = acc.mul(&p.z);
    }
    let mut inv = acc.invert();
    let mut out = vec![Niels::default(); proj.len()];
    for ((p, pre), o) in proj.iter().zip(&prefix).zip(out.iter_mut()).rev() {
        let zi = inv.mul(pre);
        inv = inv.mul(&p.z);
        let (x, y) = (p.x.mul(&zi), p.y.mul(&zi));
        *o = Niels {
            ypx: y.add(&x),
            ymx: y.sub(&x),
            xy2d: x.mul(&y).mul(d2),
        };
    }
    out
}

/// Point in "cached" form `(Y + X, Y − X, 2d·T, 2Z)`: 8-product addition
/// ([`Ge::add_cached`]) instead of 9.
#[derive(Clone, Copy, Default)]
struct Cached<E> {
    /// `Y + X`.
    ypx: E,
    /// `Y − X`.
    ymx: E,
    /// `2d·T`.
    t2d: E,
    /// `2Z`.
    z2: E,
}

impl<E: Copy> Cached<E> {
    /// Negation: swap `Y ± X`, negate `2d·T`.
    fn neg<A: Arith<E = E>>(&self, f: A) -> Self {
        Self {
            ypx: self.ymx,
            ymx: self.ypx,
            t2d: f.neg(&self.t2d),
            z2: self.z2,
        }
    }
}

impl<E: Copy> Niels<E> {
    /// Negation: swap `y ± x`, negate `2d·x·y`.
    fn neg<A: Arith<E = E>>(&self, f: A) -> Self {
        Self {
            ypx: self.ymx,
            ymx: self.ypx,
            xy2d: f.neg(&self.xy2d),
        }
    }
}

/// Blinded identity `(0 : λ : λ)`, `λ` random and nonzero: since the
/// formulas are homogeneous, all intermediate coordinates of `k·B` are
/// multiplied by a power of `λ` (projective randomization, Coron 1999,
/// against power analysis). The result is unchanged; if the generator is
/// unavailable, `λ = 1` (EdDSA's deterministic contract preserved, only the
/// countermeasure is lost).
fn blinded_identity<A: Arith>(a: A) -> Ge<A::E> {
    let lambda = blinding_factor();
    let l = a.lift(&lambda.0);
    let zero = a.lift(&Fe::ZERO);
    Ge {
        x: zero,
        y: l,
        z: l,
        t: zero,
    }
}

/// Projective randomization factor `λ` (see [`blinded_identity`]).
fn blinding_factor() -> WipedCell<Fe> {
    let mut b = Wiped::new([0u8; 32]);
    WipedCell(match crate::rand::priv_bytes(&mut b.0) {
        Ok(()) => {
            let l = Fe::from_bytes(&b.0);
            Fe::select(&l, &Fe::ONE, l.is_zero())
        }
        Err(_) => Fe::ONE,
    })
}

/// `k·B` in constant time (`k < 2²⁵⁵`, little-endian words).
fn mul_base<A: Arith>(a: A, tb: &Tables<A::E>, k: &[u64]) -> Ge<A::E> {
    let mut acc = WipedCell(blinded_identity(a));
    let mut e = WipedCell(Niels::default());
    for (i, row) in tb.btab.iter().enumerate() {
        let (mag, sign) = booth_digit(k, i);
        e.0 = a.lookup(row, mag);
        // −(x, y): swap y+x and y−x, negate 2dxy.
        let Niels { ypx, ymx, xy2d } = &mut e.0;
        a.cswap(ypx, ymx, sign);
        *xy2d = a.select(xy2d, &a.neg(xy2d), sign);
        acc.0 = acc.0.add_niels(&e.0, a);
    }
    acc.0
}

/// `ENC(k·B)` (public key, `R` of the signature), constant time.
fn mul_base_encode(k: &[u64; 4], c: &Consts) -> [u8; 32] {
    if let Some(p) = mul_base_ifma(c, k) {
        let p = WipedCell(p);
        return with_arith!(c, |a, _t| WipedCell(lift_ge(&p.0, a)).encode(a));
    }
    with_arith!(c, |a, t| WipedCell(mul_base(a, t, k)).encode(a))
}

/// `ENC(k·B)` and `k·B` in affine form (`Z = 1`, `T = xy`), constant time,
/// no decoding or branch (public key kept with the private key).
fn mul_base_affine(k: &[u64; 4], c: &Consts) -> ([u8; 32], Ge<Fe>) {
    if let Some(p) = mul_base_ifma(c, k) {
        let p = WipedCell(p);
        return with_arith!(c, |a, _t| affine_of(a, &WipedCell(lift_ge(&p.0, a)).0));
    }
    with_arith!(c, |a, t| affine_of(a, &WipedCell(mul_base(a, t, k)).0))
}

/// `ENC(P)` and `P` in affine form (`Z = 1`, `T = xy`), branch-free.
fn affine_of<A: Arith>(a: A, p: &Ge<A::E>) -> ([u8; 32], Ge<Fe>) {
    {
        let zi = a.invert(&p.z);
        let (xb, yb) = (a.to_bytes(&a.mul(&p.x, &zi)), a.to_bytes(&a.mul(&p.y, &zi)));
        let mut enc = yb;
        enc[31] |= (xb[0] & 1) << 7;
        let (x, y) = (Fe::from_bytes(&xb), Fe::from_bytes(&yb));
        (
            enc,
            Ge {
                x,
                y,
                z: Fe::ONE,
                t: x.mul(&y),
            },
        )
    }
}

/// 32 little-endian bytes → words.
fn words32(b: &[u8; 32]) -> [u64; 4] {
    sc_from_bytes(b)
}

/// `z^((p − 1)/4)` = `(z^((p − 5)/8))² · z`.
fn pow_p_minus_1_over_4(z: &Fe) -> Fe {
    z.pow22523().sqr().mul(z)
}

/// Recovers `x` from `y` and the sign bit (RFC 8032 §5.1.3), like OpenSSL's
/// `ge_frombytes_vartime` (non-canonical y accepted and reduced).
fn recover_x(c: &Consts, y: &Fe, sign: u8) -> Option<Fe> {
    let yy = y.sqr();
    let u = yy.sub(&Fe::ONE);
    let v = c.d.mul(&yy).add(&Fe::ONE);
    let w = u.mul(&v);
    let mut x = w.pow22523().mul(&u);
    let vxx = x.sqr().mul(&v);
    if vxx.sub(&u).is_zero() == 0 {
        if vxx.add(&u).is_zero() == 0 {
            return None;
        }
        x = x.mul(&c.sqrt_m1);
    }
    if x.is_negative() != sign {
        x = x.neg();
    }
    Some(x)
}

impl<E: Copy + Default> Ge<E> {
    /// Neutral element `(0 : 1 : 1 : 0)`.
    fn identity<A: Arith<E = E>>(a: A) -> Self {
        let (zero, one) = (a.lift(&Fe::ZERO), a.lift(&Fe::ONE));
        Self {
            x: zero,
            y: one,
            z: one,
            t: zero,
        }
    }

    /// Unified addition (add-2008-hwcd-3, `a = −1`), complete.
    #[inline(always)]
    fn add<A: Arith<E = E>>(&self, q: &Self, f: A, d2: &E) -> Self {
        let a = f.mul(&f.sub(&self.y, &self.x), &f.sub(&q.y, &q.x));
        let b = f.mul(&f.add(&self.y, &self.x), &f.add(&q.y, &q.x));
        let cc = f.mul(&f.mul(&self.t, d2), &q.t);
        let d = f.mul(&f.add(&self.z, &self.z), &q.z);
        let (e, ff, g, h) = (f.sub(&b, &a), f.sub(&d, &cc), f.add(&d, &cc), f.add(&b, &a));
        Self {
            x: f.mul(&e, &ff),
            y: f.mul(&g, &h),
            t: f.mul(&e, &h),
            z: f.mul(&ff, &g),
        }
    }

    /// Mixed addition with a Niels point (madd-2008-hwcd-3, 7 products),
    /// complete.
    #[inline(always)]
    fn add_niels<A: Arith<E = E>>(&self, q: &Niels<E>, f: A) -> Self {
        let a = f.mul(&f.sub(&self.y, &self.x), &q.ymx);
        let b = f.mul(&f.add(&self.y, &self.x), &q.ypx);
        let cc = f.mul(&self.t, &q.xy2d);
        let d = f.add(&self.z, &self.z);
        let (e, ff, g, h) = (f.sub(&b, &a), f.sub(&d, &cc), f.add(&d, &cc), f.add(&b, &a));
        Self {
            x: f.mul(&e, &ff),
            y: f.mul(&g, &h),
            t: f.mul(&e, &h),
            z: f.mul(&ff, &g),
        }
    }

    /// Doubling (dbl-2008-hwcd, `a = −1`).
    #[inline(always)]
    fn double<A: Arith<E = E>>(&self, f: A) -> Self {
        let a = f.sqr(&self.x);
        let b = f.sqr(&self.y);
        let zz = f.sqr(&self.z);
        let c2 = f.add(&zz, &zz);
        let h = f.add(&a, &b);
        let e = f.sub(&h, &f.sqr(&f.add(&self.x, &self.y)));
        let g = f.sub(&a, &b);
        let ff = f.add(&c2, &g);
        Self {
            x: f.mul(&e, &ff),
            y: f.mul(&g, &h),
            t: f.mul(&e, &h),
            z: f.mul(&ff, &g),
        }
    }

    /// Doubling without `T` if `with_t` is false (`T` left as `X` and **must
    /// not be used**: the next operation must be a doubling).
    #[inline(always)]
    fn double_t<A: Arith<E = E>>(&self, f: A, with_t: bool) -> Self {
        let a = f.sqr(&self.x);
        let b = f.sqr(&self.y);
        let zz = f.sqr(&self.z);
        let c2 = f.add(&zz, &zz);
        let h = f.add(&a, &b);
        let e = f.sub(&h, &f.sqr(&f.add(&self.x, &self.y)));
        let g = f.sub(&a, &b);
        let ff = f.add(&c2, &g);
        let x = f.mul(&e, &ff);
        Self {
            x,
            y: f.mul(&g, &h),
            t: if with_t { f.mul(&e, &h) } else { x },
            z: f.mul(&ff, &g),
        }
    }

    /// Cached form.
    fn to_cached<A: Arith<E = E>>(self, f: A, d2: &E) -> Cached<E> {
        Cached {
            ypx: f.add(&self.y, &self.x),
            ymx: f.sub(&self.y, &self.x),
            t2d: f.mul(&self.t, d2),
            z2: f.add(&self.z, &self.z),
        }
    }

    /// Complete addition with a cached point (8 products).
    #[inline(always)]
    fn add_cached<A: Arith<E = E>>(&self, q: &Cached<E>, f: A) -> Self {
        let a = f.mul(&f.sub(&self.y, &self.x), &q.ymx);
        let b = f.mul(&f.add(&self.y, &self.x), &q.ypx);
        let cc = f.mul(&self.t, &q.t2d);
        let d = f.mul(&self.z, &q.z2);
        let (e, ff, g, h) = (f.sub(&b, &a), f.sub(&d, &cc), f.add(&d, &cc), f.add(&b, &a));
        Self {
            x: f.mul(&e, &ff),
            y: f.mul(&g, &h),
            t: f.mul(&e, &h),
            z: f.mul(&ff, &g),
        }
    }

    /// `[S]B − [k]P` in **variable time** (public data), Straus's method:
    /// shared doublings, width-8 NAF for `S` (fixed table `vtab`) and width-5
    /// for `k` (odd multiples of `−P` in cached form).
    fn straus_vartime<A: Arith<E = E>>(&self, k: &[u64], s: &[u64], f: A, tb: &Tables<E>) -> Self {
        let d2 = &tb.d2;
        let np = self.neg(f);
        let np2 = np.double(f).to_cached(f, d2);
        let mut ptab = [Cached::default(); 8];
        let mut cur = np;
        for slot in &mut ptab {
            *slot = cur.to_cached(f, d2);
            cur = cur.add_cached(&np2, f);
        }
        let mut ds = [0i8; 64 * 4 + 1];
        let mut dk = [0i8; 64 * 4 + 1];
        let ns = wnaf::<8>(s, &mut ds);
        let nk = wnaf::<5>(k, &mut dk);
        let mut acc = Self::identity(f);
        for i in (0..ns.max(nk)).rev() {
            let (u, v) = (
                ds.get(i).copied().unwrap_or(0),
                dk.get(i).copied().unwrap_or(0),
            );
            acc = acc.double_t(f, u != 0 || v != 0 || i == 0);
            if u != 0
                && let Some(t) = tb.vtab.get(usize::from(u.unsigned_abs() / 2))
            {
                acc = acc.add_niels(&if u < 0 { t.neg(f) } else { *t }, f);
            }
            if v != 0
                && let Some(t) = ptab.get(usize::from(v.unsigned_abs() / 2))
            {
                acc = acc.add_cached(&if v < 0 { t.neg(f) } else { *t }, f);
            }
        }
        acc
    }

    /// Negation `(−X : Y : Z : −T)`.
    fn neg<A: Arith<E = E>>(&self, f: A) -> Self {
        Self {
            x: f.neg(&self.x),
            y: self.y,
            z: self.z,
            t: f.neg(&self.t),
        }
    }

    /// `k·P` in **variable time** (width-5 NAF): `k` and `P` public. Test
    /// reference for [`Self::straus_vartime`].
    #[cfg(all(
        test,
        any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        )
    ))]
    fn mul_vartime<A: Arith<E = E>>(&self, k: &[u64], f: A, d2: &E) -> Self {
        let mut odd = [*self; 8];
        let p2 = self.double(f);
        for j in 1..8 {
            let next = odd.get(j - 1).map(|prev| prev.add(&p2, f, d2));
            if let (Some(v), Some(o)) = (next, odd.get_mut(j)) {
                *o = v;
            }
        }
        let mut digits = [0i8; 64 * 4 + 1];
        let n = wnaf::<5>(k, &mut digits);
        let mut acc = Self::identity(f);
        for &d in digits.iter().take(n).rev() {
            acc = acc.double(f);
            if d != 0
                && let Some(t) = odd.get(usize::from(d.unsigned_abs() / 2))
            {
                let t = if d < 0 { t.neg(f) } else { *t };
                acc = acc.add(&t, f, d2);
            }
        }
        acc
    }

    /// RFC 8032 §5.1.2 encoding: `y` on 255 bits, sign bit of `x`.
    fn encode<A: Arith<E = E>>(&self, f: A) -> [u8; 32] {
        let zi = f.invert(&self.z);
        let x = f.to_bytes(&f.mul(&self.x, &zi));
        let mut out = f.to_bytes(&f.mul(&self.y, &zi));
        out[31] |= (x[0] & 1) << 7;
        out
    }
}

impl Ge<Fe> {
    /// RFC 8032 §5.1.3 decoding (non-canonical accepted like OpenSSL); `None`
    /// if `x` does not exist.
    fn decode(b: &[u8; 32], c: &Consts) -> Option<Self> {
        let y = Fe::from_bytes(b);
        let x = recover_x(c, &y, b[31] >> 7)?;
        Some(Self {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(&y),
        })
    }
}

/// Change of point representation.
fn lift_ge<A: Arith>(p: &Ge<Fe>, a: A) -> Ge<A::E> {
    Ge {
        x: a.lift(&p.x),
        y: a.lift(&p.y),
        z: a.lift(&p.z),
        t: a.lift(&p.t),
    }
}

/// `ENC([k](−A) + [S]B)` (verification, public data).
fn verify_point(c: &Consts, a_pt: &Ge<Fe>, k: &[u64; 4], s: &[u64; 4]) -> [u8; 32] {
    if let Some(p) = straus_ifma(c, a_pt, k, s) {
        return with_arith!(c, |f, _t| lift_ge(&p, f).encode(f));
    }
    with_arith!(c, |f, t| lift_ge(a_pt, f)
        .straus_vartime(k, s, f, t)
        .encode(f))
}

// ---------------------------------------------------------------------------
// Scalars modulo L
// ---------------------------------------------------------------------------

/// 64 little-endian bytes → scalar reduced modulo L (Montgomery form of the
/// `sc` field).
fn sc_reduce64(c: &Consts, h: &[u8; 64]) -> [u64; 4] {
    let mut w = [0u64; 8];
    for (o, chunk) in w.iter_mut().zip(h.as_chunks::<8>().0) {
        *o = u64::from_le_bytes(*chunk);
    }
    let lo = [w[0], w[1], w[2], w[3]];
    let hi = [w[4], w[5], w[6], w[7]];
    let f = &c.sc;
    // (lo + hi·2²⁵⁶)·R = enter(lo) + enter(hi)·R
    let r = f.add(&f.enter(&lo), &f.mul(&f.enter(&hi), &f.rr()));
    // Normal form.
    f.leave(&r)
}

/// Scalar → 32 little-endian bytes.
fn sc_to_bytes(s: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (chunk, w) in out.as_chunks_mut::<8>().0.iter_mut().zip(s) {
        *chunk = w.to_le_bytes();
    }
    out
}

/// 32 little-endian bytes → scalar.
fn sc_from_bytes(b: &[u8; 32]) -> [u64; 4] {
    let mut w = [0u64; 4];
    for (o, chunk) in w.iter_mut().zip(b.as_chunks::<8>().0) {
        *o = u64::from_le_bytes(*chunk);
    }
    w
}

// ---------------------------------------------------------------------------
// Ed25519
// ---------------------------------------------------------------------------

/// Ed25519 variant (OpenSSL's `instance`): only pure Ed25519 is supported
/// (Ed25519ctx and Ed25519ph retired, §1.12). The type is kept for API
/// stability and the future C layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ed25519Variant {
    /// Pure Ed25519 (no context, no `dom2`).
    Pure,
}

/// `SHA-512(parts)` (pure Ed25519: empty `dom2`, RFC 8032 §5.1).
fn hash_with_dom(variant: Ed25519Variant, parts: &[&[u8]]) -> Result<[u8; 64], Error> {
    let Ed25519Variant::Pure = variant;
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    Ok(h.finalize())
}

/// Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Ed25519PublicKey([u8; 32]);

impl Ed25519PublicKey {
    /// Raw public key (32 bytes); point validity is checked at verification,
    /// like OpenSSL.
    #[must_use]
    pub fn from_bytes(b: &[u8; 32]) -> Self {
        Self(*b)
    }

    /// Raw bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// Verifies a signature (`ossl_ed25519_verify` rules).
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] if the signature is invalid.
    pub fn verify(&self, msg: &[u8], sig: &[u8; 64], variant: Ed25519Variant) -> Result<(), Error> {
        crate::selftest::gate(crate::selftest::Family::EdDsa)?;
        let a = Ge::decode(&self.0, consts()).ok_or(Error::VerificationFailed)?;
        verify_with(&self.0, &a, msg, sig, variant)
    }
}

/// RFC 8032 §5.1.7 verification (OpenSSL rules) for the public key with
/// encoding `pk` and decoded point `a`.
fn verify_with(
    pk: &[u8; 32],
    a: &Ge<Fe>,
    msg: &[u8],
    sig: &[u8; 64],
    variant: Ed25519Variant,
) -> Result<(), Error> {
    let fail = Error::VerificationFailed;
    let c = consts();
    let (r, s) = sig.split_at_clamped(32);
    let r: [u8; 32] = r.try_into().map_err(|_| fail)?;
    let s: [u8; 32] = s.try_into().map_err(|_| fail)?;
    // S < L (variable time: S is public).
    let s_w = sc_from_bytes(&s);
    if crate::bigint::lt_mask(&s_w, &L) == 0 {
        return Err(fail);
    }
    let h = hash_with_dom(variant, &[&r, pk, msg]).map_err(|_| fail)?;
    let k = sc_reduce64(c, &h);
    // Public data: variable time allowed.
    let check = verify_point(c, a, &k, &words32(&s));
    if crate::ct::eq(&check, &r) {
        Ok(())
    } else {
        Err(fail)
    }
}

impl core::fmt::Debug for Ed25519PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Ed25519PublicKey(..)")
    }
}

/// Ed25519 private key (32-byte seed).
pub struct Ed25519PrivateKey {
    /// Seed (exportable, wiped on `Drop`).
    seed: SecretArray<32>,
    /// Clamped scalar `s` and prefix (upper half of SHA-512(seed)).
    az: SecretArray<64>,
    /// Public key `A = s·B`, computed once.
    public: Ed25519PublicKey,
    /// Decoded `A` (public data): verifying each signature (fault
    /// countermeasure) does not decode it again. A corrupted value could only
    /// cause correct signatures to be rejected.
    public_point: Ge<Fe>,
}

impl Ed25519PrivateKey {
    /// Generates a key.
    ///
    /// # Errors
    ///
    /// Random generator errors.
    pub fn generate() -> Result<Self, Error> {
        crate::selftest::gate(crate::selftest::Family::EdDsa)?;
        let mut seed = SecretArray::<32>::zeroed();
        crate::rand::priv_bytes(seed.expose_secret_mut())?;
        let key = Self::from_seed(seed.expose_secret());
        // PCT (IG 10.3.A): sign, then verify.
        let sig = key.sign(crate::selftest::PCT_MSG, Ed25519Variant::Pure)?;
        crate::selftest::pct(
            key.public_key()
                .verify(crate::selftest::PCT_MSG, &sig, Ed25519Variant::Pure)
                .is_ok(),
        )?;
        Ok(key)
    }

    /// Imports a seed (32 raw bytes).
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        // Stack of the secret calls wiped on exit (all paths).
        let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_MEDIUM }>;
        let c = consts();
        let mut az = SecretArray::new(Sha512::digest(seed));
        let a = az.expose_secret_mut();
        a[0] &= 248;
        a[31] &= 63;
        a[31] |= 64;
        let mut s = Wiped::new([0u8; 32]);
        s.0.copy_clamped(&az.expose_secret()[..32]);
        let sw = Wiped::new(words32(&s.0));
        let (enc, public_point) = mul_base_affine(&sw.0, c);
        Self {
            seed: SecretArray::new(*seed),
            az,
            public: Ed25519PublicKey(enc),
            public_point,
        }
    }

    /// Public key.
    #[must_use]
    pub fn public_key(&self) -> Ed25519PublicKey {
        self.public
    }

    /// Raw seed.
    #[must_use]
    pub fn seed(&self) -> SecretArray<32> {
        self.seed.duplicate()
    }

    /// Signs `msg` (pure Ed25519). Deterministic signature, identical to
    /// OpenSSL.
    ///
    /// # Errors
    ///
    /// [`Error::FaultDetected`] if verifying the produced signature fails
    /// (fault countermeasure).
    pub fn sign(&self, msg: &[u8], variant: Ed25519Variant) -> Result<[u8; 64], Error> {
        // Stack of the secret calls wiped on exit (all paths).
        let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_MEDIUM }>;
        crate::selftest::gate(crate::selftest::Family::EdDsa)?;
        let c = consts();
        let az = self.az.expose_secret();
        let (s_bytes, prefix) = az.split_at_clamped(32);
        let rh = Wiped::new(hash_with_dom(variant, &[prefix, msg])?);
        let r = Wiped::new(sc_reduce64(c, &rh.0));
        let big_r = mul_base_encode(&r.0, c);
        let kh = hash_with_dom(variant, &[&big_r, &self.public.0, msg])?;
        let k = sc_reduce64(c, &kh);
        // S = r + k·s mod L.
        let f = &c.sc;
        let mut sb = Wiped::new([0u8; 32]);
        sb.0.copy_clamped(s_bytes);
        let s = Wiped::new(sc_from_bytes(&sb.0));
        let sm = f.add(&f.enter(&r.0), &f.mul(&f.enter(&k), &f.enter(&s.0)));
        let s_out = sc_to_bytes(&f.leave(&sm));
        let mut sig = [0u8; 64];
        sig[..32].copy_clamped(&big_r);
        sig[32..].copy_clamped(&s_out);
        // Fault countermeasure (deterministic signature): verify before returning
        // (same equation as `Ed25519PublicKey::verify`, `A` already decoded).
        verify_with(&self.public.0, &self.public_point, msg, &sig, variant)
            .map_err(|_| Error::FaultDetected)?;
        Ok(sig)
    }
}

impl core::fmt::Debug for Ed25519PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Ed25519PrivateKey(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::{clamp, x25519_base, x25519_ladder, x25519_ladder_ifma, x25519_ladder_portable};

    /// After X25519 and Ed25519 operations, the stack holds no word of the
    /// private keys nor of the shared secret.
    #[test]
    fn private_operations_leave_no_secret_on_the_stack() {
        use super::{Ed25519PrivateKey, Ed25519Variant, X25519PrivateKey};
        let sk: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(0x4d) ^ 0x91);
        let x = X25519PrivateKey::from_bytes(&sk);
        let peer = X25519PrivateKey::from_bytes(&[0x42; 32]).public_key();
        let ed = Ed25519PrivateKey::from_seed(&sk);
        let left = crate::sys::stack_probe::residue(|| {
            assert!(x.diffie_hellman(&peer).is_ok());
            assert!(ed.sign(b"message", Ed25519Variant::Pure).is_ok());
        });
        let ss = x.diffie_hellman(&peer).unwrap();
        let az = <crate::digest::Sha512 as crate::digest::Digest>::digest(&sk);
        let found = |b: &[u8]| {
            let w = b.as_chunks::<8>().0;
            w.iter()
                .filter(|w| left.contains(&u64::from_le_bytes(**w)))
                .count()
        };
        assert_eq!(
            [found(&sk), found(ss.expose_secret()), found(&az)],
            [0; 3],
            "words of k, shared secret, SHA-512(seed) left on the stack"
        );
    }

    /// The public key via Ed25519's fixed table ([`x25519_base`]) equals the
    /// Montgomery ladder on `u = 9`, for pseudo-random scalars and the clamping
    /// edge cases.
    #[test]
    fn base_table_matches_ladder() {
        let mut nine = [0u8; 32];
        nine[0] = 9;
        let mut s = [0u8; 32];
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        for i in 0..200 {
            for b in &mut s {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *b = x as u8;
            }
            if i == 0 {
                s = [0u8; 32];
            } else if i == 1 {
                s = [0xff; 32];
            }
            assert_eq!(x25519_base(&s), x25519_ladder(&s, &nine), "scalaire {i}");
        }
    }

    /// MULX/ADX ladder (if available) identical to the portable ladder, for
    /// random scalars and `u`, `u ≥ p` (non-canonical), `u` with bit 255 set
    /// and small-order points.
    #[test]
    fn ladder64_matches_portable() {
        let mut st = 0x2551_9adc_1357_2468u64;
        let mut rnd = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st as u8
        };
        let mut us: Vec<[u8; 32]> = vec![[0; 32], [0xff; 32], {
            let mut u = [0xff; 32];
            u[0] = 0xed;
            u[31] = 0x7f;
            u
        }];
        let mut one = [0u8; 32];
        one[0] = 1;
        us.push(one);
        for _ in 0..200 {
            us.push(core::array::from_fn(|_| rnd()));
        }
        for u in &us {
            let k = clamp(&core::array::from_fn(|_| rnd()));
            let Some(fast) = crate::arch::x25519_ladder_hw(&k, u) else {
                return;
            };
            assert_eq!(fast, x25519_ladder_portable(&k, u), "u = {u:x?}");
        }
    }

    /// 4-lane AVX-512 IFMA ladder (if available) identical to the portable
    /// ladder: random `u`, `u ≥ p`, bit 255, small-order points, random and
    /// extreme scalars (all bits 1 after clamping).
    #[test]
    fn ladder_ifma_matches_portable() {
        let mut st = 0x1f3a_25519_u64;
        let mut rnd = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st as u8
        };
        let mut us: Vec<[u8; 32]> = vec![
            [0; 32],
            [0xff; 32],
            {
                let mut u = [0xff; 32];
                u[0] = 0xed;
                u[31] = 0x7f;
                u
            },
            {
                let mut u = [0xff; 32];
                u[0] = 0xec;
                u[31] = 0x7f;
                u
            },
        ];
        let mut one = [0u8; 32];
        one[0] = 1;
        us.push(one);
        let mut nine = [0u8; 32];
        nine[0] = 9;
        us.push(nine);
        for _ in 0..300 {
            us.push(core::array::from_fn(|_| rnd()));
        }
        for (i, u) in us.iter().enumerate() {
            let k = clamp(&if i % 7 == 0 {
                [0xff; 32]
            } else {
                core::array::from_fn(|_| rnd())
            });
            let Some(fast) = x25519_ladder_ifma(&k, u) else {
                return;
            };
            assert_eq!(fast, x25519_ladder_portable(&k, u), "u = {u:x?}");
        }
    }

    /// 4 × 64-bit Edwards formulas (MULX/ADX, if available) identical to the
    /// portable formulas: `ENC(k·B)` (AVX2 table lookup included),
    /// `ENC([k](−A) + [S]B)` and the X25519 `u`, for random and extreme scalars
    /// (0, 1, `2²⁵⁵ − 1`, `L − 1`).
    #[cfg(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_endian = "little")
    ))]
    #[test]
    fn edwards64_matches_portable() {
        use super::{Arith, Ge, L, Port, consts, lift_ge, mul_base};
        let c = consts();
        let Some((a, t)) = c.adx.as_ref() else {
            return;
        };
        let a = *a;
        let mut st = 0x0ed2_5519_dead_beefu64;
        let mut rnd = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st
        };
        let mut ks: Vec<[u64; 4]> = vec![
            [0; 4],
            [1, 0, 0, 0],
            [u64::MAX, u64::MAX, u64::MAX, u64::MAX >> 1],
            [L[0] - 1, L[1], L[2], L[3]],
        ];
        for _ in 0..60 {
            ks.push([rnd(), rnd(), rnd(), rnd() >> 1]);
        }
        let mut pts = vec![c.base];
        for k in &ks {
            let p = mul_base(Port, &c.port, k);
            let q = mul_base(a, t, k);
            assert_eq!(p.encode(Port), q.encode(a), "k·B, k = {k:x?}");
            // u = (Z + Y)/(Z − Y), like x25519_base.
            let up = Port
                .to_bytes(&Port.mul(&Port.add(&p.z, &p.y), &Port.invert(&Port.sub(&p.z, &p.y))));
            let uq = a.to_bytes(&a.mul(&a.add(&q.z, &q.y), &a.invert(&a.sub(&q.z, &q.y))));
            assert_eq!(up, uq);
            pts.push(p);
        }
        for (p, (k, s)) in pts.iter().zip(ks.iter().zip(ks.iter().rev())) {
            let r1 = p
                .neg(Port)
                .mul_vartime(k, Port, &c.port.d2)
                .add(&mul_base(Port, &c.port, s), Port, &c.port.d2)
                .encode(Port);
            let r2 = lift_ge(p, a)
                .neg(a)
                .mul_vartime(k, a, &t.d2)
                .add(&mul_base(a, t, s), a, &t.d2)
                .encode(a);
            assert_eq!(r1, r2);
            // Straus (verification): same result, two arithmetics.
            assert_eq!(p.straus_vartime(k, s, Port, &c.port).encode(Port), r1);
            assert_eq!(lift_ge(p, a).straus_vartime(k, s, a, t).encode(a), r1);
            let pb = p.encode(Port);
            let dec = Ge::decode(&pb, c).expect("valid point");
            assert_eq!(dec.encode(Port), lift_ge(&dec, a).encode(a));
        }
    }

    /// 4-lane Edwards formulas (AVX-512 IFMA) against the portable arithmetic:
    /// `k·B` (encoding and X25519 `u`) and Straus, random and extreme scalars,
    /// various starting points (without IFMA: nothing to compare).
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn edwards_ifma_matches_portable() {
        use super::{Arith, L, Port, consts, mul_base, mul_base_ifma, straus_ifma};
        let c = consts();
        if c.ifma.is_none() {
            return;
        }
        let mut st = 0x1f3a_5519_c0ff_ee11u64;
        let mut rnd = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st
        };
        let mut ks: Vec<[u64; 4]> = vec![
            [0; 4],
            [1, 0, 0, 0],
            [u64::MAX, u64::MAX, u64::MAX, u64::MAX >> 1],
            [L[0] - 1, L[1], L[2], L[3]],
            [0x5555_5555_5555_5555; 4],
        ];
        for _ in 0..80 {
            ks.push([rnd(), rnd(), rnd(), rnd() >> 1]);
        }
        let mut pts = vec![c.base];
        for k in &ks {
            let p = mul_base(Port, &c.port, k);
            let q = mul_base_ifma(c, k).expect("IFMA present");
            assert_eq!(p.encode(Port), q.encode(Port), "k·B, k = {k:x?}");
            let u = |g: &super::Ge<super::Fe>| {
                Port.to_bytes(&Port.mul(&Port.add(&g.z, &g.y), &Port.invert(&Port.sub(&g.z, &g.y))))
            };
            assert_eq!(u(&p), u(&q));
            pts.push(p);
        }
        for (p, (k, s)) in pts.iter().zip(ks.iter().zip(ks.iter().rev())) {
            let r1 = p.straus_vartime(k, s, Port, &c.port).encode(Port);
            let r2 = straus_ifma(c, p, k, s).expect("IFMA present").encode(Port);
            assert_eq!(r1, r2, "Straus, k = {k:x?}, s = {s:x?}");
        }
    }
}

/// Group order (scalar field), for the `ec::field` proofs.
#[cfg(test)]
pub(crate) const fn scalar_order() -> [u64; 4] {
    L
}

/// Edwards25519 constants computed at run time, checked against their
/// RFC 8032 values and an independent check (Python): `d`, `√−1`, base
/// point (`y = 4/5`, `x` even), prime order `ℓ` of the base point,
/// cofactor 8 (Hasse).
#[cfg(test)]
mod parameter_proofs {
    use super::*;
    use crate::testkit::{CURVE_SCRIPT, le_hex, python, words_hex};

    #[test]
    fn proof_edwards25519_parameters() {
        let c = consts();
        let p = "0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed";
        // RFC 8032 §5.1.
        let d = "0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3";
        let bx = "0x216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a";
        let by = "0x6666666666666666666666666666666666666666666666666666666666666658";
        assert_eq!(le_hex(&c.d.to_bytes()), format!("0x0{}", &d[2..]));
        let z = c.base.z.invert();
        assert_eq!(
            le_hex(&c.base.x.mul(&z).to_bytes()),
            format!("0x0{}", &bx[2..])
        );
        assert_eq!(
            le_hex(&c.base.y.mul(&z).to_bytes()),
            format!("0x0{}", &by[2..])
        );
        // √−1: squares to −1.
        assert_eq!(c.sqrt_m1.sqr().add(&Fe::ONE).is_zero(), u64::MAX);
        let line = format!("e-1 {p} {d} {bx} {by} {} 0x8\n", words_hex(&L));
        assert_eq!(python(CURVE_SCRIPT, &line), ["ok"]);
    }
}
