//! Weierstrass elliptic curves over `GF(p)` in the base
//! (`docs/specs/socle-actif.md` §5): NIST P-256 and P-384. Keys, ECDH (SP 800-56A, *cofactor* 1), ECDSA (FIPS 186-5, random
//! or RFC 6979 nonces), SEC 1 point encoding.
//!
//! Implementation choices (§1.7), in the order of §1.1:
//!
//! *Confidentiality*
//! - constant-time secret scalar multiplications: 5-bit signed Booth
//!   (`ecp_nistz256`, BoringSSL), tables read in full, negation by
//!   mask; inversions by Bernstein–Yang *safegcd* (fixed number of
//!   *divsteps*, masks only, `modinv`) for P-256, by Pornin's binary GCD
//!   for P-384;
//! - scalar recoded to a **fixed length** (`k + n` or `k + 2n`, top bit
//!   always set) for a variable point, into **odd digits** for the generator: no
//!   zero leading windows and no computation on the point at infinity;
//! - **masks opaque to the optimiser** (`black_box`) on all
//!   secret-dependent selections: otherwise LLVM turned a
//!   table selection into a branch (see the `recode` module);
//! - **projective randomisation** of each secret multiplication
//!   (random `λ`, Coron 1999) against power analysis;
//! - scalars, nonces, `k⁻¹`, `r·d` and intermediate points wiped on
//!   `Drop` (`Wiped`, `WipedCell`), including on early returns.
//!
//! *Integrity*
//! - **no exceptional case**, hence no exceptional-point attack: Jacobian
//!   additions only where a proof valid for every scalar and every point
//!   excludes infinity and `P = ±Q` (window by window, `point` module
//!   documentation), **complete addition formulas** (Renes–Costello–Batina
//!   2016) everywhere else, including the last addition of each secret
//!   multiplication;
//! - **systematic validation** of received points (coordinates < p, point
//!   on the curve, not infinity; cofactor 1 for all these
//!   curves);
//! - **fault countermeasures**: every point resulting from a secret
//!   multiplication is checked to be on the curve before use ([`Error::FaultDetected`]
//!   otherwise); a signature with a deterministic nonce (RFC 6979) is verified
//!   before being returned (a fault would otherwise leak `d`, cf.
//!   *Rowhammer* attacks on deterministic signatures, Poddebniak et al. 2018);
//! - RFC 6979 nonces identical to OpenSSL's (`nonce-type:1`).
//!
//! *Performance (portable, DOD)*
//! - CIOS Montgomery product without a per-product barrier, with a **constant
//!   modulus** for each known prime (dispatch through an `enum` chosen at
//!   construction), MULX/ADX kernels on x86_64;
//! - `k·G` through a fixed affine table (one aligned row of 32 odd multiples
//!   per 6-bit window, batched inversion at construction), mixed additions;
//! - P-256 `k·P` in 4-lane AVX-512 IFMA when the CPU has it
//!   (`arch::x86_64::p256_ifma`);
//! - ECDSA verification in **variable time on public data**
//!   only (interleaved width-7 / width-5 NAFs, Jacobian–affine additions)
//!   and projective comparison `X = r·Z` without inversion;
//! - public-exponent exponentiation with a 5-bit sliding window.
//!
//! - doublings and proven additions in Jacobian coordinates.
//!
//! Rejected: Jacobian additions without such a proof, windows with a
//! table indexed by the secret, Solinas reduction for P-256/P-384
//! (marginal gain over the constant modulus, riskier code).
//!
//! Validation: `tests/ec_oracles.rs`
//! (`deterministic_ecdsa_is_identical_to_openssl`,
//! `random_ecdsa_interoperates`, `ecdh_matches_openssl`,
//! `compressed_points_match_openssl`,
//! `invalid_points_and_scalars_are_rejected`,
//! `names_and_sizes`,
//! `ec_pairwise_import`); constant
//! time: `examples/ct_audit` (section `ec`).

mod curves;
pub(crate) mod field;
mod modinv;
mod point;
pub(crate) mod recode;

use crate::util::SliceExt;
use core::fmt;
use std::sync::OnceLock;

use point::Curve;

use crate::Error;
use crate::bigint::{self, from_be_bytes, lt_mask, to_be_bytes, zero_mask};
use crate::digest::DigestAlgorithm;
use crate::secret::{KeyLimbs, SecretBytes, Wiped, WipedCell};

/// Curve parameters (little-endian words, normal form).
pub(crate) struct CurveParams<const L: usize> {
    /// OpenSSL then NIST names.
    pub(crate) names: &'static [&'static str],
    /// Field prime `p`.
    pub(crate) p: [u64; L],
    // `a = p − 3` for all curves of the base (formulas in `point`).
    /// Coefficient `b`.
    pub(crate) b: [u64; L],
    /// `x` of the generator.
    pub(crate) gx: [u64; L],
    /// `y` of the generator.
    pub(crate) gy: [u64; L],
    /// Prime order `n` of the generator.
    pub(crate) n: [u64; L],
    /// Size of `p` in bits.
    pub(crate) p_bits: usize,
    /// Size of `n` in bits.
    pub(crate) n_bits: usize,
}

/// Curves of the base (`docs/specs/socle-actif.md` §5). P-224, P-521,
/// secp256k1, Brainpool and SM2 are removed (`docs/specs/decisions.md`
/// §1.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EcCurve {
    /// NIST P-256 (`prime256v1`).
    P256,
    /// NIST P-384 (`secp384r1`).
    P384,
}

/// Declares the accessor of a curve's context (`OnceLock`, built on
/// first use, then read-only).
macro_rules! curve_ctx {
    ($fn:ident, $params:ident, $l:literal) => {
        fn $fn() -> &'static Curve<$l> {
            static C: OnceLock<Curve<$l>> = OnceLock::new();
            C.get_or_init(|| Curve::new(&curves::$params))
        }
    };
}
curve_ctx!(ctx_p256, P256, 4);
curve_ctx!(ctx_p384, P384, 6);

/// Runs `$body` with `$c` bound to the (monomorphised) context of `$curve`.
macro_rules! with_curve {
    ($curve:expr, $c:ident => $body:expr) => {
        match $curve {
            EcCurve::P256 => {
                let $c = ctx_p256();
                $body
            }
            EcCurve::P384 => {
                let $c = ctx_p384();
                $body
            }
        }
    };
}

impl EcCurve {
    /// All curves.
    pub const ALL: &'static [Self] = &[Self::P256, Self::P384];

    /// OpenSSL / NIST names recognised for the curve.
    fn names(self) -> &'static [&'static str] {
        with_curve!(self, c => c.params.names)
    }

    /// Canonical OpenSSL name (`prime256v1`, `secp384r1`, …).
    #[must_use]
    pub fn name(self) -> &'static str {
        self.names().first().copied().unwrap_or("")
    }

    /// Lookup by OpenSSL or NIST name (case-insensitive).
    ///
    /// # Errors
    ///
    /// [`Error::Prohibited`] for a removed curve (P-224, P-521,
    /// secp256k1, Brainpool, SM2; §1.12), [`Error::UnknownAlgorithm`] if
    /// the name is unknown.
    pub fn from_name(name: &str) -> Result<Self, Error> {
        crate::policy::check_name(name)?;
        Self::ALL
            .iter()
            .copied()
            .find(|c| c.names().iter().any(|n| n.eq_ignore_ascii_case(name)))
            .ok_or(Error::UnknownAlgorithm)
    }

    /// Size of a coordinate, in bytes.
    #[must_use]
    pub fn field_len(self) -> usize {
        with_curve!(self, c => c.params.p_bits.div_ceil(8))
    }

    /// Size of a scalar (order `n`), in bytes.
    #[must_use]
    pub fn scalar_len(self) -> usize {
        with_curve!(self, c => c.params.n_bits.div_ceil(8))
    }

    /// Number of bits of `p` (`EVP_PKEY_get_bits`).
    #[must_use]
    pub fn bits(self) -> usize {
        with_curve!(self, c => c.params.p_bits)
    }

    /// Security strength (bits): half the order size, capped
    /// like OpenSSL (`EC_GROUP_order_bits / 2`, at most 256).
    #[must_use]
    pub fn security_bits(self) -> usize {
        with_curve!(self, c => (c.params.n_bits / 2).min(256))
    }
}

mod lowlevel;
pub use lowlevel::{
    EcPoint, PointForm, Scalar, check_private_scalar, field_params, mul_add, order,
};

// ---------------------------------------------------------------------------
// Generic operations (monomorphised per curve)
// ---------------------------------------------------------------------------

/// Big-endian bytes → words; error if the value exceeds `L` words.
fn load<const L: usize>(bytes: &[u8]) -> Result<[u64; L], Error> {
    let mut v = [0u64; L];
    from_be_bytes(bytes, &mut v)?;
    Ok(v)
}

/// Words → `len` big-endian bytes (public values).
fn store<const L: usize>(v: &[u64; L], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let _ = to_be_bytes(v, &mut out);
    out
}

/// Valid secret scalar: `1 ≤ d < n`.
fn check_scalar<const L: usize>(c: &Curve<L>, d: &[u64; L]) -> Result<(), Error> {
    if zero_mask(d) != 0 || lt_mask(d, &c.params.n) == 0 {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

/// Uniform scalar in `[1, n − 1]` by rejection (FIPS 186-5 A.2.2),
/// wiped on `Drop`.
fn random_scalar<const L: usize>(c: &Curve<L>) -> Result<Wiped<u64, L>, Error> {
    let k = bigint::random_below(c.params.n_bits, &c.params.n, L)?;
    let mut out = Wiped::new([0u64; L]);
    for (o, x) in out.0.iter_mut().zip(k.iter()) {
        *o = *x;
    }
    Ok(out)
}

/// Random `λ ∈ [1, p − 1]` (Montgomery form) for the projective
/// randomisation of secret scalar multiplications.
fn random_blind<const L: usize>(c: &Curve<L>) -> Result<Wiped<u64, L>, Error> {
    let l = bigint::random_below(c.params.p_bits, &c.params.p, L)?;
    let mut a = Wiped::new([0u64; L]);
    for (o, x) in a.0.iter_mut().zip(l.iter()) {
        *o = *x;
    }
    Ok(Wiped::new(c.fp.enter(&a.0)))
}

/// Fault countermeasure: the result of a secret multiplication must
/// be on the curve; otherwise nothing is disclosed.
fn checked<const L: usize>(
    c: &Curve<L>,
    p: point::Point<L>,
) -> Result<WipedCell<point::Point<L>>, Error> {
    let p = WipedCell(p);
    if c.on_curve_proj(&p) == 0 {
        return Err(Error::FaultDetected);
    }
    Ok(p)
}

/// Secret affine point `(x, y)` (normal form), wiped on `Drop`.
type SecretAffine<const L: usize> = (Wiped<u64, L>, Wiped<u64, L>);

/// Secret `k·G`: masked, checked, in affine form (`None` for infinity).
fn secret_mul_g<const L: usize>(
    c: &Curve<L>,
    k: &[u64; L],
) -> Result<Option<SecretAffine<L>>, Error> {
    // Stack of the secret calls wiped on exit (all paths).
    let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_MEDIUM }>;
    let blind = random_blind(c)?;
    let r = checked(c, c.mul_g(k, Some(&blind.0)))?;
    Ok(c.to_affine(&r).map(|(x, y)| (Wiped::new(x), Wiped::new(y))))
}

/// Secret `k·P` (`P` validated): masked, checked, in affine form.
fn secret_mul<const L: usize>(
    c: &Curve<L>,
    p: &point::Point<L>,
    k: &[u64; L],
) -> Result<Option<SecretAffine<L>>, Error> {
    let blind = random_blind(c)?;
    let r = checked(c, c.mul(p, k, Some(&blind.0)))?;
    Ok(c.to_affine(&r).map(|(x, y)| (Wiped::new(x), Wiped::new(y))))
}

/// Affine public key `d·G`.
fn public_of<const L: usize>(c: &Curve<L>, d: &[u64; L]) -> Result<([u64; L], [u64; L]), Error> {
    let (x, y) = secret_mul_g(c, d)?.ok_or(Error::InvalidInput)?;
    Ok((x.0, y.0))
}

/// Validated affine point (coordinates < p, on the curve) → projective.
fn validated_point<const L: usize>(
    c: &Curve<L>,
    x: &[u64; L],
    y: &[u64; L],
) -> Result<point::Point<L>, Error> {
    let f = &c.fp;
    if f.lt_modulus(x) == 0 || f.lt_modulus(y) == 0 {
        return Err(Error::InvalidInput);
    }
    let (xm, ym) = (f.enter(x), f.enter(y));
    if c.on_curve(&xm, &ym) == 0 {
        return Err(Error::InvalidInput);
    }
    Ok(point::Point {
        x: xm,
        y: ym,
        z: f.one,
    })
}

/// SEC 1 decoding (uncompressed `04`, compressed `02`/`03`, hybrid
/// `06`/`07`) with full validation.
fn decode<const L: usize>(c: &Curve<L>, bytes: &[u8]) -> Result<([u64; L], [u64; L]), Error> {
    let flen = c.params.p_bits.div_ceil(8);
    let bad = Error::InvalidInput;
    match bytes.split_first() {
        Some((&tag @ (0x04 | 0x06 | 0x07), rest)) if rest.len() == 2 * flen => {
            let (xb, yb) = rest.split_at_clamped(flen);
            let (x, y) = (load::<L>(xb)?, load::<L>(yb)?);
            validated_point(c, &x, &y)?;
            if tag != 0x04 && (y.first().copied().unwrap_or(0) & 1) != u64::from(tag & 1) {
                return Err(bad);
            }
            Ok((x, y))
        }
        Some((&tag @ (0x02 | 0x03), xb)) if xb.len() == flen => {
            let x = load::<L>(xb)?;
            let f = &c.fp;
            if f.lt_modulus(&x) == 0 {
                return Err(bad);
            }
            let xm = f.enter(&x);
            let (ok, ym) = f.sqrt(&c.rhs(&xm));
            if ok == 0 {
                return Err(bad);
            }
            let mut y = f.leave(&ym);
            if (y.first().copied().unwrap_or(0) & 1) != u64::from(tag & 1) {
                y = f.leave(&f.neg(&ym));
            }
            Ok((x, y))
        }
        _ => Err(bad),
    }
}

/// SEC 1 §2.3.3 encoding (uncompressed `04` or compressed `02`/`03`).
fn encode<const L: usize>(c: &Curve<L>, x: &[u64; L], y: &[u64; L], compressed: bool) -> Vec<u8> {
    let flen = c.params.p_bits.div_ceil(8);
    let mut out = Vec::with_capacity(1 + 2 * flen);
    if compressed {
        out.push(0x02 | (y.first().copied().unwrap_or(0) & 1) as u8);
        out.extend(store(x, flen));
    } else {
        out.push(0x04);
        out.extend(store(x, flen));
        out.extend(store(y, flen));
    }
    out
}

/// `bits2int` of the digest over the order size (FIPS 186-5,
/// identical to OpenSSL).
fn digest_scalar<const L: usize>(c: &Curve<L>, digest: &[u8]) -> Result<[u64; L], Error> {
    let mut e = [0u64; L];
    bigint::rfc6979_bits2int(digest, c.params.n_bits, &mut e)?;
    Ok(e)
}

/// ECDSA (FIPS 186-5 §6.4.1): random or RFC 6979 nonce, `R = k·G`
/// masked and checked, `s = k⁻¹(e + r·d)`; intermediates wiped;
/// deterministic signature verified before being returned.
///
/// # Errors
///
/// Generator errors, [`Error::FaultDetected`] on a fault.
fn ecdsa_sign<const L: usize>(
    c: &Curve<L>,
    d: &[u64; L],
    public: (&[u64; L], &[u64; L]),
    digest: &[u8],
    nonce: EcdsaNonce,
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let fnn = &c.fn_;
    let e = digest_scalar(c, digest)?;
    let em = fnn.enter(&e);
    let dm = Wiped::new(fnn.enter(d));
    let nlen = c.params.n_bits.div_ceil(8);
    for _ in 0..64 {
        let k = match nonce {
            EcdsaNonce::Random => random_scalar(c)?,
            EcdsaNonce::Deterministic(alg) => {
                let k = bigint::rfc6979_k(&c.params.n, d, digest, alg)?;
                let mut a = Wiped::new([0u64; L]);
                for (o, x) in a.0.iter_mut().zip(k.iter()) {
                    *o = *x;
                }
                a
            }
        };
        let Some((rx, _)) = secret_mul_g(c, &k.0)? else {
            continue;
        };
        // r = x(R) mod n.
        let rm = fnn.enter(&rx.0);
        let r = fnn.leave(&rm);
        let km = Wiped::new(fnn.enter(&k.0));
        let kinv = Wiped::new(fnn.inv(&km.0));
        let rd = Wiped::new(fnn.mul(&rm, &dm.0));
        let sum = Wiped::new(fnn.add(&em, &rd.0));
        let s_m = fnn.mul(&kinv.0, &sum.0);
        let s = fnn.leave(&s_m);
        if zero_mask(&r) == 0 && zero_mask(&s) == 0 {
            let (rb, sb) = (store(&r, nlen), store(&s, nlen));
            // Deterministic nonce: a fault during the computation, followed by a
            // correct signature of the same message, would leak `d` (same k).
            // The signature is therefore verified before being returned.
            if matches!(nonce, EcdsaNonce::Deterministic(_)) {
                ecdsa_verify(c, public.0, public.1, digest, &rb, &sb)
                    .map_err(|_| Error::FaultDetected)?;
            }
            return Ok((rb, sb));
        }
    }
    Err(Error::InvalidParameter)
}

/// ECDSA verification (FIPS 186-5 §6.4.2) in variable time (public
/// data): `r, s ∈ [1, n − 1]`, validated key, `u₁·G + u₂·Q`,
/// projective comparison.
///
/// # Errors
///
/// [`Error::VerificationFailed`].
fn ecdsa_verify<const L: usize>(
    c: &Curve<L>,
    qx: &[u64; L],
    qy: &[u64; L],
    digest: &[u8],
    r: &[u8],
    s: &[u8],
) -> Result<(), Error> {
    let fail = Error::VerificationFailed;
    let fnn = &c.fn_;
    let r = load::<L>(r).map_err(|_| fail)?;
    let s = load::<L>(s).map_err(|_| fail)?;
    for v in [&r, &s] {
        if zero_mask(v) != 0 || lt_mask(v, &c.params.n) == 0 {
            return Err(fail);
        }
    }
    let q = validated_point(c, qx, qy).map_err(|_| fail)?;
    let e = digest_scalar(c, digest)?;
    let w = fnn.inv_vartime(&fnn.enter(&s));
    let u1 = fnn.leave(&fnn.mul(&w, &fnn.enter(&e)));
    let u2 = fnn.leave(&fnn.mul(&w, &fnn.enter(&r)));
    // Public data: variable-time interleaved NAFs, projective comparison.
    let sum = c.mul2_vartime(&u1, &q, &u2);
    if c.x_mod_n_equals(&sum, &r) {
        Ok(())
    } else {
        Err(fail)
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// ECDSA nonce choice (OpenSSL's `nonce-type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcdsaNonce {
    /// Random (default).
    Random,
    /// Deterministic RFC 6979 with the digest's hash function.
    Deterministic(DigestAlgorithm),
}

/// Public key (validated affine point).
#[derive(Clone, PartialEq, Eq)]
pub struct EcPublicKey {
    /// Curve.
    curve: EcCurve,
    /// Validated `x` coordinate (big-endian, field size).
    x: Vec<u8>,
    /// Validated `y` coordinate.
    y: Vec<u8>,
}

impl EcPublicKey {
    /// Decodes a SEC 1 point and **validates** it (on the curve, not
    /// infinity, reduced coordinates).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] for an invalid encoding or point.
    pub fn from_sec1(curve: EcCurve, bytes: &[u8]) -> Result<Self, Error> {
        let flen = curve.field_len();
        with_curve!(curve, c => {
            let (x, y) = decode(c, bytes)?;
            Ok(Self { curve, x: store(&x, flen), y: store(&y, flen) })
        })
    }

    /// Curve.
    #[must_use]
    pub fn curve(&self) -> EcCurve {
        self.curve
    }

    /// SEC 1 encoding (`04 ‖ X ‖ Y`, or `02/03 ‖ X` if `compressed`).
    #[must_use]
    pub fn to_sec1(&self, compressed: bool) -> Vec<u8> {
        with_curve!(self.curve, c => {
            match (load(&self.x), load(&self.y)) {
                (Ok(x), Ok(y)) => encode(c, &x, &y, compressed),
                _ => Vec::new(),
            }
        })
    }

    /// Verifies an ECDSA signature `(r, s)` over the digest `digest`.
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] if the signature is invalid.
    pub fn verify(&self, digest: &[u8], r: &[u8], s: &[u8]) -> Result<(), Error> {
        crate::selftest::gate(crate::selftest::Family::Ec)?;
        with_curve!(self.curve, c => {
            let (x, y) = (load(&self.x)?, load(&self.y)?);
            ecdsa_verify(c, &x, &y, digest, r, s)
        })
    }
}

impl fmt::Debug for EcPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EcPublicKey({})", self.curve.name())
    }
}

/// Private key (secret scalar in protected memory).
pub struct EcPrivateKey {
    /// Curve.
    curve: EcCurve,
    /// Scalar `d ∈ [1, n − 1]`, in protected memory.
    d: KeyLimbs,
    /// Public key `d·G`, computed once.
    public: EcPublicKey,
}

impl EcPrivateKey {
    /// Generates a key: uniform `d ∈ [1, n − 1]` (FIPS 186-5 A.2.2).
    ///
    /// # Errors
    ///
    /// Random generator errors.
    pub fn generate(curve: EcCurve) -> Result<Self, Error> {
        crate::selftest::gate(crate::selftest::Family::Ec)?;
        let key = with_curve!(curve, c => {
            let d = random_scalar(c)?;
            Self::from_limbs(curve, &d.0)
        })?;
        if crate::selftest::full_pct() {
            // PCT (IG 10.3.A): ECDSA, sign then verify.
            let mut dg = [0u8; 32];
            crate::digest::hash(DigestAlgorithm::Sha256, crate::selftest::PCT_MSG, &mut dg)?;
            let (r, s) = key.sign(&dg, EcdsaNonce::Random)?;
            crate::selftest::pct(key.public.verify(&dg, &r, &s).is_ok())?;
        }
        Ok(key)
    }

    /// Imports a scalar (big-endian), recomputes the public key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] if `d ∉ [1, n − 1]`.
    pub fn from_bytes(curve: EcCurve, d: &[u8]) -> Result<Self, Error> {
        with_curve!(curve, c => {
            let dl = Wiped::new(load(d)?);
            check_scalar(c, &dl.0)?;
            Self::from_limbs(curve, &dl.0)
        })
    }

    /// Imports a pair `(d, Q)` (SEC 1 `ECPrivateKey` with `publicKey`)
    /// and checks its consistency `d·G = Q` (`EC_KEY_check_key`,
    /// `pkey -check`). `Q` has already been validated by
    /// [`EcPublicKey::from_sec1`]: on the curve, not infinity; since the
    /// supported curves have cofactor 1, `n·Q = O` follows
    /// (SP 800-56A §5.6.2.3.3).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] if `d ∉ [1, n − 1]`, if `Q` is on another
    /// curve or if `d·G ≠ Q`.
    pub fn from_parts(curve: EcCurve, d: &[u8], public: &EcPublicKey) -> Result<Self, Error> {
        let key = Self::from_bytes(curve, d)?;
        // Public values: ordinary comparison.
        if public.curve() != curve || key.public.to_sec1(false) != public.to_sec1(false) {
            return Err(Error::InvalidInput);
        }
        Ok(key)
    }

    /// Builds the key from an already validated scalar (`1 ≤ d < n`) and
    /// recomputes the public key.
    fn from_limbs(curve: EcCurve, d: &[u64]) -> Result<Self, Error> {
        let flen = curve.field_len();
        with_curve!(curve, c => {
            let arr = limbs_array(d)?;
            let (x, y) = public_of(c, &arr.0)?;
            Ok(Self {
                curve,
                d: KeyLimbs::from_slice(&arr.0),
                public: EcPublicKey { curve, x: store(&x, flen), y: store(&y, flen) },
            })
        })
    }

    /// Public key.
    #[must_use]
    pub fn public_key(&self) -> &EcPublicKey {
        &self.public
    }

    /// Scalar `d` over the order size (big-endian), wiped on
    /// release.
    #[must_use]
    pub fn d(&self) -> SecretBytes {
        let len = self.curve.scalar_len();
        let mut out = SecretBytes::zeroed(len);
        let _ = to_be_bytes(&self.d, out.expose_secret_mut());
        out
    }

    /// ECDH (SP 800-56A, cofactor-1 primitive): `x` coordinate of
    /// `d·Q`, over the field size, like `EVP_PKEY_derive`. The peer's key
    /// is validated.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] if the curves differ or if the result
    /// is the point at infinity.
    pub fn ecdh(&self, peer: &EcPublicKey) -> Result<SecretBytes, Error> {
        // Stack wiped on exit (all paths), the frame of the closure included.
        // The result goes through a capture (see `scrubbed`).
        let mut out = SecretBytes::zeroed(self.curve.field_len());
        crate::secret::scrubbed::<{ crate::secret::SCRUB_LARGE }, _>(|| {
            crate::selftest::gate(crate::selftest::Family::Ec)?;
            if peer.curve != self.curve {
                return Err(Error::InvalidInput);
            }
            with_curve!(self.curve, c => {
                let d = limbs_array(&self.d)?;
                let q = validated_point(c, &load(&peer.x)?, &load(&peer.y)?)?;
                let (x, _) = secret_mul(c, &q, &d.0)?.ok_or(Error::InvalidInput)?;
                to_be_bytes(&x.0, out.expose_secret_mut())
            })
        })?;
        Ok(out)
    }

    /// Signs the digest `digest` (ECDSA); returns `(r, s)` over the order
    /// size (DER encoding belongs to `formats-store`).
    ///
    /// # Errors
    ///
    /// Random generator errors.
    pub fn sign(&self, digest: &[u8], nonce: EcdsaNonce) -> Result<(Vec<u8>, Vec<u8>), Error> {
        // Stack wiped on exit (all paths), the frame of the closure included.
        // The result goes through a capture (see `scrubbed`).
        let mut out = (Vec::new(), Vec::new());
        crate::secret::scrubbed::<{ crate::secret::SCRUB_LARGE }, _>(|| {
            crate::selftest::gate(crate::selftest::Family::Ec)?;
            with_curve!(self.curve, c => {
                let d = limbs_array(&self.d)?;
                let (x, y) = (load(&self.public.x)?, load(&self.public.y)?);
                out = ecdsa_sign(c, &d.0, (&x, &y), digest, nonce)?;
                Ok(())
            })
        })?;
        Ok(out)
    }
}

/// Copy (wiped on `Drop`) of secret words into an array of size `L`
/// (size checked).
fn limbs_array<const L: usize>(v: &[u64]) -> Result<Wiped<u64, L>, Error> {
    let mut a = Wiped::new([0u64; L]);
    if v.len() > L && v.iter().skip(L).any(|&w| w != 0) {
        return Err(Error::InvalidInput);
    }
    for (o, x) in a.0.iter_mut().zip(v) {
        *o = *x;
    }
    Ok(a)
}

impl fmt::Debug for EcPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EcPrivateKey({}, ..)", self.curve.name())
    }
}
