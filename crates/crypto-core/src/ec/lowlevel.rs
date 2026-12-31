//! Low-level point arithmetic for the C ABI's `EC_POINT` / `EC_KEY`
//! objects (decisions.md §1.28): points that may be the point at
//! infinity, SEC 1 encodings (compressed, uncompressed, hybrid), affine
//! coordinates and the combined multiplication `n·G + m·Q`
//! (`EC_POINT_mul`).
//!
//! Only the curves of the base (P-256, P-384) exist; every point is
//! validated on entry (coordinates reduced, on the curve). Scalars may be
//! any signed integer: they are reduced modulo the order `n` in constant
//! time ([`bigint::mod_any`], bit-serial, public sizes only), then both
//! multiplications use the secret-scalar paths of [`super::point`]
//! (Booth windows read in full, projective randomisation, membership test
//! of the result). Only the sizes of the scalars, which are public, affect
//! the running time.
//!
//! Coordinates are wiped on drop: the result of `k·Q` may be a shared
//! secret (ECDH done by hand).
//!
//! Validation: module tests (`generator_multiples`, `mul_add_matches_sum`,
//! `encodings_round_trip`, `scalar_reduction`); constant time:
//! `examples/ct_audit` (section `ec_point_mul`).

use super::point::{Curve, Point};
use super::{EcCurve, EcPublicKey, decode, encode, load, store, validated_point};
use super::{ctx_p256, ctx_p384, random_blind};
use crate::Error;
use crate::bigint::{self, mask_nonzero, select, sub_assign, zero_mask};
use crate::bignum::load_be_ct;
use crate::secret::{Wiped, WipedCell};
use core::fmt;

/// SEC 1 point form (`point_conversion_form_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PointForm {
    /// `02/03 ‖ X`.
    Compressed,
    /// `04 ‖ X ‖ Y`.
    Uncompressed,
    /// `06/07 ‖ X ‖ Y` (X9.62 hybrid form).
    Hybrid,
}

/// Point of a curve of the base, possibly the point at infinity.
pub struct EcPoint {
    /// Curve.
    curve: EcCurve,
    /// Affine coordinates (big-endian, field size); `None`: infinity.
    xy: Option<(Vec<u8>, Vec<u8>)>,
}

impl Clone for EcPoint {
    fn clone(&self) -> Self {
        Self {
            curve: self.curve,
            xy: self.xy.clone(),
        }
    }
}

impl Drop for EcPoint {
    fn drop(&mut self) {
        if let Some((x, y)) = self.xy.as_mut() {
            crate::sys::zeroize(x.as_mut_slice());
            crate::sys::zeroize(y.as_mut_slice());
        }
    }
}

impl fmt::Debug for EcPoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EcPoint({}, ..)", self.curve.name())
    }
}

impl PartialEq for EcPoint {
    /// Equality of two points (public values: ordinary comparison).
    fn eq(&self, other: &Self) -> bool {
        self.curve == other.curve && self.xy == other.xy
    }
}

impl EcPoint {
    /// Point at infinity of `curve`.
    #[must_use]
    pub fn infinity(curve: EcCurve) -> Self {
        Self { curve, xy: None }
    }

    /// Generator of `curve`.
    #[must_use]
    pub fn generator(curve: EcCurve) -> Self {
        let flen = curve.field_len();
        with_curve!(curve, c => Self {
            curve,
            xy: Some((store(&c.params.gx, flen), store(&c.params.gy, flen))),
        })
    }

    /// Point `(x, y)` (big-endian, any length), **validated**: coordinates
    /// below `p`, on the curve.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] if a coordinate is not reduced or if the
    /// point is not on the curve.
    pub fn from_affine(curve: EcCurve, x: &[u8], y: &[u8]) -> Result<Self, Error> {
        let flen = curve.field_len();
        with_curve!(curve, c => {
            let xl = load(x).map_err(|_| Error::InvalidInput)?;
            let yl = load(y).map_err(|_| Error::InvalidInput)?;
            validated_point(c, &xl, &yl)?;
            Ok(Self { curve, xy: Some((store(&xl, flen), store(&yl, flen))) })
        })
    }

    /// SEC 1 decoding with full validation; the single byte `00` is the
    /// point at infinity (SEC 1 §2.3.4).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] for an invalid encoding or a point off the
    /// curve.
    pub fn from_sec1(curve: EcCurve, bytes: &[u8]) -> Result<Self, Error> {
        if bytes == [0] {
            return Ok(Self::infinity(curve));
        }
        let flen = curve.field_len();
        with_curve!(curve, c => {
            let (x, y) = decode(c, bytes)?;
            Ok(Self { curve, xy: Some((store(&x, flen), store(&y, flen))) })
        })
    }

    /// SEC 1 encoding in `form`; `[0]` for the point at infinity.
    #[must_use]
    pub fn to_sec1(&self, form: PointForm) -> Vec<u8> {
        let Some((x, y)) = self.xy.as_ref() else {
            return vec![0];
        };
        with_curve!(self.curve, c => {
            let (Ok(xl), Ok(yl)) = (load(x), load(y)) else {
                return Vec::new();
            };
            let mut out = encode(c, &xl, &yl, form == PointForm::Compressed);
            if form == PointForm::Hybrid {
                let odd = y.last().copied().unwrap_or(0) & 1;
                if let Some(t) = out.first_mut() {
                    *t = 0x06 | odd;
                }
            }
            out
        })
    }

    /// Curve.
    #[must_use]
    pub fn curve(&self) -> EcCurve {
        self.curve
    }

    /// Point at infinity?
    #[must_use]
    pub fn is_infinity(&self) -> bool {
        self.xy.is_none()
    }

    /// Affine coordinates (big-endian, field size); `None` for infinity.
    #[must_use]
    pub fn affine(&self) -> Option<(&[u8], &[u8])> {
        self.xy.as_ref().map(|(x, y)| (x.as_slice(), y.as_slice()))
    }

    /// Point of a public key.
    #[must_use]
    pub fn from_public_key(k: &EcPublicKey) -> Self {
        Self {
            curve: k.curve,
            xy: Some((k.x.clone(), k.y.clone())),
        }
    }

    /// Public key of the point.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] for the point at infinity.
    pub fn to_public_key(&self) -> Result<EcPublicKey, Error> {
        let (x, y) = self.xy.as_ref().ok_or(Error::InvalidInput)?;
        Ok(EcPublicKey {
            curve: self.curve,
            x: x.clone(),
            y: y.clone(),
        })
    }
}

/// Signed scalar (big-endian magnitude and sign) of a multiplication.
#[derive(Clone, Copy)]
pub struct Scalar<'a> {
    /// Absolute value, big-endian (any length; the length is public).
    pub magnitude: &'a [u8],
    /// Negative.
    pub negative: bool,
}

/// `k mod n` in `[0, n)` for a signed `k`, in constant time with respect
/// to the value of `k` (only its length matters).
fn reduce<const L: usize>(c: &Curve<L>, k: Scalar<'_>) -> Result<Wiped<u64, L>, Error> {
    let words = k.magnitude.len().div_ceil(8).max(1);
    let mut kl = crate::secret::SecretLimbs::zeroed(words);
    load_be_ct(k.magnitude, &mut kl);
    let r = bigint::mod_any(&kl, &c.params.n);
    let mut out = Wiped::new([0u64; L]);
    for (o, x) in out.0.iter_mut().zip(r.iter()) {
        *o = *x;
    }
    // Negative: n − r, or 0 if r = 0 (masks, no branch on the value).
    let mut neg = Wiped::new(c.params.n);
    sub_assign(&mut neg.0, &out.0);
    let use_neg = bigint::mask_bit(u64::from(k.negative)) & !zero_mask(&out.0);
    select(&mut out.0, &neg.0, use_neg);
    Ok(out)
}

/// Projective form of a validated point (identity for infinity).
fn to_proj<const L: usize>(c: &Curve<L>, p: &EcPoint) -> Result<Point<L>, Error> {
    match p.xy.as_ref() {
        None => Ok(c.identity()),
        Some((x, y)) => validated_point(c, &load(x)?, &load(y)?),
    }
}

/// `n·G + m·Q` (`EC_POINT_mul`): both terms optional (absent: identity).
/// Secret-scalar paths (constant time, masked, checked).
fn mul_add_on<const L: usize>(
    c: &Curve<L>,
    curve: EcCurve,
    g: Option<Scalar<'_>>,
    q: Option<(&EcPoint, Scalar<'_>)>,
) -> Result<EcPoint, Error> {
    let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_MEDIUM }>;
    let mut acc = WipedCell(c.identity());
    if let Some(k) = g {
        let kr = reduce(c, k)?;
        let blind = random_blind(c)?;
        acc = WipedCell(c.mul_g(&kr.0, Some(&blind.0)));
    }
    if let Some((p, k)) = q {
        if p.curve != curve {
            return Err(Error::InvalidInput);
        }
        let pp = to_proj(c, p)?;
        let kr = reduce(c, k)?;
        let blind = random_blind(c)?;
        // The point at infinity has no projective rescaling: its multiples
        // are the identity (public property of the input point).
        let t = if p.is_infinity() {
            WipedCell(c.identity())
        } else {
            WipedCell(c.mul(&pp, &kr.0, Some(&blind.0)))
        };
        acc = WipedCell(c.add(&acc.0, &t.0));
    }
    // Fault countermeasure: the result must be on the curve (true for the
    // identity as well).
    if c.on_curve_proj(&acc.0) == 0 && c.fp.is_zero(&acc.0.z) == 0 {
        return Err(Error::FaultDetected);
    }
    let flen = curve.field_len();
    Ok(match c.to_affine(&acc.0) {
        None => EcPoint::infinity(curve),
        Some((x, y)) => {
            let (x, y) = (Wiped::new(x), Wiped::new(y));
            EcPoint {
                curve,
                xy: Some((store(&x.0, flen), store(&y.0, flen))),
            }
        }
    })
}

/// `g·G + m·Q` on `curve` (`EC_POINT_mul`): each term is optional; with
/// neither, the point at infinity. Scalars are reduced modulo `n` (sign
/// included), in constant time.
///
/// # Errors
///
/// [`Error::InvalidInput`] if `Q` is on another curve;
/// [`Error::FaultDetected`] on a computation fault; random generator
/// errors.
pub fn mul_add(
    curve: EcCurve,
    g: Option<Scalar<'_>>,
    q: Option<(&EcPoint, Scalar<'_>)>,
) -> Result<EcPoint, Error> {
    crate::selftest::gate(crate::selftest::Family::Ec)?;
    with_curve!(curve, c => mul_add_on(c, curve, g, q))
}

/// Validates a private scalar for `curve`: `1 ≤ d < n` (constant time).
///
/// # Errors
///
/// [`Error::InvalidInput`] otherwise.
pub fn check_private_scalar(curve: EcCurve, d: &[u8]) -> Result<(), Error> {
    with_curve!(curve, c => {
        let nl = c.params.n.len();
        let words = d.len().div_ceil(8).max(nl);
        let mut dl = crate::secret::SecretLimbs::zeroed(words);
        load_be_ct(d, &mut dl);
        // d < n: limbs beyond n must be zero and the low part below n.
        let high = dl.get(nl..).map_or(0, |h| h.iter().fold(0, |a, &w| a | w));
        let low = dl.get(..nl).unwrap_or(&[]);
        let ok = !zero_mask(low) & bigint::lt_mask(low, &c.params.n) & !mask_nonzero(high);
        if ok == 0 { Err(Error::InvalidInput) } else { Ok(()) }
    })
}

/// Order `n` of `curve` (big-endian, scalar size).
#[must_use]
pub fn order(curve: EcCurve) -> Vec<u8> {
    let len = curve.scalar_len();
    with_curve!(curve, c => store(&c.params.n, len))
}

/// Prime `p`, coefficients `a`, `b` of `curve` (big-endian, field size).
#[must_use]
pub fn field_params(curve: EcCurve) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let len = curve.field_len();
    with_curve!(curve, c => {
        let mut a = c.params.p;
        // a = p − 3 for every curve of the base.
        sub_assign(&mut a, &[3]);
        (store(&c.params.p, len), store(&a, len), store(&c.params.b, len))
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn s(m: &[u8]) -> Scalar<'_> {
        Scalar {
            magnitude: m,
            negative: false,
        }
    }

    /// After an ECDH and a signature, the stack holds no word of the private
    /// scalar nor of the shared secret.
    #[test]
    fn private_operations_leave_no_secret_on_the_stack() {
        use crate::ec::{EcPrivateKey, EcdsaNonce};
        for curve in [EcCurve::P256, EcCurve::P384] {
            let k = EcPrivateKey::generate(curve).unwrap();
            let peer = EcPrivateKey::generate(curve).unwrap().public_key().clone();
            let left = crate::sys::stack_probe::residue(|| {
                assert!(k.ecdh(&peer).is_ok());
                assert!(k.sign(&[7; 32], EcdsaNonce::Random).is_ok());
            });
            let ss = k.ecdh(&peer).unwrap();
            let words = ss.expose_secret().as_chunks::<8>().0;
            let found = [
                k.d.iter().filter(|w| left.contains(w)).count(),
                words
                    .iter()
                    .filter(|w| left.contains(&u64::from_be_bytes(**w)))
                    .count(),
                words
                    .iter()
                    .filter(|w| left.contains(&u64::from_le_bytes(**w)))
                    .count(),
            ];
            assert_eq!(found, [0; 3], "{curve:?}: d, x, x (bytes)");
        }
    }

    #[test]
    fn generator_multiples() {
        for curve in [EcCurve::P256, EcCurve::P384] {
            let g = EcPoint::generator(curve);
            assert_eq!(mul_add(curve, Some(s(&[1])), None).unwrap(), g);
            // 0·G and n·G are the point at infinity.
            assert!(mul_add(curve, Some(s(&[0])), None).unwrap().is_infinity());
            let n = order(curve);
            assert!(mul_add(curve, Some(s(&n)), None).unwrap().is_infinity());
            // (n + 1)·G = G, (−1)·G = −G.
            let mut n1 = vec![0u8];
            n1.extend_from_slice(&n);
            let last = n1.len() - 1;
            n1[last] += 1;
            assert_eq!(mul_add(curve, Some(s(&n1)), None).unwrap(), g);
            let neg = mul_add(
                curve,
                Some(Scalar {
                    magnitude: &[1],
                    negative: true,
                }),
                None,
            )
            .unwrap();
            let (gx, gy) = g.affine().unwrap();
            let (nx, ny) = neg.affine().unwrap();
            assert_eq!(gx, nx);
            assert_ne!(gy, ny);
            // Public key: same as EcPrivateKey.
            let k = super::super::EcPrivateKey::from_bytes(curve, &[7; 20]).unwrap();
            let p = mul_add(curve, Some(s(&[7; 20])), None).unwrap();
            assert_eq!(p, EcPoint::from_public_key(k.public_key()));
        }
    }

    #[test]
    fn mul_add_matches_sum() {
        let curve = EcCurve::P256;
        let g = EcPoint::generator(curve);
        // 3·G + 5·G = 8·G; 2·G + (−2)·G = O.
        let a = mul_add(curve, Some(s(&[3])), Some((&g, s(&[5])))).unwrap();
        assert_eq!(a, mul_add(curve, Some(s(&[8])), None).unwrap());
        let z = mul_add(
            curve,
            Some(s(&[2])),
            Some((
                &g,
                Scalar {
                    magnitude: &[2],
                    negative: true,
                },
            )),
        )
        .unwrap();
        assert!(z.is_infinity());
        // Neither term: infinity; m·O = O.
        assert!(mul_add(curve, None, None).unwrap().is_infinity());
        let o = EcPoint::infinity(curve);
        assert!(
            mul_add(curve, None, Some((&o, s(&[9]))))
                .unwrap()
                .is_infinity()
        );
        // Q of another curve: refused.
        let g384 = EcPoint::generator(EcCurve::P384);
        assert!(mul_add(curve, None, Some((&g384, s(&[1])))).is_err());
    }

    #[test]
    fn encodings_round_trip() {
        for curve in [EcCurve::P256, EcCurve::P384] {
            let p = mul_add(curve, Some(s(&[0x42; 9])), None).unwrap();
            for form in [
                PointForm::Compressed,
                PointForm::Uncompressed,
                PointForm::Hybrid,
            ] {
                let enc = p.to_sec1(form);
                assert_eq!(EcPoint::from_sec1(curve, &enc).unwrap(), p);
            }
            let (x, y) = p.affine().unwrap();
            assert_eq!(EcPoint::from_affine(curve, x, y).unwrap(), p);
            let mut bad = y.to_vec();
            bad[0] ^= 1;
            assert!(EcPoint::from_affine(curve, x, &bad).is_err());
            assert_eq!(EcPoint::infinity(curve).to_sec1(PointForm::Compressed), [0]);
            assert!(EcPoint::from_sec1(curve, &[0]).unwrap().is_infinity());
            assert!(EcPoint::from_sec1(curve, &[4, 1, 2]).is_err());
        }
    }

    #[test]
    fn scalar_reduction() {
        let curve = EcCurve::P256;
        let n = order(curve);
        assert!(check_private_scalar(curve, &[1]).is_ok());
        assert!(check_private_scalar(curve, &[0]).is_err());
        assert!(check_private_scalar(curve, &n).is_err());
        let mut nm1 = n.clone();
        let last = nm1.len() - 1;
        nm1[last] -= 1;
        assert!(check_private_scalar(curve, &nm1).is_ok());
        let mut long = vec![0u8; 8];
        long.extend_from_slice(&nm1);
        assert!(check_private_scalar(curve, &long).is_ok());
        let mut big = vec![1u8];
        big.extend_from_slice(&[0; 32]);
        assert!(check_private_scalar(curve, &big).is_err());
        let (p, a, b) = field_params(curve);
        assert_eq!(p.len(), 32);
        assert_eq!(a[31], p[31] - 3);
        assert_eq!(b[0], 0x5a);
    }
}
