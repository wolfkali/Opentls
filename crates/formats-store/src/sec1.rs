//! SEC 1 v2 §C.4 / RFC 5915 : `ECPrivateKey`.
//!
//! ```text
//! ECPrivateKey ::= SEQUENCE {
//!   version        INTEGER { ecPrivkeyVer1(1) },
//!   privateKey     OCTET STRING,
//!   parameters [0] ECParameters {{ NamedCurve }} OPTIONAL,
//!   publicKey  [1] BIT STRING OPTIONAL }
//! ```
//!
//! - Only **named** curves are accepted: explicit parameters
//!   would allow importing an arbitrary, weak or
//!   trapdoored curve (CLAUDE.md §0.2, decisions.md §1.9); they are refused
//!   ([`Error::UnsupportedParameters`]).
//! - If the public key is attached, it is validated then compared with
//!   `d·G` (`EC_KEY_check_key`): an inconsistent pair is refused.
//! - Writing as in OpenSSL: scalar on the size of the order, uncompressed
//!   point; `[0]` present in the "traditional" form
//!   (`EC PRIVATE KEY`), omitted in PKCS#8 (the curve is already in
//!   the `AlgorithmIdentifier`).
//!
//! Validation: module tests; `tests/key_oracles.rs` (OpenSSL EC keys
//! in PKCS#8 and traditional form, byte for byte).

use crypto_core::ec::{EcCurve, EcPrivateKey, EcPublicKey};
use crypto_core::secret::SecretBytes;

use crate::Error;
use crate::der::{
    self, BitStringOctets, Constructed, Encode, OctetString, Reader, SmallUint, Tag, Writer,
};
use crate::key::{curve_from_oid, curve_oid};
use crate::oid::Oid;

/// Reads `ECPrivateKey`. `curve` is the curve given by the envelope
/// (PKCS#8); if `[0]` is also present, both must match.
///
/// # Errors
///
/// Invalid DER, version ≠ 1 or mismatched curves
/// ([`Error::InvalidKey`]), absent or explicit curve
/// ([`Error::UnsupportedParameters`]), scalar or pair refused by
/// `crypto-core`.
pub fn decode_private(der: &[u8], curve: Option<EcCurve>) -> Result<EcPrivateKey, Error> {
    let mut r = Reader::new(der);
    let mut s = r.sequence()?;
    if s.u64()? != 1 {
        return Err(Error::InvalidKey);
    }
    let d = s.octet_string()?;
    let inner_curve = match s.explicit(0)? {
        Some(mut p) => {
            if p.peek_tag() != Some(Tag::OID) {
                return Err(Error::UnsupportedParameters);
            }
            let c = curve_from_oid(p.oid()?)?;
            p.finish()?;
            Some(c)
        }
        None => None,
    };
    let public = match s.explicit(1)? {
        Some(mut p) => {
            let bits = p.bit_string()?;
            p.finish()?;
            Some(bits.as_octets().ok_or(Error::InvalidKey)?)
        }
        None => None,
    };
    s.finish()?;
    r.finish()?;
    let curve = match (curve, inner_curve) {
        (Some(a), Some(b)) if a != b => return Err(Error::InvalidKey),
        (Some(c), _) | (None, Some(c)) => c,
        (None, None) => return Err(Error::UnsupportedParameters),
    };
    match public {
        Some(pt) => {
            let q = EcPublicKey::from_sec1(curve, pt)?;
            EcPrivateKey::from_parts(curve, d, &q).map_err(|_| Error::InvalidKey)
        }
        None => Ok(EcPrivateKey::from_bytes(curve, d)?),
    }
}

/// Encoder of `ECPrivateKey`.
pub(crate) struct PrivateDer {
    /// Scalar on the size of the order.
    d: SecretBytes,
    /// Uncompressed public point.
    q: Vec<u8>,
    /// Curve OID to attach as `[0]`, if applicable.
    params: Option<Oid>,
}

impl PrivateDer {
    /// Prepares the encoding; `with_params` adds `[0] namedCurve`.
    pub(crate) fn new(key: &EcPrivateKey, with_params: bool) -> Self {
        let curve = key.public_key().curve();
        Self {
            d: key.d(),
            q: key.public_key().to_sec1(false),
            params: if with_params {
                Some(curve_oid(curve))
            } else {
                None
            },
        }
    }

    /// Builds the encoding tree and applies `f` to it.
    fn with<R>(&self, f: impl FnOnce(&dyn Encode) -> R) -> R {
        let version = SmallUint(1);
        let d = OctetString(self.d.expose_secret());
        let bits = BitStringOctets(&self.q);
        let public = Constructed {
            tag: Tag::context(1, true),
            items: &[&bits],
        };
        let oid = self.params.unwrap_or(crate::oid::PRIME256V1);
        let params = Constructed {
            tag: Tag::context(0, true),
            items: &[&oid],
        };
        let mut items: Vec<&dyn Encode> = vec![&version, &d];
        if self.params.is_some() {
            items.push(&params);
        }
        items.push(&public);
        f(&Constructed {
            tag: Tag::SEQUENCE,
            items: &items,
        })
    }
}

impl Encode for PrivateDer {
    fn encoded_len(&self) -> Result<usize, Error> {
        self.with(|e| e.encoded_len())
    }
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        self.with(|e| e.encode(w))
    }
}

/// Encodes `ECPrivateKey` into protected memory; `with_params`: traditional
/// form (`EC PRIVATE KEY`) with `[0] namedCurve`.
///
/// # Errors
///
/// Encoding error (size).
pub fn encode_private(key: &EcPrivateKey, with_params: bool) -> Result<SecretBytes, Error> {
    der::to_secret(&PrivateDer::new(key, with_params))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Round trip on the base curves, with and without `[0]`.
    #[test]
    fn round_trip_all_curves() {
        for curve in [EcCurve::P256, EcCurve::P384] {
            let key = EcPrivateKey::generate(curve).unwrap();
            let trad = encode_private(&key, true).unwrap();
            let back = decode_private(trad.expose_secret(), None).unwrap();
            assert!(back.d().ct_eq(key.d().expose_secret()));
            let bare = encode_private(&key, false).unwrap();
            assert!(decode_private(bare.expose_secret(), None).is_err());
            let back = decode_private(bare.expose_secret(), Some(curve)).unwrap();
            assert_eq!(back.public_key(), key.public_key());
        }
    }

    /// Mismatched curves and public key of another key refused.
    #[test]
    fn rejects_inconsistent_keys() {
        let a = EcPrivateKey::generate(EcCurve::P256).unwrap();
        let b = EcPrivateKey::generate(EcCurve::P256).unwrap();
        let trad = encode_private(&a, true).unwrap();
        assert_eq!(
            decode_private(trad.expose_secret(), Some(EcCurve::P384)).err(),
            Some(Error::InvalidKey)
        );
        // Public key of `b` grafted onto the scalar of `a`.
        let mut mixed = trad.expose_secret().to_vec();
        let qa = a.public_key().to_sec1(false);
        let qb = b.public_key().to_sec1(false);
        let at = mixed.len() - qa.len();
        mixed.truncate(at);
        mixed.extend_from_slice(&qb);
        assert_eq!(decode_private(&mixed, None).err(), Some(Error::InvalidKey));
    }
}
