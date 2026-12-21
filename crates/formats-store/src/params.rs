//! Standalone domain parameters: `EC PARAMETERS` (RFC 5480 §2.1.1,
//! SEC 1 §C.2).
//!
//! ```text
//! ECParameters ::= CHOICE { namedCurve OBJECT IDENTIFIER,
//!                           implicitCurve NULL, specifiedCurve ... }
//! ```
//!
//! Observable contract: `openssl ecparam`, `openssl pkeyparam`
//! (OpenSSL 4.0); the output is the curve OID alone, byte for byte
//! that of OpenSSL.
//!
//! ## Guarantees and deviations
//!
//! - **Named** curves of the base only (P-256, P-384); `implicitCurve`
//!   and `specifiedCurve` are refused ([`Error::UnsupportedParameters`]):
//!   explicit parameters open the door to invalid-curve
//!   attacks (`CLAUDE.md` §0.2).
//! - `DH PARAMETERS` and `X9.42 DH PARAMETERS` are refused (`Prohibited`):
//!   finite-field Diffie-Hellman is removed (`docs/specs/decisions.md`
//!   §1.12).
//! - Public data: no protected-memory or constant-time
//!   requirement.
//!
//! Validation: module tests; `tests/params_oracles.rs` (parameters
//! from `openssl ecparam` read back and rewritten identically; refusal of
//! DH parameters).

use crypto_core::ec::EcCurve;

use crate::Error;
use crate::der::{self, Encode, Reader, Tag};
use crate::key::{self, PrivateKey, PublicKey};
use crate::pem::{self, Label};

/// Domain parameters of a key family.
#[derive(Clone)]
#[non_exhaustive]
pub enum DomainParams {
    /// Named elliptic curve.
    Ec(EcCurve),
}

impl core::fmt::Debug for DomainParams {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Ec(c) => write!(f, "DomainParams::Ec({c:?})"),
        }
    }
}

impl DomainParams {
    /// OpenSSL name of the associated key type (`EC`).
    #[must_use]
    pub const fn algorithm(&self) -> &'static str {
        match self {
            Self::Ec(_) => "EC",
        }
    }

    /// PEM label of the encoded form.
    #[must_use]
    pub const fn pem_label(&self) -> Label<'static> {
        match self {
            Self::Ec(_) => Label::EcParameters,
        }
    }

    /// Reads `ECParameters` (named curve).
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedParameters`] for an unknown curve or
    /// explicit / implicit parameters; `Prohibited` for a removed
    /// curve; invalid DER.
    pub fn ec_from_der(der: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(der);
        let t = r.read_tlv()?;
        r.finish()?;
        if t.tag != Tag::OID {
            return Err(Error::UnsupportedParameters);
        }
        Ok(Self::Ec(key::curve_from_oid(t.as_oid()?)?))
    }

    /// Reads `ECParameters` at the start of `der` (data may follow, as for
    /// `d2i_ECPKParameters`); returns the parameters and the consumed
    /// length. Named curves of the base only.
    ///
    /// # Errors
    ///
    /// As [`DomainParams::ec_from_der`].
    pub fn ec_from_der_prefix(der: &[u8]) -> Result<(Self, usize), Error> {
        let t = Reader::new(der).read_tlv()?;
        Ok((Self::ec_from_der(t.raw)?, t.raw.len()))
    }

    /// Reads the first `EC PARAMETERS` PEM block; other blocks are
    /// ignored (`openssl ecparam -genkey` writes the parameters before the
    /// key). A DH parameter block is refused.
    ///
    /// # Errors
    ///
    /// [`Error::PemNoStartLine`] without a parameter block; `Prohibited`
    /// for DH parameters; errors of [`DomainParams::ec_from_der`].
    pub fn from_pem(text: &[u8]) -> Result<Self, Error> {
        for block in pem::iter(text) {
            let block = block?;
            match block.label() {
                Label::DhParameters | Label::X942DhParameters => {
                    crypto_core::policy::check_name("DH")?;
                    return Err(Error::UnsupportedParameters);
                }
                Label::EcParameters => return Self::ec_from_der(&block.decode_public()?),
                _ => {}
            }
        }
        Err(Error::PemNoStartLine)
    }

    /// DER encoding (OpenSSL form).
    ///
    /// # Errors
    ///
    /// Encoding error (size).
    pub fn to_der(&self) -> Result<Vec<u8>, Error> {
        match self {
            Self::Ec(c) => der::to_vec(&key::curve_oid(*c) as &dyn Encode),
        }
    }

    /// PEM encoding (`openssl pkeyparam`).
    ///
    /// # Errors
    ///
    /// As [`DomainParams::to_der`].
    pub fn to_pem(&self) -> Result<String, Error> {
        pem::encode_public(self.pem_label().as_str(), &self.to_der()?)
    }

    /// Parameters of a public key (`None` for a family without
    /// domain parameters: RSA, EdDSA, X25519/X448, PQC).
    #[must_use]
    pub fn of_public_key(key: &PublicKey) -> Option<Self> {
        match key {
            PublicKey::Ec(k) => Some(Self::Ec(k.curve())),
            _ => None,
        }
    }

    /// Parameters of a private key (`openssl pkey -in key | pkeyparam`).
    #[must_use]
    pub fn of_private_key(key: &PrivateKey) -> Option<Self> {
        Self::of_public_key(&key.public_key())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ec_round_trip_and_refusals() {
        let p = DomainParams::Ec(EcCurve::P256);
        assert_eq!(
            p.to_pem().unwrap(),
            "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n"
        );
        assert!(matches!(
            DomainParams::ec_from_der(&p.to_der().unwrap()).unwrap(),
            DomainParams::Ec(EcCurve::P256)
        ));
        let mut der = p.to_der().unwrap();
        let n = der.len();
        der.push(0x30);
        assert!(matches!(
            DomainParams::ec_from_der_prefix(&der).unwrap(),
            (DomainParams::Ec(EcCurve::P256), m) if m == n
        ));
        // implicitCurve (NULL) and specifiedCurve (SEQUENCE): refused.
        assert_eq!(
            DomainParams::ec_from_der(&[0x05, 0x00]).err(),
            Some(Error::UnsupportedParameters)
        );
        assert_eq!(
            DomainParams::ec_from_der(&[0x30, 0x03, 0x02, 0x01, 0x01]).err(),
            Some(Error::UnsupportedParameters)
        );
        assert_eq!(
            DomainParams::from_pem(b"rien").err(),
            Some(Error::PemNoStartLine)
        );
    }

    /// DH parameters: `Prohibited` refusal (§1.12).
    #[test]
    fn dh_parameters_are_prohibited() {
        let pem = "-----BEGIN DH PARAMETERS-----\nMAYCAQUCAQI=\n-----END DH PARAMETERS-----\n";
        assert!(matches!(
            DomainParams::from_pem(pem.as_bytes()),
            Err(Error::Crypto(crypto_core::Error::Prohibited { .. }))
        ));
    }
}
