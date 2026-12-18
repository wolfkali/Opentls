//! `AlgorithmIdentifier` and `SubjectPublicKeyInfo` (RFC 5280 §4.1.1.2 and
//! §4.1.2.7).
//!
//! This module knows only the **structure**; interpretation of the
//! algorithms and import into `crypto-core` are in [`crate::key`].
//!
//! Validation: module tests; `tests/key_oracles.rs` (SPKIs of every
//! family read back then rewritten identically to `openssl pkey -pubout`).

use core::fmt;

use crate::der::{BitString, Encode, Reader, Tag, Tlv, Writer, tlv_len};
use crate::oid::{ObjectIdentifier, Oid};
use crate::{Asn1Error, Error};

/// `AlgorithmIdentifier` read: OID and optional raw parameters.
#[derive(Clone, Copy)]
pub struct AlgorithmIdentifier<'a> {
    /// Algorithm.
    pub oid: ObjectIdentifier<'a>,
    /// Parameters (complete DER element), absent if omitted.
    pub params: Option<Tlv<'a>>,
}

impl fmt::Debug for AlgorithmIdentifier<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "AlgorithmIdentifier({}, params = {})",
            self.oid,
            self.params.is_some()
        )
    }
}

impl<'a> AlgorithmIdentifier<'a> {
    /// Reads an `AlgorithmIdentifier` (SEQUENCE { OID, ANY OPTIONAL }).
    ///
    /// # Errors
    ///
    /// Invalid encoding or more than one parameter element.
    pub fn read(r: &mut Reader<'a>) -> Result<Self, Error> {
        let mut s = r.sequence()?;
        let oid = s.oid()?;
        let params = if s.is_empty() {
            None
        } else {
            Some(s.read_tlv()?)
        };
        s.finish()?;
        Ok(Self { oid, params })
    }

    /// True if the parameters are absent.
    #[must_use]
    pub const fn params_absent(&self) -> bool {
        self.params.is_none()
    }

    /// True if the parameters are absent or NULL (RSA: RFC 8017 requires
    /// NULL; OpenSSL also accepts absence when reading).
    #[must_use]
    pub fn params_absent_or_null(&self) -> bool {
        self.params
            .is_none_or(|t| t.tag == Tag::NULL && t.value.is_empty())
    }
}

/// `SubjectPublicKeyInfo` read.
#[derive(Clone, Copy)]
pub struct SubjectPublicKeyInfo<'a> {
    /// Algorithm and parameters.
    pub algorithm: AlgorithmIdentifier<'a>,
    /// Public key (validated BIT STRING).
    pub public_key: BitString<'a>,
}

impl fmt::Debug for SubjectPublicKeyInfo<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SubjectPublicKeyInfo({:?})", self.algorithm)
    }
}

impl<'a> SubjectPublicKeyInfo<'a> {
    /// Reads an SPKI from a reader (element of an enclosing structure,
    /// such as a certificate).
    ///
    /// # Errors
    ///
    /// Invalid encoding.
    pub fn read(r: &mut Reader<'a>) -> Result<Self, Error> {
        let mut s = r.sequence()?;
        let algorithm = AlgorithmIdentifier::read(&mut s)?;
        let public_key = s.bit_string()?;
        s.finish()?;
        Ok(Self {
            algorithm,
            public_key,
        })
    }

    /// Parses a DER containing exactly one SPKI.
    ///
    /// # Errors
    ///
    /// Invalid encoding or trailing data.
    pub fn parse(der: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(der);
        let spki = Self::read(&mut r)?;
        r.finish()?;
        Ok(spki)
    }

    /// Public key bytes; error if the BIT STRING does not have a
    /// whole number of bytes (every known key has one).
    ///
    /// # Errors
    ///
    /// [`Asn1Error::InvalidBitString`].
    pub fn key_bytes(&self) -> Result<&'a [u8], Error> {
        self.public_key
            .as_octets()
            .ok_or(Error::asn1(Asn1Error::InvalidBitString, 0))
    }
}

/// Parameters of an `AlgorithmIdentifier` to write.
#[derive(Clone, Copy)]
pub enum AlgParams<'a> {
    /// Absent (EdDSA, X25519, PQC, unrestricted RSASSA-PSS).
    Absent,
    /// NULL (rsaEncryption).
    Null,
    /// Encoded value (curve OID, DH parameters, PSS parameters).
    Der(&'a dyn Encode),
}

/// `AlgorithmIdentifier` to write.
#[derive(Clone, Copy)]
pub struct AlgId<'a> {
    /// Algorithm.
    pub oid: Oid,
    /// Parameters.
    pub params: AlgParams<'a>,
}

impl AlgId<'_> {
    /// Content length of the SEQUENCE.
    fn content_len(&self) -> Result<usize, Error> {
        let p = match self.params {
            AlgParams::Absent => 0,
            AlgParams::Null => 2,
            AlgParams::Der(e) => e.encoded_len()?,
        };
        self.oid
            .encoded_len()?
            .checked_add(p)
            .ok_or(Error::TooLarge)
    }
}

impl Encode for AlgId<'_> {
    fn encoded_len(&self) -> Result<usize, Error> {
        tlv_len(self.content_len()?)
    }
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.header(Tag::SEQUENCE, self.content_len()?)?;
        self.oid.encode(w)?;
        match self.params {
            AlgParams::Absent => Ok(()),
            AlgParams::Null => crate::der::Null.encode(w),
            AlgParams::Der(e) => e.encode(w),
        }
    }
}

/// Encodes an SPKI: `algorithm` and the public key bytes.
///
/// # Errors
///
/// Encoding error (size).
pub fn encode(algorithm: &AlgId<'_>, key: &[u8]) -> Result<Vec<u8>, Error> {
    let bits = crate::der::BitStringOctets(key);
    crate::der::to_vec(&crate::der::Constructed {
        tag: Tag::SEQUENCE,
        items: &[algorithm, &bits],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oid;

    /// Writing then reading back, parameters absent, NULL or OID.
    #[test]
    fn round_trip() {
        for params in [
            AlgParams::Absent,
            AlgParams::Null,
            AlgParams::Der(&oid::PRIME256V1),
        ] {
            let alg = AlgId {
                oid: oid::EC_PUBLIC_KEY,
                params,
            };
            let der = encode(&alg, &[4, 1, 2]).unwrap();
            let spki = SubjectPublicKeyInfo::parse(&der).unwrap();
            assert_eq!(spki.algorithm.oid, oid::EC_PUBLIC_KEY);
            assert_eq!(spki.key_bytes().unwrap(), [4, 1, 2]);
            match params {
                AlgParams::Absent => assert!(spki.algorithm.params_absent()),
                AlgParams::Null => assert!(spki.algorithm.params_absent_or_null()),
                AlgParams::Der(_) => {
                    let t = spki.algorithm.params.unwrap();
                    assert_eq!(t.as_oid().unwrap(), oid::PRIME256V1);
                }
            }
        }
    }

    /// Multiple parameters and trailing data refused.
    #[test]
    fn rejects() {
        // SEQUENCE { SEQUENCE { OID, NULL, NULL }, BIT STRING }
        let bad = [
            0x30, 0x0E, 0x30, 0x09, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x05, 0x00, 0x05, 0x00, 0x03,
            0x01, 0x00,
        ];
        assert!(SubjectPublicKeyInfo::parse(&bad).is_err());
        let alg = AlgId {
            oid: oid::ED25519,
            params: AlgParams::Absent,
        };
        let mut der = encode(&alg, &[0; 32]).unwrap();
        der.push(0);
        assert!(SubjectPublicKeyInfo::parse(&der).is_err());
    }
}
