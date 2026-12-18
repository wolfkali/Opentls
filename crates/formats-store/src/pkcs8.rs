//! Plaintext PKCS#8: `PrivateKeyInfo` (RFC 5208) and `OneAsymmetricKey`
//! (RFC 5958, version 2 with attached public key).
//!
//! ```text
//! OneAsymmetricKey ::= SEQUENCE {
//!   version                   INTEGER { v1(0), v2(1) },
//!   privateKeyAlgorithm       AlgorithmIdentifier,
//!   privateKey                OCTET STRING,
//!   attributes            [0] IMPLICIT Attributes OPTIONAL,
//!   publicKey             [1] IMPLICIT BIT STRING OPTIONAL }
//! ```
//!
//! - Reading: v1 or v2; `[1]` requires v2 (RFC 5958 §2). Attributes are
//!   ignored (OpenSSL does not use them for keys). The attached public
//!   key is compared, in [`crate::key`], with the one derived from
//!   the private key.
//! - Writing: v1 without attributes or public key, like OpenSSL's
//!   `i2d_PKCS8_PRIV_KEY_INFO`, in a single write into
//!   protected memory (the inner DER of the key is written in place in
//!   the OCTET STRING, with no intermediate copy).
//!
//! Encryption (`EncryptedPrivateKeyInfo`, PBES2) lives in [`crate::pkcs5`].
//!
//! Validation: module tests; `tests/key_oracles.rs`.

use core::fmt;

use crypto_core::secret::SecretBytes;

use crate::Error;
use crate::der::{self, BitString, Constructed, Encode, Reader, SmallUint, Tag, Wrapped};
use crate::spki::{AlgId, AlgorithmIdentifier};

/// `PrivateKeyInfo` / `OneAsymmetricKey` read (views into the input).
#[derive(Clone, Copy)]
pub struct PrivateKeyInfo<'a> {
    /// Version (0 = v1, 1 = v2).
    pub version: u64,
    /// Algorithm and parameters.
    pub algorithm: AlgorithmIdentifier<'a>,
    /// Content of `privateKey` (secret).
    pub private_key: &'a [u8],
    /// Attached public key (v2).
    pub public_key: Option<BitString<'a>>,
}

impl fmt::Debug for PrivateKeyInfo<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PrivateKeyInfo(v{}, {:?}, public = {})",
            self.version + 1,
            self.algorithm,
            self.public_key.is_some()
        )
    }
}

impl<'a> PrivateKeyInfo<'a> {
    /// Parses a DER containing exactly one `PrivateKeyInfo`.
    ///
    /// # Errors
    ///
    /// Invalid DER; version other than 0 or 1, or attached public key in
    /// v1 ([`Error::InvalidKey`]).
    pub fn parse(der: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(der);
        let mut s = r.sequence()?;
        let version = s.u64()?;
        if version > 1 {
            return Err(Error::InvalidKey);
        }
        let algorithm = AlgorithmIdentifier::read(&mut s)?;
        let private_key = s.octet_string()?;
        // Attributes ignored (only their form is checked by the reader).
        s.read_optional(Tag::context(0, true))?;
        let public_key = match s.read_optional(Tag::context(1, false))? {
            Some(t) => Some(t.as_bit_string()?),
            None => None,
        };
        s.finish()?;
        r.finish()?;
        if public_key.is_some() && version != 1 {
            return Err(Error::InvalidKey);
        }
        Ok(Self {
            version,
            algorithm,
            private_key,
            public_key,
        })
    }
}

/// Encodes a v1 `PrivateKeyInfo`: `algorithm` and the content of
/// `privateKey`, written in place.
///
/// # Errors
///
/// Encoding error (size).
pub fn encode(algorithm: &AlgId<'_>, private_key: &dyn Encode) -> Result<SecretBytes, Error> {
    let version = SmallUint(0);
    let wrapped = Wrapped {
        tag: Tag::OCTET_STRING,
        inner: private_key,
    };
    der::to_secret(&Constructed {
        tag: Tag::SEQUENCE,
        items: &[&version, algorithm, &wrapped],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::{OctetString, Raw};
    use crate::oid;
    use crate::spki::AlgParams;

    /// v1 written then read back; v2 with public key and attributes read back.
    #[test]
    fn v1_and_v2() {
        let alg = AlgId {
            oid: oid::ED25519,
            params: AlgParams::Absent,
        };
        let seed = [9u8; 32];
        let der = encode(&alg, &OctetString(&seed)).unwrap();
        let info = PrivateKeyInfo::parse(der.expose_secret()).unwrap();
        assert_eq!(info.version, 0);
        assert_eq!(info.algorithm.oid, oid::ED25519);
        assert_eq!(info.private_key.get(2..), Some(&seed[..]));
        assert!(info.public_key.is_none());

        // v2: attributes [0] (empty SET) and [1] public key.
        let mut body = vec![0x02, 0x01, 0x01];
        body.extend(der::to_vec(&alg).unwrap());
        body.extend(der::to_vec(&der::OctetString(&[4, 32])).unwrap());
        body.extend([0xA0, 0x00, 0x81, 0x03, 0x00, 0xAA, 0xBB]);
        let v2 = der::to_vec(&Constructed {
            tag: Tag::SEQUENCE,
            items: &[&Raw(&body)],
        })
        .unwrap();
        let info = PrivateKeyInfo::parse(&v2).unwrap();
        assert_eq!(info.version, 1);
        assert_eq!(
            info.public_key.and_then(|b| b.as_octets()),
            Some(&[0xAA, 0xBB][..])
        );

        // Same structure announced as v1: refused.
        let mut v1 = v2.clone();
        if let Some(b) = v1.get_mut(4) {
            *b = 0;
        }
        assert_eq!(PrivateKeyInfo::parse(&v1).err(), Some(Error::InvalidKey));
    }
}
