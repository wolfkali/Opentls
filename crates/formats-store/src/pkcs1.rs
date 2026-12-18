//! PKCS#1 (RFC 8017 appendix A.1): two-prime `RSAPublicKey` and
//! `RSAPrivateKey`.
//!
//! - Reading: strict DER, version 0. A multi-prime key (version 1,
//!   `otherPrimeInfos`) is refused (`Prohibited`: multi-prime RSA
//!   removed, `docs/specs/decisions.md` §1.12). A key whose `p` and `q` are zero (minimal
//!   form `n, e, d` written by some tools) is imported without CRT.
//!   The size and consistency rules are those of `crypto-core`
//!   (`RsaPrivateKey::new`, RSA < 2048 bits refused by §1.9).
//! - Writing: identical to OpenSSL's `i2d_RSAPrivateKey`, directly into
//!   protected memory ([`SecretBytes`]); the secret components are
//!   never copied outside the `crypto-core` containers.
//!
//! Validation: module tests; `tests/key_oracles.rs` (keys from `openssl
//! genpkey` read back then rewritten byte for byte, `pkey -traditional`;
//! three-prime keys refused).

use crypto_core::rsa::{RsaCrtComponents, RsaPrivateKey, RsaPublicKey};
use crypto_core::secret::SecretBytes;

use crate::Error;
use crate::der::{self, Constructed, Encode, Reader, SmallUint, Tag, UintBytes, Writer};

/// Reads `RSAPublicKey ::= SEQUENCE { modulus, publicExponent }`.
///
/// # Errors
///
/// Invalid DER or key refused by `crypto-core`.
pub fn decode_public(der: &[u8]) -> Result<RsaPublicKey, Error> {
    let mut r = Reader::new(der);
    let mut s = r.sequence()?;
    let n = s.uint()?;
    let e = s.uint()?;
    s.finish()?;
    r.finish()?;
    Ok(RsaPublicKey::new(n, e)?)
}

/// Encoder of `RSAPublicKey`.
pub(crate) struct PublicDer {
    /// Modulus.
    n: Vec<u8>,
    /// Public exponent.
    e: Vec<u8>,
}

impl PublicDer {
    /// Prepares the encoding of `key`.
    pub(crate) fn new(key: &RsaPublicKey) -> Self {
        Self {
            n: key.n(),
            e: key.e(),
        }
    }
}

impl Encode for PublicDer {
    fn encoded_len(&self) -> Result<usize, Error> {
        Constructed {
            tag: Tag::SEQUENCE,
            items: &[&UintBytes(&self.n), &UintBytes(&self.e)],
        }
        .encoded_len()
    }
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        Constructed {
            tag: Tag::SEQUENCE,
            items: &[&UintBytes(&self.n), &UintBytes(&self.e)],
        }
        .encode(w)
    }
}

/// Encodes `RSAPublicKey`.
///
/// # Errors
///
/// Encoding error (size).
pub fn encode_public(key: &RsaPublicKey) -> Result<Vec<u8>, Error> {
    der::to_vec(&PublicDer::new(key))
}

/// Reads `RSAPrivateKey` and imports the key.
///
/// # Errors
///
/// Invalid DER, inconsistent version ([`Error::InvalidKey`]) or key
/// refused by `crypto-core`.
pub fn decode_private(der: &[u8]) -> Result<RsaPrivateKey, Error> {
    let mut r = Reader::new(der);
    let mut s = r.sequence()?;
    let version = s.u64()?;
    let n = s.uint()?;
    let e = s.uint()?;
    let d = s.uint()?;
    let p = s.uint()?;
    let q = s.uint()?;
    let dp = s.uint()?;
    let dq = s.uint()?;
    let qinv = s.uint()?;
    if version == 1 || !s.is_empty() {
        // `otherPrimeInfos`: multi-prime RSA removed (§1.12).
        crypto_core::policy::check_name("RSA-MULTIPRIME")?;
        return Err(Error::InvalidKey);
    }
    s.finish()?;
    r.finish()?;
    if version != 0 {
        return Err(Error::InvalidKey);
    }
    let crt = if p == [0] && q == [0] {
        None
    } else {
        Some(RsaCrtComponents { p, q, dp, dq, qinv })
    };
    Ok(RsaPrivateKey::new(n, e, d, crt)?)
}

/// Encoder of `RSAPrivateKey` (components in secret containers).
pub(crate) struct PrivateDer {
    /// Modulus.
    n: Vec<u8>,
    /// Public exponent.
    e: Vec<u8>,
    /// Private exponent.
    d: SecretBytes,
    /// `p, q, dP, dQ, qInv` (zeros if the key has no CRT, as in
    /// OpenSSL).
    crt: Option<[SecretBytes; 5]>,
}

impl PrivateDer {
    /// Prepares the encoding of `key`.
    pub(crate) fn new(key: &RsaPrivateKey) -> Self {
        let public = key.public_key();
        Self {
            n: public.n(),
            e: public.e(),
            d: key.d(),
            crt: key.crt_components(),
        }
    }

    /// Builds the encoding tree and applies `f` to it.
    fn with<R>(&self, f: impl FnOnce(&dyn Encode) -> R) -> R {
        let zero = [0u8];
        let crt: [&[u8]; 5] = match &self.crt {
            Some([p, q, dp, dq, qi]) => [
                p.expose_secret(),
                q.expose_secret(),
                dp.expose_secret(),
                dq.expose_secret(),
                qi.expose_secret(),
            ],
            None => [&zero; 5],
        };
        let version = SmallUint(0);
        let n = UintBytes(&self.n);
        let e = UintBytes(&self.e);
        let d = UintBytes(self.d.expose_secret());
        let [p, q, dp, dq, qi] = crt.map(UintBytes);
        let items: [&dyn Encode; 9] = [&version, &n, &e, &d, &p, &q, &dp, &dq, &qi];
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

/// Encodes `RSAPrivateKey` directly into protected memory.
///
/// # Errors
///
/// Encoding error (size).
pub fn encode_private(key: &RsaPrivateKey) -> Result<SecretBytes, Error> {
    der::to_secret(&PrivateDer::new(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A generated key is written, read back and rewritten identically.
    #[test]
    fn round_trip_generated_key() {
        let key = RsaPrivateKey::generate(2048, &[1, 0, 1]).unwrap();
        let der = encode_private(&key).unwrap();
        let back = decode_private(der.expose_secret()).unwrap();
        assert!(encode_private(&back).unwrap().ct_eq(der.expose_secret()));
        let pubder = encode_public(key.public_key()).unwrap();
        let pk = decode_public(&pubder).unwrap();
        assert_eq!(encode_public(&pk).unwrap(), pubder);
    }

    /// Version 1 (multi-prime): `Prohibited` (§1.12); other unknown
    /// version: `InvalidKey`.
    #[test]
    fn version_must_be_two_prime() {
        let key = RsaPrivateKey::generate(2048, &[1, 0, 1]).unwrap();
        let der = encode_private(&key).unwrap();
        let with_version = |v: u8| {
            let mut bad = der.expose_secret().to_vec();
            // SEQUENCE (4 header bytes) then INTEGER 0: 02 01 00.
            assert_eq!(bad.get(4..7), Some(&[2u8, 1, 0][..]));
            if let Some(x) = bad.get_mut(6) {
                *x = v;
            }
            decode_private(&bad)
        };
        assert!(matches!(
            with_version(1),
            Err(Error::Crypto(crypto_core::Error::Prohibited { .. }))
        ));
        assert_eq!(with_version(2).err(), Some(Error::InvalidKey));
    }
}
