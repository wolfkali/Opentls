//! Signature algorithms (`AlgorithmIdentifier`) and signing /
//! verification with the keys of [`crate::key`], for X.509 (`pki-x509`).
//!
//! | Family | OID | Parameters | Signed message |
//! |---|---|---|---|
//! | RSA PKCS#1 v1.5 (RFC 8017) | `sha*WithRSAEncryption`, `RSA-SHA3-*` | NULL (SHA-2), absent (SHA-3) | digest |
//! | RSASSA-PSS (RFC 4055) | `id-RSASSA-PSS` | `RSASSA-PSS-params` | digest |
//! | ECDSA (RFC 5758, SEC 1) | `ecdsa-with-SHA*`, `id-ecdsa-with-sha3-*` | absent | digest, DER `Ecdsa-Sig-Value` |
//! | Ed25519 / Ed448 (RFC 8410) | `id-Ed25519` / `id-Ed448` | absent | message (pure) |
//! | ML-DSA (FIPS 204, RFC 9881) | `id-ml-dsa-*` | absent | message (pure, empty context) |
//! | SLH-DSA (FIPS 205, RFC 9909) | `id-slh-dsa-*` | absent | message (pure, empty context) |
//! | Composite ML-DSA (RFC 10073) | `id-MLDSA*-*` (`1.3.6.1.5.5.7.6.37`–`.53`) | absent | message (empty context) |
//! | FN-DSA (**experimental**, decisions.md §1.36) | provisional private OIDs ([`crate::experimental`]) | absent | message (pure, padded signature) |
//!
//! ## Guarantees and choices (decisions.md §1.1, §1.7, §1.9)
//!
//! - **SHA-1 refused for signatures**, for generation as for verification: it
//!   is not a `DigestAlgorithm` (§1.11), and the OIDs
//!   `sha1WithRSAEncryption` / `ecdsa-with-SHA1` produce the `crypto-core`
//!   `Prohibited` error, not "unknown".
//! - **RSA signature verified after production**: done by
//!   `crypto-core` (fault countermeasure, §1.1).
//! - **ECDSA**: random nonce (as in OpenSSL); `Ecdsa-Sig-Value` read in
//!   strict DER (minimal integers, nothing after), which rules out
//!   encoding malleability.
//! - **PSS**: `trailerField` must be 1; the mask function must
//!   be MGF1; a restricted `RSASSA-PSS` key accepts only its hash
//!   function, its MGF1 and a salt at least as long (RFC 4055 §3.1).
//! - **Matching key and algorithm**: the algorithm family must
//!   be that of the key, otherwise [`Error::UnsupportedParameters`]; for
//!   ML-DSA / SLH-DSA, the parameter set must be that of the key.
//! - SM2 / SM3 are removed (`docs/specs/decisions.md` §1.12).
//!
//! Encodings reproduced from OpenSSL 4.0: PSS parameters with `NULL` after
//! the hash OID, salt omitted if it is 20.
//!
//! Validation: module tests (round trip per family, refusals);
//! `tests/key_oracles.rs` and `tests/display_oracles.rs` (keys and PSS
//! restrictions produced by OpenSSL).

use crypto_core::curve448::Ed448Variant;
use crypto_core::curve25519::Ed25519Variant;
use crypto_core::digest::{DigestAlgorithm, Hasher};
use crypto_core::ec::EcdsaNonce;
use crypto_core::pqc::{CompositeMlDsaParams, FnDsaParams, MlDsaParams, SlhDsaParams};
use crypto_core::rsa::PssSaltLen;

use crate::Error;
use crate::der::{self, Constructed, Encode, Reader, SmallUint, Tag, UintBytes};
use crate::key::{self, PrivateKey, PublicKey};
use crate::oid::{self, Oid};
use crate::spki::{AlgId, AlgParams, AlgorithmIdentifier};

/// Digests and their OIDs (NIST CSOR). SHA-1 is not among them: it
/// is not a generic digest (`docs/specs/decisions.md` §1.11).
const DIGESTS: [(Oid, DigestAlgorithm); 8] = [
    (oid::SHA256, DigestAlgorithm::Sha256),
    (oid::SHA384, DigestAlgorithm::Sha384),
    (oid::SHA512, DigestAlgorithm::Sha512),
    (oid::SHA3_256, DigestAlgorithm::Sha3_256),
    (oid::SHA3_384, DigestAlgorithm::Sha3_384),
    (oid::SHA3_512, DigestAlgorithm::Sha3_512),
    (oid::SHAKE128, DigestAlgorithm::Shake128),
    (oid::SHAKE256, DigestAlgorithm::Shake256),
];

/// RSA PKCS#1 v1.5: OID and digest.
const RSA_PKCS1: [(Oid, DigestAlgorithm); 6] = [
    (oid::SHA256_WITH_RSA, DigestAlgorithm::Sha256),
    (oid::SHA384_WITH_RSA, DigestAlgorithm::Sha384),
    (oid::SHA512_WITH_RSA, DigestAlgorithm::Sha512),
    (oid::RSA_WITH_SHA3_256, DigestAlgorithm::Sha3_256),
    (oid::RSA_WITH_SHA3_384, DigestAlgorithm::Sha3_384),
    (oid::RSA_WITH_SHA3_512, DigestAlgorithm::Sha3_512),
];

/// ECDSA: OID and digest.
const ECDSA: [(Oid, DigestAlgorithm); 6] = [
    (oid::ECDSA_WITH_SHA256, DigestAlgorithm::Sha256),
    (oid::ECDSA_WITH_SHA384, DigestAlgorithm::Sha384),
    (oid::ECDSA_WITH_SHA512, DigestAlgorithm::Sha512),
    (oid::ECDSA_WITH_SHA3_256, DigestAlgorithm::Sha3_256),
    (oid::ECDSA_WITH_SHA3_384, DigestAlgorithm::Sha3_384),
    (oid::ECDSA_WITH_SHA3_512, DigestAlgorithm::Sha3_512),
];

/// Digest designated by `oid` (parameters absent or NULL).
///
/// # Errors
///
/// [`Error::UnsupportedParameters`] for an unknown digest or
/// unexpected parameters.
pub fn digest_from_algorithm(alg: &AlgorithmIdentifier<'_>) -> Result<DigestAlgorithm, Error> {
    if !alg.params_absent_or_null() {
        return Err(Error::UnsupportedParameters);
    }
    if let Some(md) = key::find(&DIGESTS, alg.oid) {
        return Ok(md);
    }
    // Removed digests (SHA-224, SHA-512/t, SHA3-224; §1.12).
    alg.oid.check_policy()?;
    Err(Error::UnsupportedParameters)
}

/// OID of the digest `md`.
///
/// # Errors
///
/// [`Error::UnsupportedParameters`] for a digest without a retained OID
/// (SHAKE outside the signatures that provide for it…).
pub fn digest_oid(md: DigestAlgorithm) -> Result<Oid, Error> {
    DIGESTS
        .iter()
        .find(|(_, d)| *d == md)
        .map(|(o, _)| *o)
        .ok_or(Error::UnsupportedParameters)
}

/// Retained digest length: native size, or 32 / 64 bytes for
/// SHAKE128 / SHAKE256 (RFC 8702, RFC 8419).
#[must_use]
pub const fn digest_len(md: DigestAlgorithm) -> usize {
    match md {
        DigestAlgorithm::Shake128 => 32,
        DigestAlgorithm::Shake256 => 64,
        _ => md.output_len(),
    }
}

/// Digest of `parts` (concatenated) with `md` ([`digest_len`] bytes).
///
/// # Errors
///
/// `crypto-core` error.
pub fn digest(md: DigestAlgorithm, parts: &[&[u8]]) -> Result<Vec<u8>, Error> {
    let mut h = Hasher::new(md);
    for p in parts {
        h.update(p);
    }
    let mut out = vec![0u8; digest_len(md)];
    if md.is_xof() {
        h.finalize_xof_into(&mut out)?;
    } else {
        h.finalize_into(&mut out)?;
    }
    Ok(out)
}

/// RSASSA-PSS parameters.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PssParams {
    /// Hash function.
    pub digest: DigestAlgorithm,
    /// MGF1 hash function.
    pub mgf1: DigestAlgorithm,
    /// Salt length.
    pub salt_len: usize,
}

impl PssParams {
    /// OpenSSL parameters for `digest`: MGF1 with the same function,
    /// salt of the digest size.
    #[must_use]
    pub const fn for_digest(digest: DigestAlgorithm) -> Self {
        Self {
            digest,
            mgf1: digest,
            salt_len: digest.output_len(),
        }
    }

    /// Reads a `RSASSA-PSS-params` (full DER content, SEQUENCE).
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedParameters`] (MGF other than MGF1, `trailerField`
    /// other than 1, unknown digest); `Prohibited` if the digest or
    /// MGF1 is SHA-1, including via the RFC 4055 default values
    /// (absent field, `docs/specs/decisions.md` §1.11); invalid DER.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(der);
        let mut s = r.sequence()?;
        r.finish()?;
        // Absent field = SHA-1, RFC 4055 default value: refused.
        let sha1_default = || -> Error {
            match crypto_core::policy::check_name("SHA1") {
                Err(e) => Error::Crypto(e),
                Ok(()) => Error::UnsupportedParameters,
            }
        };
        let digest = match s.explicit(0)? {
            Some(mut h) => {
                let d = digest_from_algorithm(&AlgorithmIdentifier::read(&mut h)?)?;
                h.finish()?;
                d
            }
            None => return Err(sha1_default()),
        };
        let mgf1 = match s.explicit(1)? {
            Some(mut m) => {
                let mgf = AlgorithmIdentifier::read(&mut m)?;
                m.finish()?;
                if mgf.oid != oid::MGF1 {
                    return Err(Error::UnsupportedParameters);
                }
                let inner = mgf.params.ok_or(Error::UnsupportedParameters)?;
                let mut ir = Reader::new(inner.raw);
                let d = digest_from_algorithm(&AlgorithmIdentifier::read(&mut ir)?)?;
                ir.finish()?;
                d
            }
            None => return Err(sha1_default()),
        };
        // Default salt: 20 bytes (RFC 4055).
        let mut p = Self {
            digest,
            mgf1,
            salt_len: 20,
        };
        if let Some(mut l) = s.explicit(2)? {
            p.salt_len = usize::try_from(l.u64()?).map_err(|_| Error::UnsupportedParameters)?;
            l.finish()?;
        }
        if let Some(mut t) = s.explicit(3)? {
            if t.u64()? != 1 {
                return Err(Error::UnsupportedParameters);
            }
            t.finish()?;
        }
        s.finish()?;
        Ok(p)
    }

    /// Encodes `RSASSA-PSS-params` the OpenSSL way (hash OID
    /// followed by NULL, salt omitted if it is the default value 20; digest
    /// and MGF1 always explicit, since SHA-1 is never used) and applies
    /// `f`.
    fn with_der<R>(&self, f: impl FnOnce(&dyn Encode) -> R) -> Result<R, Error> {
        let h = AlgId {
            oid: digest_oid(self.digest)?,
            params: AlgParams::Null,
        };
        let mh = AlgId {
            oid: digest_oid(self.mgf1)?,
            params: AlgParams::Null,
        };
        let mgf = AlgId {
            oid: oid::MGF1,
            params: AlgParams::Der(&mh),
        };
        let h0 = Constructed {
            tag: Tag::context(0, true),
            items: &[&h],
        };
        let m1 = Constructed {
            tag: Tag::context(1, true),
            items: &[&mgf],
        };
        let salt = SmallUint(self.salt_len as u64);
        let s2 = Constructed {
            tag: Tag::context(2, true),
            items: &[&salt],
        };
        let mut items: Vec<&dyn Encode> = vec![&h0, &m1];
        if self.salt_len != 20 {
            items.push(&s2);
        }
        Ok(f(&Constructed {
            tag: Tag::SEQUENCE,
            items: &items,
        }))
    }

    /// DER encoding of `RSASSA-PSS-params`.
    ///
    /// # Errors
    ///
    /// Digest without an OID.
    pub fn to_der(&self) -> Result<Vec<u8>, Error> {
        self.with_der(der::to_vec)?
    }
}

/// Signature algorithm.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum SignatureAlgorithm {
    /// RSA PKCS#1 v1.5 with this digest.
    RsaPkcs1(DigestAlgorithm),
    /// RSASSA-PSS.
    RsaPss(PssParams),
    /// ECDSA with this digest.
    Ecdsa(DigestAlgorithm),
    /// Pure Ed25519.
    Ed25519,
    /// Pure Ed448 (empty context).
    Ed448,
    /// Pure ML-DSA (empty context).
    MlDsa(MlDsaParams),
    /// Pure SLH-DSA (empty context).
    SlhDsa(SlhDsaParams),
    /// HSS / LMS (`id-alg-hss-lms-hashsig`, RFC 9802 §7.1), verification
    /// only (decisions.md §1.35).
    Hss,
    /// XMSS (`id-alg-xmss-hashsig`, RFC 9802 §7.2), verification only.
    Xmss,
    /// XMSS^MT (`id-alg-xmssmt-hashsig`, RFC 9802 §7.3), verification only.
    XmssMt,
    /// Composite ML-DSA + classical signature (RFC 10073); empty
    /// application context in X.509 (§5.2).
    CompositeMlDsa(CompositeMlDsaParams),
    /// Pure FN-DSA, **experimental**: provisional private OIDs
    /// ([`crate::experimental`], decisions.md §1.36), not interoperable;
    /// callers refuse it without an explicit opt-in.
    FnDsa(FnDsaParams),
}

impl SignatureAlgorithm {
    /// Interprets the `AlgorithmIdentifier` of a signature (X.509, CMS).
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedParameters`] for an unknown algorithm or
    /// unexpected parameters; invalid DER of the PSS parameters.
    pub fn from_algorithm(alg: &AlgorithmIdentifier<'_>) -> Result<Self, Error> {
        if let Some(md) = key::find(&RSA_PKCS1, alg.oid) {
            if !alg.params_absent_or_null() {
                return Err(Error::UnsupportedParameters);
            }
            return Ok(Self::RsaPkcs1(md));
        }
        if let Some(md) = key::find(&ECDSA, alg.oid) {
            if !alg.params_absent() {
                return Err(Error::UnsupportedParameters);
            }
            return Ok(Self::Ecdsa(md));
        }
        if alg.oid == oid::RSASSA_PSS {
            let p = alg.params.ok_or(Error::UnsupportedParameters)?;
            return Ok(Self::RsaPss(PssParams::from_der(p.raw)?));
        }
        let pure = if alg.oid == oid::ED25519 {
            Some(Self::Ed25519)
        } else if alg.oid == oid::ED448 {
            Some(Self::Ed448)
        } else if let Some(p) = key::find(&key::ML_DSA, alg.oid) {
            Some(Self::MlDsa(p))
        } else if alg.oid == oid::HSS_LMS_HASHSIG {
            Some(Self::Hss)
        } else if alg.oid == oid::XMSS_HASHSIG {
            Some(Self::Xmss)
        } else if alg.oid == oid::XMSSMT_HASHSIG {
            Some(Self::XmssMt)
        } else if let Some(p) = crate::composite::params_from_oid(alg.oid) {
            Some(Self::CompositeMlDsa(p))
        } else if let Some(p) = crate::experimental::fn_dsa_from_oid(alg.oid) {
            Some(Self::FnDsa(p))
        } else {
            key::find(&key::SLH_DSA, alg.oid).map(Self::SlhDsa)
        };
        match pure {
            Some(a) if alg.params_absent() => Ok(a),
            Some(_) => Err(Error::UnsupportedParameters),
            None => {
                // Removed or proscribed algorithms (SHA-1, §1.11…).
                alg.oid.check_policy()?;
                Err(Error::UnsupportedParameters)
            }
        }
    }

    /// Digest applied to the message before signing (`None`: pure
    /// signature of the message).
    #[must_use]
    pub const fn digest(&self) -> Option<DigestAlgorithm> {
        match self {
            Self::RsaPkcs1(md) | Self::Ecdsa(md) => Some(*md),
            Self::RsaPss(p) => Some(p.digest),
            _ => None,
        }
    }

    /// OpenSSL default algorithm for `key` (`openssl req`,
    /// `openssl cms -sign`): SHA-256 for RSA and ECDSA, PSS with SHA-256
    /// and a 32-byte salt for an unrestricted `RSASSA-PSS` key (its
    /// restrictions otherwise), pure signature for EdDSA and PQC.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedParameters`] for a key that does not sign
    /// (X25519, ML-KEM…).
    pub fn default_for(key: &PublicKey) -> Result<Self, Error> {
        Ok(match key {
            PublicKey::Rsa(_) => Self::RsaPkcs1(DigestAlgorithm::Sha256),
            PublicKey::RsaPss { params, .. } => Self::RsaPss(match params {
                Some(p) => PssParams::from_der(p)?,
                None => PssParams::for_digest(DigestAlgorithm::Sha256),
            }),
            PublicKey::Ec(_) => Self::Ecdsa(DigestAlgorithm::Sha256),
            PublicKey::Ed25519(_) => Self::Ed25519,
            PublicKey::Ed448(_) => Self::Ed448,
            PublicKey::MlDsa(k) => Self::MlDsa(k.params()),
            PublicKey::SlhDsa(k) => Self::SlhDsa(k.params()),
            // The only algorithm of the key (no private key can sign with
            // it: verification only, §1.35).
            PublicKey::Hss(_) => Self::Hss,
            PublicKey::Xmss(_) => Self::Xmss,
            PublicKey::XmssMt(_) => Self::XmssMt,
            PublicKey::CompositeMlDsa(k) => Self::CompositeMlDsa(k.params()),
            PublicKey::FnDsa(k) => Self::FnDsa(k.params()),
            _ => return Err(Error::UnsupportedParameters),
        })
    }

    /// Applies `f` to the `AlgorithmIdentifier` of the signature (X.509
    /// form: `sha256WithRSAEncryption`…).
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedParameters`] for a combination without an OID
    /// (RSA or ECDSA with SHAKE…).
    pub fn with_alg_id<R>(&self, f: impl FnOnce(&AlgId<'_>) -> R) -> Result<R, Error> {
        let find = |table: &[(Oid, DigestAlgorithm)], md: DigestAlgorithm| {
            table
                .iter()
                .find(|(_, d)| *d == md)
                .map(|(o, _)| *o)
                .ok_or(Error::UnsupportedParameters)
        };
        Ok(match self {
            Self::RsaPkcs1(md) => {
                // RFC 8017: NULL for SHA-2; RFC 9688: absent for SHA-3.
                let params = if matches!(
                    md,
                    DigestAlgorithm::Sha3_256
                        | DigestAlgorithm::Sha3_384
                        | DigestAlgorithm::Sha3_512
                ) {
                    AlgParams::Absent
                } else {
                    AlgParams::Null
                };
                f(&AlgId {
                    oid: find(&RSA_PKCS1, *md)?,
                    params,
                })
            }
            Self::Ecdsa(md) => f(&AlgId {
                oid: find(&ECDSA, *md)?,
                params: AlgParams::Absent,
            }),
            Self::RsaPss(p) => p.with_der(|params| {
                f(&AlgId {
                    oid: oid::RSASSA_PSS,
                    params: AlgParams::Der(params),
                })
            })?,
            Self::Ed25519 => f(&bare(oid::ED25519)),
            Self::Ed448 => f(&bare(oid::ED448)),
            Self::MlDsa(p) => f(&bare(key::oid_of(&key::ML_DSA, *p))),
            Self::SlhDsa(p) => f(&bare(key::oid_of(&key::SLH_DSA, *p))),
            Self::Hss => f(&bare(oid::HSS_LMS_HASHSIG)),
            Self::Xmss => f(&bare(oid::XMSS_HASHSIG)),
            Self::XmssMt => f(&bare(oid::XMSSMT_HASHSIG)),
            Self::CompositeMlDsa(p) => f(&bare(crate::composite::oid_of(*p))),
            Self::FnDsa(p) => f(&bare(crate::experimental::fn_dsa_oid(*p))),
        })
    }

    /// Whether `key` can produce or verify signatures of this algorithm:
    /// same family and, for ML-DSA, SLH-DSA and composites, same
    /// parameter set (HSS / XMSS / XMSS^MT keys can only verify). An `RSASSA-PSS` key matches only PSS. This is the
    /// key-type side of a protocol's signature-scheme mapping (TLS 1.3
    /// `signature_algorithms`); the PSS restrictions of a key are checked
    /// when signing or verifying.
    #[must_use]
    pub fn matches_key(&self, key: &PublicKey) -> bool {
        match (self, key) {
            (Self::RsaPkcs1(_), PublicKey::Rsa(_))
            | (Self::RsaPss(_), PublicKey::Rsa(_) | PublicKey::RsaPss { .. })
            | (Self::Ecdsa(_), PublicKey::Ec(_))
            | (Self::Ed25519, PublicKey::Ed25519(_))
            | (Self::Ed448, PublicKey::Ed448(_))
            // Stateful hash-based keys verify only (§1.35): the parameter
            // set is carried by the key and the signature, not the OID.
            | (Self::Hss, PublicKey::Hss(_))
            | (Self::Xmss, PublicKey::Xmss(_))
            | (Self::XmssMt, PublicKey::XmssMt(_)) => true,
            (Self::MlDsa(p), PublicKey::MlDsa(k)) => k.params() == *p,
            (Self::SlhDsa(p), PublicKey::SlhDsa(k)) => k.params() == *p,
            (Self::CompositeMlDsa(p), PublicKey::CompositeMlDsa(k)) => k.params() == *p,
            (Self::FnDsa(p), PublicKey::FnDsa(k)) => k.params() == *p,
            _ => false,
        }
    }

    /// DER encoding of the `AlgorithmIdentifier`.
    ///
    /// # Errors
    ///
    /// As [`SignatureAlgorithm::with_alg_id`].
    pub fn to_der(&self) -> Result<Vec<u8>, Error> {
        self.with_alg_id(|a| der::to_vec(a))?
    }
}

/// `AlgorithmIdentifier` without parameters.
const fn bare(oid: Oid) -> AlgId<'static> {
    AlgId {
        oid,
        params: AlgParams::Absent,
    }
}

/// Checks that a restricted RSASSA-PSS key allows `p` (RFC 4055 §3.1).
fn check_pss_restrictions(restriction: Option<&[u8]>, p: &PssParams) -> Result<(), Error> {
    if let Some(der) = restriction {
        let r = PssParams::from_der(der)?;
        if r.digest != p.digest || r.mgf1 != p.mgf1 || p.salt_len < r.salt_len {
            return Err(Error::UnsupportedParameters);
        }
    }
    Ok(())
}

/// Encode `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }`
/// (big-endian integers, minimally encoded).
///
/// # Errors
///
/// DER encoding errors.
pub fn ecdsa_signature_to_der(r: &[u8], s: &[u8]) -> Result<Vec<u8>, Error> {
    der::to_vec(&Constructed {
        tag: Tag::SEQUENCE,
        items: &[&UintBytes(r), &UintBytes(s)],
    })
}

/// Reads `Ecdsa-Sig-Value` in strict DER (minimal integers, nothing after) and
/// returns `(r, s)`.
///
/// # Errors
///
/// [`Error::SignatureInvalid`] for any non-conforming encoding.
pub fn ecdsa_signature_from_der(sig: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    let mut rd = Reader::new(sig);
    let mut s = rd.sequence().map_err(|_| Error::SignatureInvalid)?;
    rd.finish().map_err(|_| Error::SignatureInvalid)?;
    let r = s.uint().map_err(|_| Error::SignatureInvalid)?;
    let v = s.uint().map_err(|_| Error::SignatureInvalid)?;
    s.finish().map_err(|_| Error::SignatureInvalid)?;
    Ok((r, v))
}

/// Reads an `Ecdsa-Sig-Value` at the start of `der` (data may follow, as
/// for `d2i_ECDSA_SIG`) and returns `(r, s, consumed length)`.
///
/// # Errors
///
/// [`Error::SignatureInvalid`] for any non-conforming encoding.
pub fn ecdsa_signature_from_der_prefix(der: &[u8]) -> Result<(&[u8], &[u8], usize), Error> {
    let tlv = Reader::new(der)
        .read_tlv()
        .map_err(|_| Error::SignatureInvalid)?;
    let (r, s) = ecdsa_signature_from_der(tlv.raw)?;
    Ok((r, s, tlv.raw.len()))
}

impl PrivateKey {
    /// Signs `msg` with `alg` (digest computed here for RSA and ECDSA;
    /// message signed as is for EdDSA and PQC).
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedParameters`] if `alg` does not suit the key;
    /// `crypto-core` errors.
    pub fn sign(&self, alg: &SignatureAlgorithm, msg: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign_with(alg, msg, |_| EcdsaNonce::Random)
    }

    /// Like [`PrivateKey::sign`], with deterministic ECDSA nonces
    /// (RFC 6979, with the signature's hash function). The other
    /// algorithms sign as with [`PrivateKey::sign`]: EdDSA and RSA are
    /// deterministic by construction, ML-DSA and SLH-DSA stay hedged.
    ///
    /// # Errors
    ///
    /// As [`PrivateKey::sign`].
    pub fn sign_rfc6979(&self, alg: &SignatureAlgorithm, msg: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign_with(alg, msg, EcdsaNonce::Deterministic)
    }

    /// Signs `msg`, the ECDSA nonce chosen by `ecdsa_nonce` (applied to the
    /// digest algorithm).
    fn sign_with(
        &self,
        alg: &SignatureAlgorithm,
        msg: &[u8],
        ecdsa_nonce: impl FnOnce(DigestAlgorithm) -> EcdsaNonce,
    ) -> Result<Vec<u8>, Error> {
        let mismatch = Error::UnsupportedParameters;
        match (self, alg) {
            (Self::Rsa(k), SignatureAlgorithm::RsaPkcs1(md)) => {
                let d = digest(*md, &[msg])?;
                let mut out = vec![0u8; k.public_key().size()];
                k.sign_pkcs1v15(Some(*md), &d, &mut out)?;
                Ok(out)
            }
            (Self::Rsa(k), SignatureAlgorithm::RsaPss(p))
            | (Self::RsaPss { key: k, .. }, SignatureAlgorithm::RsaPss(p)) => {
                if let Self::RsaPss { params, .. } = self {
                    check_pss_restrictions(params.as_deref(), p)?;
                }
                let d = digest(p.digest, &[msg])?;
                let mut out = vec![0u8; k.public_key().size()];
                k.sign_pss(p.digest, p.mgf1, &d, PssSaltLen::Len(p.salt_len), &mut out)?;
                Ok(out)
            }
            (Self::Ec(k), SignatureAlgorithm::Ecdsa(md)) => {
                let d = digest(*md, &[msg])?;
                let (r, s) = k.sign(&d, ecdsa_nonce(*md))?;
                ecdsa_signature_to_der(&r, &s)
            }
            (Self::Ed25519(k), SignatureAlgorithm::Ed25519) => {
                Ok(k.sign(msg, Ed25519Variant::Pure)?.to_vec())
            }
            (Self::Ed448(k), SignatureAlgorithm::Ed448) => {
                Ok(k.sign(msg, Ed448Variant::Pure(&[]))?.to_vec())
            }
            (Self::MlDsa(k), SignatureAlgorithm::MlDsa(p)) if k.params() == *p => {
                Ok(k.sign(msg, &[], false)?)
            }
            (Self::SlhDsa(k), SignatureAlgorithm::SlhDsa(p)) if k.params() == *p => {
                Ok(k.sign(msg, &[], false)?)
            }
            (Self::CompositeMlDsa(k), SignatureAlgorithm::CompositeMlDsa(p))
                if k.params() == *p =>
            {
                Ok(k.sign(msg, &[])?)
            }
            (Self::FnDsa(k), SignatureAlgorithm::FnDsa(p)) if k.params() == *p => Ok(k.sign(msg)?),
            _ => Err(mismatch),
        }
    }

    /// Composite ML-DSA signature of `msg` in the application context
    /// `ctx` (≤ 255 bytes; RFC 10073 §3.2), for protocols that fix a
    /// non-empty context. X.509 uses [`PrivateKey::sign`] (empty context).
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedParameters`] if the key is not a composite of
    /// variant `params`; `crypto-core` errors (context too long…).
    pub fn sign_composite(
        &self,
        params: CompositeMlDsaParams,
        msg: &[u8],
        ctx: &[u8],
    ) -> Result<Vec<u8>, Error> {
        match self {
            Self::CompositeMlDsa(k) if k.params() == params => Ok(k.sign(msg, ctx)?),
            _ => Err(Error::UnsupportedParameters),
        }
    }
}

impl PublicKey {
    /// Verifies the signature `sig` of `msg` with `alg`.
    ///
    /// # Errors
    ///
    /// [`Error::SignatureInvalid`] if the signature is wrong;
    /// [`Error::UnsupportedParameters`] if `alg` does not suit the key;
    /// `Prohibited` for SHA-1.
    pub fn verify(&self, alg: &SignatureAlgorithm, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let bad = |e: crypto_core::Error| match e {
            crypto_core::Error::VerificationFailed => Error::SignatureInvalid,
            other => Error::Crypto(other),
        };
        match (self, alg) {
            (Self::Rsa(k), SignatureAlgorithm::RsaPkcs1(md)) => {
                let d = digest(*md, &[msg])?;
                k.verify_pkcs1v15(Some(*md), &d, sig).map_err(bad)
            }
            (Self::Rsa(k), SignatureAlgorithm::RsaPss(p))
            | (Self::RsaPss { key: k, .. }, SignatureAlgorithm::RsaPss(p)) => {
                if let Self::RsaPss { params, .. } = self {
                    check_pss_restrictions(params.as_deref(), p)?;
                }
                let d = digest(p.digest, &[msg])?;
                k.verify_pss(p.digest, p.mgf1, &d, PssSaltLen::Len(p.salt_len), sig)
                    .map_err(bad)
            }
            (Self::Ec(k), SignatureAlgorithm::Ecdsa(md)) => {
                let d = digest(*md, &[msg])?;
                let (r, s) = ecdsa_signature_from_der(sig)?;
                k.verify(&d, r, s).map_err(bad)
            }
            (Self::Ed25519(k), SignatureAlgorithm::Ed25519) => {
                let s = <&[u8; 64]>::try_from(sig).map_err(|_| Error::SignatureInvalid)?;
                k.verify(msg, s, Ed25519Variant::Pure).map_err(bad)
            }
            (Self::Ed448(k), SignatureAlgorithm::Ed448) => {
                let s = <&[u8; 114]>::try_from(sig).map_err(|_| Error::SignatureInvalid)?;
                k.verify(msg, s, Ed448Variant::Pure(&[])).map_err(bad)
            }
            (Self::MlDsa(k), SignatureAlgorithm::MlDsa(p)) if k.params() == *p => {
                k.verify(msg, &[], sig).map_err(bad)
            }
            (Self::SlhDsa(k), SignatureAlgorithm::SlhDsa(p)) if k.params() == *p => {
                k.verify(msg, &[], sig).map_err(bad)
            }
            // RFC 9802 §7: the full message is signed, no prehash.
            (Self::Hss(k), SignatureAlgorithm::Hss) => k.verify(msg, sig).map_err(bad),
            (Self::Xmss(k), SignatureAlgorithm::Xmss) => k.verify(msg, sig).map_err(bad),
            (Self::XmssMt(k), SignatureAlgorithm::XmssMt) => k.verify(msg, sig).map_err(bad),
            (Self::CompositeMlDsa(k), SignatureAlgorithm::CompositeMlDsa(p))
                if k.params() == *p =>
            {
                k.verify(msg, &[], sig).map_err(bad)
            }
            (Self::FnDsa(k), SignatureAlgorithm::FnDsa(p)) if k.params() == *p => {
                k.verify(msg, sig).map_err(bad)
            }
            _ => Err(Error::UnsupportedParameters),
        }
    }

    /// Verifies a composite ML-DSA signature of `msg` in the application
    /// context `ctx` (RFC 10073 §3.3); see [`PrivateKey::sign_composite`].
    ///
    /// # Errors
    ///
    /// [`Error::SignatureInvalid`] if either component is invalid;
    /// [`Error::UnsupportedParameters`] if the key is not a composite of
    /// variant `params`.
    pub fn verify_composite(
        &self,
        params: CompositeMlDsaParams,
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8],
    ) -> Result<(), Error> {
        match self {
            Self::CompositeMlDsa(k) if k.params() == params => {
                k.verify(msg, ctx, sig).map_err(|e| match e {
                    crypto_core::Error::VerificationFailed => Error::SignatureInvalid,
                    other => Error::Crypto(other),
                })
            }
            _ => Err(Error::UnsupportedParameters),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto_core::curve25519::Ed25519PrivateKey;
    use crypto_core::ec::{EcCurve, EcPrivateKey};

    /// Reads an encoded `AlgorithmIdentifier`.
    fn parse_alg(der: &[u8]) -> SignatureAlgorithm {
        let mut r = Reader::new(der);
        SignatureAlgorithm::from_algorithm(&AlgorithmIdentifier::read(&mut r).unwrap()).unwrap()
    }

    #[test]
    fn ecdsa_rfc6979_is_deterministic() {
        /// Bytes of a hexadecimal text.
        fn unhex(h: &str) -> Vec<u8> {
            (0..h.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
                .collect()
        }
        // RFC 6979 §A.2.5, P-256 with SHA-256, message "sample".
        let d = unhex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        let key = PrivateKey::Ec(EcPrivateKey::from_bytes(EcCurve::P256, &d).unwrap());
        let alg = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
        let sig = key.sign_rfc6979(&alg, b"sample").unwrap();
        let (r, s) = ecdsa_signature_from_der(&sig).unwrap();
        assert_eq!(
            r,
            unhex("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716")
        );
        assert_eq!(
            s,
            unhex("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8")
        );
        assert_eq!(key.sign_rfc6979(&alg, b"sample").unwrap(), sig);
        key.public_key().verify(&alg, b"sample", &sig).unwrap();
        // The random form differs (with overwhelming probability).
        assert_ne!(key.sign(&alg, b"sample").unwrap(), sig);
    }

    #[test]
    fn ecdsa_and_eddsa_round_trip() {
        let ec = PrivateKey::Ec(EcPrivateKey::generate(EcCurve::P256).unwrap());
        let ed = PrivateKey::Ed25519(Box::new(Ed25519PrivateKey::from_seed(&[9; 32])));
        for key in [&ec, &ed] {
            let pk = key.public_key();
            let alg = SignatureAlgorithm::default_for(&pk).unwrap();
            assert_eq!(parse_alg(&alg.to_der().unwrap()), alg);
            let sig = key.sign(&alg, b"msg").unwrap();
            pk.verify(&alg, b"msg", &sig).unwrap();
            assert_eq!(
                pk.verify(&alg, b"msh", &sig).err(),
                Some(Error::SignatureInvalid)
            );
        }
        // Mismatched family.
        assert_eq!(
            ed.sign(&SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256), b"m")
                .err(),
            Some(Error::UnsupportedParameters)
        );
        // `sha1WithRSAEncryption`, `ecdsa-with-SHA1`: refused (§1.11).
        for o in [oid::SHA1_WITH_RSA, oid::ECDSA_WITH_SHA1] {
            let der = der::to_vec(&AlgId {
                oid: o,
                params: AlgParams::Absent,
            })
            .unwrap();
            let alg = AlgorithmIdentifier::read(&mut Reader::new(&der)).unwrap();
            assert!(matches!(
                SignatureAlgorithm::from_algorithm(&alg),
                Err(Error::Crypto(crypto_core::Error::Prohibited { .. }))
            ));
        }
        // Non-minimal DER encoding of the signature: refused.
        let alg = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
        let sig = ec.sign(&alg, b"m").unwrap();
        let mut padded = sig.clone();
        padded.push(0);
        assert_eq!(
            ec.public_key().verify(&alg, b"m", &padded).err(),
            Some(Error::SignatureInvalid)
        );
    }

    #[test]
    fn pss_params_encoding() {
        // OpenSSL form (`openssl cms -keyopt rsa_padding_mode:pss`).
        let p = PssParams::for_digest(DigestAlgorithm::Sha256);
        let der = p.to_der().unwrap();
        assert_eq!(
            der,
            [
                0x30, 0x34, 0xA0, 0x0F, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
                0x04, 0x02, 0x01, 0x05, 0x00, 0xA1, 0x1C, 0x30, 0x1A, 0x06, 0x09, 0x2A, 0x86, 0x48,
                0x86, 0xF7, 0x0D, 0x01, 0x01, 0x08, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0xA2, 0x03, 0x02, 0x01, 0x20
            ]
        );
        assert_eq!(PssParams::from_der(&der).unwrap(), p);
        // RFC 4055 default values (SHA-1): refused (§1.11).
        assert!(matches!(
            PssParams::from_der(&[0x30, 0x00]),
            Err(Error::Crypto(crypto_core::Error::Prohibited { .. }))
        ));
        // trailerField ≠ 1.
        let mut bad = vec![0x30, 0x39];
        bad.extend_from_slice(&der[2..]);
        bad.extend_from_slice(&[0xA3, 0x03, 0x02, 0x01, 0x02]);
        assert_eq!(
            PssParams::from_der(&bad).err(),
            Some(Error::UnsupportedParameters)
        );
        let alg = SignatureAlgorithm::RsaPss(p);
        assert_eq!(parse_alg(&alg.to_der().unwrap()), alg);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod composite_tests {
    use super::*;
    use crate::key::KeySpec;

    /// Composite ML-DSA: X.509 form (empty context), explicit context,
    /// identifier round trip and key matching.
    #[test]
    fn composite_sign_verify_and_matching() {
        let p = CompositeMlDsaParams::MlDsa44Ed25519;
        let key = PrivateKey::generate(KeySpec::CompositeMlDsa(p)).unwrap();
        let pk = key.public_key();
        let alg = SignatureAlgorithm::default_for(&pk).unwrap();
        assert_eq!(alg, SignatureAlgorithm::CompositeMlDsa(p));
        let der = alg.to_der().unwrap();
        // SEQUENCE { OID 1.3.6.1.5.5.7.6.39 }, parameters absent.
        assert_eq!(
            der,
            [
                0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x27
            ]
        );
        let read = AlgorithmIdentifier::read(&mut Reader::new(&der)).unwrap();
        assert_eq!(SignatureAlgorithm::from_algorithm(&read).unwrap(), alg);
        assert!(alg.matches_key(&pk));
        let other = SignatureAlgorithm::CompositeMlDsa(CompositeMlDsaParams::MlDsa65Ed25519);
        assert!(!other.matches_key(&pk));
        assert!(!SignatureAlgorithm::Ed25519.matches_key(&pk));

        let sig = key.sign(&alg, b"msg").unwrap();
        pk.verify(&alg, b"msg", &sig).unwrap();
        assert_eq!(
            pk.verify(&alg, b"msh", &sig).err(),
            Some(Error::SignatureInvalid)
        );
        assert_eq!(
            key.sign(&other, b"msg").err(),
            Some(Error::UnsupportedParameters)
        );
        // Explicit context: distinct from the empty-context signature.
        let sc = key.sign_composite(p, b"msg", b"ctx").unwrap();
        pk.verify_composite(p, b"msg", b"ctx", &sc).unwrap();
        assert_eq!(
            pk.verify_composite(p, b"msg", b"", &sc).err(),
            Some(Error::SignatureInvalid)
        );
        assert_eq!(
            pk.verify(&alg, b"msg", &sc).err(),
            Some(Error::SignatureInvalid)
        );
        // Truncated signature.
        assert_eq!(
            pk.verify(&alg, b"msg", &sig[..sig.len() - 1]).err(),
            Some(Error::SignatureInvalid)
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod prefix_tests {
    use super::*;

    #[test]
    fn ecdsa_prefix_reports_consumed_length() {
        let mut der = ecdsa_signature_to_der(&[1, 2], &[0x80]).unwrap();
        let n = der.len();
        der.extend_from_slice(&[0xAA, 0xBB]);
        let (r, s, used) = ecdsa_signature_from_der_prefix(&der).unwrap();
        assert_eq!((r, s, used), (&[1u8, 2][..], &[0x80u8][..], n));
        assert!(ecdsa_signature_from_der_prefix(&der[..n - 1]).is_err());
    }
}
