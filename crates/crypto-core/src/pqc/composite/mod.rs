//! Composite ML-DSA + classical signatures (RFC 10073, "Composite ML-DSA
//! for use in X.509 PKI", November 2026).
//!
//! A composite signature is valid only if **both** components are: it stays
//! secure as long as either primitive does (ML-DSA against a quantum
//! computer, the classical component against an unforeseen weakness in
//! ML-DSA).
//!
//! ## Construction (RFC 10073 §2–§4)
//!
//! ```text
//! M'   = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ PH(M)
//! sig  = ML-DSA.Sign(skML, M', ctx = Label) ‖ Trad.Sign(skTrad, M')
//! pk   = pkML ‖ pkTrad          sk = ML-DSA seed (32 bytes) ‖ skTrad
//! ```
//!
//! `Prefix` is the ASCII string `CompositeAlgorithmSignatures2025`, `Label`
//! is specific to each variant (`COMPSIG-MLDSA65-ECDSA-P256-SHA512`...),
//! `len(ctx)` is one byte (context ≤ 255 bytes). The classical components
//! are encoded as the RFC requires: DER `RSAPublicKey` / `RSAPrivateKey`,
//! uncompressed EC point, DER `ECPrivateKey` without public key, DER
//! `Ecdsa-Sig-Value` ECDSA signature, raw EdDSA (RFC 8032).
//!
//! ## Variants
//!
//! The 15 RFC variants whose two components are both in the active core
//! (`docs/specs/socle-actif.md`). The three Brainpool and P-521 variants
//! (OIDs `.47`, `.50`, `.54`) are **refused** by
//! [`crate::policy::check_name`]: those curves are retired (§1.12).
//!
//! OpenSSL 4.0 does not know these algorithms: validation relies on the
//! vectors of RFC appendix E (`tests/pqc_composite.rs`).
//!
//! ## Guarantees
//!
//! - Keys validated on import: exact lengths, strict DER, exact RSA size for
//!   the variant, RSA key checked ([`RsaPrivateKey::check`]), EC scalar in
//!   `[1, n)`, `ECPrivateKey` curve matching.
//! - Secrets (ML-DSA seed, classical key, private encodings) in containers
//!   wiped on `Drop`; constant time inherited from the components.
//! - Any signature anomaly (length, DER, invalid component) yields
//!   [`Error::VerificationFailed`], without saying which.

mod der;

use core::fmt;

use crate::Error;
use crate::curve448::{Ed448PrivateKey, Ed448PublicKey, Ed448Variant};
use crate::curve25519::{Ed25519PrivateKey, Ed25519PublicKey, Ed25519Variant};
use crate::digest::{self, DigestAlgorithm, Hasher};
use crate::ec::{EcCurve, EcPrivateKey, EcPublicKey, EcdsaNonce};
use crate::pqc::mldsa::{MlDsaParams, MlDsaPrivateKey, MlDsaPublicKey};
use crate::rsa::{PssSaltLen, RsaCrtComponents, RsaPrivateKey, RsaPublicKey};
use crate::secret::{SecretArray, SecretBytes};

use der::{CONTEXT_0, OCTET_STRING, OID, Reader, SEQUENCE, Writer};

/// Common prefix of `M'` (RFC 10073 §2.2).
const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

/// ML-DSA seed size (ξ, FIPS 204 §5.1).
const SEED_LEN: usize = 32;

/// Size of `PH(M)` for SHAKE256 (SHAKE256/64, RFC 10073 §6).
const SHAKE256_PH_LEN: usize = 64;

/// RSA public exponent of generated keys (recommended by the RFC, §6).
const RSA_E: [u8; 3] = [0x01, 0x00, 0x01];

/// DER contents of the OID `prime256v1` (1.2.840.10045.3.1.7).
const OID_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
/// DER contents of the OID `secp384r1` (1.3.132.0.34).
const OID_P384: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];

/// Composite signature variant (RFC 10073 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CompositeMlDsaParams {
    /// `id-MLDSA44-RSA2048-PSS-SHA256` (1.3.6.1.5.5.7.6.37).
    MlDsa44Rsa2048Pss,
    /// `id-MLDSA44-RSA2048-PKCS15-SHA256` (1.3.6.1.5.5.7.6.38).
    MlDsa44Rsa2048Pkcs15,
    /// `id-MLDSA44-Ed25519-SHA512` (1.3.6.1.5.5.7.6.39).
    MlDsa44Ed25519,
    /// `id-MLDSA44-ECDSA-P256-SHA256` (1.3.6.1.5.5.7.6.40).
    MlDsa44EcdsaP256,
    /// `id-MLDSA65-RSA3072-PSS-SHA512` (1.3.6.1.5.5.7.6.41).
    MlDsa65Rsa3072Pss,
    /// `id-MLDSA65-RSA3072-PKCS15-SHA512` (1.3.6.1.5.5.7.6.42).
    MlDsa65Rsa3072Pkcs15,
    /// `id-MLDSA65-RSA4096-PSS-SHA512` (1.3.6.1.5.5.7.6.43).
    MlDsa65Rsa4096Pss,
    /// `id-MLDSA65-RSA4096-PKCS15-SHA512` (1.3.6.1.5.5.7.6.44).
    MlDsa65Rsa4096Pkcs15,
    /// `id-MLDSA65-ECDSA-P256-SHA512` (1.3.6.1.5.5.7.6.45).
    MlDsa65EcdsaP256,
    /// `id-MLDSA65-ECDSA-P384-SHA512` (1.3.6.1.5.5.7.6.46).
    MlDsa65EcdsaP384,
    /// `id-MLDSA65-Ed25519-SHA512` (1.3.6.1.5.5.7.6.48).
    MlDsa65Ed25519,
    /// `id-MLDSA87-ECDSA-P384-SHA512` (1.3.6.1.5.5.7.6.49).
    MlDsa87EcdsaP384,
    /// `id-MLDSA87-Ed448-SHAKE256` (1.3.6.1.5.5.7.6.51).
    MlDsa87Ed448,
    /// `id-MLDSA87-RSA3072-PSS-SHA512` (1.3.6.1.5.5.7.6.52).
    MlDsa87Rsa3072Pss,
    /// `id-MLDSA87-RSA4096-PSS-SHA512` (1.3.6.1.5.5.7.6.53).
    MlDsa87Rsa4096Pss,
}

/// RSA signature scheme of the classical component.
#[derive(Clone, Copy)]
enum RsaScheme {
    /// RSASSA-PSS: same digest for MGF1, salt the size of the digest
    /// (RFC 10073 §6.1, tables 2 and 3).
    Pss(DigestAlgorithm),
    /// RSASSA-PKCS1-v1_5 with this digest.
    Pkcs15(DigestAlgorithm),
}

/// Classical component.
#[derive(Clone, Copy)]
enum Trad {
    /// RSA of exact size `bits`.
    Rsa {
        /// Modulus size.
        bits: usize,
        /// Signature scheme.
        scheme: RsaScheme,
    },
    /// ECDSA on `curve` with digest `hash` applied to `M'`.
    Ecdsa {
        /// Curve.
        curve: EcCurve,
        /// Digest of `M'`.
        hash: DigestAlgorithm,
    },
    /// Pure Ed25519.
    Ed25519,
    /// Pure Ed448, empty context.
    Ed448,
}

/// Variant description.
struct Spec {
    /// Name (RFC 10073 without the `id-` prefix).
    name: &'static str,
    /// OID in dotted notation.
    oid: &'static str,
    /// Domain label (`Label`).
    label: &'static str,
    /// Pre-hash function `PH`.
    ph: DigestAlgorithm,
    /// ML-DSA parameter set.
    mldsa: MlDsaParams,
    /// Classical component.
    trad: Trad,
}

/// PSS 2048/3072 bits (table 2).
const PSS_256: RsaScheme = RsaScheme::Pss(DigestAlgorithm::Sha256);
/// PSS 4096 bits (table 3).
const PSS_384: RsaScheme = RsaScheme::Pss(DigestAlgorithm::Sha384);

impl CompositeMlDsaParams {
    /// All supported variants.
    pub const ALL: &'static [Self] = &[
        Self::MlDsa44Rsa2048Pss,
        Self::MlDsa44Rsa2048Pkcs15,
        Self::MlDsa44Ed25519,
        Self::MlDsa44EcdsaP256,
        Self::MlDsa65Rsa3072Pss,
        Self::MlDsa65Rsa3072Pkcs15,
        Self::MlDsa65Rsa4096Pss,
        Self::MlDsa65Rsa4096Pkcs15,
        Self::MlDsa65EcdsaP256,
        Self::MlDsa65EcdsaP384,
        Self::MlDsa65Ed25519,
        Self::MlDsa87EcdsaP384,
        Self::MlDsa87Ed448,
        Self::MlDsa87Rsa3072Pss,
        Self::MlDsa87Rsa4096Pss,
    ];

    /// RFC 10073 §6 table.
    const fn spec(self) -> Spec {
        use DigestAlgorithm::{Sha256, Sha384, Sha512, Shake256};
        use MlDsaParams::{MlDsa44, MlDsa65, MlDsa87};
        let (name, oid, label, ph, mldsa, trad) = match self {
            Self::MlDsa44Rsa2048Pss => (
                "MLDSA44-RSA2048-PSS-SHA256",
                "1.3.6.1.5.5.7.6.37",
                "COMPSIG-MLDSA44-RSA2048-PSS-SHA256",
                Sha256,
                MlDsa44,
                Trad::Rsa {
                    bits: 2048,
                    scheme: PSS_256,
                },
            ),
            Self::MlDsa44Rsa2048Pkcs15 => (
                "MLDSA44-RSA2048-PKCS15-SHA256",
                "1.3.6.1.5.5.7.6.38",
                "COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256",
                Sha256,
                MlDsa44,
                Trad::Rsa {
                    bits: 2048,
                    scheme: RsaScheme::Pkcs15(Sha256),
                },
            ),
            Self::MlDsa44Ed25519 => (
                "MLDSA44-Ed25519-SHA512",
                "1.3.6.1.5.5.7.6.39",
                "COMPSIG-MLDSA44-Ed25519-SHA512",
                Sha512,
                MlDsa44,
                Trad::Ed25519,
            ),
            Self::MlDsa44EcdsaP256 => (
                "MLDSA44-ECDSA-P256-SHA256",
                "1.3.6.1.5.5.7.6.40",
                "COMPSIG-MLDSA44-ECDSA-P256-SHA256",
                Sha256,
                MlDsa44,
                Trad::Ecdsa {
                    curve: EcCurve::P256,
                    hash: Sha256,
                },
            ),
            Self::MlDsa65Rsa3072Pss => (
                "MLDSA65-RSA3072-PSS-SHA512",
                "1.3.6.1.5.5.7.6.41",
                "COMPSIG-MLDSA65-RSA3072-PSS-SHA512",
                Sha512,
                MlDsa65,
                Trad::Rsa {
                    bits: 3072,
                    scheme: PSS_256,
                },
            ),
            Self::MlDsa65Rsa3072Pkcs15 => (
                "MLDSA65-RSA3072-PKCS15-SHA512",
                "1.3.6.1.5.5.7.6.42",
                "COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512",
                Sha512,
                MlDsa65,
                Trad::Rsa {
                    bits: 3072,
                    scheme: RsaScheme::Pkcs15(Sha256),
                },
            ),
            Self::MlDsa65Rsa4096Pss => (
                "MLDSA65-RSA4096-PSS-SHA512",
                "1.3.6.1.5.5.7.6.43",
                "COMPSIG-MLDSA65-RSA4096-PSS-SHA512",
                Sha512,
                MlDsa65,
                Trad::Rsa {
                    bits: 4096,
                    scheme: PSS_384,
                },
            ),
            Self::MlDsa65Rsa4096Pkcs15 => (
                "MLDSA65-RSA4096-PKCS15-SHA512",
                "1.3.6.1.5.5.7.6.44",
                "COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512",
                Sha512,
                MlDsa65,
                Trad::Rsa {
                    bits: 4096,
                    scheme: RsaScheme::Pkcs15(Sha384),
                },
            ),
            Self::MlDsa65EcdsaP256 => (
                "MLDSA65-ECDSA-P256-SHA512",
                "1.3.6.1.5.5.7.6.45",
                "COMPSIG-MLDSA65-ECDSA-P256-SHA512",
                Sha512,
                MlDsa65,
                Trad::Ecdsa {
                    curve: EcCurve::P256,
                    hash: Sha256,
                },
            ),
            Self::MlDsa65EcdsaP384 => (
                "MLDSA65-ECDSA-P384-SHA512",
                "1.3.6.1.5.5.7.6.46",
                "COMPSIG-MLDSA65-ECDSA-P384-SHA512",
                Sha512,
                MlDsa65,
                Trad::Ecdsa {
                    curve: EcCurve::P384,
                    hash: Sha384,
                },
            ),
            Self::MlDsa65Ed25519 => (
                "MLDSA65-Ed25519-SHA512",
                "1.3.6.1.5.5.7.6.48",
                "COMPSIG-MLDSA65-Ed25519-SHA512",
                Sha512,
                MlDsa65,
                Trad::Ed25519,
            ),
            Self::MlDsa87EcdsaP384 => (
                "MLDSA87-ECDSA-P384-SHA512",
                "1.3.6.1.5.5.7.6.49",
                "COMPSIG-MLDSA87-ECDSA-P384-SHA512",
                Sha512,
                MlDsa87,
                Trad::Ecdsa {
                    curve: EcCurve::P384,
                    hash: Sha384,
                },
            ),
            Self::MlDsa87Ed448 => (
                "MLDSA87-Ed448-SHAKE256",
                "1.3.6.1.5.5.7.6.51",
                "COMPSIG-MLDSA87-Ed448-SHAKE256",
                Shake256,
                MlDsa87,
                Trad::Ed448,
            ),
            Self::MlDsa87Rsa3072Pss => (
                "MLDSA87-RSA3072-PSS-SHA512",
                "1.3.6.1.5.5.7.6.52",
                "COMPSIG-MLDSA87-RSA3072-PSS-SHA512",
                Sha512,
                MlDsa87,
                Trad::Rsa {
                    bits: 3072,
                    scheme: PSS_256,
                },
            ),
            Self::MlDsa87Rsa4096Pss => (
                "MLDSA87-RSA4096-PSS-SHA512",
                "1.3.6.1.5.5.7.6.53",
                "COMPSIG-MLDSA87-RSA4096-PSS-SHA512",
                Sha512,
                MlDsa87,
                Trad::Rsa {
                    bits: 4096,
                    scheme: PSS_384,
                },
            ),
        };
        Spec {
            name,
            oid,
            label,
            ph,
            mldsa,
            trad,
        }
    }

    /// Name (RFC 10073 without the `id-` prefix), e.g.
    /// `MLDSA65-ECDSA-P256-SHA512`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.spec().name
    }

    /// OID in dotted notation (arc `1.3.6.1.5.5.7.6`).
    #[must_use]
    pub const fn oid(self) -> &'static str {
        self.spec().oid
    }

    /// Domain label (`Label`), also passed as the ML-DSA context.
    #[must_use]
    pub const fn label(self) -> &'static str {
        self.spec().label
    }

    /// ML-DSA parameter set of the post-quantum component.
    #[must_use]
    pub const fn mldsa(self) -> MlDsaParams {
        self.spec().mldsa
    }

    /// Lookup by name (`MLDSA65-Ed25519-SHA512`, with or without `id-`,
    /// case-insensitive) or by OID.
    ///
    /// # Errors
    ///
    /// [`Error::Prohibited`] for the Brainpool and P-521 variants,
    /// [`Error::UnknownAlgorithm`] for an unknown name.
    pub fn from_name(name: &str) -> Result<Self, Error> {
        crate::policy::check_name(name)?;
        let bare = name
            .get(..3)
            .filter(|p| p.eq_ignore_ascii_case("id-"))
            .and_then(|_| name.get(3..))
            .unwrap_or(name);
        Self::ALL
            .iter()
            .copied()
            .find(|p| p.name().eq_ignore_ascii_case(bare) || p.oid() == name)
            .ok_or(Error::UnknownAlgorithm)
    }

    /// Largest composite signature (bytes): the ML-DSA signature followed
    /// by the largest classical signature (RSA: the modulus size; ECDSA:
    /// the longest DER `ECDSA-Sig-Value`; Ed25519 64, Ed448 114).
    #[must_use]
    pub const fn max_signature_len(self) -> usize {
        let trad = match self.spec().trad {
            Trad::Rsa { bits, .. } => bits / 8,
            Trad::Ecdsa {
                curve: EcCurve::P256,
                ..
            } => 72,
            Trad::Ecdsa {
                curve: EcCurve::P384,
                ..
            } => 104,
            Trad::Ed25519 => 64,
            Trad::Ed448 => 114,
        };
        self.mldsa_sig_len() + trad
    }

    /// ML-DSA public key size (start of the composite key).
    const fn mldsa_pk_len(self) -> usize {
        self.mldsa().pk_len()
    }

    /// ML-DSA signature size (start of the composite signature).
    const fn mldsa_sig_len(self) -> usize {
        self.mldsa().sig_len()
    }
}

/// Builds `M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ PH(M)` (RFC 10073
/// §2.2).
fn message_representative(
    params: CompositeMlDsaParams,
    msg: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, Error> {
    let ctx_len = u8::try_from(ctx.len()).map_err(|_| Error::InvalidLength)?;
    let spec = params.spec();
    let mut ph = [0u8; 64];
    let ph_len = if spec.ph.is_xof() {
        let mut h = Hasher::new(spec.ph);
        h.update(msg);
        let out = ph.get_mut(..SHAKE256_PH_LEN).ok_or(Error::InvalidLength)?;
        h.finalize_xof_into(out)?;
        SHAKE256_PH_LEN
    } else {
        digest::hash(spec.ph, msg, &mut ph)?
    };
    let ph = ph.get(..ph_len).ok_or(Error::InvalidLength)?;
    let label = spec.label.as_bytes();
    let mut m = Vec::with_capacity(PREFIX.len() + label.len() + 1 + ctx.len() + ph.len());
    m.extend_from_slice(PREFIX);
    m.extend_from_slice(label);
    m.push(ctx_len);
    m.extend_from_slice(ctx);
    m.extend_from_slice(ph);
    Ok(m)
}

/// Digest `alg` of `data` (RSA and ECDSA components).
fn hash_of(alg: DigestAlgorithm, data: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = vec![0u8; alg.output_len()];
    digest::hash(alg, data, &mut out)?;
    Ok(out)
}

/// DER content of the curve OID.
const fn curve_oid(curve: EcCurve) -> &'static [u8] {
    match curve {
        EcCurve::P256 => OID_P256,
        EcCurve::P384 => OID_P384,
    }
}

/// Public key of the classical component.
#[derive(Clone)]
enum TradPublic {
    /// RSA.
    Rsa(RsaPublicKey),
    /// ECDSA.
    Ec(EcPublicKey),
    /// Ed25519.
    Ed25519(Ed25519PublicKey),
    /// Ed448.
    Ed448(Ed448PublicKey),
}

impl TradPublic {
    /// Decodes a DER `RSAPublicKey`, an uncompressed point or a raw EdDSA key,
    /// depending on `trad`.
    fn parse(trad: Trad, bytes: &[u8]) -> Result<Self, Error> {
        match trad {
            Trad::Rsa { bits, .. } => {
                let mut outer = Reader::new(bytes);
                let mut seq = outer.nested(SEQUENCE)?;
                let n = seq.uint()?;
                let e = seq.uint()?;
                seq.finish()?;
                outer.finish()?;
                let key = RsaPublicKey::new(n, e)?;
                if key.bits() != bits {
                    return Err(Error::InvalidInput);
                }
                Ok(Self::Rsa(key))
            }
            Trad::Ecdsa { curve, .. } => {
                if bytes.len() != 1 + 2 * curve.field_len() || bytes.first() != Some(&0x04) {
                    return Err(Error::InvalidInput);
                }
                EcPublicKey::from_sec1(curve, bytes).map(Self::Ec)
            }
            Trad::Ed25519 => {
                let b: &[u8; 32] = bytes.try_into().map_err(|_| Error::InvalidInput)?;
                Ok(Self::Ed25519(Ed25519PublicKey::from_bytes(b)))
            }
            Trad::Ed448 => {
                let b: &[u8; 57] = bytes.try_into().map_err(|_| Error::InvalidInput)?;
                Ok(Self::Ed448(Ed448PublicKey::from_bytes(b)))
            }
        }
    }

    /// Verifies the classical signature `sig` over `m` (`M'`).
    fn verify(&self, trad: Trad, m: &[u8], sig: &[u8]) -> Result<(), Error> {
        let fail = Error::VerificationFailed;
        match (self, trad) {
            (Self::Rsa(key), Trad::Rsa { scheme, .. }) => match scheme {
                RsaScheme::Pss(h) => {
                    let d = hash_of(h, m)?;
                    let salt = PssSaltLen::Len(h.output_len());
                    key.verify_pss(h, h, &d, salt, sig)
                }
                RsaScheme::Pkcs15(h) => key.verify_pkcs1v15(Some(h), &hash_of(h, m)?, sig),
            },
            (Self::Ec(key), Trad::Ecdsa { hash, .. }) => {
                let mut outer = Reader::new(sig);
                let mut seq = outer.nested(SEQUENCE).map_err(|_| fail)?;
                let r = seq.uint().map_err(|_| fail)?;
                let s = seq.uint().map_err(|_| fail)?;
                seq.finish().map_err(|_| fail)?;
                outer.finish().map_err(|_| fail)?;
                key.verify(&hash_of(hash, m)?, r, s)
            }
            (Self::Ed25519(key), Trad::Ed25519) => {
                let s: &[u8; 64] = sig.try_into().map_err(|_| fail)?;
                key.verify(m, s, Ed25519Variant::Pure)
            }
            (Self::Ed448(key), Trad::Ed448) => {
                let s: &[u8; 114] = sig.try_into().map_err(|_| fail)?;
                key.verify(m, s, Ed448Variant::Pure(&[]))
            }
            _ => Err(fail),
        }
    }
}

/// Composite public key (`pkML ‖ pkTrad`).
#[derive(Clone)]
pub struct CompositeMlDsaPublicKey {
    /// Variant.
    params: CompositeMlDsaParams,
    /// ML-DSA component.
    mldsa: MlDsaPublicKey,
    /// Classical component.
    trad: TradPublic,
    /// Full encoding.
    bytes: Vec<u8>,
}

impl CompositeMlDsaPublicKey {
    /// Decodes a composite public key (RFC 10073 §4.1).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] / [`Error::InvalidLength`] if a component is
    /// malformed or the wrong size; [`Error::Prohibited`] for an RSA key under
    /// 2048 bits.
    pub fn from_bytes(params: CompositeMlDsaParams, pk: &[u8]) -> Result<Self, Error> {
        let spec = params.spec();
        let (ml, tr) = pk
            .split_at_checked(params.mldsa_pk_len())
            .ok_or(Error::InvalidLength)?;
        Ok(Self {
            params,
            mldsa: MlDsaPublicKey::from_bytes(spec.mldsa, ml)?,
            trad: TradPublic::parse(spec.trad, tr)?,
            bytes: pk.to_vec(),
        })
    }

    /// Variant.
    #[must_use]
    pub fn params(&self) -> CompositeMlDsaParams {
        self.params
    }

    /// Encoding (`pkML ‖ pkTrad`).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Verifies the composite signature `sig` of `msg` in application context
    /// `ctx` (≤ 255 bytes, empty by default). Valid only if **both** components
    /// are (RFC 10073 §3.3).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `ctx` exceeds 255 bytes,
    /// [`Error::VerificationFailed`] for any invalid signature.
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), Error> {
        crate::selftest::gate(crate::selftest::Family::Composite)?;
        let spec = self.params.spec();
        let m = message_representative(self.params, msg, ctx)?;
        let (ml_sig, tr_sig) = sig
            .split_at_checked(self.params.mldsa_sig_len())
            .ok_or(Error::VerificationFailed)?;
        self.mldsa
            .verify(&m, spec.label.as_bytes(), ml_sig)
            .map_err(|_| Error::VerificationFailed)?;
        self.trad
            .verify(spec.trad, &m, tr_sig)
            .map_err(|_| Error::VerificationFailed)
    }
}

impl fmt::Debug for CompositeMlDsaPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompositeMlDsaPublicKey")
            .field("params", &self.params)
            .finish_non_exhaustive()
    }
}

/// Private key of the classical component.
enum TradPrivate {
    /// RSA (with CRT components; boxed, the key is large).
    Rsa(Box<RsaPrivateKey>),
    /// ECDSA.
    Ec(EcPrivateKey),
    /// Ed25519.
    Ed25519(Ed25519PrivateKey),
    /// Ed448.
    Ed448(Ed448PrivateKey),
}

impl TradPrivate {
    /// Generates a fresh key (never reused, RFC 10073 §3.1).
    fn generate(trad: Trad) -> Result<Self, Error> {
        match trad {
            Trad::Rsa { bits, .. } => {
                RsaPrivateKey::generate(bits, &RSA_E).map(|k| Self::Rsa(Box::new(k)))
            }
            Trad::Ecdsa { curve, .. } => EcPrivateKey::generate(curve).map(Self::Ec),
            Trad::Ed25519 => Ed25519PrivateKey::generate().map(Self::Ed25519),
            Trad::Ed448 => Ed448PrivateKey::generate().map(Self::Ed448),
        }
    }

    /// Decodes `RSAPrivateKey`, `ECPrivateKey` or a raw EdDSA seed.
    fn parse(trad: Trad, bytes: &[u8]) -> Result<Self, Error> {
        match trad {
            Trad::Rsa { bits, .. } => {
                let mut outer = Reader::new(bytes);
                let mut seq = outer.nested(SEQUENCE)?;
                // version 0: two factors, no `otherPrimeInfos`.
                seq.version(0)?;
                let n = seq.uint()?;
                let e = seq.uint()?;
                let d = seq.uint()?;
                let crt = RsaCrtComponents {
                    p: seq.uint()?,
                    q: seq.uint()?,
                    dp: seq.uint()?,
                    dq: seq.uint()?,
                    qinv: seq.uint()?,
                };
                seq.finish()?;
                outer.finish()?;
                let key = RsaPrivateKey::new(n, e, d, Some(crt))?;
                if key.public_key().bits() != bits {
                    return Err(Error::InvalidInput);
                }
                key.check()?;
                Ok(Self::Rsa(Box::new(key)))
            }
            Trad::Ecdsa { curve, .. } => {
                let mut outer = Reader::new(bytes);
                let mut seq = outer.nested(SEQUENCE)?;
                seq.version(1)?;
                let d = seq.tlv(OCTET_STRING)?;
                let mut params = seq.nested(CONTEXT_0)?;
                let oid = params.tlv(OID)?;
                params.finish()?;
                // `publicKey` absent (RFC 10073 §4.2).
                seq.finish()?;
                outer.finish()?;
                if d.len() != curve.scalar_len() || oid != curve_oid(curve) {
                    return Err(Error::InvalidInput);
                }
                EcPrivateKey::from_bytes(curve, d).map(Self::Ec)
            }
            Trad::Ed25519 => {
                let b: &[u8; 32] = bytes.try_into().map_err(|_| Error::InvalidInput)?;
                Ok(Self::Ed25519(Ed25519PrivateKey::from_seed(b)))
            }
            Trad::Ed448 => {
                let b: &[u8; 57] = bytes.try_into().map_err(|_| Error::InvalidInput)?;
                Ok(Self::Ed448(Ed448PrivateKey::from_seed(b)))
            }
        }
    }

    /// Encoding of the matching public key.
    fn public_bytes(&self) -> Result<Vec<u8>, Error> {
        match self {
            Self::Rsa(k) => {
                let p = k.public_key();
                der::uint_sequence(&[&p.n(), &p.e()])
            }
            Self::Ec(k) => Ok(k.public_key().to_sec1(false)),
            Self::Ed25519(k) => Ok(k.public_key().to_bytes().to_vec()),
            Self::Ed448(k) => Ok(k.public_key().to_bytes().to_vec()),
        }
    }

    /// Private encoding (wiped on drop).
    fn private_bytes(&self, trad: Trad) -> Result<SecretBytes, Error> {
        match self {
            Self::Rsa(k) => {
                let p = k.public_key();
                let [cp, cq, dp, dq, qinv] = k.crt_components().ok_or(Error::Unsupported)?;
                let (n, e, d) = (p.n(), p.e(), k.d());
                der::uint_sequence_secret(&[
                    &[0],
                    &n,
                    &e,
                    d.expose_secret(),
                    cp.expose_secret(),
                    cq.expose_secret(),
                    dp.expose_secret(),
                    dq.expose_secret(),
                    qinv.expose_secret(),
                ])
            }
            Self::Ec(k) => {
                let Trad::Ecdsa { curve, .. } = trad else {
                    return Err(Error::InvalidInput);
                };
                let oid = curve_oid(curve);
                let d = k.d();
                let oid_len = der::tlv_len(oid.len());
                let content = der::uint_len(&[1]) + der::tlv_len(d.len()) + der::tlv_len(oid_len);
                let mut out = SecretBytes::zeroed(der::tlv_len(content));
                let mut w = Writer::new(out.expose_secret_mut());
                w.header(SEQUENCE, content)?;
                w.uint(&[1])?;
                w.tlv(OCTET_STRING, d.expose_secret())?;
                w.header(CONTEXT_0, oid_len)?;
                w.tlv(OID, oid)?;
                w.finish()?;
                Ok(out)
            }
            Self::Ed25519(k) => Ok(SecretBytes::from_slice(k.seed().expose_secret())),
            Self::Ed448(k) => Ok(SecretBytes::from_slice(k.seed().expose_secret())),
        }
    }

    /// Signs `m` (`M'`).
    fn sign(&self, trad: Trad, m: &[u8]) -> Result<Vec<u8>, Error> {
        match (self, trad) {
            (Self::Rsa(key), Trad::Rsa { scheme, .. }) => {
                let mut out = vec![0u8; key.public_key().size()];
                match scheme {
                    RsaScheme::Pss(h) => {
                        let salt = PssSaltLen::Len(h.output_len());
                        key.sign_pss(h, h, &hash_of(h, m)?, salt, &mut out)?;
                    }
                    RsaScheme::Pkcs15(h) => {
                        key.sign_pkcs1v15(Some(h), &hash_of(h, m)?, &mut out)?
                    }
                }
                Ok(out)
            }
            (Self::Ec(key), Trad::Ecdsa { hash, .. }) => {
                let (r, s) = key.sign(&hash_of(hash, m)?, EcdsaNonce::Random)?;
                der::uint_sequence(&[&r, &s])
            }
            (Self::Ed25519(key), Trad::Ed25519) => {
                key.sign(m, Ed25519Variant::Pure).map(|s| s.to_vec())
            }
            (Self::Ed448(key), Trad::Ed448) => {
                key.sign(m, Ed448Variant::Pure(&[])).map(|s| s.to_vec())
            }
            _ => Err(Error::InvalidInput),
        }
    }
}

/// Composite private key (ML-DSA seed ‖ classical key). All secret
/// components are wiped on drop.
pub struct CompositeMlDsaPrivateKey {
    /// Variant.
    params: CompositeMlDsaParams,
    /// ML-DSA component (expanded from the seed, which it keeps).
    mldsa: MlDsaPrivateKey,
    /// Classical component.
    trad: TradPrivate,
    /// Matching public key.
    public: CompositeMlDsaPublicKey,
}

impl CompositeMlDsaPrivateKey {
    /// Assembles the key and computes its public key.
    fn assemble(
        params: CompositeMlDsaParams,
        mldsa: MlDsaPrivateKey,
        trad: TradPrivate,
    ) -> Result<Self, Error> {
        let tr = trad.public_bytes()?;
        let ml = mldsa.public_key().as_bytes();
        let mut pk = Vec::with_capacity(ml.len() + tr.len());
        pk.extend_from_slice(ml);
        pk.extend_from_slice(&tr);
        let public = CompositeMlDsaPublicKey::from_bytes(params, &pk)?;
        Ok(Self {
            params,
            mldsa,
            trad,
            public,
        })
    }

    /// Generates a fresh key pair (RFC 10073 §3.1): ML-DSA seed and classical
    /// key drawn independently (RSA: e = 65537).
    ///
    /// # Errors
    ///
    /// Random generator or component self-test errors.
    pub fn generate(params: CompositeMlDsaParams) -> Result<Self, Error> {
        crate::selftest::gate(crate::selftest::Family::Composite)?;
        let spec = params.spec();
        let mldsa = MlDsaPrivateKey::generate(spec.mldsa)?;
        let trad = TradPrivate::generate(spec.trad)?;
        let key = Self::assemble(params, mldsa, trad)?;
        // Consistency test of the assembled pair (encodings included).
        let sig = key.sign(crate::selftest::PCT_MSG, &[])?;
        crate::selftest::pct(
            key.public
                .verify(crate::selftest::PCT_MSG, &[], &sig)
                .is_ok(),
        )?;
        Ok(key)
    }

    /// Decodes a composite private key (RFC 10073 §4.2: 32-byte ML-DSA seed
    /// followed by the classical key).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] / [`Error::InvalidLength`] for a malformed,
    /// inconsistent or wrongly sized component.
    pub fn from_bytes(params: CompositeMlDsaParams, sk: &[u8]) -> Result<Self, Error> {
        let spec = params.spec();
        let (seed, tr) = sk.split_at_checked(SEED_LEN).ok_or(Error::InvalidLength)?;
        let mut xi = SecretArray::<SEED_LEN>::zeroed();
        xi.expose_secret_mut().copy_from_slice(seed);
        let mldsa = MlDsaPrivateKey::from_seed(spec.mldsa, xi.expose_secret());
        let trad = TradPrivate::parse(spec.trad, tr)?;
        Self::assemble(params, mldsa, trad)
    }

    /// Private key encoding (ML-DSA seed ‖ classical key), wiped on drop.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] if the ML-DSA component no longer has its seed.
    pub fn to_bytes(&self) -> Result<SecretBytes, Error> {
        let seed = self.mldsa.seed().ok_or(Error::Unsupported)?;
        let tr = self.trad.private_bytes(self.params.spec().trad)?;
        let mut out = SecretBytes::zeroed(SEED_LEN + tr.len());
        let (a, b) = out
            .expose_secret_mut()
            .split_at_mut_checked(SEED_LEN)
            .ok_or(Error::InvalidLength)?;
        a.copy_from_slice(seed.expose_secret());
        b.copy_from_slice(tr.expose_secret());
        Ok(out)
    }

    /// Variant.
    #[must_use]
    pub fn params(&self) -> CompositeMlDsaParams {
        self.params
    }

    /// Matching public key.
    #[must_use]
    pub fn public_key(&self) -> &CompositeMlDsaPublicKey {
        &self.public
    }

    /// Signs `msg` in application context `ctx` (≤ 255 bytes, empty by
    /// default): `ML-DSA.Sign(M', ctx = Label) ‖ Trad.Sign(M')` (RFC 10073
    /// §3.2). ML-DSA is hedged, ECDSA uses a random nonce, PSS a random salt.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `ctx` exceeds 255 bytes; component errors
    /// (random generator, detected fault).
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
        crate::selftest::gate(crate::selftest::Family::Composite)?;
        self.sign_with(msg, ctx, false)
    }

    /// [`Self::sign`] with deterministic ML-DSA (`deterministic = true`):
    /// fully reproducible signature when the classical component is
    /// deterministic too (Ed25519, Ed448), used by the self-test.
    pub(crate) fn sign_with(
        &self,
        msg: &[u8],
        ctx: &[u8],
        deterministic: bool,
    ) -> Result<Vec<u8>, Error> {
        let spec = self.params.spec();
        let m = message_representative(self.params, msg, ctx)?;
        let ml = self.mldsa.sign(&m, spec.label.as_bytes(), deterministic)?;
        let tr = self.trad.sign(spec.trad, &m)?;
        let mut sig = ml;
        sig.extend_from_slice(&tr);
        Ok(sig)
    }
}

impl fmt::Debug for CompositeMlDsaPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompositeMlDsaPrivateKey")
            .field("params", &self.params)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn names_oids_and_labels_are_consistent() {
        for &p in CompositeMlDsaParams::ALL {
            assert_eq!(CompositeMlDsaParams::from_name(p.name()).unwrap(), p);
            assert_eq!(
                CompositeMlDsaParams::from_name(&format!("id-{}", p.name())).unwrap(),
                p
            );
            assert_eq!(CompositeMlDsaParams::from_name(p.oid()).unwrap(), p);
            assert_eq!(p.label(), format!("COMPSIG-{}", p.name()));
        }
        assert_eq!(
            CompositeMlDsaParams::from_name("MLDSA65-RSA2048-PSS-SHA256"),
            Err(Error::UnknownAlgorithm)
        );
    }

    #[test]
    fn max_signature_len_bounds_real_signatures() {
        for p in [
            CompositeMlDsaParams::MlDsa44Ed25519,
            CompositeMlDsaParams::MlDsa65EcdsaP256,
            CompositeMlDsaParams::MlDsa87EcdsaP384,
            CompositeMlDsaParams::MlDsa87Ed448,
        ] {
            let k = CompositeMlDsaPrivateKey::generate(p).unwrap();
            let s = k.sign(b"m", b"").unwrap();
            assert!(s.len() <= p.max_signature_len(), "{}", p.name());
            assert!(s.len() + 40 > p.max_signature_len(), "{}", p.name());
        }
        assert_eq!(
            CompositeMlDsaParams::MlDsa65Rsa4096Pss.max_signature_len(),
            MlDsaParams::MlDsa65.sig_len() + 512
        );
    }

    #[test]
    fn brainpool_and_p521_variants_are_prohibited() {
        for n in [
            "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512",
            "MLDSA87-ECDSA-brainpoolP384r1-SHA512",
            "id-MLDSA87-ECDSA-P521-SHA512",
            "1.3.6.1.5.5.7.6.47",
            "1.3.6.1.5.5.7.6.50",
            "1.3.6.1.5.5.7.6.54",
        ] {
            assert!(
                matches!(
                    CompositeMlDsaParams::from_name(n),
                    Err(Error::Prohibited { .. })
                ),
                "{n}"
            );
        }
    }

    #[test]
    fn message_representative_layout() {
        let p = CompositeMlDsaParams::MlDsa65EcdsaP256;
        let m = message_representative(p, b"abc", b"xy").unwrap();
        let label = p.label().as_bytes();
        assert!(m.starts_with(PREFIX));
        assert_eq!(&m[PREFIX.len()..PREFIX.len() + label.len()], label);
        let rest = &m[PREFIX.len() + label.len()..];
        assert_eq!(&rest[..3], &[2, b'x', b'y']);
        assert_eq!(rest.len(), 3 + 64);
        assert_eq!(
            message_representative(p, b"", &[0; 256]),
            Err(Error::InvalidLength)
        );
    }
}
