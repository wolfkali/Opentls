//! Composite ML-DSA (RFC 10073, "Composite ML-DSA for use in X.509 PKI",
//! Proposed Standard, November 2026): object identifiers and the mapping
//! between them and [`CompositeMlDsaParams`] (`docs/specs/decisions.md`
//! §1.15, §1.35).
//!
//! ## Encodings (RFC 10073 §4, §5)
//!
//! | Structure | Encoding |
//! |---|---|
//! | `AlgorithmIdentifier` (key, signature) | variant OID, parameters **absent** |
//! | `subjectPublicKey` (SPKI BIT STRING) | `pkML ‖ pkTrad`, raw |
//! | `privateKey` (PKCS#8 OCTET STRING) | `seed (32 bytes) ‖ skTrad`, raw |
//! | `signatureValue` (BIT STRING) | `sigML ‖ sigTrad`, raw |
//!
//! The same OID names the key and the signature algorithm. X.509 signatures
//! use the empty application context (RFC 10073 §5.2).
//!
//! The 15 variants retained by `crypto-core` are known; the Brainpool and
//! P-521 variants (`.47`, `.50`, `.54`) are refused (`Prohibited`) by the
//! OID policy, like the curves themselves (§1.12).
//!
//! The OIDs are not in [`crate::oid::REGISTRY`]: that table carries
//! OpenSSL's own names, and OpenSSL 4.0 does not know these algorithms
//! (`openssl list -signature-algorithms`), so it prints them in dotted
//! form; OpenTLS does the same.
//!
//! ## Hook for TLS 1.3
//!
//! A TLS signature scheme that names a composite variant maps to
//! [`crate::signature::SignatureAlgorithm::CompositeMlDsa`]; the key
//! compatibility check is
//! [`crate::signature::SignatureAlgorithm::matches_key`], and the signing
//! / verification paths are the generic [`crate::key::PrivateKey::sign`] /
//! [`crate::key::PublicKey::verify`] (empty context), or
//! [`crate::key::PrivateKey::sign_composite`] /
//! [`crate::key::PublicKey::verify_composite`] when a protocol fixes a
//! non-empty application context.

use crypto_core::pqc::CompositeMlDsaParams;

use crate::oid::{ObjectIdentifier, Oid};

/// `id-MLDSA44-RSA2048-PSS-SHA256`.
pub const ID_MLDSA44_RSA2048_PSS_SHA256: Oid = Oid::from_dotted("1.3.6.1.5.5.7.6.37");
/// `id-MLDSA44-RSA2048-PKCS15-SHA256`.
pub const ID_MLDSA44_RSA2048_PKCS15_SHA256: Oid = Oid::from_dotted("1.3.6.1.5.5.7.6.38");
/// `id-MLDSA44-Ed25519-SHA512`.
pub const ID_MLDSA44_ED25519_SHA512: Oid = Oid::from_dotted("1.3.6.1.5.5.7.6.39");
/// `id-MLDSA44-ECDSA-P256-SHA256`.
pub const ID_MLDSA44_ECDSA_P256_SHA256: Oid = Oid::from_dotted("1.3.6.1.5.5.7.6.40");
/// `id-MLDSA65-RSA3072-PSS-SHA512`.
pub const ID_MLDSA65_RSA3072_PSS_SHA512: Oid = Oid::from_dotted("1.3.6.1.5.5.7.6.41");
/// `id-MLDSA65-RSA3072-PKCS15-SHA512`.
pub const ID_MLDSA65_RSA3072_PKCS15_SHA512: Oid = Oid::from_dotted("1.3.6.1.5.5.7.6.42");
/// `id-MLDSA65-RSA4096-PSS-SHA512`.
pub const ID_MLDSA65_RSA4096_PSS_SHA512: Oid = Oid::from_dotted("1.3.6.1.5.5.7.6.43");
/// `id-MLDSA65-RSA4096-PKCS15-SHA512`.
pub const ID_MLDSA65_RSA4096_PKCS15_SHA512: Oid = Oid::from_dotted("1.3.6.1.5.5.7.6.44");
/// `id-MLDSA65-ECDSA-P256-SHA512`.
pub const ID_MLDSA65_ECDSA_P256_SHA512: Oid = Oid::from_dotted("1.3.6.1.5.5.7.6.45");
/// `id-MLDSA65-ECDSA-P384-SHA512`.
pub const ID_MLDSA65_ECDSA_P384_SHA512: Oid = Oid::from_dotted("1.3.6.1.5.5.7.6.46");
/// `id-MLDSA65-Ed25519-SHA512`.
pub const ID_MLDSA65_ED25519_SHA512: Oid = Oid::from_dotted("1.3.6.1.5.5.7.6.48");
/// `id-MLDSA87-ECDSA-P384-SHA512`.
pub const ID_MLDSA87_ECDSA_P384_SHA512: Oid = Oid::from_dotted("1.3.6.1.5.5.7.6.49");
/// `id-MLDSA87-Ed448-SHAKE256`.
pub const ID_MLDSA87_ED448_SHAKE256: Oid = Oid::from_dotted("1.3.6.1.5.5.7.6.51");
/// `id-MLDSA87-RSA3072-PSS-SHA512`.
pub const ID_MLDSA87_RSA3072_PSS_SHA512: Oid = Oid::from_dotted("1.3.6.1.5.5.7.6.52");
/// `id-MLDSA87-RSA4096-PSS-SHA512`.
pub const ID_MLDSA87_RSA4096_PSS_SHA512: Oid = Oid::from_dotted("1.3.6.1.5.5.7.6.53");

/// Composite variants and their OIDs (RFC 10073 §7 table).
pub(crate) const COMPOSITE_ML_DSA: [(Oid, CompositeMlDsaParams); 15] = [
    (
        ID_MLDSA44_RSA2048_PSS_SHA256,
        CompositeMlDsaParams::MlDsa44Rsa2048Pss,
    ),
    (
        ID_MLDSA44_RSA2048_PKCS15_SHA256,
        CompositeMlDsaParams::MlDsa44Rsa2048Pkcs15,
    ),
    (
        ID_MLDSA44_ED25519_SHA512,
        CompositeMlDsaParams::MlDsa44Ed25519,
    ),
    (
        ID_MLDSA44_ECDSA_P256_SHA256,
        CompositeMlDsaParams::MlDsa44EcdsaP256,
    ),
    (
        ID_MLDSA65_RSA3072_PSS_SHA512,
        CompositeMlDsaParams::MlDsa65Rsa3072Pss,
    ),
    (
        ID_MLDSA65_RSA3072_PKCS15_SHA512,
        CompositeMlDsaParams::MlDsa65Rsa3072Pkcs15,
    ),
    (
        ID_MLDSA65_RSA4096_PSS_SHA512,
        CompositeMlDsaParams::MlDsa65Rsa4096Pss,
    ),
    (
        ID_MLDSA65_RSA4096_PKCS15_SHA512,
        CompositeMlDsaParams::MlDsa65Rsa4096Pkcs15,
    ),
    (
        ID_MLDSA65_ECDSA_P256_SHA512,
        CompositeMlDsaParams::MlDsa65EcdsaP256,
    ),
    (
        ID_MLDSA65_ECDSA_P384_SHA512,
        CompositeMlDsaParams::MlDsa65EcdsaP384,
    ),
    (
        ID_MLDSA65_ED25519_SHA512,
        CompositeMlDsaParams::MlDsa65Ed25519,
    ),
    (
        ID_MLDSA87_ECDSA_P384_SHA512,
        CompositeMlDsaParams::MlDsa87EcdsaP384,
    ),
    (
        ID_MLDSA87_ED448_SHAKE256,
        CompositeMlDsaParams::MlDsa87Ed448,
    ),
    (
        ID_MLDSA87_RSA3072_PSS_SHA512,
        CompositeMlDsaParams::MlDsa87Rsa3072Pss,
    ),
    (
        ID_MLDSA87_RSA4096_PSS_SHA512,
        CompositeMlDsaParams::MlDsa87Rsa4096Pss,
    ),
];

/// Composite variant designated by `oid`, if any.
#[must_use]
pub fn params_from_oid(oid: ObjectIdentifier<'_>) -> Option<CompositeMlDsaParams> {
    crate::key::find(&COMPOSITE_ML_DSA, oid)
}

/// OID of the composite variant `params`.
#[must_use]
pub fn oid_of(params: CompositeMlDsaParams) -> Oid {
    COMPOSITE_ML_DSA
        .iter()
        .find(|(_, p)| *p == params)
        .map_or(ID_MLDSA65_ECDSA_P256_SHA512, |(o, _)| *o)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The table agrees with `crypto-core`'s own dotted OIDs, both ways.
    #[test]
    fn table_matches_crypto_core() {
        assert_eq!(COMPOSITE_ML_DSA.len(), CompositeMlDsaParams::ALL.len());
        for &p in CompositeMlDsaParams::ALL {
            let o = oid_of(p);
            assert_eq!(o.to_string(), p.oid(), "{}", p.name());
            let read = ObjectIdentifier::from_content(o.as_bytes()).unwrap();
            assert_eq!(params_from_oid(read), Some(p));
        }
    }
}
