//! Composite ML-DSA key generation (RFC 10073, decisions.md §1.36).
//!
//! Composite keys belong to no [`SecurityProfile`](crate::SecurityProfile)
//! (§1.34): [`KeyPair::generate`] never yields one. They are generated on
//! explicit request with [`KeyPair::generate_composite`], for one of the
//! fifteen [`CompositeAlgorithm`] variants, and then behave like any other
//! PKCS#8 key pair: [`Signer`](crate::Signer), certificate requests,
//! identities, encrypted PKCS#8 export
//! ([`KeyPair::to_encrypted_pkcs8_pem`]).
//!
//! Validation: this module's tests; `tests/composite_identities.rs`.

use crate::error::{Facade, Result};
use crate::keys::KeyPair;
use crypto_core::pqc::CompositeMlDsaParams;
use formats_store::key::{KeySpec, PrivateKey as CorePrivateKey, PublicKey as CorePublicKey};

/// Composite ML-DSA signature algorithm (RFC 10073 §6): an ML-DSA key and a
/// classical key used together; a signature is valid only if both
/// components are.
///
/// The RSASSA-PKCS1-v1_5 variants (`…Pkcs15…`) are valid in X.509 and
/// PKCS#8 but refused as TLS identities (no TLS code point).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CompositeAlgorithm {
    /// `id-MLDSA44-RSA2048-PSS-SHA256`.
    MlDsa44Rsa2048Pss,
    /// `id-MLDSA44-RSA2048-PKCS15-SHA256`.
    MlDsa44Rsa2048Pkcs15,
    /// `id-MLDSA44-Ed25519-SHA512`.
    MlDsa44Ed25519,
    /// `id-MLDSA44-ECDSA-P256-SHA256`.
    MlDsa44EcdsaP256,
    /// `id-MLDSA65-RSA3072-PSS-SHA512`.
    MlDsa65Rsa3072Pss,
    /// `id-MLDSA65-RSA3072-PKCS15-SHA512`.
    MlDsa65Rsa3072Pkcs15,
    /// `id-MLDSA65-RSA4096-PSS-SHA512`.
    MlDsa65Rsa4096Pss,
    /// `id-MLDSA65-RSA4096-PKCS15-SHA512`.
    MlDsa65Rsa4096Pkcs15,
    /// `id-MLDSA65-ECDSA-P256-SHA512`.
    MlDsa65EcdsaP256,
    /// `id-MLDSA65-ECDSA-P384-SHA512`.
    MlDsa65EcdsaP384,
    /// `id-MLDSA65-Ed25519-SHA512`.
    MlDsa65Ed25519,
    /// `id-MLDSA87-ECDSA-P384-SHA512`.
    MlDsa87EcdsaP384,
    /// `id-MLDSA87-Ed448-SHAKE256`.
    MlDsa87Ed448,
    /// `id-MLDSA87-RSA3072-PSS-SHA512`.
    MlDsa87Rsa3072Pss,
    /// `id-MLDSA87-RSA4096-PSS-SHA512`.
    MlDsa87Rsa4096Pss,
}

impl CompositeAlgorithm {
    /// Every variant, in RFC 10073 order.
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

    /// Name (RFC 10073 without the `id-` prefix), for example
    /// `MLDSA65-ECDSA-P256-SHA512`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.params().name()
    }

    /// Object identifier, in dotted notation.
    #[must_use]
    pub const fn oid(self) -> &'static str {
        self.params().oid()
    }

    /// Core parameter set.
    pub(crate) const fn params(self) -> CompositeMlDsaParams {
        match self {
            Self::MlDsa44Rsa2048Pss => CompositeMlDsaParams::MlDsa44Rsa2048Pss,
            Self::MlDsa44Rsa2048Pkcs15 => CompositeMlDsaParams::MlDsa44Rsa2048Pkcs15,
            Self::MlDsa44Ed25519 => CompositeMlDsaParams::MlDsa44Ed25519,
            Self::MlDsa44EcdsaP256 => CompositeMlDsaParams::MlDsa44EcdsaP256,
            Self::MlDsa65Rsa3072Pss => CompositeMlDsaParams::MlDsa65Rsa3072Pss,
            Self::MlDsa65Rsa3072Pkcs15 => CompositeMlDsaParams::MlDsa65Rsa3072Pkcs15,
            Self::MlDsa65Rsa4096Pss => CompositeMlDsaParams::MlDsa65Rsa4096Pss,
            Self::MlDsa65Rsa4096Pkcs15 => CompositeMlDsaParams::MlDsa65Rsa4096Pkcs15,
            Self::MlDsa65EcdsaP256 => CompositeMlDsaParams::MlDsa65EcdsaP256,
            Self::MlDsa65EcdsaP384 => CompositeMlDsaParams::MlDsa65EcdsaP384,
            Self::MlDsa65Ed25519 => CompositeMlDsaParams::MlDsa65Ed25519,
            Self::MlDsa87EcdsaP384 => CompositeMlDsaParams::MlDsa87EcdsaP384,
            Self::MlDsa87Ed448 => CompositeMlDsaParams::MlDsa87Ed448,
            Self::MlDsa87Rsa3072Pss => CompositeMlDsaParams::MlDsa87Rsa3072Pss,
            Self::MlDsa87Rsa4096Pss => CompositeMlDsaParams::MlDsa87Rsa4096Pss,
        }
    }

    /// Variant of a core parameter set.
    fn from_params(p: CompositeMlDsaParams) -> Option<Self> {
        Self::ALL.iter().copied().find(|a| a.params() == p)
    }
}

impl KeyPair {
    /// New composite ML-DSA key pair of `algorithm` (system randomness).
    ///
    /// The key belongs to no security profile ([`Self::profile`] is
    /// `None`); it signs ([`Signer`](crate::Signer)), certifies
    /// ([`CsrBuilder`](crate::CsrBuilder)), serves as a TLS identity when
    /// experimental composite signatures are enabled (not the
    /// RSASSA-PKCS1-v1_5 variants), and leaves the process only as
    /// encrypted PKCS#8 ([`Self::to_encrypted_pkcs8_pem`]).
    ///
    /// ```
    /// use opentls::{CompositeAlgorithm, KeyPair};
    ///
    /// let key = KeyPair::generate_composite(CompositeAlgorithm::MlDsa65EcdsaP256)?;
    /// assert_eq!(key.composite_algorithm(), Some(CompositeAlgorithm::MlDsa65EcdsaP256));
    /// assert_eq!(key.profile(), None);
    /// # Ok::<(), opentls::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Crypto`](crate::ErrorKind::Crypto) if the random
    /// generator is unavailable. RSA variants take noticeably longer (RSA
    /// prime generation).
    pub fn generate_composite(algorithm: CompositeAlgorithm) -> Result<Self> {
        Self::from_core(
            CorePrivateKey::generate(KeySpec::CompositeMlDsa(algorithm.params())).facade()?,
        )
    }

    /// The composite algorithm of this key, `None` for a key of another
    /// algorithm.
    #[must_use]
    pub fn composite_algorithm(&self) -> Option<CompositeAlgorithm> {
        self.public_key().composite_algorithm()
    }
}

impl crate::PublicKey {
    /// The composite algorithm of this key, `None` for a key of another
    /// algorithm.
    #[must_use]
    pub fn composite_algorithm(&self) -> Option<CompositeAlgorithm> {
        match self.material() {
            crate::keys::PublicMaterial::Core(CorePublicKey::CompositeMlDsa(k)) => {
                CompositeAlgorithm::from_params(k.params())
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ErrorKind, PublicKey, Signer, Verifier};

    #[test]
    fn names_and_oids_follow_the_rfc() {
        assert_eq!(CompositeAlgorithm::ALL.len(), 15);
        for a in CompositeAlgorithm::ALL {
            assert_eq!(
                CompositeMlDsaParams::from_name(a.name()).unwrap(),
                a.params()
            );
            assert!(a.oid().starts_with("1.3.6.1.5.5.7.6."), "{}", a.oid());
            assert_eq!(CompositeAlgorithm::from_params(a.params()), Some(*a));
        }
        assert_eq!(
            CompositeAlgorithm::MlDsa87Ed448.name(),
            "MLDSA87-Ed448-SHAKE256"
        );
    }

    #[test]
    fn generate_sign_export_import() {
        for a in [
            CompositeAlgorithm::MlDsa44Ed25519,
            CompositeAlgorithm::MlDsa65EcdsaP256,
            CompositeAlgorithm::MlDsa87Ed448,
        ] {
            let key = KeyPair::generate_composite(a).unwrap();
            assert_eq!(key.composite_algorithm(), Some(a));
            assert_eq!(key.profile(), None);
            let public = key.public_key();
            assert_eq!(public.composite_algorithm(), Some(a));
            assert_eq!(public.profile(), None);
            // Signature with the key, verified with the public key.
            let sig = key.sign(b"message").unwrap();
            public.verify(b"message", &sig).unwrap();
            assert!(public.verify(b"other", &sig).is_err());
            // Encrypted PKCS#8 export, import back, same public key.
            let pem = key.to_encrypted_pkcs8_pem(b"password").unwrap();
            assert!(pem.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
            let back = KeyPair::from_pem(pem.as_bytes(), Some(b"password")).unwrap();
            assert_eq!(back.public_key(), public);
            assert_eq!(back.composite_algorithm(), Some(a));
            // SubjectPublicKeyInfo round trip.
            assert_eq!(PublicKey::from_der(&public.to_der()).unwrap(), public);
            // A fresh key differs.
            assert_ne!(KeyPair::generate_composite(a).unwrap().public_key(), public);
        }
    }

    #[test]
    fn other_keys_are_not_composite() {
        let k = KeyPair::generate(crate::SecurityProfile::PostQuantumHybrid).unwrap();
        assert_eq!(k.composite_algorithm(), None);
        assert_eq!(k.public_key().composite_algorithm(), None);
        assert_eq!(
            k.to_encrypted_pkcs8_pem(b"").unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }
}
