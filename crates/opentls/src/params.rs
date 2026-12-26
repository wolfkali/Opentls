//! Protocol parameters: versions, cipher suites, key exchange groups,
//! certificate types.
//!
//! The façade's own enums, mapped one to one onto `tls-proto`'s (decisions.md
//! §1.31: no core type in public signatures). They list only what the core
//! negotiates: forbidden versions and algorithms (CLAUDE.md §0.2) have no
//! variant at all.
//!
//! Validation: this module's tests (round trip with the core, names).

use tls_proto::config::MaxFragmentLength as CoreMfl;
use tls_proto::kx::NamedGroup;
use tls_proto::suites::{CipherSuite as CoreSuite, ProtocolVersion as CoreVersion};

/// Negotiated protocol version.
///
/// The order (`Ord`) is meaningful within one family only (TLS, DTLS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ProtocolVersion {
    /// TLS 1.2, hardened profile (ECDHE + AEAD, Extended Master Secret,
    /// no renegotiation; decisions.md §1.18).
    Tls12,
    /// TLS 1.3 (RFC 8446).
    Tls13,
    /// DTLS 1.2, hardened profile (RFC 6347 with the TLS 1.2 restrictions
    /// of decisions.md §1.18), on explicit request only.
    Dtls12,
    /// DTLS 1.3 (RFC 9147).
    Dtls13,
}

impl ProtocolVersion {
    /// Conventional name (`TLSv1.3`, `TLSv1.2`, `DTLSv1.3`, `DTLSv1.2`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tls12 => "TLSv1.2",
            Self::Tls13 => "TLSv1.3",
            Self::Dtls12 => "DTLSv1.2",
            Self::Dtls13 => "DTLSv1.3",
        }
    }

    /// Wire code (`0x0304` TLS 1.3, `0x0303` TLS 1.2, `0xFEFC` DTLS 1.3,
    /// `0xFEFD` DTLS 1.2).
    ///
    /// ```
    /// use opentls::ProtocolVersion;
    /// assert_eq!(ProtocolVersion::Tls13.code(), 0x0304);
    /// assert_eq!(ProtocolVersion::from_code(0xFEFC), Some(ProtocolVersion::Dtls13));
    /// ```
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::Tls12 => CoreVersion::TLS12_WIRE,
            Self::Tls13 => CoreVersion::TLS13_WIRE,
            Self::Dtls12 => CoreVersion::DTLS12_WIRE,
            Self::Dtls13 => CoreVersion::DTLS13_WIRE,
        }
    }

    /// Version of the wire code `code`, if OpenTLS supports it (older
    /// versions are refused, CLAUDE.md §0.2).
    #[must_use]
    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            CoreVersion::TLS12_WIRE => Some(Self::Tls12),
            CoreVersion::TLS13_WIRE => Some(Self::Tls13),
            CoreVersion::DTLS12_WIRE => Some(Self::Dtls12),
            CoreVersion::DTLS13_WIRE => Some(Self::Dtls13),
            _ => None,
        }
    }

    /// Version of the core.
    pub(crate) const fn from_core(v: CoreVersion) -> Self {
        match v {
            CoreVersion::Tls12 => Self::Tls12,
            CoreVersion::Tls13 => Self::Tls13,
        }
    }
}

impl core::fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

/// Versions a configuration accepts.
///
/// TLS 1.3 only by default; the hardened TLS 1.2 profile is enabled only by
/// choosing [`ProtocolVersions::Tls13AndHardenedTls12`] explicitly
/// (decisions.md §1.18), downgrade protection staying active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum ProtocolVersions {
    /// TLS 1.3 only (default).
    #[default]
    Tls13Only,
    /// TLS 1.3, falling back to the hardened TLS 1.2 profile when the peer
    /// does not support TLS 1.3.
    Tls13AndHardenedTls12,
}

impl ProtocolVersions {
    /// Versions of the core, the most recent first.
    pub(crate) fn to_core(self) -> Vec<CoreVersion> {
        match self {
            Self::Tls13Only => vec![CoreVersion::Tls13],
            Self::Tls13AndHardenedTls12 => vec![CoreVersion::Tls13, CoreVersion::Tls12],
        }
    }
}

/// Negotiated cipher suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CipherSuite {
    /// `TLS_AES_128_GCM_SHA256` (TLS 1.3).
    Tls13Aes128GcmSha256,
    /// `TLS_AES_256_GCM_SHA384` (TLS 1.3).
    Tls13Aes256GcmSha384,
    /// `TLS_CHACHA20_POLY1305_SHA256` (TLS 1.3).
    Tls13ChaCha20Poly1305Sha256,
    /// `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` (hardened TLS 1.2).
    EcdheEcdsaAes128GcmSha256,
    /// `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` (hardened TLS 1.2).
    EcdheEcdsaAes256GcmSha384,
    /// `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256` (hardened TLS 1.2).
    EcdheEcdsaChaCha20Poly1305Sha256,
    /// `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` (hardened TLS 1.2).
    EcdheRsaAes128GcmSha256,
    /// `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` (hardened TLS 1.2).
    EcdheRsaAes256GcmSha384,
    /// `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256` (hardened TLS 1.2).
    EcdheRsaChaCha20Poly1305Sha256,
}

impl CipherSuite {
    /// IANA name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tls13Aes128GcmSha256 => "TLS_AES_128_GCM_SHA256",
            Self::Tls13Aes256GcmSha384 => "TLS_AES_256_GCM_SHA384",
            Self::Tls13ChaCha20Poly1305Sha256 => "TLS_CHACHA20_POLY1305_SHA256",
            Self::EcdheEcdsaAes128GcmSha256 => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            Self::EcdheEcdsaAes256GcmSha384 => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            Self::EcdheEcdsaChaCha20Poly1305Sha256 => {
                "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
            }
            Self::EcdheRsaAes128GcmSha256 => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            Self::EcdheRsaAes256GcmSha384 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            Self::EcdheRsaChaCha20Poly1305Sha256 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        }
    }

    /// IANA code point.
    #[must_use]
    pub const fn code(self) -> u16 {
        self.to_core().to_u16()
    }

    /// Suite of the IANA code point `code`, if part of the base.
    ///
    /// ```
    /// use opentls::CipherSuite;
    /// let s = CipherSuite::from_code(0x1302).unwrap();
    /// assert_eq!(s.name(), "TLS_AES_256_GCM_SHA384");
    /// assert!(CipherSuite::from_code(0x0005).is_none());
    /// ```
    #[must_use]
    pub const fn from_code(code: u16) -> Option<Self> {
        match CoreSuite::from_u16(code) {
            Some(s) => Some(Self::from_core(s)),
            None => None,
        }
    }

    /// Protocol version the suite belongs to.
    #[must_use]
    pub const fn version(self) -> ProtocolVersion {
        ProtocolVersion::from_core(self.to_core().version())
    }

    /// Suite of the core.
    pub(crate) const fn from_core(s: CoreSuite) -> Self {
        match s {
            CoreSuite::Tls13Aes128GcmSha256 => Self::Tls13Aes128GcmSha256,
            CoreSuite::Tls13Aes256GcmSha384 => Self::Tls13Aes256GcmSha384,
            CoreSuite::Tls13ChaCha20Poly1305Sha256 => Self::Tls13ChaCha20Poly1305Sha256,
            CoreSuite::EcdheEcdsaAes128GcmSha256 => Self::EcdheEcdsaAes128GcmSha256,
            CoreSuite::EcdheEcdsaAes256GcmSha384 => Self::EcdheEcdsaAes256GcmSha384,
            CoreSuite::EcdheEcdsaChaCha20Poly1305Sha256 => Self::EcdheEcdsaChaCha20Poly1305Sha256,
            CoreSuite::EcdheRsaAes128GcmSha256 => Self::EcdheRsaAes128GcmSha256,
            CoreSuite::EcdheRsaAes256GcmSha384 => Self::EcdheRsaAes256GcmSha384,
            CoreSuite::EcdheRsaChaCha20Poly1305Sha256 => Self::EcdheRsaChaCha20Poly1305Sha256,
        }
    }

    /// Suite of the core.
    const fn to_core(self) -> CoreSuite {
        match self {
            Self::Tls13Aes128GcmSha256 => CoreSuite::Tls13Aes128GcmSha256,
            Self::Tls13Aes256GcmSha384 => CoreSuite::Tls13Aes256GcmSha384,
            Self::Tls13ChaCha20Poly1305Sha256 => CoreSuite::Tls13ChaCha20Poly1305Sha256,
            Self::EcdheEcdsaAes128GcmSha256 => CoreSuite::EcdheEcdsaAes128GcmSha256,
            Self::EcdheEcdsaAes256GcmSha384 => CoreSuite::EcdheEcdsaAes256GcmSha384,
            Self::EcdheEcdsaChaCha20Poly1305Sha256 => CoreSuite::EcdheEcdsaChaCha20Poly1305Sha256,
            Self::EcdheRsaAes128GcmSha256 => CoreSuite::EcdheRsaAes128GcmSha256,
            Self::EcdheRsaAes256GcmSha384 => CoreSuite::EcdheRsaAes256GcmSha384,
            Self::EcdheRsaChaCha20Poly1305Sha256 => CoreSuite::EcdheRsaChaCha20Poly1305Sha256,
        }
    }
}

impl core::fmt::Display for CipherSuite {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

/// Key exchange group (TLS `NamedGroup`).
///
/// Default preference of the core: hybrid post-quantum groups first
/// (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), then
/// `X25519`, `secp256r1`, `secp384r1`, `X448`. Pure ML-KEM groups and
/// `MLKEM1024X448` are used only when configured. Post-quantum groups are
/// never used with TLS 1.2. Hidden variants are the experimental HQC
/// groups (decisions.md §1.36): private-use, provisional code points that
/// interoperate with no other implementation, no semver promise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyExchangeGroup {
    /// `X25519MLKEM768` (hybrid, default first choice).
    X25519MlKem768,
    /// `SecP256r1MLKEM768` (hybrid).
    SecP256r1MlKem768,
    /// `SecP384r1MLKEM1024` (hybrid).
    SecP384r1MlKem1024,
    /// `MLKEM1024X448` (hybrid; OpenTLS addition, decisions.md §1.30).
    MlKem1024X448,
    /// `MLKEM512` (pure ML-KEM).
    MlKem512,
    /// `MLKEM768` (pure ML-KEM).
    MlKem768,
    /// `MLKEM1024` (pure ML-KEM).
    MlKem1024,
    /// `x25519` (classical).
    X25519,
    /// `x448` (classical).
    X448,
    /// `secp256r1` (classical).
    Secp256r1,
    /// `secp384r1` (classical).
    Secp384r1,
    /// Experimental `HQCKEM128` (draft-preussmattsson-tls-hqckem-03, private-use
    /// provisional code point, decisions.md §1.36; no semver promise).
    #[doc(hidden)]
    HqcKem128,
    /// Experimental `HQCKEM192` (draft-preussmattsson-tls-hqckem-03, private-use
    /// provisional code point, decisions.md §1.36; no semver promise).
    #[doc(hidden)]
    HqcKem192,
    /// Experimental `HQCKEM256` (draft-preussmattsson-tls-hqckem-03, private-use
    /// provisional code point, decisions.md §1.36; no semver promise).
    #[doc(hidden)]
    HqcKem256,
    /// Experimental `HQCKEM192X25519` (draft-preussmattsson-tls-hqckem-03, private-use
    /// provisional code point, decisions.md §1.36; no semver promise).
    #[doc(hidden)]
    HqcKem192X25519,
    /// Experimental `HQCKEM256X448` (draft-preussmattsson-tls-hqckem-03, private-use
    /// provisional code point, decisions.md §1.36; no semver promise).
    #[doc(hidden)]
    HqcKem256X448,
    /// Experimental `HQCKEM192MLKEM768` (draft-preussmattsson-tls-hqckem-03, private-use
    /// provisional code point, decisions.md §1.36; no semver promise).
    #[doc(hidden)]
    HqcKem192MlKem768,
    /// Experimental `HQCKEM256MLKEM1024` (draft-preussmattsson-tls-hqckem-03, private-use
    /// provisional code point, decisions.md §1.36; no semver promise).
    #[doc(hidden)]
    HqcKem256MlKem1024,
    /// Experimental `HQCKEM192MLKEM768X25519` (draft-preussmattsson-tls-hqckem-03, private-use
    /// provisional code point, decisions.md §1.36; no semver promise).
    #[doc(hidden)]
    HqcKem192MlKem768X25519,
    /// Experimental `HQCKEM256MLKEM1024X448` (draft-preussmattsson-tls-hqckem-03, private-use
    /// provisional code point, decisions.md §1.36; no semver promise).
    #[doc(hidden)]
    HqcKem256MlKem1024X448,
}

impl KeyExchangeGroup {
    /// Default preference list of the core, best first.
    #[must_use]
    pub fn defaults() -> Vec<Self> {
        NamedGroup::DEFAULT
            .into_iter()
            .map(Self::from_core)
            .collect()
    }

    /// Name as used by OpenSSL group lists (`X25519MLKEM768`, `x25519`…).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::X25519MlKem768 => "X25519MLKEM768",
            Self::SecP256r1MlKem768 => "SecP256r1MLKEM768",
            Self::SecP384r1MlKem1024 => "SecP384r1MLKEM1024",
            Self::MlKem1024X448 => "MLKEM1024X448",
            Self::MlKem512 => "MLKEM512",
            Self::MlKem768 => "MLKEM768",
            Self::MlKem1024 => "MLKEM1024",
            Self::X25519 => "x25519",
            Self::X448 => "x448",
            Self::Secp256r1 => "secp256r1",
            Self::Secp384r1 => "secp384r1",
            Self::HqcKem128 => "HQCKEM128",
            Self::HqcKem192 => "HQCKEM192",
            Self::HqcKem256 => "HQCKEM256",
            Self::HqcKem192X25519 => "HQCKEM192X25519",
            Self::HqcKem256X448 => "HQCKEM256X448",
            Self::HqcKem192MlKem768 => "HQCKEM192MLKEM768",
            Self::HqcKem256MlKem1024 => "HQCKEM256MLKEM1024",
            Self::HqcKem192MlKem768X25519 => "HQCKEM192MLKEM768X25519",
            Self::HqcKem256MlKem1024X448 => "HQCKEM256MLKEM1024X448",
        }
    }

    /// IANA code point.
    #[must_use]
    pub const fn code(self) -> u16 {
        self.to_core().to_u16()
    }

    /// Group of the IANA code point `code`, if supported.
    ///
    /// ```
    /// use opentls::KeyExchangeGroup;
    /// assert_eq!(KeyExchangeGroup::from_code(0x11EC), Some(KeyExchangeGroup::X25519MlKem768));
    /// ```
    #[must_use]
    pub const fn from_code(code: u16) -> Option<Self> {
        match NamedGroup::from_u16(code) {
            Some(g) => Some(Self::from_core(g)),
            None => None,
        }
    }

    /// Post-quantum group (hybrid, pure ML-KEM or experimental HQC)?
    #[must_use]
    pub const fn is_post_quantum(self) -> bool {
        self.to_core().is_hybrid()
    }

    /// Group of the core.
    pub(crate) const fn from_core(g: NamedGroup) -> Self {
        match g {
            NamedGroup::X25519MlKem768 => Self::X25519MlKem768,
            NamedGroup::SecP256r1MlKem768 => Self::SecP256r1MlKem768,
            NamedGroup::SecP384r1MlKem1024 => Self::SecP384r1MlKem1024,
            NamedGroup::MlKem1024X448 => Self::MlKem1024X448,
            NamedGroup::MlKem512 => Self::MlKem512,
            NamedGroup::MlKem768 => Self::MlKem768,
            NamedGroup::MlKem1024 => Self::MlKem1024,
            NamedGroup::X25519 => Self::X25519,
            NamedGroup::X448 => Self::X448,
            NamedGroup::Secp256r1 => Self::Secp256r1,
            NamedGroup::Secp384r1 => Self::Secp384r1,
            NamedGroup::HqcKem128 => Self::HqcKem128,
            NamedGroup::HqcKem192 => Self::HqcKem192,
            NamedGroup::HqcKem256 => Self::HqcKem256,
            NamedGroup::HqcKem192X25519 => Self::HqcKem192X25519,
            NamedGroup::HqcKem256X448 => Self::HqcKem256X448,
            NamedGroup::HqcKem192MlKem768 => Self::HqcKem192MlKem768,
            NamedGroup::HqcKem256MlKem1024 => Self::HqcKem256MlKem1024,
            NamedGroup::HqcKem192MlKem768X25519 => Self::HqcKem192MlKem768X25519,
            NamedGroup::HqcKem256MlKem1024X448 => Self::HqcKem256MlKem1024X448,
        }
    }

    /// Group of the core.
    pub(crate) const fn to_core(self) -> NamedGroup {
        match self {
            Self::X25519MlKem768 => NamedGroup::X25519MlKem768,
            Self::SecP256r1MlKem768 => NamedGroup::SecP256r1MlKem768,
            Self::SecP384r1MlKem1024 => NamedGroup::SecP384r1MlKem1024,
            Self::MlKem1024X448 => NamedGroup::MlKem1024X448,
            Self::MlKem512 => NamedGroup::MlKem512,
            Self::MlKem768 => NamedGroup::MlKem768,
            Self::MlKem1024 => NamedGroup::MlKem1024,
            Self::X25519 => NamedGroup::X25519,
            Self::X448 => NamedGroup::X448,
            Self::Secp256r1 => NamedGroup::Secp256r1,
            Self::Secp384r1 => NamedGroup::Secp384r1,
            Self::HqcKem128 => NamedGroup::HqcKem128,
            Self::HqcKem192 => NamedGroup::HqcKem192,
            Self::HqcKem256 => NamedGroup::HqcKem256,
            Self::HqcKem192X25519 => NamedGroup::HqcKem192X25519,
            Self::HqcKem256X448 => NamedGroup::HqcKem256X448,
            Self::HqcKem192MlKem768 => NamedGroup::HqcKem192MlKem768,
            Self::HqcKem256MlKem1024 => NamedGroup::HqcKem256MlKem1024,
            Self::HqcKem192MlKem768X25519 => NamedGroup::HqcKem192MlKem768X25519,
            Self::HqcKem256MlKem1024X448 => NamedGroup::HqcKem256MlKem1024X448,
        }
    }
}

impl core::fmt::Display for KeyExchangeGroup {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

/// Kind of credential an endpoint presented (RFC 7250).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum CertificateType {
    /// X.509 certificate chain (the default).
    #[default]
    X509,
    /// Raw public key ([`RawPublicKey`](crate::RawPublicKey)).
    RawPublicKey,
}

impl CertificateType {
    /// Type of the core.
    pub(crate) const fn from_core(t: tls_proto::rpk::CertificateType) -> Self {
        match t {
            tls_proto::rpk::CertificateType::X509 => Self::X509,
            tls_proto::rpk::CertificateType::RawPublicKey => Self::RawPublicKey,
        }
    }
}

/// Maximum plaintext fragment length requested by a client with the
/// `max_fragment_length` extension (RFC 6066 §4), for constrained peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MaxFragmentLength {
    /// 512 bytes.
    Bytes512,
    /// 1024 bytes.
    Bytes1024,
    /// 2048 bytes.
    Bytes2048,
    /// 4096 bytes.
    Bytes4096,
}

impl MaxFragmentLength {
    /// Maximum plaintext bytes per record.
    #[must_use]
    pub const fn bytes(self) -> usize {
        self.to_core().bytes()
    }

    /// Value of the core.
    pub(crate) const fn to_core(self) -> CoreMfl {
        match self {
            Self::Bytes512 => CoreMfl::L512,
            Self::Bytes1024 => CoreMfl::L1024,
            Self::Bytes2048 => CoreMfl::L2048,
            Self::Bytes4096 => CoreMfl::L4096,
        }
    }

    /// Value of the façade.
    pub(crate) const fn from_core(l: CoreMfl) -> Self {
        match l {
            CoreMfl::L512 => Self::Bytes512,
            CoreMfl::L1024 => Self::Bytes1024,
            CoreMfl::L2048 => Self::Bytes2048,
            CoreMfl::L4096 => Self::Bytes4096,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_fragment_lengths_round_trip() {
        for l in [
            MaxFragmentLength::Bytes512,
            MaxFragmentLength::Bytes1024,
            MaxFragmentLength::Bytes2048,
            MaxFragmentLength::Bytes4096,
        ] {
            assert_eq!(MaxFragmentLength::from_core(l.to_core()), l);
        }
        assert_eq!(MaxFragmentLength::Bytes2048.bytes(), 2048);
    }

    #[test]
    fn groups_round_trip() {
        for g in NamedGroup::DEFAULT.into_iter().chain([
            NamedGroup::MlKem512,
            NamedGroup::MlKem768,
            NamedGroup::MlKem1024,
            NamedGroup::MlKem1024X448,
        ]) {
            let own = KeyExchangeGroup::from_core(g);
            assert_eq!(own.to_core(), g);
            assert_eq!(own.code(), g.to_u16());
        }
        assert_eq!(
            KeyExchangeGroup::defaults().first(),
            Some(&KeyExchangeGroup::X25519MlKem768)
        );
        // Experimental HQC groups: private-use code points, never default.
        for (g, code) in tls_proto::kx::HQC_GROUPS {
            let own = KeyExchangeGroup::from_core(g);
            assert_eq!(own.to_core(), g);
            assert_eq!(KeyExchangeGroup::from_code(code), Some(own));
            assert!(own.is_post_quantum());
            assert!(own.name().starts_with("HQCKEM"));
            assert!(!KeyExchangeGroup::defaults().contains(&own));
        }
        assert_eq!(
            KeyExchangeGroup::HqcKem256MlKem1024X448.name(),
            "HQCKEM256MLKEM1024X448"
        );
        assert!(KeyExchangeGroup::MlKem768.is_post_quantum());
        assert!(!KeyExchangeGroup::X25519.is_post_quantum());
        assert_eq!(
            KeyExchangeGroup::X25519MlKem768.to_string(),
            "X25519MLKEM768"
        );
    }

    #[test]
    fn suites_round_trip() {
        for s in CoreSuite::TLS13.into_iter().chain(CoreSuite::TLS12) {
            let own = CipherSuite::from_core(s);
            assert_eq!(own.to_core(), s);
            assert_eq!(own.code(), s.to_u16());
        }
        assert_eq!(CipherSuite::Tls13Aes128GcmSha256.code(), 0x1301);
        assert_eq!(
            CipherSuite::EcdheRsaAes128GcmSha256.version(),
            ProtocolVersion::Tls12
        );
        assert_eq!(
            CipherSuite::Tls13ChaCha20Poly1305Sha256.to_string(),
            "TLS_CHACHA20_POLY1305_SHA256"
        );
    }

    #[test]
    fn versions_default_to_tls13_only() {
        assert_eq!(ProtocolVersions::default(), ProtocolVersions::Tls13Only);
        assert_eq!(
            ProtocolVersions::default().to_core(),
            vec![CoreVersion::Tls13]
        );
        assert_eq!(
            ProtocolVersions::Tls13AndHardenedTls12.to_core(),
            vec![CoreVersion::Tls13, CoreVersion::Tls12]
        );
        assert_eq!(ProtocolVersion::Tls13.to_string(), "TLSv1.3");
    }
}

/// Parallelism inside one handshake (decisions.md §1.37): the halves of a
/// hybrid key exchange on two threads, and the signatures of the peer's
/// chain verified concurrently once the path is built. The outcome
/// (shares, secrets, accepted or refused chain, error) is the same in
/// every mode; only the latency and the number of threads differ. No
/// thread outlives the call that starts it, no lock is shared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum HandshakeParallelism {
    /// Never starts a thread.
    Sequential,
    /// Default: threads only where the estimated saving exceeds their cost
    /// (chains with P-384, SLH-DSA or other expensive signatures; HQC
    /// groups with X448); never for the usual ML-KEM hybrids, Ed25519,
    /// RSA or ML-DSA chains; never on a single-core machine.
    #[default]
    Auto,
    /// Threads whenever there are two independent halves or links (for
    /// measurements; slower for cheap operations).
    Parallel,
}

impl HandshakeParallelism {
    /// Policy of the core.
    pub(crate) const fn to_core(self) -> tls_proto::kx::Parallelism {
        match self {
            Self::Sequential => tls_proto::kx::Parallelism::Sequential,
            Self::Auto => tls_proto::kx::Parallelism::Auto,
            Self::Parallel => tls_proto::kx::Parallelism::Parallel,
        }
    }
}
