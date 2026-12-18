//! Negotiable versions, suites and AEAD algorithms
//! (RFC 8446 §B.4; hardened TLS 1.2 profile, decisions.md §1.18).
//!
//! Only the base suites are represented: any other value received
//! is simply unknown (ignored in a list, refused if the peer
//! chooses it).
//!
//! Validation: this module's tests.

use crypto_core::digest::DigestAlgorithm;

/// Negotiable protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProtocolVersion {
    /// TLS 1.2, hardened profile only (decisions.md §1.18).
    Tls12,
    /// TLS 1.3.
    Tls13,
}

impl ProtocolVersion {
    /// Wire value of TLS 1.2 (`legacy_version` of TLS 1.3).
    pub const TLS12_WIRE: u16 = 0x0303;
    /// Wire value of TLS 1.3.
    pub const TLS13_WIRE: u16 = 0x0304;
    /// Wire value of DTLS 1.2 (`legacy_version` of DTLS messages).
    pub const DTLS12_WIRE: u16 = 0xfefd;
    /// Wire value of DTLS 1.3 (`supported_versions`).
    pub const DTLS13_WIRE: u16 = 0xfefc;

    /// Version associated with `v`, if it is accepted.
    #[must_use]
    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            Self::TLS12_WIRE => Some(Self::Tls12),
            Self::TLS13_WIRE => Some(Self::Tls13),
            _ => None,
        }
    }

    /// Wire value.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::Tls12 => Self::TLS12_WIRE,
            Self::Tls13 => Self::TLS13_WIRE,
        }
    }
}

/// AEAD algorithm protecting records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AeadAlgorithm {
    /// AES-128-GCM.
    Aes128Gcm,
    /// AES-256-GCM.
    Aes256Gcm,
    /// ChaCha20-Poly1305.
    ChaCha20Poly1305,
}

impl AeadAlgorithm {
    /// Key size, in bytes.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    /// Tag size, in bytes.
    pub const TAG_LEN: usize = 16;

    /// Nonce (IV) size, in bytes.
    pub const NONCE_LEN: usize = 12;

    /// Number of records a single key may protect before a
    /// mandatory update (RFC 8446 §5.5: 2^24.5 full records
    /// for AES-GCM; ChaCha20-Poly1305 is bounded only by the
    /// sequence number). Value rounded down.
    #[must_use]
    pub const fn confidentiality_limit(self) -> u64 {
        match self {
            Self::Aes128Gcm | Self::Aes256Gcm => 23_726_566,
            Self::ChaCha20Poly1305 => u64::MAX,
        }
    }
}

/// Server authentication of a TLS 1.2 suite (RFC 8422 §5.1:
/// Ed25519 and Ed448 keys belong to the `ECDSA` suites).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tls12Auth {
    /// `ECDHE_ECDSA`: ECDSA, Ed25519 or Ed448.
    Ecdsa,
    /// `ECDHE_RSA`: RSA-PSS (PKCS#1 v1.5 refused, decisions.md §1.18).
    Rsa,
}

/// Base cipher suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CipherSuite {
    /// `TLS_AES_128_GCM_SHA256` (`0x1301`).
    Tls13Aes128GcmSha256,
    /// `TLS_AES_256_GCM_SHA384` (`0x1302`).
    Tls13Aes256GcmSha384,
    /// `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`).
    Tls13ChaCha20Poly1305Sha256,
    /// `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` (`0xC02B`).
    EcdheEcdsaAes128GcmSha256,
    /// `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` (`0xC02C`).
    EcdheEcdsaAes256GcmSha384,
    /// `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` (`0xC02F`).
    EcdheRsaAes128GcmSha256,
    /// `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` (`0xC030`).
    EcdheRsaAes256GcmSha384,
    /// `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256` (`0xCCA8`).
    EcdheRsaChaCha20Poly1305Sha256,
    /// `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256` (`0xCCA9`).
    EcdheEcdsaChaCha20Poly1305Sha256,
}

impl CipherSuite {
    /// TLS 1.3 suites, in default preference order.
    pub const TLS13: [Self; 3] = [
        Self::Tls13Aes128GcmSha256,
        Self::Tls13Aes256GcmSha384,
        Self::Tls13ChaCha20Poly1305Sha256,
    ];

    /// Hardened TLS 1.2 profile suites, in default preference
    /// order.
    pub const TLS12: [Self; 6] = [
        Self::EcdheEcdsaAes128GcmSha256,
        Self::EcdheEcdsaAes256GcmSha384,
        Self::EcdheEcdsaChaCha20Poly1305Sha256,
        Self::EcdheRsaAes128GcmSha256,
        Self::EcdheRsaAes256GcmSha384,
        Self::EcdheRsaChaCha20Poly1305Sha256,
    ];

    /// Suite associated with `v`, if it is part of the base.
    #[must_use]
    pub const fn from_u16(v: u16) -> Option<Self> {
        Some(match v {
            0x1301 => Self::Tls13Aes128GcmSha256,
            0x1302 => Self::Tls13Aes256GcmSha384,
            0x1303 => Self::Tls13ChaCha20Poly1305Sha256,
            0xC02B => Self::EcdheEcdsaAes128GcmSha256,
            0xC02C => Self::EcdheEcdsaAes256GcmSha384,
            0xC02F => Self::EcdheRsaAes128GcmSha256,
            0xC030 => Self::EcdheRsaAes256GcmSha384,
            0xCCA8 => Self::EcdheRsaChaCha20Poly1305Sha256,
            0xCCA9 => Self::EcdheEcdsaChaCha20Poly1305Sha256,
            _ => return None,
        })
    }

    /// Wire value.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::Tls13Aes128GcmSha256 => 0x1301,
            Self::Tls13Aes256GcmSha384 => 0x1302,
            Self::Tls13ChaCha20Poly1305Sha256 => 0x1303,
            Self::EcdheEcdsaAes128GcmSha256 => 0xC02B,
            Self::EcdheEcdsaAes256GcmSha384 => 0xC02C,
            Self::EcdheRsaAes128GcmSha256 => 0xC02F,
            Self::EcdheRsaAes256GcmSha384 => 0xC030,
            Self::EcdheRsaChaCha20Poly1305Sha256 => 0xCCA8,
            Self::EcdheEcdsaChaCha20Poly1305Sha256 => 0xCCA9,
        }
    }

    /// Protocol version of the suite.
    #[must_use]
    pub const fn version(self) -> ProtocolVersion {
        match self {
            Self::Tls13Aes128GcmSha256
            | Self::Tls13Aes256GcmSha384
            | Self::Tls13ChaCha20Poly1305Sha256 => ProtocolVersion::Tls13,
            _ => ProtocolVersion::Tls12,
        }
    }

    /// Server authentication (TLS 1.2 suites only).
    #[must_use]
    pub const fn tls12_auth(self) -> Option<Tls12Auth> {
        match self {
            Self::EcdheEcdsaAes128GcmSha256
            | Self::EcdheEcdsaAes256GcmSha384
            | Self::EcdheEcdsaChaCha20Poly1305Sha256 => Some(Tls12Auth::Ecdsa),
            Self::EcdheRsaAes128GcmSha256
            | Self::EcdheRsaAes256GcmSha384
            | Self::EcdheRsaChaCha20Poly1305Sha256 => Some(Tls12Auth::Rsa),
            _ => None,
        }
    }

    /// AEAD algorithm.
    #[must_use]
    pub const fn aead(self) -> AeadAlgorithm {
        match self {
            Self::Tls13Aes128GcmSha256
            | Self::EcdheEcdsaAes128GcmSha256
            | Self::EcdheRsaAes128GcmSha256 => AeadAlgorithm::Aes128Gcm,
            Self::Tls13Aes256GcmSha384
            | Self::EcdheEcdsaAes256GcmSha384
            | Self::EcdheRsaAes256GcmSha384 => AeadAlgorithm::Aes256Gcm,
            Self::Tls13ChaCha20Poly1305Sha256
            | Self::EcdheRsaChaCha20Poly1305Sha256
            | Self::EcdheEcdsaChaCha20Poly1305Sha256 => AeadAlgorithm::ChaCha20Poly1305,
        }
    }

    /// Hash function (HKDF in TLS 1.3, PRF in TLS 1.2, transcript).
    #[must_use]
    pub const fn hash(self) -> DigestAlgorithm {
        match self.aead() {
            AeadAlgorithm::Aes256Gcm => DigestAlgorithm::Sha384,
            AeadAlgorithm::Aes128Gcm | AeadAlgorithm::ChaCha20Poly1305 => DigestAlgorithm::Sha256,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suite_table() {
        for s in CipherSuite::TLS13.into_iter().chain(CipherSuite::TLS12) {
            assert_eq!(CipherSuite::from_u16(s.to_u16()), Some(s));
        }
        assert_eq!(CipherSuite::from_u16(0x002F), None); // RSA + CBC
        assert_eq!(
            CipherSuite::Tls13Aes256GcmSha384.hash(),
            DigestAlgorithm::Sha384
        );
        assert_eq!(
            CipherSuite::EcdheRsaChaCha20Poly1305Sha256.version(),
            ProtocolVersion::Tls12
        );
        assert_eq!(ProtocolVersion::from_u16(0x0302), None);
    }
}
