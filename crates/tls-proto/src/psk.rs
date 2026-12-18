//! External PSKs (RFC 8446 §2.2, §4.2.11; RFC 9257; decisions.md §1.22).
//!
//! A key shared out of band, under an identity, authenticates the TLS 1.3
//! handshake without a certificate (connected devices, DTLS). Only the
//! `psk_dhe_ke` mode is accepted: an ephemeral key exchange (ECDHE or
//! post-quantum hybrid) always accompanies the PSK, hence forward
//! secrecy; `psk_ke` (PSK alone) is refused.
//!
//! Client: [`crate::config::ClientConfig::with_external_psk`] offers
//! the identity (zero age, `ext binder` binder); if the server does not
//! select it, the handshake uses a certificate, verified as usual.
//! Server: [`crate::config::ServerConfig::with_external_psks`] looks up
//! the identity in a [`PskStore`]; once selected, neither certificate nor
//! `CertificateRequest` is sent and the suite is chosen with the
//! PSK's hash function. No 0-RTT and no TLS 1.2 over an external PSK;
//! no importer (RFC 9258).
//!
//! Validation: `tests/external_psk.rs`.

use crate::Error;
use crypto_core::digest::DigestAlgorithm;
use crypto_core::secret::SecretBytes;

/// Smallest accepted key (128 bits of entropy, RFC 9257 §6).
pub const MIN_PSK_LEN: usize = 16;
/// Largest accepted key.
pub const MAX_PSK_LEN: usize = 256;
/// Longest accepted identity (anti-DoS; 2^16 - 1 on the wire).
pub const MAX_IDENTITY_LEN: usize = 1024;

/// External PSK: identity, key and associated hash function.
pub struct ExternalPsk {
    /// Identity (not secret, sent in plaintext).
    identity: Vec<u8>,
    /// Key (wiped on release).
    pub(crate) secret: SecretBytes,
    /// Associated hash function (SHA-256 or SHA-384).
    hash: DigestAlgorithm,
}

impl ExternalPsk {
    /// PSK `secret` under the identity `identity`, associated with `hash`
    /// (SHA-256 by default in RFC 8446 §4.2.11; SHA-384 for the
    /// AES-256-GCM suites).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`]: empty or too long identity, key of
    /// fewer than 16 bytes or more than 256, hash function other than
    /// SHA-256 or SHA-384.
    pub fn new(identity: &[u8], secret: &[u8], hash: DigestAlgorithm) -> Result<Self, Error> {
        if identity.is_empty() || identity.len() > MAX_IDENTITY_LEN {
            return Err(Error::InvalidConfig("empty or too long PSK identity"));
        }
        if !(MIN_PSK_LEN..=MAX_PSK_LEN).contains(&secret.len()) {
            return Err(Error::InvalidConfig(
                "PSK of fewer than 16 bytes or more than 256",
            ));
        }
        if !matches!(hash, DigestAlgorithm::Sha256 | DigestAlgorithm::Sha384) {
            return Err(Error::InvalidConfig(
                "PSK: hash function SHA-256 or SHA-384",
            ));
        }
        Ok(Self {
            identity: identity.to_vec(),
            secret: SecretBytes::from_slice(secret),
            hash,
        })
    }

    /// Identity.
    #[must_use]
    pub fn identity(&self) -> &[u8] {
        &self.identity
    }

    /// Associated hash function.
    #[must_use]
    pub const fn hash(&self) -> DigestAlgorithm {
        self.hash
    }
}

impl Clone for ExternalPsk {
    fn clone(&self) -> Self {
        Self {
            identity: self.identity.clone(),
            secret: SecretBytes::from_slice(self.secret.expose_secret()),
            hash: self.hash,
        }
    }
}

impl core::fmt::Debug for ExternalPsk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExternalPsk")
            .field("identity_len", &self.identity.len())
            .field("hash", &self.hash)
            .finish_non_exhaustive()
    }
}

/// Lookup of the server's external PSKs by identity (database,
/// device directory…).
pub trait PskStore: Send + Sync {
    /// PSK of the identity `identity`, if it is known.
    fn find(&self, identity: &[u8]) -> Option<ExternalPsk>;
}

impl PskStore for Vec<ExternalPsk> {
    fn find(&self, identity: &[u8]) -> Option<ExternalPsk> {
        self.iter().find(|p| p.identity == identity).cloned()
    }
}
