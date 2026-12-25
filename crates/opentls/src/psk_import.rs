//! External PSKs through the PSK importer (RFC 9258, decisions.md §1.35).
//!
//! An [`ImportedPsk`] is a key shared out of band (external identity,
//! secret of 16 to 256 bytes, its hash function, optional context). It is
//! never used as is: the core derives one TLS 1.3 / DTLS 1.3 PSK per
//! target KDF (`ipskx`, RFC 9258 §5.1), bound to the protocol and to the
//! context, and offers it with the `imp binder` label. A client offers it
//! with [`ClientConfigBuilder::imported_psk`](crate::ClientConfigBuilder::imported_psk),
//! a server accepts the keys of
//! [`ServerConfigBuilder::imported_psks`](crate::ServerConfigBuilder::imported_psks).
//!
//! The rules of external PSKs are the core's (decisions.md §1.22): TLS 1.3
//! and DTLS 1.3 only, `psk_dhe_ke` (an ephemeral key exchange always
//! takes place), no 0-RTT. When the server does not select the PSK, the
//! handshake falls back to certificates, verified as usual.
//! [`ClientConnection::external_psk_identity`](crate::ClientConnection::external_psk_identity)
//! tells whether the PSK authenticated the connection.
//!
//! Validation: this module's tests; `tests/tls_extensions.rs`.

use crate::conn::{ClientConnection, ServerConnection};
use crate::error::{Facade, Result};
use crypto_core::digest::DigestAlgorithm;
use std::sync::Arc;
use tls_proto::psk::{ImportedIdentity, ImporterPsk};

/// Hash function associated with an external PSK (RFC 9258 §5.1; SHA-256
/// when the key has none).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum PskHash {
    /// SHA-256 (default).
    #[default]
    Sha256,
    /// SHA-384.
    Sha384,
}

impl PskHash {
    /// The core's digest.
    const fn to_core(self) -> DigestAlgorithm {
        match self {
            Self::Sha256 => DigestAlgorithm::Sha256,
            Self::Sha384 => DigestAlgorithm::Sha384,
        }
    }
}

/// An external PSK imported for TLS 1.3 / DTLS 1.3 (RFC 9258). The secret
/// is wiped when the last clone is dropped and never printed.
#[derive(Clone)]
pub struct ImportedPsk {
    /// Importer of the core (holds the secret).
    pub(crate) inner: Arc<ImporterPsk>,
    /// Hash given at creation.
    hash: PskHash,
}

impl core::fmt::Debug for ImportedPsk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ImportedPsk")
            .field(
                "external_identity_len",
                &self.inner.external_identity().len(),
            )
            .field("hash", &self.hash)
            .field("key", &"redacted")
            .finish()
    }
}

impl ImportedPsk {
    /// External PSK `key` known to both sides under `external_identity`,
    /// with its hash function; empty context, imported for both TLS 1.3
    /// KDFs (HKDF-SHA-256 and HKDF-SHA-384).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput): empty
    /// identity or longer than 1024 bytes, key shorter than 16 bytes or
    /// longer than 256.
    ///
    /// ```
    /// let psk = opentls::ImportedPsk::new(b"device-17", &[7u8; 32], opentls::PskHash::Sha256)?
    ///     .with_context(b"provisioning v2")?;
    /// assert_eq!(psk.external_identity(), b"device-17");
    /// assert!(opentls::ImportedPsk::new(b"device-17", &[7u8; 8], opentls::PskHash::Sha256).is_err());
    /// # Ok::<(), opentls::Error>(())
    /// ```
    pub fn new(external_identity: &[u8], key: &[u8], hash: PskHash) -> Result<Self> {
        let inner = ImporterPsk::new(external_identity, key, hash.to_core()).facade()?;
        Ok(Self {
            inner: Arc::new(inner),
            hash,
        })
    }

    /// Sets the importer context (`ImportedIdentity.context`, RFC 9258
    /// §5.1): sent in clear, it must be equal on both sides. Replaces any
    /// previous context.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) beyond
    /// 1024 bytes.
    pub fn with_context(self, context: &[u8]) -> Result<Self> {
        let inner = (*self.inner).clone().with_context(context).facade()?;
        Ok(Self {
            inner: Arc::new(inner),
            hash: self.hash,
        })
    }

    /// External identity.
    #[must_use]
    pub fn external_identity(&self) -> &[u8] {
        self.inner.external_identity()
    }

    /// Importer context (empty by default).
    #[must_use]
    pub fn context(&self) -> &[u8] {
        self.inner.context()
    }

    /// Hash function of the key.
    #[must_use]
    pub const fn hash(&self) -> PskHash {
        self.hash
    }
}

impl crate::ClientConfigBuilder {
    /// Offers `psk` through the PSK importer (RFC 9258) in TLS 1.3 and
    /// DTLS 1.3 handshakes: one imported PSK per target KDF whose hash has
    /// an offered cipher suite. The server's certificate is still verified
    /// when it does not select the PSK. Replaces any previous PSK.
    pub fn imported_psk(mut self, psk: ImportedPsk) -> Self {
        self.imported_psk = Some(psk);
        self
    }
}

impl crate::ServerConfigBuilder {
    /// Accepts clients offering one of `psks` through the PSK importer
    /// (RFC 9258): same external identity, same context, the connection's
    /// protocol (TLS 1.3 or DTLS 1.3). Other clients authenticate the
    /// server's certificate as usual. Replaces any previous list.
    pub fn imported_psks<I>(mut self, psks: I) -> Self
    where
        I: IntoIterator<Item = ImportedPsk>,
    {
        self.imported_psks = psks.into_iter().collect();
        self
    }
}

/// External identity of the PSK selected by a handshake: the identity of
/// an imported PSK, or the wire identity of a PSK used as is.
fn external_identity(wire: Option<&[u8]>) -> Option<Vec<u8>> {
    let wire = wire?;
    Some(
        ImportedIdentity::decode(wire)
            .map_or_else(|_| wire.to_vec(), |id| id.external_identity.clone()),
    )
}

/// Getters shared by both sides.
macro_rules! psk_getters {
    ($t:ty) => {
        impl $t {
            /// External identity of the imported PSK that authenticated the
            /// handshake ([`ImportedPsk::external_identity`]); `None` when
            /// no PSK was selected (certificates, resumption).
            #[must_use]
            pub fn external_psk_identity(&self) -> Option<Vec<u8>> {
                external_identity(self.inner.external_psk_identity())
            }
        }
    };
}

psk_getters!(ClientConnection);
psk_getters!(ServerConnection);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_and_redacted_debug() {
        let psk = ImportedPsk::new(b"id", &[1u8; 16], PskHash::Sha384);
        assert!(psk.is_ok());
        let Ok(psk) = psk else { return };
        assert_eq!(psk.hash(), PskHash::Sha384);
        assert!(psk.context().is_empty());
        let shown = format!("{psk:?}");
        assert!(shown.contains("redacted") && !shown.contains("[1, 1"));
        let kind = |r: Result<ImportedPsk>| r.err().map(|e| e.kind());
        let invalid = Some(crate::ErrorKind::InvalidInput);
        assert_eq!(
            kind(ImportedPsk::new(b"", &[1u8; 16], PskHash::Sha256)),
            invalid
        );
        assert_eq!(
            kind(ImportedPsk::new(b"id", &[1u8; 257], PskHash::Sha256)),
            invalid
        );
        assert_eq!(kind(psk.clone().with_context(&[0u8; 1025])), invalid);
        assert!(psk.with_context(&[0u8; 1024]).is_ok());
    }

    #[test]
    fn identity_of_imported_and_plain_psks() {
        assert_eq!(external_identity(None), None);
        assert_eq!(external_identity(Some(b"plain")), Some(b"plain".to_vec()));
        let id = ImportedIdentity {
            external_identity: b"device".to_vec(),
            context: b"ctx".to_vec(),
            target_protocol: 0x0304,
            target_kdf: 1,
        };
        let wire = id.encode().unwrap_or_default();
        assert_eq!(external_identity(Some(&wire)), Some(b"device".to_vec()));
    }
}
