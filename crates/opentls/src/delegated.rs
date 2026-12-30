//! Delegated Credentials (RFC 9345, decisions.md §1.35) and the
//! experimental composite ML-DSA signature schemes in TLS 1.3 (RFC 10073,
//! draft-ietf-tls-composite-mldsa).
//!
//! **Delegated credentials.** The holder of a certificate carrying the
//! `DelegationUsage` extension (`1.3.6.1.4.1.44363.44`) signs, with the
//! certificate's key, a short-lived credential (at most 7 days) for
//! another key ([`DelegatedCredential::issue`]); the TLS endpoint then
//! holds only that key ([`Identity::with_delegated_credential`]) and signs
//! its `CertificateVerify` with it when the peer accepts delegated
//! credentials ([`ClientConfigBuilder::accept_delegated_credentials`],
//! [`ServerConfigBuilder::accept_client_delegated_credentials`]); a peer
//! that does not gets the certificate's own signature. The receiving side
//! verifies the chain as usual, then the credential (validity, signature
//! by the certificate key) and the `CertificateVerify` with the
//! credential's key; any failure fails the handshake. TLS 1.3 only, X.509
//! only.
//!
//! **Composite ML-DSA.** Off by default:
//! [`ClientConfigBuilder::enable_experimental_composite_signatures`] offers
//! the twelve composite schemes usable in `CertificateVerify`,
//! [`ServerConfigBuilder::enable_experimental_composite_signatures`]
//! requests them from clients. An identity with a composite key (built
//! like any other [`Identity`]) signs with it only when the peer offered
//! the scheme; otherwise the server falls back to another SNI identity or
//! fails the handshake (`handshake_failure`), and a client sends no
//! certificate. The RSASSA-PKCS1-v1_5 composites have no TLS scheme: such
//! identities are refused (`InvalidInput`). **Experimental:** the
//! TLS code points are those requested by draft-ietf-tls-composite-mldsa-01
//! (`0x0A04`–`0x0A13`; `0xFE07`, private use, for ML-DSA-65 with Ed25519,
//! whose requested value is a GREASE one: `docs/specs/tls-proto.md` §1.4).
//! IANA has not assigned them yet, so they may change.
//!
//! **Experimental FN-DSA** (decisions.md §1.36, provisional code points):
//! with `experimental_fn_dsa()` on the receiving configuration, FN-DSA
//! credential keys are accepted as well (and an FN-DSA certificate may sign
//! a credential); without it they are never offered, so a server holding
//! an FN-DSA credential falls back to its certificate key. FN-DSA keys come
//! from `opentls::experimental::fn_dsa` only.
//!
//! Validation: this module's tests; `tests/tls_extensions.rs`,
//! `tests/composite_identities.rs`, `tests/experimental_fn_dsa.rs`.

use crate::config::{ClientConfigBuilder, ServerConfigBuilder};
use crate::conn::{ClientConnection, ServerConnection};
use crate::error::{Error, Facade, Result};
use crate::keys::{KeyPair, PublicKey};
use crate::pki::{Certificate, Identity, duplicate};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tls_proto::delegated_credential::{self as dc, DelegationParams, Role};
use tls_proto::sign::LocalSigningKey;
use tls_proto::sigs::{COMPOSITE_SCHEMES, FN_DSA_SCHEMES, SignatureScheme};

/// Side a delegated credential authenticates (it is bound to it by its
/// signature).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DelegationRole {
    /// A TLS server.
    Server,
    /// A TLS client (client authentication).
    Client,
}

impl DelegationRole {
    /// The core's role.
    const fn to_core(self) -> Role {
        match self {
            Self::Server => Role::Server,
            Self::Client => Role::Client,
        }
    }
}

/// A delegated credential (RFC 9345 §4): a public key, its signature
/// scheme and an expiry, signed by the key of an end-entity certificate.
/// Public data only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedCredential {
    /// Credential of the core.
    inner: dc::DelegatedCredential,
}

impl DelegatedCredential {
    /// Issues a credential for `credential_key` with the certificate and
    /// key of `identity`, valid from now for `lifetime` (at most 7 days,
    /// and not past the certificate's `notAfter`), for `role`. The
    /// certificate must carry the `DelegationUsage` extension and the
    /// `digitalSignature` key usage. Signature schemes follow the keys:
    /// the first TLS 1.3 scheme of the certificate key, the first scheme of
    /// the credential key allowed for credentials (not `rsa_pss_rsae_*`:
    /// an RSA credential key must be an RSASSA-PSS key).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput):
    /// identity without certificate, certificate without
    /// `DelegationUsage`, lifetime zero or over 7 days, expiry past the
    /// certificate, credential key without usable scheme.
    pub fn issue(
        identity: &Identity,
        credential_key: &PublicKey,
        role: DelegationRole,
        lifetime: Duration,
    ) -> Result<Self> {
        let chain = identity.certified.chain();
        let leaf = chain
            .first()
            .ok_or_else(|| Error::invalid("delegated credential: identity without certificate"))?;
        let cert_key = identity.key_pair().core()?;
        let algorithm = SignatureScheme::for_key(&cert_key.public_key())
            .into_iter()
            .find(|s| s.allowed_in_certificate_verify())
            .ok_or_else(|| Error::invalid("delegated credential: unusable certificate key"))?;
        let dc_cert_verify_algorithm = SignatureScheme::for_key(credential_core(credential_key)?)
            .into_iter()
            .find(|s| dc::dc_scheme_allowed(*s))
            .ok_or_else(|| Error::invalid("delegated credential: unusable credential key"))?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::invalid("delegated credential: clock before 1970"))?
            .as_secs();
        let params = DelegationParams {
            role: role.to_core(),
            algorithm,
            dc_cert_verify_algorithm,
            now,
            lifetime: lifetime.as_secs(),
        };
        let inner =
            dc::issue(leaf, cert_key, credential_core(credential_key)?, &params).facade()?;
        Ok(Self { inner })
    }

    /// Decodes a credential (`DelegatedCredential` structure, RFC 9345
    /// §4). It is not verified: the TLS stack verifies it against the
    /// certificate when it is used or received.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Protocol`](crate::ErrorKind::Protocol) for a malformed
    /// encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(Self {
            inner: dc::DelegatedCredential::decode(bytes).facade()?,
        })
    }

    /// Encoding (`DelegatedCredential` structure).
    ///
    /// # Errors
    ///
    /// Encoding error (in practice none).
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.inner.encode().facade()
    }

    /// The credential's public key.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for an
    /// unreadable or unsupported key.
    pub fn public_key(&self) -> Result<PublicKey> {
        PublicKey::from_der(&self.inner.spki)
    }

    /// Expiry of the credential issued under `certificate` (its validity
    /// is counted from the certificate's `notBefore`).
    #[must_use]
    pub fn expires_at(&self, certificate: &Certificate) -> SystemTime {
        let not_before = certificate.not_before();
        // Cannot overflow for a 32-bit number of seconds; if it ever did,
        // report the credential as already expired.
        not_before
            .checked_add(Duration::from_secs(u64::from(self.inner.valid_time)))
            .unwrap_or(not_before)
    }
}

impl Identity {
    /// The same identity holding the delegated credential `credential`
    /// and its private key `key`: TLS 1.3 peers that accept delegated
    /// credentials get the credential and a `CertificateVerify` signed by
    /// `key`; other peers get the certificate key's signature. The
    /// credential is checked against the certificate (signature by its
    /// key, `DelegationUsage`, scheme suited to `key`); its role is the
    /// one it was issued for. The expiry is checked at each handshake (an
    /// expired credential is no longer sent).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput):
    /// identity without certificate, credential not signed by this
    /// certificate's key, certificate without `DelegationUsage`, `key`
    /// not the credential's key or unable to use its scheme.
    pub fn with_delegated_credential(
        &self,
        credential: &DelegatedCredential,
        key: &KeyPair,
    ) -> Result<Self> {
        let signer = LocalSigningKey::new(duplicate(key.core()?)?).facade()?;
        let certified = (*self.certified)
            .clone()
            .with_delegated_credential(&credential.inner, Arc::new(signer))
            .facade()?;
        Ok(self.with_certified(certified))
    }
}

/// Signature schemes of a configuration: the core's defaults, plus the
/// composite schemes and the experimental FN-DSA schemes when they are
/// enabled (`None`: the defaults).
pub(crate) fn handshake_schemes(composite: bool, fn_dsa: bool) -> Option<Vec<SignatureScheme>> {
    (composite || fn_dsa).then(|| {
        let composites = if composite {
            &COMPOSITE_SCHEMES[..]
        } else {
            &[]
        };
        let fn_dsa_schemes = if fn_dsa { &FN_DSA_SCHEMES[..] } else { &[] };
        SignatureScheme::DEFAULT
            .into_iter()
            .chain(composites.iter().copied())
            .chain(fn_dsa_schemes.iter().copied())
            .collect()
    })
}

/// Schemes accepted as `dc_cert_verify_algorithm`: those of the
/// configuration allowed for credentials (the experimental FN-DSA schemes
/// only with the configuration's `experimental_fn_dsa` opt-in).
pub(crate) fn credential_schemes(composite: bool, fn_dsa: bool) -> Vec<SignatureScheme> {
    handshake_schemes(composite, fn_dsa)
        .unwrap_or_else(|| SignatureScheme::DEFAULT.to_vec())
        .into_iter()
        .filter(|s| dc::dc_scheme_allowed(*s))
        .collect()
}

impl ClientConfigBuilder {
    /// Accepts delegated credentials from servers (RFC 9345, TLS 1.3):
    /// the `ClientHello` lists the schemes accepted for a credential key;
    /// a server credential is verified (expiry at most 7 days ahead,
    /// signature by the certificate key) before its key verifies the
    /// `CertificateVerify`. Off by default.
    pub fn accept_delegated_credentials(mut self) -> Self {
        self.delegated_credentials = true;
        self
    }

    /// **Experimental.** Offers the composite ML-DSA signature schemes
    /// (RFC 10073 keys, draft-ietf-tls-composite-mldsa) in TLS 1.3, on
    /// private-use code points that only OpenTLS understands (they may
    /// change once IANA assigns values). A server or client identity with a
    /// composite key signs with it only when the peer offered the scheme.
    /// Off by default.
    pub fn enable_experimental_composite_signatures(mut self) -> Self {
        self.composite = true;
        self
    }
}

impl ServerConfigBuilder {
    /// Accepts delegated credentials from clients (RFC 9345 §4.1.2, TLS
    /// 1.3): the `CertificateRequest` lists the schemes accepted for a
    /// credential key. Off by default; useful with
    /// [`Self::client_auth`].
    pub fn accept_client_delegated_credentials(mut self) -> Self {
        self.client_delegated_credentials = true;
        self
    }

    /// **Experimental.** Requests the composite ML-DSA signature schemes
    /// from authenticating clients, as
    /// [`ClientConfigBuilder::enable_experimental_composite_signatures`].
    /// The server's own composite identity is used whenever the client
    /// offers the scheme, whatever this setting.
    pub fn enable_experimental_composite_signatures(mut self) -> Self {
        self.composite = true;
        self
    }
}

/// Getters shared by both sides.
macro_rules! credential_getters {
    ($t:ty) => {
        impl $t {
            /// The peer's delegated credential, when it presented one that
            /// was verified and whose key signed the handshake.
            #[must_use]
            pub fn peer_delegated_credential(&self) -> Option<DelegatedCredential> {
                let bytes = self.inner.peer_delegated_credential()?;
                DelegatedCredential::from_bytes(bytes).ok()
            }

            /// Did this side sign the handshake with its delegated
            /// credential's key?
            #[must_use]
            pub fn used_delegated_credential(&self) -> bool {
                self.inner.used_delegated_credential()
            }
        }
    };
}

credential_getters!(ClientConnection);
credential_getters!(ServerConnection);

/// The core key behind a façade public key. A delegated credential carries
/// an SPKI, so an FN-DSA key (no standard SPKI yet, decisions.md §1.35) is
/// refused.
fn credential_core(key: &PublicKey) -> Result<&formats_store::key::PublicKey> {
    match key.material() {
        crate::keys::PublicMaterial::Core(k) => Ok(k),
        _ => Err(Error::invalid(
            "delegated credential: key without a SubjectPublicKeyInfo",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheme_lists() {
        assert!(handshake_schemes(false, false).is_none());
        let all = handshake_schemes(true, false).unwrap_or_default();
        assert!(all.iter().any(|s| s.is_composite()));
        assert!(all.iter().all(|s| s.allowed_in_certificate_verify()));
        let dc = credential_schemes(false, false);
        assert!(!dc.contains(&SignatureScheme::RsaPssRsaeSha256));
        assert!(dc.contains(&SignatureScheme::Ed25519));
        assert!(!dc.iter().any(|s| s.is_composite() || s.is_fn_dsa()));
        assert!(
            credential_schemes(true, false)
                .iter()
                .any(|s| s.is_composite())
        );
        let fn_dsa = credential_schemes(false, true);
        assert!(fn_dsa.iter().any(|s| s.is_fn_dsa()));
        assert!(!fn_dsa.iter().any(|s| s.is_composite()));
    }

    #[test]
    fn malformed_credential_is_refused() {
        assert!(DelegatedCredential::from_bytes(&[0, 1, 2]).is_err());
        let role = DelegationRole::Client.to_core();
        assert_eq!(role, Role::Client);
    }
}
