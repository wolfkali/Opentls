//! Diagnostics (block 5 of decisions.md §1.34): what a connection
//! negotiated ([`ConnectionInfo`], [`PeerIdentity`]), the audit hook called
//! after each handshake ([`AuditHook`]) and the build description
//! ([`version`]).
//!
//! A [`ConnectionInfo`] is a snapshot of public facts only: no secret, no
//! key material. It lets an application check in production what was
//! negotiated (for example that a tunnel really uses a post-quantum key
//! exchange) without depending on algorithm names.
//!
//! Validation: this module's tests; `tests/profiles.rs`.

use crate::conn::{EarlyDataStatus, EchStatus};
use crate::params::{CipherSuite, KeyExchangeGroup, ProtocolVersion};
use crate::pki::{Certificate, RawPublicKey};
use crate::profile::SecurityProfile;
use tls_proto::sigs::SignatureScheme;

/// How the peer authenticated.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum PeerIdentity {
    /// No credential (a client that was not asked for one, a handshake not
    /// finished, or a resumed session).
    #[default]
    None,
    /// Verified certificate chain, end entity first.
    Certificates(Vec<Certificate>),
    /// Trusted raw public key (RFC 7250).
    RawPublicKey(RawPublicKey),
}

impl PeerIdentity {
    /// End-entity certificate, when the peer presented a chain.
    #[must_use]
    pub fn end_entity(&self) -> Option<&Certificate> {
        match self {
            Self::Certificates(chain) => chain.first(),
            Self::None | Self::RawPublicKey(_) => None,
        }
    }
}

/// Snapshot of the parameters of a connection, from `info()` on every
/// connection and stream ([`ClientConnection::info`](crate::ClientConnection::info),
/// [`TlsStream::info`](crate::TlsStream::info)…) and passed to the
/// [`AuditHook`].
///
/// Taken before the end of the handshake, it holds what is known so far
/// ([`Self::is_handshake_complete`] tells).
///
/// ```no_run
/// # fn audit(tls: &opentls::TlsStream<std::net::TcpStream>) {
/// let info = tls.info();
/// if !info.is_post_quantum() {
///     eprintln!("classical key exchange: {:?}", info.key_exchange_group());
/// }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionInfo {
    /// Handshake finished.
    pub(crate) complete: bool,
    /// Negotiated version.
    pub(crate) protocol_version: Option<ProtocolVersion>,
    /// Negotiated suite.
    pub(crate) cipher_suite: Option<CipherSuite>,
    /// Negotiated group.
    pub(crate) key_exchange_group: Option<KeyExchangeGroup>,
    /// Negotiated ALPN protocol.
    pub(crate) alpn_protocol: Option<Vec<u8>>,
    /// Resumed from a ticket.
    pub(crate) resumed: bool,
    /// 0-RTT outcome.
    pub(crate) early_data_status: EarlyDataStatus,
    /// ECH outcome.
    pub(crate) ech_status: EchStatus,
    /// Peer credential.
    pub(crate) peer_identity: PeerIdentity,
    /// The peer's handshake signature used a post-quantum scheme.
    pub(crate) peer_signature_post_quantum: bool,
    /// Profile of the local configuration.
    pub(crate) security_profile: SecurityProfile,
}

impl ConnectionInfo {
    /// Has the handshake finished?
    #[must_use]
    pub const fn is_handshake_complete(&self) -> bool {
        self.complete
    }

    /// Negotiated protocol version.
    #[must_use]
    pub const fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.protocol_version
    }

    /// Negotiated cipher suite.
    #[must_use]
    pub const fn cipher_suite(&self) -> Option<CipherSuite> {
        self.cipher_suite
    }

    /// Negotiated key exchange group.
    #[must_use]
    pub const fn key_exchange_group(&self) -> Option<KeyExchangeGroup> {
        self.key_exchange_group
    }

    /// Negotiated ALPN protocol.
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn_protocol.as_deref()
    }

    /// Was the session resumed from a ticket?
    #[must_use]
    pub const fn is_resumed(&self) -> bool {
        self.resumed
    }

    /// Early data (0-RTT) outcome.
    #[must_use]
    pub const fn early_data_status(&self) -> EarlyDataStatus {
        self.early_data_status
    }

    /// Encrypted Client Hello outcome.
    #[must_use]
    pub const fn ech_status(&self) -> EchStatus {
        self.ech_status
    }

    /// How the peer authenticated.
    #[must_use]
    pub const fn peer_identity(&self) -> &PeerIdentity {
        &self.peer_identity
    }

    /// Security profile of the local configuration.
    #[must_use]
    pub const fn security_profile(&self) -> SecurityProfile {
        self.security_profile
    }

    /// Is the key exchange post-quantum (hybrid or pure ML-KEM)? The
    /// authentication is reported separately by
    /// [`Self::peer_signature_is_post_quantum`].
    #[must_use]
    pub fn is_post_quantum(&self) -> bool {
        self.key_exchange_group
            .is_some_and(KeyExchangeGroup::is_post_quantum)
    }

    /// Did the peer sign the handshake with a post-quantum scheme (ML-DSA,
    /// SLH-DSA, or an experimental composite ML-DSA scheme, whose ML-DSA
    /// half is post-quantum)? False when it did not sign (resumption, or a client that
    /// was not asked for a certificate).
    #[must_use]
    pub const fn peer_signature_is_post_quantum(&self) -> bool {
        self.peer_signature_post_quantum
    }
}

/// Is the signature scheme `s` post-quantum? (Classification of the
/// core's scheme, kept private.)
pub(crate) const fn post_quantum_signature(s: Option<SignatureScheme>) -> bool {
    matches!(
        s,
        Some(
            SignatureScheme::MlDsa44
                | SignatureScheme::MlDsa65
                | SignatureScheme::MlDsa87
                | SignatureScheme::SlhDsa(_)
                | SignatureScheme::CompositeMlDsa(_)
        )
    )
}

/// Observer of completed handshakes, installed with
/// [`ClientConfigBuilder::audit_hook`](crate::ClientConfigBuilder::audit_hook)
/// or [`ServerConfigBuilder::audit_hook`](crate::ServerConfigBuilder::audit_hook).
///
/// Called once per connection, when its handshake completes, with the
/// connection's [`ConnectionInfo`] (no secret is passed). It runs on the
/// thread driving the connection, inside the call that completed the
/// handshake (`process`, a stream's handshake, read or write); OpenTLS
/// holds no lock while calling it. It must be quick and must not panic: a
/// panicking hook is a bug of the application and unwinds through the
/// calling OpenTLS function (the C interface turns it into an error).
///
/// Any `Fn(&ConnectionInfo) + Send + Sync` closure is a hook:
///
/// ```no_run
/// # fn main() -> opentls::Result<()> {
/// let anchors = opentls::TrustStore::from_pem_file("ca.pem")?;
/// let config = opentls::ClientConfig::builder()
///     .trust_anchors(anchors)
///     .audit_hook(|info: &opentls::ConnectionInfo| {
///         if !info.is_post_quantum() {
///             eprintln!("audit: classical key exchange");
///         }
///     })
///     .build()?;
/// # Ok(())
/// # }
/// ```
pub trait AuditHook: Send + Sync {
    /// A handshake has completed with the parameters `info`.
    fn on_handshake(&self, info: &ConnectionInfo);
}

impl<F> AuditHook for F
where
    F: Fn(&ConnectionInfo) + Send + Sync,
{
    fn on_handshake(&self, info: &ConnectionInfo) {
        self(info);
    }
}

/// Build type, for [`version`].
#[cfg(debug_assertions)]
macro_rules! build_type {
    () => {
        "debug"
    };
}
/// Build type, for [`version`].
#[cfg(not(debug_assertions))]
macro_rules! build_type {
    () => {
        "release"
    };
}
/// Target architecture, for [`version`].
#[cfg(target_arch = "x86_64")]
macro_rules! build_arch {
    () => {
        "x86_64"
    };
}
/// Target architecture, for [`version`].
#[cfg(target_arch = "aarch64")]
macro_rules! build_arch {
    () => {
        "aarch64"
    };
}
/// Target architecture, for [`version`].
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
macro_rules! build_arch {
    () => {
        "other"
    };
}

/// Version of the crate and description of the build:
/// `OpenTLS <semver> (<architecture>, <debug|release>)`, for example
/// `OpenTLS 0.1.0 (x86_64, release)`. The core crates share the crate's
/// version.
///
/// ```
/// assert!(opentls::version().starts_with("OpenTLS "));
/// ```
#[must_use]
pub const fn version() -> &'static str {
    concat!(
        "OpenTLS ",
        env!("CARGO_PKG_VERSION"),
        " (",
        build_arch!(),
        ", ",
        build_type!(),
        ")"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_names_the_crate_version() {
        assert!(version().starts_with(concat!("OpenTLS ", env!("CARGO_PKG_VERSION"), " (")));
        assert!(version().ends_with("debug)") || version().ends_with("release)"));
    }

    #[test]
    fn post_quantum_signatures_are_recognised() {
        assert!(post_quantum_signature(Some(SignatureScheme::MlDsa65)));
        assert!(post_quantum_signature(Some(SignatureScheme::SlhDsa(
            crypto_core::pqc::SlhDsaParams::Sha2_128s
        ))));
        assert!(post_quantum_signature(Some(
            SignatureScheme::CompositeMlDsa(
                crypto_core::pqc::CompositeMlDsaParams::MlDsa65EcdsaP256
            )
        )));
        assert!(!post_quantum_signature(Some(
            SignatureScheme::EcdsaP256Sha256
        )));
        assert!(!post_quantum_signature(None));
    }

    #[test]
    fn closures_are_hooks_and_info_is_derived() {
        let seen = std::sync::atomic::AtomicBool::new(false);
        let hook = |i: &ConnectionInfo| {
            seen.store(i.is_post_quantum(), std::sync::atomic::Ordering::Relaxed);
        };
        let info = ConnectionInfo {
            complete: true,
            protocol_version: Some(ProtocolVersion::Tls13),
            cipher_suite: Some(CipherSuite::Tls13Aes256GcmSha384),
            key_exchange_group: Some(KeyExchangeGroup::SecP384r1MlKem1024),
            alpn_protocol: None,
            resumed: false,
            early_data_status: EarlyDataStatus::NotOffered,
            ech_status: EchStatus::NotOffered,
            peer_identity: PeerIdentity::None,
            peer_signature_post_quantum: false,
            security_profile: SecurityProfile::SovereignPqc,
        };
        AuditHook::on_handshake(&hook, &info);
        assert!(seen.load(std::sync::atomic::Ordering::Relaxed));
        assert!(info.peer_identity().end_entity().is_none());
        let classical = ConnectionInfo {
            key_exchange_group: Some(KeyExchangeGroup::X25519),
            ..info
        };
        assert!(!classical.is_post_quantum());
    }
}
