//! TLS 1.3 for an external QUIC stack (RFC 9001 §4, §8).
//!
//! OpenTLS has no QUIC transport (decisions.md §1.21): the application's
//! QUIC stack carries the TLS handshake in its CRYPTO frames. A
//! [`QuicTlsClient`] or [`QuicTlsServer`] produces and consumes handshake
//! bytes per [`EncryptionLevel`] ([`QuicTlsClient::write_handshake`],
//! [`QuicTlsClient::read_handshake`]) and hands over the traffic secrets
//! from which the QUIC stack derives its packet protection keys
//! ([`QuicTlsClient::keys`], RFC 9001 §5). No TLS record is ever produced.
//!
//! Rules of the core (`tls_proto::quic`): TLS 1.3 only (a configuration
//! that also enables hardened TLS 1.2 is used with TLS 1.3 alone), ALPN
//! mandatory on both sides (RFC 9001 §8.1), the `quic_transport_parameters`
//! extension mandatory and bounded to 4096 bytes, no `KeyUpdate` message
//! (QUIC updates its 1-RTT keys itself), a fatal error produces no alert but
//! a `CRYPTO_ERROR` code for the `CONNECTION_CLOSE` frame
//! ([`QuicTlsClient::crypto_error_code`]).
//!
//! Validation: this module's tests and `tests/dtls_quic.rs` (both sides
//! derive equal secrets per level, transport parameters exchanged,
//! resumption, ALPN missing or not shared).

use crate::config::{ClientConfig, ServerConfig};
use crate::conn::Session;
use crate::conn::{EarlyDataStatus, EchStatus};
use crate::dtls::{Audit, client_core_for, peer_identity, server_core_for};
use crate::error::Error;
use crate::error::{Facade, Result};
use crate::info::{ConnectionInfo, post_quantum_signature};
use crate::params::{CipherSuite, KeyExchangeGroup, ProtocolVersion};
use crate::pki::{Certificate, RawPublicKey};
use crypto_core::secret::SecretBytes;
use tls_proto::quic::tls::{KeyChange, Level};
use tls_proto::suites::ProtocolVersion as CoreVersion;

/// QUIC encryption level (packet number space) of handshake data and keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum EncryptionLevel {
    /// Initial packets (`ClientHello`, `ServerHello`); their keys come from
    /// the connection ID (RFC 9001 §5.2), never from TLS.
    Initial,
    /// Handshake packets.
    Handshake,
    /// 1-RTT packets (application data, `NewSessionTicket`).
    OneRtt,
}

impl EncryptionLevel {
    /// Level of the core.
    const fn to_core(self) -> Level {
        match self {
            Self::Initial => Level::Initial,
            Self::Handshake => Level::Handshake,
            Self::OneRtt => Level::OneRtt,
        }
    }

    /// Level of the core.
    const fn from_core(l: Level) -> Self {
        match l {
            Level::Initial => Self::Initial,
            Level::Handshake => Self::Handshake,
            Level::OneRtt => Self::OneRtt,
        }
    }

    /// Index in the per-level slots.
    const fn index(self) -> usize {
        match self {
            Self::Initial => 0,
            Self::Handshake => 1,
            Self::OneRtt => 2,
        }
    }
}

/// Traffic secrets of one encryption level, handed to the QUIC stack
/// (RFC 9001 §5.1: it derives the `quic key`, `quic iv` and `quic hp`
/// values from them). The secrets are wiped when the value is dropped and
/// never printed by `Debug`.
pub struct QuicKeys {
    /// Level.
    level: EncryptionLevel,
    /// Negotiated suite (AEAD and hash of the derivations).
    suite: CipherSuite,
    /// Secret protecting the packets this side sends.
    write: Option<SecretBytes>,
    /// Secret protecting the packets this side receives.
    read: Option<SecretBytes>,
}

impl core::fmt::Debug for QuicKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("QuicKeys")
            .field("level", &self.level)
            .field("cipher_suite", &self.suite)
            .field("write", &self.write.as_ref().map(|_| "<redacted>"))
            .field("read", &self.read.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl QuicKeys {
    /// Encryption level the secrets protect.
    #[must_use]
    pub const fn level(&self) -> EncryptionLevel {
        self.level
    }

    /// Negotiated cipher suite: its AEAD protects the packets and its hash
    /// derives the packet keys.
    #[must_use]
    pub const fn cipher_suite(&self) -> CipherSuite {
        self.suite
    }

    /// Secret of the packets this side sends at this level, if it became
    /// available since the previous call to `keys` for the level.
    #[must_use]
    pub fn write_secret(&self) -> Option<&[u8]> {
        self.write.as_ref().map(SecretBytes::expose_secret)
    }

    /// Secret of the packets this side receives at this level, if it
    /// became available since the previous call to `keys` for the level.
    #[must_use]
    pub fn read_secret(&self) -> Option<&[u8]> {
        self.read.as_ref().map(SecretBytes::expose_secret)
    }
}

/// Secrets handed over by the core and not yet taken, per level.
#[derive(Default)]
struct KeySlots([Option<QuicKeys>; 3]);

impl KeySlots {
    /// Files `change` under its level.
    fn put(&mut self, change: KeyChange) {
        let level = EncryptionLevel::from_core(change.level);
        let Some(slot) = self.0.get_mut(level.index()) else {
            return;
        };
        let keys = slot.get_or_insert_with(|| QuicKeys {
            level,
            suite: CipherSuite::from_core(change.suite),
            write: None,
            read: None,
        });
        keys.suite = CipherSuite::from_core(change.suite);
        if change.write {
            keys.write = Some(change.secret);
        } else {
            keys.read = Some(change.secret);
        }
    }

    /// Removes the secrets of `level`.
    fn take(&mut self, level: EncryptionLevel) -> Option<QuicKeys> {
        self.0.get_mut(level.index())?.take()
    }
}

/// Methods shared by [`QuicTlsClient`] and [`QuicTlsServer`]; the type has
/// an `inner` field (core connection), a `slots: KeySlots` field and a
/// `local: Vec<u8>` field.
macro_rules! quic_api {
    ($t:ty) => {
        impl $t {
            /// Passes handshake bytes received at `level` (contents of
            /// CRYPTO frames, in order and without gaps) and processes them.
            ///
            /// # Errors
            ///
            /// Fatal error (protocol violation, refused certificate, no
            /// common ALPN protocol, data at a level other than the
            /// expected one…): close the QUIC connection with
            /// [`Self::crypto_error_code`].
            pub fn read_handshake(&mut self, level: EncryptionLevel, data: &[u8]) -> Result<()> {
                let r = self
                    .inner
                    .quic_read_handshake(level.to_core(), data)
                    .and_then(|()| self.inner.process());
                if r.is_ok() && self.audit.due(!self.inner.is_handshaking()) {
                    let info = self.info();
                    self.audit.report(&info);
                }
                r.map_err(|e| Error::tls(e).under_profile(self.audit.strict()))
            }

            /// Next handshake bytes to send in CRYPTO frames, with their
            /// level (levels increase); `None` when nothing is pending.
            pub fn write_handshake(&mut self) -> Option<(EncryptionLevel, Vec<u8>)> {
                self.inner
                    .quic_write_handshake()
                    .map(|(l, d)| (EncryptionLevel::from_core(l), d))
            }

            /// Removes and returns the traffic secrets of `level` that
            /// became available since the previous call for this level
            /// (one or both directions); `None` if there are none. Call it
            /// after [`Self::read_handshake`] for the `Handshake` and
            /// `OneRtt` levels; the `Initial` level never has TLS secrets.
            pub fn keys(&mut self, level: EncryptionLevel) -> Option<QuicKeys> {
                while let Some(change) = self.inner.quic_next_key() {
                    self.slots.put(change);
                }
                self.slots.take(level)
            }

            /// The local transport parameters, as given at creation.
            #[must_use]
            pub fn local_transport_parameters(&self) -> &[u8] {
                &self.local
            }

            /// The peer's transport parameters (encoded by its QUIC stack),
            /// once received.
            #[must_use]
            pub fn peer_transport_parameters(&self) -> Option<&[u8]> {
                self.inner.quic_peer_transport_parameters()
            }

            /// QUIC error code for the `CONNECTION_CLOSE` frame after a
            /// fatal error (`CRYPTO_ERROR`, 0x0100 + TLS alert, RFC 9001
            /// §4.8); `None` while the handshake has not failed.
            #[must_use]
            pub fn crypto_error_code(&self) -> Option<u64> {
                self.inner
                    .quic_alert()
                    .map(tls_proto::quic::tls::crypto_error_code)
            }

            /// Is the handshake still in progress?
            #[must_use]
            pub fn is_handshaking(&self) -> bool {
                self.inner.is_handshaking()
            }

            /// Negotiated protocol version (always TLS 1.3).
            #[must_use]
            pub fn protocol_version(&self) -> Option<ProtocolVersion> {
                self.inner
                    .protocol_version()
                    .map(ProtocolVersion::from_core)
            }

            /// Negotiated cipher suite.
            #[must_use]
            pub fn cipher_suite(&self) -> Option<CipherSuite> {
                self.inner.cipher_suite().map(CipherSuite::from_core)
            }

            /// Negotiated key exchange group.
            #[must_use]
            pub fn key_exchange_group(&self) -> Option<KeyExchangeGroup> {
                self.inner
                    .key_exchange_group()
                    .map(KeyExchangeGroup::from_core)
            }

            /// Negotiated ALPN protocol (always present once the handshake
            /// succeeded).
            #[must_use]
            pub fn alpn_protocol(&self) -> Option<&[u8]> {
                self.inner.alpn_protocol()
            }

            /// The peer's certificate chain, end entity first.
            #[must_use]
            pub fn peer_certificates(&self) -> Vec<Certificate> {
                self.inner
                    .peer_certificates()
                    .iter()
                    .map(|d| Certificate::from_trusted_der(d))
                    .collect()
            }

            /// The peer's raw public key (RFC 7250), when it authenticated
            /// with one.
            #[must_use]
            pub fn peer_raw_public_key(&self) -> Option<RawPublicKey> {
                self.inner
                    .peer_raw_public_key()
                    .and_then(|d| RawPublicKey::from_der(d).ok())
            }

            /// Was the session resumed from a ticket?
            #[must_use]
            pub fn is_resumed(&self) -> bool {
                self.inner.is_resumed()
            }

            /// Derives keying material bound to this connection (RFC 8446
            /// §7.5) into `out`.
            ///
            /// # Errors
            ///
            /// Handshake not finished; reserved label; output too long.
            pub fn export_keying_material(
                &self,
                label: &[u8],
                context: Option<&[u8]>,
                out: &mut [u8],
            ) -> Result<()> {
                self.inner
                    .export_keying_material(label, context, out)
                    .facade()
            }

            /// Snapshot of the negotiated parameters (no secret).
            #[must_use]
            pub fn info(&self) -> ConnectionInfo {
                ConnectionInfo {
                    complete: !self.is_handshaking(),
                    protocol_version: self.protocol_version(),
                    cipher_suite: self.cipher_suite(),
                    key_exchange_group: self.key_exchange_group(),
                    alpn_protocol: self.alpn_protocol().map(<[u8]>::to_vec),
                    resumed: self.is_resumed(),
                    early_data_status: EarlyDataStatus::from_core(self.inner.early_data_status()),
                    ech_status: self.ech(),
                    peer_identity: peer_identity(
                        self.peer_raw_public_key(),
                        self.peer_certificates(),
                    ),
                    peer_signature_post_quantum: post_quantum_signature(
                        self.inner.peer_signature_scheme(),
                    ),
                    security_profile: self.audit.profile,
                }
            }
        }
    };
}

/// Client side of the TLS handshake of a QUIC connection.
///
/// ```no_run
/// use opentls::{EncryptionLevel, QuicTlsClient};
///
/// fn main() -> opentls::Result<()> {
///     let config = opentls::ClientConfig::builder()
///         .trust_anchors(opentls::TrustAnchors::from_pem_file("ca.pem")?)
///         .alpn_protocols(["h3"])
///         .build()?;
///     // Transport parameters encoded by the QUIC stack (RFC 9000 §18).
///     let params = [0x01, 0x04, 0x80, 0x00, 0x75, 0x30];
///     let mut tls = QuicTlsClient::new(&config, "example.org", &params)?;
///     while let Some((level, bytes)) = tls.write_handshake() {
///         // Send `bytes` in CRYPTO frames of `level` packets.
///         let _ = (level, bytes);
///     }
///     // For each CRYPTO frame received: tls.read_handshake(level, &data)?,
///     // then install tls.keys(EncryptionLevel::Handshake) and
///     // tls.keys(EncryptionLevel::OneRtt) in the packet protection.
///     let _ = tls.keys(EncryptionLevel::Handshake);
///     Ok(())
/// }
/// ```
pub struct QuicTlsClient {
    /// Connection of the core (QUIC mode).
    inner: tls_proto::client::ClientConnection,
    /// Profile and audit hook of the configuration.
    audit: Audit,
    /// Secrets not yet taken.
    slots: KeySlots,
    /// Local transport parameters.
    local: Vec<u8>,
}

impl core::fmt::Debug for QuicTlsClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("QuicTlsClient")
            .field("handshaking", &self.is_handshaking())
            .finish_non_exhaustive()
    }
}

quic_api!(QuicTlsClient);

impl QuicTlsClient {
    /// Starts the handshake with `server_name` (DNS name or IP address,
    /// checked against the certificate), sending the local
    /// `transport_parameters` (encoded by the QUIC stack). The
    /// `ClientHello` is ready in [`Self::write_handshake`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for a
    /// configuration without ALPN protocols (mandatory, RFC 9001 §8.1),
    /// transport parameters longer than 4096 bytes, an invalid server name;
    /// random generator failure.
    pub fn new(
        config: &ClientConfig,
        server_name: &str,
        transport_parameters: &[u8],
    ) -> Result<Self> {
        Self::open(config, server_name, transport_parameters, None)
    }

    /// Like [`Self::new`], offering to resume `session` (from
    /// [`Self::take_sessions`] of an earlier QUIC connection).
    ///
    /// # Errors
    ///
    /// As [`Self::new`].
    pub fn resume(
        config: &ClientConfig,
        server_name: &str,
        transport_parameters: &[u8],
        session: Session,
    ) -> Result<Self> {
        Self::open(config, server_name, transport_parameters, Some(session))
    }

    /// Common constructor.
    fn open(
        config: &ClientConfig,
        server_name: &str,
        transport_parameters: &[u8],
        session: Option<Session>,
    ) -> Result<Self> {
        let core = client_core_for(config, CoreVersion::Tls13)?;
        let inner = tls_proto::client::ClientConnection::new_quic(
            core,
            server_name,
            transport_parameters.to_vec(),
            session.map(|s| s.inner),
        )
        .facade()?;
        Ok(Self {
            inner,
            audit: Audit::new(config.profile, &config.audit),
            slots: KeySlots::default(),
            local: transport_parameters.to_vec(),
        })
    }

    /// Encrypted Client Hello outcome.
    fn ech(&self) -> EchStatus {
        EchStatus::from_core(self.inner.ech_status())
    }

    /// Removes the sessions (tickets) received so far, oldest first, for
    /// [`Self::resume`]. They arrive at the `OneRtt` level after the
    /// handshake.
    pub fn take_sessions(&mut self) -> Vec<Session> {
        self.inner
            .take_sessions()
            .into_iter()
            .map(|inner| Session { inner })
            .collect()
    }
}

/// Server side of the TLS handshake of a QUIC connection.
pub struct QuicTlsServer {
    /// Connection of the core (QUIC mode).
    inner: tls_proto::server::ServerConnection,
    /// Profile and audit hook of the configuration.
    audit: Audit,
    /// Secrets not yet taken.
    slots: KeySlots,
    /// Local transport parameters.
    local: Vec<u8>,
}

impl core::fmt::Debug for QuicTlsServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("QuicTlsServer")
            .field("handshaking", &self.is_handshaking())
            .finish_non_exhaustive()
    }
}

quic_api!(QuicTlsServer);

impl QuicTlsServer {
    /// Prepares the server side of one QUIC connection, with the local
    /// `transport_parameters` (encoded by the QUIC stack, sent in
    /// `EncryptedExtensions`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for a
    /// configuration without ALPN protocols (mandatory, RFC 9001 §8.1) or
    /// transport parameters longer than 4096 bytes.
    pub fn new(config: &ServerConfig, transport_parameters: &[u8]) -> Result<Self> {
        let core = server_core_for(config, CoreVersion::Tls13)?;
        let inner =
            tls_proto::server::ServerConnection::new_quic(core, transport_parameters.to_vec())
                .facade()?;
        Ok(Self {
            inner,
            audit: Audit::new(config.profile, &config.audit),
            slots: KeySlots::default(),
            local: transport_parameters.to_vec(),
        })
    }

    /// Server name requested by the client (SNI).
    #[must_use]
    pub fn server_name(&self) -> Option<&str> {
        self.inner.server_name()
    }

    /// Encrypted Client Hello outcome (not reported on the server side).
    const fn ech(&self) -> EchStatus {
        EchStatus::NotOffered
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn levels_round_trip() {
        for l in [
            EncryptionLevel::Initial,
            EncryptionLevel::Handshake,
            EncryptionLevel::OneRtt,
        ] {
            assert_eq!(EncryptionLevel::from_core(l.to_core()), l);
        }
    }

    #[test]
    fn keys_are_redacted_and_filed_per_level() {
        let mut slots = KeySlots::default();
        let suite = tls_proto::suites::CipherSuite::Tls13Aes128GcmSha256;
        slots.put(KeyChange {
            level: Level::Handshake,
            write: true,
            suite,
            secret: SecretBytes::from_slice(&[0x5a; 32]),
        });
        assert!(slots.take(EncryptionLevel::OneRtt).is_none());
        let k = slots.take(EncryptionLevel::Handshake).unwrap();
        assert_eq!(k.write_secret(), Some(&[0x5a; 32][..]));
        assert_eq!(k.read_secret(), None);
        let text = format!("{k:?}");
        assert!(text.contains("redacted") && !text.contains("90"));
        assert!(slots.take(EncryptionLevel::Handshake).is_none());
    }
}
