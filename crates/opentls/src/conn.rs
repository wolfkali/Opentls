//! I/O-free connections.
//!
//! A connection opens no socket and never blocks: the application passes
//! it the bytes received from the network ([`ClientConnection::read_tls`] then
//! [`ClientConnection::process`]) and sends the bytes it produces
//! ([`ClientConnection::take_tls`]). Plaintext goes through
//! [`ClientConnection::send`] / [`ClientConnection::recv`]. This is the model
//! of `tls-proto` (`docs/specs/tls-proto.md` §2), for event loops and custom
//! transports; [`TlsStream`](crate::TlsStream) and
//! [`AsyncTlsStream`](crate::AsyncTlsStream) drive it over a byte stream.
//!
//! Validation: `tests/loopback.rs` (in-memory handshakes, ALPN, failures,
//! resumption, 0-RTT, ECH).

use crate::config::{ClientConfig, HookSlot, ServerConfig};
use crate::error::{Error, Facade, Result};
use crate::info::{ConnectionInfo, PeerIdentity, post_quantum_signature};
use crate::params::{
    CertificateType, CipherSuite, KeyExchangeGroup, MaxFragmentLength, ProtocolVersion,
};
use crate::pki::{Certificate, RawPublicKey};
use crate::profile::SecurityProfile;
use std::sync::Arc;

/// Per-connection state of the façade: the configuration's profile and
/// audit hook.
struct Audit {
    /// Profile of the configuration.
    profile: SecurityProfile,
    /// Hook to call once the handshake completes.
    hook: HookSlot,
    /// The hook has been called (or the handshake completed without one).
    done: bool,
}

impl Audit {
    /// State for a configuration with `profile` and `hook`.
    fn new(profile: SecurityProfile, hook: &HookSlot) -> Self {
        Self {
            profile,
            hook: hook.clone(),
            done: false,
        }
    }

    /// Does the profile make negotiation failures policy errors?
    const fn strict(&self) -> bool {
        self.profile.is_post_quantum()
    }
}

/// A resumable client session (TLS 1.3 ticket or TLS 1.2 ticket), received
/// from a server after a handshake. Holds secret material, wiped on drop
/// and never printed. A session should be used for one resumption only.
pub struct Session {
    /// Session of the TLS stack.
    pub(crate) inner: tls_proto::ticket::StoredSession,
}

impl core::fmt::Debug for Session {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Session")
            .field("server_name", &self.inner.server_name())
            .finish_non_exhaustive()
    }
}

impl Session {
    /// Server name the session was established with.
    #[must_use]
    pub fn server_name(&self) -> &str {
        self.inner.server_name()
    }

    /// Is the session still within its lifetime?
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.inner.is_valid_at(tls_proto::ticket::system_clock())
    }

    /// QUIC sessions: the server's transport parameters of the original
    /// connection (encoded by its QUIC stack), whose limits the client must
    /// apply to 0-RTT (RFC 9000 §7.4.1); `None` for TLS and DTLS sessions.
    #[must_use]
    pub fn quic_transport_parameters(&self) -> Option<&[u8]> {
        self.inner.quic_transport_parameters()
    }
}

/// Outcome of early data (0-RTT).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum EarlyDataStatus {
    /// No early data offered.
    #[default]
    NotOffered,
    /// Client: offered, server answer not received yet.
    Offered,
    /// Accepted by the server.
    Accepted,
    /// Refused by the server: the client must send the data again after
    /// the handshake if it still matters.
    Rejected,
}

impl EarlyDataStatus {
    /// Status of the core.
    pub(crate) const fn from_core(s: tls_proto::EarlyDataStatus) -> Self {
        match s {
            tls_proto::EarlyDataStatus::NotOffered => Self::NotOffered,
            tls_proto::EarlyDataStatus::Offered => Self::Offered,
            tls_proto::EarlyDataStatus::Accepted => Self::Accepted,
            tls_proto::EarlyDataStatus::Rejected => Self::Rejected,
        }
    }
}

/// Outcome of Encrypted Client Hello, client side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum EchStatus {
    /// ECH not configured.
    #[default]
    NotOffered,
    /// Offered, server answer not processed yet.
    Offered,
    /// Accepted: the real `ClientHello` was encrypted end to end.
    Accepted,
    /// Refused by the server: the connection fails (`ech_required`) after
    /// authenticating the public name; see
    /// [`ClientConnection::ech_retry_configs`].
    Rejected,
    /// A dummy ECH extension was sent (GREASE).
    Grease,
}

impl EchStatus {
    /// Status of the core.
    pub(crate) const fn from_core(s: tls_proto::ech::EchStatus) -> Self {
        match s {
            tls_proto::ech::EchStatus::NotOffered => Self::NotOffered,
            tls_proto::ech::EchStatus::Offered => Self::Offered,
            tls_proto::ech::EchStatus::Accepted => Self::Accepted,
            tls_proto::ech::EchStatus::Rejected => Self::Rejected,
            tls_proto::ech::EchStatus::Grease => Self::Grease,
        }
    }
}

/// Methods shared by [`ClientConnection`] and [`ServerConnection`]; the type
/// has an `inner` field holding the core connection.
macro_rules! common_api {
    ($t:ty) => {
        impl $t {
            /// Passes bytes received from the network; returns how many were
            /// accepted (pass the rest again after [`Self::process`]).
            pub fn read_tls(&mut self, data: &[u8]) -> usize {
                self.inner.read_tls(data)
            }

            /// Free space of the connection's input buffer, for the
            /// transport to receive into directly: the same as
            /// [`Self::read_tls`] without its copy. Write the received
            /// bytes at the start, then call [`Self::commit_tls_read`] and
            /// [`Self::process`]. Empty when unprocessed records fill the
            /// buffer: process them and read the application data first.
            pub fn tls_read_buffer(&mut self) -> &mut [u8] {
                self.inner.tls_read_buffer()
            }

            /// Records that the first `n` bytes of
            /// [`Self::tls_read_buffer`] were received (bounded by its
            /// length).
            pub fn commit_tls_read(&mut self, n: usize) {
                self.inner.commit_tls_read(n);
            }

            /// Processes the received bytes: advances the handshake,
            /// decrypts application data, handles alerts.
            ///
            /// # Errors
            ///
            /// Fatal error: the matching alert is queued (send it with
            /// [`Self::take_tls`]) and the connection stays unusable.
            pub fn process(&mut self) -> Result<()> {
                let r = self.inner.process();
                self.after(r)
                    .map_err(|e| Error::tls(e).under_profile(self.audit.strict()))
            }

            /// Result of a core step: calls the audit hook once the
            /// handshake has completed (no lock is held).
            pub(crate) fn after(
                &mut self,
                r: core::result::Result<(), tls_proto::Error>,
            ) -> core::result::Result<(), tls_proto::Error> {
                if r.is_ok() && !self.audit.done && !self.inner.is_handshaking() {
                    self.audit.done = true;
                    if let Some(hook) = self.audit.hook.0.clone() {
                        hook.on_handshake(&self.info());
                    }
                }
                r
            }

            /// Does the configuration's profile make negotiation failures
            /// [`ErrorKind::Policy`](crate::ErrorKind::Policy) errors?
            pub(crate) const fn strict_profile(&self) -> bool {
                self.audit.strict()
            }

            /// Snapshot of the negotiated parameters (no secret).
            #[must_use]
            pub fn info(&self) -> ConnectionInfo {
                let peer_identity = match self.peer_raw_public_key() {
                    Some(k) => PeerIdentity::RawPublicKey(k),
                    None => {
                        let chain = self.peer_certificates();
                        if chain.is_empty() {
                            PeerIdentity::None
                        } else {
                            PeerIdentity::Certificates(chain)
                        }
                    }
                };
                ConnectionInfo {
                    complete: !self.is_handshaking(),
                    protocol_version: self.protocol_version(),
                    cipher_suite: self.cipher_suite(),
                    key_exchange_group: self.key_exchange_group(),
                    alpn_protocol: self.alpn_protocol().map(<[u8]>::to_vec),
                    resumed: self.is_resumed(),
                    early_data_status: self.early_data_status(),
                    ech_status: EchStatus::from_core(self.inner.ech_status()),
                    peer_identity,
                    peer_signature_post_quantum: post_quantum_signature(
                        self.inner.peer_signature_scheme(),
                    ),
                    security_profile: self.audit.profile,
                }
            }

            /// Are bytes waiting to be sent to the peer?
            #[must_use]
            pub fn wants_write(&self) -> bool {
                self.inner.wants_write()
            }

            /// Removes and returns the bytes to send to the peer.
            pub fn take_tls(&mut self) -> Vec<u8> {
                self.inner.take_tls()
            }

            /// Copies bytes to send into `buf`; returns how many.
            pub fn write_tls(&mut self, buf: &mut [u8]) -> usize {
                self.inner.write_tls(buf)
            }

            /// Moves the bytes to send to the end of `out`. When `out` is
            /// empty the buffers are swapped (no copy) and the capacity of
            /// `out` is reused for the next records: pass the same, cleared
            /// vector each time to send without allocating or copying.
            pub fn append_tls(&mut self, out: &mut Vec<u8>) {
                self.inner.append_tls(out);
            }

            /// Is the handshake still in progress?
            #[must_use]
            pub fn is_handshaking(&self) -> bool {
                self.inner.is_handshaking()
            }

            /// Encrypts application data for the peer (then call
            /// [`Self::take_tls`]).
            ///
            /// # Errors
            ///
            /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput)
            /// before the end of the handshake; connection closed or failed.
            pub fn send(&mut self, data: &[u8]) -> Result<()> {
                self.inner.send(data).facade()
            }

            /// Reads decrypted application data; returns how many bytes
            /// (0: nothing pending). Records are decrypted in place in the
            /// input buffer: the data is copied once, into `buf`.
            pub fn recv(&mut self, buf: &mut [u8]) -> usize {
                self.inner.recv(buf)
            }

            /// Next decrypted application data (at most one record's
            /// worth), lent without any copy from where it was decrypted;
            /// empty when nothing is pending. Release what was used with
            /// [`Self::consume_plaintext`]; more may follow
            /// ([`Self::pending_plaintext`]).
            #[must_use]
            pub fn peek_plaintext(&self) -> &[u8] {
                self.inner.peek_plaintext()
            }

            /// Marks the first `n` bytes of decrypted application data as
            /// read (at most what is pending).
            pub fn consume_plaintext(&mut self, n: usize) {
                self.inner.consume_plaintext(n);
            }

            /// Number of decrypted bytes not read yet.
            #[must_use]
            pub fn pending_plaintext(&self) -> usize {
                self.inner.pending_plaintext()
            }

            /// Has the peer closed the connection (`close_notify`)?
            #[must_use]
            pub fn peer_has_closed(&self) -> bool {
                self.inner.peer_has_closed()
            }

            /// Queues `close_notify`.
            ///
            /// # Errors
            ///
            /// Failure to protect the alert.
            pub fn close(&mut self) -> Result<()> {
                self.inner.close().facade()
            }

            /// Updates the sending keys (TLS 1.3 `KeyUpdate`) and, if
            /// `request_peer`, asks the peer to update its own.
            ///
            /// # Errors
            ///
            /// Handshake not finished, TLS 1.2, connection failed.
            pub fn key_update(&mut self, request_peer: bool) -> Result<()> {
                self.inner.key_update(request_peer).facade()
            }

            /// Negotiated protocol version (after the `ServerHello`).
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

            /// Negotiated key exchange group (`None` for a resumption
            /// without key exchange, which OpenTLS never does).
            #[must_use]
            pub fn key_exchange_group(&self) -> Option<KeyExchangeGroup> {
                self.inner
                    .key_exchange_group()
                    .map(KeyExchangeGroup::from_core)
            }

            /// Negotiated ALPN protocol.
            #[must_use]
            pub fn alpn_protocol(&self) -> Option<&[u8]> {
                self.inner.alpn_protocol()
            }

            /// Negotiated `max_fragment_length` (RFC 6066 §4): the record
            /// plaintext limit in both directions, if the client requested
            /// one and the server accepted it.
            #[must_use]
            pub fn max_fragment_length(&self) -> Option<MaxFragmentLength> {
                self.inner
                    .max_fragment_length()
                    .map(MaxFragmentLength::from_core)
            }

            /// The peer's certificate chain, end entity first (empty
            /// before verification, or when the peer sent none).
            #[must_use]
            pub fn peer_certificates(&self) -> Vec<Certificate> {
                self.inner
                    .peer_certificates()
                    .iter()
                    .map(|d| Certificate::from_trusted_der(d))
                    .collect()
            }

            /// The peer's raw public key (RFC 7250), when it authenticated
            /// with one instead of a certificate chain.
            #[must_use]
            pub fn peer_raw_public_key(&self) -> Option<RawPublicKey> {
                self.inner
                    .peer_raw_public_key()
                    .and_then(|d| RawPublicKey::from_der(d).ok())
            }

            /// Credential type negotiated for the server (RFC 7250).
            #[must_use]
            pub fn server_certificate_type(&self) -> CertificateType {
                CertificateType::from_core(self.inner.server_certificate_type())
            }

            /// Credential type negotiated for the client (RFC 7250).
            #[must_use]
            pub fn client_certificate_type(&self) -> CertificateType {
                CertificateType::from_core(self.inner.client_certificate_type())
            }

            /// Was the session resumed from a ticket?
            #[must_use]
            pub fn is_resumed(&self) -> bool {
                self.inner.is_resumed()
            }

            /// Early data (0-RTT) outcome.
            #[must_use]
            pub fn early_data_status(&self) -> EarlyDataStatus {
                EarlyDataStatus::from_core(self.inner.early_data_status())
            }

            /// Derives keying material bound to this connection (RFC 8446
            /// §7.5; TLS 1.2: RFC 5705 with the Extended Master Secret) into
            /// `out`.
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
        }
    };
}

/// Client side of a TLS connection, without I/O.
pub struct ClientConnection {
    /// Connection of the TLS stack.
    pub(crate) inner: tls_proto::client::ClientConnection,
    /// Profile and audit hook of the configuration.
    audit: Audit,
}

impl core::fmt::Debug for ClientConnection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientConnection")
            .field("handshaking", &self.is_handshaking())
            .finish_non_exhaustive()
    }
}

common_api!(ClientConnection);

impl ClientConnection {
    /// Opens a connection to `server_name` and queues the `ClientHello`.
    ///
    /// `server_name` is a DNS name (sent as SNI and checked against the
    /// certificate's `subjectAltName`) or an IP address (checked, never
    /// sent).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for an
    /// invalid server name; random generator failure.
    pub fn new(config: &ClientConfig, server_name: &str) -> Result<Self> {
        Self::open(config, server_name, None)
    }

    /// Like [`Self::new`], offering to resume `session` (a full handshake
    /// takes place if the server declines, or if the session has expired
    /// or belongs to another server name).
    ///
    /// # Errors
    ///
    /// As [`Self::new`].
    pub fn resume(config: &ClientConfig, server_name: &str, session: Session) -> Result<Self> {
        Self::open(config, server_name, Some(session))
    }

    /// Like [`Self::new`], authenticating the server with the TLSA records
    /// of the destination (DANE, RFC 6698 / RFC 7671, see
    /// [`TlsaRecord`](crate::TlsaRecord)), resolved and DNSSEC-validated by
    /// the application. DANE-EE(3) records accept a matching certificate or
    /// raw public key on its own (no chain, no dates, no name: RFC 7671
    /// §5.1); DANE-TA(2) records designate the trust anchor of the chain
    /// (no trust store needed; the name is checked); PKIX-TA(0) /
    /// PKIX-EE(1) records constrain the usual validation against the
    /// configuration's anchors. A server nothing matches is refused with
    /// [`CertificateError::DaneMismatch`](crate::CertificateError::DaneMismatch).
    /// The records replace the configuration's trusted raw public keys for
    /// this connection; no session is resumed.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for an
    /// empty record list or an invalid server name; random generator
    /// failure.
    pub fn with_dane(
        config: &ClientConfig,
        server_name: &str,
        records: &[crate::TlsaRecord],
    ) -> Result<Self> {
        let set = crate::dane::core_set(records)?;
        let base = config.anchors.clone().unwrap_or_else(|| {
            tls_proto::verify::WebPkiVerifier::new(pki_x509::verify::TrustStore::new())
        });
        let core = (*config.inner)
            .clone()
            .with_verifier(Arc::new(base.with_dane(set)));
        let inner =
            tls_proto::client::ClientConnection::with_session(Arc::new(core), server_name, None)
                .facade()?;
        Ok(Self {
            inner,
            audit: Audit::new(config.profile, &config.audit),
        })
    }

    /// Common constructor.
    fn open(config: &ClientConfig, server_name: &str, session: Option<Session>) -> Result<Self> {
        let inner = tls_proto::client::ClientConnection::with_session(
            Arc::clone(&config.inner),
            server_name,
            session.map(|s| s.inner),
        )
        .facade()?;
        Ok(Self {
            inner,
            audit: Audit::new(config.profile, &config.audit),
        })
    }

    /// Removes the sessions (tickets) received so far, oldest first, for
    /// later resumption with [`Self::resume`]. TLS 1.3 tickets arrive after
    /// the handshake, with the first application data read.
    pub fn take_sessions(&mut self) -> Vec<Session> {
        self.inner
            .take_sessions()
            .into_iter()
            .map(|inner| Session { inner })
            .collect()
    }

    /// Queues early data (0-RTT) while resuming a session that allows it
    /// (see [`ClientConfigBuilder::enable_early_data`](crate::ClientConfigBuilder::enable_early_data));
    /// returns how many bytes were accepted (bounded by the server's
    /// limit). Check [`Self::early_data_status`] after the handshake: if
    /// it is `Rejected`, send the data again.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) when no
    /// early data can be sent (not resuming, ticket without 0-RTT, option
    /// not enabled, handshake too far along).
    pub fn write_early_data(&mut self, data: &[u8]) -> Result<usize> {
        self.inner.write_early_data(data).facade()
    }

    /// Signed certificate timestamps of the server certificate with their
    /// status, when a Certificate Transparency policy is configured
    /// ([`ClientConfigBuilder::certificate_transparency`](crate::ClientConfigBuilder::certificate_transparency));
    /// empty otherwise or before the server certificate is verified.
    #[must_use]
    pub fn peer_signed_certificate_timestamps(&self) -> Vec<crate::SignedCertificateTimestamp> {
        self.inner
            .certificate_transparency()
            .map(|e| {
                e.scts
                    .iter()
                    .map(crate::SignedCertificateTimestamp::from_core)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Encrypted Client Hello outcome.
    #[must_use]
    pub fn ech_status(&self) -> EchStatus {
        EchStatus::from_core(self.inner.ech_status())
    }

    /// `ECHConfigList` sent back by a server that refused ECH, to retry
    /// with a new configuration.
    #[must_use]
    pub fn ech_retry_configs(&self) -> Option<&[u8]> {
        self.inner.ech_retry_configs()
    }
}

/// Server side of a TLS connection, without I/O.
pub struct ServerConnection {
    /// Connection of the TLS stack.
    pub(crate) inner: tls_proto::server::ServerConnection,
    /// Profile and audit hook of the configuration.
    audit: Audit,
}

impl core::fmt::Debug for ServerConnection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerConnection")
            .field("handshaking", &self.is_handshaking())
            .finish_non_exhaustive()
    }
}

common_api!(ServerConnection);

impl ServerConnection {
    /// New connection waiting for a `ClientHello`.
    #[must_use]
    pub fn new(config: &ServerConfig) -> Self {
        Self {
            inner: tls_proto::server::ServerConnection::new(Arc::clone(&config.inner)),
            audit: Audit::new(config.profile, &config.audit),
        }
    }

    /// Server name requested by the client (SNI), once the `ClientHello`
    /// has been processed.
    #[must_use]
    pub fn server_name(&self) -> Option<&str> {
        self.inner.server_name()
    }

    /// Reads accepted early data (0-RTT); returns how many bytes. Early
    /// data may be replayed by an attacker and is not forward secret: use
    /// it only for idempotent operations.
    pub fn read_early_data(&mut self, buf: &mut [u8]) -> usize {
        self.inner.read_early_data(buf)
    }
}

/// Either side of a connection, as held by the streams.
#[derive(Debug)]
pub enum Connection {
    /// Client side.
    Client(ClientConnection),
    /// Server side.
    Server(ServerConnection),
}

/// Forwards a call to the side held by a [`Connection`].
macro_rules! either {
    ($self:expr, $c:ident => $e:expr) => {
        match $self {
            Connection::Client($c) => $e,
            Connection::Server($c) => $e,
        }
    };
}

impl Connection {
    /// Client side, if this is one.
    #[must_use]
    pub const fn as_client(&self) -> Option<&ClientConnection> {
        match self {
            Self::Client(c) => Some(c),
            Self::Server(_) => None,
        }
    }

    /// Client side, if this is one (to take sessions, for example).
    pub const fn as_client_mut(&mut self) -> Option<&mut ClientConnection> {
        match self {
            Self::Client(c) => Some(c),
            Self::Server(_) => None,
        }
    }

    /// Server side, if this is one.
    #[must_use]
    pub const fn as_server(&self) -> Option<&ServerConnection> {
        match self {
            Self::Server(s) => Some(s),
            Self::Client(_) => None,
        }
    }

    /// Server side, if this is one.
    pub const fn as_server_mut(&mut self) -> Option<&mut ServerConnection> {
        match self {
            Self::Server(s) => Some(s),
            Self::Client(_) => None,
        }
    }

    /// See [`ClientConnection::info`].
    #[must_use]
    pub fn info(&self) -> ConnectionInfo {
        either!(self, c => c.info())
    }

    /// Does the configuration's profile make negotiation failures policy
    /// errors?
    pub(crate) const fn strict_profile(&self) -> bool {
        match self {
            Self::Client(c) => c.strict_profile(),
            Self::Server(s) => s.strict_profile(),
        }
    }

    /// See [`ClientConnection::is_handshaking`].
    #[must_use]
    pub fn is_handshaking(&self) -> bool {
        either!(self, c => c.is_handshaking())
    }

    /// See [`ClientConnection::protocol_version`].
    #[must_use]
    pub fn protocol_version(&self) -> Option<ProtocolVersion> {
        either!(self, c => c.protocol_version())
    }

    /// See [`ClientConnection::cipher_suite`].
    #[must_use]
    pub fn cipher_suite(&self) -> Option<CipherSuite> {
        either!(self, c => c.cipher_suite())
    }

    /// See [`ClientConnection::key_exchange_group`].
    #[must_use]
    pub fn key_exchange_group(&self) -> Option<KeyExchangeGroup> {
        either!(self, c => c.key_exchange_group())
    }

    /// See [`ClientConnection::alpn_protocol`].
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        either!(self, c => c.alpn_protocol())
    }

    /// See [`ClientConnection::max_fragment_length`].
    #[must_use]
    pub fn max_fragment_length(&self) -> Option<MaxFragmentLength> {
        either!(self, c => c.max_fragment_length())
    }

    /// See [`ClientConnection::peer_certificates`].
    #[must_use]
    pub fn peer_certificates(&self) -> Vec<Certificate> {
        either!(self, c => c.peer_certificates())
    }

    /// See [`ClientConnection::peer_raw_public_key`].
    #[must_use]
    pub fn peer_raw_public_key(&self) -> Option<RawPublicKey> {
        either!(self, c => c.peer_raw_public_key())
    }

    /// See [`ClientConnection::server_certificate_type`].
    #[must_use]
    pub fn server_certificate_type(&self) -> CertificateType {
        either!(self, c => c.server_certificate_type())
    }

    /// See [`ClientConnection::client_certificate_type`].
    #[must_use]
    pub fn client_certificate_type(&self) -> CertificateType {
        either!(self, c => c.client_certificate_type())
    }

    /// See [`ClientConnection::is_resumed`].
    #[must_use]
    pub fn is_resumed(&self) -> bool {
        either!(self, c => c.is_resumed())
    }

    /// See [`ClientConnection::export_keying_material`].
    ///
    /// # Errors
    ///
    /// As [`ClientConnection::export_keying_material`].
    pub fn export_keying_material(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<()> {
        either!(self, c => c.export_keying_material(label, context, out))
    }

    /// See [`ClientConnection::key_update`].
    ///
    /// # Errors
    ///
    /// As [`ClientConnection::key_update`].
    pub fn key_update(&mut self, request_peer: bool) -> Result<()> {
        either!(self, c => c.key_update(request_peer))
    }
}

/// Drives a [`Connection`] for the core's stream adapters (private type:
/// the core trait never appears in the public API).
pub(crate) struct Driver(pub(crate) Connection);

impl tls_proto::stream::Connection for Driver {
    fn read_tls(&mut self, data: &[u8]) -> usize {
        either!(&mut self.0, c => c.inner.read_tls(data))
    }
    fn process(&mut self) -> core::result::Result<(), tls_proto::Error> {
        either!(&mut self.0, c => {
            let r = c.inner.process();
            c.after(r)
        })
    }
    fn wants_write(&self) -> bool {
        either!(&self.0, c => c.inner.wants_write())
    }
    fn write_tls(&mut self, buf: &mut [u8]) -> usize {
        either!(&mut self.0, c => c.inner.write_tls(buf))
    }
    fn send(&mut self, data: &[u8]) -> core::result::Result<(), tls_proto::Error> {
        either!(&mut self.0, c => c.inner.send(data))
    }
    fn recv(&mut self, buf: &mut [u8]) -> usize {
        either!(&mut self.0, c => c.inner.recv(buf))
    }
    fn peek_plaintext(&self) -> &[u8] {
        either!(&self.0, c => c.inner.peek_plaintext())
    }
    fn consume_plaintext(&mut self, n: usize) {
        either!(&mut self.0, c => c.inner.consume_plaintext(n));
    }
    fn tls_read_buffer(&mut self) -> Option<&mut [u8]> {
        Some(either!(&mut self.0, c => c.inner.tls_read_buffer()))
    }
    fn commit_tls_read(&mut self, n: usize) {
        either!(&mut self.0, c => c.inner.commit_tls_read(n));
    }
    fn append_tls(&mut self, out: &mut Vec<u8>) {
        either!(&mut self.0, c => c.inner.append_tls(out));
    }
    fn is_handshaking(&self) -> bool {
        either!(&self.0, c => c.inner.is_handshaking())
    }
    fn peer_has_closed(&self) -> bool {
        either!(&self.0, c => c.inner.peer_has_closed())
    }
    fn close(&mut self) -> core::result::Result<(), tls_proto::Error> {
        either!(&mut self.0, c => c.inner.close())
    }
    fn pending_operation(&self) -> Option<tls_proto::step::PendingOperation<'_>> {
        either!(&self.0, c => c.inner.pending_operation())
    }
    fn complete_operation(
        &mut self,
        completion: tls_proto::step::Completion,
    ) -> core::result::Result<(), tls_proto::Error> {
        either!(&mut self.0, c => {
            let r = c.inner.complete_operation(completion);
            c.after(r)
        })
    }
    fn ktls_export(
        &self,
        dir: tls_proto::ktls::KtlsDirection,
    ) -> core::result::Result<tls_proto::ktls::KtlsKeys, tls_proto::Error> {
        either!(&self.0, c => c.inner.ktls_export(dir))
    }
    fn ktls_commit(
        &mut self,
        dir: tls_proto::ktls::KtlsDirection,
    ) -> core::result::Result<(), tls_proto::Error> {
        either!(&mut self.0, c => c.inner.ktls_commit(dir))
    }
    fn ktls_next_tx(&mut self) -> Option<tls_proto::ktls::KtlsTx> {
        either!(&mut self.0, c => c.inner.ktls_next_tx())
    }
    fn take_ktls_rx_rekey(&mut self) -> Option<tls_proto::ktls::KtlsKeys> {
        either!(&mut self.0, c => c.inner.take_ktls_rx_rekey())
    }
    fn ktls_receive_record(
        &mut self,
        content_type: u8,
        data: &[u8],
    ) -> core::result::Result<(), tls_proto::Error> {
        either!(&mut self.0, c => {
            let r = c.inner.ktls_receive_record(content_type, data);
            c.after(r)
        })
    }
    fn ktls_receive_failed(
        &mut self,
        alert: tls_proto::alert::AlertDescription,
    ) -> tls_proto::Error {
        either!(&mut self.0, c => c.inner.ktls_receive_failed(alert))
    }
    fn ktls_record_boundary_gap(&self) -> usize {
        either!(&self.0, c => c.inner.ktls_record_boundary_gap())
    }
    fn ktls_sent(&mut self, bytes: usize) -> core::result::Result<(), tls_proto::Error> {
        either!(&mut self.0, c => c.inner.ktls_sent(bytes))
    }
}
