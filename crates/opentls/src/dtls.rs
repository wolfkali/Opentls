//! I/O-free DTLS connections (RFC 9147; hardened DTLS 1.2 on request).
//!
//! A DTLS connection opens no socket, reads no clock and never blocks: the
//! application passes each received datagram with the current time
//! ([`DtlsClientConnection::read_datagram`]), sends the datagrams it
//! produces ([`DtlsClientConnection::take_datagrams`]) and wakes it when
//! [`DtlsClientConnection::next_timeout`] expires
//! ([`DtlsClientConnection::handle_timeout`]), which drives the
//! retransmission of lost handshake flights. Application data travels one
//! datagram per record, without reliability ([`DtlsClientConnection::send`],
//! [`DtlsClientConnection::recv`]).
//!
//! Configurations are the TLS ones ([`ClientConfig`], [`ServerConfig`]):
//! the same trust anchors, identities, ALPN, groups and policy. DTLS 1.3 is
//! used unless the application asks for hardened DTLS 1.2, which needs
//! [`ProtocolVersions::Tls13AndHardenedTls12`](crate::ProtocolVersions::Tls13AndHardenedTls12)
//! on both sides: a client asks with
//! [`DtlsClientConnection::new_hardened_dtls12`], a server so configured
//! follows the version of the client's first `ClientHello`.
//!
//! The protection belongs to the core (`tls_proto::dtls`): a server always
//! demands a cookie before keeping state for a client (`HelloRetryRequest`
//! in DTLS 1.3, `HelloVerifyRequest` in DTLS 1.2), datagrams are at most
//! 1200 bytes, handshake messages and reassembly buffers are bounded, a
//! handshake that does not finish within 60 seconds fails, replayed and
//! forged records are dropped. ECH and 0-RTT are not available in DTLS.
//!
//! Settings of the configuration, within safe bounds (`build()` refuses
//! other values with [`ErrorKind::Config`]):
//! [`ClientConfigBuilder::dtls_max_datagram_size`](crate::ClientConfigBuilder::dtls_max_datagram_size)
//! (path MTU, 256 to 16,384 bytes, default 1200) and
//! [`ClientConfigBuilder::dtls_retransmission_timeout`](crate::ClientConfigBuilder::dtls_retransmission_timeout)
//! (first delay 100 ms to 10 s, default 1 s, doubling up to a maximum of
//! that first delay to 120 s, default 60 s), with the same methods on
//! [`ServerConfigBuilder`](crate::ServerConfigBuilder).
//!
//! **Cookie and peer address.** A [`DtlsServerConnection`] serves one
//! client: the application routes datagrams by source address, so a cookie
//! issued by one object is only ever checked by that object. Creating it
//! with [`DtlsServerConnection::for_peer`] also binds the DTLS 1.2 cookie
//! to the peer's address (RFC 6347 §4.2.1), so a cookie obtained from one
//! address is refused from another even if datagrams are misrouted.
//!
//! Validation: this module's tests and `tests/dtls_quic.rs` (loopback with
//! loss, reordering and retransmission, cookie, resumption, failures,
//! interoperability with OpenSSL's DTLS 1.2).

use crate::config::{ClientConfig, HookSlot, ServerConfig};
use crate::conn::{EarlyDataStatus, EchStatus, Session};
use crate::error::{Error, ErrorKind, Facade, Result};
use crate::info::{ConnectionInfo, PeerIdentity, post_quantum_signature};
use crate::params::{CipherSuite, KeyExchangeGroup, MaxFragmentLength, ProtocolVersion};
use crate::pki::{Certificate, RawPublicKey};
use crate::profile::SecurityProfile;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tls_proto::dtls::{DtlsConfig, DtlsConnection, DtlsState, DtlsVersion};

/// Smallest accepted maximum datagram size (bytes).
const MIN_DATAGRAM: usize = 256;
/// Largest accepted maximum datagram size (bytes): one TLS record at most.
const MAX_DATAGRAM: usize = 16_384;
/// Shortest accepted first retransmission delay.
const MIN_INITIAL_RTO: Duration = Duration::from_millis(100);
/// Longest accepted first retransmission delay.
const MAX_INITIAL_RTO: Duration = Duration::from_secs(10);
/// Longest accepted retransmission delay.
const MAX_RTO: Duration = Duration::from_secs(120);

/// DTLS settings of a configuration (datagram size, retransmission timer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DtlsSettings {
    /// Maximum size of the datagrams produced (path MTU).
    pub(crate) max_datagram_size: usize,
    /// First retransmission delay.
    pub(crate) initial_timeout: Duration,
    /// Largest retransmission delay (the delay doubles up to it).
    pub(crate) max_timeout: Duration,
    /// Length of the connection IDs this side receives (RFC 9146 / RFC
    /// 9147 §9), `None`: connection IDs not used.
    pub(crate) connection_id_len: Option<usize>,
}

impl Default for DtlsSettings {
    /// The core's defaults: 1200 bytes, 1 s doubling up to 60 s.
    fn default() -> Self {
        let d = DtlsConfig::default();
        Self {
            max_datagram_size: d.mtu,
            initial_timeout: d.initial_timeout,
            max_timeout: d.max_timeout,
            connection_id_len: None,
        }
    }
}

impl DtlsSettings {
    /// Refuses values outside the safe bounds (`ErrorKind::Config`).
    pub(crate) fn check(&self) -> Result<()> {
        if !(MIN_DATAGRAM..=MAX_DATAGRAM).contains(&self.max_datagram_size) {
            return Err(Error::config(
                "DTLS maximum datagram size must be 256 to 16384 bytes",
            ));
        }
        if !(MIN_INITIAL_RTO..=MAX_INITIAL_RTO).contains(&self.initial_timeout) {
            return Err(Error::config(
                "DTLS first retransmission delay must be 100 ms to 10 s",
            ));
        }
        if !(self.initial_timeout..=MAX_RTO).contains(&self.max_timeout) {
            return Err(Error::config(
                "DTLS maximum retransmission delay must be the first delay to 120 s",
            ));
        }
        if let Some(len) = self.connection_id_len
            && (len > crate::dtls_cid::MAX_CONNECTION_ID_LEN
                || self.max_datagram_size < MIN_DATAGRAM + len)
        {
            return Err(Error::config(
                "DTLS connection ID length must be 0 to 255 bytes, with datagrams of at least 256 bytes plus that length",
            ));
        }
        Ok(())
    }

    /// Core settings for `version`, with a new random connection ID when
    /// they are enabled.
    fn core(&self, version: DtlsVersion) -> Result<DtlsConfig> {
        let connection_id = self
            .connection_id_len
            .map(crate::dtls_cid::random_connection_id)
            .transpose()?;
        Ok(DtlsConfig {
            version,
            mtu: self.max_datagram_size,
            initial_timeout: self.initial_timeout,
            max_timeout: self.max_timeout,
            connection_id,
            ..DtlsConfig::default()
        })
    }
}

/// Cookie context of a peer address (DTLS 1.2 cookie binding): family,
/// address bytes, port.
fn cookie_context(peer: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(19);
    match peer {
        SocketAddr::V4(a) => {
            out.push(4);
            out.extend_from_slice(&a.ip().octets());
        }
        SocketAddr::V6(a) => {
            out.push(6);
            out.extend_from_slice(&a.ip().octets());
        }
    }
    out.extend_from_slice(&peer.port().to_be_bytes());
    out
}
use tls_proto::suites::ProtocolVersion as CoreVersion;

/// The client configuration of the core restricted to `version`, or a
/// configuration error when the façade configuration does not enable it.
pub(crate) fn client_core_for(
    config: &ClientConfig,
    version: CoreVersion,
) -> Result<Arc<tls_proto::config::ClientConfig>> {
    let enabled = config.inner.protocol_versions();
    if enabled == [version] {
        return Ok(Arc::clone(&config.inner));
    }
    if !enabled.contains(&version) {
        return Err(not_enabled(version));
    }
    (*config.inner)
        .clone()
        .with_protocol_versions(&[version])
        .facade()
        .map(Arc::new)
}

/// The server configuration of the core restricted to `version` (see
/// [`client_core_for`]).
pub(crate) fn server_core_for(
    config: &ServerConfig,
    version: CoreVersion,
) -> Result<Arc<tls_proto::config::ServerConfig>> {
    let enabled = config.inner.protocol_versions();
    if enabled == [version] {
        return Ok(Arc::clone(&config.inner));
    }
    if !enabled.contains(&version) {
        return Err(not_enabled(version));
    }
    (*config.inner)
        .clone()
        .with_protocol_versions(&[version])
        .facade()
        .map(Arc::new)
}

/// Error for a version the configuration does not enable.
fn not_enabled(version: CoreVersion) -> Error {
    match version {
        CoreVersion::Tls12 => {
            Error::config("hardened (D)TLS 1.2 requires ProtocolVersions::Tls13AndHardenedTls12")
        }
        CoreVersion::Tls13 => Error::config("the configuration does not enable (D)TLS 1.3"),
    }
}

/// Profile and audit hook of the configuration, per connection.
pub(crate) struct Audit {
    /// Profile of the configuration.
    pub(crate) profile: SecurityProfile,
    /// Hook to call once the handshake completes.
    hook: HookSlot,
    /// The hook has been called (or the handshake completed without one).
    done: bool,
}

impl Audit {
    /// State for a configuration with `profile` and `hook`.
    pub(crate) fn new(profile: SecurityProfile, hook: &HookSlot) -> Self {
        Self {
            profile,
            hook: hook.clone(),
            done: false,
        }
    }

    /// Does the profile make negotiation failures policy errors?
    pub(crate) const fn strict(&self) -> bool {
        self.profile.is_post_quantum()
    }

    /// Is the hook still to be called once the handshake is `complete`?
    pub(crate) const fn due(&self, complete: bool) -> bool {
        complete && !self.done
    }

    /// Calls the hook (once) with `info`; no lock is held.
    pub(crate) fn report(&mut self, info: &ConnectionInfo) {
        if !self.done {
            self.done = true;
            if let Some(hook) = self.hook.0.clone() {
                hook.on_handshake(info);
            }
        }
    }
}

/// How the peer authenticated, from its raw key or its chain.
pub(crate) fn peer_identity(raw: Option<RawPublicKey>, chain: Vec<Certificate>) -> PeerIdentity {
    match raw {
        Some(k) => PeerIdentity::RawPublicKey(k),
        None if chain.is_empty() => PeerIdentity::None,
        None => PeerIdentity::Certificates(chain),
    }
}

/// Translates the stored fatal error of a core connection (`strict`: the
/// profile turns negotiation failures into policy errors).
fn failure(conn: &DtlsConnection, strict: bool) -> Result<()> {
    conn.error()
        .map_or(Ok(()), |e| Err(Error::tls(*e).under_profile(strict)))
}

/// Methods shared by [`DtlsClientConnection`] and [`DtlsServerConnection`];
/// the type has a `conn(&self) -> Option<&DtlsConnection>` and a
/// `conn_mut(&mut self) -> Option<&mut DtlsConnection>` method.
macro_rules! dtls_api {
    ($t:ty) => {
        impl $t {
            /// Removes and returns the datagrams to send to the peer, in
            /// order (handshake flights, retransmissions, acknowledgements,
            /// application data, alerts). Call it after every other call.
            pub fn take_datagrams(&mut self, now: Instant) -> Vec<Vec<u8>> {
                let mut out = self.take_pending();
                if let Some(c) = self.conn_mut() {
                    let mut buf = Vec::new();
                    while c.poll_transmit(now, &mut buf).is_some() {
                        out.push(core::mem::take(&mut buf));
                    }
                }
                out
            }

            /// Instant at which [`Self::handle_timeout`] must be called
            /// (retransmission, end of the time allowed for the handshake);
            /// `None` when no timer runs.
            #[must_use]
            pub fn next_timeout(&self) -> Option<Instant> {
                self.conn().and_then(DtlsConnection::timeout)
            }

            /// Processes the timers due at `now`: a lost flight is queued for
            /// retransmission (delay doubled each time, up to 60 s).
            ///
            /// # Errors
            ///
            /// [`ErrorKind::Io`] when the handshake
            /// did not finish in time (the connection is closed); the
            /// connection's earlier fatal error, if any.
            pub fn handle_timeout(&mut self, now: Instant) -> Result<()> {
                let strict = self.audit.strict();
                let Some(c) = self.conn_mut() else {
                    return Ok(());
                };
                let handshaking = c.state() == DtlsState::Handshake;
                c.handle_timeout(now);
                if handshaking && c.state() == DtlsState::Closed {
                    return Err(Error::new(ErrorKind::Io, "DTLS handshake timed out"));
                }
                failure(c, strict)
            }

            /// Encrypts `data` as one record in one datagram (then call
            /// [`Self::take_datagrams`]). Delivery is not guaranteed (UDP).
            ///
            /// # Errors
            ///
            /// [`ErrorKind::InvalidInput`]
            /// before the end of the handshake, after closure, or when
            /// `data` does not fit in one datagram or exceeds the
            /// negotiated record limit ([`Self::max_send_size`]).
            pub fn send(&mut self, data: &[u8]) -> Result<()> {
                match self.conn_mut() {
                    Some(c) => c.send(data).facade(),
                    None => Err(Error::invalid("DTLS: connection not established")),
                }
            }

            /// Next received application datagram (its plaintext), if any.
            pub fn recv(&mut self) -> Option<Vec<u8>> {
                self.conn_mut().and_then(DtlsConnection::recv_datagram)
            }

            /// Queues `close_notify` (then call [`Self::take_datagrams`]);
            /// the connection is closed once it is taken.
            pub fn close(&mut self) {
                if let Some(c) = self.conn_mut() {
                    c.close();
                }
            }

            /// Updates the sending keys (DTLS 1.3 `KeyUpdate`) and, if
            /// `request_peer`, asks the peer to update its own; the new keys
            /// are used once the peer acknowledges the message.
            ///
            /// # Errors
            ///
            /// [`ErrorKind::InvalidInput`]
            /// for DTLS 1.2, before the end of the handshake, or while an
            /// earlier update is not acknowledged.
            pub fn key_update(&mut self, request_peer: bool) -> Result<()> {
                match self.conn_mut() {
                    Some(c) => c.key_update(request_peer).facade(),
                    None => Err(Error::invalid("DTLS: connection not established")),
                }
            }

            /// Is the handshake still in progress?
            #[must_use]
            pub fn is_handshaking(&self) -> bool {
                self.conn()
                    .is_none_or(|c| c.state() == DtlsState::Handshake)
            }

            /// Is the connection established (handshake finished, not
            /// closed)?
            #[must_use]
            pub fn is_established(&self) -> bool {
                self.conn().is_some_and(DtlsConnection::is_established)
            }

            /// Is the connection closed (locally, by the peer or on error)?
            #[must_use]
            pub fn is_closed(&self) -> bool {
                self.conn().is_some_and(DtlsConnection::is_closed)
            }

            /// Has the peer closed the connection (`close_notify`)?
            #[must_use]
            pub fn peer_has_closed(&self) -> bool {
                self.conn().is_some_and(DtlsConnection::peer_has_closed)
            }

            /// Negotiated version ([`ProtocolVersion::Dtls13`] or
            /// [`ProtocolVersion::Dtls12`]), once the suite is chosen.
            #[must_use]
            pub fn protocol_version(&self) -> Option<ProtocolVersion> {
                let c = self.conn()?;
                c.cipher_suite()?;
                Some(match c.version() {
                    DtlsVersion::Dtls12 => ProtocolVersion::Dtls12,
                    DtlsVersion::Dtls13 => ProtocolVersion::Dtls13,
                })
            }

            /// Negotiated cipher suite.
            #[must_use]
            pub fn cipher_suite(&self) -> Option<CipherSuite> {
                self.conn()?.cipher_suite().map(CipherSuite::from_core)
            }

            /// Negotiated key exchange group.
            #[must_use]
            pub fn key_exchange_group(&self) -> Option<KeyExchangeGroup> {
                self.conn()?
                    .key_exchange_group()
                    .map(KeyExchangeGroup::from_core)
            }

            /// Negotiated ALPN protocol.
            #[must_use]
            pub fn alpn_protocol(&self) -> Option<&[u8]> {
                self.conn()?.alpn_protocol()
            }

            /// Negotiated `max_fragment_length` (RFC 6066 §4): the record
            /// plaintext limit in both directions, if the client requested
            /// one ([`ClientConfigBuilder::max_fragment_length`](crate::ClientConfigBuilder::max_fragment_length))
            /// and the server accepted it. Handshake fragments then fit in
            /// it, and [`Self::send`] refuses larger data
            /// ([`Self::max_send_size`]).
            #[must_use]
            pub fn max_fragment_length(&self) -> Option<MaxFragmentLength> {
                self.conn()?
                    .max_fragment_length()
                    .map(MaxFragmentLength::from_core)
            }

            /// Largest `data` [`Self::send`] accepts: one record within
            /// the maximum datagram size and, once negotiated, within the
            /// peer's record limit (`max_fragment_length`, or
            /// `record_size_limit` from another implementation); 0 before
            /// the connection exists.
            #[must_use]
            pub fn max_send_size(&self) -> usize {
                self.conn().map_or(0, DtlsConnection::max_send_size)
            }

            /// The peer's certificate chain, end entity first (empty before
            /// verification, or when the peer sent none).
            #[must_use]
            pub fn peer_certificates(&self) -> Vec<Certificate> {
                self.conn().map_or_else(Vec::new, |c| {
                    c.peer_certificates()
                        .iter()
                        .map(|d| Certificate::from_trusted_der(d))
                        .collect()
                })
            }

            /// The peer's raw public key (RFC 7250), when it authenticated
            /// with one.
            #[must_use]
            pub fn peer_raw_public_key(&self) -> Option<RawPublicKey> {
                self.conn()?
                    .peer_raw_public_key()
                    .and_then(|d| RawPublicKey::from_der(d).ok())
            }

            /// Was the session resumed from a ticket?
            #[must_use]
            pub fn is_resumed(&self) -> bool {
                self.conn().is_some_and(DtlsConnection::is_resumed)
            }

            /// Derives keying material bound to this connection (RFC 8446
            /// §7.5; DTLS 1.2: RFC 5705 with the Extended Master Secret)
            /// into `out`.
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
                match self.conn() {
                    Some(c) => c.export_keying_material(label, context, out).facade(),
                    None => Err(Error::invalid("DTLS: connection not established")),
                }
            }

            /// Snapshot of the negotiated parameters (no secret); DTLS has
            /// no 0-RTT and no ECH.
            #[must_use]
            pub fn info(&self) -> ConnectionInfo {
                ConnectionInfo {
                    complete: self.is_established(),
                    protocol_version: self.protocol_version(),
                    cipher_suite: self.cipher_suite(),
                    key_exchange_group: self.key_exchange_group(),
                    alpn_protocol: self.alpn_protocol().map(<[u8]>::to_vec),
                    resumed: self.is_resumed(),
                    early_data_status: EarlyDataStatus::NotOffered,
                    ech_status: EchStatus::NotOffered,
                    peer_identity: peer_identity(
                        self.peer_raw_public_key(),
                        self.peer_certificates(),
                    ),
                    peer_signature_post_quantum: post_quantum_signature(
                        self.conn().and_then(DtlsConnection::peer_signature_scheme),
                    ),
                    security_profile: self.audit.profile,
                }
            }

            /// After a received datagram: audit hook once established, then
            /// the connection's fatal error, if any.
            fn after_datagram(&mut self) -> Result<()> {
                if self.audit.due(self.is_established()) {
                    let info = self.info();
                    self.audit.report(&info);
                }
                let strict = self.audit.strict();
                self.conn().map_or(Ok(()), |c| failure(c, strict))
            }
        }
    };
}

/// Client side of a DTLS connection, without I/O.
///
/// ```no_run
/// use std::net::UdpSocket;
/// use std::time::{Duration, Instant};
///
/// fn main() -> opentls::Result<()> {
///     let config = opentls::ClientConfig::builder()
///         .trust_anchors(opentls::TrustAnchors::from_pem_file("ca.pem")?)
///         .alpn_protocols(["coap"])
///         .build()?;
///     let socket = UdpSocket::bind("0.0.0.0:0")?;
///     socket.connect("192.0.2.1:5684")?;
///     let mut dtls = opentls::DtlsClientConnection::new(&config, "device.example", Instant::now())?;
///     let mut buf = [0u8; 2048];
///     while !dtls.is_established() {
///         for d in dtls.take_datagrams(Instant::now()) {
///             socket.send(&d)?;
///         }
///         let wait = dtls
///             .next_timeout()
///             .map_or(Duration::from_secs(1), |t| t.saturating_duration_since(Instant::now()));
///         socket.set_read_timeout(Some(wait.max(Duration::from_millis(1))))?;
///         match socket.recv(&mut buf) {
///             Ok(n) => dtls.read_datagram(Instant::now(), &buf[..n])?,
///             Err(_) => dtls.handle_timeout(Instant::now())?,
///         }
///     }
///     dtls.send(b"hello")?;
///     for d in dtls.take_datagrams(Instant::now()) {
///         socket.send(&d)?;
///     }
///     Ok(())
/// }
/// ```
pub struct DtlsClientConnection {
    /// Connection of the core.
    inner: DtlsConnection,
    /// Profile and audit hook of the configuration.
    audit: Audit,
}

impl core::fmt::Debug for DtlsClientConnection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DtlsClientConnection")
            .field("handshaking", &self.is_handshaking())
            .finish_non_exhaustive()
    }
}

dtls_api!(DtlsClientConnection);

impl DtlsClientConnection {
    /// Opens a DTLS 1.3 connection to `server_name` and queues the
    /// `ClientHello` (take it with [`Self::take_datagrams`]).
    ///
    /// `server_name` is a DNS name (sent as SNI and checked against the
    /// certificate) or an IP address (checked, never sent).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] for an
    /// invalid server name or a configuration with ECH; random generator
    /// failure.
    pub fn new(config: &ClientConfig, server_name: &str, now: Instant) -> Result<Self> {
        Self::open(config, server_name, CoreVersion::Tls13, None, now)
    }

    /// Like [`Self::new`], offering to resume `session` (from
    /// [`Self::take_sessions`] of an earlier DTLS connection to the same
    /// server).
    ///
    /// # Errors
    ///
    /// As [`Self::new`].
    pub fn resume(
        config: &ClientConfig,
        server_name: &str,
        session: Session,
        now: Instant,
    ) -> Result<Self> {
        Self::open(config, server_name, CoreVersion::Tls13, Some(session), now)
    }

    /// Opens a hardened DTLS 1.2 connection (RFC 6347 with the TLS 1.2
    /// restrictions of OpenTLS: ECDHE, AEAD suites, Extended Master
    /// Secret, no renegotiation), for servers without DTLS 1.3. Only DTLS
    /// 1.2 is offered.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Config`] unless the
    /// configuration enables
    /// [`ProtocolVersions::Tls13AndHardenedTls12`](crate::ProtocolVersions::Tls13AndHardenedTls12);
    /// otherwise as [`Self::new`].
    pub fn new_hardened_dtls12(
        config: &ClientConfig,
        server_name: &str,
        now: Instant,
    ) -> Result<Self> {
        Self::open(config, server_name, CoreVersion::Tls12, None, now)
    }

    /// Common constructor.
    fn open(
        config: &ClientConfig,
        server_name: &str,
        version: CoreVersion,
        session: Option<Session>,
        now: Instant,
    ) -> Result<Self> {
        let core = client_core_for(config, version)?;
        let dtls = config.dtls.core(match version {
            CoreVersion::Tls12 => DtlsVersion::Dtls12,
            CoreVersion::Tls13 => DtlsVersion::Dtls13,
        })?;
        let inner = DtlsConnection::client(core, server_name, dtls, session.map(|s| s.inner), now)
            .facade()?;
        Ok(Self {
            inner,
            audit: Audit::new(config.profile, &config.audit),
        })
    }

    /// Passes a datagram received from the server.
    ///
    /// # Errors
    ///
    /// Fatal error of the connection (refused certificate, protocol
    /// violation, alert received…): the matching alert is queued (send it
    /// with [`Self::take_datagrams`]) and the connection stays unusable.
    /// Datagrams that are merely invalid (forged, replayed, out of window)
    /// are dropped without error, as RFC 9147 requires.
    pub fn read_datagram(&mut self, now: Instant, datagram: &[u8]) -> Result<()> {
        self.inner.recv(now, datagram);
        self.after_datagram()
    }

    /// Removes the sessions (tickets) received so far, oldest first, for
    /// [`Self::resume`]. They arrive after the handshake.
    pub fn take_sessions(&mut self) -> Vec<Session> {
        self.inner
            .take_sessions()
            .into_iter()
            .map(|inner| Session { inner })
            .collect()
    }

    /// The core connection.
    pub(crate) const fn conn(&self) -> Option<&DtlsConnection> {
        Some(&self.inner)
    }

    /// Datagrams produced outside the core connection (none on the client
    /// side).
    const fn take_pending(&mut self) -> Vec<Vec<u8>> {
        Vec::new()
    }

    /// The core connection, mutable.
    pub(crate) const fn conn_mut(&mut self) -> Option<&mut DtlsConnection> {
        Some(&mut self.inner)
    }
}

/// Server side of a DTLS connection, without I/O: one object per client
/// (the application routes datagrams by source address).
///
/// The core connection starts with a `ClientHello`, which selects the
/// version (DTLS 1.2 only when the configuration enables it). A cookie is
/// always demanded first: until [`Self::hello_accepted`], the object holds
/// no handshake state for the client, so an application can drop objects
/// of clients that never answer the cookie.
///
/// Until a `ClientHello` with a valid cookie is accepted, the object stays
/// open to a new start (`docs/specs/opentls-api.md` §6.3 item 24):
/// datagrams that are not a `ClientHello` (or a fragment of one) are
/// ignored; a DTLS 1.2 `ClientHello` without a valid cookie only gets a
/// `HelloVerifyRequest` (stateless, the cookie key being the object's), so
/// it never pins the version; a new DTLS 1.3 `ClientHello` (message number
/// 0, another `random` than the pending one: not a retransmission), a
/// `ClientHello` of the other version, or any `ClientHello` after the
/// pending connection failed, starts a fresh connection. A forged first datagram therefore does not
/// lock the real client out. Residual limit: an attacker able to send
/// datagrams from the client's address between the server's
/// `HelloRetryRequest` and the client's second `ClientHello` can still
/// make that DTLS 1.3 handshake fail (the client then starts again).
pub struct DtlsServerConnection {
    /// Configuration, until a `ClientHello` is accepted.
    config: Option<ServerConfig>,
    /// Cookie context (encoded peer address), if bound.
    cookie_context: Option<Vec<u8>>,
    /// DTLS 1.2 cookie key of this object (stateless `HelloVerifyRequest`).
    cookie_key: Option<Arc<tls_proto::dtls::DtlsCookieKey>>,
    /// Datagrams of discarded stateless connections, not taken yet.
    pending: Vec<Vec<u8>>,
    /// A `ClientHello` with a valid cookie has been accepted.
    started: bool,
    /// `random` of the first `ClientHello` of the pending connection.
    hello_random: Option<[u8; 32]>,
    /// Connection of the core, from the first `ClientHello`.
    inner: Option<DtlsConnection>,
    /// Connection ID this object receives, chosen at the first start.
    connection_id: Option<Vec<u8>>,
    /// Profile and audit hook of the configuration.
    audit: Audit,
}

impl core::fmt::Debug for DtlsServerConnection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DtlsServerConnection")
            .field("handshaking", &self.is_handshaking())
            .finish_non_exhaustive()
    }
}

dtls_api!(DtlsServerConnection);

impl DtlsServerConnection {
    /// Prepares a server connection for one client. The application must
    /// route every datagram from that client's address, and only those, to
    /// this object (the cookie it issues is checked by this object alone);
    /// prefer [`Self::for_peer`], which also binds the cookie to the
    /// address.
    #[must_use]
    pub fn new(config: &ServerConfig) -> Self {
        Self {
            config: Some(config.clone()),
            cookie_context: None,
            cookie_key: None,
            pending: Vec::new(),
            started: false,
            hello_random: None,
            inner: None,
            connection_id: None,
            audit: Audit::new(config.profile, &config.audit),
        }
    }

    /// Prepares a server connection for the client at `peer` (the source
    /// address of its datagrams): as [`Self::new`], with the DTLS 1.2
    /// cookie bound to `peer` (RFC 6347 §4.2.1), so a `ClientHello`
    /// replaying a cookie obtained from another address is answered with a
    /// new `HelloVerifyRequest` instead of being accepted. The DTLS 1.3
    /// cookie is random and kept by this object, hence bound to it.
    ///
    /// ```no_run
    /// use std::collections::HashMap;
    /// use std::net::{SocketAddr, UdpSocket};
    /// use std::time::Instant;
    ///
    /// fn serve(config: &opentls::ServerConfig, socket: &UdpSocket) -> opentls::Result<()> {
    ///     let mut clients: HashMap<SocketAddr, opentls::DtlsServerConnection> = HashMap::new();
    ///     let mut buf = [0u8; 2048];
    ///     loop {
    ///         let (n, peer) = socket.recv_from(&mut buf)?;
    ///         let conn = clients
    ///             .entry(peer)
    ///             .or_insert_with(|| opentls::DtlsServerConnection::for_peer(config, peer));
    ///         conn.read_datagram(Instant::now(), &buf[..n])?;
    ///         for d in conn.take_datagrams(Instant::now()) {
    ///             socket.send_to(&d, peer)?;
    ///         }
    ///     }
    /// }
    /// ```
    #[must_use]
    pub fn for_peer(config: &ServerConfig, peer: SocketAddr) -> Self {
        Self {
            cookie_context: Some(cookie_context(peer)),
            ..Self::new(config)
        }
    }

    /// Passes a datagram received from the client.
    ///
    /// # Errors
    ///
    /// Fatal error of the connection (protocol violation, refused client
    /// certificate, alert received…): the matching alert is queued (send it
    /// with [`Self::take_datagrams`]) and the connection stays unusable.
    /// Invalid datagrams are dropped without error. Before a `ClientHello`
    /// is accepted, a failure does not close the object: a later valid
    /// `ClientHello` starts afresh.
    pub fn read_datagram(&mut self, now: Instant, datagram: &[u8]) -> Result<()> {
        if let (false, Some(config)) = (self.started, self.config.clone()) {
            return self.read_before_start(&config, now, datagram);
        }
        match self.inner.as_mut() {
            Some(c) => {
                c.recv(now, datagram);
                self.after_datagram()
            }
            None => Err(Error::invalid("DTLS: connection could not start")),
        }
    }

    /// A datagram before any `ClientHello` is accepted (see the type's
    /// documentation).
    fn read_before_start(
        &mut self,
        config: &ServerConfig,
        now: Instant,
        datagram: &[u8],
    ) -> Result<()> {
        if !tls_proto::dtls::is_client_hello(datagram) {
            return Ok(());
        }
        let allows12 = config
            .inner
            .protocol_versions()
            .contains(&CoreVersion::Tls12);
        let pending = self
            .inner
            .as_ref()
            .filter(|c| !c.is_closed())
            .map(DtlsConnection::version);
        let version = match tls_proto::dtls::client_hello_version(datagram) {
            Some(DtlsVersion::Dtls12) if allows12 => DtlsVersion::Dtls12,
            Some(_) => DtlsVersion::Dtls13,
            // A later fragment: the pending connection's version.
            None => pending.unwrap_or(DtlsVersion::Dtls13),
        };
        // A first ClientHello fragment with a new random is a new start, not
        // a retransmission nor the answer to the cookie.
        let start = tls_proto::dtls::client_hello_start(datagram);
        let fresh_hello = matches!(start, Some((0, r)) if Some(r) != self.hello_random);
        let reuse =
            pending == Some(DtlsVersion::Dtls13) && version == DtlsVersion::Dtls13 && !fresh_hello;
        if !reuse {
            self.inner = Some(self.start(config, version, now)?);
            self.hello_random = start.map(|(_, r)| r);
        }
        let conn = self.feed(now, datagram);
        let Some(c) = conn.as_ref() else {
            return Ok(());
        };
        let accepted = c.hello_accepted() && !c.is_closed();
        let strict = self.audit.strict();
        if accepted {
            self.started = true;
            self.config = None;
            self.inner = conn;
            return self.after_datagram();
        }
        let result = failure(c, strict);
        if version == DtlsVersion::Dtls12 {
            // Stateless HelloVerifyRequest: keep the answer, not the
            // connection.
            if let Some(mut c) = conn {
                let mut buf = Vec::new();
                while c.poll_transmit(now, &mut buf).is_some() {
                    self.pending.push(core::mem::take(&mut buf));
                }
            }
            self.inner = None;
        } else {
            self.inner = conn;
        }
        result
    }

    /// Passes `datagram` to the current core connection, which is taken
    /// out of `self` (put it back or drop it).
    fn feed(&mut self, now: Instant, datagram: &[u8]) -> Option<DtlsConnection> {
        let mut c = self.inner.take()?;
        c.recv(now, datagram);
        Some(c)
    }

    /// A new core connection of `version` for this client.
    fn start(
        &mut self,
        config: &ServerConfig,
        version: DtlsVersion,
        now: Instant,
    ) -> Result<DtlsConnection> {
        let core = server_core_for(
            config,
            match version {
                DtlsVersion::Dtls12 => CoreVersion::Tls12,
                DtlsVersion::Dtls13 => CoreVersion::Tls13,
            },
        )?;
        let mut dtls = config.dtls.core(version)?;
        // The same connection ID for every start of this object, so that
        // the application can route by it.
        match (&self.connection_id, &dtls.connection_id) {
            (Some(own), Some(_)) => dtls.connection_id = Some(own.clone()),
            (None, Some(new)) => self.connection_id = Some(new.clone()),
            _ => {}
        }
        if version == DtlsVersion::Dtls12 {
            let key = match &self.cookie_key {
                Some(k) => Arc::clone(k),
                None => {
                    let k = Arc::new(tls_proto::dtls::DtlsCookieKey::generate().facade()?);
                    self.cookie_key = Some(Arc::clone(&k));
                    k
                }
            };
            dtls.cookie_key = Some(key);
        }
        let mut conn = DtlsConnection::server(core, dtls, now).facade()?;
        if let Some(context) = &self.cookie_context {
            conn.set_cookie_context(context).facade()?;
        }
        Ok(conn)
    }

    /// Has a `ClientHello` with a valid cookie been accepted (handshake
    /// started with this client)?
    #[must_use]
    pub const fn hello_accepted(&self) -> bool {
        self.started
    }

    /// Server name requested by the client (SNI).
    #[must_use]
    pub fn server_name(&self) -> Option<&str> {
        self.inner.as_ref()?.server_name()
    }

    /// The core connection.
    pub(crate) const fn conn(&self) -> Option<&DtlsConnection> {
        self.inner.as_ref()
    }

    /// Datagrams of discarded stateless connections (`HelloVerifyRequest`).
    fn take_pending(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.pending)
    }

    /// The core connection, mutable.
    pub(crate) const fn conn_mut(&mut self) -> Option<&mut DtlsConnection> {
        self.inner.as_mut()
    }
}
