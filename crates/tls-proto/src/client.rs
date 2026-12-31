//! TLS 1.3 client (RFC 8446 §2, §4).
//!
//! ```text
//! ClientHello ──▶ [HelloRetryRequest ──▶ ClientHello]
//!             ◀── ServerHello  (handshake keys)
//!             ◀── {EncryptedExtensions} [{CertificateRequest}]
//!             ◀── {Certificate} {CertificateVerify} {Finished}
//!   [{Certificate} {CertificateVerify}] {Finished} ──▶ (application keys)
//! ```
//!
//! Hardened TLS 1.2 (if the configuration enables it, decisions.md §1.18):
//! state machine of the internal module `tls12::client`, chosen on receipt
//! of a TLS 1.2 `ServerHello`; a client that also offers TLS 1.3 refuses
//! the downgrade sentinels (RFC 8446 §4.1.3).
//!
//! Checks (fail-closed): offered version only (SSL and TLS 1.0 /
//! 1.1 refused), suite, group and signature scheme among those offered, echo of
//! the session identifier, unsolicited extensions refused
//! (`unsupported_extension`), a single `HelloRetryRequest`, certificate
//! verified by the configuration's
//! [`ServerCertVerifier`](crate::verify::ServerCertVerifier),
//! `Finished` compared in constant time; must-staple (RFC 7633): a
//! certificate requiring `status_request` without a stapled response is
//! refused when stapling was requested
//! (`verify::check_must_staple`).
//!
//! Every `ClientHello` carries GREASE values (RFC 8701, module `grease`),
//! the same in a second `ClientHello`.
//!
//! Resumption (module [`ticket`](crate::ticket)): each `NewSessionTicket`
//! yields a [`StoredSession`] ([`ClientConnection::take_sessions`]);
//! [`ClientConnection::with_session`] offers it (`pre_shared_key`,
//! `psk_dhe_ke`, binder computed over the truncated `ClientHello`) if it has
//! not expired, targets the same server and an offered suite. The server
//! may accept it (same hash function required, identity 0) or perform
//! a full handshake.
//!
//! 0-RTT (RFC 8446 §4.2.10, decisions.md §1.20), only if the
//! configuration enables it (`ClientConfig::with_early_data`) and the
//! ticket allows it: `early_data` extension in the first
//! `ClientHello`, data protected under `c e traffic`
//! ([`ClientConnection::write_early_data`]) within the ticket's limit.
//! When accepted (`early_data` in the `EncryptedExtensions`, same suite and
//! same ALPN required), it is closed by `EndOfEarlyData` after the
//! server `Finished`; when refused (or after a `HelloRetryRequest`), it
//! is lost and [`EarlyDataStatus::Rejected`] signals it.
//!
//! Suspendable steps (module [`step`](crate::step)): verification of the
//! server certificate and signature of the client's `CertificateVerify`.
//!
//! Validation: `tests/handshake.rs`; interoperability with OpenSSL
//! (`tests/openssl_interop.rs`).

use crate::Error;
use crate::alert::AlertDescription;
use crate::codec::{LenPrefix, Reader};
use crate::config::ClientConfig;
use crate::conn::{Core, EarlyDataStatus, Exporter, Negotiated, connection_api};
use crate::handshake::ext::{self, Extensions, typ};
use crate::handshake::msgs::{
    self, Certificate, CertificateEntry, CertificateRequest, CertificateVerify, ClientHello,
    EncryptedExtensions, NewSessionTicket, ServerHello,
};
use crate::handshake::{HandshakeType, split_message};
use crate::key_schedule::{
    KeySchedule, Secret, TrafficKeys, check_finished, finished_verify_data, resumption_psk,
};
use crate::keylog;
use crate::kx::{KeyShare, NamedGroup};
use crate::sigs::{SignatureScheme, tls13_signed_content};
use crate::step::{Completion, NOT_PENDING, PendingOperation, Step, fatal};
use crate::suites::{CipherSuite, ProtocolVersion};
use crate::ticket::StoredSession;
use crate::tls12::client::State12;
use crate::transcript::Transcript;
use crypto_core::secret::SecretBytes;
use std::collections::VecDeque;
use std::sync::Arc;

/// Maximum number of received sessions kept (the oldest are
/// forgotten).
pub(crate) const MAX_SESSIONS: usize = 8;

pub(crate) mod pha;
#[cfg(test)]
#[path = "client/rfc9846_tests.rs"]
mod rfc9846_tests;

/// Messages mode of the connection.
enum Mode {
    /// QUIC, with the local transport parameters.
    Quic(Vec<u8>),
    /// DTLS 1.3, with the connection ID to offer (RFC 9146).
    Dtls(Option<Vec<u8>>),
    /// Hardened DTLS 1.2, with the connection ID to offer (RFC 9146).
    Dtls12(Option<Vec<u8>>),
}

/// Form of a `ClientHello`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hello {
    /// Without ECH (possibly GREASE).
    Plain,
    /// `ClientHelloInner` (real name, inner marker).
    Inner,
    /// `ClientHelloOuter` with a zeroed ECH payload of this size.
    Outer(usize),
}

/// Client-side ECH waiting for the `ServerHello`.
pub(crate) struct ClientEchState {
    /// Configuration and HPKE context.
    ech: crate::ech::ClientEch,
    /// Transcript of the `ClientHelloOuter` (refusal).
    outer_transcript: Transcript,
    /// `ClientHelloOuter` random.
    outer_random: [u8; 32],
    /// Acceptance confirmed by the `HelloRetryRequest`.
    hrr_accepted: bool,
    /// Refusal detected at the `HelloRetryRequest`: we carry on with the outer one.
    rejected: bool,
}

/// Waiting for the `ServerHello`.
pub(crate) struct WaitServerHello {
    /// Key shares sent.
    shares: Vec<KeyShare>,
    /// Client random.
    pub(crate) random: [u8; 32],
    /// Session identifier (TLS 1.3 compatibility, detection of a TLS 1.2
    /// resumption).
    pub(crate) session_id: Vec<u8>,
    /// Transcript (waiting for the hash function).
    pub(crate) transcript: Transcript,
    /// Suite imposed by an already received `HelloRetryRequest`.
    pub(crate) retry_suite: Option<CipherSuite>,
    /// Session offered for resumption.
    pub(crate) offer: Option<Box<StoredSession>>,
    /// Offered external PSKs, after the ticket if any: the PSK used as is,
    /// then the imported ones (RFC 9258), in offer order.
    pub(crate) ext_psk: Vec<Arc<crate::psk::ExternalPsk>>,
    /// Early data offered: suite and ALPN of the session.
    early: Option<(CipherSuite, Option<Vec<u8>>)>,
    /// ECH in progress.
    ech: Option<Box<ClientEchState>>,
    /// DTLS 1.2: *cookie* from the `HelloVerifyRequest`.
    dtls_cookie: Option<Vec<u8>>,
    /// GREASE values (RFC 8701), the same in every `ClientHello` of the
    /// connection.
    grease: crate::grease::Grease,
}

/// Server's TLS 1.3 `CertificateRequest`.
pub(crate) struct CertRequest {
    /// `certificate_request_context`.
    context: Vec<u8>,
    /// Accepted signature schemes.
    schemes: Vec<SignatureScheme>,
    /// Named authorities (DER `Name`, `certificate_authorities`).
    authorities: Vec<Vec<u8>>,
    /// Schemes accepted for a client delegated credential
    /// (`delegated_credential`, RFC 9345 §4.1.2); `None`: not accepted.
    dc_schemes: Option<Vec<SignatureScheme>>,
    /// Experimental: requested trust anchor IDs (`trust_anchors`,
    /// draft-ietf-tls-trust-anchor-ids-08 §5), read only when the client
    /// has trust anchor candidates.
    trust_anchors: Option<Vec<Vec<u8>>>,
}

impl CertRequest {
    /// Parameters of a received `CertificateRequest` (`signature_algorithms`
    /// mandatory, `certificate_authorities` optional, other extensions
    /// ignored, RFC 8446 §4.3.2).
    fn from_message(cr: &CertificateRequest<'_>, read_trust_anchors: bool) -> Result<Self, Error> {
        let sa = cr
            .extensions
            .get(typ::SIGNATURE_ALGORITHMS)
            .ok_or(Error::protocol(
                AlertDescription::MissingExtension,
                "CertificateRequest without signature_algorithms",
            ))?;
        let schemes = ext::u16_list(sa, LenPrefix::U16)?
            .into_iter()
            .filter_map(SignatureScheme::from_u16)
            .collect();
        let authorities = cr
            .extensions
            .get(typ::CERTIFICATE_AUTHORITIES)
            .map(ext::certificate_authorities)
            .transpose()?
            .unwrap_or_default()
            .into_iter()
            .map(<[u8]>::to_vec)
            .collect();
        let dc_schemes = cr
            .extensions
            .get(typ::DELEGATED_CREDENTIAL)
            .map(crate::delegated_credential::parse_scheme_list)
            .transpose()?;
        let trust_anchors = match cr.extensions.get(crate::trust_anchors::TRUST_ANCHORS_EXT) {
            Some(d) if read_trust_anchors => Some(
                crate::trust_anchors::parse_requested(d)?
                    .into_iter()
                    .map(<[u8]>::to_vec)
                    .collect(),
            ),
            _ => None,
        };
        Ok(Self {
            context: cr.context.to_vec(),
            schemes,
            authorities,
            dc_schemes,
            trust_anchors,
        })
    }
}

/// Handshake after the `ServerHello`.
pub(crate) struct Handshaking {
    /// Negotiated suite.
    suite: CipherSuite,
    /// Key schedule (Handshake stage).
    ks: KeySchedule,
    /// Transcript.
    transcript: Transcript,
    /// Client handshake traffic secret.
    client_hs: Secret,
    /// Server handshake traffic secret.
    server_hs: Secret,
    /// Certificate request: context and accepted schemes.
    cert_request: Option<CertRequest>,
    /// Resumed session (neither certificate nor `CertificateRequest`).
    resumed: bool,
    /// Stapled OCSP response (deferred verification).
    ocsp: Option<Vec<u8>>,
    /// Early data offered (suite and ALPN of the session).
    early: Option<(CipherSuite, Option<Vec<u8>>)>,
    /// TLS: handshake write keys installed at the second flight
    /// (the early keys stay until then).
    defer_write: bool,
    /// Validated server delegated credential (RFC 9345): its key must sign
    /// the server's `CertificateVerify`.
    dc: Option<crate::delegated_credential::Validated>,
}

/// Client's second flight interrupted before its `CertificateVerify`.
pub(crate) struct Finishing {
    /// Suite.
    suite: CipherSuite,
    /// Key schedule (Master stage).
    ks: KeySchedule,
    /// Transcript (up to the client's `Certificate`).
    transcript: Transcript,
    /// Client handshake traffic secret.
    client_hs: Secret,
    /// Client application traffic secret.
    client_ap: Secret,
    /// Scheme and content to sign.
    to_sign: Option<(SignatureScheme, Vec<u8>)>,
}

/// Client machine state.
pub(crate) enum State {
    /// Waiting for the `ServerHello` (or a `HelloRetryRequest`).
    ServerHello(Box<WaitServerHello>),
    /// Waiting for the `EncryptedExtensions`.
    EncryptedExtensions(Box<Handshaking>),
    /// Waiting for the `Certificate` (or a `CertificateRequest`).
    CertificateOrRequest(Box<Handshaking>),
    /// Waiting for the `Certificate` after a `CertificateRequest`.
    Certificate(Box<Handshaking>),
    /// Deferred verification of the server certificate.
    VerifyingCert(Box<Handshaking>),
    /// Waiting for the `CertificateVerify`.
    CertificateVerify(Box<Handshaking>),
    /// Deferred signature of the client's `CertificateVerify`.
    Signing(Box<Finishing>),
    /// Waiting for the server's `Finished`.
    Finished(Box<Handshaking>),
    /// TLS 1.2 handshake in progress.
    Tls12(State12),
    /// Handshake finished.
    Connected,
    /// Transient state (while a message is processed) or failure.
    Poisoned,
}

/// Client-side TLS connection.
pub struct ClientConnection {
    /// Common core.
    pub(crate) core: Core,
    /// Shared configuration.
    pub(crate) config: Arc<ClientConfig>,
    /// Handshake state.
    state: State,
    /// Server name (certificate verification, SNI if it is DNS).
    pub(crate) server_name: String,
    /// SNI sent?
    pub(crate) sent_sni: bool,
    /// Negotiated values.
    pub(crate) info: Box<Negotiated>,
    /// Received sessions (tickets) not yet collected.
    pub(crate) sessions: VecDeque<StoredSession>,
    /// ECH outcome.
    ech_status: crate::ech::EchStatus,
    /// `retry_configs` received after an ECH refusal.
    ech_retry_configs: Option<Vec<u8>>,
    /// Post-handshake authentication (RFC 8446 §4.6.2).
    pha: pha::ClientPha,
}

impl core::fmt::Debug for ClientConnection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientConnection")
            .field("server_name", &self.server_name)
            .field("connected", &self.is_connected())
            .finish_non_exhaustive()
    }
}

/// Random bytes.
fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut b = [0u8; N];
    crypto_core::rand::bytes(&mut b)?;
    Ok(b)
}

/// Refused version error.
pub(crate) const fn version_refused(what: &'static str) -> Error {
    Error::Prohibited {
        alert: AlertDescription::ProtocolVersion,
        what,
        reason: "version not offered by this client (CLAUDE.md §0.2, decisions.md §1.18)",
    }
}

impl ClientConnection {
    /// Opens a connection to `server_name` (DNS name, sent as SNI, or
    /// IP address, verified in the certificate but never sent) and queues
    /// the `ClientHello` for emission.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an invalid name; random
    /// generator error.
    pub fn new(config: Arc<ClientConfig>, server_name: &str) -> Result<Self, Error> {
        Self::with_session(config, server_name, None)
    }

    /// Can `server_name` be used with [`Self::with_session`] (IP address or
    /// valid DNS name)?
    #[must_use]
    pub fn is_valid_server_name(server_name: &str) -> bool {
        pki_x509::hostname::parse_ip(server_name.as_bytes()).is_some()
            || ext::is_valid_host_name(server_name.as_bytes())
    }

    /// Like [`Self::new`], offering resumption of `session` if it
    /// is still valid, targets `server_name` and a configured suite
    /// (otherwise a full handshake). A session must be used
    /// only once.
    ///
    /// # Errors
    ///
    /// Like [`Self::new`].
    pub fn with_session(
        config: Arc<ClientConfig>,
        server_name: &str,
        session: Option<StoredSession>,
    ) -> Result<Self, Error> {
        let is_ip = pki_x509::hostname::parse_ip(server_name.as_bytes()).is_some();
        if !is_ip && !ext::is_valid_host_name(server_name.as_bytes()) {
            return Err(Error::InvalidConfig("invalid server name"));
        }
        Self::start(config, server_name, !is_ip, session)
    }

    /// Connection without a server name: no SNI is sent and the
    /// verifier receives an empty name (it must then check the server's
    /// identity by itself: this is the case of `libssl`, where the expected
    /// name comes from `SSL_set1_host`). `session` as with
    /// [`Self::with_session`] (sessions obtained without a name).
    ///
    /// # Errors
    ///
    /// Random generator error.
    pub fn without_server_name(
        config: Arc<ClientConfig>,
        session: Option<StoredSession>,
    ) -> Result<Self, Error> {
        Self::start(config, "", false, session)
    }

    /// QUIC connection (RFC 9001) to `server_name` (like [`Self::new`]),
    /// with the local transport parameters `transport_parameters`
    /// (encoded by the QUIC layer) and possible resumption of `session`.
    /// No record is produced: messages are exchanged per
    /// level (`quic_write_handshake`, `quic_read_handshake`) and the secrets
    /// are handed over by `quic_next_key`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`]: invalid name, configuration with TLS 1.2
    /// or without ALPN (mandatory, RFC 9001 §8.1), parameters too long.
    pub fn new_quic(
        config: Arc<ClientConfig>,
        server_name: &str,
        transport_parameters: Vec<u8>,
        session: Option<StoredSession>,
    ) -> Result<Self, Error> {
        if config.versions != [ProtocolVersion::Tls13] {
            return Err(Error::InvalidConfig(
                "QUIC requires TLS 1.3 only (RFC 9001 §4.2)",
            ));
        }
        if config.alpn.is_empty() {
            return Err(Error::InvalidConfig("QUIC requires ALPN (RFC 9001 §8.1)"));
        }
        if transport_parameters.len() > crate::quic::tls::MAX_TRANSPORT_PARAMETERS_LEN {
            return Err(Error::InvalidConfig("transport parameters too long"));
        }
        let is_ip = pki_x509::hostname::parse_ip(server_name.as_bytes()).is_some();
        if !is_ip && !ext::is_valid_host_name(server_name.as_bytes()) {
            return Err(Error::InvalidConfig("invalid server name"));
        }
        Self::start_mode(
            config,
            server_name,
            !is_ip,
            session,
            Some(Mode::Quic(transport_parameters)),
        )
    }

    /// DTLS 1.3 connection (RFC 9147) to `server_name`: handshake
    /// messages exchanged per level with the DTLS layer
    /// ([`crate::dtls`]), as in QUIC. No 0-RTT and no ECH. Empty name: no
    /// SNI, and the verifier receives an empty name (as with
    /// [`Self::without_server_name`]).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`]: invalid name, configuration with TLS 1.2.
    pub fn new_dtls(
        config: Arc<ClientConfig>,
        server_name: &str,
        session: Option<StoredSession>,
    ) -> Result<Self, Error> {
        Self::new_dtls_cid(config, server_name, session, None)
    }

    /// [`Self::new_dtls`] offering the connection ID `cid` (RFC 9146
    /// `connection_id` extension, RFC 9147 §9; decisions.md §1.35).
    pub(crate) fn new_dtls_cid(
        config: Arc<ClientConfig>,
        server_name: &str,
        session: Option<StoredSession>,
        cid: Option<Vec<u8>>,
    ) -> Result<Self, Error> {
        if config.versions != [ProtocolVersion::Tls13] {
            return Err(Error::InvalidConfig("DTLS 1.3 requires TLS 1.3 only"));
        }
        if config.ech.is_some() {
            return Err(Error::InvalidConfig("ECH is not supported in DTLS"));
        }
        let sni = dtls_sni(server_name)?;
        Self::start_mode(config, server_name, sni, session, Some(Mode::Dtls(cid)))
    }

    /// Hardened DTLS 1.2 connection (RFC 6347, decisions.md §1.18 and §1.20)
    /// to `server_name`, in messages mode (layer [`crate::dtls`]): the
    /// configuration must enable only TLS 1.2 (hardened profile).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`]: invalid name, configuration other than
    /// TLS 1.2 only, ECH requested.
    pub fn new_dtls12(
        config: Arc<ClientConfig>,
        server_name: &str,
        session: Option<StoredSession>,
    ) -> Result<Self, Error> {
        Self::new_dtls12_cid(config, server_name, session, None)
    }

    /// [`Self::new_dtls12`] offering the connection ID `cid` (RFC 9146;
    /// decisions.md §1.35).
    pub(crate) fn new_dtls12_cid(
        config: Arc<ClientConfig>,
        server_name: &str,
        session: Option<StoredSession>,
        cid: Option<Vec<u8>>,
    ) -> Result<Self, Error> {
        if config.versions != [ProtocolVersion::Tls12] {
            return Err(Error::InvalidConfig(
                "DTLS 1.2 requires a TLS 1.2-only configuration (hardened profile)",
            ));
        }
        if config.ech.is_some() {
            return Err(Error::InvalidConfig("ECH is not supported in DTLS"));
        }
        let sni = dtls_sni(server_name)?;
        Self::start_mode(config, server_name, sni, session, Some(Mode::Dtls12(cid)))
    }

    /// DTLS 1.2: `HelloVerifyRequest` received (RFC 6347 §4.2.1): new
    /// identical `ClientHello` with the *cookie*; the first `ClientHello`
    /// and the `HelloVerifyRequest` leave the transcript, the
    /// numbering restarts at 1.
    ///
    /// # Errors
    ///
    /// Outside DTLS 1.2, after the `ServerHello`, *cookie* too long.
    pub fn dtls12_hello_verify(&mut self, cookie: &[u8]) -> Result<(), Error> {
        if !self.core.is_dtls12() || cookie.len() > 255 {
            return Err(Error::unexpected("unexpected HelloVerifyRequest"));
        }
        let state = core::mem::replace(&mut self.state, State::Poisoned);
        let State::ServerHello(mut w) = state else {
            self.state = state;
            return Err(Error::unexpected("unexpected HelloVerifyRequest"));
        };
        w.dtls_cookie = Some(cookie.to_vec());
        w.transcript = Transcript::new();
        if let Some(q) = self.core.quic.as_mut() {
            q.dtls12 = Some(1);
        }
        self.state = State::ServerHello(Box::new(self.send_client_hello(*w, None, true)?));
        Ok(())
    }

    /// Common constructor: `server_name` already validated, `sni`: send it.
    fn start(
        config: Arc<ClientConfig>,
        server_name: &str,
        sni: bool,
        session: Option<StoredSession>,
    ) -> Result<Self, Error> {
        Self::start_mode(config, server_name, sni, session, None)
    }

    /// Common constructor; `mode`: QUIC (transport parameters) or
    /// DTLS 1.3 (messages mode).
    fn start_mode(
        config: Arc<ClientConfig>,
        server_name: &str,
        sni: bool,
        session: Option<StoredSession>,
        mode: Option<Mode>,
    ) -> Result<Self, Error> {
        let now = (config.clock)();
        let offer = session
            .filter(|s| {
                s.server_name == server_name
                    && s.is_valid_at(now)
                    // §1.22: a server chain verified under replaced
                    // anchors is not trusted again without verification.
                    // Generation 0: unknown (session imported from the
                    // OpenSSL DER format, which has no field for it):
                    // trusted as loaded by the application, as OpenSSL does.
                    && (s.peer_certs.is_empty()
                        || s.trust_generation == 0
                        || s.trust_generation == config.verifier.trust_generation())
                    && config.suites.contains(&s.suite)
                    && config.versions.contains(&s.suite.version())
            })
            .map(Box::new);
        // Key shares: TLS 1.3 only (TLS 1.2 draws its own after the
        // ServerKeyExchange).
        let shares = if config.versions.contains(&ProtocolVersion::Tls13) {
            config
                .initial_shares
                .iter()
                .map(|g| KeyShare::generate_with(*g, config.parallelism))
                .collect::<Result<Vec<_>, _>>()?
        } else {
            Vec::new()
        };
        let mut conn = Self {
            core: Core::new(config.max_message_len),
            config,
            state: State::Poisoned,
            server_name: server_name.to_owned(),
            sent_sni: sni,
            info: Box::default(),
            sessions: VecDeque::new(),
            ech_status: crate::ech::EchStatus::NotOffered,
            ech_retry_configs: None,
            pha: pha::ClientPha::default(),
        };
        conn.info.trust_generation = conn.config.verifier.trust_generation();
        conn.core.cold.key_log.clone_from(&conn.config.key_log);
        conn.core.cold.observer.clone_from(&conn.config.observer);
        // QUIC and DTLS 1.3: neither legacy_session_id nor compatibility mode
        // (RFC 9001 §8.4, RFC 9147 §5.3).
        let session_id = match &offer {
            _ if matches!(mode, Some(Mode::Quic(_) | Mode::Dtls(_))) => Vec::new(),
            // TLS 1.2 session resumed by identifier (RFC 5246 §7.4.1.2).
            Some(o) if o.ticket.is_empty() && !o.session_id.is_empty() => o.session_id.clone(),
            _ => random::<32>()?.to_vec(),
        };
        conn.core.quic = mode.map(|m| {
            Box::new(match m {
                Mode::Quic(p) => crate::quic::tls::QuicTls::new(p),
                Mode::Dtls(cid) => crate::quic::tls::QuicTls {
                    dtls: true,
                    cid_own: cid,
                    ..crate::quic::tls::QuicTls::new(Vec::new())
                },
                Mode::Dtls12(cid) => crate::quic::tls::QuicTls {
                    dtls: true,
                    dtls12: Some(0),
                    cid_own: cid,
                    ..crate::quic::tls::QuicTls::new(Vec::new())
                },
            })
        });
        let mut wait = WaitServerHello {
            shares,
            random: random()?,
            session_id,
            transcript: Transcript::new(),
            retry_suite: None,
            offer,
            ext_psk: external_psks(&conn.config, conn.core.is_dtls())?,
            early: None,
            ech: None,
            dtls_cookie: None,
            grease: crate::grease::Grease::generate()?,
        };
        let tls13 = conn.config.versions.contains(&ProtocolVersion::Tls13);
        match &conn.config.ech {
            Some(crate::config::EchMode::Configs(list)) if tls13 => {
                if let Some(ech) = crate::ech::ClientEch::new(list)? {
                    wait.ech = Some(Box::new(ClientEchState {
                        ech,
                        outer_transcript: Transcript::new(),
                        outer_random: random()?,
                        hrr_accepted: false,
                        rejected: false,
                    }));
                    conn.ech_status = crate::ech::EchStatus::Offered;
                }
            }
            Some(crate::config::EchMode::Grease) if tls13 => {
                conn.ech_status = crate::ech::EchStatus::Grease;
            }
            _ => {}
        }
        conn.core.cold.client_random = wait.random;
        conn.pha.offered = conn.offers_pha();
        conn.state = State::ServerHello(Box::new(conn.send_client_hello(wait, None, true)?));
        Ok(conn)
    }

    /// Handshake finished?
    fn is_connected(&self) -> bool {
        matches!(self.state, State::Connected)
    }

    /// Is a deferred operation expected?
    const fn is_suspended(&self) -> bool {
        match &self.state {
            State::VerifyingCert(_) | State::Signing(_) => true,
            State::Tls12(s) => s.is_suspended(),
            State::Connected => self.pha.signing.is_some(),
            _ => false,
        }
    }

    /// Expected deferred operation.
    fn pending_op(&self) -> Option<PendingOperation<'_>> {
        match &self.state {
            State::VerifyingCert(_) if self.info.peer_rpk.is_some() => {
                Some(PendingOperation::VerifyServerRawPublicKey {
                    spki: self.info.peer_rpk.as_deref()?,
                    server_name: &self.server_name,
                })
            }
            State::VerifyingCert(h) => {
                let (leaf, rest) = self.info.peer_certs.split_first()?;
                Some(PendingOperation::VerifyServerCertificate {
                    end_entity: leaf,
                    intermediates: rest.iter().map(Vec::as_slice).collect(),
                    server_name: &self.server_name,
                    ocsp_response: h.ocsp.as_deref(),
                })
            }
            State::Signing(f) => {
                f.to_sign
                    .as_ref()
                    .map(|(scheme, message)| PendingOperation::Sign {
                        scheme: *scheme,
                        message,
                    })
            }
            State::Tls12(s) => s.pending_op(
                &self.info.peer_certs,
                self.info.peer_rpk.as_deref(),
                &self.server_name,
            ),
            State::Connected => self.pha.pending_op(),
            _ => None,
        }
    }

    /// Completes the deferred operation.
    fn complete(&mut self, completion: Completion) -> Result<(), Error> {
        if matches!(self.state, State::Connected) {
            return self.pha_complete(completion);
        }
        match (&self.state, &completion) {
            (State::VerifyingCert(_), Completion::Verified(_))
            | (State::Signing(_), Completion::Signed(_)) => {}
            (State::Tls12(s), c) if s.accepts(c) => {}
            _ => return Err(NOT_PENDING),
        }
        let state = core::mem::replace(&mut self.state, State::Poisoned);
        self.state = match (state, completion) {
            (State::Tls12(s), c) => self.complete12(s, c)?,
            (State::VerifyingCert(h), Completion::Verified(r)) => {
                r.map_err(fatal)?;
                if self.info.peer_rpk.is_none() {
                    crate::ct::enforce(&self.config, &mut self.info, h.ocsp.as_deref())?;
                }
                State::CertificateVerify(h)
            }
            (State::Signing(f), Completion::Signed(r)) => {
                let sig = r.map_err(fatal)?;
                self.finish_flight(*f, Some(&sig))?
            }
            _ => return Err(Error::internal("inconsistent deferred operation")),
        };
        Ok(())
    }

    /// Sends early data (0-RTT) before the end of the handshake;
    /// returns the number of bytes taken (bounded by the ticket). It
    /// may be replayed by an attacker and is not *forward
    /// secret*: put only idempotent requests in it. If the server
    /// refuses it ([`EarlyDataStatus::Rejected`]), it is lost.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`]: no early data in progress
    /// (disabled, ticket without 0-RTT, refused or handshake
    /// too far along), QUIC mode (QUIC streams).
    pub fn write_early_data(&mut self, data: &[u8]) -> Result<usize, Error> {
        if let Some(e) = self.core.failure() {
            return Err(e);
        }
        self.core.send_early(data)
    }

    /// ECH outcome. `Offered` as long as the server's `ServerHello` has
    /// not confirmed or refused ECH; `Accepted` only once the confirmation
    /// (RFC 9849 §7.2) is verified; `Rejected`: the connection fails
    /// with `ech_required` after authenticating the public name, and
    /// [`Self::ech_retry_configs`] gives the configurations to retry.
    #[must_use]
    pub const fn ech_status(&self) -> crate::ech::EchStatus {
        self.ech_status
    }

    /// **Experimental** (module [`crate::trust_anchors`]): trust anchor IDs
    /// for which the server has a certification path, in its preference
    /// order (`trust_anchors` in its `EncryptedExtensions`,
    /// `draft-ietf-tls-trust-anchor-ids-08` §5.6). After a failed or
    /// untrusted handshake, a client may retry once, requesting only one of
    /// these IDs that it trusts. Empty when not received.
    #[doc(hidden)]
    #[must_use]
    pub fn server_trust_anchors(&self) -> &[Vec<u8>] {
        &self.info.peer_trust_anchors
    }

    /// **Experimental** (module [`crate::trust_anchors`]): recovery of
    /// `draft-ietf-tls-trust-anchor-ids-08` §5.6, to call after this
    /// connection failed or its certificate was not trusted. The trust
    /// settings requesting exactly one ID of
    /// [`Self::server_trust_anchors`] that the client trusts
    /// ([`crate::trust_anchors::MtcClientTrust::retry`]), avoiding the CA of
    /// a Merkle Tree certificate refused for another reason than an
    /// unverifiable landmark. `None`: no trust anchor IDs configured,
    /// server list absent, no trusted ID, or this connection was already
    /// a retry.
    #[doc(hidden)]
    #[must_use]
    pub fn trust_anchor_retry(&self) -> Option<crate::trust_anchors::MtcClientTrust> {
        self.config.mtc.as_ref()?.retry(
            &self.info.peer_trust_anchors,
            &self.info.trust_anchor_exclusions,
        )
    }

    /// **Experimental** (module [`crate::trust_anchors`]): was the server's
    /// Merkle Tree certificate, issued by a configured CA, refused (§5.6:
    /// a path chaining to a trusted anchor but rejected; the retry then
    /// avoids that CA's IDs)?
    #[doc(hidden)]
    #[must_use]
    pub fn refused_merkle_tree_certificate(&self) -> bool {
        !self.info.trust_anchor_exclusions.is_empty()
    }

    /// **Experimental**: [`Self::trust_anchor_retry`] as a whole client
    /// configuration (this connection's, with the new trust settings), for
    /// the application's new connection to the same endpoint.
    #[doc(hidden)]
    #[must_use]
    pub fn trust_anchor_retry_config(&self) -> Option<crate::config::ClientConfig> {
        let t = self.trust_anchor_retry()?;
        Some((*self.config).clone().with_mtc_trust(t))
    }

    /// **Experimental**: did the server signal that its path matched our
    /// `trust_anchors` request (§5.5)?
    #[doc(hidden)]
    #[must_use]
    pub const fn trust_anchor_matched(&self) -> bool {
        self.info.trust_anchor_matched
    }

    /// **Experimental** (module [`crate::trust_anchors`]): trust anchor ID
    /// of the client candidate path sent because it matched the
    /// `trust_anchors` of the server's `CertificateRequest` (`None`:
    /// ordinary client certificate selection).
    #[doc(hidden)]
    #[must_use]
    pub fn selected_client_trust_anchor(&self) -> Option<&[u8]> {
        self.info.local_client_trust_anchor.as_deref()
    }

    /// **Experimental**: was the server's certificate a Merkle Tree
    /// certificate verified through a configured Merkle Tree CA?
    #[doc(hidden)]
    #[must_use]
    pub const fn peer_is_merkle_tree_certificate(&self) -> bool {
        self.info.peer_mtc
    }

    /// `ECHConfigList` returned by the server that refused ECH (to pass
    /// to `ClientConfig::with_ech` for a new connection).
    #[must_use]
    pub fn ech_retry_configs(&self) -> Option<&[u8]> {
        self.ech_retry_configs.as_deref()
    }

    /// Removes the received sessions (tickets), from oldest to most
    /// recent, for a later resumption.
    pub fn take_sessions(&mut self) -> Vec<StoredSession> {
        self.sessions.drain(..).collect()
    }

    /// Builds, sends and adds a `ClientHello` to the transcript.
    fn send_client_hello(
        &mut self,
        mut wait: WaitServerHello,
        cookie: Option<&[u8]>,
        initial: bool,
    ) -> Result<WaitServerHello, Error> {
        let rejected = wait.ech.as_ref().is_some_and(|st| st.rejected);
        let ech = wait.ech.is_some();
        // Without ECH: a single ClientHello; with it: the inner one (transcript)
        // sealed in the outer one (emitted); ECH refused at the HelloRetryRequest:
        // the outer one alone.
        let (msg, early) = if rejected {
            (Vec::new(), None)
        } else {
            let kind = if ech { Hello::Inner } else { Hello::Plain };
            self.build_hello(&wait, cookie, initial, kind)?
        };
        let sent = match wait.ech.as_deref() {
            Some(st) => {
                let encoded = if rejected {
                    vec![0u8; 32]
                } else {
                    let sni = self.sent_sni.then_some(self.server_name.len());
                    crate::ech::encode_inner(&msg, sni, st.ech.config.maximum_name_length)?
                };
                let len = encoded.len() + crypto_core::hpke::Aead::TAG_LEN;
                let mut outer = self
                    .build_hello(&wait, cookie, initial, Hello::Outer(len))?
                    .0;
                let at = outer
                    .len()
                    .checked_sub(len)
                    .ok_or(Error::internal("ClientHelloOuter"))?;
                let aad = outer.get(4..).unwrap_or_default().to_vec();
                let st = wait.ech.as_mut().ok_or(Error::internal("ECH"))?;
                let payload = st.ech.ctx.seal(&aad, &encoded)?;
                outer
                    .get_mut(at..)
                    .ok_or(Error::internal("ClientHelloOuter"))?
                    .copy_from_slice(&payload);
                st.outer_transcript.add(&outer)?;
                outer
            }
            None => msg.clone(),
        };
        if initial {
            self.core.send_initial_client_hello(&sent)?;
        } else {
            self.core.send_handshake(&sent)?;
        }
        if let (Some((suite, alpn, max)), Some(o)) = (early, &wait.offer) {
            // Early keys: digest of the complete ClientHello.
            let alg = suite.hash();
            let th = wait.transcript.hash_with(alg, &msg)?;
            let ks =
                KeySchedule::for_mode(alg, Some(o.secret.expose_secret()), self.core.is_dtls())?;
            let secret = ks.client_early_traffic_secret(&th)?;
            self.core
                .log_secret(keylog::CLIENT_EARLY_TRAFFIC_SECRET, secret.expose_secret());
            if self.core.quic.is_some() {
                self.core.quic_zero_rtt_key(&secret, suite)?;
            } else {
                self.core
                    .set_write(&TrafficKeys::derive(&secret, suite.aead())?)?;
                self.core.early_write = Some(usize::try_from(max).unwrap_or(usize::MAX));
            }
            self.info.early_data = EarlyDataStatus::Offered;
            wait.early = Some((suite, alpn));
        }
        if rejected {
            wait.transcript.add(&sent)?;
        } else {
            wait.transcript.add(&msg)?;
        }
        Ok(wait)
    }

    /// Builds a `ClientHello` of the form `kind`; returns the message and
    /// the early data offer (simple form only).
    #[allow(clippy::too_many_lines, clippy::type_complexity)]
    fn build_hello(
        &self,
        wait: &WaitServerHello,
        cookie: Option<&[u8]>,
        initial: bool,
        kind: Hello,
    ) -> Result<(Vec<u8>, Option<(CipherSuite, Option<Vec<u8>>, u32)>), Error> {
        let cfg = &self.config;
        let tls13 = cfg.versions.contains(&ProtocolVersion::Tls13);
        let tls12 = cfg.versions.contains(&ProtocolVersion::Tls12) && kind == Hello::Plain;
        let outer = matches!(kind, Hello::Outer(_));
        let mut e = Extensions::new();
        let st = wait.ech.as_deref();
        let grease = wait.grease;
        // GREASE (RFC 8701, module `grease`): empty extension first.
        e.push_empty(grease.ext_first)?;
        match (outer, st) {
            (true, Some(st)) => {
                let name = st.ech.config.public_name.as_bytes();
                e.push_with(typ::SERVER_NAME, |w| ext::write_server_name(w, name))?;
            }
            _ if self.sent_sni => {
                e.push_with(typ::SERVER_NAME, |w| {
                    ext::write_server_name(w, self.server_name.as_bytes())
                })?;
            }
            _ => {}
        }
        let dtls = self.core.is_dtls();
        if tls13 {
            let versions: Vec<u16> = if dtls {
                vec![grease.version, ProtocolVersion::DTLS13_WIRE]
            } else {
                core::iter::once(grease.version)
                    .chain(
                        cfg.versions
                            .iter()
                            .filter(|v| tls12 || **v == ProtocolVersion::Tls13)
                            .map(|v| v.to_u16()),
                    )
                    .collect()
            };
            e.push_with(typ::SUPPORTED_VERSIONS, |w| {
                ext::write_u16_list(w, LenPrefix::U8, &versions)
            })?;
        }
        if tls12 {
            // ec_point_formats: uncompressed only; EMS required;
            // empty renegotiation_info (no renegotiation, RFC 5746);
            // session_ticket: TLS 1.2 ticket offered, or empty.
            e.push_with(typ::EC_POINT_FORMATS, |w| w.vec(LenPrefix::U8, &[0]))?;
            e.push_empty(typ::EXTENDED_MASTER_SECRET)?;
            e.push_with(typ::RENEGOTIATION_INFO, |w| w.vec(LenPrefix::U8, &[]))?;
            let ticket = wait
                .offer
                .as_ref()
                .filter(|o| o.suite.version() == ProtocolVersion::Tls12)
                .map(|o| o.ticket.as_slice())
                .unwrap_or_default();
            e.push_with(typ::SESSION_TICKET, |w| {
                w.bytes(ticket);
                Ok(())
            })?;
        }
        let groups: Vec<u16> = core::iter::once(grease.group)
            .chain(cfg.groups.iter().map(|g| g.to_u16()))
            .collect();
        e.push_with(typ::SUPPORTED_GROUPS, |w| {
            ext::write_u16_list(w, LenPrefix::U16, &groups)
        })?;
        let schemes: Vec<u16> = core::iter::once(grease.sigalg)
            .chain(cfg.schemes.iter().map(|s| s.to_u16()))
            .collect();
        e.push_with(typ::SIGNATURE_ALGORITHMS, |w| {
            ext::write_u16_list(w, LenPrefix::U16, &schemes)
        })?;
        if tls13 {
            // GREASE key share (one byte): first ClientHello only; the
            // second holds only the share the HelloRetryRequest asked for
            // (RFC 8446 §4.1.2).
            let grease_share: Option<(u16, &[u8])> = initial.then_some((grease.group, &[0u8]));
            let shares: Vec<(u16, &[u8])> = grease_share
                .into_iter()
                .chain(wait.shares.iter().map(|s| (s.group().to_u16(), s.public())))
                .collect();
            e.push_with(typ::KEY_SHARE, |w| ext::write_key_shares(w, &shares))?;
            e.push_with(typ::PSK_KEY_EXCHANGE_MODES, |w| {
                w.vec(LenPrefix::U8, &[ext::PSK_DHE_KE, grease.psk_mode])
            })?;
        }
        if !cfg.alpn.is_empty() {
            let protos: Vec<&[u8]> = cfg.alpn.iter().map(Vec::as_slice).collect();
            e.push_with(typ::ALPN, |w| ext::write_alpn(w, &protos))?;
        }
        // post_handshake_auth: TLS 1.3, neither QUIC nor DTLS, never in
        // the ClientHelloOuter (the inner one carries it).
        if self.pha.offered && !outer {
            e.push_empty(typ::POST_HANDSHAKE_AUTH)?;
        }
        // delegated_credential (RFC 9345 §4.1.1): TLS 1.3, opt-in, in the
        // ClientHelloInner only with ECH.
        if let Some(dc) = cfg.dc_schemes.as_ref().filter(|_| tls13 && !outer) {
            let dc: Vec<u16> = dc.iter().map(|s| s.to_u16()).collect();
            e.push_with(typ::DELEGATED_CREDENTIAL, |w| {
                ext::write_u16_list(w, LenPrefix::U16, &dc)
            })?;
        }
        // trust_anchors (experimental, draft-ietf-tls-trust-anchor-ids-08
        // §5.1): TLS 1.3, opt-in, in the ClientHelloInner only with ECH.
        if let Some(m) = self.config.mtc.as_ref().filter(|_| tls13 && !outer) {
            let ids = m.requested();
            e.push_with(crate::trust_anchors::TRUST_ANCHORS_EXT, |w| {
                crate::trust_anchors::write_list(w, &ids)
            })?;
        }
        if let Some(q) = self.core.quic.as_ref().filter(|q| !q.dtls) {
            e.push_with(crate::quic::tls::TRANSPORT_PARAMETERS_EXT, |w| {
                w.bytes(&q.local_params);
                Ok(())
            })?;
        }
        // Certificate types (RFC 7250): TLS 1.3 and hardened TLS 1.2.
        if let Some(t) = &cfg.client_cert_types {
            e.push_with(typ::CLIENT_CERTIFICATE_TYPE, |w| {
                crate::rpk::write_offer(w, t)
            })?;
        }
        if let Some(t) = &cfg.server_cert_types {
            e.push_with(typ::SERVER_CERTIFICATE_TYPE, |w| {
                crate::rpk::write_offer(w, t)
            })?;
        }
        if cfg.request_scts {
            e.push_empty(typ::SIGNED_CERTIFICATE_TIMESTAMP)?;
        }
        if cfg.request_ocsp {
            // CertificateStatusRequest: ocsp(1), no list and no extension.
            e.push_with(typ::STATUS_REQUEST, |w| {
                w.bytes(&[1, 0, 0, 0, 0]);
                Ok(())
            })?;
        }
        // record_size_limit and max_fragment_length: TLS and DTLS, not QUIC
        // (no records).
        if let Some(l) = cfg.record_size_limit.filter(|_| !self.core.is_quic()) {
            e.push_with(typ::RECORD_SIZE_LIMIT, |w| {
                w.u16(l);
                Ok(())
            })?;
        }
        if let Some(l) = cfg.max_fragment_length.filter(|_| !self.core.is_quic()) {
            e.push_with(typ::MAX_FRAGMENT_LENGTH, |w| {
                w.u8(l.code());
                Ok(())
            })?;
        }
        if let Some(c) = cookie {
            e.push_with(typ::COOKIE, |w| w.vec(LenPrefix::U16, c))?;
        }
        // connection_id (RFC 9146 §3, RFC 9147 §9): DTLS only, if configured.
        if let Some(cid) = self
            .core
            .quic
            .as_ref()
            .filter(|q| q.dtls)
            .and_then(|q| q.cid_own.as_deref())
        {
            e.push_with(typ::CONNECTION_ID, |w| w.vec(LenPrefix::U8, cid))?;
        }
        // 0-RTT: first ClientHello only, without ECH, a ticket that
        // allows it (0xffffffff required in QUIC, RFC 9001 §4.6.1) and ALPN
        // offered.
        let early = wait
            .offer
            .as_ref()
            .filter(|o| {
                initial
                    && kind == Hello::Plain
                    && !self.core.is_dtls()
                    && cfg.early_data
                    && o.suite.version() == ProtocolVersion::Tls13
                    && o.max_early_data > 0
                    && (self.core.quic.is_none() || o.max_early_data == u32::MAX)
                    && o.alpn.as_ref().is_none_or(|a| cfg.alpn.contains(a))
            })
            .map(|o| (o.suite, o.alpn.clone(), o.max_early_data));
        if early.is_some() {
            e.push_empty(typ::EARLY_DATA)?;
        }
        // GREASE: one-byte extension, before those that must end the message.
        e.push_with(grease.ext_last, |w| {
            w.u8(0);
            Ok(())
        })?;
        match kind {
            Hello::Inner => e.push_with(crate::ech::ECH_EXT, |w| {
                w.u8(crate::ech::INNER);
                Ok(())
            })?,
            Hello::Outer(len) => {
                let st = st.ok_or(Error::internal("ECH"))?;
                let zeros = vec![0u8; len];
                let ext = crate::ech::OuterExt {
                    kdf: st.ech.suite.kdf.id(),
                    aead: st.ech.suite.aead.id(),
                    config_id: st.ech.config.config_id,
                    enc: if initial { &st.ech.enc } else { &[] },
                    payload: &zeros,
                };
                // Last extension: the payload ends the message.
                e.push_with(crate::ech::ECH_EXT, |w| ext.encode(w))?;
            }
            Hello::Plain if matches!(cfg.ech, Some(crate::config::EchMode::Grease)) && tls13 => {
                // GREASE (§6.2): random configuration and payload.
                let id: [u8; 1] = random()?;
                let enc: [u8; 32] = random()?;
                let payload: [u8; 176] = random()?;
                let ext = crate::ech::OuterExt {
                    kdf: 1,
                    aead: 1,
                    config_id: id[0],
                    enc: &enc,
                    payload: &payload,
                };
                e.push_with(crate::ech::ECH_EXT, |w| ext.encode(w))?;
            }
            Hello::Plain => {}
        }
        // pre_shared_key (TLS 1.3 ticket, then external PSK) last,
        // provisional binders at zero; never in the ClientHelloOuter.
        let psks = offered_psks(wait, outer, (cfg.clock)());
        if !psks.is_empty() {
            e.push_with(typ::PRE_SHARED_KEY, |w| {
                w.nested(LenPrefix::U16, |w| {
                    for p in &psks {
                        w.vec(LenPrefix::U16, p.identity)?;
                        w.u32(p.age);
                    }
                    Ok(())
                })?;
                w.nested(LenPrefix::U16, |w| {
                    for p in &psks {
                        w.vec(LenPrefix::U8, &vec![0; p.hash.output_len()])?;
                    }
                    Ok(())
                })
            })?;
        }
        let random = match (outer, st) {
            (true, Some(st)) => st.outer_random,
            _ => wait.random,
        };
        let ch = ClientHello {
            legacy_version: if dtls {
                ProtocolVersion::DTLS12_WIRE
            } else {
                ProtocolVersion::TLS12_WIRE
            },
            random,
            session_id: &wait.session_id,
            cookie: dtls.then_some(wait.dtls_cookie.as_deref().unwrap_or_default()),
            cipher_suites: core::iter::once(grease.suite)
                .chain(
                    cfg.suites
                        .iter()
                        .filter(|s| {
                            cfg.versions.contains(&s.version())
                                && (tls12 || s.version() == ProtocolVersion::Tls13)
                        })
                        .map(|s| s.to_u16()),
                )
                .collect(),
            compression_methods: &[0],
            extensions: e,
        };
        let mut msg = Vec::new();
        ch.encode(&mut msg)?;
        if !psks.is_empty() {
            // Binders over the ClientHello truncated before their list (2
            // length bytes then, for each, 1 + n bytes at the end of the message).
            let total: usize = psks.iter().map(|p| 1 + p.hash.output_len()).sum();
            let cut = msg
                .len()
                .checked_sub(2 + total)
                .ok_or(Error::internal("ClientHello"))?;
            let mut at = cut + 2;
            for p in &psks {
                let th = wait
                    .transcript
                    .hash_with(p.hash, msg.get(..cut).unwrap_or_default())?;
                let ks = KeySchedule::for_mode(p.hash, Some(p.secret), self.core.is_dtls())?;
                let binder = finished_verify_data(&ks.binder_key_for(p.kind)?, &th)?;
                let n = p.hash.output_len();
                msg.get_mut(at + 1..at + 1 + n)
                    .ok_or(Error::internal("ClientHello"))?
                    .copy_from_slice(binder.expose_secret());
                at += 1 + n;
            }
        }
        Ok((msg, early))
    }

    /// Processes a complete handshake message.
    fn handle(&mut self, msg: Vec<u8>) -> Result<(), Error> {
        let (t, body) = split_message(&msg)?;
        let state = core::mem::replace(&mut self.state, State::Poisoned);
        self.state = match (state, t) {
            (State::Tls12(s), t) => self.handle12(s, t, &msg, body)?,
            (State::Connected, t) if self.info.version == Some(ProtocolVersion::Tls12) => {
                self.connected12(t)?;
                State::Connected
            }
            (State::ServerHello(w), HandshakeType::ServerHello) => {
                self.server_hello(*w, &msg, body)?
            }
            (State::EncryptedExtensions(h), HandshakeType::EncryptedExtensions) => {
                self.encrypted_extensions(h, &msg, body)?
            }
            (State::CertificateOrRequest(h), HandshakeType::CertificateRequest) => {
                self.certificate_request(h, &msg, body)?
            }
            (
                State::CertificateOrRequest(h) | State::Certificate(h),
                HandshakeType::Certificate,
            ) => self.certificate(h, &msg, body)?,
            (State::CertificateVerify(h), HandshakeType::CertificateVerify) => {
                self.certificate_verify(h, &msg, body)?
            }
            (State::Finished(h), HandshakeType::Finished) => self.finished(*h, &msg, body)?,
            (State::Connected, HandshakeType::NewSessionTicket) => {
                self.new_session_ticket(body)?;
                State::Connected
            }
            (State::Connected, HandshakeType::KeyUpdate) => {
                let requested = msgs::decode_key_update(body)?;
                self.core.key_update_received(requested)?;
                State::Connected
            }
            (State::Connected, HandshakeType::CertificateRequest) => {
                self.pha_request(&msg, body)?;
                State::Connected
            }
            _ => return Err(Error::unexpected("unexpected handshake message")),
        };
        Ok(())
    }

    /// `ServerHello` or `HelloRetryRequest`.
    fn server_hello(
        &mut self,
        mut w: WaitServerHello,
        msg: &[u8],
        body: &[u8],
    ) -> Result<State, Error> {
        let sh = ServerHello::decode(body)?;
        // RFC 9846 §4.2.3, §4.3.1: the random is examined first; a
        // HelloRetryRequest is TLS 1.3 only and must carry
        // supported_versions (never read as a TLS 1.2 ServerHello).
        if sh.is_hello_retry() && !sh.extensions.contains(typ::SUPPORTED_VERSIONS) {
            return Err(Error::protocol(
                AlertDescription::MissingExtension,
                "HelloRetryRequest without supported_versions (RFC 9846 §4.2.4)",
            ));
        }
        let Some(sv) = sh.extensions.get(typ::SUPPORTED_VERSIONS) else {
            // The server chose TLS 1.2 or earlier. With ECH, the
            // ClientHelloOuter (and the inner one) offered TLS 1.3 only:
            // what the server chose was never sent.
            if w.ech.is_some() {
                return Err(Error::protocol(
                    AlertDescription::ProtocolVersion,
                    "TLS 1.2 chosen although only TLS 1.3 was offered (ECH)",
                ));
            }
            return self.server_hello12(w, &sh, msg).map(State::Tls12);
        };
        if !self.config.versions.contains(&ProtocolVersion::Tls13)
            || ext::supported_version_server(sv)?
                != if self.core.is_dtls() {
                    ProtocolVersion::DTLS13_WIRE
                } else {
                    ProtocolVersion::TLS13_WIRE
                }
        {
            return Err(Error::illegal("chosen version not offered"));
        }
        let legacy = if self.core.is_dtls() {
            ProtocolVersion::DTLS12_WIRE
        } else {
            ProtocolVersion::TLS12_WIRE
        };
        if sh.legacy_version != legacy {
            // RFC 9846 §4.2.3 and appendix E.5: protocol_version.
            return Err(Error::protocol(
                AlertDescription::ProtocolVersion,
                "TLS 1.3 ServerHello: legacy_version other than 0x0303",
            ));
        }
        if sh.compression_method != 0 || sh.session_id != w.session_id.as_slice() {
            return Err(Error::illegal("ServerHello: invalid legacy field"));
        }
        let suite = CipherSuite::from_u16(sh.cipher_suite)
            .filter(|s| self.config.suites.contains(s) && s.version() == ProtocolVersion::Tls13)
            .ok_or(Error::illegal("suite not offered"))?;
        if w.retry_suite.is_some_and(|s| s != suite) {
            return Err(Error::illegal("suite differs from the HelloRetryRequest's"));
        }
        if sh.is_hello_retry() {
            return self.hello_retry(w, suite, &sh, msg);
        }
        self.core.cold.server_random = sh.random;
        if let Some(st) = w.ech.take() {
            self.ech_decide(&mut w, *st, suite, msg)?;
        }
        let mut allowed = vec![typ::KEY_SHARE, typ::SUPPORTED_VERSIONS];
        if !w.ext_psk.is_empty()
            || w.offer
                .as_ref()
                .is_some_and(|o| o.suite.version() == ProtocolVersion::Tls13)
        {
            allowed.push(typ::PRE_SHARED_KEY);
        }
        if self.core.offered_cid() {
            allowed.push(typ::CONNECTION_ID);
        }
        sh.extensions.check_only(&allowed)?;
        self.core
            .accept_peer_cid(sh.extensions.get(typ::CONNECTION_ID))?;
        // Offered identities: the ticket (0) then the external PSKs.
        let ticket_offered = w
            .offer
            .as_ref()
            .is_some_and(|o| o.suite.version() == ProtocolVersion::Tls13);
        let (resumed, external) = match sh.extensions.get(typ::PRE_SHARED_KEY) {
            Some(d) => match (ext::pre_shared_key_server(d)?, ticket_offered) {
                (0, true) => {
                    let offer = w.offer.take().ok_or(Error::internal("PSK offer"))?;
                    if offer.suite.hash() != suite.hash() {
                        return Err(Error::illegal("suite incompatible with the offered PSK"));
                    }
                    (Some(offer), None)
                }
                (i, t)
                    if usize::from(i)
                        .checked_sub(usize::from(t))
                        .is_some_and(|k| k < w.ext_psk.len()) =>
                {
                    let psk = usize::from(i)
                        .checked_sub(usize::from(t))
                        .and_then(|k| w.ext_psk.get(k))
                        .cloned()
                        .ok_or(Error::internal("PSK offer"))?;
                    w.ext_psk.clear();
                    if psk.hash() != suite.hash() {
                        return Err(Error::illegal("suite incompatible with the offered PSK"));
                    }
                    (None, Some(psk))
                }
                _ => return Err(Error::illegal("PSK identity not offered")),
            },
            None => (None, None),
        };
        if external.is_some() && w.early.take().is_some() {
            // 0-RTT bound to the ticket (identity 0): refused in effect.
            self.info.early_data = EarlyDataStatus::Rejected;
            self.core.early_write = None;
        }
        let ks_data = sh.extensions.get(typ::KEY_SHARE).ok_or(Error::protocol(
            AlertDescription::MissingExtension,
            "ServerHello without key_share",
        ))?;
        let (group, server_share) = ext::key_share_server(ks_data)?;
        let idx = w
            .shares
            .iter()
            .position(|s| s.group().to_u16() == group)
            .ok_or(Error::illegal("group without a client key share"))?;
        let share = w.shares.swap_remove(idx);
        let group = share.group();
        let shared = share.complete(server_share)?;

        w.transcript.start_hash(suite.hash())?;
        w.transcript.add(msg)?;
        let early = match (&resumed, &external) {
            (Some(o), _) => KeySchedule::for_mode(
                suite.hash(),
                Some(o.secret.expose_secret()),
                self.core.is_dtls(),
            )?,
            (None, Some(p)) => KeySchedule::for_mode(
                suite.hash(),
                Some(p.secret.expose_secret()),
                self.core.is_dtls(),
            )?,
            (None, None) => KeySchedule::for_mode(suite.hash(), None, self.core.is_dtls())?,
        };
        let ks = early.into_handshake(shared.expose_secret())?;
        let th = w.transcript.current_hash()?;
        let (client_hs, server_hs) = ks.handshake_traffic_secrets(&th)?;
        self.core.log_secret(
            keylog::CLIENT_HANDSHAKE_TRAFFIC_SECRET,
            client_hs.expose_secret(),
        );
        self.core.log_secret(
            keylog::SERVER_HANDSHAKE_TRAFFIC_SECRET,
            server_hs.expose_secret(),
        );
        self.core.install_read(&server_hs, suite)?;
        // TLS with 0-RTT offered: the early keys stay for writing
        // until the second flight (EndOfEarlyData).
        let defer_write = w.early.is_some() && self.core.quic.is_none();
        if !defer_write {
            self.core.install_write(&client_hs, suite)?;
        }
        self.info.version = Some(ProtocolVersion::Tls13);
        self.info.suite = Some(suite);
        self.info.group = Some(group);
        if let Some(o) = resumed.as_deref() {
            self.info.resumed = true;
            self.info.peer_certs.clone_from(&o.peer_certs);
            self.info.peer_rpk.clone_from(&o.peer_rpk);
            if o.peer_rpk.is_some() {
                self.info.server_cert_type = crate::rpk::CertificateType::RawPublicKey;
            }
        }
        if let Some(p) = &external {
            self.info.external_psk = Some(p.identity().to_vec());
        }
        Ok(State::EncryptedExtensions(Box::new(Handshaking {
            suite,
            ks,
            transcript: w.transcript,
            client_hs,
            server_hs,
            cert_request: None,
            resumed: resumed.is_some() || external.is_some(),
            ocsp: None,
            early: w.early,
            defer_write,
            dc: None,
        })))
    }

    /// `HelloRetryRequest`: new share for the requested group.
    fn hello_retry(
        &mut self,
        mut w: WaitServerHello,
        suite: CipherSuite,
        hrr: &ServerHello<'_>,
        msg: &[u8],
    ) -> Result<State, Error> {
        if w.retry_suite.is_some() {
            return Err(Error::unexpected("second HelloRetryRequest"));
        }
        if w.early.take().is_some() {
            // 0-RTT refused: the second ClientHello goes in plaintext.
            self.info.early_data = EarlyDataStatus::Rejected;
            self.core.abandon_early_write();
        }
        if w.ech.is_some() {
            hrr.extensions.check_only(&[
                typ::KEY_SHARE,
                typ::SUPPORTED_VERSIONS,
                typ::COOKIE,
                crate::ech::ECH_EXT,
            ])?;
        } else {
            hrr.extensions
                .check_only(&[typ::KEY_SHARE, typ::SUPPORTED_VERSIONS, typ::COOKIE])?;
        }
        let cookie = hrr
            .extensions
            .get(typ::COOKIE)
            .map(ext::cookie)
            .transpose()?;
        let requested = hrr
            .extensions
            .get(typ::KEY_SHARE)
            .map(ext::key_share_hrr)
            .transpose()?;
        let new_shares = match requested {
            Some(g) => {
                let group = NamedGroup::from_u16(g)
                    .filter(|g| self.config.groups.contains(g))
                    .ok_or(Error::illegal("requested group not offered"))?;
                if w.shares.iter().any(|s| s.group() == group) {
                    return Err(Error::illegal("requested group already supplied"));
                }
                vec![KeyShare::generate_with(group, self.config.parallelism)?]
            }
            None if cookie.is_some() => core::mem::take(&mut w.shares),
            None => return Err(Error::illegal("HelloRetryRequest with no effect")),
        };
        w.ext_psk.retain(|p| p.hash() == suite.hash());
        if w.offer.as_ref().is_some_and(|o| {
            o.suite.version() == ProtocolVersion::Tls13 && o.suite.hash() != suite.hash()
        }) {
            // RFC 8446 §4.1.4: PSK with another hash function removed
            // (a TLS 1.2 ticket stays as is in session_ticket: the
            // second ClientHello changes only what the RFC allows).
            w.offer = None;
        }
        w.transcript.start_hash(suite.hash())?;
        w.transcript.rollup_for_hello_retry()?;
        if let Some(st) = w.ech.as_mut() {
            // ECH confirmation in the HelloRetryRequest extension
            // (§7.2.1), computed over the message where it is zeroed.
            let alg = suite.hash();
            let accepted = match hrr.extensions.get(crate::ech::ECH_EXT) {
                Some(conf) if conf.len() == crate::ech::CONFIRMATION_LEN => {
                    let zeroed = crate::ech::zero_payload(msg, conf)
                        .ok_or(Error::internal("HelloRetryRequest"))?;
                    let th = w.transcript.hash_with(alg, &zeroed)?;
                    let want = crate::ech::confirmation(
                        alg,
                        &w.random,
                        b"hrr ech accept confirmation",
                        &th,
                    )?;
                    crypto_core::ct::eq(&want, conf)
                }
                Some(_) => return Err(Error::decode("ECH confirmation of invalid size")),
                None => false,
            };
            if accepted {
                st.hrr_accepted = true;
            } else {
                // Refusal: we carry on with the ClientHelloOuter.
                st.rejected = true;
                st.outer_transcript.start_hash(alg)?;
                st.outer_transcript.rollup_for_hello_retry()?;
                core::mem::swap(&mut w.transcript, &mut st.outer_transcript);
                let name = st.ech.config.public_name.clone();
                self.ech_reject(&mut w, &name);
            }
        }
        w.transcript.add(msg)?;
        w.shares = new_shares;
        w.retry_suite = Some(suite);
        let w = self.send_client_hello(w, cookie, false)?;
        Ok(State::ServerHello(Box::new(w)))
    }

    /// `ServerHello` with ECH offered: acceptance (confirmation in
    /// the random, §7.2) or refusal (outer transcript, public name).
    fn ech_decide(
        &mut self,
        w: &mut WaitServerHello,
        mut st: ClientEchState,
        suite: CipherSuite,
        msg: &[u8],
    ) -> Result<(), Error> {
        if st.rejected {
            return Ok(());
        }
        let alg = suite.hash();
        let mut zeroed = msg.to_vec();
        zeroed
            .get_mut(30..38)
            .ok_or(Error::decode("truncated ServerHello"))?
            .fill(0);
        let th = w.transcript.hash_with(alg, &zeroed)?;
        let want = crate::ech::confirmation(alg, &w.random, b"ech accept confirmation", &th)?;
        if crypto_core::ct::eq(&want, msg.get(30..38).unwrap_or_default()) {
            self.ech_status = crate::ech::EchStatus::Accepted;
            return Ok(());
        }
        if st.hrr_accepted {
            return Err(Error::illegal(
                "ECH accepted at the HelloRetryRequest then refused",
            ));
        }
        core::mem::swap(&mut w.transcript, &mut st.outer_transcript);
        self.ech_reject(w, &st.ech.config.public_name);
        Ok(())
    }

    /// ECH refused: handshake over the `ClientHelloOuter` (without a PSK),
    /// certificate verified for the public name.
    fn ech_reject(&mut self, w: &mut WaitServerHello, public_name: &str) {
        self.ech_status = crate::ech::EchStatus::Rejected;
        w.offer = None;
        public_name.clone_into(&mut self.server_name);
    }

    /// `EncryptedExtensions`.
    fn encrypted_extensions(
        &mut self,
        mut h: Box<Handshaking>,
        msg: &[u8],
        body: &[u8],
    ) -> Result<State, Error> {
        let ee = EncryptedExtensions::decode(body)?;
        let mut allowed = vec![typ::SUPPORTED_GROUPS];
        if self.sent_sni {
            allowed.push(typ::SERVER_NAME);
        }
        if !self.config.alpn.is_empty() {
            allowed.push(typ::ALPN);
        }
        let quic = self.core.is_quic();
        if quic {
            allowed.push(crate::quic::tls::TRANSPORT_PARAMETERS_EXT);
        }
        if h.early.is_some() {
            allowed.push(typ::EARLY_DATA);
        }
        if self.ech_status != crate::ech::EchStatus::NotOffered {
            allowed.push(crate::ech::ECH_EXT);
        }
        let own_limit = self
            .config
            .record_size_limit
            .filter(|_| !self.core.is_quic());
        if own_limit.is_some() {
            allowed.push(typ::RECORD_SIZE_LIMIT);
        }
        if self.config.client_cert_types.is_some() {
            allowed.push(typ::CLIENT_CERTIFICATE_TYPE);
        }
        if self.config.server_cert_types.is_some() {
            allowed.push(typ::SERVER_CERTIFICATE_TYPE);
        }
        let own_mfl = self
            .config
            .max_fragment_length
            .filter(|_| !self.core.is_quic());
        if own_mfl.is_some() {
            allowed.push(typ::MAX_FRAGMENT_LENGTH);
        }
        if self.config.mtc.is_some() {
            allowed.push(crate::trust_anchors::TRUST_ANCHORS_EXT);
        }
        ee.extensions.check_only(&allowed)?;
        if let Some(d) = ee.extensions.get(crate::trust_anchors::TRUST_ANCHORS_EXT) {
            // §5.6: the server's available IDs, kept for recovery.
            self.info.peer_trust_anchors = crate::trust_anchors::parse_available(d)?
                .into_iter()
                .map(<[u8]>::to_vec)
                .collect();
        }
        if let (Some(d), Some(offered)) = (
            ee.extensions.get(typ::SERVER_CERTIFICATE_TYPE),
            &self.config.server_cert_types,
        ) {
            self.info.server_cert_type = crate::rpk::check_answer(d, offered)?;
        }
        if let (Some(d), Some(offered)) = (
            ee.extensions.get(typ::CLIENT_CERTIFICATE_TYPE),
            &self.config.client_cert_types,
        ) {
            self.info.client_cert_type = crate::rpk::check_answer(d, offered)?;
        }
        if let (Some(d), Some(own)) = (ee.extensions.get(typ::MAX_FRAGMENT_LENGTH), own_mfl) {
            let got = crate::config::check_echoed_max_fragment_length(
                d,
                own,
                ee.extensions.contains(typ::RECORD_SIZE_LIMIT),
            )?;
            self.core.apply_max_fragment_length(got);
            self.info.max_fragment_length = Some(got);
        }
        if let (Some(d), Some(own)) = (ee.extensions.get(typ::RECORD_SIZE_LIMIT), own_limit) {
            // RFC 8449 §4: the inner content type counts towards both
            // limits.
            let peer = ext::record_size_limit(d)?;
            self.core.max_fragment = usize::from(peer).saturating_sub(1).min(1 << 14);
            self.core.max_recv_plaintext = usize::from(own).saturating_sub(1).min(1 << 14);
        }
        if let Some(d) = ee.extensions.get(crate::ech::ECH_EXT)
            && self.ech_status == crate::ech::EchStatus::Rejected
        {
            // retry_configs: well-formed list required (§7.1).
            crate::ech::EchConfigList::decode(d)?;
            self.ech_retry_configs = Some(d.to_vec());
        }
        if quic {
            let p = ee
                .extensions
                .get(crate::quic::tls::TRANSPORT_PARAMETERS_EXT)
                .ok_or(Error::protocol(
                    AlertDescription::MissingExtension,
                    "quic_transport_parameters absent (RFC 9001 §8.2)",
                ))?;
            if p.len() > crate::quic::tls::MAX_TRANSPORT_PARAMETERS_LEN {
                return Err(Error::illegal("transport parameters too long"));
            }
            if !ee.extensions.contains(typ::ALPN) {
                return Err(Error::protocol(
                    AlertDescription::NoApplicationProtocol,
                    "QUIC: ALPN not selected by the server (RFC 9001 §8.1)",
                ));
            }
            if let Some(q) = self.core.quic.as_mut() {
                q.peer_params = Some(p.to_vec());
            }
        }
        if let Some(d) = ee.extensions.get(typ::SERVER_NAME) {
            ext::expect_empty(d)?;
        }
        if let Some(d) = ee.extensions.get(typ::ALPN) {
            let list = ext::alpn(d)?;
            let [chosen] = list.as_slice() else {
                return Err(Error::illegal("ALPN: a single protocol expected"));
            };
            if !self.config.alpn.iter().any(|p| p.as_slice() == *chosen) {
                return Err(Error::illegal("ALPN: protocol not offered"));
            }
            self.info.alpn = Some(chosen.to_vec());
        }
        if let Some((suite, alpn)) = &h.early {
            if let Some(d) = ee.extensions.get(typ::EARLY_DATA) {
                ext::expect_empty(d)?;
                // RFC 8446 §4.2.10: resumption of the first identity, same
                // suite, same ALPN.
                if !h.resumed || *suite != h.suite || *alpn != self.info.alpn {
                    return Err(Error::illegal("early_data accepted outside the conditions"));
                }
                self.info.early_data = EarlyDataStatus::Accepted;
            } else {
                self.info.early_data = EarlyDataStatus::Rejected;
                self.core.early_write = None;
            }
        }
        h.transcript.add(msg)?;
        Ok(if h.resumed {
            State::Finished(h)
        } else {
            State::CertificateOrRequest(h)
        })
    }

    /// `CertificateRequest`.
    fn certificate_request(
        &mut self,
        mut h: Box<Handshaking>,
        msg: &[u8],
        body: &[u8],
    ) -> Result<State, Error> {
        let cr = CertificateRequest::decode(body)?;
        if !cr.context.is_empty() {
            return Err(Error::illegal("non-empty CertificateRequest context"));
        }
        h.cert_request = Some(CertRequest::from_message(
            &cr,
            self.config.client_trust_anchor_candidates.is_some(),
        )?);
        h.transcript.add(msg)?;
        Ok(State::Certificate(h))
    }

    /// Server `Certificate`: chain verification.
    fn certificate(
        &mut self,
        mut h: Box<Handshaking>,
        msg: &[u8],
        body: &[u8],
    ) -> Result<State, Error> {
        let cert = Certificate::decode(body)?;
        if !cert.context.is_empty() {
            return Err(Error::illegal("non-empty Certificate context"));
        }
        let (leaf, rest) = cert
            .entries
            .split_first()
            .ok_or(Error::decode("server certificate absent"))?;
        let dc = crate::delegated_credential::from_entries(
            &cert.entries,
            self.config.dc_schemes.is_some(),
        )?;
        if self.info.server_cert_type == crate::rpk::CertificateType::RawPublicKey {
            if dc.is_some() {
                return Err(Error::illegal("delegated credential with a raw public key"));
            }
            // RFC 7250 §3: a single entry, the SubjectPublicKeyInfo.
            if !rest.is_empty() {
                return Err(Error::illegal("several raw public keys"));
            }
            leaf.extensions.check_only(&[])?;
            crate::rpk::parse_raw_public_key(leaf.cert)?;
            let step = self
                .config
                .verifier
                .verify_server_raw_public_key(leaf.cert, &self.server_name)?;
            self.info.peer_rpk = Some(leaf.cert.to_vec());
            h.transcript.add(msg)?;
            return Ok(match step {
                Step::Ready(()) => State::CertificateVerify(h),
                Step::Deferred => State::VerifyingCert(h),
            });
        }
        let ocsp = self.stapled_ocsp(leaf)?;
        if let Some(d) = leaf.extensions.get(crate::trust_anchors::TRUST_ANCHORS_EXT) {
            // §5.1: empty in the first CertificateEntry; §5.5: the path
            // matched our request.
            ext::expect_empty(d)?;
            self.info.trust_anchor_matched = true;
        }
        if let Some(d) = leaf.extensions.get(typ::SIGNED_CERTIFICATE_TIMESTAMP) {
            crate::ct::keep_list(&mut self.info, d)?;
        }
        for e in rest {
            e.extensions.check_only(&[])?;
        }
        crate::verify::check_must_staple(leaf.cert, self.config.request_ocsp, ocsp.is_some())?;
        if let Some(m) = &self.config.mtc
            && crate::trust_anchors::is_mtc_certificate(leaf.cert)
        {
            // Experimental: Merkle Tree certificate (draft-09 §7.2), issued
            // directly by the CA, so the path is the end entity alone.
            if !rest.is_empty() {
                return Err(Error::illegal(
                    "Merkle Tree certificate with extra certificates",
                ));
            }
            if dc.is_some() {
                return Err(Error::illegal(
                    "delegated credential with a Merkle Tree certificate",
                ));
            }
            if let Err(e) =
                m.verify_server(leaf.cert, &self.server_name, (self.config.clock)() / 1000)
            {
                // §5.6: a retry must avoid the refused CA's IDs.
                self.info.trust_anchor_exclusions = m.exclusions(leaf.cert, &e);
                return Err(e);
            }
            self.info.peer_certs = vec![leaf.cert.to_vec()];
            self.info.peer_mtc = true;
            h.transcript.add(msg)?;
            return Ok(State::CertificateVerify(h));
        }
        if let Some(m) = self
            .config
            .mtc
            .as_ref()
            .filter(|_| self.info.trust_anchor_matched)
        {
            // Experimental §5.5: the marked path must be complete and
            // ordered (opt-in), before the X.509 verifier.
            let chain: Vec<&[u8]> = cert.entries.iter().map(|e| e.cert).collect();
            m.check_strict_path(&chain)?;
        }
        let intermediates: Vec<&[u8]> = rest.iter().map(|e| e.cert).collect();
        let step = self.config.verifier.verify_server_cert(
            leaf.cert,
            &intermediates,
            &self.server_name,
            ocsp.as_deref(),
        )?;
        if let (Some(dc), Some(dc_schemes)) = (&dc, &self.config.dc_schemes) {
            // RFC 9345 §4.1.3 (after the chain checks).
            let accepted = crate::delegated_credential::Accepted {
                signature_algorithms: &self.config.schemes,
                dc_algorithms: dc_schemes,
            };
            h.dc = Some(crate::delegated_credential::verify(
                dc,
                crate::delegated_credential::Role::Server,
                leaf.cert,
                (self.config.clock)() / 1000,
                &accepted,
            )?);
            self.info.peer_dc = Some(dc.encode()?);
        }
        self.info.peer_certs = cert.entries.iter().map(|e| e.cert.to_vec()).collect();
        h.transcript.add(msg)?;
        Ok(match step {
            Step::Ready(()) => {
                crate::ct::enforce(&self.config, &mut self.info, ocsp.as_deref())?;
                State::CertificateVerify(h)
            }
            Step::Deferred => {
                h.ocsp = ocsp;
                State::VerifyingCert(h)
            }
        })
    }

    /// Stapled OCSP response in the `leaf` entry (if requested).
    fn stapled_ocsp(&self, leaf: &CertificateEntry<'_>) -> Result<Option<Vec<u8>>, Error> {
        let mut allowed = Vec::with_capacity(3);
        if self.config.dc_schemes.is_some() {
            allowed.push(typ::DELEGATED_CREDENTIAL);
        }
        if self.config.request_ocsp {
            allowed.push(typ::STATUS_REQUEST);
        }
        if self.config.request_scts {
            allowed.push(typ::SIGNED_CERTIFICATE_TIMESTAMP);
        }
        if self.config.mtc.is_some() {
            allowed.push(crate::trust_anchors::TRUST_ANCHORS_EXT);
        }
        leaf.extensions.check_only(&allowed)?;
        let Some(d) = leaf.extensions.get(typ::STATUS_REQUEST) else {
            return Ok(None);
        };
        let mut r = Reader::new(d);
        if r.u8()? != 1 {
            return Err(Error::decode("unknown CertificateStatus type"));
        }
        let resp = r.bytes(LenPrefix::U24, 1, 0xff_ffff)?;
        r.finish()?;
        Ok(Some(resp.to_vec()))
    }

    /// Server `CertificateVerify`.
    fn certificate_verify(
        &mut self,
        mut h: Box<Handshaking>,
        msg: &[u8],
        body: &[u8],
    ) -> Result<State, Error> {
        let cv = CertificateVerify::decode(body)?;
        let th = h.transcript.current_hash()?;
        let content = tls13_signed_content(true, th.as_slice());
        if let Some(dc) = &h.dc {
            // RFC 9345 §4.1.3: signed by the credential key with its scheme.
            let scheme = crate::delegated_credential::verify_certificate_verify(
                dc,
                cv.scheme,
                &content,
                cv.signature,
            )?;
            self.info.peer_signature = Some(scheme);
            h.transcript.add(msg)?;
            return Ok(State::Finished(h));
        }
        let scheme = SignatureScheme::from_u16(cv.scheme)
            .filter(|s| self.config.schemes.contains(s))
            .ok_or(Error::illegal("signature scheme not offered"))?;
        if let Some(spki) = &self.info.peer_rpk {
            crate::sigs::verify_with_raw_public_key(spki, scheme, &content, cv.signature)?;
        } else {
            let leaf = self
                .info
                .peer_certs
                .first()
                .ok_or(Error::internal("server certificate absent"))?;
            self.config
                .verifier
                .verify_signature(leaf, scheme, &content, cv.signature)?;
        }
        self.info.peer_signature = Some(scheme);
        h.transcript.add(msg)?;
        Ok(State::Finished(h))
    }

    /// Server `Finished`, then the client's second flight.
    fn finished(&mut self, mut h: Handshaking, msg: &[u8], body: &[u8]) -> Result<State, Error> {
        let th = h.transcript.current_hash()?;
        check_finished(&h.server_hs, &th, body)?;
        if self.ech_status == crate::ech::EchStatus::Rejected {
            // Public name authenticated: refusal signalled (§6.1.6).
            return Err(crate::ech::ech_required());
        }
        h.transcript.add(msg)?;
        let th_sf = h.transcript.current_hash()?;
        let ks = h.ks.into_master()?;
        let (client_ap, server_ap) = ks.application_traffic_secrets(&th_sf)?;
        let exporter = ks.exporter_master_secret(&th_sf)?;
        self.core.log_app_secrets(&client_ap, &server_ap, &exporter);
        self.info.exporter = Some(Exporter::Tls13(exporter));
        self.core.set_read_app(server_ap, h.suite.aead())?;
        if h.defer_write {
            // End of early data (under its keys), then handshake
            // keys.
            self.core.early_write = None;
            if self.info.early_data == EarlyDataStatus::Accepted {
                let eoed = [5u8, 0, 0, 0];
                self.core.send_handshake(&eoed)?;
                h.transcript.add(&eoed)?;
            }
            self.core.install_write(&h.client_hs, h.suite)?;
        }

        let mut f = Finishing {
            suite: h.suite,
            ks,
            transcript: h.transcript,
            client_hs: h.client_hs,
            client_ap,
            to_sign: None,
        };
        let Some(CertRequest {
            context,
            schemes,
            authorities,
            dc_schemes,
            trust_anchors,
        }) = h.cert_request.take()
        else {
            return self.finish_flight(f, None);
        };
        // Client Certificate (empty if it has nothing suitable).
        self.info.peer_ca_names.clone_from(&authorities);
        let names: Vec<&[u8]> = authorities.iter().map(Vec::as_slice).collect();
        let candidates = crate::sign::client_candidates(&self.config, &names, &schemes)?;
        let rpk = self.info.client_cert_type == crate::rpk::CertificateType::RawPublicKey;
        // Experimental: a trust anchor candidate matching the request's
        // `trust_anchors` (§5.4) comes first; X.509 only.
        let ta_chosen = match (&self.config.client_trust_anchor_candidates, &trust_anchors) {
            (Some(c), Some(req)) if !rpk => {
                let req: Vec<&[u8]> = req.iter().map(Vec::as_slice).collect();
                crate::trust_anchors::select(c, &req, &schemes).0
            }
            _ => None,
        };
        let chosen = match ta_chosen {
            Some(t) => {
                self.info.local_client_trust_anchor = Some(t.id().as_bytes().to_vec());
                t.certified()
                    .choose_scheme(&schemes)
                    .map(|s| (Arc::clone(t.certified()), s))
            }
            None => crate::sign::choose_client_cert(&candidates, &names, |c| {
                c.choose_scheme(&schemes)
                    .filter(|_| rpk || c.has_certificate())
            }),
        };
        // Delegated credential (RFC 9345 §4.1.2): requested by the server,
        // X.509 only.
        let dc_now = (self.config.clock)() / 1000;
        let dc_use = match &chosen {
            // No credential on a Merkle Tree certificate (refused by the
            // server, experimental module `trust_anchors`).
            Some((c, _))
                if !rpk
                    && !c
                        .chain()
                        .first()
                        .is_some_and(|d| crate::trust_anchors::is_mtc_certificate(d)) =>
            {
                c.delegated_for(
                    crate::delegated_credential::Role::Client,
                    dc_schemes.as_deref(),
                    &schemes,
                    dc_now,
                )
            }
            _ => None,
        };
        let mut entries = chosen
            .as_ref()
            .map(|(c, _)| crate::sign::certificate_entries(c, rpk))
            .unwrap_or_default();
        if let (Some(_), Some(first)) = (&self.info.local_client_trust_anchor, entries.first_mut())
        {
            // §5.1, §5.5: empty extension, the path matched the request.
            first
                .extensions
                .push_empty(crate::trust_anchors::TRUST_ANCHORS_EXT)?;
        }
        if let (Some(u), Some(first)) = (&dc_use, entries.first_mut()) {
            first.extensions.push_with(typ::DELEGATED_CREDENTIAL, |w| {
                w.bytes(u.encoded);
                Ok(())
            })?;
        }
        let mut m = Vec::new();
        Certificate {
            context: &context,
            entries,
        }
        .encode(&mut m)?;
        self.core.send_handshake(&m)?;
        f.transcript.add(&m)?;
        let Some((c, scheme)) = &chosen else {
            return self.finish_flight(f, None);
        };
        let th = f.transcript.current_hash()?;
        let content = tls13_signed_content(false, th.as_slice());
        let (scheme, step) = match &dc_use {
            Some(u) => {
                self.info.local_dc = true;
                (u.scheme, u.key.sign(u.scheme, &content)?)
            }
            None => (*scheme, c.key().sign(*scheme, &content)?),
        };
        self.info.local_signature = Some(scheme);
        f.to_sign = Some((scheme, content));
        match step {
            Step::Ready(sig) => self.finish_flight(f, Some(&sig)),
            Step::Deferred => Ok(State::Signing(Box::new(f))),
        }
    }

    /// End of the second flight: `CertificateVerify` (signature `sig`, if there
    /// is a certificate), `Finished`, application write keys.
    fn finish_flight(&mut self, mut f: Finishing, sig: Option<&[u8]>) -> Result<State, Error> {
        if let (Some((scheme, _)), Some(sig)) = (&f.to_sign, sig) {
            if sig.is_empty() {
                return Err(Error::internal("empty signature"));
            }
            let mut m = Vec::new();
            CertificateVerify {
                scheme: scheme.to_u16(),
                signature: sig,
            }
            .encode(&mut m)?;
            self.core.send_handshake(&m)?;
            f.transcript.add(&m)?;
        } else if f.to_sign.is_some() || sig.is_some() {
            return Err(Error::internal("expected signature absent"));
        }
        let th = f.transcript.current_hash()?;
        let verify_data = finished_verify_data(&f.client_hs, &th)?;
        let mut fin = Vec::new();
        msgs::encode_finished(verify_data.expose_secret(), &mut fin)?;
        self.core.send_handshake(&fin)?;
        f.transcript.add(&fin)?;
        let th_cf = f.transcript.current_hash()?;
        self.info.resumption = Some(f.ks.resumption_master_secret(&th_cf)?);
        self.core.set_write_app(f.client_ap, f.suite.aead())?;
        self.core.ccs_allowed = false;
        if self.pha.offered {
            // Handshake context of the post-handshake messages (RFC 8446
            // §4.4: ClientHello ... client Finished).
            self.pha.base = Some(f.transcript);
        }
        Ok(State::Connected)
    }

    /// `NewSessionTicket`: new resumable session (zero lifetime:
    /// ticket ignored).
    fn new_session_ticket(&mut self, body: &[u8]) -> Result<(), Error> {
        let t = NewSessionTicket::decode(body)?;
        let (Some(suite), Some(res)) = (self.info.suite, self.info.resumption.as_ref()) else {
            return Err(Error::unexpected("ticket before the end of the handshake"));
        };
        if t.lifetime == 0 {
            return Ok(());
        }
        // Unknown extensions (GREASE included) ignored: RFC 8446 §4.6.1,
        // RFC 8701 §4.2.
        let max_early_data = match t.extensions.get(typ::EARLY_DATA) {
            Some(d) => {
                let mut r = Reader::new(d);
                let v = r.u32()?;
                r.finish()?;
                v
            }
            None => 0,
        };
        if self.core.is_quic() && max_early_data != 0 && max_early_data != u32::MAX {
            return Err(Error::illegal(
                "QUIC: max_early_data_size other than 0xffffffff (RFC 9001 §4.6.1)",
            ));
        }
        let session = StoredSession {
            suite,
            secret: SecretBytes::from_slice(resumption_psk(res, t.nonce)?.expose_secret()),
            ticket: t.ticket.to_vec(),
            age_add: t.age_add,
            lifetime: t.lifetime,
            received_ms: (self.config.clock)(),
            server_name: self.server_name.clone(),
            alpn: self.info.alpn.clone(),
            peer_certs: self.info.peer_certs.clone(),
            peer_rpk: self.info.peer_rpk.clone(),
            max_early_data,
            quic_params: self
                .core
                .quic
                .as_ref()
                .filter(|q| !q.dtls)
                .and_then(|q| q.peer_params.clone()),
            trust_generation: self.info.trust_generation,
            session_id: Vec::new(),
        };
        if self.sessions.len() >= MAX_SESSIONS {
            self.sessions.pop_front();
        }
        self.sessions.push_back(session);
        Ok(())
    }
}

connection_api!(ClientConnection);

/// Identity offered in `pre_shared_key`.
struct OfferedPsk<'a> {
    /// Identity (ticket or external identity).
    identity: &'a [u8],
    /// Masked age (0 for an external PSK).
    age: u32,
    /// Associated hash function.
    hash: crypto_core::digest::DigestAlgorithm,
    /// PSK.
    secret: &'a [u8],
    /// Kind of PSK (binder label `res`, `ext` or `imp binder`).
    kind: crate::key_schedule::PskKind,
}

/// Identities to offer: the TLS 1.3 ticket, then the external PSK; none
/// in the ECH `ClientHelloOuter`.
fn offered_psks(wait: &WaitServerHello, outer: bool, now: u64) -> Vec<OfferedPsk<'_>> {
    let mut v = Vec::new();
    if outer {
        return v;
    }
    if let Some(o) = wait
        .offer
        .as_ref()
        .filter(|o| o.suite.version() == ProtocolVersion::Tls13)
    {
        v.push(OfferedPsk {
            identity: &o.ticket,
            age: o.obfuscated_age(now),
            hash: o.suite.hash(),
            secret: o.secret.expose_secret(),
            kind: crate::key_schedule::PskKind::Resumption,
        });
    }
    for p in &wait.ext_psk {
        v.push(OfferedPsk {
            identity: p.identity(),
            age: 0,
            hash: p.hash(),
            secret: p.secret.expose_secret(),
            kind: p.kind(),
        });
    }
    v
}

/// External PSKs to offer (TLS 1.3 configured): the one used as is, then
/// the imported ones (RFC 9258 §5.1: one per target KDF whose hash
/// function has an offered TLS 1.3 suite), for TLS 1.3 or DTLS 1.3
/// (`dtls`).
///
/// # Errors
///
/// `crypto-core` error during the import.
fn external_psks(
    config: &ClientConfig,
    dtls: bool,
) -> Result<Vec<Arc<crate::psk::ExternalPsk>>, Error> {
    let mut v = Vec::new();
    if !config.versions.contains(&ProtocolVersion::Tls13) {
        return Ok(v);
    }
    if let Some(p) = &config.external_psk {
        v.push(Arc::clone(p));
    }
    if let Some(imp) = &config.imported_psk {
        let protocol = crate::psk::TargetProtocol::for_dtls(dtls);
        for kdf in imp.target_kdfs() {
            let offered = config
                .suites
                .iter()
                .any(|s| s.version() == ProtocolVersion::Tls13 && s.hash() == kdf.hash());
            if offered {
                v.push(Arc::new(imp.import(protocol, *kdf)?));
            }
        }
    }
    Ok(v)
}

/// DTLS: SNI to send for `server_name` (valid DNS name; neither IP address
/// nor empty name).
fn dtls_sni(server_name: &str) -> Result<bool, Error> {
    if server_name.is_empty() {
        return Ok(false);
    }
    let is_ip = pki_x509::hostname::parse_ip(server_name.as_bytes()).is_some();
    if !is_ip && !ext::is_valid_host_name(server_name.as_bytes()) {
        return Err(Error::InvalidConfig("invalid server name"));
    }
    Ok(!is_ip)
}
