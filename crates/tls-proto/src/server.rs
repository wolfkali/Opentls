//! TLS 1.3 server (RFC 8446 §2, §4).
//!
//! ```text
//! ClientHello ──▶ [HelloRetryRequest ◀── ; ClientHello ──▶]
//!   ServerHello {EncryptedExtensions} [{CertificateRequest}]
//!   {Certificate} {CertificateVerify} {Finished} ──▶ (application write keys)
//!   ◀── [{Certificate} {CertificateVerify}] {Finished}
//! ```
//!
//! Version: TLS 1.3 if the client offers it and the configuration
//! enables it, otherwise hardened TLS 1.2 if the configuration enables it
//! (state machine of the internal module `tls12::server`), otherwise refusal
//! (`protocol_version`); `TLS_FALLBACK_SCSV` from a client that could have
//! aimed higher: `inappropriate_fallback` (RFC 7507).
//!
//! Choice by server preference: suite, group (one of the client's shares if
//! possible, otherwise `HelloRetryRequest` to a common group), certificate
//! (trait [`ResolvesServerCert`](crate::sign::ResolvesServerCert), according to
//! the client's SNI and schemes), ALPN (`no_application_protocol` if
//! there is no common protocol). Fail-closed refusals: client without TLS 1.3
//! (`protocol_version`), compression, `pre_shared_key` that is not the
//! last extension, groups or schemes with no intersection
//! (`handshake_failure`), `signature_algorithms` absent
//! (`missing_extension`).
//!
//! Resumption (module [`ticket`](crate::ticket)): if a
//! [`Ticketer`](crate::ticket::Ticketer) is configured, tickets are
//! issued after the client `Finished`, and an offered ticket is accepted
//! in `psk_dhe_ke` mode only if it decrypts, has not expired, carries
//! the same SNI, a suite with the same hash function, and client
//! certificates if those are required; its binder is then verified in
//! constant time (`decrypt_error` otherwise). A resumption sends neither
//! `CertificateRequest` nor a certificate.
//!
//! 0-RTT (RFC 8446 §4.2.10, §8; decisions.md §1.20), only if the
//! configuration enables it (`ServerConfig::with_early_data`): the tickets
//! advertise `early_data`; early data is accepted for the
//! first PSK identity, without `HelloRetryRequest`, with the suite and ALPN
//! of the original session (and its transport parameters in QUIC), a
//! ticket age consistent with the server clock and a ticket never yet
//! used for 0-RTT (anti-replay registry). Otherwise it is refused (fallback
//! to 1-RTT) and skipped. When accepted, it is read separately
//! (`read_early_data`) up to `EndOfEarlyData`.
//!
//! ECH (RFC 9849, decisions.md §1.20), if keys are
//! configured (`ServerConfig::with_ech_keys`): the decrypted (HPKE)
//! `ClientHelloInner` becomes the `ClientHello` of the handshake
//! (transcript, SNI, ALPN…), and acceptance is signalled in the last 8
//! bytes of the `ServerHello` random (or in the `HelloRetryRequest`
//! extension). Decryption failure: handshake over the
//! `ClientHelloOuter` and `retry_configs` in the `EncryptedExtensions`.
//!
//! Suspendable steps (module [`step`](crate::step)): `CertificateVerify`
//! signature and verification of the client certificate.
//!
//! Validation: `tests/handshake.rs`; interoperability with OpenSSL
//! (`tests/openssl_interop.rs`).

use crate::Error;
use crate::alert::AlertDescription;
use crate::codec::LenPrefix;
use crate::config::ServerConfig;
use crate::conn::{Core, EARLY_SKIP_LIMIT, EarlyDataStatus, Exporter, Negotiated, connection_api};
use crate::handshake::ext::{self, Extensions, typ};
use crate::handshake::msgs::{
    self, Certificate, CertificateEntry, CertificateRequest, CertificateVerify, ClientHello,
    EncryptedExtensions, HELLO_RETRY_RANDOM, NewSessionTicket, ServerHello,
};
use crate::handshake::{HandshakeType, split_message};
use crate::hooks::ReconfigureStage;
use crate::key_schedule::{
    KeySchedule, Secret, TrafficKeys, check_finished, finished_verify_data, resumption_psk,
};
use crate::keylog;
use crate::kx::{self, NamedGroup};
use crate::rpk::CertificateType;
use crate::sigs::{SignatureScheme, tls13_signed_content};
use crate::step::{Completion, NOT_PENDING, PendingOperation, Step, fatal};
use crate::suites::{CipherSuite, ProtocolVersion};
use crate::ticket::ServerSessionState;
use crate::tls12::server::State12;
use crate::transcript::Transcript;
use crypto_core::secret::SecretBytes;
use std::sync::Arc;

/// Maximum number of PSK identities examined (anti-DoS).
const MAX_PSK_TRIED: usize = 4;

mod pha;

/// `record_size_limit` advertised by the server (2^14 + 1, TLS 1.3).
const OWN_RECORD_SIZE_LIMIT: u16 = 0x4001;

/// `HelloRetryRequest` sent: constraints on the second `ClientHello`.
pub(crate) struct Retried {
    /// Chosen suite.
    suite: CipherSuite,
    /// Requested group (absent: `HelloRetryRequest` only for the DTLS
    /// *cookie*).
    group: Option<NamedGroup>,
    /// DTLS *cookie* expected in the second `ClientHello`.
    cookie: Option<Vec<u8>>,
    /// Transcript (`message_hash` ‖ `HelloRetryRequest`).
    transcript: Transcript,
}

/// Waiting for the client's `Finished` (and possibly its certificate).
pub(crate) struct WaitClient {
    /// Suite.
    suite: CipherSuite,
    /// Key schedule (Master stage).
    ks: KeySchedule,
    /// Transcript.
    transcript: Transcript,
    /// Client handshake traffic secret.
    client_hs: Secret,
    /// Client application traffic secret.
    client_ap: Secret,
    /// Validated client delegated credential (RFC 9345): its key must sign
    /// the client's `CertificateVerify`.
    dc: Option<crate::delegated_credential::Validated>,
}

/// First flight interrupted before `CertificateVerify`.
pub(crate) struct Flight {
    /// Suite.
    suite: CipherSuite,
    /// Key schedule (Handshake stage).
    ks: KeySchedule,
    /// Transcript (up to the server's `Certificate`).
    transcript: Transcript,
    /// Client handshake traffic secret.
    client_hs: Secret,
    /// Server handshake traffic secret.
    server_hs: Secret,
    /// `CertificateRequest` sent.
    request_cert: bool,
    /// Signature scheme and content to sign (absent on resumption).
    to_sign: Option<(SignatureScheme, Vec<u8>)>,
    /// Early data accepted (TLS): `EndOfEarlyData` expected.
    early: bool,
}

/// Ticket accepted for resumption.
struct AcceptedPsk {
    /// Identity index.
    index: u16,
    /// Session state.
    state: ServerSessionState,
    /// Key schedule (Early stage).
    ks: KeySchedule,
    /// Masked age advertised by the client.
    obfuscated_age: u32,
    /// SHA-256 digest of the identity (anti-replay registry).
    id: [u8; 32],
    /// External PSK: its identity (otherwise a ticket).
    external: Option<Vec<u8>>,
}

/// Server machine state.
pub(crate) enum State {
    /// Waiting for the `ClientHello` (the second, after a `HelloRetryRequest`).
    ClientHello(Option<Box<Retried>>),
    /// Deferred `CertificateVerify` signature.
    Signing(Box<Flight>),
    /// Deferred verification of the client certificate.
    VerifyingClientCert(Box<WaitClient>),
    /// Waiting for the client's `Certificate`.
    Certificate(Box<WaitClient>),
    /// Waiting for the client's `CertificateVerify`.
    CertificateVerify(Box<WaitClient>),
    /// Waiting for the client's `Finished`.
    Finished(Box<WaitClient>),
    /// Reading early data up to `EndOfEarlyData`.
    EndOfEarlyData(Box<WaitClient>),
    /// TLS 1.2 handshake in progress.
    Tls12(State12),
    /// Handshake finished.
    Connected,
    /// Transient state or failure.
    Poisoned,
}

/// Server-side TLS connection.
pub struct ServerConnection {
    /// Common core.
    pub(crate) core: Core,
    /// Shared configuration.
    pub(crate) config: Arc<ServerConfig>,
    /// Handshake state.
    state: State,
    /// Name requested by the client (SNI).
    pub(crate) server_name: Option<String>,
    /// Negotiated values.
    pub(crate) info: Box<Negotiated>,
    /// `HelloRetryRequest` sent (the compatibility CCS followed it).
    hrr_sent: bool,
    /// ECH accepted: context for a second `ClientHello`.
    ech: Option<Box<crate::ech::ServerEch>>,
    /// ECH outcome.
    ech_status: crate::ech::EchStatus,
    /// ECH offered: name of the `ClientHelloOuter` (public name).
    ech_outer_name: Option<String>,
    /// DTLS: return *cookie* required (`HelloRetryRequest`, RFC 9147
    /// §5.1).
    dtls_cookie: bool,
    /// QUIC: transport parameters fixed on receipt of the
    /// client's.
    quic_responder: Option<Box<dyn crate::quic::tls::TransportParametersResponder>>,
    /// Post-handshake client authentication (RFC 8446 §4.6.2).
    pha: pha::ServerPha,
    /// TLS 1.3 tickets issued on this connection (handshake and after a
    /// post-handshake authentication): source of unique `ticket_nonce`s.
    tickets_issued: u64,
    /// The client offered `psk_dhe_ke` in `psk_key_exchange_modes`: only
    /// then are tickets issued (RFC 9846 §4.7.1).
    tickets_wanted: bool,
}

impl core::fmt::Debug for ServerConnection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerConnection")
            .field("server_name", &self.server_name)
            .field("connected", &self.is_connected())
            .finish_non_exhaustive()
    }
}

/// `TLS_FALLBACK_SCSV` (RFC 7507).
const FALLBACK_SCSV: u16 = 0x5600;

/// Negotiation failure (`handshake_failure`).
pub(crate) const fn no_common(reason: &'static str) -> Error {
    Error::protocol(AlertDescription::HandshakeFailure, reason)
}

/// Mandatory extension absent.
const fn missing(reason: &'static str) -> Error {
    Error::protocol(AlertDescription::MissingExtension, reason)
}

/// Parameters chosen from a `ClientHello`.
struct Choice<'a> {
    /// Suite.
    suite: CipherSuite,
    /// Group and client share (absent: `HelloRetryRequest`).
    group: NamedGroup,
    /// Client share for `group`.
    share: Option<&'a [u8]>,
}

impl ServerConnection {
    /// Was the client chain of a resumed session verified under the
    /// current anchors of the client-certificate verifier (§1.22)? A
    /// session without a client certificate is always current.
    pub(crate) fn peer_chain_current(&self, state: &ServerSessionState) -> bool {
        state.peer_certs.is_empty()
            || self
                .config
                .client_verifier
                .as_ref()
                .is_some_and(|v| v.trust_generation() == state.trust_generation)
    }

    /// New connection waiting for the `ClientHello`.
    #[must_use]
    pub fn new(config: Arc<ServerConfig>) -> Self {
        let mut core = Core::new(config.max_message_len);
        // No change_cipher_spec before the first ClientHello (RFC 8446 §5).
        core.ccs_allowed = false;
        core.cold.key_log.clone_from(&config.key_log);
        core.cold.observer.clone_from(&config.observer);
        let info = Negotiated {
            trust_generation: config
                .client_verifier
                .as_ref()
                .map_or(0, |v| v.trust_generation()),
            ..Negotiated::default()
        };
        Self {
            core,
            config,
            state: State::ClientHello(None),
            server_name: None,
            info: Box::new(info),
            hrr_sent: false,
            ech: None,
            ech_status: crate::ech::EchStatus::NotOffered,
            ech_outer_name: None,
            dtls_cookie: false,
            quic_responder: None,
            pha: pha::ServerPha::default(),
            tickets_issued: 0,
            tickets_wanted: false,
        }
    }

    /// DTLS 1.3 connection (RFC 9147) in messages mode (layer
    /// [`crate::dtls`]); `cookie`: require a return *cookie* through
    /// `HelloRetryRequest` before any costly computation. No 0-RTT and no ECH.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`]: configuration with TLS 1.2.
    pub fn new_dtls(config: Arc<ServerConfig>, cookie: bool) -> Result<Self, Error> {
        if config.versions != [ProtocolVersion::Tls13] {
            return Err(Error::InvalidConfig("DTLS 1.3 requires TLS 1.3 only"));
        }
        let mut c = Self::new(config);
        c.core.quic = Some(Box::new(crate::quic::tls::QuicTls {
            dtls: true,
            ..crate::quic::tls::QuicTls::new(Vec::new())
        }));
        c.dtls_cookie = cookie;
        Ok(c)
    }

    /// Hardened DTLS 1.2 connection (RFC 6347) in messages mode; the
    /// [`crate::dtls`] layer has already checked the *cookie* (`HelloVerifyRequest`):
    /// `start_seq` is the `message_seq` of the selected `ClientHello`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`]: configuration other than TLS 1.2 only.
    pub fn new_dtls12(config: Arc<ServerConfig>, start_seq: u16) -> Result<Self, Error> {
        if config.versions != [ProtocolVersion::Tls12] {
            return Err(Error::InvalidConfig(
                "DTLS 1.2 requires a TLS 1.2-only configuration (hardened profile)",
            ));
        }
        let mut c = Self::new(config);
        c.core.quic = Some(Box::new(crate::quic::tls::QuicTls {
            dtls: true,
            dtls12: Some(start_seq),
            ..crate::quic::tls::QuicTls::new(Vec::new())
        }));
        Ok(c)
    }

    /// Decodes a `ClientHello` (DTLS format in DTLS mode).
    fn decode_hello<'b>(&self, body: &'b [u8]) -> Result<ClientHello<'b>, Error> {
        if self.core.is_dtls() {
            ClientHello::decode_dtls(body)
        } else {
            ClientHello::decode(body)
        }
    }

    /// `legacy_version` of the `ServerHello` and chosen `supported_versions`.
    fn wire_versions(&self) -> (u16, u16) {
        if self.core.is_dtls() {
            (ProtocolVersion::DTLS12_WIRE, ProtocolVersion::DTLS13_WIRE)
        } else {
            (ProtocolVersion::TLS12_WIRE, ProtocolVersion::TLS13_WIRE)
        }
    }

    /// ECH outcome (accepted: the server name and the rest of the
    /// handshake are those of the `ClientHelloInner`).
    #[must_use]
    pub const fn ech_status(&self) -> crate::ech::EchStatus {
        self.ech_status
    }

    /// ECH offered by the client: name of the `ClientHelloOuter` (the
    /// configuration's public name), accepted or not.
    #[must_use]
    pub fn ech_outer_server_name(&self) -> Option<&str> {
        self.ech_outer_name.as_deref()
    }

    /// ECH: complete `ClientHelloInner` to process instead of `ch`, or
    /// `None` (no ECH, or refusal: handshake over `ch`).
    fn ech_unwrap(
        &mut self,
        ch: &ClientHello<'_>,
        body: &[u8],
        retried: bool,
    ) -> Result<Option<Vec<u8>>, Error> {
        use crate::ech::{ECH_EXT, EchStatus, OuterExt, ServerEch};
        let data = ch.extensions.get(ECH_EXT);
        if self.config.ech_keys.is_empty() {
            return Ok(None);
        }
        let Some(data) = data else {
            if retried && self.ech.is_some() {
                return Err(Error::protocol(
                    AlertDescription::MissingExtension,
                    "ECH absent from the second ClientHello",
                ));
            }
            return Ok(None);
        };
        let Some(ext) = OuterExt::decode(data)? else {
            return Err(Error::illegal("inner ECH in a ClientHelloOuter"));
        };
        if !retried {
            self.ech_outer_name = ch
                .extensions
                .get(typ::SERVER_NAME)
                .and_then(|d| ext::server_name(d).ok())
                .and_then(|h| core::str::from_utf8(h).ok())
                .map(str::to_ascii_lowercase);
        }
        let encoded = if let Some(st) = self.ech.as_mut() {
            // Second ClientHello: same configuration, empty enc, same
            // HPKE context (sequence 1).
            if !retried
                || !ext.enc.is_empty()
                || ext.config_id != st.config_id
                || ext.kdf != st.suite.kdf.id()
                || ext.aead != st.suite.aead.id()
            {
                return Err(Error::illegal("inconsistent ECH in the second ClientHello"));
            }
            let aad = crate::ech::zero_payload(body, ext.payload)
                .ok_or(Error::internal("ECH : charge utile"))?;
            st.ctx
                .open(&aad, ext.payload)
                .map_err(|_| Error::protocol(AlertDescription::DecryptError, "ECH: decryption"))?
        } else if retried {
            // Refused at the first ClientHello: we stay on the outer one.
            return Ok(None);
        } else {
            match crate::ech::server_open(&self.config.ech_keys, &ext, body) {
                Some((p, ctx, config_id, suite)) => {
                    self.ech = Some(Box::new(ServerEch {
                        ctx,
                        config_id,
                        suite,
                        inner_random: [0; 32],
                    }));
                    p
                }
                None => {
                    self.ech_status = EchStatus::Rejected;
                    return Ok(None);
                }
            }
        };
        let inner = crate::ech::decode_inner(&encoded, ch)?;
        if let (Some(st), Some(r)) = (
            self.ech.as_mut(),
            inner.get(6..38).and_then(|r| <[u8; 32]>::try_from(r).ok()),
        ) {
            st.inner_random = r;
        }
        self.ech_status = EchStatus::Accepted;
        Ok(Some(inner))
    }

    /// QUIC connection (RFC 9001) with the local transport parameters
    /// `transport_parameters` (encoded by the QUIC layer). No
    /// record is produced: see `quic_read_handshake`,
    /// `quic_write_handshake`, `quic_next_key`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`]: configuration with TLS 1.2, without ALPN
    /// (list or callback: mandatory, RFC 9001 §8.1), parameters too
    /// long.
    pub fn new_quic(
        config: Arc<ServerConfig>,
        transport_parameters: Vec<u8>,
    ) -> Result<Self, Error> {
        if config.versions != [ProtocolVersion::Tls13] {
            return Err(Error::InvalidConfig(
                "QUIC requires TLS 1.3 only (RFC 9001 §4.2)",
            ));
        }
        if config.alpn.is_empty() && config.alpn_selector.is_none() {
            return Err(Error::InvalidConfig("QUIC requires ALPN (RFC 9001 §8.1)"));
        }
        if transport_parameters.len() > crate::quic::tls::MAX_TRANSPORT_PARAMETERS_LEN {
            return Err(Error::InvalidConfig("transport parameters too long"));
        }
        let mut c = Self::new(config);
        c.core.quic = Some(Box::new(crate::quic::tls::QuicTls::new(
            transport_parameters,
        )));
        Ok(c)
    }

    /// Handshake finished?
    fn is_connected(&self) -> bool {
        matches!(self.state, State::Connected)
    }

    /// Is a deferred operation expected?
    const fn is_suspended(&self) -> bool {
        match &self.state {
            State::Signing(_) | State::VerifyingClientCert(_) => true,
            State::Tls12(s) => s.is_suspended(),
            State::Connected => self.pha.is_suspended(),
            _ => false,
        }
    }

    /// Expected deferred operation.
    fn pending_op(&self) -> Option<PendingOperation<'_>> {
        match &self.state {
            State::Signing(f) => {
                f.to_sign
                    .as_ref()
                    .map(|(scheme, message)| PendingOperation::Sign {
                        scheme: *scheme,
                        message,
                    })
            }
            State::VerifyingClientCert(_) if self.info.peer_rpk.is_some() => {
                Some(PendingOperation::VerifyClientRawPublicKey {
                    spki: self.info.peer_rpk.as_deref()?,
                })
            }
            State::VerifyingClientCert(_) => {
                let (leaf, rest) = self.info.peer_certs.split_first()?;
                Some(PendingOperation::VerifyClientCertificate {
                    end_entity: leaf,
                    intermediates: rest.iter().map(Vec::as_slice).collect(),
                })
            }
            State::Tls12(s) => s.pending_op(&self.info.peer_certs, self.info.peer_rpk.as_deref()),
            State::Connected => {
                let (leaf, rest) = self.pha.verifying_chain()?.split_first()?;
                Some(PendingOperation::VerifyClientCertificate {
                    end_entity: leaf,
                    intermediates: rest.iter().map(Vec::as_slice).collect(),
                })
            }
            _ => None,
        }
    }

    /// Completes the deferred operation.
    fn complete(&mut self, completion: Completion) -> Result<(), Error> {
        if matches!(self.state, State::Connected) {
            return self.pha.complete(completion);
        }
        match (&self.state, &completion) {
            (State::Signing(_), Completion::Signed(_))
            | (State::VerifyingClientCert(_), Completion::Verified(_)) => {}
            (State::Tls12(s), c) if s.accepts(c) => {}
            _ => return Err(NOT_PENDING),
        }
        let state = core::mem::replace(&mut self.state, State::Poisoned);
        self.state = match (state, completion) {
            (State::Tls12(s), c) => self.complete12(s, c)?,
            (State::Signing(f), Completion::Signed(r)) => {
                let sig = r.map_err(fatal)?;
                self.finish_flight(*f, Some(&sig))?
            }
            (State::VerifyingClientCert(w), Completion::Verified(r)) => {
                r.map_err(fatal)?;
                State::CertificateVerify(w)
            }
            _ => return Err(Error::internal("inconsistent deferred operation")),
        };
        Ok(())
    }

    /// **Experimental** (module [`crate::trust_anchors`]): trust anchor ID
    /// of the candidate path sent because it matched the client's
    /// `trust_anchors` (`None`: resolver certificate, X.509 fallback).
    #[doc(hidden)]
    #[must_use]
    pub fn selected_trust_anchor(&self) -> Option<&[u8]> {
        self.info.local_trust_anchor.as_deref()
    }

    /// **Experimental** (module [`crate::trust_anchors`]): did the client
    /// signal that its certificate path matched the `trust_anchors` of our
    /// `CertificateRequest`?
    #[doc(hidden)]
    #[must_use]
    pub const fn client_trust_anchor_matched(&self) -> bool {
        self.info.client_trust_anchor_matched
    }

    /// **Experimental**: was the client's certificate a Merkle Tree
    /// certificate verified through a CA of
    /// [`crate::config::ServerConfig::with_client_mtc_trust`]?
    #[doc(hidden)]
    #[must_use]
    pub const fn client_is_merkle_tree_certificate(&self) -> bool {
        self.info.peer_mtc
    }

    /// Name requested by the client (SNI).
    #[must_use]
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    /// Reads early data (0-RTT) received and accepted. It may
    /// be replayed by an attacker (despite the anti-replay registry,
    /// RFC 8446 §8) and is not *forward secret*: the application must
    /// entrust it only with idempotent operations.
    pub fn read_early_data(&mut self, buf: &mut [u8]) -> usize {
        self.core.recv_early(buf)
    }

    /// Server connection in QUIC mode whose transport parameters
    /// are chosen on receipt of the client's, by `responder`
    /// (instead of being fixed in advance as with [`Self::new_quic`]).
    ///
    /// # Errors
    ///
    /// Like [`Self::new_quic`].
    pub fn new_quic_responder(
        config: Arc<ServerConfig>,
        responder: Box<dyn crate::quic::tls::TransportParametersResponder>,
    ) -> Result<Self, Error> {
        let mut c = Self::new_quic(config, Vec::new())?;
        c.quic_responder = Some(responder);
        Ok(c)
    }

    /// QUIC: 0-RTT context supplied by the QUIC stack (transport
    /// parameters the client will remember, RFC 9000 §7.4.1), placed in the
    /// tickets; 0-RTT is accepted only if the current context is
    /// identical to the ticket's (RFC 9001 §4.6.2). To be set before the
    /// `ClientHello` is processed.
    pub fn quic_set_zero_rtt_context(&mut self, context: Vec<u8>) {
        if let Some(q) = self.core.quic.as_mut() {
            q.zero_rtt_context = context;
        }
    }

    /// 0-RTT acceptable for the ticket `psk` (RFC 8446 §4.2.10, §8.3);
    /// the ticket is then entered in the anti-replay registry.
    fn early_acceptable(
        &self,
        psk: &AcceptedPsk,
        suite: CipherSuite,
        alpn: Option<&Vec<u8>>,
    ) -> bool {
        let Some(registry) = &self.config.anti_replay else {
            return false;
        };
        if self.core.is_dtls() {
            return false;
        }
        let st = &psk.state;
        let context_ok = match &self.core.quic {
            Some(q) => q.zero_rtt_context == st.context,
            None => st.context.is_empty(),
        };
        let now = (self.config.clock)();
        let server_age = now.saturating_sub(st.issued_ms);
        let client_age = u64::from(psk.obfuscated_age.wrapping_sub(st.age_add));
        let fresh = server_age.abs_diff(client_age) <= self.config.early_data_window_ms;
        let ok = self.config.max_early_data > 0
            && !self.config.early_data_refused
            && st.max_early_data > 0
            && psk.index == 0
            && st.suite == suite
            && st.alpn.as_ref() == alpn
            && context_ok
            && fresh;
        let expires = st
            .issued_ms
            .saturating_add(u64::from(st.lifetime).saturating_mul(1000));
        ok && registry.first_use(&psk.id, now, expires)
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
            (State::ClientHello(retried), HandshakeType::ClientHello) => {
                self.client_hello(retried, &msg, body)?
            }
            (State::Certificate(w), HandshakeType::Certificate) => {
                self.client_certificate(w, &msg, body)?
            }
            (State::CertificateVerify(w), HandshakeType::CertificateVerify) => {
                self.client_certificate_verify(w, &msg, body)?
            }
            (State::Finished(w), HandshakeType::Finished) => {
                self.client_finished(*w, &msg, body)?
            }
            (State::EndOfEarlyData(mut w), HandshakeType::EndOfEarlyData) => {
                if !body.is_empty() {
                    return Err(Error::decode("non-empty EndOfEarlyData"));
                }
                w.transcript.add(&msg)?;
                self.core.early_read = None;
                self.core.install_read(&w.client_hs, w.suite)?;
                State::Finished(w)
            }
            (State::Connected, HandshakeType::KeyUpdate) => {
                if self.pha.answer_started() {
                    // The Finished key would change in the middle of the answer.
                    return Err(Error::unexpected(
                        "KeyUpdate inside a post-handshake authentication answer",
                    ));
                }
                let requested = msgs::decode_key_update(body)?;
                self.core.key_update_received(requested)?;
                State::Connected
            }
            (
                State::Connected,
                HandshakeType::Certificate
                | HandshakeType::CertificateVerify
                | HandshakeType::Finished,
            ) if self.pha.is_outstanding() => {
                self.pha_message(t, &msg, body)?;
                State::Connected
            }
            _ => return Err(Error::unexpected("unexpected handshake message")),
        };
        Ok(())
    }

    /// Negotiated version: the most recent one offered by the client and
    /// enabled; `TLS_FALLBACK_SCSV` refused if a more recent version
    /// was possible (RFC 7507).
    fn select_version(&self, ch: &ClientHello<'_>) -> Result<ProtocolVersion, Error> {
        if self.core.is_dtls12() {
            // Hardened DTLS 1.2 only; DTLS 1.0 (0xfeff) forbidden.
            return if ch.legacy_version == ProtocolVersion::DTLS12_WIRE {
                Ok(ProtocolVersion::Tls12)
            } else {
                Err(Error::Prohibited {
                    alert: AlertDescription::ProtocolVersion,
                    what: "offered DTLS version",
                    reason: "DTLS 1.0 forbidden (CLAUDE.md §0.2)",
                })
            };
        }
        if self.core.is_dtls() {
            // DTLS 1.3 only (0xfefc); DTLS 1.0 forbidden, DTLS 1.2 outside
            // this mode.
            let ok = ch
                .extensions
                .get(typ::SUPPORTED_VERSIONS)
                .map(ext::supported_versions_client)
                .transpose()?
                .is_some_and(|v| v.contains(&ProtocolVersion::DTLS13_WIRE));
            return if ok {
                Ok(ProtocolVersion::Tls13)
            } else {
                Err(Error::Prohibited {
                    alert: AlertDescription::ProtocolVersion,
                    what: "offered DTLS version",
                    reason: "DTLS 1.3 required (CLAUDE.md §0.2, decisions.md §1.20)",
                })
            };
        }
        // RFC 9846 §4.2.2 and appendix E.5: legacy_version is always
        // 0x0303, with or without supported_versions; anything else is
        // refused with protocol_version (OpenSSL 4.0.4 accepts any value
        // above SSL 3.0 when supported_versions is present: RFC chosen).
        if ch.legacy_version < ProtocolVersion::TLS12_WIRE {
            return Err(Error::Prohibited {
                alert: AlertDescription::ProtocolVersion,
                what: "offered version",
                reason: "SSL, TLS 1.0 and TLS 1.1 are forbidden (CLAUDE.md §0.2, RFC 8996)",
            });
        }
        if ch.legacy_version != ProtocolVersion::TLS12_WIRE {
            return Err(Error::protocol(
                AlertDescription::ProtocolVersion,
                "ClientHello.legacy_version other than 0x0303 (RFC 9846 §4.2.2)",
            ));
        }
        let offered: Vec<ProtocolVersion> = match ch.extensions.get(typ::SUPPORTED_VERSIONS) {
            Some(d) => ext::supported_versions_client(d)?
                .into_iter()
                .filter_map(ProtocolVersion::from_u16)
                .collect(),
            // Without supported_versions: TLS 1.2 (RFC 9846 appendix E.2).
            None => vec![ProtocolVersion::Tls12],
        };
        let version = self
            .config
            .versions
            .iter()
            .copied()
            .find(|v| offered.contains(v))
            .ok_or(Error::Prohibited {
                alert: AlertDescription::ProtocolVersion,
                what: "offered version",
                reason: "no common version: SSL, TLS 1.0 and TLS 1.1 are forbidden, \
                         TLS 1.2 only when enabled (CLAUDE.md §0.2, decisions.md §1.18)",
            })?;
        let highest = self.config.versions.first().copied();
        if ch.cipher_suites.contains(&FALLBACK_SCSV) && highest.is_some_and(|h| h > version) {
            return Err(Error::protocol(
                AlertDescription::InappropriateFallback,
                "inappropriate version fallback",
            ));
        }
        Ok(version)
    }

    /// Hash function of the first known external PSK offered.
    fn external_psk_hash(
        &self,
        ch: &ClientHello<'_>,
    ) -> Option<crypto_core::digest::DigestAlgorithm> {
        let store = self.config.psk_store.as_ref()?;
        let offered = ext::pre_shared_key_client(ch.extensions.get(typ::PRE_SHARED_KEY)?).ok()?;
        offered
            .identities
            .iter()
            .take(MAX_PSK_TRIED)
            .find_map(|(id, _)| store.find_for(id, self.core.is_dtls()))
            .map(|p| p.hash())
    }

    /// Chooses suite and group.
    fn choose<'a>(
        &self,
        ch: &ClientHello<'a>,
        shares: &[(u16, &'a [u8])],
        retried: Option<&Retried>,
    ) -> Result<Choice<'a>, Error> {
        let suite = match retried {
            Some(r) => {
                if !ch.cipher_suites.contains(&r.suite.to_u16()) {
                    return Err(Error::illegal("HelloRetryRequest suite absent"));
                }
                r.suite
            }
            None => {
                let common: Vec<CipherSuite> = self
                    .config
                    .common_suites(&ch.cipher_suites)
                    .into_iter()
                    .filter(|s| s.version() == ProtocolVersion::Tls13)
                    .collect();
                // Known external PSK: suite of its hash function
                // first (RFC 8446 §4.2.11).
                let psk_hash = self.external_psk_hash(ch);
                common
                    .iter()
                    .copied()
                    .find(|s| psk_hash.is_some_and(|h| s.hash() == h))
                    .or_else(|| common.first().copied())
                    .ok_or(no_common("no common suite"))?
            }
        };
        if let Some(r) = retried
            && let Some(group) = r.group
        {
            let g = group.to_u16();
            return match shares {
                [(sg, k)] if *sg == g => Ok(Choice {
                    suite,
                    group,
                    share: Some(k),
                }),
                _ => Err(Error::illegal("key share expected after HelloRetryRequest")),
            };
        }
        // A client share, in the server's preference order.
        for g in &self.config.groups {
            if let Some((_, k)) = shares.iter().find(|(sg, _)| *sg == g.to_u16()) {
                return Ok(Choice {
                    suite,
                    group: *g,
                    share: Some(k),
                });
            }
        }
        // Otherwise a common group, requested through HelloRetryRequest.
        let groups = ch
            .extensions
            .get(typ::SUPPORTED_GROUPS)
            .ok_or(missing("supported_groups absent"))?;
        let client_groups = ext::u16_list(groups, LenPrefix::U16)?;
        let group = self
            .config
            .groups
            .iter()
            .copied()
            .find(|g| client_groups.contains(&g.to_u16()))
            .ok_or(no_common("no common group"))?;
        Ok(Choice {
            suite,
            group,
            share: None,
        })
    }

    /// Applies the configuration changed by the application's hook, if any
    /// ([`ClientHelloHook::reconfigure`](crate::hooks::ClientHelloHook::reconfigure)).
    pub(crate) fn reconfigure(&mut self, stage: ReconfigureStage) -> Result<(), Error> {
        let Some(hook) = &self.config.client_hello_hook else {
            return Ok(());
        };
        let Some(cfg) = hook.reconfigure(stage, &self.config)? else {
            return Ok(());
        };
        if self.core.is_quic() && cfg.versions != [ProtocolVersion::Tls13] {
            return Err(Error::InvalidConfig(
                "QUIC requires TLS 1.3 only (RFC 9001 §4.2)",
            ));
        }
        self.info.trust_generation = cfg
            .client_verifier
            .as_ref()
            .map_or(0, |v| v.trust_generation());
        self.config = Arc::new(cfg);
        Ok(())
    }

    /// Last [`Self::reconfigure`] ([`ReconfigureStage::Negotiated`]), then:
    /// is a client certificate requested during this handshake? `session`:
    /// the one resumed, if any.
    ///
    /// # Errors
    ///
    /// Configuration impossible to apply; client authentication that the
    /// resumed session does not satisfy (no certificate can be requested any
    /// more: refused rather than ignored).
    pub(crate) fn final_client_auth(
        &mut self,
        session: Option<&ServerSessionState>,
        tls13: bool,
    ) -> Result<bool, Error> {
        self.reconfigure(ReconfigureStage::Negotiated)?;
        let verifier = self
            .config
            .client_verifier
            .as_ref()
            .filter(|_| !(tls13 && self.config.client_auth_post_handshake));
        let Some(s) = session else {
            return Ok(verifier.is_some());
        };
        if verifier.is_some_and(|v| v.mandatory()) && s.peer_certs.is_empty() {
            return Err(Error::protocol(
                AlertDescription::HandshakeFailure,
                "resumed session without the client certificate now required",
            ));
        }
        Ok(false)
    }

    /// `ClientHello`: possible ECH, then negotiation and first flight.
    fn client_hello(
        &mut self,
        retried: Option<Box<Retried>>,
        msg: &[u8],
        body: &[u8],
    ) -> Result<State, Error> {
        let ch = self.decode_hello(body)?;
        if self.core.is_dtls() {
            drop(ch);
            return self.client_hello_main(retried, msg, body);
        }
        if let Some(inner) = self.ech_unwrap(&ch, body, retried.is_some())? {
            drop(ch);
            let ib = inner.get(4..).unwrap_or_default();
            return self.client_hello_main(retried, &inner, ib);
        }
        drop(ch);
        self.client_hello_main(retried, msg, body)
    }

    /// `ClientHello` (the inner one if ECH is accepted): negotiation and
    /// the server's first flight.
    fn client_hello_main(
        &mut self,
        retried: Option<Box<Retried>>,
        msg: &[u8],
        body: &[u8],
    ) -> Result<State, Error> {
        let ch = self.decode_hello(body)?;
        if let Some(hook) = self.config.client_hello_hook.clone() {
            hook.client_hello(&ch)?;
        }
        self.reconfigure(ReconfigureStage::ClientHello)?;
        let e = &ch.extensions;
        self.core.cold.client_random = ch.random;
        if self.core.is_dtls()
            && !self.core.is_dtls12()
            && (!ch.session_id.is_empty() || ch.cookie != Some(&[][..]))
        {
            return Err(Error::illegal(
                "DTLS 1.3: legacy_session_id and legacy_cookie must be empty",
            ));
        }
        let version = self.select_version(&ch)?;
        if retried.is_some() && version != ProtocolVersion::Tls13 {
            return Err(Error::illegal("TLS 1.3 abandoned after HelloRetryRequest"));
        }
        if ch.compression_methods != [0] {
            return Err(Error::illegal("compression offered"));
        }
        if e.contains(typ::PRE_SHARED_KEY) && e.last_type() != Some(typ::PRE_SHARED_KEY) {
            return Err(Error::illegal("pre_shared_key is not the last extension"));
        }
        if let Some(d) = e.get(typ::SERVER_NAME) {
            let host = ext::server_name(d)?;
            let host = core::str::from_utf8(host).map_err(|_| Error::illegal("non-ASCII SNI"))?;
            if retried.is_some() && self.server_name.as_deref() != Some(host) {
                return Err(Error::illegal("SNI changed after HelloRetryRequest"));
            }
            self.server_name = Some(host.to_ascii_lowercase());
        }
        let was_retried = retried.is_some();
        let early_offered = e.contains(typ::EARLY_DATA);
        if early_offered && was_retried {
            return Err(Error::illegal(
                "early_data in the ClientHello following a HelloRetryRequest",
            ));
        }
        let tp = e.get(crate::quic::tls::TRANSPORT_PARAMETERS_EXT);
        match (self.core.quic.as_mut().filter(|q| !q.dtls), tp) {
            (Some(q), Some(p)) => {
                if p.len() > crate::quic::tls::MAX_TRANSPORT_PARAMETERS_LEN {
                    return Err(Error::illegal("transport parameters too long"));
                }
                if !ch.session_id.is_empty() {
                    return Err(Error::illegal(
                        "QUIC: non-empty legacy_session_id (RFC 9001 §8.4)",
                    ));
                }
                q.peer_params = Some(p.to_vec());
                if let Some(r) = &self.quic_responder {
                    let local = r.respond(p).map_err(crate::step::fatal)?;
                    if local.len() > crate::quic::tls::MAX_TRANSPORT_PARAMETERS_LEN {
                        return Err(Error::internal("local transport parameters too long"));
                    }
                    q.local_params = local;
                }
            }
            (Some(_), None) => {
                return Err(missing("quic_transport_parameters absent (RFC 9001 §8.2)"));
            }
            (None, Some(_)) => {
                return Err(Error::protocol(
                    AlertDescription::UnsupportedExtension,
                    "quic_transport_parameters outside QUIC (RFC 9001 §8.2)",
                ));
            }
            (None, None) => {}
        }
        if version == ProtocolVersion::Tls12 {
            return self.client_hello12(&ch, msg).map(State::Tls12);
        }
        self.info.version = Some(ProtocolVersion::Tls13);
        // RFC 9846 §4.7.1: tickets only for a client whose hello carries a
        // suitable psk_key_exchange_modes (psk_dhe_ke, the only mode used).
        self.tickets_wanted = e
            .get(typ::PSK_KEY_EXCHANGE_MODES)
            .map(ext::psk_modes)
            .transpose()?
            .is_some_and(|m| m.contains(&ext::PSK_DHE_KE));
        self.pha.offered = match e.get(typ::POST_HANDSHAKE_AUTH) {
            Some(d) if !d.is_empty() => return Err(Error::decode("non-empty post_handshake_auth")),
            // Never in QUIC (RFC 9001 §4.4) nor in DTLS (decisions.md §1.28).
            Some(_) => self.core.quic.is_none(),
            None => false,
        };
        let schemes: Vec<SignatureScheme> = ext::u16_list(
            e.get(typ::SIGNATURE_ALGORITHMS)
                .ok_or(missing("signature_algorithms absent"))?,
            LenPrefix::U16,
        )?
        .into_iter()
        .filter_map(SignatureScheme::from_u16)
        .collect();
        let shares =
            ext::key_share_client(e.get(typ::KEY_SHARE).ok_or(missing("key_share absent"))?)?;
        let choice = self.choose(&ch, &shares, retried.as_deref())?;
        self.core.ccs_allowed = true;

        let retried_cookie = retried.as_ref().and_then(|r| r.cookie.clone());
        let mut transcript = match retried {
            Some(r) => r.transcript,
            None => Transcript::with_hash(choice.suite.hash()),
        };
        // DTLS: return cookie before any costly computation (RFC 9147
        // §5.1), then checked in the second ClientHello.
        if self.dtls_cookie {
            match (&retried_cookie, e.get(typ::COOKIE)) {
                (None, _) => {
                    let mut cookie = [0u8; 32];
                    crypto_core::rand::bytes(&mut cookie)?;
                    return self.hello_retry(&ch, choice, transcript, msg, Some(cookie.to_vec()));
                }
                (Some(want), Some(got)) if crypto_core::ct::eq(want, ext::cookie(got)?) => {}
                _ => return Err(Error::illegal("DTLS cookie absent or invalid")),
            }
        }
        let Some(client_share) = choice.share else {
            if early_offered {
                // Early data refused: skipped until the second
                // ClientHello.
                self.info.early_data = EarlyDataStatus::Rejected;
                self.core.skip_early = EARLY_SKIP_LIMIT;
            }
            return self.hello_retry(&ch, choice, transcript, msg, None);
        };
        let suite = choice.suite;

        // Possible resumption (binder verified over the current transcript).
        let resumed = self.accept_psk(&ch, msg, &transcript, suite)?;
        let request_cert = resumed.is_none()
            && self.config.client_verifier.is_some()
            && !self.config.client_auth_post_handshake;
        // Certificate types (RFC 7250), full handshake only.
        let (server_type, client_type) = if resumed.is_none() {
            self.certificate_types(e, request_cert)?
        } else {
            (None, None)
        };
        let rpk = server_type == Some(CertificateType::RawPublicKey);
        // Kept for spontaneous exported authenticators (RFC 9261 §5.2).
        self.info
            .exported_auth
            .client_hello_schemes
            .clone_from(&schemes);
        // Experimental trust anchor negotiation
        // (draft-ietf-tls-trust-anchor-ids-08 §5.3 to §5.6): only when
        // configured, X.509 negotiated, full handshake.
        let ta_candidates = self.config.trust_anchor_candidates.clone();
        let ta = match (
            &ta_candidates,
            e.get(crate::trust_anchors::TRUST_ANCHORS_EXT),
        ) {
            (Some(c), Some(d)) if resumed.is_none() && !rpk => {
                let requested = crate::trust_anchors::parse_requested(d)?;
                Some(crate::trust_anchors::select(c, &requested, &schemes))
            }
            _ => None,
        };
        let (ta_chosen, ta_available) = ta.unwrap_or_default();
        // Certificate and scheme (full handshake only).
        let certified = match resumed {
            Some(_) => None,
            None => {
                let c = match ta_chosen {
                    Some(t) => {
                        self.info.trust_anchor_matched = true;
                        self.info.local_trust_anchor = Some(t.id().as_bytes().to_vec());
                        Arc::clone(t.certified())
                    }
                    None => self
                        .config
                        .resolver
                        .resolve_checked(self.server_name.as_deref(), &schemes)?,
                };
                if !rpk && !c.has_certificate() {
                    // Raw key alone and X.509 negotiated (OpenSSL: no
                    // suitable signature algorithm).
                    return Err(no_common("no certificate for this client"));
                }
                let scheme = c
                    .choose_scheme(&schemes)
                    .ok_or(no_common("no common signature scheme"))?;
                Some((c, scheme))
            }
        };
        // Settings changed by a server name callback: the client
        // certificate request follows them.
        let (request_cert, client_type) = if resumed.is_none() {
            self.reconfigure(ReconfigureStage::Certificate)?;
            let r =
                self.config.client_verifier.is_some() && !self.config.client_auth_post_handshake;
            (r, client_type.filter(|_| r))
        } else {
            (request_cert, client_type)
        };
        // Delegated credential (RFC 9345 §4.1.1): offered by the client,
        // X.509 certificate, full handshake; its scheme then signs the
        // CertificateVerify.
        let dc_offer = e
            .get(typ::DELEGATED_CREDENTIAL)
            .map(crate::delegated_credential::parse_scheme_list)
            .transpose()?
            .filter(|_| !rpk);
        let dc_now = (self.config.clock)() / 1000;
        let dc_used: Option<(Vec<u8>, SignatureScheme)> = match &certified {
            Some((c, _)) if !rpk => c
                .delegated_for(
                    crate::delegated_credential::Role::Server,
                    dc_offer.as_deref(),
                    &schemes,
                    dc_now,
                )
                .map(|u| (u.encoded.to_vec(), u.scheme)),
            _ => None,
        };
        let certified = match (certified, &dc_used) {
            (Some((c, _)), Some((_, dc_scheme))) => Some((c, *dc_scheme)),
            (c, _) => c,
        };
        // ALPN.
        let alpn = match e.get(typ::ALPN) {
            Some(d) => crate::config::choose_alpn(&self.config, &ext::alpn(d)?)?,
            None => None,
        };
        if self.core.is_quic() && alpn.is_none() {
            return Err(Error::protocol(
                AlertDescription::NoApplicationProtocol,
                "QUIC: no ALPN protocol selected (RFC 9001 §8.1)",
            ));
        }
        // record_size_limit: not applicable in QUIC (no records); DTLS
        // applies it in its record layer (`dtls`).
        let peer_limit = e
            .get(typ::RECORD_SIZE_LIMIT)
            .map(ext::record_size_limit)
            .transpose()?
            .filter(|_| !self.core.is_quic());
        // max_fragment_length: always honoured as OpenSSL does (TLS and
        // DTLS), ignored in QUIC and when record_size_limit is present
        // (RFC 8449 §5).
        let mfl = crate::config::requested_max_fragment_length(e)?.filter(|_| !self.core.is_quic());
        let staple = match &certified {
            Some((c, _)) if e.contains(typ::STATUS_REQUEST) && !rpk => {
                c.staple(self.config.ocsp_responder.as_deref())?
            }
            _ => None,
        };
        // SCTs (RFC 6962 §3.3.1): only to a client that asked for them.
        let scts = match &certified {
            Some((c, _)) if e.contains(typ::SIGNED_CERTIFICATE_TIMESTAMP) && !rpk => c
                .sct_list()
                .filter(|(_, d)| d.tls13_certificate)
                .map(|(l, _)| l.to_vec()),
            _ => None,
        };
        let early = early_offered
            && resumed
                .as_ref()
                .is_some_and(|p| self.early_acceptable(p, suite, alpn.as_ref()));
        // Every callback that OpenSSL runs before the CertificateRequest has
        // run. An external PSK authenticates the client by itself.
        let (request_cert, client_type) = if resumed.as_ref().is_some_and(|p| p.external.is_some())
        {
            (request_cert, client_type)
        } else {
            let r = self.final_client_auth(resumed.as_ref().map(|p| &p.state), true)?;
            (r, client_type.filter(|_| r))
        };

        transcript.add(msg)?;
        // Early data secret: digest of the ClientHello.
        let early_secret = match (&resumed, early) {
            (Some(p), true) => Some(p.ks.client_early_traffic_secret(&transcript.current_hash()?)?),
            _ => None,
        };
        let (server_share, shared) =
            kx::respond_with(choice.group, client_share, self.config.parallelism)?;
        let (legacy, chosen) = self.wire_versions();
        let mut sh_ext = Extensions::new();
        sh_ext.push_with(typ::SUPPORTED_VERSIONS, |w| {
            w.u16(chosen);
            Ok(())
        })?;
        sh_ext.push_with(typ::KEY_SHARE, |w| {
            w.u16(choice.group.to_u16());
            w.vec(LenPrefix::U16, &server_share)
        })?;
        if let Some(p) = &resumed {
            sh_ext.push_with(typ::PRE_SHARED_KEY, |w| {
                w.u16(p.index);
                Ok(())
            })?;
        }
        // connection_id (RFC 9146 §3, RFC 9147 §9): DTLS, if accepted.
        if let Some(own) = self
            .core
            .answer_client_cid(ch.extensions.get(typ::CONNECTION_ID))?
        {
            sh_ext.push_with(typ::CONNECTION_ID, |w| w.vec(LenPrefix::U8, &own))?;
        }
        let mut rnd = [0u8; 32];
        crypto_core::rand::bytes(&mut rnd)?;
        let ech_inner = self.ech.as_ref().map(|e| e.inner_random);
        if ech_inner.is_some()
            && let Some(tail) = rnd.get_mut(32 - crate::ech::CONFIRMATION_LEN..)
        {
            tail.fill(0);
        }
        let mut sh = Vec::new();
        ServerHello {
            legacy_version: legacy,
            random: rnd,
            session_id: ch.session_id,
            cipher_suite: suite.to_u16(),
            compression_method: 0,
            extensions: sh_ext,
        }
        .encode(&mut sh)?;
        if let Some(ir) = ech_inner {
            // ECH acceptance: last 8 bytes of the random (§7.2).
            let th = transcript.hash_with(suite.hash(), &sh)?;
            let conf =
                crate::ech::confirmation(suite.hash(), &ir, b"ech accept confirmation", &th)?;
            sh.get_mut(30..38)
                .ok_or(Error::internal("ServerHello"))?
                .copy_from_slice(&conf);
        }
        // As sent (after the ECH confirmation).
        self.core.cold.server_random = *sh
            .get(6..)
            .and_then(<[u8]>::first_chunk)
            .ok_or(Error::internal("ServerHello"))?;
        self.core.send_handshake(&sh)?;
        transcript.add(&sh)?;
        // Compatibility (RFC 8446 §D.4): a single CCS, after the first
        // ServerHello or the HelloRetryRequest.
        if !ch.session_id.is_empty() && !self.hrr_sent {
            self.core.send_ccs();
        }

        let early_ks = match resumed {
            Some(p) if p.external.is_some() => {
                self.info.external_psk = p.external;
                p.ks
            }
            Some(p) => {
                self.info.resumed = true;
                self.info.peer_certs = p.state.peer_certs;
                p.ks
            }
            None => KeySchedule::for_mode(suite.hash(), None, self.core.is_dtls())?,
        };
        let ks = early_ks.into_handshake(shared.expose_secret())?;
        let th = transcript.current_hash()?;
        let (client_hs, server_hs) = ks.handshake_traffic_secrets(&th)?;
        self.core.log_secret(
            keylog::CLIENT_HANDSHAKE_TRAFFIC_SECRET,
            client_hs.expose_secret(),
        );
        self.core.log_secret(
            keylog::SERVER_HANDSHAKE_TRAFFIC_SECRET,
            server_hs.expose_secret(),
        );
        self.core.install_write(&server_hs, suite)?;
        let tls_early = early_secret.is_some() && self.core.quic.is_none();
        match &early_secret {
            Some(es) => {
                self.core
                    .log_secret(keylog::CLIENT_EARLY_TRAFFIC_SECRET, es.expose_secret());
                self.info.early_data = EarlyDataStatus::Accepted;
            }
            None if early_offered => {
                self.info.early_data = EarlyDataStatus::Rejected;
                if self.core.quic.is_none() {
                    self.core.skip_early = EARLY_SKIP_LIMIT;
                }
            }
            None => {}
        }
        if let (Some(es), true) = (&early_secret, tls_early) {
            // Reading under the early keys up to EndOfEarlyData.
            self.core
                .set_read(&TrafficKeys::derive(es, suite.aead())?)?;
            self.core.early_read =
                Some(usize::try_from(self.config.max_early_data).unwrap_or(usize::MAX));
        } else {
            self.core.install_read(&client_hs, suite)?;
            if let Some(es) = &early_secret {
                self.core.quic_zero_rtt_key(es, suite)?;
            }
        }
        if let Some(l) = peer_limit {
            // The inner content type counts towards the limit.
            self.core.max_fragment = usize::from(l).saturating_sub(1).min(1 << 14);
        }
        if let Some(l) = mfl {
            self.core.apply_max_fragment_length(l);
            self.info.max_fragment_length = Some(l);
        }
        self.info.suite = Some(suite);
        self.info.group = Some(choice.group);
        self.info.alpn.clone_from(&alpn);

        // EncryptedExtensions.
        let mut ee = Extensions::new();
        if self.server_name.is_some() {
            ee.push_empty(typ::SERVER_NAME)?;
        }
        if let Some(p) = &alpn {
            ee.push_with(typ::ALPN, |w| ext::write_alpn(w, &[p.as_slice()]))?;
        }
        if let Some(q) = self.core.quic.as_ref().filter(|q| !q.dtls) {
            ee.push_with(crate::quic::tls::TRANSPORT_PARAMETERS_EXT, |w| {
                w.bytes(&q.local_params);
                Ok(())
            })?;
        }
        if early_secret.is_some() {
            ee.push_empty(typ::EARLY_DATA)?;
        }
        if self.ech_status == crate::ech::EchStatus::Rejected {
            // Refusal: configurations to retry (§7.1).
            let configs = crate::ech::EchConfigList {
                configs: self
                    .config
                    .ech_keys
                    .iter()
                    .filter(|k| k.retry)
                    .map(|k| k.config.clone())
                    .collect(),
            };
            if !configs.configs.is_empty() {
                let list = configs.encode()?;
                ee.push_with(crate::ech::ECH_EXT, |w| {
                    w.bytes(&list);
                    Ok(())
                })?;
            }
        }
        if let Some(l) = mfl {
            ee.push_with(typ::MAX_FRAGMENT_LENGTH, |w| {
                w.u8(l.code());
                Ok(())
            })?;
        }
        if peer_limit.is_some() {
            let own = self
                .config
                .record_size_limit
                .unwrap_or(OWN_RECORD_SIZE_LIMIT);
            ee.push_with(typ::RECORD_SIZE_LIMIT, |w| {
                w.u16(own);
                Ok(())
            })?;
            // Inner content type included (RFC 8449 §4).
            self.core.max_recv_plaintext = usize::from(own).saturating_sub(1).min(1 << 14);
        }
        if let Some(t) = server_type {
            ee.push_with(typ::SERVER_CERTIFICATE_TYPE, |w| {
                w.u8(t.to_u8());
                Ok(())
            })?;
            self.info.server_cert_type = t;
        }
        if let Some(t) = client_type {
            ee.push_with(typ::CLIENT_CERTIFICATE_TYPE, |w| {
                w.u8(t.to_u8());
                Ok(())
            })?;
            self.info.client_cert_type = t;
        }
        if !ta_available.is_empty() {
            ee.push_with(crate::trust_anchors::TRUST_ANCHORS_EXT, |w| {
                crate::trust_anchors::write_list(w, &ta_available)
            })?;
        }
        let mut m = Vec::new();
        EncryptedExtensions { extensions: ee }.encode(&mut m)?;
        self.send_and_add(&mut transcript, &m)?;

        let Some((certified, scheme)) = certified else {
            // Resumption: neither CertificateRequest nor certificate.
            let flight = Flight {
                suite,
                ks,
                transcript,
                client_hs,
                server_hs,
                request_cert: false,
                to_sign: None,
                early: tls_early,
            };
            return self.finish_flight(flight, None);
        };

        // CertificateRequest.
        if request_cert {
            self.pha.cert_requests = self.pha.cert_requests.saturating_add(1);
            let mut cr_ext = Extensions::new();
            let list: Vec<u16> = self
                .config
                .client_schemes
                .iter()
                .map(|s| s.to_u16())
                .collect();
            cr_ext.push_with(typ::SIGNATURE_ALGORITHMS, |w| {
                ext::write_u16_list(w, LenPrefix::U16, &list)
            })?;
            if let Some(dc) = &self.config.client_dc_schemes {
                // RFC 9345 §4.1.2: client delegated credentials accepted.
                let dc: Vec<u16> = dc.iter().map(|s| s.to_u16()).collect();
                cr_ext.push_with(typ::DELEGATED_CREDENTIAL, |w| {
                    ext::write_u16_list(w, LenPrefix::U16, &dc)
                })?;
            }
            let names = &self.config.client_ca_names;
            if !names.is_empty() {
                cr_ext.push_with(typ::CERTIFICATE_AUTHORITIES, |w| {
                    w.nested(LenPrefix::U16, |w| ext::write_distinguished_names(w, names))
                })?;
            }
            if let Some(m) = &self.config.client_mtc {
                // Experimental (draft-ietf-tls-trust-anchor-ids-08 §5):
                // requested IDs for the client certificate.
                let ids = m.requested();
                cr_ext.push_with(crate::trust_anchors::TRUST_ANCHORS_EXT, |w| {
                    crate::trust_anchors::write_list(w, &ids)
                })?;
            }
            let mut m = Vec::new();
            CertificateRequest {
                context: &[],
                extensions: cr_ext,
            }
            .encode(&mut m)?;
            self.send_and_add(&mut transcript, &m)?;
        }

        // Certificate: the raw key alone (RFC 7250 §3), or the chain.
        let entries = if rpk {
            crate::sign::certificate_entries(&certified, true)
        } else {
            certified
                .chain()
                .iter()
                .enumerate()
                .map(|(i, d)| {
                    let mut x = Extensions::new();
                    if i == 0
                        && let Some(resp) = staple.as_deref()
                    {
                        x.push_with(typ::STATUS_REQUEST, |w| {
                            w.u8(1);
                            w.vec(LenPrefix::U24, resp)
                        })?;
                    }
                    if i == 0
                        && let Some(list) = scts.as_deref()
                    {
                        x.push_with(typ::SIGNED_CERTIFICATE_TIMESTAMP, |w| {
                            w.bytes(list);
                            Ok(())
                        })?;
                    }
                    if i == 0 && self.info.trust_anchor_matched {
                        // §5.5: the path matches the client's request.
                        x.push_empty(crate::trust_anchors::TRUST_ANCHORS_EXT)?;
                    }
                    if i == 0
                        && let Some((dc, _)) = &dc_used
                    {
                        x.push_with(typ::DELEGATED_CREDENTIAL, |w| {
                            w.bytes(dc);
                            Ok(())
                        })?;
                    }
                    Ok(CertificateEntry {
                        cert: d.as_slice(),
                        extensions: x,
                    })
                })
                .collect::<Result<Vec<_>, Error>>()?
        };
        let mut m = Vec::new();
        Certificate {
            context: &[],
            entries,
        }
        .encode(&mut m)?;
        self.send_and_add(&mut transcript, &m)?;

        // CertificateVerify: signature, possibly deferred.
        let th = transcript.current_hash()?;
        let content = tls13_signed_content(true, th.as_slice());
        self.info.local_signature = Some(scheme);
        let step = match &dc_used {
            Some(_) => {
                self.info.local_dc = true;
                certified
                    .delegated_for(
                        crate::delegated_credential::Role::Server,
                        dc_offer.as_deref(),
                        &schemes,
                        dc_now,
                    )
                    .ok_or(Error::internal("delegated credential vanished"))?
                    .key
                    .sign(scheme, &content)?
            }
            _ => certified.key().sign(scheme, &content)?,
        };
        let flight = Flight {
            suite,
            ks,
            transcript,
            client_hs,
            server_hs,
            request_cert,
            to_sign: Some((scheme, content)),
            early: false,
        };
        match step {
            Step::Ready(sig) => self.finish_flight(flight, Some(&sig)),
            Step::Deferred => Ok(State::Signing(Box::new(flight))),
        }
    }

    /// End of the first flight: `CertificateVerify` (signature `sig`, absent
    /// on resumption) and `Finished`, application write keys.
    fn finish_flight(&mut self, mut f: Flight, sig: Option<&[u8]>) -> Result<State, Error> {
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
            self.send_and_add(&mut f.transcript, &m)?;
        } else if f.to_sign.is_some() || sig.is_some() {
            return Err(Error::internal("expected signature absent"));
        }
        let th = f.transcript.current_hash()?;
        let vd = finished_verify_data(&f.server_hs, &th)?;
        let mut m = Vec::new();
        msgs::encode_finished(vd.expose_secret(), &mut m)?;
        self.send_and_add(&mut f.transcript, &m)?;

        let th_sf = f.transcript.current_hash()?;
        let ks = f.ks.into_master()?;
        let (client_ap, server_ap) = ks.application_traffic_secrets(&th_sf)?;
        let exporter = ks.exporter_master_secret(&th_sf)?;
        self.core.log_app_secrets(&client_ap, &server_ap, &exporter);
        self.info.exporter = Some(Exporter::Tls13(exporter));
        self.core.set_write_app(server_ap, f.suite.aead())?;

        let wait = Box::new(WaitClient {
            dc: None,
            suite: f.suite,
            ks,
            transcript: f.transcript,
            client_hs: f.client_hs,
            client_ap,
        });
        Ok(if f.early {
            State::EndOfEarlyData(wait)
        } else if f.request_cert {
            State::Certificate(wait)
        } else {
            State::Finished(wait)
        })
    }

    /// Ticket offered and accepted: index, state and schedule (Early
    /// stage); `None` for a full handshake.
    fn accept_psk(
        &self,
        ch: &ClientHello<'_>,
        msg: &[u8],
        transcript: &Transcript,
        suite: CipherSuite,
    ) -> Result<Option<AcceptedPsk>, Error> {
        let e = &ch.extensions;
        let Some(data) = e.get(typ::PRE_SHARED_KEY) else {
            return Ok(None);
        };
        let modes = ext::psk_modes(
            e.get(typ::PSK_KEY_EXCHANGE_MODES)
                .ok_or(missing("psk_key_exchange_modes absent"))?,
        )?;
        let offered = ext::pre_shared_key_client(data)?;
        let ticketer = self.config.ticketer.as_ref();
        let store = self.config.psk_store.as_ref();
        if (ticketer.is_none() && store.is_none()) || !modes.contains(&ext::PSK_DHE_KE) {
            // psk_ke alone (without key exchange): never selected.
            return Ok(None);
        }
        let mandatory = !self.config.client_auth_post_handshake
            && self
                .config
                .client_verifier
                .as_ref()
                .is_some_and(|v| v.mandatory());
        let now = (self.config.clock)();
        let alg = suite.hash();
        for (i, ((identity, age), binder)) in offered
            .identities
            .iter()
            .zip(&offered.binders)
            .enumerate()
            .take(MAX_PSK_TRIED)
        {
            let plain = match ticketer {
                Some(t) => t.decrypt_checked(identity)?,
                None => None,
            };
            let ticket = plain.and_then(|plain| ServerSessionState::decode(plain.expose_secret()));
            let Some(state) = ticket else {
                // External PSK: known identity, same hash function.
                let Some(psk) = store
                    .and_then(|s| s.find_for(identity, self.core.is_dtls()))
                    .filter(|p| p.hash() == alg)
                else {
                    continue;
                };
                let truncated = msg
                    .len()
                    .checked_sub(offered.binders_len)
                    .and_then(|n| msg.get(..n))
                    .ok_or(Error::decode("PSK binders outside the message"))?;
                let th = transcript.hash_with(alg, truncated)?;
                let ks = KeySchedule::for_mode(
                    alg,
                    Some(psk.secret.expose_secret()),
                    self.core.is_dtls(),
                )?;
                check_finished(&ks.binder_key_for(psk.kind())?, &th, binder).map_err(|_| {
                    Error::protocol(AlertDescription::DecryptError, "invalid PSK binder")
                })?;
                let index = u16::try_from(i).map_err(|_| Error::internal("indice PSK"))?;
                return Ok(Some(AcceptedPsk {
                    index,
                    state: ServerSessionState {
                        suite,
                        secret: crypto_core::secret::SecretBytes::from_slice(
                            psk.secret.expose_secret(),
                        ),
                        issued_ms: now,
                        age_add: 0,
                        lifetime: 0,
                        server_name: self.server_name.clone(),
                        peer_certs: Vec::new(),
                        max_early_data: 0,
                        alpn: None,
                        context: Vec::new(),
                        trust_generation: 0,
                    },
                    ks,
                    obfuscated_age: *age,
                    id: [0; 32],
                    external: Some(identity.to_vec()),
                }));
            };
            let fresh = now
                .checked_sub(state.issued_ms)
                .is_some_and(|age| age <= u64::from(state.lifetime) * 1000);
            if state.suite.version() != ProtocolVersion::Tls13
                || state.suite.hash() != alg
                || !fresh
                || state.server_name != self.server_name
                || (mandatory && state.peer_certs.is_empty())
                || !self.peer_chain_current(&state)
            {
                continue;
            }
            let truncated = msg
                .len()
                .checked_sub(offered.binders_len)
                .and_then(|n| msg.get(..n))
                .ok_or(Error::decode("PSK binders outside the message"))?;
            let th = transcript.hash_with(alg, truncated)?;
            let ks = KeySchedule::for_mode(
                alg,
                Some(state.secret.expose_secret()),
                self.core.is_dtls(),
            )?;
            check_finished(&ks.binder_key(false)?, &th, binder).map_err(|_| {
                Error::protocol(AlertDescription::DecryptError, "invalid PSK binder")
            })?;
            let index = u16::try_from(i).map_err(|_| Error::internal("indice PSK"))?;
            let mut id = [0u8; 32];
            crypto_core::digest::hash(
                crypto_core::digest::DigestAlgorithm::Sha256,
                identity,
                &mut id,
            )?;
            return Ok(Some(AcceptedPsk {
                index,
                state,
                ks,
                obfuscated_age: *age,
                id,
                external: None,
            }));
        }
        Ok(None)
    }

    /// Sends a `HelloRetryRequest` to `choice.group`.
    fn hello_retry(
        &mut self,
        ch: &ClientHello<'_>,
        choice: Choice<'_>,
        mut transcript: Transcript,
        msg: &[u8],
        cookie: Option<Vec<u8>>,
    ) -> Result<State, Error> {
        transcript.add(msg)?;
        transcript.rollup_for_hello_retry()?;
        let (legacy, chosen) = self.wire_versions();
        // Group requested only if the client did not supply a share for it.
        let group = choice.share.is_none().then_some(choice.group);
        let mut e = Extensions::new();
        e.push_with(typ::SUPPORTED_VERSIONS, |w| {
            w.u16(chosen);
            Ok(())
        })?;
        if let Some(g) = group {
            e.push_with(typ::KEY_SHARE, |w| {
                w.u16(g.to_u16());
                Ok(())
            })?;
        }
        if let Some(c) = &cookie {
            e.push_with(typ::COOKIE, |w| w.vec(LenPrefix::U16, c))?;
        }
        let ech_inner = self.ech.as_ref().map(|e| e.inner_random);
        if ech_inner.is_some() {
            // ECH confirmation, computed over the zeroed message (§7.2.1).
            e.push_with(crate::ech::ECH_EXT, |w| {
                w.bytes(&[0; crate::ech::CONFIRMATION_LEN]);
                Ok(())
            })?;
        }
        let mut hrr = Vec::new();
        ServerHello {
            legacy_version: legacy,
            random: HELLO_RETRY_RANDOM,
            session_id: ch.session_id,
            cipher_suite: choice.suite.to_u16(),
            compression_method: 0,
            extensions: e,
        }
        .encode(&mut hrr)?;
        if let Some(ir) = ech_inner {
            let alg = choice.suite.hash();
            let th = transcript.hash_with(alg, &hrr)?;
            let conf = crate::ech::confirmation(alg, &ir, b"hrr ech accept confirmation", &th)?;
            let at = hrr
                .len()
                .checked_sub(crate::ech::CONFIRMATION_LEN)
                .ok_or(Error::internal("HelloRetryRequest"))?;
            hrr.get_mut(at..)
                .ok_or(Error::internal("HelloRetryRequest"))?
                .copy_from_slice(&conf);
        }
        self.core.send_handshake(&hrr)?;
        transcript.add(&hrr)?;
        if !ch.session_id.is_empty() {
            self.core.send_ccs();
        }
        self.hrr_sent = true;
        Ok(State::ClientHello(Some(Box::new(Retried {
            suite: choice.suite,
            group,
            cookie,
            transcript,
        }))))
    }

    /// Certificate types of a full handshake (RFC 7250, module
    /// [`crate::rpk`]): `(server, client)` types to answer in
    /// `EncryptedExtensions` (TLS 1.3) or the `ServerHello` (TLS 1.2), `None` when the extension is not answered
    /// (X.509). `server_certificate_type`: server preference;
    /// `client_certificate_type`: client preference, answered only when a
    /// certificate is requested (`request_cert`).
    pub(crate) fn certificate_types(
        &self,
        e: &Extensions<'_>,
        request_cert: bool,
    ) -> Result<(Option<CertificateType>, Option<CertificateType>), Error> {
        let server = match (
            &self.config.server_cert_types,
            e.get(typ::SERVER_CERTIFICATE_TYPE),
        ) {
            (Some(own), Some(d)) => {
                let offered = crate::rpk::decode_offer(d)?;
                Some(
                    crate::rpk::reconcile(&crate::rpk::raw(own), &offered)
                        .ok_or(crate::rpk::no_common_type())?,
                )
            }
            _ => None,
        };
        let client = match (
            &self.config.client_cert_types,
            e.get(typ::CLIENT_CERTIFICATE_TYPE),
        ) {
            (Some(own), Some(d)) => {
                let offered = crate::rpk::decode_offer(d)?;
                match crate::rpk::reconcile(&offered, &crate::rpk::raw(own)) {
                    Some(t) if request_cert => Some(t),
                    // No certificate requested: nothing to answer.
                    _ if !request_cert => None,
                    _ => return Err(crate::rpk::no_common_type()),
                }
            }
            _ => None,
        };
        Ok((server, client))
    }

    /// Emits `m` and adds it to the transcript.
    fn send_and_add(&mut self, transcript: &mut Transcript, m: &[u8]) -> Result<(), Error> {
        self.core.send_handshake(m)?;
        transcript.add(m)
    }

    /// Client `Certificate`.
    fn client_certificate(
        &mut self,
        mut w: Box<WaitClient>,
        msg: &[u8],
        body: &[u8],
    ) -> Result<State, Error> {
        let verifier = self
            .config
            .client_verifier
            .clone()
            .ok_or(Error::internal("client verifier absent"))?;
        let cert = Certificate::decode(body)?;
        if !cert.context.is_empty() {
            return Err(Error::illegal("unexpected Certificate context"));
        }
        w.transcript.add(msg)?;
        let dc = crate::delegated_credential::from_entries(
            &cert.entries,
            self.config.client_dc_schemes.is_some(),
        )?;
        let Some((leaf, rest)) = cert.entries.split_first() else {
            if verifier.mandatory() {
                return Err(Error::certificate(
                    AlertDescription::CertificateRequired,
                    crate::CertificateError::Required,
                    "client certificate required",
                ));
            }
            return Ok(State::Finished(w));
        };
        for e in rest {
            e.extensions.check_only(&[])?;
        }
        let mut allowed = Vec::with_capacity(2);
        if dc.is_some() {
            allowed.push(typ::DELEGATED_CREDENTIAL);
        }
        if self.config.client_mtc.is_some() {
            allowed.push(crate::trust_anchors::TRUST_ANCHORS_EXT);
        }
        leaf.extensions.check_only(&allowed)?;
        if let Some(d) = leaf.extensions.get(crate::trust_anchors::TRUST_ANCHORS_EXT) {
            // §5.1: empty in the first CertificateEntry; §5.5: the path
            // matched our request.
            ext::expect_empty(d)?;
            self.info.client_trust_anchor_matched = true;
        }
        if self.info.client_cert_type == CertificateType::RawPublicKey {
            if dc.is_some() {
                return Err(Error::illegal("delegated credential with a raw public key"));
            }
            // RFC 7250 §3: a single entry, the SubjectPublicKeyInfo.
            if !rest.is_empty() {
                return Err(Error::illegal("several raw public keys"));
            }
            crate::rpk::parse_raw_public_key(leaf.cert)?;
            let step = verifier.verify_client_raw_public_key(leaf.cert)?;
            self.info.peer_rpk = Some(leaf.cert.to_vec());
            return Ok(match step {
                Step::Ready(()) => State::CertificateVerify(w),
                Step::Deferred => State::VerifyingClientCert(w),
            });
        }
        if let Some(m) = &self.config.client_mtc
            && crate::trust_anchors::is_mtc_certificate(leaf.cert)
        {
            // Experimental: Merkle Tree client certificate (draft-09 §7.2),
            // issued directly by the CA: the path is the end entity alone.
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
            m.verify_client(leaf.cert, (self.config.clock)() / 1000)?;
            self.info.peer_certs = vec![leaf.cert.to_vec()];
            self.info.peer_mtc = true;
            return Ok(State::CertificateVerify(w));
        }
        if let Some(m) = self
            .config
            .client_mtc
            .as_ref()
            .filter(|_| self.info.client_trust_anchor_matched)
        {
            // Experimental §5.5: the marked path must be complete and
            // ordered (opt-in), before the client verifier.
            let chain: Vec<&[u8]> = cert.entries.iter().map(|e| e.cert).collect();
            m.check_strict_path(&chain)?;
        }
        let intermediates: Vec<&[u8]> = rest.iter().map(|e| e.cert).collect();
        let step = verifier.verify_client_cert(leaf.cert, &intermediates)?;
        if let (Some(dc), Some(dc_schemes)) = (&dc, &self.config.client_dc_schemes) {
            // RFC 9345 §4.1.3 (after the chain checks).
            let accepted = crate::delegated_credential::Accepted {
                signature_algorithms: &self.config.client_schemes,
                dc_algorithms: dc_schemes,
            };
            w.dc = Some(crate::delegated_credential::verify(
                dc,
                crate::delegated_credential::Role::Client,
                leaf.cert,
                (self.config.clock)() / 1000,
                &accepted,
            )?);
            self.info.peer_dc = Some(dc.encode()?);
        }
        self.info.peer_certs = cert.entries.iter().map(|e| e.cert.to_vec()).collect();
        Ok(match step {
            Step::Ready(()) => State::CertificateVerify(w),
            Step::Deferred => State::VerifyingClientCert(w),
        })
    }

    /// Client `CertificateVerify`.
    fn client_certificate_verify(
        &mut self,
        mut w: Box<WaitClient>,
        msg: &[u8],
        body: &[u8],
    ) -> Result<State, Error> {
        let verifier = self
            .config
            .client_verifier
            .clone()
            .ok_or(Error::internal("client verifier absent"))?;
        let cv = CertificateVerify::decode(body)?;
        let th = w.transcript.current_hash()?;
        let content = tls13_signed_content(false, th.as_slice());
        if let Some(dc) = &w.dc {
            // RFC 9345 §4.1.3: signed by the credential key with its scheme.
            let scheme = crate::delegated_credential::verify_certificate_verify(
                dc,
                cv.scheme,
                &content,
                cv.signature,
            )?;
            self.info.peer_signature = Some(scheme);
            w.transcript.add(msg)?;
            return Ok(State::Finished(w));
        }
        let scheme = SignatureScheme::from_u16(cv.scheme)
            .filter(|s| self.config.client_schemes.contains(s))
            .ok_or(Error::illegal("signature scheme not offered"))?;
        if let Some(spki) = &self.info.peer_rpk {
            crate::sigs::verify_with_raw_public_key(spki, scheme, &content, cv.signature)?;
        } else {
            let leaf = self
                .info
                .peer_certs
                .first()
                .ok_or(Error::internal("client certificate absent"))?;
            if self.info.peer_mtc {
                // Not seen by the verifier: the subject key signs.
                crate::sigs::verify_with_certificate(leaf, scheme, &content, cv.signature)?;
            } else {
                verifier.verify_signature(leaf, scheme, &content, cv.signature)?;
            }
        }
        self.info.peer_signature = Some(scheme);
        w.transcript.add(msg)?;
        Ok(State::Finished(w))
    }

    /// Client `Finished`.
    fn client_finished(
        &mut self,
        mut w: WaitClient,
        msg: &[u8],
        body: &[u8],
    ) -> Result<State, Error> {
        let th = w.transcript.current_hash()?;
        check_finished(&w.client_hs, &th, body)?;
        w.transcript.add(msg)?;
        let th_cf = w.transcript.current_hash()?;
        let resumption = w.ks.resumption_master_secret(&th_cf)?;
        self.core.set_read_app(w.client_ap, w.suite.aead())?;
        self.core.ccs_allowed = false;
        self.send_tickets(w.suite, &resumption)?;
        self.info.resumption = Some(resumption);
        if self.pha.offered {
            // Handshake context of the post-handshake messages (§4.4).
            self.pha.base = Some(w.transcript);
        }
        Ok(State::Connected)
    }

    /// Issues the configured session tickets (at the end of the handshake,
    /// and again after each complete post-handshake authentication, as
    /// OpenSSL: the session of those carries the new peer chain). The
    /// `ticket_nonce`s stay unique on the connection (RFC 8446 §4.6.1).
    fn send_tickets(&mut self, suite: CipherSuite, resumption: &Secret) -> Result<(), Error> {
        let Some(ticketer) = self.config.ticketer.clone().filter(|_| self.tickets_wanted) else {
            return Ok(());
        };
        let lifetime = ticketer.lifetime().min(NewSessionTicket::MAX_LIFETIME);
        let now = (self.config.clock)();
        // 0-RTT advertised: size in TLS, 0xffffffff in QUIC (RFC 9001
        // §4.6.1).
        let max_early_data = match (&self.config.anti_replay, self.config.max_early_data) {
            (Some(_), m) if m > 0 && !self.core.is_dtls() => {
                if self.core.quic.is_some() {
                    u32::MAX
                } else {
                    m
                }
            }
            _ => 0,
        };
        let context = self
            .core
            .quic
            .as_ref()
            .map(|q| q.zero_rtt_context.clone())
            .unwrap_or_default();
        // After a resumption: as many as the ticketer decides.
        let count = if self.info.resumed {
            ticketer.tickets_after_resumption(true, self.config.ticket_count)
        } else {
            self.config.ticket_count
        };
        for _ in 0..count {
            let n = self.tickets_issued;
            self.tickets_issued = n.wrapping_add(1);
            // One byte while it suffices (as before any post-handshake
            // authentication), eight beyond.
            let nonce = match u8::try_from(n) {
                Ok(b) => vec![b],
                Err(_) => n.to_be_bytes().to_vec(),
            };
            let mut age_add = [0u8; 4];
            crypto_core::rand::bytes(&mut age_add)?;
            let age_add = u32::from_be_bytes(age_add);
            let state = ServerSessionState {
                suite,
                secret: SecretBytes::from_slice(
                    resumption_psk(resumption, &nonce)?.expose_secret(),
                ),
                issued_ms: now,
                age_add,
                lifetime,
                server_name: self.server_name.clone(),
                peer_certs: self.info.peer_certs.clone(),
                max_early_data,
                alpn: self.info.alpn.clone(),
                context: context.clone(),
                trust_generation: self.info.trust_generation,
            };
            let ticket = ticketer.encrypt(state.encode()?.expose_secret())?;
            if ticket.is_empty() || ticket.len() > 0xffff {
                // State too large (long client chain): no ticket.
                return Ok(());
            }
            let mut m = Vec::new();
            let mut extensions = Extensions::new();
            if max_early_data > 0 {
                extensions.push_with(typ::EARLY_DATA, |w| {
                    w.u32(max_early_data);
                    Ok(())
                })?;
            }
            NewSessionTicket {
                lifetime,
                age_add,
                nonce: &nonce,
                ticket: &ticket,
                extensions,
            }
            .encode(&mut m)?;
            self.core.send_handshake(&m)?;
        }
        Ok(())
    }
}

connection_api!(ServerConnection);
