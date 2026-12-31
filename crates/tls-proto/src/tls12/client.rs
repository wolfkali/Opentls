//! Hardened TLS 1.2 client (RFC 5246 §7.3, decisions.md §1.18).
//!
//! Takes over from [`ClientConnection`] on receiving a TLS 1.2
//! `ServerHello`. Checks (fail-closed):
//!
//! - TLS 1.2 enabled in the configuration; if TLS 1.3 is too,
//!   `DOWNGRD` sentinels refused (RFC 8446 §4.1.3); earlier versions
//!   refused;
//! - no TLS 1.2 after a `HelloRetryRequest`;
//! - TLS 1.2 suite offered; unsolicited extensions refused;
//!   *Extended Master Secret* required; empty `renegotiation_info`;
//!   `ec_point_formats` with the uncompressed format;
//! - `ServerKeyExchange`: classical named curve offered, point validated
//!   (`crypto-core`), scheme offered and matching the suite (`ECDSA` or
//!   `RSA`), signature verified over `client_random ‖ server_random ‖
//!   params`;
//! - server `Finished` only after its `change_cipher_spec`,
//!   compared in constant time; renegotiation refused (`HelloRequest`:
//!   `no_renegotiation` warning).
//!
//! Raw public keys (RFC 7250, module [`crate::rpk`]): certificate types
//! offered when configured and checked in the `ServerHello`; a raw server
//! key is verified by `verify_server_raw_public_key` and signs the
//! `ServerKeyExchange`; a raw client key answers a `CertificateRequest`.
//!
//! Resumption: a TLS 1.2 ticket ([`StoredSession`]) is offered in
//! `session_ticket`; resumption is recognised by the echo of the client's
//! random session identifier (RFC 5077 §3.4), and is accepted only for
//! the original suite, with the *Extended Master Secret*.
//!
//! Suspendable steps: verification of the server certificate (after the
//! optional `CertificateStatus`) and the `CertificateVerify` signature.

use crate::Error;
use crate::alert::{Alert, AlertDescription};
use crate::client::{ClientConnection, MAX_SESSIONS, State, WaitServerHello, version_refused};
use crate::codec::{LenPrefix, Reader};
use crate::conn::Exporter;
use crate::handshake::HandshakeType;
use crate::handshake::ext::{self, typ};
use crate::handshake::msgs::{self, CertificateVerify, ServerHello};
use crate::handshake::msgs12::{
    self, CERT_TYPE_ECDSA_SIGN, CERT_TYPE_RSA_SIGN, Certificate12, CertificateRequest12,
    NewSessionTicket12, ServerKeyExchange,
};
use crate::kx::{KeyShare, NamedGroup};
use crate::record::RecordCipher;
use crate::sigs::SignatureScheme;
use crate::step::{Completion, PendingOperation, Step, fatal};
use crate::suites::{CipherSuite, ProtocolVersion, Tls12Auth};
use crate::ticket::{DEFAULT_LIFETIME, StoredSession};
use crate::tls12::{
    Transcript12, check_verify_data, ems_required, master_secret, record_ciphers, verify_data,
};
use crypto_core::policy::exception::{self, Exception};
use crypto_core::secret::SecretBytes;
use std::sync::Arc;

/// TLS 1.2 handshake in progress, client side.
pub(crate) struct Hs12 {
    /// Negotiated suite.
    suite: CipherSuite,
    /// Transcript.
    transcript: Transcript12,
    /// Client random.
    client_random: [u8; 32],
    /// Server random.
    server_random: [u8; 32],
    /// `CertificateStatus` announced by the server.
    ocsp_expected: bool,
    /// `NewSessionTicket` announced by the server.
    ticket_expected: bool,
    /// Stapled OCSP response.
    ocsp: Option<Vec<u8>>,
    /// Server group and point (`ServerKeyExchange`).
    server_kx: Option<(NamedGroup, Vec<u8>)>,
    /// `CertificateRequest`: accepted types and schemes.
    cert_request: Option<CertRequest12>,
    /// Master secret.
    master: Option<SecretBytes>,
    /// Resumption: write protection, enabled after the server's
    /// `Finished`.
    pending_write: Option<RecordCipher>,
    /// Resumption in progress (original session).
    resumed: Option<Box<StoredSession>>,
    /// Ticket received: indicative lifetime and ticket.
    new_ticket: Option<(u32, Vec<u8>)>,
    /// Session identifier issued by the server (full handshake), kept for a
    /// resumption by identifier if no ticket arrives.
    server_session_id: Vec<u8>,
    /// Scheme and content to sign (`CertificateVerify`).
    to_sign: Option<(SignatureScheme, Vec<u8>)>,
}

/// TLS 1.2 client states.
pub(crate) enum State12 {
    /// Waiting for the server's `Certificate`.
    Certificate(Box<Hs12>),
    /// Waiting for `CertificateStatus` (or directly for
    /// `ServerKeyExchange`).
    StatusOrKeyExchange(Box<Hs12>),
    /// Deferred certificate verification; message to process afterwards.
    VerifyingCert(Box<Hs12>, Option<Vec<u8>>),
    /// Waiting for `ServerKeyExchange`.
    KeyExchange(Box<Hs12>),
    /// Waiting for `CertificateRequest` or `ServerHelloDone`.
    RequestOrDone(Box<Hs12>),
    /// Waiting for `ServerHelloDone` after a `CertificateRequest`.
    Done(Box<Hs12>),
    /// Deferred `CertificateVerify` signature.
    Signing(Box<Hs12>),
    /// Waiting for the announced `NewSessionTicket` or the server's `Finished`.
    TicketOrFinished(Box<Hs12>),
    /// Waiting for the server's `Finished`.
    Finished(Box<Hs12>),
}

impl State12 {
    /// Is a deferred operation expected?
    pub(crate) const fn is_suspended(&self) -> bool {
        matches!(self, Self::VerifyingCert(..) | Self::Signing(_))
    }

    /// Does the completion `c` match what is expected?
    pub(crate) const fn accepts(&self, c: &Completion) -> bool {
        matches!(
            (self, c),
            (Self::VerifyingCert(..), Completion::Verified(_))
                | (Self::Signing(_), Completion::Signed(_))
        )
    }

    /// Expected deferred operation.
    pub(crate) fn pending_op<'a>(
        &'a self,
        peer_certs: &'a [Vec<u8>],
        peer_rpk: Option<&'a [u8]>,
        server_name: &'a str,
    ) -> Option<PendingOperation<'a>> {
        match self {
            Self::VerifyingCert(..) if peer_rpk.is_some() => {
                Some(PendingOperation::VerifyServerRawPublicKey {
                    spki: peer_rpk?,
                    server_name,
                })
            }
            Self::VerifyingCert(h, _) => {
                let (leaf, rest) = peer_certs.split_first()?;
                Some(PendingOperation::VerifyServerCertificate {
                    end_entity: leaf,
                    intermediates: rest.iter().map(Vec::as_slice).collect(),
                    server_name,
                    ocsp_response: h.ocsp.as_deref(),
                })
            }
            Self::Signing(h) => {
                h.to_sign
                    .as_ref()
                    .map(|(scheme, message)| PendingOperation::Sign {
                        scheme: *scheme,
                        message,
                    })
            }
            _ => None,
        }
    }
}

/// Empty extension expected.
fn empty(d: &[u8]) -> Result<(), Error> {
    ext::expect_empty(d)
}

/// Server's TLS 1.2 `CertificateRequest`: certificate types, schemes
/// and named authorities (DER `Name`).
type CertRequest12 = (Vec<u8>, Vec<SignatureScheme>, Vec<Vec<u8>>);

impl ClientConnection {
    /// TLS 1.2 `ServerHello`: checks, then full handshake or
    /// resumption.
    pub(crate) fn server_hello12(
        &mut self,
        w: WaitServerHello,
        sh: &ServerHello<'_>,
        msg: &[u8],
    ) -> Result<State12, Error> {
        let cfg = Arc::clone(&self.config);
        let tail = sh.random.get(24..).unwrap_or_default();
        if cfg.versions.contains(&ProtocolVersion::Tls13)
            && (tail == msgs::DOWNGRADE_TLS12 || tail == msgs::DOWNGRADE_TLS11)
        {
            return Err(Error::illegal("version downgrade detected"));
        }
        if !cfg.versions.contains(&ProtocolVersion::Tls12) {
            return Err(version_refused("TLS 1.2"));
        }
        let wire = if self.core.is_dtls() {
            ProtocolVersion::DTLS12_WIRE
        } else {
            ProtocolVersion::TLS12_WIRE
        };
        if sh.legacy_version != wire {
            return Err(version_refused("SSL, TLS 1.0 and TLS 1.1"));
        }
        // Hardened TLS 1.2 / DTLS 1.2, explicitly allowed (decisions.md §1.18).
        exception::grant(Exception::Tls12Hardened);
        if w.retry_suite.is_some() {
            return Err(Error::illegal("TLS 1.2 after a HelloRetryRequest"));
        }
        if sh.compression_method != 0 {
            return Err(Error::illegal("compression chosen"));
        }
        let suite = CipherSuite::from_u16(sh.cipher_suite)
            .filter(|s| cfg.suites.contains(s) && s.version() == ProtocolVersion::Tls12)
            .ok_or(Error::illegal("suite not offered"))?;

        // Extensions: only what was offered.
        let e = &sh.extensions;
        let mut allowed = vec![
            typ::RENEGOTIATION_INFO,
            typ::EXTENDED_MASTER_SECRET,
            typ::EC_POINT_FORMATS,
            typ::SESSION_TICKET,
        ];
        if self.sent_sni {
            allowed.push(typ::SERVER_NAME);
        }
        if !cfg.alpn.is_empty() {
            allowed.push(typ::ALPN);
        }
        if cfg.request_ocsp {
            allowed.push(typ::STATUS_REQUEST);
        }
        if cfg.request_scts {
            allowed.push(typ::SIGNED_CERTIFICATE_TIMESTAMP);
        }
        let own_limit = cfg.record_size_limit.filter(|_| !self.core.is_quic());
        if own_limit.is_some() {
            allowed.push(typ::RECORD_SIZE_LIMIT);
        }
        let own_mfl = cfg.max_fragment_length.filter(|_| !self.core.is_quic());
        if own_mfl.is_some() {
            allowed.push(typ::MAX_FRAGMENT_LENGTH);
        }
        if self.core.offered_cid() {
            allowed.push(typ::CONNECTION_ID);
        }
        if cfg.client_cert_types.is_some() {
            allowed.push(typ::CLIENT_CERTIFICATE_TYPE);
        }
        if cfg.server_cert_types.is_some() {
            allowed.push(typ::SERVER_CERTIFICATE_TYPE);
        }
        e.check_only(&allowed)?;
        self.core.accept_peer_cid(e.get(typ::CONNECTION_ID))?;
        if let (Some(d), Some(own)) = (e.get(typ::MAX_FRAGMENT_LENGTH), own_mfl) {
            let got = crate::config::check_echoed_max_fragment_length(
                d,
                own,
                e.contains(typ::RECORD_SIZE_LIMIT),
            )?;
            self.core.apply_max_fragment_length(got);
            self.info.max_fragment_length = Some(got);
        }
        if let (Some(d), Some(own)) = (e.get(typ::RECORD_SIZE_LIMIT), own_limit) {
            // RFC 8449 §4: TLS 1.2 limits count the plaintext only.
            let peer = ext::record_size_limit(d)?;
            self.core.max_fragment = usize::from(peer).min(1 << 14);
            self.core.max_recv_plaintext = usize::from(own).min(1 << 14);
        }
        match e.get(typ::EXTENDED_MASTER_SECRET) {
            Some(d) => empty(d)?,
            None => return Err(ems_required()),
        }
        if let Some(d) = e.get(typ::RENEGOTIATION_INFO)
            && d != [0]
        {
            return Err(Error::protocol(
                AlertDescription::HandshakeFailure,
                "non-empty renegotiation_info",
            ));
        }
        if let Some(d) = e.get(typ::EC_POINT_FORMATS) {
            let mut r = Reader::new(d);
            let formats = r.bytes(LenPrefix::U8, 1, 0xff)?;
            r.finish()?;
            if !formats.contains(&0) {
                return Err(Error::illegal("uncompressed point format absent"));
            }
        }
        if let Some(d) = e.get(typ::SERVER_NAME) {
            empty(d)?;
        }
        if let Some(d) = e.get(typ::SESSION_TICKET) {
            empty(d)?;
        }
        if let Some(d) = e.get(typ::STATUS_REQUEST) {
            empty(d)?;
        }
        if let Some(d) = e.get(typ::SIGNED_CERTIFICATE_TIMESTAMP) {
            crate::ct::keep_list(&mut self.info, d)?;
        }
        if let Some(d) = e.get(typ::ALPN) {
            let list = ext::alpn(d)?;
            let [chosen] = list.as_slice() else {
                return Err(Error::illegal("ALPN: a single protocol expected"));
            };
            if !cfg.alpn.iter().any(|p| p.as_slice() == *chosen) {
                return Err(Error::illegal("ALPN: protocol not offered"));
            }
            self.info.alpn = Some(chosen.to_vec());
        }

        // Certificate types (RFC 7250 §4.2): one of the offered types.
        if let (Some(d), Some(offered)) =
            (e.get(typ::SERVER_CERTIFICATE_TYPE), &cfg.server_cert_types)
        {
            self.info.server_cert_type = crate::rpk::check_answer(d, offered)?;
        }
        if let (Some(d), Some(offered)) =
            (e.get(typ::CLIENT_CERTIFICATE_TYPE), &cfg.client_cert_types)
        {
            self.info.client_cert_type = crate::rpk::check_answer(d, offered)?;
        }

        // Resumption: echo of our random session identifier.
        let echoed = !sh.session_id.is_empty() && sh.session_id == w.session_id;
        let offer = w
            .offer
            .filter(|o| o.suite.version() == ProtocolVersion::Tls12);
        let resumed = match (echoed, offer) {
            (true, Some(o)) => {
                if o.suite != suite {
                    return Err(Error::illegal("suite differs from the resumed session"));
                }
                Some(o)
            }
            (true, None) => {
                return Err(Error::illegal("resumption of a session not offered"));
            }
            (false, _) => None,
        };

        let initial = w
            .transcript
            .buffered()
            .ok_or(Error::internal("ClientHello transcript"))?;
        let mut transcript =
            Transcript12::new(suite.hash(), initial, true, self.core.dtls12_seq())?;
        transcript.add(msg)?;
        self.core.enter_tls12();
        self.core.cold.server_random = sh.random;
        self.info.version = Some(ProtocolVersion::Tls12);
        self.info.suite = Some(suite);
        let mut h = Box::new(Hs12 {
            suite,
            transcript,
            client_random: w.random,
            server_random: sh.random,
            ocsp_expected: e.contains(typ::STATUS_REQUEST),
            ticket_expected: e.contains(typ::SESSION_TICKET),
            ocsp: None,
            server_kx: None,
            cert_request: None,
            master: None,
            pending_write: None,
            resumed: None,
            new_ticket: None,
            to_sign: None,
            server_session_id: if resumed.is_none() {
                sh.session_id.to_vec()
            } else {
                Vec::new()
            },
        });
        let Some(session) = resumed else {
            return Ok(State12::Certificate(h));
        };
        // Abbreviated resumption: keys from the original master secret; the server
        // sends [NewSessionTicket] CCS Finished.
        h.transcript.raw = None;
        let master = SecretBytes::from_slice(session.secret.expose_secret());
        self.core
            .log_secret(crate::keylog::CLIENT_RANDOM, master.expose_secret());
        let (client_w, server_w) =
            record_ciphers(suite, &master, &h.client_random, &h.server_random)?;
        self.core.set_pending_read(server_w);
        h.pending_write = Some(client_w);
        h.master = Some(master);
        self.info.resumed = true;
        self.info.peer_certs.clone_from(&session.peer_certs);
        self.info.peer_rpk.clone_from(&session.peer_rpk);
        if session.peer_rpk.is_some() {
            self.info.server_cert_type = crate::rpk::CertificateType::RawPublicKey;
        }
        h.resumed = Some(session);
        Ok(State12::TicketOrFinished(h))
    }

    /// TLS 1.2 handshake message.
    pub(crate) fn handle12(
        &mut self,
        state: State12,
        t: HandshakeType,
        msg: &[u8],
        body: &[u8],
    ) -> Result<State, Error> {
        let next = match (state, t) {
            (State12::Certificate(h), HandshakeType::Certificate) => {
                self.certificate12(h, msg, body)?
            }
            (State12::StatusOrKeyExchange(mut h), HandshakeType::CertificateStatus) => {
                h.ocsp = Some(msgs12::decode_certificate_status(body)?.to_vec());
                h.transcript.add(msg)?;
                self.verify_server(h, None)?
            }
            (State12::StatusOrKeyExchange(h), HandshakeType::ServerKeyExchange) => {
                // No CertificateStatus (allowed, RFC 6066 §8): verify
                // first, then process this message.
                self.verify_server(h, Some(msg.to_vec()))?
            }
            (State12::KeyExchange(h), HandshakeType::ServerKeyExchange) => {
                self.key_exchange12(h, msg, body)?
            }
            (State12::RequestOrDone(h), HandshakeType::CertificateRequest) => {
                self.certificate_request12(h, msg, body)?
            }
            (State12::RequestOrDone(h) | State12::Done(h), HandshakeType::ServerHelloDone) => {
                return self.server_hello_done(h, msg, body);
            }
            (State12::TicketOrFinished(h), HandshakeType::NewSessionTicket) => {
                self.new_session_ticket12(h, msg, body)?
            }
            (State12::TicketOrFinished(h) | State12::Finished(h), HandshakeType::Finished) => {
                return self.server_finished12(*h, msg, body);
            }
            _ => return Err(Error::unexpected("unexpected handshake message")),
        };
        Ok(State::Tls12(next))
    }

    /// Message received after the TLS 1.2 handshake: only a renegotiation
    /// request is expected, refused with a warning.
    pub(crate) fn connected12(&mut self, t: HandshakeType) -> Result<(), Error> {
        if t == HandshakeType::HelloRequest {
            return self
                .core
                .send_alert(Alert::warning(AlertDescription::NoRenegotiation));
        }
        Err(Error::unexpected("unexpected handshake message"))
    }

    /// Completes a deferred operation.
    pub(crate) fn complete12(&mut self, state: State12, c: Completion) -> Result<State, Error> {
        let next = match (state, c) {
            (State12::VerifyingCert(h, stash), Completion::Verified(r)) => {
                r.map_err(fatal)?;
                if self.info.peer_rpk.is_none() {
                    crate::ct::enforce(&self.config, &mut self.info, h.ocsp.as_deref())?;
                }
                match stash {
                    Some(m) => {
                        let body = m.get(4..).unwrap_or_default();
                        self.key_exchange12(h, &m, body)?
                    }
                    None => State12::KeyExchange(h),
                }
            }
            (State12::Signing(h), Completion::Signed(r)) => {
                let sig = r.map_err(fatal)?;
                self.finish_flight12(h, Some(&sig))?
            }
            _ => return Err(Error::internal("inconsistent deferred operation")),
        };
        Ok(State::Tls12(next))
    }

    /// Server `Certificate`.
    fn certificate12(
        &mut self,
        mut h: Box<Hs12>,
        msg: &[u8],
        body: &[u8],
    ) -> Result<State12, Error> {
        if self.info.server_cert_type == crate::rpk::CertificateType::RawPublicKey {
            // RFC 7250 §3: the SubjectPublicKeyInfo alone.
            let spki = msgs12::decode_raw_public_key_certificate(body)?
                .ok_or(Error::decode("server raw public key absent"))?;
            crate::rpk::parse_raw_public_key(spki)?;
            self.info.peer_rpk = Some(spki.to_vec());
        } else {
            let cert = Certificate12::decode(body)?;
            if cert.certs.is_empty() {
                return Err(Error::decode("server certificate absent"));
            }
            self.info.peer_certs = cert.certs.iter().map(|c| c.to_vec()).collect();
        }
        h.transcript.add(msg)?;
        if h.ocsp_expected {
            return Ok(State12::StatusOrKeyExchange(h));
        }
        self.verify_server(h, None)
    }

    /// Verifies the server's chain (possibly later), then processes
    /// `then` (an already received `ServerKeyExchange`) if there is one.
    fn verify_server(&mut self, h: Box<Hs12>, then: Option<Vec<u8>>) -> Result<State12, Error> {
        if let Some(spki) = &self.info.peer_rpk {
            // Raw public key (RFC 7250): no chain, no OCSP nor SCT.
            let step = self
                .config
                .verifier
                .verify_server_raw_public_key(spki, &self.server_name)?;
            return self.after_verify(h, step, then);
        }
        let (leaf, rest) = self
            .info
            .peer_certs
            .split_first()
            .ok_or(Error::internal("server certificate absent"))?;
        crate::verify::check_must_staple(leaf, self.config.request_ocsp, h.ocsp.is_some())?;
        let intermediates: Vec<&[u8]> = rest.iter().map(Vec::as_slice).collect();
        let step = self.config.verifier.verify_server_cert(
            leaf,
            &intermediates,
            &self.server_name,
            h.ocsp.as_deref(),
        )?;
        if step == Step::Ready(()) {
            crate::ct::enforce(&self.config, &mut self.info, h.ocsp.as_deref())?;
        }
        self.after_verify(h, step, then)
    }

    /// Continues after the verification of the server's identity (`step`).
    fn after_verify(
        &mut self,
        h: Box<Hs12>,
        step: Step<()>,
        then: Option<Vec<u8>>,
    ) -> Result<State12, Error> {
        match (step, then) {
            (Step::Ready(()), Some(m)) => {
                let body = m.get(4..).unwrap_or_default();
                self.key_exchange12(h, &m, body)
            }
            (Step::Ready(()), None) => Ok(State12::KeyExchange(h)),
            (Step::Deferred, then) => Ok(State12::VerifyingCert(h, then)),
        }
    }

    /// `ServerKeyExchange`: signed ECDHE parameters.
    fn key_exchange12(
        &mut self,
        mut h: Box<Hs12>,
        msg: &[u8],
        body: &[u8],
    ) -> Result<State12, Error> {
        let ske = ServerKeyExchange::decode(body)?;
        let group = NamedGroup::from_u16(ske.group)
            .filter(|g| !g.is_hybrid() && self.config.groups.contains(g))
            .ok_or(Error::illegal("group not offered"))?;
        let scheme = SignatureScheme::from_u16(ske.scheme)
            .filter(|s| {
                s.allowed_in_tls12()
                    && self.config.schemes.contains(s)
                    && s.tls12_auth() == h.suite.tls12_auth()
            })
            .ok_or(Error::illegal("signature scheme not offered"))?;
        let mut signed = Vec::with_capacity(64 + ske.params.len());
        signed.extend_from_slice(&h.client_random);
        signed.extend_from_slice(&h.server_random);
        signed.extend_from_slice(ske.params);
        if let Some(spki) = &self.info.peer_rpk {
            crate::sigs::verify_with_raw_public_key_tls12(spki, scheme, &signed, ske.signature)?;
        } else {
            let leaf = self
                .info
                .peer_certs
                .first()
                .ok_or(Error::internal("server certificate absent"))?;
            self.config
                .verifier
                .verify_signature_tls12(leaf, scheme, &signed, ske.signature)?;
        }
        self.info.peer_signature = Some(scheme);
        h.server_kx = Some((group, ske.public.to_vec()));
        self.info.group = Some(group);
        h.transcript.add(msg)?;
        Ok(State12::RequestOrDone(h))
    }

    /// `CertificateRequest`.
    fn certificate_request12(
        &mut self,
        mut h: Box<Hs12>,
        msg: &[u8],
        body: &[u8],
    ) -> Result<State12, Error> {
        let cr = CertificateRequest12::decode(body)?;
        let schemes = cr
            .schemes
            .iter()
            .filter_map(|v| SignatureScheme::from_u16(*v))
            .filter(|s| s.allowed_in_tls12())
            .collect();
        let authorities = ext::distinguished_names(cr.authorities)?
            .into_iter()
            .map(<[u8]>::to_vec)
            .collect();
        h.cert_request = Some((cr.types.to_vec(), schemes, authorities));
        h.transcript.add(msg)?;
        Ok(State12::Done(h))
    }

    /// `ServerHelloDone`: client's second flight.
    fn server_hello_done(
        &mut self,
        mut h: Box<Hs12>,
        msg: &[u8],
        body: &[u8],
    ) -> Result<State, Error> {
        if !body.is_empty() {
            return Err(Error::decode("non-empty ServerHelloDone"));
        }
        h.transcript.add(msg)?;
        // Client Certificate (empty if it has nothing suitable).
        let chosen = match h.cert_request.take() {
            Some((types, schemes, authorities)) => {
                self.info.peer_ca_names.clone_from(&authorities);
                let names: Vec<&[u8]> = authorities.iter().map(Vec::as_slice).collect();
                let candidates = crate::sign::client_candidates(&self.config, &names, &schemes)?;
                let rpk = self.info.client_cert_type == crate::rpk::CertificateType::RawPublicKey;
                let chosen = crate::sign::choose_client_cert(&candidates, &names, |c| {
                    // A key-only identity needs a raw public key (RFC 7250).
                    let s = c
                        .choose_scheme(&schemes)
                        .filter(|_| rpk || c.has_certificate())?;
                    let needed = match s.tls12_auth()? {
                        Tls12Auth::Ecdsa => CERT_TYPE_ECDSA_SIGN,
                        Tls12Auth::Rsa => CERT_TYPE_RSA_SIGN,
                    };
                    types.contains(&needed).then_some(s)
                });
                let mut m = Vec::new();
                if rpk {
                    let spki = chosen.as_ref().map(|(c, _)| c.spki());
                    msgs12::encode_raw_public_key_certificate(spki, &mut m)?;
                } else {
                    let certs = chosen
                        .as_ref()
                        .map(|(c, _)| c.chain().iter().map(Vec::as_slice).collect())
                        .unwrap_or_default();
                    Certificate12 { certs }.encode(&mut m)?;
                }
                self.core.send_handshake(&m)?;
                h.transcript.add(&m)?;
                chosen
            }
            None => None,
        };
        // ClientKeyExchange and master secret (EMS).
        let (group, server_point) = h
            .server_kx
            .take()
            .ok_or(Error::internal("ServerKeyExchange absent"))?;
        let share = KeyShare::generate(group)?;
        let mut m = Vec::new();
        msgs12::encode_client_key_exchange(share.public(), &mut m)?;
        let pre_master = share.complete(&server_point)?;
        self.core.send_handshake(&m)?;
        h.transcript.add(&m)?;
        let session_hash = h.transcript.current_hash()?;
        let master = master_secret(h.suite.hash(), pre_master.expose_secret(), &session_hash)?;
        self.core
            .log_secret(crate::keylog::CLIENT_RANDOM, master.expose_secret());
        h.master = Some(master);
        let raw = h.transcript.raw.take();
        let next = match chosen {
            Some((c, scheme)) => {
                let content = raw.ok_or(Error::internal("plaintext transcript"))?;
                self.info.local_signature = Some(scheme);
                let step = c.key().sign(scheme, &content)?;
                h.to_sign = Some((scheme, content));
                match step {
                    Step::Ready(sig) => self.finish_flight12(h, Some(&sig))?,
                    Step::Deferred => State12::Signing(h),
                }
            }
            None => self.finish_flight12(h, None)?,
        };
        Ok(State::Tls12(next))
    }

    /// End of the second flight: `CertificateVerify` (signature `sig`, if there
    /// is a certificate), `change_cipher_spec`, `Finished`.
    fn finish_flight12(&mut self, mut h: Box<Hs12>, sig: Option<&[u8]>) -> Result<State12, Error> {
        match (h.to_sign.take(), sig) {
            (Some((scheme, _)), Some(sig)) if !sig.is_empty() => {
                let mut m = Vec::new();
                CertificateVerify {
                    scheme: scheme.to_u16(),
                    signature: sig,
                }
                .encode(&mut m)?;
                self.core.send_handshake(&m)?;
                h.transcript.add(&m)?;
            }
            (None, None) => {}
            _ => return Err(Error::internal("expected signature absent")),
        }
        let master = h
            .master
            .as_ref()
            .ok_or(Error::internal("master secret absent"))?;
        let (client_w, server_w) =
            record_ciphers(h.suite, master, &h.client_random, &h.server_random)?;
        self.core.set_pending_read(server_w);
        self.core.change_write_cipher(client_w);
        let th = h.transcript.current_hash()?;
        let vd = verify_data(h.suite.hash(), master, true, &th)?;
        let mut m = Vec::new();
        msgs::encode_finished(vd.expose_secret(), &mut m)?;
        self.core.send_handshake(&m)?;
        h.transcript.add(&m)?;
        Ok(State12::TicketOrFinished(h))
    }

    /// `NewSessionTicket` (announced by the server), before its CCS.
    fn new_session_ticket12(
        &mut self,
        mut h: Box<Hs12>,
        msg: &[u8],
        body: &[u8],
    ) -> Result<State12, Error> {
        if !h.ticket_expected || self.core.take_ccs() {
            return Err(Error::unexpected("unexpected NewSessionTicket"));
        }
        let t = NewSessionTicket12::decode(body)?;
        if !t.ticket.is_empty() {
            h.new_ticket = Some((t.lifetime_hint, t.ticket.to_vec()));
        }
        h.transcript.add(msg)?;
        Ok(State12::Finished(h))
    }

    /// Server `Finished` (after its CCS); on resumption, the client's
    /// answer.
    fn server_finished12(&mut self, mut h: Hs12, msg: &[u8], body: &[u8]) -> Result<State, Error> {
        if !self.core.take_ccs() {
            return Err(Error::unexpected("Finished without change_cipher_spec"));
        }
        let master = h
            .master
            .take()
            .ok_or(Error::internal("master secret absent"))?;
        let th = h.transcript.current_hash()?;
        check_verify_data(h.suite.hash(), &master, false, &th, body)?;
        h.transcript.add(msg)?;
        if let Some(w) = h.pending_write.take() {
            // Resumption: client CCS and Finished.
            self.core.change_write_cipher(w);
            let th = h.transcript.current_hash()?;
            let vd = verify_data(h.suite.hash(), &master, true, &th)?;
            let mut m = Vec::new();
            msgs::encode_finished(vd.expose_secret(), &mut m)?;
            self.core.send_handshake(&m)?;
        }
        self.core.enable_app_data();
        let mut randoms = [0u8; 64];
        for (d, s) in randoms
            .iter_mut()
            .zip(h.client_random.iter().chain(&h.server_random))
        {
            *d = *s;
        }
        let by_id = (!h.server_session_id.is_empty())
            .then(|| (0, Vec::new()))
            .filter(|_| h.new_ticket.is_none());
        if let Some((hint, ticket)) = h.new_ticket.take().or(by_id) {
            let lifetime = match hint {
                0 => DEFAULT_LIFETIME,
                l => l.min(msgs::NewSessionTicket::MAX_LIFETIME),
            };
            let session = StoredSession {
                suite: h.suite,
                secret: SecretBytes::from_slice(master.expose_secret()),
                ticket,
                age_add: 0,
                lifetime,
                received_ms: (self.config.clock)(),
                server_name: self.server_name.clone(),
                alpn: self.info.alpn.clone(),
                peer_certs: self.info.peer_certs.clone(),
                peer_rpk: self.info.peer_rpk.clone(),
                max_early_data: 0,
                quic_params: None,
                trust_generation: self.info.trust_generation,
                session_id: core::mem::take(&mut h.server_session_id),
            };
            if self.sessions.len() >= MAX_SESSIONS {
                self.sessions.pop_front();
            }
            self.sessions.push_back(session);
        }
        self.info.exporter = Some(Exporter::Tls12 {
            master,
            alg: h.suite.hash(),
            randoms,
            extended_master_secret: true,
        });
        Ok(State::Connected)
    }
}
