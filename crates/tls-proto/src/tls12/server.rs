//! Hardened TLS 1.2 server (RFC 5246 §7.3, decisions.md §1.18).
//!
//! Taken over by [`ServerConnection`] when TLS 1.2 is negotiated.
//! Choice by server preference; fail-closed refusals:
//!
//! - *Extended Master Secret* absent (`handshake_failure`);
//! - `signature_algorithms` or `supported_groups` absent, or no common
//!   classical scheme or group (`handshake_failure`; never a fallback to
//!   SHA-1 or to a default curve);
//! - non-empty `renegotiation_info`, `ec_point_formats` without the
//!   uncompressed format;
//! - no common suite matching the certificate (`ECDSA` for ECDSA and
//!   EdDSA, `RSA` for RSA-PSS); the resolver sees only the schemes
//!   of an authentication for which a common suite exists.
//!
//! The `random` carries the `DOWNGRD\x01` sentinel when TLS 1.3 is also
//! enabled (RFC 8446 §4.1.3). Renegotiation refused: a `ClientHello`
//! after the handshake receives the `no_renegotiation` warning.
//!
//! Raw public keys (RFC 7250, module [`crate::rpk`]): certificate types
//! answered in the `ServerHello` (full handshakes), `Certificate` carrying
//! the `SubjectPublicKeyInfo` alone, client raw key checked by
//! `verify_client_raw_public_key` and its `CertificateVerify` with the key.
//!
//! Resumption: RFC 5077 ticket encrypted by the configuration's
//! [`Ticketer`](crate::ticket::Ticketer) (master secret, suite, SNI, client
//! certificates), accepted only for the same suite, if it has not expired,
//! carries the same SNI and client certificates if those are required, and
//! if the client sent a session identifier (echo of the resumption). A
//! ticket is issued when the client advertises `session_ticket`.
//!
//! Suspendable steps: `ServerKeyExchange` signature and verification
//! of the client certificate.

use crate::Error;
use crate::alert::{Alert, AlertDescription};
use crate::codec::{LenPrefix, Reader};
use crate::conn::Exporter;
use crate::handshake::HandshakeType;
use crate::handshake::ext::{self, Extensions, typ};
use crate::handshake::msgs::{self, CertificateVerify, ClientHello, ServerHello};
use crate::handshake::msgs12::{
    self, CERT_TYPE_ECDSA_SIGN, CERT_TYPE_RSA_SIGN, Certificate12, CertificateRequest12,
    NewSessionTicket12, ServerKeyExchange,
};
use crate::hooks::ReconfigureStage;
use crate::kx::{KeyShare, NamedGroup};
use crate::record::RecordCipher;
use crate::rpk::CertificateType;
use crate::server::{ServerConnection, State, no_common};
use crate::sign::CertifiedKey;
use crate::sigs::SignatureScheme;
use crate::step::{Completion, PendingOperation, Step, fatal};
use crate::suites::{CipherSuite, ProtocolVersion, Tls12Auth};
use crate::ticket::ServerSessionState;
use crate::tls12::{
    Transcript12, check_verify_data, ems_required, master_secret, record_ciphers, verify_data,
};
use crypto_core::policy::exception::{self, Exception};
use crypto_core::secret::SecretBytes;
use std::sync::Arc;

/// Record limit advertised in TLS 1.2 (plaintext only, RFC 8449 §4).
const OWN_RECORD_SIZE_LIMIT: u16 = 0x4000;

/// TLS 1.2 handshake in progress, server side.
pub(crate) struct Srv12 {
    /// Suite.
    suite: CipherSuite,
    /// Transcript.
    transcript: Transcript12,
    /// Client random.
    client_random: [u8; 32],
    /// Server random.
    server_random: [u8; 32],
    /// Server ephemeral share.
    ephemeral: Option<KeyShare>,
    /// Encoded ECDHE parameters and signature scheme.
    params: Vec<u8>,
    /// Scheme and signed content (`ServerKeyExchange`).
    to_sign: Option<(SignatureScheme, Vec<u8>)>,
    /// `CertificateRequest` sent.
    request_cert: bool,
    /// The client presented a certificate.
    client_cert: bool,
    /// Issue a ticket.
    send_ticket: bool,
    /// Master secret.
    master: Option<SecretBytes>,
    /// Prepared write protection (full handshake).
    pending_write: Option<RecordCipher>,
    /// Resumed session.
    resumed: bool,
    /// Session identifier issued (full handshake without a ticket, session
    /// store configured): the state is stored under it at the end.
    new_session_id: Option<[u8; crate::ticket::SESSION_ID_LEN]>,
}

/// TLS 1.2 server states.
pub(crate) enum State12 {
    /// Deferred `ServerKeyExchange` signature.
    Signing(Box<Srv12>),
    /// Waiting for the client's `Certificate`.
    Certificate(Box<Srv12>),
    /// Deferred verification of the client certificate.
    VerifyingClientCert(Box<Srv12>),
    /// Waiting for `ClientKeyExchange`.
    KeyExchange(Box<Srv12>),
    /// Waiting for the client's `CertificateVerify`.
    CertificateVerify(Box<Srv12>),
    /// Waiting for the client's `Finished` (after its CCS).
    Finished(Box<Srv12>),
}

impl State12 {
    /// Is a deferred operation expected?
    pub(crate) const fn is_suspended(&self) -> bool {
        matches!(self, Self::Signing(_) | Self::VerifyingClientCert(_))
    }

    /// Does the completion `c` match what is expected?
    pub(crate) const fn accepts(&self, c: &Completion) -> bool {
        matches!(
            (self, c),
            (Self::Signing(_), Completion::Signed(_))
                | (Self::VerifyingClientCert(_), Completion::Verified(_))
        )
    }

    /// Expected deferred operation.
    pub(crate) fn pending_op<'a>(
        &'a self,
        peer_certs: &'a [Vec<u8>],
        peer_rpk: Option<&'a [u8]>,
    ) -> Option<PendingOperation<'a>> {
        match self {
            Self::Signing(h) => {
                h.to_sign
                    .as_ref()
                    .map(|(scheme, message)| PendingOperation::Sign {
                        scheme: *scheme,
                        message,
                    })
            }
            Self::VerifyingClientCert(_) if peer_rpk.is_some() => {
                Some(PendingOperation::VerifyClientRawPublicKey { spki: peer_rpk? })
            }
            Self::VerifyingClientCert(_) => {
                let (leaf, rest) = peer_certs.split_first()?;
                Some(PendingOperation::VerifyClientCertificate {
                    end_entity: leaf,
                    intermediates: rest.iter().map(Vec::as_slice).collect(),
                })
            }
            _ => None,
        }
    }
}

/// TLS 1.2 schemes requested from the client (`CertificateRequest`).
fn requested_schemes(config: &crate::config::ServerConfig) -> Vec<SignatureScheme> {
    config
        .client_schemes
        .iter()
        .copied()
        .filter(|s| s.allowed_in_tls12())
        .collect()
}

/// Full handshake parameters.
struct Full {
    /// Certificate and signature scheme.
    certified: Arc<CertifiedKey>,
    /// Scheme.
    scheme: SignatureScheme,
    /// ECDHE group.
    group: NamedGroup,
}

impl ServerConnection {
    /// `ClientHello` negotiated in TLS 1.2.
    pub(crate) fn client_hello12(
        &mut self,
        ch: &ClientHello<'_>,
        msg: &[u8],
    ) -> Result<State12, Error> {
        // Hardened TLS 1.2 / DTLS 1.2, explicitly allowed (decisions.md §1.18).
        exception::grant(Exception::Tls12Hardened);
        let cfg = Arc::clone(&self.config);
        let e = &ch.extensions;
        match e.get(typ::EXTENDED_MASTER_SECRET) {
            Some(d) => ext::expect_empty(d)?,
            None => return Err(ems_required()),
        }
        let reneg = e.get(typ::RENEGOTIATION_INFO);
        if reneg.is_some_and(|d| d != [0]) {
            return Err(no_common("non-empty renegotiation_info"));
        }
        // RFC 5746: empty extension or TLS_EMPTY_RENEGOTIATION_INFO_SCSV.
        let secure_reneg = reneg.is_some() || ch.cipher_suites.contains(&0x00ff);
        let point_formats = e.get(typ::EC_POINT_FORMATS);
        if let Some(d) = point_formats {
            let mut r = Reader::new(d);
            let f = r.bytes(LenPrefix::U8, 1, 0xff)?;
            r.finish()?;
            if !f.contains(&0) {
                return Err(Error::illegal("uncompressed point format absent"));
            }
        }
        let offered: Vec<SignatureScheme> = ext::u16_list(
            e.get(typ::SIGNATURE_ALGORITHMS)
                .ok_or(no_common("signature_algorithms absent (SHA-1 refused)"))?,
            LenPrefix::U16,
        )?
        .into_iter()
        .filter_map(SignatureScheme::from_u16)
        .collect();
        let schemes: Vec<SignatureScheme> = offered
            .iter()
            .copied()
            .filter(|s| s.allowed_in_tls12())
            .collect();
        // Kept for spontaneous exported authenticators (RFC 9261 §5.2.2:
        // TLS 1.3 schemes of the ClientHello, whatever the version).
        self.info.exported_auth.client_hello_schemes = offered;
        let client_groups = ext::u16_list(
            e.get(typ::SUPPORTED_GROUPS)
                .ok_or(no_common("supported_groups absent"))?,
            LenPrefix::U16,
        )?;
        let group = cfg
            .groups
            .iter()
            .copied()
            .find(|g| !g.is_hybrid() && client_groups.contains(&g.to_u16()))
            .ok_or(no_common("no common group"))?;
        let candidates: Vec<CipherSuite> = cfg
            .common_suites(&ch.cipher_suites)
            .into_iter()
            .filter(|s| s.version() == ProtocolVersion::Tls12)
            .collect();
        if candidates.is_empty() {
            return Err(no_common("no common suite"));
        }
        let ticket_ext = e.get(typ::SESSION_TICKET).filter(|_| cfg.tls12_tickets);
        let send_ticket = ticket_ext.is_some() && cfg.ticketer.is_some();

        // Ticket resumption, otherwise full handshake.
        let resumed = match ticket_ext {
            Some(t) if !t.is_empty() && !ch.session_id.is_empty() => {
                self.accept_ticket12(t, &candidates)?
            }
            _ => None,
        };
        // Otherwise resumption by session identifier (RFC 5246 §7.4.1.2).
        let resumed = match (resumed, &cfg.session_store) {
            (None, Some(store)) if !ch.session_id.is_empty() => store
                .find(ch.session_id)
                .and_then(|plain| self.accept_state12(plain.expose_secret(), &candidates)),
            (r, _) => r,
        };
        // Resumption by ticket: a new ticket only if the ticketer renews it.
        let send_ticket = send_ticket
            && (resumed.is_none()
                || cfg
                    .ticketer
                    .as_ref()
                    .is_some_and(|t| t.tickets_after_resumption(false, 1) > 0));
        // New identifier: full handshake without a ticket, store configured.
        let new_session_id = if resumed.is_none() && !send_ticket && cfg.session_store.is_some() {
            let mut id = [0u8; crate::ticket::SESSION_ID_LEN];
            crypto_core::rand::bytes(&mut id)?;
            Some(id)
        } else {
            None
        };
        // Certificate types (RFC 7250 §4.2), full handshake only: answered
        // in the ServerHello.
        let request_cert = resumed.is_none() && cfg.client_verifier.is_some();
        let (server_type, client_type) = if resumed.is_none() {
            self.certificate_types(e, request_cert)?
        } else {
            (None, None)
        };
        let rpk = server_type == Some(CertificateType::RawPublicKey);
        let (suite, full) = match &resumed {
            Some(state) => (state.suite, None),
            None => {
                let auths: Vec<Tls12Auth> =
                    candidates.iter().filter_map(|s| s.tls12_auth()).collect();
                let usable: Vec<SignatureScheme> = schemes
                    .iter()
                    .copied()
                    .filter(|s| s.tls12_auth().is_some_and(|a| auths.contains(&a)))
                    .collect();
                let certified = cfg
                    .resolver
                    .resolve_checked(self.server_name.as_deref(), &usable)?;
                if !rpk && !certified.has_certificate() {
                    // Raw key alone and X.509 negotiated.
                    return Err(no_common("no certificate for this client"));
                }
                let scheme = certified
                    .choose_scheme(&usable)
                    .ok_or(no_common("no common signature scheme"))?;
                let auth = scheme.tls12_auth();
                let suite = candidates
                    .iter()
                    .copied()
                    .find(|s| s.tls12_auth() == auth)
                    .ok_or(no_common("no suite for this certificate"))?;
                (
                    suite,
                    Some(Full {
                        certified,
                        scheme,
                        group,
                    }),
                )
            }
        };

        // Settings changed by a server name callback: the client
        // certificate request and ALPN follow them.
        let cfg = if full.is_some() {
            self.reconfigure(ReconfigureStage::Certificate)?;
            Arc::clone(&self.config)
        } else {
            cfg
        };
        // ALPN (renegotiated on each handshake).
        let alpn = match e.get(typ::ALPN) {
            Some(d) => crate::config::choose_alpn(&cfg, &ext::alpn(d)?)?,
            None => None,
        };
        let peer_limit = e
            .get(typ::RECORD_SIZE_LIMIT)
            .map(ext::record_size_limit)
            .transpose()?;
        // max_fragment_length (RFC 6066 §4), unless record_size_limit is
        // present (RFC 8449 §5); TLS and DTLS 1.2 (applied by the DTLS
        // record layer, `dtls`).
        let mfl = crate::config::requested_max_fragment_length(e)?;
        let staple = match &full {
            Some(f) if e.contains(typ::STATUS_REQUEST) && !rpk => {
                f.certified.staple(cfg.ocsp_responder.as_deref())?
            }
            _ => None,
        };
        // Every callback that OpenSSL runs before the CertificateRequest has
        // run.
        let request_cert = self.final_client_auth(resumed.as_ref(), false)?;
        let client_type = client_type.filter(|_| request_cert);
        let cfg = Arc::clone(&self.config);

        // ServerHello.
        let mut random = [0u8; 32];
        crypto_core::rand::bytes(&mut random)?;
        if cfg.versions.contains(&ProtocolVersion::Tls13)
            && let Some(tail) = random.get_mut(24..)
        {
            tail.copy_from_slice(&msgs::DOWNGRADE_TLS12);
        }
        let mut x = Extensions::new();
        if secure_reneg {
            x.push_with(typ::RENEGOTIATION_INFO, |w| w.vec(LenPrefix::U8, &[]))?;
        }
        x.push_empty(typ::EXTENDED_MASTER_SECRET)?;
        if point_formats.is_some() {
            x.push_with(typ::EC_POINT_FORMATS, |w| w.vec(LenPrefix::U8, &[0]))?;
        }
        if send_ticket {
            x.push_empty(typ::SESSION_TICKET)?;
        }
        if full.is_some() && self.server_name.is_some() {
            x.push_empty(typ::SERVER_NAME)?;
        }
        if let Some(p) = &alpn {
            x.push_with(typ::ALPN, |w| ext::write_alpn(w, &[p.as_slice()]))?;
        }
        if staple.is_some() {
            x.push_empty(typ::STATUS_REQUEST)?;
        }
        // SCTs (RFC 6962 §3.3.1): full handshakes only, if requested.
        if let Some(f) = &full
            && !rpk
            && e.contains(typ::SIGNED_CERTIFICATE_TIMESTAMP)
            && let Some((list, d)) = f.certified.sct_list()
            && d.tls12_server_hello
        {
            x.push_with(typ::SIGNED_CERTIFICATE_TIMESTAMP, |w| {
                w.bytes(list);
                Ok(())
            })?;
        }
        let own_limit = cfg.record_size_limit.unwrap_or(OWN_RECORD_SIZE_LIMIT);
        if peer_limit.is_some() {
            x.push_with(typ::RECORD_SIZE_LIMIT, |w| {
                w.u16(own_limit);
                Ok(())
            })?;
        }
        if let Some(l) = mfl {
            x.push_with(typ::MAX_FRAGMENT_LENGTH, |w| {
                w.u8(l.code());
                Ok(())
            })?;
        }
        if let Some(t) = server_type {
            x.push_with(typ::SERVER_CERTIFICATE_TYPE, |w| {
                w.u8(t.to_u8());
                Ok(())
            })?;
            self.info.server_cert_type = t;
        }
        if let Some(t) = client_type {
            x.push_with(typ::CLIENT_CERTIFICATE_TYPE, |w| {
                w.u8(t.to_u8());
                Ok(())
            })?;
            self.info.client_cert_type = t;
        }
        // connection_id (RFC 9146 §3): DTLS 1.2, if accepted.
        if let Some(own) = self.core.answer_client_cid(e.get(typ::CONNECTION_ID))? {
            x.push_with(typ::CONNECTION_ID, |w| w.vec(LenPrefix::U8, &own))?;
        }
        let mut sh = Vec::new();
        ServerHello {
            legacy_version: if self.core.is_dtls() {
                ProtocolVersion::DTLS12_WIRE
            } else {
                ProtocolVersion::TLS12_WIRE
            },
            random,
            session_id: match (&resumed, &new_session_id) {
                (Some(_), _) => ch.session_id,
                (None, Some(id)) => id,
                (None, None) => &[],
            },
            cipher_suite: suite.to_u16(),
            compression_method: 0,
            extensions: x,
        }
        .encode(&mut sh)?;
        self.core.enter_tls12();
        self.core.cold.server_random = random;
        self.core.send_handshake(&sh)?;
        if let Some(l) = peer_limit {
            self.core.max_fragment = usize::from(l).min(1 << 14);
            self.core.max_recv_plaintext = usize::from(own_limit).min(1 << 14);
        }
        if let Some(l) = mfl {
            self.core.apply_max_fragment_length(l);
            self.info.max_fragment_length = Some(l);
        }
        self.info.version = Some(ProtocolVersion::Tls12);
        self.info.suite = Some(suite);
        self.info.alpn = alpn;

        let mut transcript =
            Transcript12::new(suite.hash(), msg, request_cert, self.core.dtls12_seq())?;
        transcript.add(&sh)?;
        let mut h = Box::new(Srv12 {
            suite,
            transcript,
            client_random: ch.random,
            server_random: random,
            ephemeral: None,
            params: Vec::new(),
            to_sign: None,
            request_cert,
            client_cert: false,
            send_ticket,
            master: None,
            pending_write: None,
            resumed: false,
            new_session_id,
        });

        let Some(full) = full else {
            // Abbreviated resumption: [NewSessionTicket] CCS Finished.
            let state = resumed.ok_or(Error::internal("resumed session"))?;
            self.info.resumed = true;
            self.info.peer_certs = state.peer_certs;
            h.resumed = true;
            h.master = Some(state.secret);
            self.server_finish12(&mut h)?;
            return Ok(State12::Finished(h));
        };

        // Certificate (the chain, or the raw key alone: RFC 7250 §3),
        // [CertificateStatus], ServerKeyExchange (signed).
        let mut m = Vec::new();
        if rpk {
            msgs12::encode_raw_public_key_certificate(Some(full.certified.spki()), &mut m)?;
        } else {
            Certificate12 {
                certs: full.certified.chain().iter().map(Vec::as_slice).collect(),
            }
            .encode(&mut m)?;
        }
        self.send12(&mut h, &m)?;
        if let Some(resp) = staple.as_deref() {
            let mut m = Vec::new();
            msgs12::encode_certificate_status(resp, &mut m)?;
            self.send12(&mut h, &m)?;
        }
        let share = KeyShare::generate(full.group)?;
        h.params = msgs12::encode_ecdh_params(full.group.to_u16(), share.public())?;
        h.ephemeral = Some(share);
        self.info.group = Some(full.group);
        let mut signed = Vec::with_capacity(64 + h.params.len());
        signed.extend_from_slice(&h.client_random);
        signed.extend_from_slice(&h.server_random);
        signed.extend_from_slice(&h.params);
        self.info.local_signature = Some(full.scheme);
        let step = full.certified.key().sign(full.scheme, &signed)?;
        h.to_sign = Some((full.scheme, signed));
        match step {
            Step::Ready(sig) => self.finish_hello12(h, &sig),
            Step::Deferred => Ok(State12::Signing(h)),
        }
    }

    /// TLS 1.2 ticket offered and accepted (decrypted state).
    fn accept_ticket12(
        &self,
        ticket: &[u8],
        candidates: &[CipherSuite],
    ) -> Result<Option<ServerSessionState>, Error> {
        let Some(ticketer) = self.config.ticketer.as_ref() else {
            return Ok(None);
        };
        let Some(plain) = ticketer.decrypt_checked(ticket)? else {
            return Ok(None);
        };
        Ok(self.accept_state12(plain.expose_secret(), candidates))
    }

    /// Session state (ticket or session identifier) acceptable for a
    /// resumption.
    fn accept_state12(
        &self,
        plain: &[u8],
        candidates: &[CipherSuite],
    ) -> Option<ServerSessionState> {
        let state = ServerSessionState::decode(plain)?;
        let now = (self.config.clock)();
        let fresh = now
            .checked_sub(state.issued_ms)
            .is_some_and(|age| age <= u64::from(state.lifetime) * 1000);
        let mandatory = self
            .config
            .client_verifier
            .as_ref()
            .is_some_and(|v| v.mandatory());
        let ok = state.suite.version() == ProtocolVersion::Tls12
            && candidates.contains(&state.suite)
            && fresh
            && state.server_name == self.server_name
            && !(mandatory && state.peer_certs.is_empty())
            && self.peer_chain_current(&state);
        ok.then_some(state)
    }

    /// Emits `m` and adds it to the transcript.
    fn send12(&mut self, h: &mut Srv12, m: &[u8]) -> Result<(), Error> {
        self.core.send_handshake(m)?;
        h.transcript.add(m)
    }

    /// End of the first flight: `ServerKeyExchange` (signature `sig`),
    /// optional `CertificateRequest`, `ServerHelloDone`.
    fn finish_hello12(&mut self, mut h: Box<Srv12>, sig: &[u8]) -> Result<State12, Error> {
        let (scheme, _) = h
            .to_sign
            .take()
            .ok_or(Error::internal("expected signature absent"))?;
        if sig.is_empty() {
            return Err(Error::internal("empty signature"));
        }
        let mut m = Vec::new();
        ServerKeyExchange::encode(&h.params, scheme.to_u16(), sig, &mut m)?;
        self.send12(&mut h, &m)?;
        if h.request_cert {
            let list: Vec<u16> = requested_schemes(&self.config)
                .iter()
                .map(|s| s.to_u16())
                .collect();
            let mut names = Vec::new();
            ext::write_distinguished_names(
                &mut crate::codec::Writer::new(&mut names),
                &self.config.client_ca_names,
            )?;
            let mut m = Vec::new();
            CertificateRequest12 {
                types: &[CERT_TYPE_ECDSA_SIGN, CERT_TYPE_RSA_SIGN],
                schemes: list,
                authorities: &names,
            }
            .encode(&mut m)?;
            self.send12(&mut h, &m)?;
        }
        let mut m = Vec::new();
        msgs12::encode_server_hello_done(&mut m)?;
        self.send12(&mut h, &m)?;
        Ok(if h.request_cert {
            State12::Certificate(h)
        } else {
            State12::KeyExchange(h)
        })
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
                self.client_certificate12(h, msg, body)?
            }
            (State12::KeyExchange(h), HandshakeType::ClientKeyExchange) => {
                self.client_key_exchange12(h, msg, body)?
            }
            (State12::CertificateVerify(h), HandshakeType::CertificateVerify) => {
                self.client_certificate_verify12(h, msg, body)?
            }
            (State12::Finished(h), HandshakeType::Finished) => {
                return self.client_finished12(*h, msg, body);
            }
            _ => return Err(Error::unexpected("unexpected handshake message")),
        };
        Ok(State::Tls12(next))
    }

    /// Message received after the TLS 1.2 handshake: a `ClientHello`
    /// (renegotiation) receives the `no_renegotiation` warning.
    pub(crate) fn connected12(&mut self, t: HandshakeType) -> Result<(), Error> {
        if t == HandshakeType::ClientHello {
            return self
                .core
                .send_alert(Alert::warning(AlertDescription::NoRenegotiation));
        }
        Err(Error::unexpected("unexpected handshake message"))
    }

    /// Completes a deferred operation.
    pub(crate) fn complete12(&mut self, state: State12, c: Completion) -> Result<State, Error> {
        let next = match (state, c) {
            (State12::Signing(h), Completion::Signed(r)) => {
                let sig = r.map_err(fatal)?;
                self.finish_hello12(h, &sig)?
            }
            (State12::VerifyingClientCert(h), Completion::Verified(r)) => {
                r.map_err(fatal)?;
                State12::KeyExchange(h)
            }
            _ => return Err(Error::internal("inconsistent deferred operation")),
        };
        Ok(State::Tls12(next))
    }

    /// Client `Certificate`.
    fn client_certificate12(
        &mut self,
        mut h: Box<Srv12>,
        msg: &[u8],
        body: &[u8],
    ) -> Result<State12, Error> {
        let verifier = self
            .config
            .client_verifier
            .clone()
            .ok_or(Error::internal("client verifier absent"))?;
        if self.info.client_cert_type == CertificateType::RawPublicKey {
            // RFC 7250 §3: the SubjectPublicKeyInfo alone (zero length: no
            // key).
            let spki = msgs12::decode_raw_public_key_certificate(body)?;
            h.transcript.add(msg)?;
            let Some(spki) = spki else {
                return Self::no_client_cert12(h, verifier.mandatory());
            };
            crate::rpk::parse_raw_public_key(spki)?;
            let step = verifier.verify_client_raw_public_key(spki)?;
            self.info.peer_rpk = Some(spki.to_vec());
            h.client_cert = true;
            return Ok(match step {
                Step::Ready(()) => State12::KeyExchange(h),
                Step::Deferred => State12::VerifyingClientCert(h),
            });
        }
        let cert = Certificate12::decode(body)?;
        h.transcript.add(msg)?;
        let Some((leaf, rest)) = cert.certs.split_first() else {
            return Self::no_client_cert12(h, verifier.mandatory());
        };
        let step = verifier.verify_client_cert(leaf, rest)?;
        self.info.peer_certs = cert.certs.iter().map(|c| c.to_vec()).collect();
        h.client_cert = true;
        Ok(match step {
            Step::Ready(()) => State12::KeyExchange(h),
            Step::Deferred => State12::VerifyingClientCert(h),
        })
    }

    /// Empty client `Certificate`: refused if a certificate is mandatory.
    fn no_client_cert12(mut h: Box<Srv12>, mandatory: bool) -> Result<State12, Error> {
        if mandatory {
            // TLS 1.2 has no certificate_required alert.
            // `handshake_failure` (RFC 5246 §7.4.6), typed reason kept.
            return Err(Error::certificate(
                AlertDescription::HandshakeFailure,
                crate::CertificateError::Required,
                "client certificate required",
            ));
        }
        h.transcript.raw = None;
        Ok(State12::KeyExchange(h))
    }

    /// `ClientKeyExchange`: master secret (EMS) and keys.
    fn client_key_exchange12(
        &mut self,
        mut h: Box<Srv12>,
        msg: &[u8],
        body: &[u8],
    ) -> Result<State12, Error> {
        let point = msgs12::decode_client_key_exchange(body)?;
        let share = h
            .ephemeral
            .take()
            .ok_or(Error::internal("ephemeral share absent"))?;
        let pre_master = share.complete(point)?;
        h.transcript.add(msg)?;
        let session_hash = h.transcript.current_hash()?;
        let master = master_secret(h.suite.hash(), pre_master.expose_secret(), &session_hash)?;
        self.core
            .log_secret(crate::keylog::CLIENT_RANDOM, master.expose_secret());
        let (client_w, server_w) =
            record_ciphers(h.suite, &master, &h.client_random, &h.server_random)?;
        self.core.set_pending_read(client_w);
        h.pending_write = Some(server_w);
        h.master = Some(master);
        Ok(if h.client_cert {
            State12::CertificateVerify(h)
        } else {
            State12::Finished(h)
        })
    }

    /// Client `CertificateVerify`: signature of the plaintext messages.
    fn client_certificate_verify12(
        &mut self,
        mut h: Box<Srv12>,
        msg: &[u8],
        body: &[u8],
    ) -> Result<State12, Error> {
        let verifier = self
            .config
            .client_verifier
            .clone()
            .ok_or(Error::internal("client verifier absent"))?;
        let cv = CertificateVerify::decode(body)?;
        let scheme = SignatureScheme::from_u16(cv.scheme)
            .filter(|s| s.allowed_in_tls12() && self.config.client_schemes.contains(s))
            .ok_or(Error::illegal("signature scheme not offered"))?;
        let raw = h
            .transcript
            .raw
            .take()
            .ok_or(Error::internal("plaintext transcript"))?;
        if let Some(spki) = &self.info.peer_rpk {
            crate::sigs::verify_with_raw_public_key_tls12(spki, scheme, &raw, cv.signature)?;
        } else {
            let leaf = self
                .info
                .peer_certs
                .first()
                .ok_or(Error::internal("client certificate absent"))?;
            verifier.verify_signature_tls12(leaf, scheme, &raw, cv.signature)?;
        }
        self.info.peer_signature = Some(scheme);
        h.transcript.add(msg)?;
        Ok(State12::Finished(h))
    }

    /// Client `Finished` (after its CCS); full handshake:
    /// optional `NewSessionTicket`, server CCS and `Finished`.
    fn client_finished12(&mut self, mut h: Srv12, msg: &[u8], body: &[u8]) -> Result<State, Error> {
        if !self.core.take_ccs() {
            return Err(Error::unexpected("Finished without change_cipher_spec"));
        }
        let th = h.transcript.current_hash()?;
        {
            let master = h
                .master
                .as_ref()
                .ok_or(Error::internal("master secret absent"))?;
            check_verify_data(h.suite.hash(), master, true, &th, body)?;
        }
        h.transcript.add(msg)?;
        if !h.resumed {
            self.server_finish12(&mut h)?;
        }
        self.core.enable_app_data();
        let mut randoms = [0u8; 64];
        for (d, s) in randoms
            .iter_mut()
            .zip(h.client_random.iter().chain(&h.server_random))
        {
            *d = *s;
        }
        let master = h
            .master
            .take()
            .ok_or(Error::internal("master secret absent"))?;
        self.info.exporter = Some(Exporter::Tls12 {
            master,
            alg: h.suite.hash(),
            randoms,
            extended_master_secret: true,
        });
        Ok(State::Connected)
    }

    /// Optional `NewSessionTicket`, server CCS and `Finished`; on resumption,
    /// also prepares the keys (the server speaks first).
    fn server_finish12(&mut self, h: &mut Srv12) -> Result<(), Error> {
        let master = h
            .master
            .as_ref()
            .ok_or(Error::internal("master secret absent"))?
            .duplicate();
        if h.send_ticket
            && let Some(ticketer) = self.config.ticketer.clone()
        {
            let lifetime = ticketer
                .lifetime()
                .min(msgs::NewSessionTicket::MAX_LIFETIME);
            let state = ServerSessionState {
                suite: h.suite,
                secret: master.duplicate(),
                issued_ms: (self.config.clock)(),
                age_add: 0,
                lifetime,
                server_name: self.server_name.clone(),
                peer_certs: self.info.peer_certs.clone(),
                max_early_data: 0,
                alpn: None,
                context: Vec::new(),
                trust_generation: self.info.trust_generation,
            };
            let ticket = ticketer.encrypt(state.encode()?.expose_secret())?;
            // State too large (long client chain): empty ticket.
            let ticket: &[u8] = if ticket.len() > 0xffff { &[] } else { &ticket };
            let mut m = Vec::new();
            NewSessionTicket12 {
                lifetime_hint: lifetime,
                ticket,
            }
            .encode(&mut m)?;
            self.send12(h, &m)?;
        }
        if let (Some(id), Some(store)) = (h.new_session_id.take(), &self.config.session_store) {
            let state = ServerSessionState {
                suite: h.suite,
                secret: master.duplicate(),
                issued_ms: (self.config.clock)(),
                age_add: 0,
                lifetime: self
                    .config
                    .ticketer
                    .as_ref()
                    .map_or(crate::ticket::DEFAULT_LIFETIME, |t| t.lifetime())
                    .min(msgs::NewSessionTicket::MAX_LIFETIME),
                server_name: self.server_name.clone(),
                peer_certs: self.info.peer_certs.clone(),
                max_early_data: 0,
                alpn: None,
                context: Vec::new(),
                trust_generation: self.info.trust_generation,
            };
            store.store(&id, state.encode()?.expose_secret());
        }
        let write = match h.pending_write.take() {
            Some(w) => w,
            None => {
                // Resumption: keys from the ticket's master secret.
                self.core
                    .log_secret(crate::keylog::CLIENT_RANDOM, master.expose_secret());
                let (client_w, server_w) =
                    record_ciphers(h.suite, &master, &h.client_random, &h.server_random)?;
                self.core.set_pending_read(client_w);
                server_w
            }
        };
        self.core.change_write_cipher(write);
        let th = h.transcript.current_hash()?;
        let vd = verify_data(h.suite.hash(), &master, false, &th)?;
        let mut m = Vec::new();
        msgs::encode_finished(vd.expose_secret(), &mut m)?;
        self.send12(h, &m)
    }
}
