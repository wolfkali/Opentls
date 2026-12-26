//! Server side of TLS 1.3 post-handshake authentication (RFC 8446 §4.2.6,
//! §4.6.2; decisions.md §1.28).
//!
//! ```text
//!   {CertificateRequest} ──▶            (ServerConnection::request_client_auth)
//!             ◀── {Certificate} [{CertificateVerify}] {Finished}
//! ```
//!
//! - Possible only if the client offered `post_handshake_auth`, on an
//!   established TLS 1.3 connection over TLS records (never QUIC, RFC 9001
//!   §4.4, nor DTLS), not closed, not authenticated by an external PSK
//!   (RFC 9846 §4.4.2); one request outstanding at a time.
//! - Request: random 32-byte `certificate_request_context`,
//!   `signature_algorithms` (the configured client schemes) and the
//!   `certificate_authorities` given by the caller. The verifier is given
//!   with the request (the application may decide only now, e.g. per
//!   resource, whether a certificate is required).
//! - Experimental (module [`crate::trust_anchors`]): with
//!   [`crate::config::ServerConfig::with_client_mtc_trust`], the request
//!   carries its `trust_anchors`, a Merkle Tree client certificate is
//!   verified through its CAs (not by the request's verifier) and a path
//!   marked as matching passes the strict path check when it is on (§5.5);
//!   the accessors then describe the latest answer.
//! - Answer checked fail-closed: same context (`illegal_parameter`), chain
//!   verified by the verifier (possibly deferred, [`crate::step`]),
//!   `CertificateVerify` over the transcript "handshake up to the client
//!   `Finished` ‖ request ‖ answer" (§4.4), `Finished` keyed by the current
//!   `client_application_traffic_secret_N` and compared in constant time.
//!   Empty `Certificate` with a mandatory verifier: `certificate_required`.
//!   A `KeyUpdate` in the middle of the answer: `unexpected_message`.
//! - Once the answer is complete (`Finished` verified), the chain replaces
//!   the peer chain ([`ServerConnection::peer_certificates`]; an empty
//!   answer clears it, as OpenSSL); a failed answer never shows.
//! - Then, as OpenSSL 4.0, the server issues new session tickets (as many
//!   as at the end of the handshake: the configured count, or the
//!   ticketer's choice on a resumed connection) whose session carries the
//!   new peer chain: a resumption with one of them authenticates the
//!   client without a new request (decisions.md §1.29).

use super::ServerConnection;
use crate::Error;
use crate::alert::AlertDescription;
use crate::codec::LenPrefix;
use crate::handshake::HandshakeType;
use crate::handshake::ext::{self, Extensions, typ};
use crate::handshake::msgs::{Certificate, CertificateRequest, CertificateVerify};
use crate::key_schedule::{Secret, check_finished};
use crate::sigs::{SignatureScheme, tls13_signed_content};
use crate::step::{Completion, NOT_PENDING, Step, fatal};
use crate::suites::ProtocolVersion;
use crate::transcript::Transcript;
use crate::verify::ClientCertVerifier;
use std::sync::Arc;

/// Length of the `certificate_request_context` (as OpenSSL).
const CONTEXT_LEN: usize = 32;

/// Server post-handshake authentication state.
#[derive(Default)]
pub(crate) struct ServerPha {
    /// `post_handshake_auth` received in the `ClientHello`.
    pub(crate) offered: bool,
    /// Transcript up to the client `Finished`.
    pub(crate) base: Option<Transcript>,
    /// Request in progress.
    outstanding: Option<Box<Outstanding>>,
    /// Number of complete post-handshake answers (peer chain changes).
    answers: u32,
    /// TLS 1.3 `CertificateRequest`s sent (handshake and after).
    pub(crate) cert_requests: u32,
}

/// Step of an outstanding request.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Expect {
    /// `Certificate`.
    Certificate,
    /// Deferred verification of the received chain.
    Verifying,
    /// `CertificateVerify`.
    CertificateVerify,
    /// `Finished`.
    Finished,
}

/// Request sent, answer not complete.
struct Outstanding {
    /// `certificate_request_context`.
    context: [u8; CONTEXT_LEN],
    /// Transcript (base ‖ request ‖ answer so far).
    transcript: Transcript,
    /// Verifier of this request.
    verifier: Arc<dyn ClientCertVerifier>,
    /// Next expected step.
    expect: Expect,
    /// Chain received (DER, end entity first), the peer chain once the
    /// answer is complete.
    chain: Vec<Vec<u8>>,
    /// Experimental: the client marked its path as matching our
    /// `trust_anchors`.
    matched: bool,
    /// Experimental: Merkle Tree certificate verified through
    /// `client_mtc` (the verifier never sees it).
    mtc: bool,
}

impl ServerPha {
    /// Request sent and answer not complete?
    pub(crate) const fn is_outstanding(&self) -> bool {
        self.outstanding.is_some()
    }

    /// Waiting for the deferred verification of the received chain?
    pub(crate) const fn is_suspended(&self) -> bool {
        matches!(
            &self.outstanding,
            Some(o) if matches!(o.expect, Expect::Verifying)
        )
    }

    /// Chain waiting for its deferred verification.
    pub(crate) fn verifying_chain(&self) -> Option<&[Vec<u8>]> {
        self.outstanding
            .as_ref()
            .filter(|o| o.expect == Expect::Verifying)
            .map(|o| o.chain.as_slice())
    }

    /// Has the client started answering (its `Certificate` received)?
    pub(crate) fn answer_started(&self) -> bool {
        self.outstanding
            .as_ref()
            .is_some_and(|o| o.expect != Expect::Certificate)
    }

    /// Completes the deferred chain verification.
    pub(crate) fn complete(&mut self, completion: Completion) -> Result<(), Error> {
        let Completion::Verified(r) = completion else {
            return Err(NOT_PENDING);
        };
        if !self.is_suspended() {
            return Err(NOT_PENDING);
        }
        r.map_err(fatal)?;
        if let Some(o) = self.outstanding.as_mut() {
            o.expect = Expect::CertificateVerify;
        }
        Ok(())
    }
}

impl ServerConnection {
    /// Has the client offered post-handshake authentication
    /// (`post_handshake_auth`, RFC 8446 §4.2.6)? Always `false` in TLS 1.2,
    /// QUIC and DTLS.
    #[must_use]
    pub const fn post_handshake_auth_offered(&self) -> bool {
        self.pha.offered
    }

    /// Is a post-handshake `CertificateRequest` waiting for its complete
    /// answer?
    #[must_use]
    pub const fn post_handshake_auth_pending(&self) -> bool {
        self.pha.is_outstanding()
    }

    /// Number of complete post-handshake answers: changes whenever
    /// [`Self::peer_certificates`] is replaced by a post-handshake
    /// authentication.
    #[must_use]
    pub const fn post_handshake_auth_answers(&self) -> u32 {
        self.pha.answers
    }

    /// Number of TLS 1.3 `CertificateRequest`s sent on this connection,
    /// during the handshake and after it (OpenSSL's
    /// `SSL_VERIFY_CLIENT_ONCE` test).
    #[must_use]
    pub const fn certificate_requests_sent(&self) -> u32 {
        self.pha.cert_requests
    }

    /// Requests a client certificate after the handshake (RFC 8446
    /// §4.6.2): queues a `CertificateRequest` for emission (bytes available
    /// through `take_tls` / `write_tls`); the answer is processed by
    /// `process` like any received message and verified by `verifier`
    /// (`mandatory`: an empty answer fails with `certificate_required`).
    /// `ca_names`: DER `Name`s sent in `certificate_authorities` (none if
    /// empty).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] (nothing sent): connection failed, closed,
    /// not established, not TLS 1.3, QUIC or DTLS, extension not offered
    /// by the client, external-PSK connection, request already outstanding,
    /// names too long.
    pub fn request_client_auth(
        &mut self,
        verifier: Arc<dyn ClientCertVerifier>,
        ca_names: &[&[u8]],
    ) -> Result<(), Error> {
        if let Some(e) = self.core.failure() {
            return Err(e);
        }
        if !self.is_connected() {
            return Err(Error::InvalidConfig("handshake not finished"));
        }
        if self.info.version != Some(ProtocolVersion::Tls13) || self.core.quic.is_some() {
            return Err(Error::InvalidConfig(
                "post-handshake authentication: TLS 1.3 only, neither QUIC nor DTLS",
            ));
        }
        if self.core.local_closed() || self.core.peer_closed() {
            return Err(Error::ConnectionClosed);
        }
        if !self.pha.offered {
            return Err(Error::InvalidConfig(
                "post_handshake_auth not offered by the client",
            ));
        }
        if self.info.external_psk.is_some() {
            // RFC 9846 §4.4.2: a server authenticating with an external
            // PSK never requests a certificate, during or after the
            // handshake.
            return Err(Error::InvalidConfig(
                "post-handshake authentication refused on an external-PSK connection",
            ));
        }
        if self.pha.is_outstanding() {
            return Err(Error::InvalidConfig(
                "post-handshake authentication already pending",
            ));
        }
        let mut transcript = self
            .pha
            .base
            .clone()
            .ok_or(Error::internal("post-handshake transcript"))?;
        let mut context = [0u8; CONTEXT_LEN];
        crypto_core::rand::bytes(&mut context)?;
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
        if !ca_names.is_empty() {
            let names: Vec<Vec<u8>> = ca_names.iter().map(|n| n.to_vec()).collect();
            cr_ext
                .push_with(typ::CERTIFICATE_AUTHORITIES, |w| {
                    w.nested(LenPrefix::U16, |w| {
                        ext::write_distinguished_names(w, &names)
                    })
                })
                .map_err(|_| Error::InvalidConfig("certificate_authorities too long"))?;
        }
        if let Some(t) = &self.config.client_mtc {
            // Experimental (draft-ietf-tls-trust-anchor-ids-08 §5): the
            // same requested IDs as in the handshake.
            let ids = t.requested();
            cr_ext
                .push_with(crate::trust_anchors::TRUST_ANCHORS_EXT, |w| {
                    crate::trust_anchors::write_list(w, &ids)
                })
                .map_err(|_| Error::InvalidConfig("trust_anchors too long"))?;
        }
        let mut m = Vec::new();
        CertificateRequest {
            context: &context,
            extensions: cr_ext,
        }
        .encode(&mut m)
        .map_err(|_| Error::InvalidConfig("CertificateRequest too long"))?;
        transcript.add(&m)?;
        self.core
            .send_handshake(&m)
            .map_err(|e| self.core.fail(e))?;
        self.pha.cert_requests = self.pha.cert_requests.saturating_add(1);
        self.pha.outstanding = Some(Box::new(Outstanding {
            context,
            transcript,
            verifier,
            expect: Expect::Certificate,
            chain: Vec::new(),
            matched: false,
            mtc: false,
        }));
        Ok(())
    }

    /// Message of the client's answer.
    pub(super) fn pha_message(
        &mut self,
        t: HandshakeType,
        msg: &[u8],
        body: &[u8],
    ) -> Result<(), Error> {
        let mut o = self
            .pha
            .outstanding
            .take()
            .ok_or(Error::unexpected("unexpected handshake message"))?;
        match (o.expect, t) {
            (Expect::Certificate, HandshakeType::Certificate) => {
                self.pha_certificate(&mut o, msg, body)?;
            }
            (Expect::CertificateVerify, HandshakeType::CertificateVerify) => {
                self.pha_certificate_verify(&mut o, msg, body)?;
            }
            (Expect::Finished, HandshakeType::Finished) => {
                let th = o.transcript.current_hash()?;
                let base = self
                    .core
                    .read_app_secret()
                    .ok_or(Error::internal("application keys absent"))?;
                check_finished(base, &th, body)?;
                // Answer complete: the authenticated chain (possibly empty)
                // replaces the peer's, a new request is possible.
                if o.chain.is_empty() {
                    self.info.peer_signature = None;
                }
                self.info.peer_certs = o.chain;
                self.info.client_trust_anchor_matched = o.matched;
                self.info.peer_mtc = o.mtc;
                // The tickets below record the generation of the anchors
                // that verified this chain (§1.22).
                self.info.trust_generation = o.verifier.trust_generation();
                self.pha.answers = self.pha.answers.wrapping_add(1);
                // New tickets for the newly authenticated session.
                let suite = self.info.suite.ok_or(Error::internal("suite absent"))?;
                if let Some(resumption) = self.info.resumption.as_ref().map(Secret::duplicate) {
                    self.send_tickets(suite, &resumption)?;
                }
                return Ok(());
            }
            _ => return Err(Error::unexpected("unexpected handshake message")),
        }
        self.pha.outstanding = Some(o);
        Ok(())
    }

    /// Client `Certificate` of the answer.
    fn pha_certificate(
        &mut self,
        o: &mut Outstanding,
        msg: &[u8],
        body: &[u8],
    ) -> Result<(), Error> {
        let cert = Certificate::decode(body)?;
        if !crypto_core::ct::eq(cert.context, &o.context) {
            return Err(Error::illegal("certificate_request_context mismatch"));
        }
        o.transcript.add(msg)?;
        let Some((leaf, rest)) = cert.entries.split_first() else {
            if o.verifier.mandatory() {
                return Err(Error::certificate(
                    AlertDescription::CertificateRequired,
                    crate::CertificateError::Required,
                    "client certificate required",
                ));
            }
            o.expect = Expect::Finished;
            return Ok(());
        };
        for e in rest {
            e.extensions.check_only(&[])?;
        }
        // Experimental (module `trust_anchors`): as in the handshake.
        let mtc_trust = self.config.client_mtc.clone();
        if mtc_trust.is_some() {
            leaf.extensions
                .check_only(&[crate::trust_anchors::TRUST_ANCHORS_EXT])?;
        } else {
            leaf.extensions.check_only(&[])?;
        }
        if let Some(d) = leaf.extensions.get(crate::trust_anchors::TRUST_ANCHORS_EXT) {
            ext::expect_empty(d)?;
            o.matched = true;
        }
        if let Some(m) = &mtc_trust {
            if crate::trust_anchors::is_mtc_certificate(leaf.cert) {
                if !rest.is_empty() {
                    return Err(Error::illegal(
                        "Merkle Tree certificate with extra certificates",
                    ));
                }
                m.verify_client(leaf.cert, (self.config.clock)() / 1000)?;
                o.chain = vec![leaf.cert.to_vec()];
                o.mtc = true;
                o.expect = Expect::CertificateVerify;
                return Ok(());
            }
            if o.matched {
                let chain: Vec<&[u8]> = cert.entries.iter().map(|e| e.cert).collect();
                m.check_strict_path(&chain)?;
            }
        }
        let intermediates: Vec<&[u8]> = rest.iter().map(|e| e.cert).collect();
        let step = o.verifier.verify_client_cert(leaf.cert, &intermediates)?;
        o.chain = cert.entries.iter().map(|e| e.cert.to_vec()).collect();
        o.expect = match step {
            Step::Ready(()) => Expect::CertificateVerify,
            Step::Deferred => Expect::Verifying,
        };
        Ok(())
    }

    /// Client `CertificateVerify` of the answer.
    fn pha_certificate_verify(
        &mut self,
        o: &mut Outstanding,
        msg: &[u8],
        body: &[u8],
    ) -> Result<(), Error> {
        let cv = CertificateVerify::decode(body)?;
        let scheme = SignatureScheme::from_u16(cv.scheme)
            .filter(|s| self.config.client_schemes.contains(s))
            .ok_or(Error::illegal("signature scheme not offered"))?;
        let leaf = o
            .chain
            .first()
            .ok_or(Error::internal("client certificate absent"))?;
        let th = o.transcript.current_hash()?;
        let content = tls13_signed_content(false, th.as_slice());
        if o.mtc {
            // Not seen by the verifier: the subject key signs.
            crate::sigs::verify_with_certificate(leaf, scheme, &content, cv.signature)?;
        } else {
            o.verifier
                .verify_signature(leaf, scheme, &content, cv.signature)?;
        }
        self.info.peer_signature = Some(scheme);
        o.transcript.add(msg)?;
        o.expect = Expect::Finished;
        Ok(())
    }
}

#[cfg(test)]
#[path = "pha_tests.rs"]
mod tests;
