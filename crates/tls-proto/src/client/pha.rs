//! Client side of TLS 1.3 post-handshake authentication (RFC 8446 §4.2.6,
//! §4.6.2; decisions.md §1.28).
//!
//! ```text
//!             ◀── {CertificateRequest}      (any time after the handshake)
//!   {Certificate} [{CertificateVerify}] {Finished} ──▶
//! ```
//!
//! - Offered only if the configuration asks for it
//!   ([`ClientConfig::with_post_handshake_auth`](crate::config::ClientConfig::with_post_handshake_auth)),
//!   TLS 1.3 over TLS records (never QUIC, RFC 9001 §4.4, nor DTLS). A
//!   post-handshake `CertificateRequest` without the extension:
//!   `unexpected_message`.
//! - Request checked fail-closed: non-empty `certificate_request_context`,
//!   never used before on the connection (`illegal_parameter`),
//!   `signature_algorithms` present (`missing_extension`); at most
//!   [`MAX_REQUESTS`] requests per connection (anti-DoS: each one costs a
//!   signature).
//! - Answer with the certificates already used for in-handshake mutual
//!   authentication (fixed certificates or resolver), empty `Certificate`
//!   if none fits. Experimental (module [`crate::trust_anchors`]): with
//!   client trust anchor candidates, a request's `trust_anchors` selects
//!   the first matching candidate, marked with an empty `trust_anchors` in
//!   its first `CertificateEntry`, as in the handshake. Transcript: handshake up to the client `Finished`, then
//!   this request and the answer (§4.4); `Finished` keyed by the current
//!   `client_application_traffic_secret_N`.
//! - Deferred signature ([`crate::step`]): the `Certificate` is held and
//!   the three messages leave together once the signature is supplied, so a
//!   `KeyUpdate` sent meanwhile cannot split the answer (the `Finished` key
//!   is taken when it is emitted).

use super::{CertRequest, ClientConnection};
use crate::Error;
use crate::handshake::msgs::{self, Certificate, CertificateRequest, CertificateVerify};
use crate::key_schedule::finished_verify_data;
use crate::sigs::{SignatureScheme, tls13_signed_content};
use crate::step::{Completion, NOT_PENDING, PendingOperation, Step, fatal};
use crate::transcript::Transcript;

/// Maximum number of post-handshake requests answered on one connection.
pub(crate) const MAX_REQUESTS: usize = 64;

/// Client post-handshake authentication state.
#[derive(Default)]
pub(crate) struct ClientPha {
    /// `post_handshake_auth` offered in the `ClientHello`.
    pub(crate) offered: bool,
    /// Transcript up to the client `Finished` (TLS 1.3 handshake done).
    pub(crate) base: Option<Transcript>,
    /// Contexts of the requests already answered (uniqueness, §4.3.2).
    seen: Vec<Vec<u8>>,
    /// Answer waiting for a deferred signature.
    pub(crate) signing: Option<Box<Signing>>,
}

/// Answer held until its `CertificateVerify` signature is supplied.
pub(crate) struct Signing {
    /// Encoded `Certificate`, not yet emitted.
    certificate: Vec<u8>,
    /// Transcript up to that `Certificate`.
    transcript: Transcript,
    /// Scheme and content to sign.
    scheme: SignatureScheme,
    /// Content to sign (RFC 8446 §4.4.3).
    content: Vec<u8>,
}

impl ClientPha {
    /// Expected deferred operation.
    pub(crate) fn pending_op(&self) -> Option<PendingOperation<'_>> {
        self.signing.as_ref().map(|s| PendingOperation::Sign {
            scheme: s.scheme,
            message: &s.content,
        })
    }
}

impl ClientConnection {
    /// Does this connection offer post-handshake authentication?
    pub(super) fn offers_pha(&self) -> bool {
        self.config.post_handshake_auth
            && self
                .config
                .versions
                .contains(&crate::suites::ProtocolVersion::Tls13)
            && self.core.quic.is_none()
    }

    /// Has the client offered post-handshake authentication
    /// (`post_handshake_auth`, RFC 8446 §4.2.6)?
    #[must_use]
    pub const fn post_handshake_auth_offered(&self) -> bool {
        self.pha.offered
    }

    /// Post-handshake `CertificateRequest` received: answer.
    pub(super) fn pha_request(&mut self, msg: &[u8], body: &[u8]) -> Result<(), Error> {
        if !self.pha.offered || self.pha.signing.is_some() {
            return Err(Error::unexpected(
                "post-handshake CertificateRequest without post_handshake_auth",
            ));
        }
        let mut transcript = self
            .pha
            .base
            .clone()
            .ok_or(Error::unexpected("post-handshake CertificateRequest"))?;
        let cr = CertificateRequest::decode(body)?;
        if cr.context.is_empty() {
            return Err(Error::illegal(
                "empty post-handshake certificate_request_context",
            ));
        }
        if self.pha.seen.iter().any(|c| c.as_slice() == cr.context) {
            return Err(Error::illegal("certificate_request_context reused"));
        }
        if self.pha.seen.len() >= MAX_REQUESTS {
            return Err(Error::unexpected(
                "too many post-handshake authentication requests",
            ));
        }
        let CertRequest {
            context,
            schemes,
            authorities,
            // Delegated credentials are only sent in the in-handshake
            // authentication (decisions.md §1.35).
            dc_schemes: _,
            // Experimental (module `trust_anchors`): read only with
            // client trust anchor candidates.
            trust_anchors,
        } = CertRequest::from_message(&cr, self.config.client_trust_anchor_candidates.is_some())?;
        self.pha.seen.push(context.clone());
        if self.core.local_closed() {
            // close_notify already sent: nothing more may be written.
            return Ok(());
        }
        transcript.add(msg)?;

        // Certificate (empty if nothing suitable), same choice as during
        // the handshake; always X.509 (RFC 7250 types are negotiated for
        // the handshake's `CertificateRequest` only).
        self.info.peer_ca_names.clone_from(&authorities);
        let names: Vec<&[u8]> = authorities.iter().map(Vec::as_slice).collect();
        let candidates = crate::sign::client_candidates(&self.config, &names, &schemes)?;
        // Experimental: a trust anchor candidate matching the request's
        // `trust_anchors` (draft-ietf-tls-trust-anchor-ids-08 §5.4) first.
        let ta_chosen = match (&self.config.client_trust_anchor_candidates, &trust_anchors) {
            (Some(c), Some(req)) => {
                let req: Vec<&[u8]> = req.iter().map(Vec::as_slice).collect();
                crate::trust_anchors::select(c, &req, &schemes).0
            }
            _ => None,
        };
        // Recorded per answer: the latest authentication's choice.
        self.info.local_client_trust_anchor = ta_chosen.map(|t| t.id().as_bytes().to_vec());
        let chosen = match ta_chosen {
            Some(t) => t
                .certified()
                .choose_scheme(&schemes)
                .map(|s| (std::sync::Arc::clone(t.certified()), s)),
            None => crate::sign::choose_client_cert(&candidates, &names, |c| {
                c.choose_scheme(&schemes).filter(|_| c.has_certificate())
            }),
        };
        let mut entries = chosen
            .as_ref()
            .map(|(c, _)| crate::sign::certificate_entries(c, false))
            .unwrap_or_default();
        if let (Some(_), Some(first)) = (ta_chosen, entries.first_mut()) {
            // §5.1, §5.5: empty extension, the path matched the request.
            first
                .extensions
                .push_empty(crate::trust_anchors::TRUST_ANCHORS_EXT)?;
        }
        let mut m = Vec::new();
        Certificate {
            context: &context,
            entries,
        }
        .encode(&mut m)?;
        transcript.add(&m)?;
        let Some((c, scheme)) = chosen else {
            self.core.send_handshake(&m)?;
            return self.pha_finished(transcript);
        };
        let th = transcript.current_hash()?;
        let content = tls13_signed_content(false, th.as_slice());
        self.info.local_signature = Some(scheme);
        let step = c.key().sign(scheme, &content)?;
        let s = Signing {
            certificate: m,
            transcript,
            scheme,
            content,
        };
        match step {
            Step::Ready(sig) => self.pha_signed(s, &sig),
            Step::Deferred => {
                self.pha.signing = Some(Box::new(s));
                Ok(())
            }
        }
    }

    /// Emits the held `Certificate`, its `CertificateVerify` (signature
    /// `sig`) and the `Finished`.
    fn pha_signed(&mut self, s: Signing, sig: &[u8]) -> Result<(), Error> {
        if sig.is_empty() {
            return Err(Error::internal("empty signature"));
        }
        let Signing {
            certificate,
            mut transcript,
            scheme,
            ..
        } = s;
        self.core.send_handshake(&certificate)?;
        let mut m = Vec::new();
        CertificateVerify {
            scheme: scheme.to_u16(),
            signature: sig,
        }
        .encode(&mut m)?;
        self.core.send_handshake(&m)?;
        transcript.add(&m)?;
        self.pha_finished(transcript)
    }

    /// Post-handshake `Finished` (base key: the current client
    /// application traffic secret, RFC 8446 §4.4).
    fn pha_finished(&mut self, transcript: Transcript) -> Result<(), Error> {
        let th = transcript.current_hash()?;
        let base = self
            .core
            .write_app_secret()
            .ok_or(Error::internal("application keys absent"))?;
        let verify_data = finished_verify_data(base, &th)?;
        let mut fin = Vec::new();
        msgs::encode_finished(verify_data.expose_secret(), &mut fin)?;
        self.core.send_handshake(&fin)
    }

    /// Completes the deferred signature of a post-handshake answer.
    pub(super) fn pha_complete(&mut self, completion: Completion) -> Result<(), Error> {
        let Completion::Signed(r) = completion else {
            return Err(NOT_PENDING);
        };
        let s = self.pha.signing.take().ok_or(NOT_PENDING)?;
        let sig = r.map_err(fatal)?;
        self.pha_signed(*s, &sig)
    }
}
