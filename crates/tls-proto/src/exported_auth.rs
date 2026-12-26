//! Exported Authenticators (RFC 9261, decisions.md §1.35, §1.36).
//!
//! Proof of possession of an additional certificate on an established
//! (D)TLS connection, carried by the application (e.g. HTTP/2 frames)
//! rather than by the TLS records:
//!
//! ```text
//!   request       = ClientCertificateRequest (17, from the client)
//!                 | CertificateRequest       (13, from the server)
//!   authenticator = Certificate ‖ CertificateVerify ‖ Finished
//!                 | Finished                 (empty authenticator: refusal)
//! ```
//!
//! - **Versions** (§1, §5.1, §7): TLS 1.3 and DTLS 1.3, and TLS 1.2 /
//!   DTLS 1.2 of the hardened profile (decisions.md §1.18), whose master
//!   secret always goes through the *Extended Master Secret* (RFC 7627);
//!   the exporter of a 1.2 connection records it and a 1.2 exporter
//!   without it is refused (RFC 9261 §5.1, §7). Messages keep the TLS 1.3
//!   structures and TLS handshake framing whatever the version (§4, §5.2:
//!   no DTLS header), so a DTLS authenticator is byte-compatible with a TLS
//!   one. QUIC connections (RFC 9001) are TLS 1.3 connections.
//! - **Keys** (§5.1): `Handshake Context` and `Finished MAC Key` are
//!   exported from the connection (TLS 1.3: `exporter_master_secret`,
//!   RFC 8446 §7.5; TLS 1.2: RFC 5705 with the master secret) with the
//!   labels `EXPORTER-{client,server} authenticator handshake context` /
//!   `... finished key` (the sender's role), an empty (zero-length)
//!   context and the length of the authenticator hash: the suite's in
//!   TLS 1.3, the PRF's in TLS 1.2. They change with the connection, so
//!   an authenticator cannot be replayed on another.
//! - **Signature** (§5.2.2): 64 spaces, `"Exported Authenticator"`, a zero
//!   byte, then `Hash(Handshake Context ‖ request ‖ Certificate)` (request
//!   empty for a spontaneous server authenticator); a scheme of the
//!   request's `signature_algorithms` (of the `ClientHello` for a
//!   spontaneous one), TLS 1.3 schemes only, also on a 1.2 connection
//!   (ECDSA bound to its curve, no RSASSA-PKCS1-v1_5). Experimental
//!   schemes (composite ML-DSA, FN-DSA with its provisional code points,
//!   decisions.md §1.35, §1.36) follow the handshake's opt-in: requested
//!   only when listed explicitly in the configuration
//!   (`with_signature_schemes`, `with_client_signature_schemes`), so an
//!   FN-DSA certificate otherwise yields an empty authenticator; the chain
//!   returned by the validation needs `WebPkiVerifier::experimental_fn_dsa`.
//! - **Finished** (§5.2.3): `HMAC(Finished MAC Key, Hash(Handshake Context
//!   ‖ request ‖ Certificate ‖ CertificateVerify))`, compared in constant
//!   time. Empty authenticator (§6): the `Finished` alone, over a
//!   `Certificate` with the request's context and no entry (not sent).
//! - **Contexts** (§4): random 32-byte `certificate_request_context`s for
//!   the requests and spontaneous authenticators created here; a context
//!   already seen on the connection, in either direction, is refused
//!   (anti-replay); a request is answered once and an authenticator for a
//!   request is validated once; at most [`MAX_CONTEXTS`] contexts per
//!   connection (anti-DoS).
//! - **Validation** returns the peer's chain without trusting it: the
//!   application verifies it with its verifier (`ServerCertVerifier`,
//!   `ClientCertVerifier`, `pki-x509`), since the identity asserted by an
//!   authenticator (e.g. another host name) is the application's choice.
//! - **Scope**: `ClientConnection`, `ServerConnection` (TLS 1.3 including
//!   QUIC, hardened TLS 1.2) and `DtlsConnection` (DTLS 1.3, hardened
//!   DTLS 1.2, once established); X.509 only (no raw public key, §5.2.1).
//!   Signing must be immediate: a deferred key ([`crate::step`]) is
//!   refused.
//! - **Errors** never affect the connection: authenticators travel outside
//!   the TLS records, a failure is returned to the caller only.
//!
//! Validation: `src/exported_auth_tests.rs`, in-memory TLS 1.3, TLS 1.2,
//! DTLS 1.3 and DTLS 1.2 connections (both directions with the returned
//! chain then verified by `WebPkiVerifier`, empty authenticators,
//! spontaneous server authenticator, wrong context, replay, foreign
//! request, authenticator from another connection or another version,
//! tampered `CertificateVerify` / `Finished`, swapped role labels, 1.2
//! exporter without *Extended Master Secret*, pre-handshake refusal,
//! wrong DTLS role arguments, malformed requests).

use crate::Error;
use crate::alert::AlertDescription;
use crate::codec::{LenPrefix, Reader, Writer};
use crate::conn::{Exporter, Negotiated};
use crate::handshake::ext::{self, Extensions, typ};
use crate::handshake::msgs::{self, Certificate, CertificateRequest, CertificateVerify};
use crate::sign::CertifiedKey;
use crate::sigs::SignatureScheme;
use crate::step::Step;
use crate::suites::ProtocolVersion;
use crate::transcript::Transcript;
use crypto_core::digest::DigestAlgorithm;
use crypto_core::mac::HmacAny;
use crypto_core::secret::SecretBytes;

/// `certificate_request` handshake type (RFC 8446 §4.3.2).
const CERTIFICATE_REQUEST: u8 = 13;
/// `client_certificate_request` handshake type (RFC 9261 §8.3).
const CLIENT_CERTIFICATE_REQUEST: u8 = 17;
/// `certificate` handshake type.
const CERTIFICATE: u8 = 11;
/// `certificate_verify` handshake type.
const CERTIFICATE_VERIFY: u8 = 15;
/// `finished` handshake type.
const FINISHED: u8 = 20;

/// Length of the contexts created here (unpredictable, RFC 9261 §4).
const CONTEXT_LEN: usize = 32;

/// Most contexts remembered per connection (requests and authenticators,
/// both directions): beyond, new requests and authenticators are refused.
pub const MAX_CONTEXTS: usize = 1024;

/// Signature context string (RFC 9261 §5.2.2).
const SIGNATURE_CONTEXT: &[u8] = b"Exported Authenticator";

/// Exported authenticator state of a connection.
#[derive(Debug, Default)]
pub(crate) struct EaState {
    /// Server: `signature_algorithms` of the `ClientHello` (spontaneous
    /// authenticators, RFC 9261 §5.2).
    pub(crate) client_hello_schemes: Vec<SignatureScheme>,
    /// Requests created here and not yet validated: encoded message.
    issued: Vec<Vec<u8>>,
    /// Every context seen on the connection (requests created or
    /// answered, authenticators created or validated).
    seen: Vec<Vec<u8>>,
}

impl EaState {
    /// Records `context` as seen.
    ///
    /// # Errors
    ///
    /// `illegal_parameter` if it was already seen; [`Error::InvalidConfig`]
    /// beyond [`MAX_CONTEXTS`].
    fn claim(&mut self, context: &[u8]) -> Result<(), Error> {
        if self.seen.iter().any(|c| c.as_slice() == context) {
            return Err(Error::illegal("certificate_request_context already used"));
        }
        if self.seen.len() >= MAX_CONTEXTS {
            return Err(Error::InvalidConfig("too many exported authenticators"));
        }
        self.seen.push(context.to_vec());
        Ok(())
    }
}

/// Parameters of a received authenticator request (RFC 9261 §4), for the
/// application to choose its certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatorRequest {
    /// `ClientCertificateRequest` (sent by a client) rather than
    /// `CertificateRequest` (sent by a server)?
    from_client: bool,
    /// `certificate_request_context`.
    context: Vec<u8>,
    /// Accepted signature schemes (known ones).
    schemes: Vec<SignatureScheme>,
    /// `certificate_authorities` (DER `Name`s).
    authorities: Vec<Vec<u8>>,
    /// `server_name` (host name), if present.
    server_name: Option<String>,
    /// Experimental: requested trust anchor IDs (`trust_anchors`,
    /// draft-ietf-tls-trust-anchor-ids-08 §5), if present.
    trust_anchors: Option<Vec<Vec<u8>>>,
}

impl AuthenticatorRequest {
    /// Decodes an encoded request (handshake header included).
    ///
    /// # Errors
    ///
    /// `decode_error` for a malformed message; `unexpected_message` for
    /// another message type; `illegal_parameter` for an empty context or
    /// an invalid `server_name`; `missing_extension` without
    /// `signature_algorithms` (§7: mandatory).
    pub fn parse(msg: &[u8]) -> Result<Self, Error> {
        let (t, body) = split(msg)?;
        let from_client = match t {
            CLIENT_CERTIFICATE_REQUEST => true,
            CERTIFICATE_REQUEST => false,
            _ => return Err(Error::unexpected("not an authenticator request")),
        };
        let cr = CertificateRequest::decode(body)?;
        if cr.context.is_empty() {
            return Err(Error::illegal("empty certificate_request_context"));
        }
        let sa = cr
            .extensions
            .get(typ::SIGNATURE_ALGORITHMS)
            .ok_or(Error::protocol(
                AlertDescription::MissingExtension,
                "authenticator request without signature_algorithms",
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
        let server_name = cr
            .extensions
            .get(typ::SERVER_NAME)
            .map(ext::server_name)
            .transpose()?
            .map(|n| String::from_utf8_lossy(n).into_owned());
        let trust_anchors = cr
            .extensions
            .get(crate::trust_anchors::TRUST_ANCHORS_EXT)
            .map(crate::trust_anchors::parse_requested)
            .transpose()?
            .map(|l| l.into_iter().map(<[u8]>::to_vec).collect());
        Ok(Self {
            from_client,
            context: cr.context.to_vec(),
            schemes,
            authorities,
            server_name,
            trust_anchors,
        })
    }

    /// Sent by a client (`ClientCertificateRequest`)?
    #[must_use]
    pub const fn is_from_client(&self) -> bool {
        self.from_client
    }

    /// `certificate_request_context`.
    #[must_use]
    pub fn context(&self) -> &[u8] {
        &self.context
    }

    /// Accepted signature schemes.
    #[must_use]
    pub fn schemes(&self) -> &[SignatureScheme] {
        &self.schemes
    }

    /// Named authorities (DER `Name`s), possibly none.
    #[must_use]
    pub fn authorities(&self) -> &[Vec<u8>] {
        &self.authorities
    }

    /// Requested server name (`server_name`), if any.
    #[must_use]
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    /// **Experimental** (module [`crate::trust_anchors`]): requested trust
    /// anchor IDs (`trust_anchors`), if the request carries them.
    #[doc(hidden)]
    #[must_use]
    pub fn trust_anchors(&self) -> Option<&[Vec<u8>]> {
        self.trust_anchors.as_deref()
    }
}

/// Outcome of a valid authenticator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidatedAuthenticator {
    /// Certificate chain whose leaf key signed the authenticator. The
    /// chain itself is **not** verified yet: the application checks it
    /// with its verifier.
    Certificate {
        /// `certificate_request_context`.
        context: Vec<u8>,
        /// Chain (DER, end entity first).
        chain: Vec<Vec<u8>>,
        /// Scheme of the verified signature.
        scheme: SignatureScheme,
        /// Experimental (module [`crate::trust_anchors`]): the peer marked
        /// the path as matching our request's `trust_anchors` (empty
        /// extension in its first `CertificateEntry`, §5.5).
        trust_anchor_matched: bool,
    },
    /// Empty authenticator (RFC 9261 §6): the peer declined the request
    /// (authenticated refusal).
    Empty {
        /// `certificate_request_context` of the declined request.
        context: Vec<u8>,
    },
}

/// `certificate_request_context` of an authenticator (RFC 9261 §7
/// `get_context`), read from its `Certificate`; `None` for an empty
/// authenticator (a `Finished` alone, whose context is the request's).
/// The authenticator is not validated.
///
/// # Errors
///
/// `decode_error` / `unexpected_message` for a malformed authenticator.
pub fn authenticator_context(authenticator: &[u8]) -> Result<Option<Vec<u8>>, Error> {
    let msgs = messages(authenticator)?;
    match msgs.first() {
        Some((CERTIFICATE, _, body)) => Ok(Some(Certificate::decode(body)?.context.to_vec())),
        Some((FINISHED, _, _)) if msgs.len() == 1 => Ok(None),
        _ => Err(Error::unexpected("malformed exported authenticator")),
    }
}

/// `(type, body)` of one complete handshake message.
fn split(msg: &[u8]) -> Result<(u8, &[u8]), Error> {
    let mut r = Reader::new(msg);
    let t = r.u8()?;
    let len = usize::try_from(r.u24()?).map_err(|_| Error::decode("length"))?;
    let body = r.take(len)?;
    r.finish()?;
    Ok((t, body))
}

/// One handshake message of an authenticator: `(type, message, body)`.
type Message<'a> = (u8, &'a [u8], &'a [u8]);

/// Splits an authenticator into its messages (at most three).
fn messages(data: &[u8]) -> Result<Vec<Message<'_>>, Error> {
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        if out.len() >= 3 {
            return Err(Error::unexpected("trailing data after the Finished"));
        }
        let mut r = Reader::new(rest);
        let t = r.u8()?;
        let len = usize::try_from(r.u24()?).map_err(|_| Error::decode("length"))?;
        let body = r.take(len)?;
        let n = 4usize.checked_add(len).ok_or(Error::decode("length"))?;
        let msg = rest.get(..n).ok_or(Error::decode("truncated message"))?;
        rest = r.rest();
        out.push((t, msg, body));
    }
    Ok(out)
}

/// Keys of an authenticator sent by the client (`client`) or the server.
struct Keys {
    /// Authenticator hash (the suite's).
    alg: DigestAlgorithm,
    /// Handshake Context.
    handshake_context: SecretBytes,
    /// Finished MAC Key.
    finished_key: SecretBytes,
}

impl Keys {
    /// Exports the keys of the sender `client` (RFC 9261 §5.1).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] if the connection is not an established
    /// TLS 1.3 connection or TLS 1.2 connection with the *Extended Master
    /// Secret* (RFC 9261 §5.1, §7).
    fn export(info: &Negotiated, client: bool) -> Result<Self, Error> {
        const NOT_ESTABLISHED: Error = Error::InvalidConfig(
            "exported authenticators: established TLS 1.3 or hardened TLS 1.2 connection only",
        );
        let (Some(version), Some(suite), Some(exporter)) =
            (info.version, info.suite, &info.exporter)
        else {
            return Err(NOT_ESTABLISHED);
        };
        let alg = match (version, exporter) {
            (ProtocolVersion::Tls13, Exporter::Tls13(_)) => suite.hash(),
            // Authenticator hash: the PRF's (RFC 9261 §5.1).
            (
                ProtocolVersion::Tls12,
                Exporter::Tls12 {
                    alg,
                    extended_master_secret: true,
                    ..
                },
            ) => *alg,
            (ProtocolVersion::Tls12, Exporter::Tls12 { .. }) => {
                return Err(Error::InvalidConfig(
                    "exported authenticators: TLS 1.2 without extended master secret",
                ));
            }
            _ => return Err(NOT_ESTABLISHED),
        };
        let n = alg.output_len();
        let (hc_label, fk_label): (&[u8], &[u8]) = if client {
            (
                b"EXPORTER-client authenticator handshake context",
                b"EXPORTER-client authenticator finished key",
            )
        } else {
            (
                b"EXPORTER-server authenticator handshake context",
                b"EXPORTER-server authenticator finished key",
            )
        };
        let mut handshake_context = SecretBytes::zeroed(n);
        exporter.export(hc_label, Some(&[]), handshake_context.expose_secret_mut())?;
        let mut finished_key = SecretBytes::zeroed(n);
        exporter.export(fk_label, Some(&[]), finished_key.expose_secret_mut())?;
        Ok(Self {
            alg,
            handshake_context,
            finished_key,
        })
    }

    /// Transcript started with the Handshake Context and `request`.
    fn transcript(&self, request: &[u8]) -> Result<Transcript, Error> {
        let mut t = Transcript::with_hash(self.alg);
        t.add(self.handshake_context.expose_secret())?;
        t.add(request)?;
        Ok(t)
    }

    /// `Finished` body: `HMAC(Finished MAC Key, Hash(transcript))`.
    fn finished(&self, transcript: &Transcript) -> Result<SecretBytes, Error> {
        let th = transcript.current_hash()?;
        let mut mac = HmacAny::new(self.alg, self.finished_key.expose_secret())?;
        mac.update(th.as_slice());
        let mut out = SecretBytes::zeroed(self.alg.output_len());
        mac.finalize_into(out.expose_secret_mut())?;
        Ok(out)
    }
}

/// Content signed by the `CertificateVerify` (RFC 9261 §5.2.2).
fn signed_content(transcript_hash: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(64 + SIGNATURE_CONTEXT.len() + 1 + transcript_hash.len());
    m.resize(64, 0x20);
    m.extend_from_slice(SIGNATURE_CONTEXT);
    m.push(0);
    m.extend_from_slice(transcript_hash);
    m
}

/// Random context.
fn random_context() -> Result<[u8; CONTEXT_LEN], Error> {
    let mut c = [0u8; CONTEXT_LEN];
    crypto_core::rand::bytes(&mut c)?;
    Ok(c)
}

/// Encodes a request of type `t` (13 or 17).
fn encode_request(t: u8, context: &[u8], extensions: &Extensions<'_>) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    let mut w = Writer::new(&mut out);
    w.u8(t);
    w.nested(LenPrefix::U24, |w| {
        w.vec(LenPrefix::U8, context)?;
        extensions.encode(w)
    })
    .map_err(|_| Error::InvalidConfig("authenticator request too long"))?;
    Ok(out)
}

/// `signature_algorithms` extension for `schemes`.
fn push_schemes(e: &mut Extensions<'_>, schemes: &[SignatureScheme]) -> Result<(), Error> {
    let list: Vec<u16> = schemes.iter().map(|s| s.to_u16()).collect();
    e.push_with(typ::SIGNATURE_ALGORITHMS, |w| {
        ext::write_u16_list(w, LenPrefix::U16, &list)
    })
}

/// Experimental `trust_anchors` extension with `trust`'s requested IDs.
fn push_trust_anchors(
    e: &mut Extensions<'_>,
    trust: &crate::trust_anchors::MtcClientTrust,
) -> Result<(), Error> {
    let ids = trust.requested();
    e.push_with(crate::trust_anchors::TRUST_ANCHORS_EXT, |w| {
        crate::trust_anchors::write_list(w, &ids)
    })
    .map_err(|_| Error::InvalidConfig("trust_anchors too long"))
}

/// First candidate the request's `trust_anchors` matches with a scheme it
/// accepts (draft-ietf-tls-trust-anchor-ids-08 §5.4).
fn choose_candidate<'c>(
    candidates: Option<&'c [crate::trust_anchors::TrustAnchorCandidate]>,
    r: &AuthenticatorRequest,
) -> Option<&'c crate::trust_anchors::TrustAnchorCandidate> {
    let (candidates, requested) = (candidates?, r.trust_anchors.as_ref()?);
    let requested: Vec<&[u8]> = requested.iter().map(Vec::as_slice).collect();
    crate::trust_anchors::select(candidates, &requested, &r.schemes).0
}

/// Trust anchor ID checks of a validated authenticator (see
/// `verify_authenticator_trust_anchors`): `verify_mtc` for a Merkle Tree
/// end entity, the strict path check for a marked X.509 chain.
fn check_trust_anchors(
    trust: Option<&crate::trust_anchors::MtcClientTrust>,
    validated: &ValidatedAuthenticator,
    verify_mtc: impl FnOnce(&crate::trust_anchors::MtcClientTrust, &[u8]) -> Result<(), Error>,
) -> Result<bool, Error> {
    let (
        Some(m),
        ValidatedAuthenticator::Certificate {
            chain,
            trust_anchor_matched,
            ..
        },
    ) = (trust, validated)
    else {
        return Ok(false);
    };
    let Some(leaf) = chain.first() else {
        return Ok(false);
    };
    if crate::trust_anchors::is_mtc_certificate(leaf) {
        // MTC draft-09 §7.2: issued directly by the CA, alone.
        if chain.len() != 1 {
            return Err(Error::illegal(
                "Merkle Tree certificate with extra certificates",
            ));
        }
        verify_mtc(m, leaf)?;
        return Ok(true);
    }
    if *trust_anchor_matched {
        let c: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
        m.check_strict_path(&c)?;
    }
    Ok(false)
}

/// Creates a request of type `t` and records it.
fn create_request(
    info: &mut Negotiated,
    from_client: bool,
    extensions: &Extensions<'_>,
) -> Result<Vec<u8>, Error> {
    // Refused outside an established connection.
    Keys::export(info, from_client)?;
    let context = random_context()?;
    let t = if from_client {
        CLIENT_CERTIFICATE_REQUEST
    } else {
        CERTIFICATE_REQUEST
    };
    let msg = encode_request(t, &context, extensions)?;
    info.exported_auth.claim(&context)?;
    info.exported_auth.issued.push(msg.clone());
    Ok(msg)
}

/// Builds an authenticator sent by `client` (RFC 9261 §5.2, §6).
///
/// `request`: encoded request and its parameters (`None`: spontaneous
/// server authenticator, the schemes being those of the `ClientHello`).
fn create_authenticator(
    info: &mut Negotiated,
    client: bool,
    request: Option<(&[u8], &AuthenticatorRequest)>,
    cert: Option<&CertifiedKey>,
    mark: bool,
) -> Result<Vec<u8>, Error> {
    let keys = Keys::export(info, client)?;
    let (raw, context, schemes): (&[u8], Vec<u8>, &[SignatureScheme]) = match request {
        Some((raw, r)) => {
            if r.from_client == client {
                return Err(Error::unexpected(
                    "authenticator request of the wrong direction",
                ));
            }
            (raw, r.context.clone(), &r.schemes)
        }
        None => (
            &[],
            random_context()?.to_vec(),
            &info.exported_auth.client_hello_schemes,
        ),
    };
    let chosen = cert
        .filter(|c| c.has_certificate())
        .and_then(|c| c.choose_scheme(schemes).map(|s| (c, s)));
    if request.is_none() && chosen.is_none() {
        return Err(Error::InvalidConfig(
            "spontaneous authenticator: no certificate usable with the ClientHello's schemes",
        ));
    }
    let mut transcript = keys.transcript(raw)?;
    let mut entries = chosen
        .map(|(c, _)| crate::sign::certificate_entries(c, false))
        .unwrap_or_default();
    if let (true, Some(first)) = (mark, entries.first_mut()) {
        // draft-ietf-tls-trust-anchor-ids-08 §5.1, §5.5: the path matched
        // the request's `trust_anchors`.
        first
            .extensions
            .push_empty(crate::trust_anchors::TRUST_ANCHORS_EXT)?;
    }
    let mut certificate = Vec::new();
    Certificate {
        context: &context,
        entries,
    }
    .encode(&mut certificate)?;
    transcript.add(&certificate)?;
    let mut out = Vec::new();
    if let Some((c, scheme)) = chosen {
        let th = transcript.current_hash()?;
        let sig = match c.key().sign(scheme, &signed_content(th.as_slice()))? {
            Step::Ready(sig) if !sig.is_empty() => sig,
            Step::Ready(_) => return Err(Error::internal("empty signature")),
            Step::Deferred => {
                return Err(Error::InvalidConfig(
                    "exported authenticators: deferred signing is not supported",
                ));
            }
        };
        let mut cv = Vec::new();
        CertificateVerify {
            scheme: scheme.to_u16(),
            signature: &sig,
        }
        .encode(&mut cv)?;
        transcript.add(&cv)?;
        out.extend_from_slice(&certificate);
        out.extend_from_slice(&cv);
    }
    // Empty authenticator: the empty Certificate is in the transcript but
    // not sent (RFC 9261 §6).
    let fin = keys.finished(&transcript)?;
    msgs::encode_finished(fin.expose_secret(), &mut out)?;
    // Claimed only once built: a failure leaves the request answerable.
    info.exported_auth.claim(&context)?;
    Ok(out)
}

/// Validates an authenticator sent by the peer (`peer_client`: the peer is
/// the client), for our request `request` (`None`: spontaneous server
/// authenticator, client side only).
fn validate(
    info: &mut Negotiated,
    peer_client: bool,
    request: Option<&[u8]>,
    authenticator: &[u8],
    own_schemes: &[SignatureScheme],
) -> Result<ValidatedAuthenticator, Error> {
    let keys = Keys::export(info, peer_client)?;
    // Our request: issued here, not yet used.
    let req = match request {
        Some(raw) => {
            if !info
                .exported_auth
                .issued
                .iter()
                .any(|m| m.as_slice() == raw)
            {
                return Err(Error::illegal("authenticator request not issued here"));
            }
            Some(AuthenticatorRequest::parse(raw)?)
        }
        None if peer_client => {
            return Err(Error::unexpected(
                "client authenticator without a request (RFC 9261 §5)",
            ));
        }
        None => None,
    };
    let schemes: &[SignatureScheme] = req.as_ref().map_or(own_schemes, |r| &r.schemes);
    let msgs = messages(authenticator)?;
    let mut transcript = keys.transcript(request.unwrap_or_default())?;
    let (outcome, fin) = match msgs.as_slice() {
        [(FINISHED, _, fin)] => {
            // Empty authenticator: only in answer to a request.
            let r = req
                .as_ref()
                .ok_or(Error::unexpected("empty spontaneous authenticator"))?;
            let mut empty = Vec::new();
            Certificate {
                context: &r.context,
                entries: Vec::new(),
            }
            .encode(&mut empty)?;
            transcript.add(&empty)?;
            (
                ValidatedAuthenticator::Empty {
                    context: r.context.clone(),
                },
                *fin,
            )
        }
        [
            (CERTIFICATE, cert_msg, cert_body),
            (CERTIFICATE_VERIFY, cv_msg, cv_body),
            (FINISHED, _, fin),
        ] => {
            let cert = Certificate::decode(cert_body)?;
            match &req {
                Some(r) if r.context.as_slice() != cert.context => {
                    return Err(Error::illegal("certificate_request_context mismatch"));
                }
                None if cert.context.is_empty() => {
                    return Err(Error::illegal("empty certificate_request_context"));
                }
                _ => {}
            }
            let leaf = cert
                .entries
                .first()
                .ok_or(Error::illegal("authenticator Certificate without entry"))?;
            let requested_anchors = req.as_ref().is_some_and(|r| r.trust_anchors.is_some());
            for (i, e) in cert.entries.iter().enumerate() {
                // Only what a request or ClientHello may ask for (§5.2.1);
                // the content is left to the application's verifier.
                // `trust_anchors` only on the leaf, if our request had it.
                let allowed: &[u16] = if i == 0 && requested_anchors {
                    &[
                        typ::STATUS_REQUEST,
                        typ::SIGNED_CERTIFICATE_TIMESTAMP,
                        crate::trust_anchors::TRUST_ANCHORS_EXT,
                    ]
                } else {
                    &[typ::STATUS_REQUEST, typ::SIGNED_CERTIFICATE_TIMESTAMP]
                };
                e.extensions.check_only(allowed)?;
            }
            let trust_anchor_matched =
                match leaf.extensions.get(crate::trust_anchors::TRUST_ANCHORS_EXT) {
                    Some(d) => {
                        ext::expect_empty(d)?;
                        true
                    }
                    None => false,
                };
            transcript.add(cert_msg)?;
            let cv = CertificateVerify::decode(cv_body)?;
            let scheme = SignatureScheme::from_u16(cv.scheme)
                .filter(|s| schemes.contains(s))
                .ok_or(Error::illegal("signature scheme not offered"))?;
            let th = transcript.current_hash()?;
            crate::sigs::verify_with_certificate(
                leaf.cert,
                scheme,
                &signed_content(th.as_slice()),
                cv.signature,
            )?;
            transcript.add(cv_msg)?;
            (
                ValidatedAuthenticator::Certificate {
                    context: cert.context.to_vec(),
                    chain: cert.entries.iter().map(|e| e.cert.to_vec()).collect(),
                    scheme,
                    trust_anchor_matched,
                },
                *fin,
            )
        }
        _ => return Err(Error::unexpected("malformed exported authenticator")),
    };
    let expected = keys.finished(&transcript)?;
    if !expected.ct_eq(fin) {
        return Err(Error::protocol(
            AlertDescription::DecryptError,
            "invalid authenticator Finished",
        ));
    }
    // Valid: the request is consumed, a spontaneous context is claimed.
    match request {
        Some(raw) => info.exported_auth.issued.retain(|m| m.as_slice() != raw),
        None => {
            if let ValidatedAuthenticator::Certificate { context, .. } = &outcome {
                info.exported_auth.claim(context)?;
            }
        }
    }
    Ok(outcome)
}

impl crate::client::ClientConnection {
    /// Creates a `ClientCertificateRequest` (RFC 9261 §4) asking the server
    /// for an authenticator: random 32-byte context, the configured
    /// signature schemes and, if given, `server_name` (the identity the
    /// application expects). The application carries the bytes to the
    /// server and keeps them for [`Self::validate_exported_authenticator`].
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`]: not an established (TLS 1.3 or 1.2)
    /// connection,
    /// invalid server name, too many contexts.
    pub fn exported_authenticator_request(
        &mut self,
        server_name: Option<&str>,
    ) -> Result<Vec<u8>, Error> {
        let mut e = Extensions::new();
        push_schemes(&mut e, &self.config.schemes)?;
        if let Some(name) = server_name {
            if !ext::is_valid_host_name(name.as_bytes()) {
                return Err(Error::InvalidConfig("invalid server name"));
            }
            e.push_with(typ::SERVER_NAME, |w| {
                ext::write_server_name(w, name.as_bytes())
            })?;
        }
        if let Some(t) = &self.config.mtc {
            push_trust_anchors(&mut e, t)?;
        }
        create_request(&mut self.info, true, &e)
    }

    /// Answers the server's `CertificateRequest` `request` (RFC 9261 §5)
    /// with `cert`, or with an empty authenticator (refusal, §6) if `cert`
    /// is `None` or has no scheme the request accepts.
    ///
    /// # Errors
    ///
    /// Malformed request or one sent by a client; context already used on
    /// the connection (`illegal_parameter`); not an established (TLS 1.3
    /// or 1.2) connection; deferred signing key.
    pub fn exported_authenticator(
        &mut self,
        request: &[u8],
        cert: Option<&CertifiedKey>,
    ) -> Result<Vec<u8>, Error> {
        let r = AuthenticatorRequest::parse(request)?;
        create_authenticator(&mut self.info, true, Some((request, &r)), cert, false)
    }

    /// **Experimental** (module [`crate::trust_anchors`]): answers the
    /// server's request like [`Self::exported_authenticator`], choosing
    /// first among the configured client trust anchor candidates
    /// ([`crate::config::ClientConfig::with_client_trust_anchor_candidates`])
    /// the first one the request's `trust_anchors` matches (marked with an
    /// empty `trust_anchors` in its first `CertificateEntry`), otherwise
    /// `fallback`. Returns the authenticator and the trust anchor ID of the
    /// candidate sent (`None`: `fallback` or empty authenticator).
    ///
    /// # Errors
    ///
    /// As [`Self::exported_authenticator`].
    #[doc(hidden)]
    pub fn trust_anchor_exported_authenticator(
        &mut self,
        request: &[u8],
        fallback: Option<&CertifiedKey>,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>), Error> {
        let r = AuthenticatorRequest::parse(request)?;
        let candidates = self.config.client_trust_anchor_candidates.clone();
        let chosen = choose_candidate(candidates.as_deref(), &r);
        let (cert, mark) = chosen.map_or((fallback, false), |t| (Some(&**t.certified()), true));
        let out = create_authenticator(&mut self.info, true, Some((request, &r)), cert, mark)?;
        Ok((out, chosen.map(|t| t.id().as_bytes().to_vec())))
    }

    /// **Experimental** (module [`crate::trust_anchors`]): checks the chain
    /// of a validated server authenticator against the trust anchor ID
    /// settings ([`crate::config::ClientConfig::with_mtc_trust`]): a Merkle
    /// Tree end entity is verified through the configured CAs for
    /// `server_name` (as in the handshake: alone, dates, `serverAuth`,
    /// name) and `Ok(true)` is returned, nothing else to check; for an
    /// X.509 chain marked as matching, the strict path check runs when on
    /// (§5.5), then `Ok(false)`: the application still verifies the chain
    /// with its X.509 verifier. Empty authenticators and configurations
    /// without trust anchor IDs give `Ok(false)`.
    ///
    /// # Errors
    ///
    /// The certificate error of the failed check.
    #[doc(hidden)]
    pub fn verify_authenticator_trust_anchors(
        &self,
        validated: &ValidatedAuthenticator,
        server_name: &str,
    ) -> Result<bool, Error> {
        let now = (self.config.clock)() / 1000;
        check_trust_anchors(self.config.mtc.as_deref(), validated, |m, der| {
            m.verify_server(der, server_name, now)
        })
    }

    /// Validates the server's authenticator `authenticator`, given in
    /// answer to our `request` (from
    /// [`Self::exported_authenticator_request`]) or spontaneously
    /// (`request` `None`). On success the request cannot be used again.
    /// The returned chain is **not** verified: check it with the
    /// application's verifier (e.g. `ServerCertVerifier::verify_server_cert`
    /// for the expected name).
    ///
    /// # Errors
    ///
    /// Request not issued on this connection or already answered;
    /// malformed authenticator; context mismatch or already used;
    /// scheme not offered; invalid signature or `Finished`
    /// (`decrypt_error`); not an established (TLS 1.3 or 1.2)
    /// connection.
    pub fn validate_exported_authenticator(
        &mut self,
        request: Option<&[u8]>,
        authenticator: &[u8],
    ) -> Result<ValidatedAuthenticator, Error> {
        let schemes = self.config.schemes.clone();
        validate(&mut self.info, false, request, authenticator, &schemes)
    }
}

impl crate::server::ServerConnection {
    /// Creates a `CertificateRequest` (RFC 9261 §4) asking the client for
    /// an authenticator: random 32-byte context, the configured client
    /// signature schemes and the `certificate_authorities` `ca_names` (DER
    /// `Name`s; none if empty).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`]: not an established (TLS 1.3 or 1.2)
    /// connection,
    /// names too long, too many contexts.
    pub fn exported_authenticator_request(&mut self, ca_names: &[&[u8]]) -> Result<Vec<u8>, Error> {
        let mut e = Extensions::new();
        push_schemes(&mut e, &self.config.client_schemes)?;
        if !ca_names.is_empty() {
            let names: Vec<Vec<u8>> = ca_names.iter().map(|n| n.to_vec()).collect();
            e.push_with(typ::CERTIFICATE_AUTHORITIES, |w| {
                w.nested(LenPrefix::U16, |w| {
                    ext::write_distinguished_names(w, &names)
                })
            })
            .map_err(|_| Error::InvalidConfig("certificate_authorities too long"))?;
        }
        if let Some(t) = &self.config.client_mtc {
            push_trust_anchors(&mut e, t)?;
        }
        create_request(&mut self.info, false, &e)
    }

    /// Server authenticator (RFC 9261 §5): in answer to the client's
    /// `ClientCertificateRequest` `request` (empty authenticator if `cert`
    /// is `None` or unusable), or spontaneous (`request` `None`: random
    /// context, scheme from the `ClientHello`'s `signature_algorithms`;
    /// `cert` then required). The requested name, if any, is given by
    /// [`AuthenticatorRequest::server_name`]: choosing a certificate for it
    /// is the application's decision.
    ///
    /// # Errors
    ///
    /// Malformed request or one sent by a server; context already used
    /// (`illegal_parameter`); spontaneous without a usable certificate;
    /// not an established (TLS 1.3 or 1.2) connection; deferred signing
    /// key.
    pub fn exported_authenticator(
        &mut self,
        request: Option<&[u8]>,
        cert: Option<&CertifiedKey>,
    ) -> Result<Vec<u8>, Error> {
        match request {
            Some(raw) => {
                let r = AuthenticatorRequest::parse(raw)?;
                create_authenticator(&mut self.info, false, Some((raw, &r)), cert, false)
            }
            None => create_authenticator(&mut self.info, false, None, cert, false),
        }
    }

    /// **Experimental** (module [`crate::trust_anchors`]): answers the
    /// client's `ClientCertificateRequest` like
    /// [`Self::exported_authenticator`], choosing first among the configured
    /// trust anchor candidates
    /// ([`crate::config::ServerConfig::with_trust_anchor_candidates`]) the
    /// first one the request's `trust_anchors` matches (marked), otherwise
    /// `fallback`. Returns the authenticator and the trust anchor ID of the
    /// candidate sent.
    ///
    /// # Errors
    ///
    /// As [`Self::exported_authenticator`].
    #[doc(hidden)]
    pub fn trust_anchor_exported_authenticator(
        &mut self,
        request: &[u8],
        fallback: Option<&CertifiedKey>,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>), Error> {
        let r = AuthenticatorRequest::parse(request)?;
        let candidates = self.config.trust_anchor_candidates.clone();
        let chosen = choose_candidate(candidates.as_deref(), &r);
        let (cert, mark) = chosen.map_or((fallback, false), |t| (Some(&**t.certified()), true));
        let out = create_authenticator(&mut self.info, false, Some((request, &r)), cert, mark)?;
        Ok((out, chosen.map(|t| t.id().as_bytes().to_vec())))
    }

    /// **Experimental**: server side of
    /// `ClientConnection::verify_authenticator_trust_anchors`, with the
    /// client trust settings
    /// ([`crate::config::ServerConfig::with_client_mtc_trust`]): a Merkle
    /// Tree client end entity is verified (`clientAuth`, no name).
    ///
    /// # Errors
    ///
    /// The certificate error of the failed check.
    #[doc(hidden)]
    pub fn verify_authenticator_trust_anchors(
        &self,
        validated: &ValidatedAuthenticator,
    ) -> Result<bool, Error> {
        let now = (self.config.clock)() / 1000;
        check_trust_anchors(self.config.client_mtc.as_deref(), validated, |m, der| {
            m.verify_client(der, now)
        })
    }

    /// Validates the client's authenticator `authenticator`, given in
    /// answer to our `request` (from
    /// [`Self::exported_authenticator_request`]; clients never send
    /// spontaneous authenticators). On success the request cannot be used
    /// again. The returned chain is **not** verified: check it with the
    /// application's verifier (e.g. `ClientCertVerifier::verify_client_cert`).
    ///
    /// # Errors
    ///
    /// Like `ClientConnection::validate_exported_authenticator`.
    pub fn validate_exported_authenticator(
        &mut self,
        request: &[u8],
        authenticator: &[u8],
    ) -> Result<ValidatedAuthenticator, Error> {
        let schemes = self.config.client_schemes.clone();
        validate(&mut self.info, true, Some(request), authenticator, &schemes)
    }
}

#[cfg(test)]
#[path = "exported_auth_tests.rs"]
mod tests;
