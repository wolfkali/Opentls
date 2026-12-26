//! Verification of the peer's certificates (RFC 8446 §4.4.2.4, RFC 9525).
//!
//! Traits replaceable by the application ([`ServerCertVerifier`],
//! [`ClientCertVerifier`]); default implementation backed by
//! `pki-x509` ([`WebPkiVerifier`]): RFC 5280 path validation against the
//! trust store, `serverAuth` / `clientAuth` usage, stapled OCSP
//! response if the peer supplies one, name matching through
//! `subjectAltName` only (never the `commonName`, RFC 9525 §6.3).
//!
//! Hot-swappable trust store ([`SharedTrustStore`]):
//! the application replaces the anchors and CRLs of a configuration in
//! service ([`SharedTrustStore::replace`]) without recreating either the
//! configuration or the connections; each verification takes the store
//! current at the time it happens (already-verified connections are
//! not called into question); a session verified under replaced anchors
//! is not resumed (`trust_generation`). Lock private to the store, never held during
//! a verification.
//!
//! Raw public keys (RFC 7250, module [`rpk`](crate::rpk)) are checked by
//! [`ServerCertVerifier::verify_server_raw_public_key`] /
//! [`ClientCertVerifier::verify_client_raw_public_key`] (refused by
//! default); [`RawPublicKeyVerifier`] trusts a configured set of keys and
//! can hand X.509 chains to a [`WebPkiVerifier`].
//!
//! DANE (RFC 6698, RFC 7671, decisions.md §1.32): [`WebPkiVerifier::with_dane`]
//! adds the TLSA records of the destination (supplied by the application,
//! no DNS here) to the same validation path: `pki-x509` matches them during
//! chain building; a DANE-EE(3) match skips chain and dates (RFC 7671
//! §5.1) and, when the set asks for it ([`Dane::ee_name_checks`] off), the
//! name check; DANE-TA(2) anchors the chain without the trust store;
//! PKIX-TA(0) / PKIX-EE(1) add a constraint to ordinary validation. A set
//! nothing matches fails with [`CertificateError::DaneMismatch`]. A raw
//! public key is accepted when it matches a DANE-EE(3) SPKI(1) record.
//!
//! Chain verifications can be deferred ([`Step::Deferred`],
//! module [`step`](crate::step)); that of `WebPkiVerifier` is immediate
//! and performs no network operation.
//!
//! Validation: `tests/handshake.rs` (valid chain, unknown CA, mismatched
//! name, client certificate required), `tests/trust_reload.rs`
//! (hot replacement on the client side and on the server side).

use crate::Error;
use crate::alert::AlertDescription;
use crate::error::CertificateError;
use crate::sigs::{SignatureScheme, verify_with_certificate, verify_with_certificate_tls12};
use crate::step::Step;
use pki_x509::X509;
use pki_x509::dane::{Dane, DaneMatch, Usage};
use pki_x509::verify::{Purpose, TrustStore, VerifyError, VerifyParams, verify};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

/// Shared, hot-swappable trust store.
pub struct SharedTrustStore {
    /// Current store.
    current: RwLock<Arc<TrustStore>>,
    /// Number of replacements.
    generation: AtomicU64,
}

impl core::fmt::Debug for SharedTrustStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SharedTrustStore")
            .field("generation", &self.generation())
            .finish_non_exhaustive()
    }
}

impl SharedTrustStore {
    /// Shared store initialised to `store`.
    #[must_use]
    pub fn new(store: TrustStore) -> Self {
        Self {
            current: RwLock::new(Arc::new(store)),
            generation: AtomicU64::new(1),
        }
    }

    /// Replaces the store (anchors and CRLs): applies to the subsequent
    /// verifications of all connections that share it.
    pub fn replace(&self, store: TrustStore) {
        let new = Arc::new(store);
        // A poisoned lock (panic in another thread) keeps a consistent
        // value: an `Arc` replaced in one go.
        let mut g = self
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *g = new;
        self.generation.fetch_add(1, Ordering::Release);
    }

    /// Current store (snapshot).
    #[must_use]
    pub fn snapshot(&self) -> Arc<TrustStore> {
        Arc::clone(
            &self
                .current
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Trust generation: 1 at creation, plus the number of replacements
    /// (never 0, the value of a session of unknown generation).
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
}

/// Anchors of a [`WebPkiVerifier`].
#[derive(Debug, Clone)]
enum Anchors {
    /// Store fixed at creation.
    Fixed(Arc<TrustStore>),
    /// Shared, hot-swappable store.
    Shared(Arc<SharedTrustStore>),
}

/// Verification of a server's certificate, on the client side.
pub trait ServerCertVerifier: Send + Sync {
    /// Verifies the chain `end_entity` + `intermediates` (DER, in the order
    /// received) for the name `server_name` (DNS name or textual IP address),
    /// with the stapled OCSP response `ocsp_response`, if any.
    ///
    /// # Errors
    ///
    /// Error carrying the alert to send (`bad_certificate`, `unknown_ca`,
    /// `certificate_expired`, …).
    fn verify_server_cert(
        &self,
        end_entity: &[u8],
        intermediates: &[&[u8]],
        server_name: &str,
        ocsp_response: Option<&[u8]>,
    ) -> Result<Step<()>, Error>;

    /// Verifies the `CertificateVerify` signature with the certificate
    /// `end_entity`.
    ///
    /// # Errors
    ///
    /// `decrypt_error` for a wrong signature.
    fn verify_signature(
        &self,
        end_entity: &[u8],
        scheme: SignatureScheme,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        verify_with_certificate(end_entity, scheme, message, signature)
    }

    /// Verifies a TLS 1.2 handshake signature
    /// (`ServerKeyExchange` or `CertificateVerify`): ECDSA there holds for
    /// any accepted curve.
    ///
    /// # Errors
    ///
    /// `decrypt_error` for a wrong signature.
    fn verify_signature_tls12(
        &self,
        end_entity: &[u8],
        scheme: SignatureScheme,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        verify_with_certificate_tls12(end_entity, scheme, message, signature)
    }

    /// Verifies the server's raw public key `spki` (DER
    /// `SubjectPublicKeyInfo`, RFC 7250), negotiated through
    /// `server_certificate_type`. Neither chain nor name: the key is
    /// trusted only if it was configured (`server_name` is informative).
    /// Default: refused (`certificate_unknown`); [`RawPublicKeyVerifier`]
    /// accepts a configured set of keys.
    ///
    /// # Errors
    ///
    /// Error carrying the alert to send.
    fn verify_server_raw_public_key(
        &self,
        spki: &[u8],
        server_name: &str,
    ) -> Result<Step<()>, Error> {
        let _ = (spki, server_name);
        Err(crate::rpk::untrusted())
    }

    /// Generation of the trust anchors used by the verification
    /// (incremented on each replacement, [`SharedTrustStore::generation`]).
    /// A session (ticket) whose peer chain was verified under another
    /// generation is not resumed: §1.22, each verification uses the
    /// current store. Default: 0 (fixed anchors).
    fn trust_generation(&self) -> u64 {
        0
    }

    /// DER `SubjectPublicKeyInfo` of the issuer of `end_entity` when it is
    /// not among the `intermediates` received (a trust anchor): needed to
    /// check precertificate SCTs (Certificate Transparency policy,
    /// decisions.md §1.32). Default: `None` (such SCTs stay unverified).
    fn issuer_spki(&self, end_entity: &[u8], intermediates: &[&[u8]]) -> Option<Vec<u8>> {
        let _ = (end_entity, intermediates);
        None
    }
}

/// Verification of a client's certificate, on the server side.
pub trait ClientCertVerifier: Send + Sync {
    /// Is a client certificate required? (Otherwise it is only
    /// requested.)
    fn mandatory(&self) -> bool;

    /// Verifies the client's chain.
    ///
    /// # Errors
    ///
    /// Error carrying the alert to send.
    fn verify_client_cert(
        &self,
        end_entity: &[u8],
        intermediates: &[&[u8]],
    ) -> Result<Step<()>, Error>;

    /// Verifies the client's raw public key `spki` (DER
    /// `SubjectPublicKeyInfo`, RFC 7250), negotiated through
    /// `client_certificate_type`. Default: refused (`certificate_unknown`);
    /// [`RawPublicKeyVerifier`] accepts a configured set of keys.
    ///
    /// # Errors
    ///
    /// Error carrying the alert to send.
    fn verify_client_raw_public_key(&self, spki: &[u8]) -> Result<Step<()>, Error> {
        let _ = spki;
        Err(crate::rpk::untrusted())
    }

    /// Verifies the `CertificateVerify` signature.
    ///
    /// # Errors
    ///
    /// `decrypt_error` for a wrong signature.
    fn verify_signature(
        &self,
        end_entity: &[u8],
        scheme: SignatureScheme,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        verify_with_certificate(end_entity, scheme, message, signature)
    }

    /// Verifies a TLS 1.2 handshake signature
    /// (`ServerKeyExchange` or `CertificateVerify`): ECDSA there holds for
    /// any accepted curve.
    ///
    /// # Errors
    ///
    /// `decrypt_error` for a wrong signature.
    fn verify_signature_tls12(
        &self,
        end_entity: &[u8],
        scheme: SignatureScheme,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        verify_with_certificate_tls12(end_entity, scheme, message, signature)
    }

    /// Generation of the trust anchors used by the verification
    /// (incremented on each replacement, [`SharedTrustStore::generation`]).
    /// A session (ticket) whose peer chain was verified under another
    /// generation is not resumed: §1.22, each verification uses the
    /// current store. Default: 0 (fixed anchors).
    fn trust_generation(&self) -> u64 {
        0
    }
}

/// Default verifier: `pki-x509` trust store.
#[derive(Debug, Clone)]
pub struct WebPkiVerifier {
    /// Anchors and CRLs.
    store: Anchors,
    /// Parameters (date, depth, flags).
    params: VerifyParams,
    /// Client certificate required (server side).
    mandatory: bool,
    /// TLSA records of the destination (server verification only).
    dane: Option<Arc<Dane>>,
}

impl WebPkiVerifier {
    /// Generation of the anchors (0 for a fixed store).
    fn generation(&self) -> u64 {
        match &self.store {
            Anchors::Fixed(_) => 0,
            Anchors::Shared(s) => s.generation(),
        }
    }

    /// Verifier over the store `store`, at system time.
    #[must_use]
    pub fn new(store: TrustStore) -> Self {
        Self {
            store: Anchors::Fixed(Arc::new(store)),
            params: VerifyParams::default(),
            mandatory: true,
            dane: None,
        }
    }

    /// Verifier over the shared store `store`, hot-swappable
    /// ([`SharedTrustStore::replace`]), at system time.
    #[must_use]
    pub fn with_shared_store(store: Arc<SharedTrustStore>) -> Self {
        Self {
            store: Anchors::Shared(store),
            params: VerifyParams::default(),
            mandatory: true,
            dane: None,
        }
    }

    /// Replaces the verification parameters (imposed date, CRLs, …).
    #[must_use]
    pub fn with_params(mut self, params: VerifyParams) -> Self {
        self.params = params;
        self
    }

    /// Parallelism of the chain's signature verification
    /// ([`VerifyParams::parallelism`]; `Auto` by default: only links whose
    /// estimated cost exceeds a thread's, e.g. P-384 or SLH-DSA chains).
    /// Same result in every mode.
    #[must_use]
    pub fn with_parallelism(mut self, parallelism: pki_x509::verify::Parallelism) -> Self {
        self.params.parallelism = parallelism;
        self
    }

    /// **Experimental opt-in** (decisions.md §1.36): accept FN-DSA keys and
    /// signatures in the peer's chain
    /// ([`VerifyParams::experimental_fn_dsa`]; provisional private OIDs,
    /// not interoperable). The FN-DSA TLS schemes must also be configured
    /// explicitly ([`crate::sigs::FN_DSA_SCHEMES`]).
    #[must_use]
    pub fn experimental_fn_dsa(mut self) -> Self {
        self.params.experimental_fn_dsa = true;
        self
    }

    /// Server side: client certificate only requested, not required.
    #[must_use]
    pub const fn optional(mut self) -> Self {
        self.mandatory = false;
        self
    }

    /// Applies the TLSA records `dane` to the server's certificate (module
    /// documentation); an empty set changes nothing (RFC 7671 §4: no
    /// usable record, no DANE). Client certificates are not concerned.
    #[must_use]
    pub fn with_dane(mut self, dane: Dane) -> Self {
        self.dane = (!dane.is_empty()).then(|| Arc::new(dane));
        self
    }

    /// Path validation for the usage `purpose`; the DANE match, if any.
    fn check_chain(
        &self,
        end_entity: &[u8],
        intermediates: &[&[u8]],
        purpose: Purpose,
        ocsp: Option<&[u8]>,
    ) -> Result<Option<DaneMatch>, Error> {
        let bad = |_| {
            Error::certificate(
                AlertDescription::BadCertificate,
                CertificateError::Invalid,
                "unreadable certificate",
            )
        };
        let leaf = X509::from_der(end_entity.to_vec()).map_err(bad)?;
        let untrusted = intermediates
            .iter()
            .map(|d| X509::from_der(d.to_vec()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(bad)?;
        let mut params = self.params.clone();
        params.purpose = Some(purpose);
        if purpose == Purpose::SslServer {
            params.dane.clone_from(&self.dane);
        }
        if let Some(der) = ocsp {
            let resp = pki_x509::ocsp::OcspResponse::from_der(der.to_vec()).map_err(|_| {
                Error::certificate(
                    AlertDescription::BadCertificateStatusResponse,
                    CertificateError::BadStatusResponse,
                    "unreadable stapled OCSP response",
                )
            })?;
            params.ocsp_responses = vec![Some(resp)];
            params.flags.ocsp_resp_check = true;
        }
        let store = match &self.store {
            Anchors::Fixed(s) => Arc::clone(s),
            Anchors::Shared(s) => s.snapshot(),
        };
        let outcome = verify(&leaf, &untrusted, &store, &params);
        if outcome.is_valid() {
            return Ok(outcome.dane);
        }
        match ocsp {
            // Stapled response refused by the revocation check: revoked
            // leaf (alert choice only, the chain is refused either way) or
            // unusable response (RFC 8446 §4.4.2.1, RFC 6066 §8).
            Some(der) if outcome.error == VerifyError::OCSP_VERIFY_FAILED => {
                if stapled_revoked(der, &leaf) {
                    Err(Error::certificate(
                        AlertDescription::CertificateRevoked,
                        CertificateError::Revoked,
                        "certificate revoked (stapled OCSP response)",
                    ))
                } else {
                    Err(Error::certificate(
                        AlertDescription::BadCertificateStatusResponse,
                        CertificateError::BadStatusResponse,
                        "stapled OCSP response unusable",
                    ))
                }
            }
            _ => Err(chain_error(outcome.error)),
        }
    }
}

/// Does the stapled response `der` declare `leaf` (by serial number)
/// revoked? Used only to choose the alert of a refusal.
fn stapled_revoked(der: &[u8], leaf: &X509) -> bool {
    let (Ok(r), Ok(cert)) = (pki_x509::ocsp::Response::parse(der), leaf.cert()) else {
        return false;
    };
    r.basic.as_ref().is_some_and(|b| {
        b.responses.iter().any(|sr| {
            sr.cert_id.serial == cert.serial
                && matches!(sr.status, pki_x509::ocsp::CertStatus::Revoked { .. })
        })
    })
}

/// Must-staple (RFC 7633 §4.3.3): a client that sent `status_request`
/// refuses a server end-entity certificate whose TLS Feature extension
/// lists `status_request` (5) when no stapled OCSP response came with it
/// (`bad_certificate_status_response`, the alert of RFC 6066 §8 and
/// RFC 8446 §4.4.2.1 for a missing or unusable status). A stapled response
/// that is present is judged by the verifier (bad, expired or revoked:
/// refused). Applied by the state machine whatever the verifier, so a
/// replaced [`ServerCertVerifier`] (the C ABI's) is covered too.
/// `status_request_v2` (17, RFC 6961) is never offered by OpenTLS, so it
/// binds nothing (§4.3.3 covers only the features of both the
/// `ClientHello` and the certificate). A malformed TLS Feature extension
/// refuses the certificate (`bad_certificate`).
pub(crate) fn check_must_staple(
    end_entity: &[u8],
    requested: bool,
    stapled: bool,
) -> Result<(), Error> {
    if !requested || stapled {
        return Ok(());
    }
    let cert = pki_x509::Certificate::parse(end_entity).map_err(|_| {
        Error::certificate(
            AlertDescription::BadCertificate,
            CertificateError::Invalid,
            "unreadable certificate",
        )
    })?;
    let Some(ext) = cert.extension(pki_x509::extension::TLS_FEATURE) else {
        return Ok(());
    };
    let features = pki_x509::extension::tls_features(ext.value).map_err(|_| {
        Error::certificate(
            AlertDescription::BadCertificate,
            CertificateError::Invalid,
            "malformed TLS Feature extension (RFC 7633)",
        )
    })?;
    if features.iter().any(|f| *f == [5u8]) {
        return Err(Error::certificate(
            AlertDescription::BadCertificateStatusResponse,
            CertificateError::BadStatusResponse,
            "must-staple certificate without a stapled OCSP response (RFC 7633)",
        ));
    }
    Ok(())
}

/// Alert associated with a path validation failure.
fn chain_error(e: VerifyError) -> Error {
    let (alert, error, reason) = match e {
        VerifyError::CERT_HAS_EXPIRED | VerifyError::CERT_NOT_YET_VALID => (
            AlertDescription::CertificateExpired,
            CertificateError::Expired,
            "certificate expired or not yet valid",
        ),
        VerifyError::CERT_REVOKED => (
            AlertDescription::CertificateRevoked,
            CertificateError::Revoked,
            "certificate revoked",
        ),
        VerifyError::UNABLE_TO_GET_ISSUER_CERT
        | VerifyError::UNABLE_TO_GET_ISSUER_CERT_LOCALLY
        | VerifyError::DEPTH_ZERO_SELF_SIGNED_CERT
        | VerifyError::SELF_SIGNED_CERT_IN_CHAIN
        | VerifyError::UNABLE_TO_VERIFY_LEAF_SIGNATURE => (
            AlertDescription::UnknownCa,
            CertificateError::UnknownIssuer,
            "unknown certificate authority",
        ),
        VerifyError::INVALID_PURPOSE => (
            AlertDescription::UnsupportedCertificate,
            CertificateError::BadUsage,
            "unsuitable certificate usage",
        ),
        VerifyError::DANE_NO_MATCH => (
            AlertDescription::BadCertificate,
            CertificateError::DaneMismatch,
            "no matching DANE TLSA record",
        ),
        _ => (
            AlertDescription::BadCertificate,
            CertificateError::Invalid,
            "invalid certificate chain",
        ),
    };
    Error::certificate(alert, error, reason)
}

/// Does the certificate `end_entity` carry the name `name` (DNS or IP)?
fn name_matches(end_entity: &[u8], name: &str) -> Result<bool, Error> {
    let cert = pki_x509::Certificate::parse(end_entity).map_err(|_| {
        Error::certificate(
            AlertDescription::BadCertificate,
            CertificateError::Invalid,
            "unreadable certificate",
        )
    })?;
    Ok(match pki_x509::hostname::parse_ip(name.as_bytes()) {
        Some(ip) => pki_x509::hostname::check_ip(&cert, &ip),
        None => pki_x509::hostname::check_dns(&cert, name.as_bytes(), 0).is_some(),
    })
}

impl ServerCertVerifier for WebPkiVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &[u8],
        intermediates: &[&[u8]],
        server_name: &str,
        ocsp_response: Option<&[u8]>,
    ) -> Result<Step<()>, Error> {
        let dane =
            self.check_chain(end_entity, intermediates, Purpose::SslServer, ocsp_response)?;
        // RFC 7671 §5.1: a DANE-EE(3) match needs no name, unless the set
        // asks for the check (OpenSSL's default).
        let skip_name = dane.is_some_and(|m| m.record.usage() == Usage::DaneEe && m.depth == 0)
            && self.dane.as_ref().is_some_and(|d| !d.ee_name_checks());
        if skip_name || name_matches(end_entity, server_name)? {
            Ok(Step::Ready(()))
        } else {
            Err(Error::certificate(
                AlertDescription::BadCertificate,
                CertificateError::NameMismatch,
                "the certificate does not match the server name",
            ))
        }
    }

    fn verify_server_raw_public_key(
        &self,
        spki: &[u8],
        server_name: &str,
    ) -> Result<Step<()>, Error> {
        let _ = server_name;
        match &self.dane {
            Some(d) if d.match_raw_public_key(spki).is_some() => Ok(Step::Ready(())),
            _ => Err(crate::rpk::untrusted()),
        }
    }

    fn trust_generation(&self) -> u64 {
        self.generation()
    }

    fn issuer_spki(&self, end_entity: &[u8], _: &[&[u8]]) -> Option<Vec<u8>> {
        let store = match &self.store {
            Anchors::Fixed(s) => Arc::clone(s),
            Anchors::Shared(s) => s.snapshot(),
        };
        crate::ct::find_issuer(end_entity, store.certificates().map(X509::der))
    }
}

impl ClientCertVerifier for WebPkiVerifier {
    fn mandatory(&self) -> bool {
        self.mandatory
    }

    fn verify_client_cert(
        &self,
        end_entity: &[u8],
        intermediates: &[&[u8]],
    ) -> Result<Step<()>, Error> {
        self.check_chain(end_entity, intermediates, Purpose::SslClient, None)
            .map(|_| Step::Ready(()))
    }

    fn trust_generation(&self) -> u64 {
        self.generation()
    }
}

/// Verifier of raw public keys (RFC 7250): a key is accepted when it is
/// one of the configured keys (compared in canonical DER form), with
/// neither chain validation nor name check, as OpenSSL's
/// `SSL_add_expected_rpk`. X.509 chains are refused
/// (`unsupported_certificate`) unless a [`WebPkiVerifier`] is attached
/// ([`Self::with_x509`]).
#[derive(Debug, Clone)]
pub struct RawPublicKeyVerifier {
    /// Trusted keys, canonical DER `SubjectPublicKeyInfo`.
    keys: Vec<Vec<u8>>,
    /// Verifier of X.509 chains, when they are also accepted.
    x509: Option<Arc<WebPkiVerifier>>,
    /// Client key required (server side).
    mandatory: bool,
}

impl RawPublicKeyVerifier {
    /// Verifier trusting the DER `SubjectPublicKeyInfo` keys `keys`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an empty list or an unreadable key.
    pub fn new(keys: &[&[u8]]) -> Result<Self, Error> {
        if keys.is_empty() {
            return Err(Error::InvalidConfig("no trusted raw public key"));
        }
        let keys = keys
            .iter()
            .map(|k| crate::rpk::canonical_spki(k))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Error::InvalidConfig("unreadable raw public key"))?;
        Ok(Self {
            keys,
            x509: None,
            mandatory: true,
        })
    }

    /// Also accepts X.509 chains, verified by `verifier` (its
    /// `optional()` setting is ignored: [`Self::optional`] decides).
    #[must_use]
    pub fn with_x509(mut self, verifier: WebPkiVerifier) -> Self {
        self.x509 = Some(Arc::new(verifier));
        self
    }

    /// Server side: client key only requested, not required.
    #[must_use]
    pub const fn optional(mut self) -> Self {
        self.mandatory = false;
        self
    }

    /// Is `spki` one of the trusted keys?
    fn check(&self, spki: &[u8]) -> Result<Step<()>, Error> {
        let key = crate::rpk::canonical_spki(spki)?;
        // Public values: an ordinary comparison is enough.
        if self.keys.contains(&key) {
            Ok(Step::Ready(()))
        } else {
            Err(crate::rpk::untrusted())
        }
    }

    /// X.509 chain received while only raw keys are accepted.
    const fn x509_refused() -> Error {
        Error::certificate(
            AlertDescription::UnsupportedCertificate,
            CertificateError::BadUsage,
            "X.509 certificate where a raw public key is expected",
        )
    }
}

impl ServerCertVerifier for RawPublicKeyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &[u8],
        intermediates: &[&[u8]],
        server_name: &str,
        ocsp_response: Option<&[u8]>,
    ) -> Result<Step<()>, Error> {
        match &self.x509 {
            Some(v) => v.verify_server_cert(end_entity, intermediates, server_name, ocsp_response),
            None => Err(Self::x509_refused()),
        }
    }

    fn verify_server_raw_public_key(&self, spki: &[u8], _: &str) -> Result<Step<()>, Error> {
        self.check(spki)
    }

    fn issuer_spki(&self, end_entity: &[u8], intermediates: &[&[u8]]) -> Option<Vec<u8>> {
        self.x509
            .as_ref()
            .and_then(|v| v.issuer_spki(end_entity, intermediates))
    }

    fn trust_generation(&self) -> u64 {
        self.x509.as_ref().map_or(0, |v| v.generation())
    }
}

impl ClientCertVerifier for RawPublicKeyVerifier {
    fn mandatory(&self) -> bool {
        self.mandatory
    }

    fn verify_client_cert(
        &self,
        end_entity: &[u8],
        intermediates: &[&[u8]],
    ) -> Result<Step<()>, Error> {
        match &self.x509 {
            Some(v) => v.verify_client_cert(end_entity, intermediates),
            None => Err(Self::x509_refused()),
        }
    }

    fn verify_client_raw_public_key(&self, spki: &[u8]) -> Result<Step<()>, Error> {
        self.check(spki)
    }

    fn trust_generation(&self) -> u64 {
        self.x509.as_ref().map_or(0, |v| v.generation())
    }
}
