//! Certificate chain verification outside TLS.
//!
//! Superseded by [`CertificateChain::verify`](crate::CertificateChain::verify)
//! (decisions.md §1.34), which shares this module's implementation; the two
//! functions below are kept as deprecated aliases.
//!
//! [`verify_server_chain`] / [`verify_client_chain`] run `pki-x509`'s RFC 5280
//! path validation against [`TrustStore`], for the TLS server or client
//! usage, plus (server side) the RFC 9525 identity check on the end-entity
//! certificate's `subjectAltName` (DNS name or IP address; never the
//! `commonName`). It is the same validation the TLS connections apply.
//!
//! Validation: this module's tests through `tests/loopback.rs` (valid
//! chain, wrong name, unknown anchor, expired certificate).

use crate::error::{CertificateError, Error, ErrorKind, Facade, Result};
use crate::pki::{Certificate, TrustStore};
use pki_x509::verify::{Purpose, VerifyError, VerifyParams, verify};
use std::time::{SystemTime, UNIX_EPOCH};

/// A chain that passed verification: from the end entity to the trust
/// anchor.
#[derive(Debug, Clone)]
pub struct VerifiedChain {
    /// Certificates, end entity first, anchor last.
    chain: Vec<Certificate>,
}

impl VerifiedChain {
    /// Certificates of the path, end entity first, trust anchor last.
    #[must_use]
    pub fn certificates(&self) -> &[Certificate] {
        &self.chain
    }

    /// End-entity certificate.
    #[must_use]
    pub fn end_entity(&self) -> Option<&Certificate> {
        self.chain.first()
    }

    /// Trust anchor the path leads to.
    #[must_use]
    pub fn anchor(&self) -> Option<&Certificate> {
        self.chain.last()
    }
}

/// Verifies a TLS server chain (`chain`: end entity first, then any
/// intermediates, as sent by a server) against `anchors` at time `at`
/// (`None`: now), and that the end entity carries `host_name` (DNS name or
/// IP address) when given.
///
/// # Errors
///
/// [`ErrorKind::Certificate`] with the reason of the refusal;
/// [`ErrorKind::InvalidInput`] for an empty chain or a time outside the
/// representable range.
#[deprecated(
    since = "0.1.0",
    note = "use `CertificateChain::verify` with `Purpose::Server(name)`"
)]
pub fn verify_server_chain(
    chain: &[Certificate],
    anchors: &TrustStore,
    host_name: Option<&str>,
    at: Option<SystemTime>,
) -> Result<VerifiedChain> {
    let verified = verify_path(chain, anchors, Purpose::SslServer, at, false)?;
    if let (Some(name), Some(leaf)) = (host_name, chain.first()) {
        check_host(leaf, name)?;
    }
    Ok(verified)
}

/// Checks that `leaf` carries `name` (DNS name or IP address, RFC 9525:
/// `subjectAltName` only).
pub(crate) fn check_host(leaf: &Certificate, name: &str) -> Result<()> {
    let cert = pki_x509::Certificate::parse(leaf.der()).facade()?;
    let ok = match pki_x509::hostname::parse_ip(name.as_bytes()) {
        Some(ip) => pki_x509::hostname::check_ip(&cert, &ip),
        None => pki_x509::hostname::check_dns(&cert, name.as_bytes(), 0).is_some(),
    };
    if ok {
        Ok(())
    } else {
        Err(certificate_error(CertificateError::NameMismatch))
    }
}

/// Verifies a TLS client chain (end entity first) against `anchors` at time
/// `at` (`None`: now), for the client authentication usage.
///
/// # Errors
///
/// As [`verify_server_chain`].
#[deprecated(
    since = "0.1.0",
    note = "use `CertificateChain::verify` with `Purpose::Client`"
)]
pub fn verify_client_chain(
    chain: &[Certificate],
    anchors: &TrustStore,
    at: Option<SystemTime>,
) -> Result<VerifiedChain> {
    verify_path(chain, anchors, Purpose::SslClient, at, false)
}

/// Path validation for `purpose`.
pub(crate) fn verify_path(
    chain: &[Certificate],
    anchors: &TrustStore,
    purpose: Purpose,
    at: Option<SystemTime>,
    experimental_fn_dsa: bool,
) -> Result<VerifiedChain> {
    let (leaf, rest) = chain
        .split_first()
        .ok_or_else(|| Error::invalid("empty certificate chain"))?;
    let leaf = leaf.to_x509()?;
    let untrusted = rest
        .iter()
        .map(Certificate::to_x509)
        .collect::<Result<Vec<_>>>()?;
    let mut params = VerifyParams {
        purpose: Some(purpose),
        experimental_fn_dsa,
        ..VerifyParams::default()
    };
    if let Some(t) = at {
        params.time = Some(unix_time(t)?);
    }
    let outcome = verify(&leaf, &untrusted, anchors.store(), &params);
    if !outcome.is_valid() {
        let r = reason(outcome.error);
        return Err(Error::new(
            ErrorKind::Certificate(r),
            format!("{r} ({})", outcome.error.as_str()),
        ));
    }
    Ok(VerifiedChain {
        chain: outcome.chain.iter().map(Certificate::from_x509).collect(),
    })
}

/// Certificate time of `t`.
pub(crate) fn unix_time(t: SystemTime) -> Result<formats_store::der::Time> {
    let secs = match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).ok(),
        Err(e) => i64::try_from(e.duration().as_secs()).ok().map(|s| -s),
    }
    .ok_or_else(|| Error::invalid("verification time out of range"))?;
    formats_store::der::Time::from_unix(secs)
        .map_err(|_| Error::invalid("verification time out of range"))
}

/// Refusal reason of a path validation error.
const fn reason(e: VerifyError) -> CertificateError {
    match e {
        VerifyError::CERT_HAS_EXPIRED | VerifyError::CERT_NOT_YET_VALID => {
            CertificateError::Expired
        }
        VerifyError::CERT_REVOKED => CertificateError::Revoked,
        VerifyError::UNABLE_TO_GET_ISSUER_CERT
        | VerifyError::UNABLE_TO_GET_ISSUER_CERT_LOCALLY
        | VerifyError::DEPTH_ZERO_SELF_SIGNED_CERT
        | VerifyError::SELF_SIGNED_CERT_IN_CHAIN
        | VerifyError::UNABLE_TO_VERIFY_LEAF_SIGNATURE
        | VerifyError::CERT_UNTRUSTED => CertificateError::UnknownIssuer,
        VerifyError::INVALID_PURPOSE => CertificateError::BadUsage,
        _ => CertificateError::Invalid,
    }
}

/// Certificate refusal.
fn certificate_error(reason: CertificateError) -> Error {
    Error::new(ErrorKind::Certificate(reason), reason.to_string())
}
