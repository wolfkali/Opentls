//! Certificate Transparency on the client side (RFC 6962 §3.3,
//! decisions.md §1.32).
//!
//! - Request: an empty `signed_certificate_timestamp` extension (18) in the
//!   `ClientHello` when [`ClientConfig::with_sct_request`] or
//!   [`ClientConfig::with_ct_policy`] is set. The server answers in the
//!   end-entity `CertificateEntry` (TLS 1.3) or in the `ServerHello`
//!   (TLS 1.2); the raw list is kept (`peer_sct_list`). An unsolicited
//!   extension is refused (`unsupported_extension`), as any other.
//! - Policy: once the chain is verified (immediately or after a deferred
//!   verification), [`enforce`] evaluates the SCTs of the three sources
//!   (`pki-x509` [`CtPolicy`](pki_x509::ct::CtPolicy)) at the configured
//!   clock's time; the issuer key needed by precertificate SCTs is found
//!   among the intermediates received, then through
//!   [`ServerCertVerifier::issuer_spki`](crate::verify::ServerCertVerifier::issuer_spki)
//!   (trust anchors of [`WebPkiVerifier`](crate::verify::WebPkiVerifier)).
//!   Not met: `handshake_failure` with
//!   [`CertificateError::CtPolicy`].
//! - Server: [`CertifiedKey::with_sct_list`](crate::sign::CertifiedKey::with_sct_list)
//!   sends a configured list to clients that request it.
//!
//! Validation: `tests/ct.rs` (TLS 1.3 and 1.2, every source, policy
//! met and not met, deferred verification).

use crate::Error;
use crate::alert::AlertDescription;
use crate::config::ClientConfig;
use crate::conn::Negotiated;
use crate::error::CertificateError;

/// Largest SCT list accepted from the server (the TLS list limit).
const MAX_LIST: usize = pki_x509::ct::MAX_SCT_LIST_LEN;

/// Checks and keeps the server's `signed_certificate_timestamp` extension
/// data `d` (the raw list; judged only by the policy).
pub(crate) fn keep_list(info: &mut Negotiated, d: &[u8]) -> Result<(), Error> {
    if d.len() < 2 || d.len() > MAX_LIST {
        return Err(Error::decode("signed_certificate_timestamp: bad length"));
    }
    info.peer_sct_list = Some(d.to_vec());
    Ok(())
}

/// SPKI of the certificate among `candidates` that issued `leaf` (name
/// match and signature verified).
pub(crate) fn find_issuer<'a>(
    leaf: &[u8],
    candidates: impl IntoIterator<Item = &'a [u8]>,
) -> Option<Vec<u8>> {
    let l = pki_x509::Certificate::parse(leaf).ok()?;
    candidates.into_iter().find_map(|d| {
        let c = pki_x509::Certificate::parse(d).ok()?;
        if c.subject.raw != l.issuer.raw {
            return None;
        }
        let key = c.public_key().ok()?;
        l.verify_signature(&key).ok()?;
        Some(c.spki.to_vec())
    })
}

/// Applies the configured Certificate Transparency policy to the verified
/// server chain (`info.peer_certs`), with the stapled OCSP response
/// `ocsp`; the evaluation is kept in `info.ct`.
pub(crate) fn enforce(
    config: &ClientConfig,
    info: &mut Negotiated,
    ocsp: Option<&[u8]>,
) -> Result<(), Error> {
    let Some(policy) = &config.ct_policy else {
        return Ok(());
    };
    let Some((leaf, rest)) = info.peer_certs.split_first() else {
        return Ok(());
    };
    let intermediates: Vec<&[u8]> = rest.iter().map(Vec::as_slice).collect();
    let issuer = find_issuer(leaf, intermediates.iter().copied())
        .or_else(|| config.verifier.issuer_spki(leaf, &intermediates));
    let eval = policy
        .evaluate(
            leaf,
            issuer.as_deref(),
            info.peer_sct_list.as_deref(),
            ocsp,
            (config.clock)(),
        )
        .map_err(|_| {
            Error::certificate(
                AlertDescription::BadCertificate,
                CertificateError::Invalid,
                "unreadable certificate",
            )
        })?;
    let satisfied = eval.satisfied;
    info.ct = Some(eval);
    if satisfied {
        Ok(())
    } else {
        Err(Error::certificate(
            AlertDescription::HandshakeFailure,
            CertificateError::CtPolicy,
            "Certificate Transparency policy not met: not enough valid SCTs",
        ))
    }
}
