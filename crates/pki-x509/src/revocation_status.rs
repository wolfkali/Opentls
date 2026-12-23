//! Direct revocation status of one certificate, from a CRL or an OCSP
//! response supplied by the caller (RFC 5280 §6.3, RFC 6960 §3.2), without
//! path validation of the certificate itself and without network access.
//!
//! ## Contract (fail-closed)
//!
//! The certificate and its issuer are given explicitly. A status is
//! returned only when the revocation data is authentic, current and about
//! this certificate; every other case is an error, never [`Status::Good`]:
//!
//! - the issuer must have issued the certificate (issuer name and signature
//!   checked): [`StatusError::NotIssuer`];
//! - **CRL**: issued by that issuer (name, and key identifier when both
//!   sides carry one), the issuer allowed to sign CRLs (`keyUsage` with
//!   `cRLSign` when the extension is present), signature valid,
//!   `thisUpdate` not in the future, `nextUpdate` present and not in the
//!   past, no unhandled critical extension, not a delta CRL (deferred,
//!   CLAUDE.md §0.4), certificate inside the CRL's scope
//!   (`issuingDistributionPoint` and the certificate's distribution
//!   points). A CRL limited to some reasons (`onlySomeReasons`) cannot
//!   prove a certificate good: its absence there gives
//!   [`Status::Unknown`];
//! - **OCSP**: `successful` basic response signed by the issuer or by a
//!   responder certificate the issuer delegated (`id-kp-OCSPSigning`,
//!   issued by the issuer and valid at the check time), a single response
//!   whose `CertID` is this certificate's (any other `CertID` is ignored;
//!   none matching is [`StatusError::NoMatchingResponse`]), `thisUpdate`
//!   not in the future (up to [`OCSP_CLOCK_SKEW`] seconds), `nextUpdate`
//!   present and not in the past.
//!
//! A response without `nextUpdate` (RFC 6960 allows it: "newer information
//! is always available") cannot be proven current and is refused, like a
//! CRL without `nextUpdate`.
//!
//! Validation: this module's tests (in-process PKI: good, revoked, unknown,
//! wrong issuer, tampered signature, stale data, wrong `CertID`, delegated
//! responder with and without `OCSPSigning`).

use core::fmt;

use formats_store::der::Time;

use crate::crl::{ALL_REASONS, CertificateList};
use crate::display::name_canonical;
use crate::extension::KeyUsage;
use crate::ocsp::{
    self, BasicResponse, CertId, CertStatus, OcspVerifyError, OcspVerifyFlags, Response,
};
use crate::verify::{TrustStore, VerifyParams};
use crate::{Error, X509};

/// Tolerated advance of an OCSP `thisUpdate` over the check time, in
/// seconds (clock skew between responder and relying party). `nextUpdate`
/// has no tolerance.
pub const OCSP_CLOCK_SKEW: i64 = 300;

/// Revocation status established from authentic, current data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Not revoked according to the data.
    Good,
    /// Revoked.
    Revoked {
        /// Revocation date.
        time: Time,
        /// `CRLReason` code, if given.
        reason: Option<i64>,
    },
    /// The data does not say (OCSP `unknown`, CRL limited to some reasons).
    Unknown,
}

/// Why no status could be established.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StatusError {
    /// The issuer certificate did not issue the certificate (name or
    /// signature).
    NotIssuer,
    /// The CRL (or OCSP response) was not issued for this issuer.
    IssuerMismatch,
    /// The issuer may not sign CRLs (`keyUsage` without `cRLSign`), or the
    /// OCSP responder is neither the issuer nor delegated by it.
    NotAuthorized,
    /// Invalid signature on the CRL or OCSP response.
    BadSignature,
    /// `thisUpdate` is in the future.
    NotYetValid,
    /// `nextUpdate` is in the past, or absent (freshness unprovable).
    Stale,
    /// The CRL does not cover this certificate (distribution point, user
    /// or CA certificates only, attribute certificates).
    OutOfScope,
    /// No single response of the OCSP response is about this certificate
    /// (wrong `CertID`).
    NoMatchingResponse,
    /// The OCSP response status is not `successful` (value given).
    ResponseStatus(u8),
    /// Feature outside the supported scope: delta CRL, unhandled critical
    /// extension, non-basic OCSP response, unknown `CertID` digest.
    Unsupported,
    /// Malformed input or refused algorithm (core error).
    Core(Error),
}

impl fmt::Display for StatusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotIssuer => f.write_str("the issuer did not issue the certificate"),
            Self::IssuerMismatch => {
                f.write_str("revocation data not issued by the certificate's issuer")
            }
            Self::NotAuthorized => f.write_str("revocation data signer not authorized"),
            Self::BadSignature => f.write_str("invalid signature on the revocation data"),
            Self::NotYetValid => f.write_str("revocation data not yet valid"),
            Self::Stale => f.write_str("revocation data expired or without next update"),
            Self::OutOfScope => f.write_str("CRL does not cover the certificate"),
            Self::NoMatchingResponse => f.write_str("no OCSP response for the certificate"),
            Self::ResponseStatus(s) => {
                write!(f, "OCSP response status {}", ocsp::response_status_str(*s))
            }
            Self::Unsupported => f.write_str("unsupported revocation data"),
            Self::Core(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for StatusError {}

impl From<Error> for StatusError {
    fn from(e: Error) -> Self {
        Self::Core(e)
    }
}

/// Canonical form of a name.
fn canon(n: &crate::name::Name<'_>) -> Result<Vec<u8>, StatusError> {
    Ok(name_canonical(n)?)
}

/// Signature failure: a refused algorithm stays a core error (policy), any
/// other failure is a bad signature.
fn signature_error(e: Error) -> StatusError {
    match e {
        Error::Format(f) if f.is_prohibited() => StatusError::Core(e),
        _ => StatusError::BadSignature,
    }
}

/// Checks that `issuer` issued `cert` (name and signature).
fn check_issued(
    cert: &crate::Certificate<'_>,
    issuer: &crate::Certificate<'_>,
) -> Result<(), StatusError> {
    if canon(&cert.issuer)? != canon(&issuer.subject)? {
        return Err(StatusError::NotIssuer);
    }
    let key = issuer.public_key()?;
    cert.verify_signature(&key)
        .map_err(|e| match signature_error(e) {
            StatusError::BadSignature => StatusError::NotIssuer,
            other => other,
        })
}

/// Status of `cert` (issued by `issuer`) according to `crl`, at `now`
/// (Unix seconds).
///
/// # Errors
///
/// [`StatusError`] (module contract).
pub fn crl_status(
    cert: &X509,
    issuer: &X509,
    crl: &CertificateList<'_>,
    now: i64,
) -> Result<Status, StatusError> {
    let c = cert.cert()?;
    let i = issuer.cert()?;
    check_issued(&c, &i)?;
    let issuer_name = canon(&i.subject)?;
    if canon(&crl.issuer)? != issuer_name {
        return Err(StatusError::IssuerMismatch);
    }
    if let (Some(akid), Some(ski)) = (
        crl.akid.as_ref().and_then(|a| a.key_id),
        i.subject_key_id()?,
    ) && akid != ski
    {
        return Err(StatusError::IssuerMismatch);
    }
    if i.key_usage()?
        .is_some_and(|ku: KeyUsage| ku.0 & KeyUsage::CRL_SIGN == 0)
    {
        return Err(StatusError::NotAuthorized);
    }
    crl.verify_signature(&i.public_key()?)
        .map_err(signature_error)?;
    if crl.base_crl_number.is_some() || crl.has_unhandled_critical() {
        return Err(StatusError::Unsupported);
    }
    if crl.this_update.unix() > now {
        return Err(StatusError::NotYetValid);
    }
    match crl.next_update {
        Some(n) if n.unix() >= now => {}
        _ => return Err(StatusError::Stale),
    }
    let reasons = crate::verify::crl_scope(cert, crl).ok_or(StatusError::OutOfScope)?;
    if let Some(entry) = crl.find_revoked(c.serial, &issuer_name) {
        return Ok(Status::Revoked {
            time: entry.revocation_date,
            reason: entry.reason,
        });
    }
    Ok(if reasons & ALL_REASONS == ALL_REASONS {
        Status::Good
    } else {
        Status::Unknown
    })
}

/// Status of `cert` (issued by `issuer`) according to the OCSP response
/// `response`, at `now` (Unix seconds).
///
/// # Errors
///
/// [`StatusError`] (module contract).
pub fn ocsp_status(
    cert: &X509,
    issuer: &X509,
    response: &Response<'_>,
    now: i64,
) -> Result<Status, StatusError> {
    let c = cert.cert()?;
    let i = issuer.cert()?;
    check_issued(&c, &i)?;
    if response.status != ocsp::status::SUCCESSFUL {
        return Err(StatusError::ResponseStatus(response.status));
    }
    let basic = response.basic.as_ref().ok_or(StatusError::Unsupported)?;
    verify_responder(basic, issuer, now)?;
    let mut single = None;
    for s in &basic.responses {
        let Some(md) = s.cert_id.digest() else {
            continue;
        };
        if CertId::new(md, &c, &i)?.matches(&s.cert_id) {
            single = Some(s);
            break;
        }
    }
    let single = single.ok_or(StatusError::NoMatchingResponse)?;
    if single.this_update.unix() > now.saturating_add(OCSP_CLOCK_SKEW) {
        return Err(StatusError::NotYetValid);
    }
    match single.next_update {
        Some(n) if n.unix() >= now && n.unix() >= single.this_update.unix() => {}
        _ => return Err(StatusError::Stale),
    }
    Ok(match single.status {
        CertStatus::Good => Status::Good,
        CertStatus::Revoked { time, reason } => Status::Revoked { time, reason },
        CertStatus::Unknown => Status::Unknown,
    })
}

/// The response is signed by `issuer`, or by a responder certificate
/// delegated by `issuer` and valid at `now` (`OCSP_basic_verify` with the
/// issuer as the only, partial-chain, anchor).
fn verify_responder(basic: &BasicResponse<'_>, issuer: &X509, now: i64) -> Result<(), StatusError> {
    let mut store = TrustStore::new();
    store.try_add(issuer.clone())?;
    let mut params = VerifyParams {
        time: Some(Time::from_unix(now).map_err(Error::from)?),
        ..VerifyParams::default()
    };
    params.flags.partial_chain = true;
    let supplied = [issuer.clone()];
    ocsp::basic_verify(
        basic,
        &supplied,
        &store,
        &params,
        OcspVerifyFlags::default(),
    )
    .map_err(|e| match e {
        OcspVerifyError::SignatureFailure | OcspVerifyError::NoSignerKey => {
            StatusError::BadSignature
        }
        OcspVerifyError::NoRevocationData => StatusError::NoMatchingResponse,
        OcspVerifyError::UnknownDigest => StatusError::Unsupported,
        OcspVerifyError::SignerNotFound
        | OcspVerifyError::NotAuthorized
        | OcspVerifyError::CertificateVerify(_) => StatusError::NotAuthorized,
    })?;
    // A delegated responder must carry `id-kp-OCSPSigning` (checked by
    // `basic_verify`); the issuer signing directly needs no extension.
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;
    use crate::ocsp::{CertIdHash, ResponseBuilder, SingleResponseSpec};
    use crate::testpki::{self, CA, LEAF, cert, key};
    use formats_store::der::{self, BitStringOctets, Constructed, Raw, Tag};
    use formats_store::key::PrivateKey;
    use formats_store::signature::SignatureAlgorithm;

    const DAY: i64 = 86_400;

    fn now() -> i64 {
        Time::now().unwrap().unix()
    }

    fn t(s: i64) -> Time {
        Time::from_unix(s).unwrap()
    }

    /// CRL by `issuer` revoking `serials`, valid over `[this, next]`.
    fn crl(
        issuer: &X509,
        k: &PrivateKey,
        serials: &[&[u8]],
        this: i64,
        next: Option<i64>,
        extensions: &[u8],
    ) -> Vec<u8> {
        let alg = SignatureAlgorithm::default_for(&k.public_key()).unwrap();
        let alg_der = alg.to_der().unwrap();
        let mut tbs = crate::encode_tlv(Tag::INTEGER, &[1]).unwrap();
        tbs.extend_from_slice(&alg_der);
        tbs.extend_from_slice(issuer.cert().unwrap().subject.raw);
        tbs.extend_from_slice(&der::to_vec(&t(this).encode_rfc5280()).unwrap());
        if let Some(n) = next {
            tbs.extend_from_slice(&der::to_vec(&t(n).encode_rfc5280()).unwrap());
        }
        if !serials.is_empty() {
            let mut list = Vec::new();
            for s in serials {
                let mut e = crate::encode_tlv(Tag::INTEGER, s).unwrap();
                e.extend_from_slice(&der::to_vec(&t(this).encode_rfc5280()).unwrap());
                list.extend_from_slice(&crate::encode_tlv(Tag::SEQUENCE, &e).unwrap());
            }
            tbs.extend_from_slice(&crate::encode_tlv(Tag::SEQUENCE, &list).unwrap());
        }
        if !extensions.is_empty() {
            let seq = crate::encode_tlv(Tag::SEQUENCE, extensions).unwrap();
            tbs.extend_from_slice(&crate::encode_tlv(Tag::context(0, true), &seq).unwrap());
        }
        let tbs = crate::encode_tlv(Tag::SEQUENCE, &tbs).unwrap();
        let sig = k.sign(&alg, &tbs).unwrap();
        der::to_vec(&Constructed {
            tag: Tag::SEQUENCE,
            items: &[&Raw(&tbs), &Raw(&alg_der), &BitStringOctets(&sig)],
        })
        .unwrap()
    }

    fn crl_check(cert: &X509, issuer: &X509, der: &[u8], at: i64) -> Result<Status, StatusError> {
        crl_status(cert, issuer, &CertificateList::parse(der).unwrap(), at)
    }

    #[test]
    fn crl_good_revoked_and_failures() {
        let ([root, int, leaf], [rk, ik, _]) = testpki::chain_with_keys();
        let n = now();
        let good = crl(&int, &ik, &[&[9]], n - DAY, Some(n + DAY), &[]);
        assert_eq!(crl_check(&leaf, &int, &good, n), Ok(Status::Good));
        let revoked = crl(&int, &ik, &[&[3]], n - DAY, Some(n + DAY), &[]);
        assert!(matches!(
            crl_check(&leaf, &int, &revoked, n),
            Ok(Status::Revoked { reason: None, .. })
        ));
        // Stale, not yet valid, without nextUpdate.
        let stale = crl(&int, &ik, &[], n - 2 * DAY, Some(n - DAY), &[]);
        assert_eq!(crl_check(&leaf, &int, &stale, n), Err(StatusError::Stale));
        let future = crl(&int, &ik, &[], n + DAY, Some(n + 2 * DAY), &[]);
        assert_eq!(
            crl_check(&leaf, &int, &future, n),
            Err(StatusError::NotYetValid)
        );
        let open = crl(&int, &ik, &[], n - DAY, None, &[]);
        assert_eq!(crl_check(&leaf, &int, &open, n), Err(StatusError::Stale));
        // Signed by another key under the issuer's name.
        let forged = crl(&int, &rk, &[], n - DAY, Some(n + DAY), &[]);
        assert_eq!(
            crl_check(&leaf, &int, &forged, n),
            Err(StatusError::BadSignature)
        );
        // Tampered byte in the signature.
        let mut tampered = good.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert_eq!(
            crl_check(&leaf, &int, &tampered, n),
            Err(StatusError::BadSignature)
        );
        // CRL of another issuer; wrong issuer for the certificate.
        let root_crl = crl(&root, &rk, &[], n - DAY, Some(n + DAY), &[]);
        assert_eq!(
            crl_check(&leaf, &int, &root_crl, n),
            Err(StatusError::IssuerMismatch)
        );
        assert_eq!(
            crl_check(&leaf, &root, &root_crl, n),
            Err(StatusError::NotIssuer)
        );
        // The intermediate under the root's CRL.
        assert_eq!(crl_check(&int, &root, &root_crl, n), Ok(Status::Good));
    }

    #[test]
    fn crl_issuer_without_crl_sign_and_scope() {
        let rk = key();
        let ca = cert(
            "NoCrlSign",
            &rk,
            None,
            &[
                ("basicConstraints", "critical,CA:TRUE"),
                ("keyUsage", "critical,keyCertSign"),
                ("subjectKeyIdentifier", "hash"),
            ],
            1,
        );
        let lk = key();
        let leaf = cert("leaf.example", &lk, Some((&ca, &rk)), LEAF, 2);
        let n = now();
        let c = crl(&ca, &rk, &[], n - DAY, Some(n + DAY), &[]);
        assert_eq!(
            crl_check(&leaf, &ca, &c, n),
            Err(StatusError::NotAuthorized)
        );

        // IDP onlyContainsCACerts: a leaf is out of scope; delta CRL refused.
        let (rk, ik) = (key(), key());
        let root = cert("Root", &rk, None, CA, 1);
        let int = cert("Int", &ik, Some((&root, &rk)), CA, 2);
        let leaf = cert("leaf.example", &lk, Some((&int, &ik)), LEAF, 3);
        // SEQUENCE { OID idp, critical, OCTET STRING { SEQUENCE { [2] TRUE } } }
        let idp_ca = [
            0x30, 0x0F, 0x06, 0x03, 0x55, 0x1D, 0x1C, 0x01, 0x01, 0xFF, 0x04, 0x05, 0x30, 0x03,
            0x82, 0x01, 0xFF,
        ];
        let c = crl(&int, &ik, &[], n - DAY, Some(n + DAY), &idp_ca);
        assert_eq!(crl_check(&leaf, &int, &c, n), Err(StatusError::OutOfScope));
        // cRLNumber = 2, deltaCRLIndicator (critical) = 1.
        let delta = [
            0x30, 0x0A, 0x06, 0x03, 0x55, 0x1D, 0x14, 0x04, 0x03, 0x02, 0x01, 0x02, 0x30, 0x0D,
            0x06, 0x03, 0x55, 0x1D, 0x1B, 0x01, 0x01, 0xFF, 0x04, 0x03, 0x02, 0x01, 0x01,
        ];
        let c = crl(&int, &ik, &[], n - DAY, Some(n + DAY), &delta[..]);
        assert_eq!(crl_check(&leaf, &int, &c, n), Err(StatusError::Unsupported));
    }

    /// OCSP response for `subject` issued by `issuer`, signed by `signer`.
    fn ocsp(
        subject: &X509,
        issuer: &X509,
        signer: (&X509, &PrivateKey),
        status: CertStatus,
        this: i64,
        next: Option<i64>,
    ) -> Vec<u8> {
        ocsp_with(subject, issuer, signer, status, this, next, false)
    }

    fn ocsp_with(
        subject: &X509,
        issuer: &X509,
        signer: (&X509, &PrivateKey),
        status: CertStatus,
        this: i64,
        next: Option<i64>,
        no_certs: bool,
    ) -> Vec<u8> {
        let id = CertId::new(
            CertIdHash::DEFAULT,
            &subject.cert().unwrap(),
            &issuer.cert().unwrap(),
        )
        .unwrap();
        let b = ResponseBuilder {
            responses: vec![SingleResponseSpec {
                cert_id: id,
                status,
                this_update: t(this),
                next_update: next.map(t),
                extensions: Vec::new(),
            }],
            no_certs,
            ..ResponseBuilder::default()
        };
        b.sign(signer.1, signer.0, None).unwrap().der().to_vec()
    }

    fn ocsp_check(cert: &X509, issuer: &X509, der: &[u8], at: i64) -> Result<Status, StatusError> {
        ocsp_status(cert, issuer, &Response::parse(der).unwrap(), at)
    }

    #[test]
    fn ocsp_by_issuer() {
        let ([root, int, leaf], [rk, ik, _]) = testpki::chain_with_keys();
        let n = now();
        let next = Some(n + DAY);
        let good = ocsp(&leaf, &int, (&int, &ik), CertStatus::Good, n - 60, next);
        assert_eq!(ocsp_check(&leaf, &int, &good, n), Ok(Status::Good));
        let revoked = CertStatus::Revoked {
            time: t(n - DAY),
            reason: Some(1),
        };
        let r = ocsp(&leaf, &int, (&int, &ik), revoked, n - 60, next);
        assert_eq!(
            ocsp_check(&leaf, &int, &r, n),
            Ok(Status::Revoked {
                time: t(n - DAY),
                reason: Some(1)
            })
        );
        let u = ocsp(&leaf, &int, (&int, &ik), CertStatus::Unknown, n - 60, next);
        assert_eq!(ocsp_check(&leaf, &int, &u, n), Ok(Status::Unknown));
        // Stale, without nextUpdate, in the future.
        let stale = ocsp(
            &leaf,
            &int,
            (&int, &ik),
            CertStatus::Good,
            n - 2 * DAY,
            Some(n - DAY),
        );
        assert_eq!(ocsp_check(&leaf, &int, &stale, n), Err(StatusError::Stale));
        let open = ocsp(&leaf, &int, (&int, &ik), CertStatus::Good, n - 60, None);
        assert_eq!(ocsp_check(&leaf, &int, &open, n), Err(StatusError::Stale));
        let future = ocsp(&leaf, &int, (&int, &ik), CertStatus::Good, n + 3600, next);
        assert_eq!(
            ocsp_check(&leaf, &int, &future, n),
            Err(StatusError::NotYetValid)
        );
        // Response about another certificate (the intermediate) of another
        // issuer: wrong CertID / unauthorized signer.
        let other = ocsp(&int, &root, (&root, &rk), CertStatus::Good, n - 60, next);
        assert_eq!(
            ocsp_check(&leaf, &int, &other, n),
            Err(StatusError::NotAuthorized)
        );
        let lk2 = key();
        let sibling = cert("other.example", &lk2, Some((&int, &ik)), LEAF, 9);
        let wrong_id = ocsp(&sibling, &int, (&int, &ik), CertStatus::Good, n - 60, next);
        assert_eq!(
            ocsp_check(&leaf, &int, &wrong_id, n),
            Err(StatusError::NoMatchingResponse)
        );
        // Without attached certificates (signer found as the issuer), then
        // with a damaged signature.
        let bare = ocsp_with(
            &leaf,
            &int,
            (&int, &ik),
            CertStatus::Good,
            n - 60,
            next,
            true,
        );
        assert_eq!(ocsp_check(&leaf, &int, &bare, n), Ok(Status::Good));
        let mut tampered = bare;
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert_eq!(
            ocsp_check(&leaf, &int, &tampered, n),
            Err(StatusError::BadSignature)
        );
        // Error status.
        let e = ocsp::OcspResponse::error(ocsp::status::TRY_LATER).unwrap();
        assert_eq!(
            ocsp_check(&leaf, &int, e.der(), n),
            Err(StatusError::ResponseStatus(ocsp::status::TRY_LATER))
        );
    }

    #[test]
    fn ocsp_delegated_responder() {
        let ([_, int, leaf], [_, ik, _]) = testpki::chain_with_keys();
        let n = now();
        let next = Some(n + DAY);
        let rk = key();
        let responder = cert(
            "responder",
            &rk,
            Some((&int, &ik)),
            &[
                ("basicConstraints", "CA:FALSE"),
                ("keyUsage", "critical,digitalSignature"),
                ("extendedKeyUsage", "OCSPSigning"),
                ("authorityKeyIdentifier", "keyid"),
            ],
            7,
        );
        let ok = ocsp(
            &leaf,
            &int,
            (&responder, &rk),
            CertStatus::Good,
            n - 60,
            next,
        );
        assert_eq!(ocsp_check(&leaf, &int, &ok, n), Ok(Status::Good));
        // Same key, without OCSPSigning: not authorized.
        let plain = cert(
            "responder",
            &rk,
            Some((&int, &ik)),
            &[("basicConstraints", "CA:FALSE")],
            8,
        );
        let bad = ocsp(&leaf, &int, (&plain, &rk), CertStatus::Good, n - 60, next);
        assert_eq!(
            ocsp_check(&leaf, &int, &bad, n),
            Err(StatusError::NotAuthorized)
        );
        // Self-made responder certificate (not issued by the issuer).
        let rogue = cert(
            "responder",
            &rk,
            None,
            &[("extendedKeyUsage", "OCSPSigning")],
            9,
        );
        let bad = ocsp(&leaf, &int, (&rogue, &rk), CertStatus::Good, n - 60, next);
        assert_eq!(
            ocsp_check(&leaf, &int, &bad, n),
            Err(StatusError::NotAuthorized)
        );
    }
}
