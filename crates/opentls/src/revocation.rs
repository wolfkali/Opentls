//! Revocation status from a CRL or an OCSP response (decisions.md §1.34,
//! block 4), without network access.
//!
//! - [`Crl`]: a certificate revocation list (CRL v2, RFC 5280 §5).
//! - [`OcspResponse`]: an OCSP response (RFC 6960), for example fetched by
//!   the application or stapled by a server.
//! - [`RevocationStatus::check`]: status of one certificate, given its
//!   issuer, from one [`RevocationSource`].
//!
//! **Fail-closed.** A status is returned only for authentic, current data
//! about this certificate. A bad signature, data not issued by (or for) the
//! issuer, a signer the issuer did not authorize, stale data (`nextUpdate`
//! in the past or absent), data not yet valid, a CRL that does not cover the
//! certificate, an OCSP response without this certificate's `CertID`, or
//! an unsuccessful OCSP response are errors of kind
//! `ErrorKind::Certificate(CertificateError::BadStatusResponse)`,
//! never [`RevocationStatus::Good`]. An issuer that did not issue the
//! certificate is `ErrorKind::InvalidInput`;
//! a refused algorithm (SHA-1 signature…) is
//! `ErrorKind::Prohibited`.
//!
//! The checks are `pki-x509`'s (`revocation_status`); this module only
//! translates types. Delta CRLs are not supported (refused).
//!
//! Validation: this module's tests; `tests/pki_validation.rs`.

use crate::error::{CertificateError, Error, ErrorKind, Facade, Result};
use crate::pki::Certificate;
use crate::verify::unix_time;
use pki_x509::revocation_status::{self, Status, StatusError};
use std::time::{Duration, SystemTime};

/// A certificate revocation list (strict DER, parsed on construction).
#[derive(Clone, PartialEq, Eq)]
pub struct Crl {
    /// Core CRL.
    crl: pki_x509::Crl,
}

impl core::fmt::Debug for Crl {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Crl")
            .field("len", &self.crl.der().len())
            .finish_non_exhaustive()
    }
}

/// `SystemTime` of a DER time.
fn system_time(t: formats_store::der::Time) -> SystemTime {
    let s = t.unix();
    let magnitude = Duration::from_secs(s.unsigned_abs());
    let shifted = if s >= 0 {
        SystemTime::UNIX_EPOCH.checked_add(magnitude)
    } else {
        SystemTime::UNIX_EPOCH.checked_sub(magnitude)
    };
    shifted.unwrap_or(SystemTime::UNIX_EPOCH)
}

impl Crl {
    /// CRL from its DER encoding.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] for a
    /// malformed CRL.
    pub fn from_der(der: impl Into<Vec<u8>>) -> Result<Self> {
        Ok(Self {
            crl: pki_x509::Crl::from_der(der.into()).facade()?,
        })
    }

    /// First `X509 CRL` block of a PEM text.
    ///
    /// # Errors
    ///
    /// No CRL block, invalid PEM or CRL.
    pub fn from_pem(pem: &[u8]) -> Result<Self> {
        Ok(Self {
            crl: pki_x509::Crl::from_pem(pem).facade()?,
        })
    }

    /// DER encoding.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        self.crl.der()
    }

    /// PEM encoding (`X509 CRL`).
    ///
    /// # Errors
    ///
    /// Encoding error (in practice none).
    pub fn to_pem(&self) -> Result<String> {
        self.crl.to_pem().facade()
    }

    /// Issuer distinguished name in RFC 2253 form; empty if it cannot be
    /// displayed.
    #[must_use]
    pub fn issuer(&self) -> String {
        self.crl
            .crl()
            .ok()
            .and_then(|c| {
                pki_x509::display::name_print(&c.issuer, 0, pki_x509::display::flags::RFC2253).ok()
            })
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default()
    }

    /// `thisUpdate`: issue date of the list.
    #[must_use]
    pub fn this_update(&self) -> SystemTime {
        self.crl
            .crl()
            .map_or(SystemTime::UNIX_EPOCH, |c| system_time(c.this_update))
    }

    /// `nextUpdate`: date by which a newer list is issued (`None` if
    /// absent; such a list is refused by [`RevocationStatus::check`]).
    #[must_use]
    pub fn next_update(&self) -> Option<SystemTime> {
        self.crl
            .crl()
            .ok()
            .and_then(|c| c.next_update)
            .map(system_time)
    }
}

/// An OCSP response (strict DER, parsed on construction).
#[derive(Clone, PartialEq, Eq)]
pub struct OcspResponse {
    /// Core response.
    response: pki_x509::ocsp::OcspResponse,
}

impl core::fmt::Debug for OcspResponse {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OcspResponse")
            .field("len", &self.response.der().len())
            .finish_non_exhaustive()
    }
}

impl OcspResponse {
    /// Response from its DER encoding (`OCSPResponse`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] for a
    /// malformed response.
    pub fn from_der(der: impl Into<Vec<u8>>) -> Result<Self> {
        Ok(Self {
            response: pki_x509::ocsp::OcspResponse::from_der(der.into()).facade()?,
        })
    }

    /// DER encoding.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        self.response.der()
    }
}

/// Revocation data to check a certificate against.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum RevocationSource<'a> {
    /// A CRL issued by the certificate's issuer.
    Crl(&'a Crl),
    /// An OCSP response signed by the issuer or a responder it delegated.
    Ocsp(&'a OcspResponse),
}

/// Reason a certificate was revoked (`CRLReason`, RFC 5280 §5.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RevocationReason {
    /// `unspecified` (also used for unrecognised codes).
    Unspecified,
    /// `keyCompromise`.
    KeyCompromise,
    /// `cACompromise`.
    CaCompromise,
    /// `affiliationChanged`.
    AffiliationChanged,
    /// `superseded`.
    Superseded,
    /// `cessationOfOperation`.
    CessationOfOperation,
    /// `certificateHold`.
    CertificateHold,
    /// `removeFromCRL`.
    RemoveFromCrl,
    /// `privilegeWithdrawn`.
    PrivilegeWithdrawn,
    /// `aACompromise`.
    AaCompromise,
}

impl RevocationReason {
    /// Reason of a `CRLReason` code.
    const fn from_code(code: i64) -> Self {
        match code {
            1 => Self::KeyCompromise,
            2 => Self::CaCompromise,
            3 => Self::AffiliationChanged,
            4 => Self::Superseded,
            5 => Self::CessationOfOperation,
            6 => Self::CertificateHold,
            8 => Self::RemoveFromCrl,
            9 => Self::PrivilegeWithdrawn,
            10 => Self::AaCompromise,
            _ => Self::Unspecified,
        }
    }
}

/// Revocation status of a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RevocationStatus {
    /// Not revoked, according to authentic and current data.
    Good,
    /// Revoked.
    Revoked {
        /// Reason, if the data gives one.
        reason: Option<RevocationReason>,
        /// Revocation date.
        time: SystemTime,
    },
    /// The data does not say: OCSP `unknown`, or a CRL limited to some
    /// revocation reasons that does not list the certificate.
    Unknown,
}

impl RevocationStatus {
    /// Status of `certificate`, issued by `issuer`, according to `source`,
    /// at `time` (`None`: now). Only [`RevocationStatus::Good`] lets the
    /// certificate be used.
    ///
    /// ```no_run
    /// use opentls::{Certificate, Crl, RevocationSource, RevocationStatus};
    ///
    /// fn is_good(cert: &Certificate, issuer: &Certificate, crl_der: Vec<u8>) -> opentls::Result<bool> {
    ///     let crl = Crl::from_der(crl_der)?;
    ///     let status = RevocationStatus::check(cert, issuer, RevocationSource::Crl(&crl), None)?;
    ///     Ok(status == RevocationStatus::Good)
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Module documentation (fail-closed rules).
    pub fn check(
        certificate: &Certificate,
        issuer: &Certificate,
        source: RevocationSource<'_>,
        time: Option<SystemTime>,
    ) -> Result<Self> {
        let now = unix_time(time.unwrap_or_else(SystemTime::now))?.unix();
        let cert = certificate.to_x509()?;
        let issuer = issuer.to_x509()?;
        let status = match source {
            RevocationSource::Crl(crl) => {
                let list = crl.crl.crl().facade()?;
                revocation_status::crl_status(&cert, &issuer, &list, now)
            }
            RevocationSource::Ocsp(resp) => {
                let parsed = resp.response.response().facade()?;
                revocation_status::ocsp_status(&cert, &issuer, &parsed, now)
            }
        };
        match status {
            Ok(Status::Good) => Ok(Self::Good),
            Ok(Status::Revoked { time, reason }) => Ok(Self::Revoked {
                reason: reason.map(RevocationReason::from_code),
                time: system_time(time),
            }),
            Ok(Status::Unknown) => Ok(Self::Unknown),
            Err(e) => Err(status_error(e)),
        }
    }
}

/// Façade error of a core status error.
fn status_error(e: StatusError) -> Error {
    match e {
        StatusError::Core(c) => Error::pki(c),
        StatusError::NotIssuer => Error::invalid(e.to_string()),
        other => Error::new(
            ErrorKind::Certificate(CertificateError::BadStatusResponse),
            other.to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons_and_errors() {
        assert_eq!(
            RevocationReason::from_code(1),
            RevocationReason::KeyCompromise
        );
        assert_eq!(
            RevocationReason::from_code(7),
            RevocationReason::Unspecified
        );
        assert_eq!(
            RevocationReason::from_code(10),
            RevocationReason::AaCompromise
        );
        assert_eq!(
            status_error(StatusError::Stale).certificate_error(),
            Some(CertificateError::BadStatusResponse)
        );
        assert_eq!(
            status_error(StatusError::NotIssuer).kind(),
            ErrorKind::InvalidInput
        );
        assert!(Crl::from_der(vec![0x30, 0x00]).is_err());
        assert!(Crl::from_pem(b"nothing").is_err());
        assert!(OcspResponse::from_der(vec![0x30, 0x00]).is_err());
    }
}
