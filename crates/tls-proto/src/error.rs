//! `tls-proto` errors.
//!
//! Each fatal error carries the TLS alert to send to the peer
//! ([`Error::alert`]); a connection that has hit a fatal error
//! stays unusable. Messages contain only constants
//! (no peer data and no secret).
//!
//! Validation: this module's tests.

use crate::alert::AlertDescription;
use core::fmt;

/// Reason why a peer certificate chain was refused locally (carried by
/// [`Error::Certificate`], whose alert stays the one of RFC 8446 §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CertificateError {
    /// No path to a trust anchor (`unknown_ca`).
    UnknownIssuer,
    /// A certificate of the chain is expired or not yet valid
    /// (`certificate_expired`).
    Expired,
    /// A certificate of the chain is revoked (`certificate_revoked`).
    Revoked,
    /// The end-entity certificate does not carry the expected server name
    /// (RFC 9525, `subjectAltName` only; `bad_certificate`).
    NameMismatch,
    /// Key usage, extended key usage or basic constraints forbid this use
    /// (`unsupported_certificate`).
    BadUsage,
    /// Missing or unusable stapled OCSP response
    /// (`bad_certificate_status_response`).
    BadStatusResponse,
    /// A client certificate was required but none was presented
    /// (`certificate_required`).
    Required,
    /// The peer presented a raw public key (RFC 7250) that is not among the
    /// trusted ones (`certificate_unknown`, OpenSSL's
    /// `X509_V_ERR_RPK_UNTRUSTED`).
    UntrustedRawPublicKey,
    /// The Certificate Transparency policy is not met: fewer valid SCTs
    /// from distinct logs than required (decisions.md §1.32;
    /// `handshake_failure`, as OpenSSL's `SSL_R_NO_VALID_SCTS`).
    CtPolicy,
    /// No DANE TLSA record of the destination matches the chain
    /// (RFC 6698, RFC 7671; OpenSSL's `X509_V_ERR_DANE_NO_MATCH`;
    /// `bad_certificate`).
    DaneMismatch,
    /// Any other defect (unreadable certificate, bad signature, path length
    /// exceeded…; `bad_certificate`).
    Invalid,
}

/// Error returned by the TLS stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Protocol fault detected locally; the connection ends
    /// with the fatal alert `alert`.
    Protocol {
        /// Alert to send.
        alert: AlertDescription,
        /// Explanation (constant).
        reason: &'static str,
    },
    /// Fatal alert received from the peer.
    AlertReceived(AlertDescription),
    /// Prohibited version, algorithm or mechanism (CLAUDE.md §0.2,
    /// decisions.md §1.18).
    Prohibited {
        /// Alert to send (`protocol_version`, `handshake_failure`, …).
        alert: AlertDescription,
        /// Refused item.
        what: &'static str,
        /// Reason for the refusal.
        reason: &'static str,
    },
    /// The peer's certificate chain (or its absence) was refused locally;
    /// the connection ends with the fatal alert `alert`.
    Certificate {
        /// Alert to send (`bad_certificate`, `unknown_ca`, …).
        alert: AlertDescription,
        /// Typed reason of the refusal.
        error: CertificateError,
        /// Explanation (constant).
        reason: &'static str,
    },
    /// Failure of a `crypto-core` primitive (alert `internal_error`).
    Crypto(crypto_core::Error),
    /// Invalid parameter supplied by the application (no alert: the
    /// fault is local and the connection has not started).
    InvalidConfig(&'static str),
    /// The private key does not match the end-entity certificate's public
    /// key (OpenSSL's `KEY_VALUES_MISMATCH`; no alert, local fault).
    KeyMismatch,
    /// The connection is closed or has already failed.
    ConnectionClosed,
}

impl Error {
    /// Protocol fault `alert`.
    #[must_use]
    pub const fn protocol(alert: AlertDescription, reason: &'static str) -> Self {
        Self::Protocol { alert, reason }
    }

    /// Malformed message (`decode_error`).
    #[must_use]
    pub const fn decode(reason: &'static str) -> Self {
        Self::protocol(AlertDescription::DecodeError, reason)
    }

    /// Out-of-range parameter (`illegal_parameter`).
    #[must_use]
    pub const fn illegal(reason: &'static str) -> Self {
        Self::protocol(AlertDescription::IllegalParameter, reason)
    }

    /// Unexpected message (`unexpected_message`).
    #[must_use]
    pub const fn unexpected(reason: &'static str) -> Self {
        Self::protocol(AlertDescription::UnexpectedMessage, reason)
    }

    /// Refused peer certificate: alert `alert`, typed reason `error`.
    #[must_use]
    pub const fn certificate(
        alert: AlertDescription,
        error: CertificateError,
        reason: &'static str,
    ) -> Self {
        Self::Certificate {
            alert,
            error,
            reason,
        }
    }

    /// Typed reason of a refused peer certificate, if this is one.
    #[must_use]
    pub const fn certificate_error(&self) -> Option<CertificateError> {
        match self {
            Self::Certificate { error, .. } => Some(*error),
            _ => None,
        }
    }

    /// Internal error (`internal_error`).
    #[must_use]
    pub const fn internal(reason: &'static str) -> Self {
        Self::protocol(AlertDescription::InternalError, reason)
    }

    /// Fatal alert to send to the peer, if any.
    #[must_use]
    pub const fn alert(&self) -> Option<AlertDescription> {
        match self {
            Self::Protocol { alert, .. }
            | Self::Prohibited { alert, .. }
            | Self::Certificate { alert, .. } => Some(*alert),
            Self::Crypto(_) => Some(AlertDescription::InternalError),
            Self::AlertReceived(_)
            | Self::InvalidConfig(_)
            | Self::KeyMismatch
            | Self::ConnectionClosed => None,
        }
    }
}

impl From<crypto_core::Error> for Error {
    fn from(e: crypto_core::Error) -> Self {
        Self::Crypto(e)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol { alert, reason } | Self::Certificate { alert, reason, .. } => {
                write!(f, "TLS: {reason} (alert {alert:?})")
            }
            Self::AlertReceived(a) => write!(f, "TLS: fatal alert received from the peer ({a:?})"),
            Self::Prohibited { what, reason, .. } => {
                write!(f, "TLS: {what} refused by the OpenTLS policy: {reason}")
            }
            Self::Crypto(e) => write!(f, "TLS: cryptographic failure: {e}"),
            Self::InvalidConfig(m) => write!(f, "TLS: invalid configuration: {m}"),
            Self::KeyMismatch => write!(
                f,
                "TLS: invalid configuration: the private key does not match the certificate"
            ),
            Self::ConnectionClosed => write!(f, "TLS: connection closed"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alerts_for_errors() {
        assert_eq!(
            Error::decode("x").alert(),
            Some(AlertDescription::DecodeError)
        );
        assert_eq!(
            Error::from(crypto_core::Error::InvalidLength).alert(),
            Some(AlertDescription::InternalError)
        );
        assert_eq!(Error::ConnectionClosed.alert(), None);
        assert!(Error::illegal("champ").to_string().contains("champ"));
        let e = Error::certificate(
            AlertDescription::BadCertificate,
            CertificateError::NameMismatch,
            "name",
        );
        assert_eq!(e.alert(), Some(AlertDescription::BadCertificate));
        assert_eq!(e.certificate_error(), Some(CertificateError::NameMismatch));
        assert_eq!(
            e.to_string(),
            Error::protocol(AlertDescription::BadCertificate, "name").to_string()
        );
        assert_eq!(Error::decode("x").certificate_error(), None);
        assert_eq!(Error::KeyMismatch.alert(), None);
    }
}
