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
    /// Failure of a `crypto-core` primitive (alert `internal_error`).
    Crypto(crypto_core::Error),
    /// Invalid parameter supplied by the application (no alert: the
    /// fault is local and the connection has not started).
    InvalidConfig(&'static str),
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

    /// Internal error (`internal_error`).
    #[must_use]
    pub const fn internal(reason: &'static str) -> Self {
        Self::protocol(AlertDescription::InternalError, reason)
    }

    /// Fatal alert to send to the peer, if any.
    #[must_use]
    pub const fn alert(&self) -> Option<AlertDescription> {
        match self {
            Self::Protocol { alert, .. } | Self::Prohibited { alert, .. } => Some(*alert),
            Self::Crypto(_) => Some(AlertDescription::InternalError),
            Self::AlertReceived(_) | Self::InvalidConfig(_) | Self::ConnectionClosed => None,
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
            Self::Protocol { alert, reason } => write!(f, "TLS: {reason} (alert {alert:?})"),
            Self::AlertReceived(a) => write!(f, "TLS: fatal alert received from the peer ({a:?})"),
            Self::Prohibited { what, reason, .. } => {
                write!(f, "TLS: {what} refused by the OpenTLS policy: {reason}")
            }
            Self::Crypto(e) => write!(f, "TLS: cryptographic failure: {e}"),
            Self::InvalidConfig(m) => write!(f, "TLS: invalid configuration: {m}"),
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
    }
}
