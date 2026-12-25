//! TLS alerts (RFC 9846 §6, RFC 5246 §7.2).
//!
//! In TLS 1.3, any alert other than `close_notify` and `user_canceled`
//! is fatal, whatever the advertised level; the level is still encoded
//! for TLS 1.2. `close_notify` is always sent at the warning level (RFC 9846
//! §6.1); `user_canceled` is never sent and ignored on receipt (reading
//! continues until `close_notify`, RFC 9846 §6.1).
//!
//! Validation: this module's tests (code round trips).

use crate::Error;
use crate::codec::{Reader, Writer};

/// Level of an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertLevel {
    /// Warning (`1`).
    Warning,
    /// Fatal (`2`).
    Fatal,
}

/// Declares [`AlertDescription`] and its conversions from a single table.
macro_rules! alerts {
    ($($(#[$doc:meta])* $var:ident = $code:literal,)+) => {
        /// Description of a TLS alert.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum AlertDescription {
            $($(#[$doc])* $var,)+
            /// Unlisted code (received from the peer).
            Unknown(u8),
        }

        impl AlertDescription {
            /// Description associated with code `v`.
            #[must_use]
            pub const fn from_u8(v: u8) -> Self {
                match v {
                    $($code => Self::$var,)+
                    other => Self::Unknown(other),
                }
            }

            /// Wire code.
            #[must_use]
            pub const fn to_u8(self) -> u8 {
                match self {
                    $(Self::$var => $code,)+
                    Self::Unknown(v) => v,
                }
            }
        }
    };
}

alerts! {
    /// Orderly closure.
    CloseNotify = 0,
    /// Unexpected message.
    UnexpectedMessage = 10,
    /// Record that does not authenticate.
    BadRecordMac = 20,
    /// Record too long.
    RecordOverflow = 22,
    /// No acceptable common parameter.
    HandshakeFailure = 40,
    /// Corrupt certificate.
    BadCertificate = 42,
    /// Unsupported certificate type.
    UnsupportedCertificate = 43,
    /// Revoked certificate.
    CertificateRevoked = 44,
    /// Expired certificate.
    CertificateExpired = 45,
    /// Other certificate problem.
    CertificateUnknown = 46,
    /// Field outside its domain.
    IllegalParameter = 47,
    /// Unknown certificate authority.
    UnknownCa = 48,
    /// Access denied.
    AccessDenied = 49,
    /// Malformed message.
    DecodeError = 50,
    /// Failure of a cryptographic check (signature, `Finished`).
    DecryptError = 51,
    /// Too many connection IDs requested (RFC 9147 §9).
    TooManyCidsRequested = 52,
    /// Refused version.
    ProtocolVersion = 70,
    /// Insufficient security.
    InsufficientSecurity = 71,
    /// Internal error.
    InternalError = 80,
    /// Inappropriate version fallback.
    InappropriateFallback = 86,
    /// Cancelled by the user.
    UserCanceled = 90,
    /// Renegotiation refused (TLS 1.2, warning).
    NoRenegotiation = 100,
    /// Mandatory extension absent.
    MissingExtension = 109,
    /// Unsolicited extension.
    UnsupportedExtension = 110,
    /// Unknown server name.
    UnrecognizedName = 112,
    /// Invalid OCSP response.
    BadCertificateStatusResponse = 113,
    /// Unknown PSK identity.
    UnknownPskIdentity = 115,
    /// Client certificate required.
    CertificateRequired = 116,
    /// Generic error, or specific error deliberately concealed (RFC 9846
    /// §6.2): recognised on receipt, never sent (more specific alerts are
    /// always available to this stack).
    GeneralError = 117,
    /// No common application protocol.
    NoApplicationProtocol = 120,
    /// ECH required (refused by the server, RFC 9849 §11.2).
    EchRequired = 121,
}

/// Complete alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Alert {
    /// Level.
    pub level: AlertLevel,
    /// Description.
    pub description: AlertDescription,
}

impl Alert {
    /// Fatal alert `description`.
    #[must_use]
    pub const fn fatal(description: AlertDescription) -> Self {
        Self {
            level: AlertLevel::Fatal,
            description,
        }
    }

    /// Warning `description` (TLS 1.2: `no_renegotiation`).
    #[must_use]
    pub const fn warning(description: AlertDescription) -> Self {
        Self {
            level: AlertLevel::Warning,
            description,
        }
    }

    /// `close_notify` (warning level, as TLS 1.2 requires).
    #[must_use]
    pub const fn close_notify() -> Self {
        Self {
            level: AlertLevel::Warning,
            description: AlertDescription::CloseNotify,
        }
    }

    /// Decodes an alert (exactly two bytes).
    ///
    /// # Errors
    ///
    /// `decode_error` for an invalid length or level.
    pub fn decode(payload: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(payload);
        let level = match r.u8()? {
            1 => AlertLevel::Warning,
            2 => AlertLevel::Fatal,
            _ => return Err(Error::decode("unknown alert level")),
        };
        let description = AlertDescription::from_u8(r.u8()?);
        r.finish()?;
        Ok(Self { level, description })
    }

    /// Encodes the alert.
    pub fn encode(&self, w: &mut Writer<'_>) {
        w.u8(match self.level {
            AlertLevel::Warning => 1,
            AlertLevel::Fatal => 2,
        });
        w.u8(self.description.to_u8());
    }

    /// Non-fatal end-of-connection alert in TLS 1.3 (`close_notify`,
    /// `user_canceled`)?
    #[must_use]
    pub const fn is_closure(&self) -> bool {
        matches!(
            self.description,
            AlertDescription::CloseNotify | AlertDescription::UserCanceled
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_round_trip() {
        for v in 0..=255u8 {
            assert_eq!(AlertDescription::from_u8(v).to_u8(), v);
        }
        assert_eq!(
            AlertDescription::from_u8(20),
            AlertDescription::BadRecordMac
        );
        // RFC 9846 §6.2: general_error (117).
        assert_eq!(
            AlertDescription::from_u8(117),
            AlertDescription::GeneralError
        );
        assert_eq!(AlertDescription::GeneralError.to_u8(), 117);
    }

    /// RFC 9846 §6.1: `close_notify` is sent with `AlertLevel=warning`.
    #[test]
    fn close_notify_is_a_warning() {
        let mut out = Vec::new();
        Alert::close_notify().encode(&mut Writer::new(&mut out));
        assert_eq!(out, [1, 0]);
        assert!(Alert::decode(&[2, 117]).unwrap().description == AlertDescription::GeneralError);
    }

    #[test]
    fn decode_encode() {
        let a = Alert::decode(&[2, 40]).unwrap();
        assert_eq!(a, Alert::fatal(AlertDescription::HandshakeFailure));
        let mut out = Vec::new();
        a.encode(&mut Writer::new(&mut out));
        assert_eq!(out, [2, 40]);
        assert!(Alert::decode(&[2]).is_err());
        assert!(Alert::decode(&[2, 40, 0]).is_err());
        assert!(Alert::decode(&[3, 0]).is_err());
    }
}
