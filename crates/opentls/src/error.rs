//! The single error type of the crate ([`Error`], [`ErrorKind`]).
//!
//! Errors of the core crates are translated here and never exposed as such:
//! their text is kept (constant messages, never peer data nor secrets) and
//! their category becomes an [`ErrorKind`]. Errors that crossed a
//! `std::io` boundary (the blocking and asynchronous streams) are
//! translated back when converted with [`From<std::io::Error>`].
//!
//! Validation: this module's tests; `tests/loopback.rs` (each failure
//! category observed end to end).

use core::fmt;
use std::borrow::Cow;
use tls_proto::alert::AlertDescription;

/// Result type of the crate.
pub type Result<T> = core::result::Result<T, Error>;

/// Category of an [`Error`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// Transport error (`std::io`), including an end of stream without
    /// `close_notify` (possible truncation).
    Io,
    /// Protocol violation detected locally; the connection is unusable
    /// and the matching fatal alert ([`Error::alert`]) was queued for the
    /// peer.
    Protocol,
    /// Fatal alert received from the peer ([`Error::alert`] gives its code).
    AlertReceived,
    /// The peer's certificate chain (or its absence) was refused.
    Certificate(CertificateError),
    /// Algorithm, version or format refused by the OpenTLS policy
    /// (CLAUDE.md §0.2): there is no switch to allow it.
    Prohibited,
    /// Invalid configuration, detected when a configuration is built.
    Config,
    /// Invalid argument or call out of sequence (for example sending data
    /// before the handshake has finished).
    InvalidInput,
    /// Decryption of protected input failed (wrong password, damaged
    /// encrypted key).
    Decryption,
    /// Failure of a cryptographic primitive or of the random generator.
    Crypto,
    /// The connection is closed, or has already failed.
    Closed,
    /// A security policy cannot be met: for example a peer without any
    /// post-quantum key exchange under
    /// [`SecurityProfile::PostQuantumHybrid`](crate::SecurityProfile::PostQuantumHybrid).
    /// OpenTLS never downgrades silently; [`Error::alert`] gives the alert
    /// involved (`handshake_failure` in general).
    Policy,
    /// A signature does not verify: wrong key, altered data or signature,
    /// or a signature made with another algorithm than the key's. A
    /// malformed signature envelope is
    /// [`InvalidInput`](Self::InvalidInput).
    BadSignature,
}

impl ErrorKind {
    /// Stable numeric code of the category, also the status code of the C
    /// interface (`opentls-ffi`); 0 is reserved for success.
    ///
    /// | Code | Category |
    /// | ---: | :--- |
    /// | 1 | [`Io`](Self::Io) |
    /// | 2 | [`Protocol`](Self::Protocol) |
    /// | 3 | [`AlertReceived`](Self::AlertReceived) |
    /// | 4 | [`Certificate`](Self::Certificate) (reason: [`CertificateError::code`]) |
    /// | 5 | [`Prohibited`](Self::Prohibited) |
    /// | 6 | [`Config`](Self::Config) |
    /// | 7 | [`InvalidInput`](Self::InvalidInput) |
    /// | 8 | [`Decryption`](Self::Decryption) |
    /// | 9 | [`Crypto`](Self::Crypto) |
    /// | 10 | [`Closed`](Self::Closed) |
    /// | 11 | [`Policy`](Self::Policy) |
    /// | 12 | [`BadSignature`](Self::BadSignature) |
    ///
    /// A code is never reused nor renumbered; new categories take new codes.
    ///
    /// ```
    /// assert_eq!(opentls::ErrorKind::Policy.code(), 11);
    /// ```
    #[must_use]
    pub const fn code(self) -> i32 {
        match self {
            Self::Io => 1,
            Self::Protocol => 2,
            Self::AlertReceived => 3,
            Self::Certificate(_) => 4,
            Self::Prohibited => 5,
            Self::Config => 6,
            Self::InvalidInput => 7,
            Self::Decryption => 8,
            Self::Crypto => 9,
            Self::Closed => 10,
            Self::Policy => 11,
            Self::BadSignature => 12,
        }
    }
}

/// Reason for refusing a certificate chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CertificateError {
    /// No path to a trust anchor (unknown or untrusted issuer, self-signed
    /// certificate that is not an anchor).
    UnknownIssuer,
    /// A certificate of the chain is expired or not yet valid.
    Expired,
    /// A certificate of the chain is revoked.
    Revoked,
    /// The end-entity certificate does not carry the expected host name or
    /// IP address (`subjectAltName` only, RFC 9525).
    NameMismatch,
    /// Key usage, extended key usage or basic constraints forbid this use.
    BadUsage,
    /// Missing or unusable revocation data: stapled OCSP response
    /// (must-staple, RFC 7633), or a CRL / OCSP response given to
    /// [`RevocationStatus::check`](crate::RevocationStatus::check) that is
    /// stale, badly signed or not about this certificate.
    BadStatusResponse,
    /// A certificate was required but none was presented.
    Required,
    /// The peer's raw public key (RFC 7250) is not among the trusted keys.
    UntrustedRawPublicKey,
    /// The Certificate Transparency policy is not met (fewer valid SCTs from
    /// distinct logs than [`CtPolicy::min_scts`](crate::CtPolicy::min_scts)).
    CertificateTransparency,
    /// None of the destination's DANE TLSA records matches the chain
    /// (RFC 6698, RFC 7671).
    DaneMismatch,
    /// Any other defect of the chain (malformed certificate, bad signature,
    /// path length exceeded…).
    Invalid,
}

impl CertificateError {
    /// Stable numeric code of the reason (1 to 11), detail of
    /// [`ErrorKind::Certificate`] in the C interface; never reused nor
    /// renumbered.
    ///
    /// | Code | Reason |
    /// | ---: | :--- |
    /// | 1 | [`UnknownIssuer`](Self::UnknownIssuer) |
    /// | 2 | [`Expired`](Self::Expired) |
    /// | 3 | [`Revoked`](Self::Revoked) |
    /// | 4 | [`NameMismatch`](Self::NameMismatch) |
    /// | 5 | [`BadUsage`](Self::BadUsage) |
    /// | 6 | [`BadStatusResponse`](Self::BadStatusResponse) |
    /// | 7 | [`Required`](Self::Required) |
    /// | 8 | [`UntrustedRawPublicKey`](Self::UntrustedRawPublicKey) |
    /// | 9 | [`CertificateTransparency`](Self::CertificateTransparency) |
    /// | 10 | [`DaneMismatch`](Self::DaneMismatch) |
    /// | 11 | [`Invalid`](Self::Invalid) |
    #[must_use]
    pub const fn code(self) -> i32 {
        match self {
            Self::UnknownIssuer => 1,
            Self::Expired => 2,
            Self::Revoked => 3,
            Self::NameMismatch => 4,
            Self::BadUsage => 5,
            Self::BadStatusResponse => 6,
            Self::Required => 7,
            Self::UntrustedRawPublicKey => 8,
            Self::CertificateTransparency => 9,
            Self::DaneMismatch => 10,
            Self::Invalid => 11,
        }
    }
}

impl fmt::Display for CertificateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownIssuer => "unknown certificate issuer",
            Self::Expired => "certificate expired or not yet valid",
            Self::Revoked => "certificate revoked",
            Self::NameMismatch => "certificate does not match the expected name",
            Self::BadUsage => "certificate not valid for this usage",
            Self::BadStatusResponse => "missing or unusable stapled OCSP response",
            Self::Required => "certificate required",
            Self::UntrustedRawPublicKey => "untrusted raw public key",
            Self::CertificateTransparency => "Certificate Transparency policy not met",
            Self::DaneMismatch => "no matching DANE TLSA record",
            Self::Invalid => "invalid certificate chain",
        })
    }
}

/// Error returned by every fallible operation of the crate.
///
/// Messages contain only constant text: never peer data, key material or
/// passwords.
pub struct Error {
    /// Category.
    kind: ErrorKind,
    /// TLS alert code involved (sent or received), if any.
    alert: Option<u8>,
    /// Human-readable explanation.
    message: Cow<'static, str>,
    /// Underlying transport error, if any.
    source: Option<std::io::Error>,
}

impl Error {
    /// New error of category `kind`.
    pub(crate) fn new(kind: ErrorKind, message: impl Into<Cow<'static, str>>) -> Self {
        Self {
            kind,
            alert: None,
            message: message.into(),
            source: None,
        }
    }

    /// Invalid configuration.
    pub(crate) fn config(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(ErrorKind::Config, message)
    }

    /// Invalid argument.
    pub(crate) fn invalid(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(ErrorKind::InvalidInput, message)
    }

    /// Category of the error.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// TLS alert code (RFC 8446 §6, IANA registry) sent to the peer or
    /// received from it, if the error involves one.
    #[must_use]
    pub const fn alert(&self) -> Option<u8> {
        self.alert
    }

    /// Stable numeric code of the category ([`ErrorKind::code`]), shared
    /// with the C interface; never 0.
    #[must_use]
    pub const fn code(&self) -> i32 {
        self.kind.code()
    }

    /// Reason for refusing a certificate, for [`ErrorKind::Certificate`].
    #[must_use]
    pub const fn certificate_error(&self) -> Option<CertificateError> {
        match self.kind {
            ErrorKind::Certificate(c) => Some(c),
            _ => None,
        }
    }

    /// Error of a connection bound by a strict security profile
    /// (`strict`): a negotiation failure (`handshake_failure` or
    /// `insufficient_security`, detected locally or received) means the
    /// profile cannot be met and becomes [`ErrorKind::Policy`]. The core
    /// refuses with these alerts when no group, suite or signature scheme
    /// is shared, so the alert is the typed signal (never the message).
    pub(crate) fn under_profile(mut self, strict: bool) -> Self {
        const NEGOTIATION: [u8; 2] = [
            AlertDescription::HandshakeFailure.to_u8(),
            AlertDescription::InsufficientSecurity.to_u8(),
        ];
        if strict
            && matches!(self.kind, ErrorKind::Protocol | ErrorKind::AlertReceived)
            && self.alert.is_some_and(|a| NEGOTIATION.contains(&a))
        {
            self.kind = ErrorKind::Policy;
        }
        self
    }

    /// Error of a configuration step: argument errors become
    /// [`ErrorKind::Config`].
    pub(crate) fn into_config(mut self) -> Self {
        if self.kind == ErrorKind::InvalidInput {
            self.kind = ErrorKind::Config;
        }
        self
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("Error");
        d.field("kind", &self.kind).field("message", &self.message);
        if let Some(a) = self.alert {
            d.field("alert", &a);
        }
        if let Some(s) = &self.source {
            d.field("source", s);
        }
        d.finish()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)?;
        if let Some(s) = &self.source {
            write!(f, ": {s}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

/// Certificate refusal reason carried by alert `alert`, for refusals that
/// the core does not type (custom verifiers, alerts of the peer's choice).
const fn certificate_reason(alert: AlertDescription) -> Option<CertificateError> {
    Some(match alert {
        AlertDescription::UnknownCa => CertificateError::UnknownIssuer,
        AlertDescription::CertificateExpired => CertificateError::Expired,
        AlertDescription::CertificateRevoked => CertificateError::Revoked,
        AlertDescription::UnsupportedCertificate => CertificateError::BadUsage,
        AlertDescription::BadCertificateStatusResponse => CertificateError::BadStatusResponse,
        AlertDescription::CertificateRequired => CertificateError::Required,
        AlertDescription::BadCertificate | AlertDescription::CertificateUnknown => {
            CertificateError::Invalid
        }
        _ => return None,
    })
}

/// Reason typed by the core.
const fn typed_reason(e: tls_proto::CertificateError) -> CertificateError {
    match e {
        tls_proto::CertificateError::UnknownIssuer => CertificateError::UnknownIssuer,
        tls_proto::CertificateError::Expired => CertificateError::Expired,
        tls_proto::CertificateError::Revoked => CertificateError::Revoked,
        tls_proto::CertificateError::NameMismatch => CertificateError::NameMismatch,
        tls_proto::CertificateError::BadUsage => CertificateError::BadUsage,
        tls_proto::CertificateError::BadStatusResponse => CertificateError::BadStatusResponse,
        tls_proto::CertificateError::Required => CertificateError::Required,
        tls_proto::CertificateError::UntrustedRawPublicKey => {
            CertificateError::UntrustedRawPublicKey
        }
        tls_proto::CertificateError::CtPolicy => CertificateError::CertificateTransparency,
        tls_proto::CertificateError::DaneMismatch => CertificateError::DaneMismatch,
        // `Invalid` and future reasons of the core.
        _ => CertificateError::Invalid,
    }
}

impl Error {
    /// Translates a `tls-proto` error (a private conversion: the core type
    /// never appears in the public API).
    pub(crate) fn tls(e: tls_proto::Error) -> Self {
        let message = e.to_string();
        let (kind, alert) = match e {
            tls_proto::Error::Certificate { alert, error, .. } => {
                (ErrorKind::Certificate(typed_reason(error)), Some(alert))
            }
            tls_proto::Error::Protocol { alert, .. } => (
                certificate_reason(alert).map_or(ErrorKind::Protocol, ErrorKind::Certificate),
                Some(alert),
            ),
            tls_proto::Error::AlertReceived(alert) => (ErrorKind::AlertReceived, Some(alert)),
            tls_proto::Error::Prohibited { alert, .. } => (ErrorKind::Prohibited, Some(alert)),
            tls_proto::Error::Crypto(c) => (crypto_kind(c), None),
            tls_proto::Error::InvalidConfig(_) | tls_proto::Error::KeyMismatch => {
                (ErrorKind::InvalidInput, None)
            }
            tls_proto::Error::ConnectionClosed => (ErrorKind::Closed, None),
            // Future variants of the core: a local protocol failure.
            _ => (ErrorKind::Protocol, e.alert()),
        };
        Self {
            kind,
            alert: alert.map(AlertDescription::to_u8),
            message: Cow::Owned(message),
            source: None,
        }
    }
}

/// Category of a `crypto-core` failure.
const fn crypto_kind(e: crypto_core::Error) -> ErrorKind {
    match e {
        crypto_core::Error::Prohibited { .. } => ErrorKind::Prohibited,
        _ => ErrorKind::Crypto,
    }
}

impl Error {
    /// Translates a `formats-store` error.
    pub(crate) fn format(e: formats_store::Error) -> Self {
        let kind = match e {
            formats_store::Error::SignatureInvalid
            | formats_store::Error::Crypto(crypto_core::Error::VerificationFailed) => {
                ErrorKind::BadSignature
            }
            formats_store::Error::Crypto(c) => crypto_kind(c),
            formats_store::Error::DecryptionFailed | formats_store::Error::MacVerifyFailed => {
                ErrorKind::Decryption
            }
            formats_store::Error::Io(_) => ErrorKind::Io,
            _ => ErrorKind::InvalidInput,
        };
        Self::new(kind, e.to_string())
    }
}

impl Error {
    /// Translates a `pki-x509` error.
    pub(crate) fn pki(e: pki_x509::Error) -> Self {
        match e {
            pki_x509::Error::Format(f) => Self::format(f),
            other => Self::invalid(other.to_string()),
        }
    }
}

/// Translation of core results into façade results (private: the core
/// error types never appear in the public API).
pub(crate) trait Facade<T> {
    /// The result with its error translated.
    fn facade(self) -> Result<T>;
}

impl<T> Facade<T> for core::result::Result<T, tls_proto::Error> {
    fn facade(self) -> Result<T> {
        self.map_err(Error::tls)
    }
}

impl<T> Facade<T> for core::result::Result<T, formats_store::Error> {
    fn facade(self) -> Result<T> {
        self.map_err(Error::format)
    }
}

impl<T> Facade<T> for core::result::Result<T, pki_x509::Error> {
    fn facade(self) -> Result<T> {
        self.map_err(Error::pki)
    }
}

impl From<std::io::Error> for Error {
    /// Translates an I/O error; a TLS error returned through a stream's
    /// `Read` / `Write` implementation gets back its own category.
    fn from(e: std::io::Error) -> Self {
        if let Some(inner) = e.get_ref() {
            if let Some(tls) = inner.downcast_ref::<tls_proto::Error>() {
                return Self::tls(*tls);
            }
            if let Some(own) = inner.downcast_ref::<Self>() {
                return Self {
                    kind: own.kind,
                    alert: own.alert,
                    message: own.message.clone(),
                    source: None,
                };
            }
        }
        Self {
            kind: ErrorKind::Io,
            alert: None,
            message: Cow::Borrowed("I/O error"),
            source: Some(e),
        }
    }
}

impl From<Error> for std::io::Error {
    /// Wraps the error for `std::io` interfaces; `From<std::io::Error>`
    /// recovers it.
    fn from(e: Error) -> Self {
        match e.source {
            Some(io) if e.kind == ErrorKind::Io => io,
            _ => {
                let kind = match e.kind {
                    ErrorKind::InvalidInput | ErrorKind::Config => std::io::ErrorKind::InvalidInput,
                    ErrorKind::Closed => std::io::ErrorKind::NotConnected,
                    _ => std::io::ErrorKind::InvalidData,
                };
                Self::new(kind, e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_errors_are_categorised() {
        let e = Error::tls(tls_proto::Error::protocol(
            AlertDescription::UnknownCa,
            "unknown certificate authority",
        ));
        assert_eq!(
            e.kind(),
            ErrorKind::Certificate(CertificateError::UnknownIssuer)
        );
        assert_eq!(e.alert(), Some(48));
        let e = Error::tls(tls_proto::Error::certificate(
            AlertDescription::BadCertificate,
            tls_proto::CertificateError::NameMismatch,
            "the certificate does not match the server name",
        ));
        assert_eq!(e.certificate_error(), Some(CertificateError::NameMismatch));
        assert_eq!(e.alert(), Some(42));
        // An untyped `bad_certificate` (custom verifier) stays `Invalid`,
        // whatever its text.
        let e = Error::tls(tls_proto::Error::protocol(
            AlertDescription::BadCertificate,
            "the certificate does not match the server name",
        ));
        assert_eq!(e.certificate_error(), Some(CertificateError::Invalid));
        assert_eq!(
            Error::tls(tls_proto::Error::KeyMismatch).kind(),
            ErrorKind::InvalidInput
        );
        let e = Error::tls(tls_proto::Error::AlertReceived(
            AlertDescription::CertificateRequired,
        ));
        assert_eq!(e.kind(), ErrorKind::AlertReceived);
        assert_eq!(e.alert(), Some(116));
        assert_eq!(
            Error::tls(tls_proto::Error::InvalidConfig("x")).kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            Error::tls(tls_proto::Error::ConnectionClosed).kind(),
            ErrorKind::Closed
        );
        assert_eq!(
            Error::tls(tls_proto::Error::decode("x")).kind(),
            ErrorKind::Protocol
        );
    }

    #[test]
    fn io_round_trip_keeps_the_category() {
        let tls = tls_proto::Error::protocol(AlertDescription::CertificateExpired, "expired");
        let io = std::io::Error::new(std::io::ErrorKind::InvalidData, tls);
        assert_eq!(
            Error::from(io).certificate_error(),
            Some(CertificateError::Expired)
        );
        let own = Error::invalid("bad argument");
        let back = Error::from(std::io::Error::from(own));
        assert_eq!(back.kind(), ErrorKind::InvalidInput);
        assert_eq!(back.to_string(), "bad argument");
        let plain = Error::from(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        assert_eq!(plain.kind(), ErrorKind::Io);
        assert!(std::error::Error::source(&plain).is_some());
        let io = std::io::Error::from(plain);
        assert_eq!(io.kind(), std::io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn format_errors_are_categorised() {
        assert_eq!(
            Error::format(formats_store::Error::DecryptionFailed).kind(),
            ErrorKind::Decryption
        );
        assert_eq!(
            Error::format(formats_store::Error::Base64).kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            Error::pki(pki_x509::Error::NotFound).kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(Error::config("x").into_config().kind(), ErrorKind::Config);
        assert_eq!(Error::invalid("x").into_config().kind(), ErrorKind::Config);
    }

    #[test]
    fn codes_are_stable_and_distinct() {
        let kinds = [
            ErrorKind::Io,
            ErrorKind::Protocol,
            ErrorKind::AlertReceived,
            ErrorKind::Certificate(CertificateError::Invalid),
            ErrorKind::Prohibited,
            ErrorKind::Config,
            ErrorKind::InvalidInput,
            ErrorKind::Decryption,
            ErrorKind::Crypto,
            ErrorKind::Closed,
            ErrorKind::Policy,
            ErrorKind::BadSignature,
        ];
        let codes: Vec<i32> = kinds.iter().map(|k| k.code()).collect();
        assert_eq!(codes, (1..=12).collect::<Vec<_>>());
        assert_eq!(
            ErrorKind::Certificate(CertificateError::Expired).code(),
            ErrorKind::Certificate(CertificateError::Invalid).code()
        );
        let reasons = [
            CertificateError::UnknownIssuer,
            CertificateError::Expired,
            CertificateError::Revoked,
            CertificateError::NameMismatch,
            CertificateError::BadUsage,
            CertificateError::BadStatusResponse,
            CertificateError::Required,
            CertificateError::UntrustedRawPublicKey,
            CertificateError::CertificateTransparency,
            CertificateError::DaneMismatch,
            CertificateError::Invalid,
        ];
        let codes: Vec<i32> = reasons.iter().map(|r| r.code()).collect();
        assert_eq!(codes, (1..=11).collect::<Vec<_>>());
        assert_eq!(Error::config("x").code(), 6);
    }

    #[test]
    fn negotiation_failures_under_a_profile_are_policy_errors() {
        let local = || {
            Error::tls(tls_proto::Error::protocol(
                AlertDescription::HandshakeFailure,
                "no common group",
            ))
        };
        assert_eq!(local().under_profile(false).kind(), ErrorKind::Protocol);
        let e = local().under_profile(true);
        assert_eq!(e.kind(), ErrorKind::Policy);
        assert_eq!(e.alert(), Some(40));
        assert_eq!(e.code(), 11);
        let received = Error::tls(tls_proto::Error::AlertReceived(
            AlertDescription::InsufficientSecurity,
        ));
        assert_eq!(received.under_profile(true).kind(), ErrorKind::Policy);
        // Other failures keep their category.
        let other = Error::tls(tls_proto::Error::decode("x")).under_profile(true);
        assert_eq!(other.kind(), ErrorKind::Protocol);
        let cert = Error::tls(tls_proto::Error::certificate(
            AlertDescription::HandshakeFailure,
            tls_proto::CertificateError::CtPolicy,
            "ct",
        ))
        .under_profile(true);
        assert_eq!(
            cert.certificate_error(),
            Some(CertificateError::CertificateTransparency)
        );
        // The category survives a `std::io` round trip.
        let back = Error::from(std::io::Error::from(local().under_profile(true)));
        assert_eq!(back.kind(), ErrorKind::Policy);
    }
}
