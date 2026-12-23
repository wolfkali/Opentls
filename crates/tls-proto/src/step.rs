//! Suspendable handshake steps (`docs/specs/tls-proto.md`
//! §2.1).
//!
//! Verification of the peer's certificate
//! ([`ServerCertVerifier`](crate::verify::ServerCertVerifier),
//! [`ClientCertVerifier`](crate::verify::ClientCertVerifier)) and the
//! `CertificateVerify` signature
//! ([`SigningKey`](crate::sign::SigningKey)) answer with a [`Step`]:
//! [`Step::Ready`] (immediate answer, the default case) or
//! [`Step::Deferred`] (HSM, remote service, asynchronous task). In the
//! second case the connection suspends: `process` handles no more
//! messages, `pending_operation` describes the expected operation
//! ([`PendingOperation`]) and the caller completes it later with
//! `complete_operation` ([`Completion`]), with no thread and no lock;
//! processing then resumes where it stopped.
//!
//! Validation: `tests/deferred.rs`.

use crate::Error;
use crate::sigs::SignatureScheme;

/// Answer of a step: immediate or deferred.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step<T> {
    /// Result available.
    Ready(T),
    /// Result supplied later by `complete_operation`.
    Deferred,
}

/// Operation expected by a suspended connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingOperation<'a> {
    /// Verify the server's chain (client side); to be completed with
    /// [`Completion::Verified`].
    VerifyServerCertificate {
        /// End-entity certificate (DER).
        end_entity: &'a [u8],
        /// Intermediates (DER, in the order received).
        intermediates: Vec<&'a [u8]>,
        /// Expected name (DNS or textual IP address).
        server_name: &'a str,
        /// Stapled OCSP response.
        ocsp_response: Option<&'a [u8]>,
    },
    /// Verify the client's chain (server side); to be completed with
    /// [`Completion::Verified`].
    VerifyClientCertificate {
        /// End-entity certificate (DER).
        end_entity: &'a [u8],
        /// Intermediates (DER, in the order received).
        intermediates: Vec<&'a [u8]>,
    },
    /// Verify the server's raw public key (client side, RFC 7250); to be
    /// completed with [`Completion::Verified`].
    VerifyServerRawPublicKey {
        /// DER `SubjectPublicKeyInfo`.
        spki: &'a [u8],
        /// Name the client targets (informative: a raw key carries none).
        server_name: &'a str,
    },
    /// Verify the client's raw public key (server side, RFC 7250); to be
    /// completed with [`Completion::Verified`].
    VerifyClientRawPublicKey {
        /// DER `SubjectPublicKeyInfo`.
        spki: &'a [u8],
    },
    /// Sign `message` according to `scheme`; to be completed with
    /// [`Completion::Signed`].
    Sign {
        /// Negotiated signature scheme.
        scheme: SignatureScheme,
        /// Content to sign (RFC 8446 §4.4.3).
        message: &'a [u8],
    },
}

/// Result of a deferred operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Completion {
    /// Result of a certificate verification (the error carries the alert
    /// to send).
    Verified(Result<(), Error>),
    /// Signature produced (or error, usually alert `internal_error`).
    Signed(Result<Vec<u8>, Error>),
}

/// API error: no operation of this type is expected.
pub(crate) const NOT_PENDING: Error = Error::InvalidConfig("no operation of this type is pending");

/// Fatal error from a deferred operation: an API error
/// reported by the application becomes `internal_error`, so that the
/// connection does fail (and does not stay in a transient state).
pub(crate) const fn fatal(e: Error) -> Error {
    match e {
        Error::InvalidConfig(_) | Error::ConnectionClosed => {
            Error::internal("deferred operation failed")
        }
        other => other,
    }
}
