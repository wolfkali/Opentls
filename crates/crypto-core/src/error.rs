//! `crypto-core` errors.
//!
//! Tests: messages checked by the tests that print errors; no secret data
//! appears in them by construction (payload-free variants, apart from public
//! sizes).

use core::fmt;

/// Error returned by `crypto-core` primitives.
///
/// Messages never contain secret material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The supplied output buffer is too small.
    OutputTooSmall {
        /// Required size, in bytes.
        needed: usize,
        /// Size provided, in bytes.
        got: usize,
    },
    /// Unknown algorithm name.
    UnknownAlgorithm,
    /// Invalid length (key, nonce, requested output, …).
    InvalidLength,
    /// Invalid parameter (zero iteration count, …).
    InvalidParameter,
    /// Verification failure (authentication tag, signature, …).
    ///
    /// Deliberately undetailed so as to reveal nothing to an attacker.
    VerificationFailed,
    /// Operation not supported by this algorithm.
    Unsupported,
    /// System entropy source unavailable or failing.
    EntropySource,
    /// Invalid point or element (off the curve, out of range, …).
    InvalidInput,
    /// The generator must be reseeded before producing more bytes.
    ReseedRequired,
    /// A self-test (KAT) failed: the module refuses to serve.
    SelfTestFailed,
    /// Internal inconsistency detected (hardware or computation fault, e.g. a
    /// result point off the curve): the result is withheld so nothing leaks.
    FaultDetected,
    /// Algorithm, mode or parameter **prohibited** by OpenTLS security policy
    /// (decisions.md §1.9): not implemented, or refused, even if OpenSSL still
    /// accepts it. Both fields are public constants (no caller data).
    Prohibited {
        /// Refused algorithm or parameter (e.g. `"MD5"`, `"RSA < 2048 bits"`).
        algorithm: &'static str,
        /// Reason for the refusal.
        reason: &'static str,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutputTooSmall { needed, got } => {
                write!(f, "output buffer too small: need {needed} bytes, got {got}")
            }
            Self::UnknownAlgorithm => f.write_str("unknown algorithm"),
            Self::InvalidLength => f.write_str("invalid length"),
            Self::InvalidParameter => f.write_str("invalid parameter"),
            Self::VerificationFailed => f.write_str("verification failed"),
            Self::Unsupported => f.write_str("operation not supported"),
            Self::EntropySource => f.write_str("entropy source failure"),
            Self::InvalidInput => f.write_str("invalid input"),
            Self::ReseedRequired => f.write_str("reseed required"),
            Self::SelfTestFailed => f.write_str("self-test failed"),
            Self::FaultDetected => f.write_str("internal fault detected"),
            Self::Prohibited { algorithm, reason } => {
                write!(
                    f,
                    "{algorithm} is prohibited by the OpenTLS security policy: {reason}"
                )
            }
        }
    }
}

impl std::error::Error for Error {}
