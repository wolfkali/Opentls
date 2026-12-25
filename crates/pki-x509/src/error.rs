//! `pki-x509` errors.
//!
//! As in `formats-store`, no variant carries input bytes; translation to
//! OpenSSL codes (`X509_R_*`, `X509_V_ERR_*`) is done in `compat-openssl`.

use core::fmt;

/// Error returned by `pki-x509`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Encoding, key or signature error (`formats-store`).
    Format(formats_store::Error),
    /// Structure version not allowed (certificate `version` outside v1–v3, or
    /// inconsistent with the fields present).
    InvalidVersion,
    /// `TBSCertificate` signature algorithm differs from the outer one (RFC 5280
    /// §4.1.1.2).
    SignatureAlgorithmMismatch,
    /// Extension present twice (RFC 5280 §4.2).
    DuplicateExtension,
    /// Malformed extension.
    InvalidExtension,
    /// Malformed distinguished name (DN) or alternative name.
    InvalidName,
    /// Expected PEM object missing.
    NotFound,
    /// Text value shorter than its attribute type's minimum
    /// (`ASN1_R_STRING_TOO_SHORT`).
    StringTooShort,
    /// Text value longer than its attribute type's maximum
    /// (`ASN1_R_STRING_TOO_LONG`, e.g. `CN` > 64 characters).
    StringTooLong,
    /// Character no allowed string type can represent
    /// (`ASN1_R_ILLEGAL_CHARACTERS`, e.g. `C=Fr` outside `PrintableString`).
    IllegalCharacters,
    /// Certificate request version other than v1 (RFC 2986 §4.1).
    InvalidRequestVersion,
    /// CSR requested extension dropped by the CA policy while that policy
    /// demands rejection (`RequestedExtensionPolicy::
    /// reject_on_refusal`, `docs/specs/decisions.md` §1.13).
    RequestedExtensionRefused,
    /// Serial number refused at issuance: empty, zero or negative (RFC 5280
    /// §4.1.2.2 requires a positive integer).
    InvalidSerialNumber,
    /// Malformed signed certificate timestamp or SCT list (RFC 6962 §3.3).
    InvalidSct,
    /// Certificate Transparency log refused (unreadable or forbidden key)
    /// or log list file outside the supported syntax.
    InvalidCtLog,
    /// Merkle Tree Certificate refused (experimental,
    /// `draft-ietf-plants-merkle-tree-certs-09`, decisions.md §1.35).
    Mtc(crate::experimental::mtc::MtcError),
    /// Delta certificate descriptor or paired certificate refused
    /// (experimental, `draft-bonnell-lamps-chameleon-certs-07`,
    /// decisions.md §1.35).
    DeltaCertificate(crate::experimental::chameleon::DeltaError),
}

impl From<formats_store::Error> for Error {
    fn from(e: formats_store::Error) -> Self {
        Self::Format(e)
    }
}

impl From<crypto_core::Error> for Error {
    fn from(e: crypto_core::Error) -> Self {
        Self::Format(formats_store::Error::Crypto(e))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Format(e) => write!(f, "{e}"),
            Self::InvalidVersion => f.write_str("invalid certificate version"),
            Self::SignatureAlgorithmMismatch => {
                f.write_str("certificate signature algorithms do not match")
            }
            Self::DuplicateExtension => f.write_str("duplicate extension"),
            Self::InvalidExtension => f.write_str("invalid extension"),
            Self::InvalidName => f.write_str("invalid name"),
            Self::NotFound => f.write_str("no certificate found"),
            Self::StringTooShort => f.write_str("string too short"),
            Self::StringTooLong => f.write_str("string too long"),
            Self::IllegalCharacters => f.write_str("illegal characters"),
            Self::InvalidRequestVersion => f.write_str("invalid certificate request version"),
            Self::RequestedExtensionRefused => {
                f.write_str("requested extension refused by the issuing policy")
            }
            Self::InvalidSerialNumber => f.write_str("invalid serial number"),
            Self::InvalidSct => f.write_str("invalid signed certificate timestamp"),
            Self::InvalidCtLog => f.write_str("invalid Certificate Transparency log"),
            Self::Mtc(e) => write!(f, "Merkle Tree Certificate refused: {e}"),
            Self::DeltaCertificate(e) => write!(f, "delta certificate refused: {e}"),
        }
    }
}

impl std::error::Error for Error {}
