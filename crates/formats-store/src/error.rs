//! `formats-store` errors.
//!
//! No variant carries bytes of the input: only positions (offset from
//! the start of the parsed DER) and ASN.1 tags, which describe the
//! **structure** and not the content. Base64 does not even give a
//! position, since it may encode a private key.
//!
//! Translation into OpenSSL codes (`ERR_LIB_ASN1`, `ERR_LIB_PEM`…)
//! happens in `compat-openssl`, from these variants.
//!
//! Validation: tests `errors_are_displayed_without_content` and negative
//! tests of the `der`, `base64`, `pem` modules.

use core::fmt;

/// Defect of an ASN.1 encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Asn1Error {
    /// Truncated data: the header or content runs past the input.
    Truncated,
    /// Indefinite length (`0x80`), forbidden in DER.
    IndefiniteLength,
    /// Non-minimal length (needless long form or leading zeros).
    NonMinimalLength,
    /// Length out of bounds (more than 4 length bytes, `0xFF`, or
    /// element larger than `der::MAX_ELEMENT_LEN`).
    LengthOverflow,
    /// Long-form tag (number ≥ 31), not supported.
    UnsupportedTag,
    /// Unexpected tag.
    UnexpectedTag {
        /// Expected tag.
        expected: u8,
        /// Tag found (`None`: end of data).
        found: Option<u8>,
    },
    /// Nesting too deep (stack protection).
    TooDeep,
    /// Too many elements at one level (anti-DoS bound
    /// `der::MAX_ELEMENTS`).
    TooManyElements,
    /// Trailing data after the expected end.
    TrailingData,
    /// Empty or non-minimal INTEGER.
    InvalidInteger,
    /// Negative integer where a positive integer is required.
    NegativeInteger,
    /// Integer too large for the requested type.
    IntegerOverflow,
    /// BOOLEAN other than `0x00` / `0xFF`.
    InvalidBoolean,
    /// NULL with non-zero length.
    InvalidNull,
    /// Malformed BIT STRING (unused bits > 7, or non-zero in DER).
    InvalidBitString,
    /// Empty OBJECT IDENTIFIER or non-minimal sub-identifier.
    InvalidOid,
    /// Primitive expected, constructed found (or the reverse).
    InvalidConstruction,
    /// `UTCTime` / `GeneralizedTime` outside the strict DER form or with
    /// an invalid field.
    InvalidTime,
    /// Character string invalid for its type (invalid UTF-8,
    /// forbidden character, `NUL`, odd length of a `BMPString`…).
    InvalidString,
}

/// Error returned by `formats-store`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Invalid ASN.1 encoding.
    Asn1 {
        /// Nature of the defect.
        kind: Asn1Error,
        /// Offset (bytes) from the start of the parsed data.
        offset: usize,
    },
    /// Invalid Base64 (character, padding or length). No position:
    /// the text may encode a secret.
    Base64,
    /// No `-----BEGIN …-----` line found.
    PemNoStartLine,
    /// Malformed PEM header or footer, or mismatched BEGIN / END
    /// labels.
    PemMalformed,
    /// Public decoding requested for a label that may carry a
    /// secret: use decoding into `SecretBytes`.
    PemSecretLabel,
    /// Output buffer of wrong size (programming error of the
    /// caller, never caused by the data).
    OutputSize,
    /// Encoding size beyond the addressable range.
    TooLarge,
    /// Unknown or unsupported key algorithm (OID).
    UnknownKeyAlgorithm,
    /// Unsupported algorithm parameters (curve given by explicit
    /// parameters, unexpected parameters…).
    UnsupportedParameters,
    /// Inconsistent key: version, attached public key differing from the
    /// one derived from the private key, mismatched seed and expanded key…
    /// Deliberately without detail.
    InvalidKey,
    /// Unrecognised structure version (`version` of a PFX other
    /// than 3…). The version is public: it is reported.
    UnsupportedVersion(u64),
    /// Recognised format that is not supported (structure outside the
    /// active scope; removed formats are reported as `Prohibited`
    /// first).
    Unsupported,
    /// Decryption failed: wrong password, invalid padding or internal
    /// structure. A single variant, without detail, so as not to
    /// create an oracle (padding, structure).
    DecryptionFailed,
    /// Malformed PASETO token (structure, header, lengths, expected
    /// footer differs); no detail on the content.
    InvalidToken,
    /// Derivation parameters outside the allowed bounds (iterations per
    /// derivation or per file, salt size).
    KdfLimit,
    /// Encrypted key: a password is required.
    PasswordRequired,
    /// Invalid PKCS#12 MAC: wrong password or tampered file.
    MacVerifyFailed,
    /// PKCS#12 without a MAC, refused unless explicitly requested.
    MacMissing,
    /// Invalid signature (without detail: neither position nor cause).
    SignatureInvalid,
    /// Malformed attribute (PKCS#9 / CMS): missing, multiple or
    /// unexpectedly typed value.
    InvalidAttribute,
    /// Attribute type present twice in the same set.
    DuplicateAttribute,
    /// Input/output error (nature only: neither path nor content).
    Io(std::io::ErrorKind),
    /// Invalid password argument (unknown prefix, non-numeric
    /// `fd:`…).
    InvalidPasswordSource,
    /// Password unavailable: environment variable missing or
    /// empty source.
    PasswordUnavailable,
    /// TPM operation or TPM-sealed blob ([`crate::tpm`]).
    Tpm(crate::tpm::TpmError),
    /// Error from a `crypto-core` primitive.
    Crypto(crypto_core::Error),
}

impl Error {
    /// True for a policy refusal (`crypto_core::Error::Prohibited`).
    #[must_use]
    pub const fn is_prohibited(&self) -> bool {
        matches!(self, Self::Crypto(crypto_core::Error::Prohibited { .. }))
    }

    /// Builds an ASN.1 error at position `offset`.
    pub(crate) const fn asn1(kind: Asn1Error, offset: usize) -> Self {
        Self::Asn1 { kind, offset }
    }
}

impl From<crypto_core::Error> for Error {
    fn from(e: crypto_core::Error) -> Self {
        Self::Crypto(e)
    }
}

impl fmt::Display for Asn1Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated data"),
            Self::IndefiniteLength => f.write_str("indefinite length not allowed in DER"),
            Self::NonMinimalLength => f.write_str("non-minimal length encoding"),
            Self::LengthOverflow => f.write_str("length too large"),
            Self::UnsupportedTag => f.write_str("high tag number form not supported"),
            Self::UnexpectedTag {
                expected,
                found: Some(t),
            } => write!(f, "unexpected tag 0x{t:02x}, expected 0x{expected:02x}"),
            Self::UnexpectedTag {
                expected,
                found: None,
            } => write!(f, "end of data, expected tag 0x{expected:02x}"),
            Self::TooDeep => f.write_str("nesting too deep"),
            Self::TooManyElements => f.write_str("too many elements"),
            Self::TrailingData => f.write_str("trailing data"),
            Self::InvalidInteger => f.write_str("invalid INTEGER encoding"),
            Self::NegativeInteger => f.write_str("negative INTEGER"),
            Self::IntegerOverflow => f.write_str("INTEGER too large"),
            Self::InvalidBoolean => f.write_str("invalid BOOLEAN"),
            Self::InvalidNull => f.write_str("invalid NULL"),
            Self::InvalidBitString => f.write_str("invalid BIT STRING"),
            Self::InvalidOid => f.write_str("invalid OBJECT IDENTIFIER"),
            Self::InvalidConstruction => f.write_str("wrong primitive/constructed form"),
            Self::InvalidTime => f.write_str("invalid UTCTime / GeneralizedTime"),
            Self::InvalidString => f.write_str("invalid character string"),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Asn1 { kind, offset } => write!(f, "ASN.1 error at offset {offset}: {kind}"),
            Self::Base64 => f.write_str("invalid base64 data"),
            Self::PemNoStartLine => f.write_str("no PEM start line"),
            Self::PemMalformed => f.write_str("malformed PEM block"),
            Self::PemSecretLabel => {
                f.write_str("PEM label may carry a secret: use the secret decoder")
            }
            Self::OutputSize => f.write_str("output buffer has the wrong size"),
            Self::TooLarge => f.write_str("encoding too large"),
            Self::UnknownKeyAlgorithm => f.write_str("unknown or unsupported key algorithm"),
            Self::UnsupportedParameters => f.write_str("unsupported algorithm parameters"),
            Self::InvalidKey => f.write_str("invalid or inconsistent key"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported structure version {v}"),
            Self::Unsupported => f.write_str("format not supported yet"),
            Self::DecryptionFailed => f.write_str("decryption failed"),
            Self::InvalidToken => f.write_str("invalid PASETO token"),
            Self::KdfLimit => f.write_str("key derivation parameters out of bounds"),
            Self::PasswordRequired => f.write_str("encrypted key: password required"),
            Self::MacVerifyFailed => f.write_str("mac verify failure (invalid password?)"),
            Self::MacMissing => f.write_str("PKCS#12 has no MAC: integrity not protected"),
            Self::SignatureInvalid => f.write_str("signature verification failure"),
            Self::InvalidAttribute => f.write_str("invalid attribute value"),
            Self::DuplicateAttribute => f.write_str("duplicate attribute type"),
            Self::Io(k) => write!(f, "I/O error: {k}"),
            Self::InvalidPasswordSource => {
                f.write_str("invalid password argument (expected pass:, env:, file:, fd: or stdin)")
            }
            Self::PasswordUnavailable => f.write_str("error reading password"),
            Self::Tpm(e) => write!(f, "{e}"),
            Self::Crypto(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    /// Messages describe only the structure (position, tags).
    #[test]
    fn errors_are_displayed_without_content() {
        let e = Error::asn1(
            Asn1Error::UnexpectedTag {
                expected: 0x30,
                found: Some(0x02),
            },
            7,
        );
        assert_eq!(
            e.to_string(),
            "ASN.1 error at offset 7: unexpected tag 0x02, expected 0x30"
        );
        assert_eq!(Error::Base64.to_string(), "invalid base64 data");
    }
}
