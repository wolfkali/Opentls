//! Raw public keys (RFC 7250) in TLS 1.3 and hardened TLS 1.2.
//!
//! The `client_certificate_type` (19) and `server_certificate_type` (20)
//! extensions negotiate what each side presents in its `Certificate`
//! message: an X.509 chain (the default) or a single
//! `SubjectPublicKeyInfo` (raw public key, "RPK"). A raw key has no
//! subject, issuer, validity dates nor signature: the peer trusts it only
//! if it was configured beforehand (no chain validation, no name check),
//! as OpenSSL 3.2+ does.
//!
//! Negotiation, with OpenSSL's rules (`ssl/statem/extensions_srvr.c`):
//!
//! - an endpoint offers or accepts the extensions only when its list is
//!   configured ([`ClientConfig::with_server_certificate_types`],
//!   [`ServerConfig::with_server_certificate_types`] and the
//!   `client_certificate_types` counterparts); a peer that does not send
//!   the extension gets X.509, whatever the local list;
//! - `server_certificate_type`: the **server's** preference wins (first of
//!   its list that the client offers); no common type: `unsupported_certificate`;
//! - `client_certificate_type`: the **client's** preference wins; answered
//!   only when the server sends a `CertificateRequest`; no common type
//!   then: `unsupported_certificate` (ignored when no certificate is
//!   requested);
//! - the answer (one type) travels in `EncryptedExtensions` (TLS 1.3) or
//!   the `ServerHello` (TLS 1.2, RFC 7250 §4.2) and must be one of those
//!   offered (`illegal_parameter` otherwise).
//!
//! TLS 1.3 (DTLS 1.3 and the QUIC interface included) and hardened TLS 1.2
//! (DTLS 1.2 included, decisions.md §1.36). In TLS 1.2 the `Certificate`
//! message is `opaque ASN.1_subjectPublicKeyInfo<1..2^24-1>` alone (RFC
//! 7250 §3), and the `ServerKeyExchange` and `CertificateVerify` signatures
//! are checked with the raw key.
//!
//! Validation: this module's tests; `tests/raw_public_keys.rs`,
//! `tests/raw_public_keys_tls12.rs`.
//!
//! [`ClientConfig::with_server_certificate_types`]: crate::config::ClientConfig::with_server_certificate_types
//! [`ServerConfig::with_server_certificate_types`]: crate::config::ServerConfig::with_server_certificate_types

use crate::Error;
use crate::alert::AlertDescription;
use crate::codec::{LenPrefix, Reader, Writer};
use crate::error::CertificateError;
use formats_store::key::PublicKey;

/// Certificate type (RFC 7250 §3, IANA "TLS Certificate Types").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CertificateType {
    /// X.509 certificate chain (`0`, the default).
    #[default]
    X509,
    /// Raw public key: a DER `SubjectPublicKeyInfo` (`2`).
    RawPublicKey,
}

impl CertificateType {
    /// Wire value.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::X509 => 0,
            Self::RawPublicKey => 2,
        }
    }

    /// Type of a wire value (`None` for OpenPGP, 1609.2 and unassigned
    /// values, which are never negotiated).
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::X509),
            2 => Some(Self::RawPublicKey),
            _ => None,
        }
    }
}

/// Validated preference list: non-empty, without duplicates.
pub(crate) fn check_list(types: &[CertificateType]) -> Result<Vec<CertificateType>, Error> {
    let duplicate = types
        .iter()
        .enumerate()
        .any(|(i, t)| types.iter().skip(i + 1).any(|u| u == t));
    if types.is_empty() || duplicate {
        return Err(Error::InvalidConfig(
            "empty or duplicate certificate type list",
        ));
    }
    Ok(types.to_vec())
}

/// Writes an offered list (`CertificateType types<1..2^8-1>`).
pub(crate) fn write_offer(w: &mut Writer<'_>, types: &[CertificateType]) -> Result<(), Error> {
    let raw: Vec<u8> = types.iter().map(|t| t.to_u8()).collect();
    w.vec(LenPrefix::U8, &raw)
}

/// Reads an offered list (`ClientHello`): raw values, unknown ones kept
/// (they never match).
pub(crate) fn decode_offer(data: &[u8]) -> Result<Vec<u8>, Error> {
    let mut r = Reader::new(data);
    let list = r.bytes(LenPrefix::U8, 1, 0xff)?;
    r.finish()?;
    Ok(list.to_vec())
}

/// Reads an answer (`EncryptedExtensions`): a single type.
pub(crate) fn decode_choice(data: &[u8]) -> Result<u8, Error> {
    let mut r = Reader::new(data);
    let v = r.u8()?;
    r.finish()?;
    Ok(v)
}

/// First supported type of `preferred` (raw values) present in `other`.
pub(crate) fn reconcile(preferred: &[u8], other: &[u8]) -> Option<CertificateType> {
    preferred
        .iter()
        .filter(|t| other.contains(t))
        .find_map(|t| CertificateType::from_u8(*t))
}

/// Raw values of a configured list.
pub(crate) fn raw(types: &[CertificateType]) -> Vec<u8> {
    types.iter().map(|t| t.to_u8()).collect()
}

/// Checks the type chosen by the server against the client's `offered` list.
pub(crate) fn check_answer(
    data: &[u8],
    offered: &[CertificateType],
) -> Result<CertificateType, Error> {
    CertificateType::from_u8(decode_choice(data)?)
        .filter(|t| offered.contains(t))
        .ok_or(Error::illegal("certificate type not offered"))
}

/// No common certificate type (`unsupported_certificate`).
pub(crate) const fn no_common_type() -> Error {
    Error::protocol(
        AlertDescription::UnsupportedCertificate,
        "no common certificate type",
    )
}

/// Public key of a received raw key (DER `SubjectPublicKeyInfo`).
///
/// # Errors
///
/// `bad_certificate` for a malformed or unsupported key.
pub fn parse_raw_public_key(spki: &[u8]) -> Result<PublicKey, Error> {
    PublicKey::from_der(spki).map_err(|_| {
        Error::certificate(
            AlertDescription::BadCertificate,
            CertificateError::Invalid,
            "unreadable raw public key",
        )
    })
}

/// Canonical DER `SubjectPublicKeyInfo` of `spki` (parsed then re-encoded),
/// the form in which raw keys are compared.
///
/// # Errors
///
/// `bad_certificate` for a malformed or unsupported key.
pub fn canonical_spki(spki: &[u8]) -> Result<Vec<u8>, Error> {
    parse_raw_public_key(spki)?.to_der().map_err(|_| {
        Error::certificate(
            AlertDescription::BadCertificate,
            CertificateError::Invalid,
            "unreadable raw public key",
        )
    })
}

/// Refusal of a raw public key that is not among the trusted ones
/// (`certificate_unknown`, the alert OpenSSL sends for
/// `X509_V_ERR_RPK_UNTRUSTED`).
#[must_use]
pub const fn untrusted() -> Error {
    Error::certificate(
        AlertDescription::CertificateUnknown,
        CertificateError::UntrustedRawPublicKey,
        "untrusted raw public key",
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn wire_values() {
        assert_eq!(CertificateType::X509.to_u8(), 0);
        assert_eq!(CertificateType::RawPublicKey.to_u8(), 2);
        assert_eq!(
            CertificateType::from_u8(2),
            Some(CertificateType::RawPublicKey)
        );
        assert_eq!(CertificateType::from_u8(1), None);
        assert_eq!(CertificateType::from_u8(3), None);
    }

    #[test]
    fn lists_are_checked() {
        use CertificateType::{RawPublicKey, X509};
        assert!(check_list(&[]).is_err());
        assert!(check_list(&[X509, X509]).is_err());
        assert_eq!(
            check_list(&[RawPublicKey, X509]).unwrap(),
            [RawPublicKey, X509]
        );
        let mut out = Vec::new();
        write_offer(&mut Writer::new(&mut out), &[RawPublicKey, X509]).unwrap();
        assert_eq!(out, [2, 2, 0]);
        assert_eq!(decode_offer(&out).unwrap(), [2, 0]);
        assert!(decode_offer(&[0]).is_err());
        assert!(decode_offer(&[1, 2, 0]).is_err());
        assert_eq!(decode_choice(&[2]).unwrap(), 2);
        assert!(decode_choice(&[]).is_err());
        assert!(decode_choice(&[2, 0]).is_err());
    }

    #[test]
    fn reconcile_follows_the_preferred_list() {
        assert_eq!(
            reconcile(&[2, 0], &[0, 2]),
            Some(CertificateType::RawPublicKey)
        );
        assert_eq!(reconcile(&[0, 2], &[2, 0]), Some(CertificateType::X509));
        assert_eq!(reconcile(&[2], &[0, 1]), None);
        assert_eq!(
            reconcile(&[1, 2], &[1, 2]),
            Some(CertificateType::RawPublicKey)
        );
        assert_eq!(reconcile(&[1], &[1]), None);
        assert!(check_answer(&[2], &[CertificateType::X509]).is_err());
        assert_eq!(
            check_answer(
                &[0],
                &[CertificateType::RawPublicKey, CertificateType::X509]
            )
            .unwrap(),
            CertificateType::X509
        );
    }

    #[test]
    fn malformed_keys_are_refused() {
        assert!(canonical_spki(&[0x30, 0x00]).is_err());
        assert_eq!(
            untrusted().alert(),
            Some(AlertDescription::CertificateUnknown)
        );
    }
}
