//! DANE TLSA records (RFC 6698, RFC 7671), supplied by the application.
//!
//! OpenTLS performs no DNS lookup: the application resolves the TLSA RRset
//! of the destination (`_443._tcp.example.com`), validates it with DNSSEC,
//! and hands the records to
//! [`ClientConnection::with_dane`](crate::ClientConnection::with_dane).
//! TLSA records belong to one destination, so they are given per
//! connection rather than in the shared [`ClientConfig`](crate::ClientConfig).
//!
//! Usage semantics (RFC 7671): DANE-EE(3) authenticates the server's
//! certificate or key alone (no chain, no validity dates, no name check,
//! §5.1); DANE-TA(2) designates the trust anchor of the chain, which then
//! needs no trust store (§5.2), the name still being checked; PKIX-TA(0) and
//! PKIX-EE(1) add a constraint to the ordinary validation against the
//! configuration's anchors. Records with an unknown usage, selector or
//! matching type are unusable and are skipped ([`TlsaRecord::from_rdata`]
//! returns `Ok(None)`), as RFC 6698 §4.1 requires.
//!
//! Validation: this module's tests and `tests/loopback.rs` (DANE-EE,
//! DANE-TA, PKIX-EE and refusals over a real handshake).

use crate::error::{Error, Result};
use pki_x509::dane::{self as core_dane, TlsaError};

/// Certificate usage of a TLSA record (RFC 6698 §2.1.1, RFC 7218 names).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TlsaUsage {
    /// PKIX-TA(0): a CA of the validated path must match.
    PkixTa,
    /// PKIX-EE(1): the end entity must match, and validate.
    PkixEe,
    /// DANE-TA(2): the matching certificate or key is the trust anchor.
    DaneTa,
    /// DANE-EE(3): the matching end entity is accepted on its own.
    DaneEe,
}

/// Selector of a TLSA record (RFC 6698 §2.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TlsaSelector {
    /// The full DER certificate.
    Certificate,
    /// The DER `SubjectPublicKeyInfo`.
    SubjectPublicKeyInfo,
}

/// Matching type of a TLSA record (RFC 6698 §2.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TlsaMatchingType {
    /// The data is the selected content itself.
    Full,
    /// SHA-256 of the selected content.
    Sha256,
    /// SHA-512 of the selected content.
    Sha512,
}

impl TlsaUsage {
    /// Wire value.
    const fn to_u8(self) -> u8 {
        match self {
            Self::PkixTa => 0,
            Self::PkixEe => 1,
            Self::DaneTa => 2,
            Self::DaneEe => 3,
        }
    }
}

impl TlsaSelector {
    /// Wire value.
    const fn to_u8(self) -> u8 {
        match self {
            Self::Certificate => 0,
            Self::SubjectPublicKeyInfo => 1,
        }
    }
}

impl TlsaMatchingType {
    /// Wire value.
    const fn to_u8(self) -> u8 {
        match self {
            Self::Full => 0,
            Self::Sha256 => 1,
            Self::Sha512 => 2,
        }
    }
}

/// One TLSA record of a destination.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TlsaRecord {
    /// Record of the core.
    pub(crate) inner: core_dane::TlsaRecord,
}

/// Record or unusable (`None`), malformed data being an error.
fn usable(r: core::result::Result<core_dane::TlsaRecord, TlsaError>) -> Result<Option<TlsaRecord>> {
    match r {
        Ok(inner) => Ok(Some(TlsaRecord { inner })),
        Err(e) if e.is_unusable() => Ok(None),
        Err(e) => Err(Error::invalid(e.to_string())),
    }
}

impl TlsaRecord {
    /// Record `usage selector matching_type data`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput): digest
    /// of the wrong length, or full data that is not a DER certificate
    /// (selector [`TlsaSelector::Certificate`]) or public key
    /// ([`TlsaSelector::SubjectPublicKeyInfo`]).
    pub fn new(
        usage: TlsaUsage,
        selector: TlsaSelector,
        matching_type: TlsaMatchingType,
        data: &[u8],
    ) -> Result<Self> {
        usable(core_dane::TlsaRecord::new(
            usage.to_u8(),
            selector.to_u8(),
            matching_type.to_u8(),
            data,
        ))?
        .ok_or_else(|| Error::invalid("unusable TLSA record"))
    }

    /// Record from the wire RDATA of a DNS answer (usage, selector,
    /// matching type, data). `Ok(None)`: unusable record (unknown usage,
    /// selector or matching type), to be skipped (RFC 6698 §4.1).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput):
    /// truncated RDATA, otherwise as [`Self::new`].
    pub fn from_rdata(rdata: &[u8]) -> Result<Option<Self>> {
        usable(core_dane::TlsaRecord::from_rdata(rdata))
    }

    /// Wire RDATA.
    #[must_use]
    pub fn to_rdata(&self) -> Vec<u8> {
        self.inner.to_rdata()
    }

    /// Certificate usage.
    #[must_use]
    pub const fn usage(&self) -> TlsaUsage {
        match self.inner.usage() {
            core_dane::Usage::PkixTa => TlsaUsage::PkixTa,
            core_dane::Usage::PkixEe => TlsaUsage::PkixEe,
            core_dane::Usage::DaneTa => TlsaUsage::DaneTa,
            core_dane::Usage::DaneEe => TlsaUsage::DaneEe,
        }
    }

    /// Selector.
    #[must_use]
    pub const fn selector(&self) -> TlsaSelector {
        match self.inner.selector() {
            core_dane::Selector::Certificate => TlsaSelector::Certificate,
            core_dane::Selector::SubjectPublicKeyInfo => TlsaSelector::SubjectPublicKeyInfo,
        }
    }

    /// Matching type.
    #[must_use]
    pub const fn matching_type(&self) -> TlsaMatchingType {
        match self.inner.matching_type() {
            core_dane::MATCHING_SHA256 => TlsaMatchingType::Sha256,
            core_dane::MATCHING_SHA512 => TlsaMatchingType::Sha512,
            _ => TlsaMatchingType::Full,
        }
    }

    /// Certificate association data.
    #[must_use]
    pub fn data(&self) -> &[u8] {
        self.inner.data()
    }
}

/// Core set of `records`, with the RFC 7671 §5.1 rule (no name check after
/// a DANE-EE match).
pub(crate) fn core_set(records: &[TlsaRecord]) -> Result<core_dane::Dane> {
    if records.is_empty() {
        return Err(Error::invalid("no usable TLSA record"));
    }
    let mut d = core_dane::Dane::new();
    d.set_ee_name_checks(false);
    for r in records {
        d.add_record(&r.inner)
            .map_err(|e| Error::invalid(e.to_string()))?;
    }
    Ok(d)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::ErrorKind;

    #[test]
    fn records_from_rdata() {
        let digest = [7u8; 32];
        let mut rdata = vec![3, 1, 1];
        rdata.extend_from_slice(&digest);
        let r = TlsaRecord::from_rdata(&rdata).unwrap().unwrap();
        assert_eq!(r.usage(), TlsaUsage::DaneEe);
        assert_eq!(r.selector(), TlsaSelector::SubjectPublicKeyInfo);
        assert_eq!(r.matching_type(), TlsaMatchingType::Sha256);
        assert_eq!(r.data(), digest);
        assert_eq!(r.to_rdata(), rdata);
        let same = TlsaRecord::new(
            TlsaUsage::DaneEe,
            TlsaSelector::SubjectPublicKeyInfo,
            TlsaMatchingType::Sha256,
            &digest,
        )
        .unwrap();
        assert_eq!(same, r);
        // Unusable: skipped, not an error.
        assert!(TlsaRecord::from_rdata(&[4, 1, 1, 0]).unwrap().is_none());
        assert!(TlsaRecord::from_rdata(&[3, 1, 255, 0]).unwrap().is_none());
        // Malformed.
        let e = TlsaRecord::from_rdata(&[3, 1, 1, 0]).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput);
        assert!(TlsaRecord::from_rdata(&[3, 1]).is_err());
        assert!(TlsaRecord::from_rdata(&[3, 1, 0, 1, 2, 3]).is_err());
        assert_eq!(core_set(&[]).unwrap_err().kind(), ErrorKind::InvalidInput);
        assert!(!core_set(&[r]).unwrap().ee_name_checks());
    }
}
