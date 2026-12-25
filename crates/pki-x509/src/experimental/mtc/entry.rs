//! Issuance log entries (`draft-ietf-plants-merkle-tree-certs-09` §5.2.1).
//!
//! ```text
//! struct { MTCLogEntryExtensionType extension_type; // uint16
//!          opaque extension_data<0..2^16-1>; } MTCLogEntryExtension;
//! enum { null_entry(0), tbs_cert_entry(1), (2^16-1) } MTCLogEntryType;
//! struct { MTCLogEntryExtension extensions<0..2^16-1>;
//!          MTCLogEntryType type;
//!          select (type) { case null_entry: Empty;
//!                          case tbs_cert_entry: opaque tbs_cert_entry_data[N]; }
//! } MTCLogEntry;   // at most 65,535 bytes
//!
//! TBSCertificateLogEntry ::= SEQUENCE {
//!     version [0] EXPLICIT Version DEFAULT v1, issuer Name, validity Validity,
//!     subject Name, subjectPublicKeyAlgorithm AlgorithmIdentifier,
//!     subjectPublicKeyInfoHash OCTET STRING,
//!     issuerUniqueID [1] IMPLICIT OPTIONAL, subjectUniqueID [2] IMPLICIT OPTIONAL,
//!     extensions [3] EXPLICIT Extensions OPTIONAL }
//! ```
//!
//! `tbs_cert_entry_data` is the **contents octets** of the DER
//! `TBSCertificateLogEntry`: the fields concatenated, without the SEQUENCE
//! header. `tbs_cert_entry_data` (crate-internal) builds it from a `TBSCertificate`
//! exactly as the relying party does (§7.2 step 7), so the CA side and the
//! relying party side cannot diverge.

use crypto_core::digest::Sha256;
use formats_store::der::Tag;

use super::{MtcError, TlsReader};
use crate::experimental::raw::RawTbs;

/// `null_entry`.
pub const NULL_ENTRY: u16 = 0;
/// `tbs_cert_entry`.
pub const TBS_CERT_ENTRY: u16 = 1;
/// Largest `MTCLogEntry` (§5.2.1).
pub const MAX_ENTRY_LEN: usize = 0xFFFF;

/// One `MTCLogEntryExtension`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryExtension<'a> {
    /// `extension_type`.
    pub extension_type: u16,
    /// `extension_data`.
    pub data: &'a [u8],
}

/// Parses `MTCLogEntryExtension extensions<0..2^16-1>` (with its 2-byte
/// length prefix, nothing after it): strictly ascending types, so no
/// duplicate (§5.2.1).
///
/// # Errors
///
/// [`MtcError::Malformed`].
pub fn parse_extensions(encoded: &[u8]) -> Result<Vec<EntryExtension<'_>>, MtcError> {
    let mut outer = TlsReader::new(encoded);
    let list = outer.vector(2)?;
    outer.finish()?;
    let mut r = TlsReader::new(list);
    let mut out: Vec<EntryExtension<'_>> = Vec::new();
    while !r.is_empty() {
        let extension_type = u16::try_from(r.uint(2)?).map_err(|_| MtcError::Malformed)?;
        let data = r.vector(2)?;
        if out
            .last()
            .is_some_and(|p| p.extension_type >= extension_type)
        {
            return Err(MtcError::Malformed);
        }
        out.push(EntryExtension {
            extension_type,
            data,
        });
    }
    Ok(out)
}

/// Encodes an extension list (with its 2-byte length prefix), refusing a
/// list that is not strictly ascending.
///
/// # Errors
///
/// [`MtcError::Malformed`] (order, sizes).
pub fn encode_extensions(exts: &[EntryExtension<'_>]) -> Result<Vec<u8>, MtcError> {
    let mut body = Vec::new();
    for (i, e) in exts.iter().enumerate() {
        if i > 0
            && exts
                .get(i - 1)
                .is_some_and(|p| p.extension_type >= e.extension_type)
        {
            return Err(MtcError::Malformed);
        }
        super::put_uint(&mut body, u64::from(e.extension_type), 2)?;
        super::put_vector(&mut body, e.data, 2)?;
    }
    let mut out = Vec::with_capacity(body.len() + 2);
    super::put_vector(&mut out, &body, 2)?;
    Ok(out)
}

/// `tbs_cert_entry_data` for a `TBSCertificate` (§7.2 step 7): version,
/// issuer, validity and subject copied, the SubjectPublicKeyInfo replaced by
/// its algorithm and the SHA-256 of its DER, unique IDs and extensions
/// copied.
pub(crate) fn tbs_cert_entry_data(tbs: &RawTbs<'_>) -> Result<Vec<u8>, crate::Error> {
    let spki_hash = Sha256::digest(tbs.spki);
    let hash_der = crate::encode_tlv(Tag::OCTET_STRING, &spki_hash)?;
    let parts: [&[u8]; 9] = [
        tbs.version.unwrap_or(&[]),
        tbs.issuer,
        tbs.validity,
        tbs.subject,
        tbs.spki_algorithm,
        &hash_der,
        tbs.issuer_uid.unwrap_or(&[]),
        tbs.subject_uid.unwrap_or(&[]),
        tbs.extensions_raw.unwrap_or(&[]),
    ];
    Ok(parts.concat())
}

/// DER `TBSCertificateLogEntry` (with its SEQUENCE header) for a
/// `TBSCertificate`: the form of the `TBS CERTIFICATE LOG ENTRY` PEM label
/// (§5.2.2).
///
/// # Errors
///
/// Unparseable certificate.
pub fn tbs_certificate_log_entry(cert_der: &[u8]) -> Result<Vec<u8>, crate::Error> {
    let raw = crate::experimental::raw::RawCert::parse(cert_der)?;
    crate::encode_tlv(Tag::SEQUENCE, &tbs_cert_entry_data(&raw.tbs)?)
}

/// `MTCLogEntry` of type `tbs_cert_entry` with the encoded extension list
/// `extensions` (2-byte length prefix included).
///
/// # Errors
///
/// [`MtcError::Malformed`] (extension list invalid, entry above 65,535
/// bytes).
pub fn tbs_cert_log_entry(extensions: &[u8], entry_data: &[u8]) -> Result<Vec<u8>, MtcError> {
    parse_extensions(extensions)?;
    let mut out = Vec::with_capacity(extensions.len() + 2 + entry_data.len());
    out.extend_from_slice(extensions);
    super::put_uint(&mut out, u64::from(TBS_CERT_ENTRY), 2)?;
    out.extend_from_slice(entry_data);
    if out.len() > MAX_ENTRY_LEN {
        return Err(MtcError::Malformed);
    }
    Ok(out)
}

/// `MTCLogEntry` of type `null_entry` without extensions.
#[must_use]
pub const fn null_log_entry() -> [u8; 4] {
    [0, 0, 0, 0]
}

/// Parsed `MTCLogEntry`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry<'a> {
    /// Extensions.
    pub extensions: Vec<EntryExtension<'a>>,
    /// Entry type.
    pub entry_type: u16,
    /// Content after the type (`tbs_cert_entry_data` for
    /// [`TBS_CERT_ENTRY`], empty for [`NULL_ENTRY`], uninterpreted for any
    /// other type).
    pub data: &'a [u8],
}

impl<'a> LogEntry<'a> {
    /// Parses an `MTCLogEntry` (total length known, at most 65,535 bytes).
    ///
    /// # Errors
    ///
    /// [`MtcError::Malformed`]: size, extension list, non-empty
    /// `null_entry`.
    pub fn parse(entry: &'a [u8]) -> Result<Self, MtcError> {
        if entry.len() > MAX_ENTRY_LEN {
            return Err(MtcError::Malformed);
        }
        let mut r = TlsReader::new(entry);
        let ext_list = r.vector(2)?;
        let ext_len = ext_list.len() + 2;
        let extensions = parse_extensions(entry.get(..ext_len).ok_or(MtcError::Malformed)?)?;
        let entry_type = u16::try_from(r.uint(2)?).map_err(|_| MtcError::Malformed)?;
        let data = entry.get(ext_len + 2..).ok_or(MtcError::Malformed)?;
        if entry_type == NULL_ENTRY && !data.is_empty() {
            return Err(MtcError::Malformed);
        }
        Ok(Self {
            extensions,
            entry_type,
            data,
        })
    }
}
