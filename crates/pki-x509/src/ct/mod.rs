//! Certificate Transparency (RFC 6962, decisions.md §1.32): signed
//! certificate timestamps (SCTs), their three sources, verification against
//! a log list supplied by the application, and the "N valid SCTs from
//! distinct logs" policy.
//!
//! ```text
//! SignedCertificateTimestampList ::= opaque SerializedSCT<1..2^16-1> list<1..2^16-1>
//! SignedCertificateTimestamp ::= struct {
//!     Version sct_version;            -- v1(0)
//!     opaque log_id[32];              -- SHA-256 of the log's SubjectPublicKeyInfo
//!     uint64 timestamp;               -- milliseconds since the epoch
//!     opaque extensions<0..2^16-1>;
//!     digitally-signed struct { ... } -- hash(1), signature(1), opaque<0..2^16-1>
//! }
//! ```
//!
//! ## Sources (RFC 6962 §3.3)
//!
//! - X.509v3 extension `1.3.6.1.4.1.11129.2.4.2` of the certificate
//!   ([`certificate_scts`]): precertificate SCTs, signed over the
//!   `TBSCertificate` without that extension and the SHA-256 hash of the
//!   issuer's key ([`precert_tbs`]);
//! - TLS extension `signed_certificate_timestamp` (18), raw list
//!   ([`parse_sct_list`]): `x509_entry` SCTs over the whole certificate;
//! - stapled OCSP response, `singleExtensions` `1.3.6.1.4.1.11129.2.4.5` of
//!   every `SingleResponse` ([`ocsp_response_scts`]): `x509_entry` SCTs.
//!
//! The log entry type is not carried by the SCT: it follows from the source
//! ([`SctSource::entry_type`]), as in OpenSSL's `SCT_set_source`.
//!
//! ## Strictness and caps
//!
//! A list is refused when its length prefix disagrees with the data, when
//! an element is empty or overruns, when a v1 SCT has trailing bytes or an
//! unknown signature algorithm (only `sha256` with `rsa` or `ecdsa`,
//! RFC 6962 §2.1.4), and beyond [`MAX_SCTS`] elements or 65 535 bytes. An
//! SCT of an unknown version is kept as is (status
//! [`SctStatus::UnknownVersion`]), as OpenSSL does. An empty list is
//! accepted (OpenSSL's `o2i_SCT_LIST`): it simply brings no SCT.
//!
//! ## Verification ([`SctVerifier`], [`CtPolicy`])
//!
//! Logs come from the application ([`CtLog`], or the OpenSSL
//! `ct_log_list.cnf` format through [`parse_log_list_file`]); there is no
//! network access, no log list download and no inclusion proof. A log key
//! is ECDSA P-256 or RSA ≥ 2048 bits (CLAUDE.md §0.2); the SCT signature is
//! ECDSA with SHA-256 or RSASSA-PKCS1-v1_5 with SHA-256 (§1.25), matching
//! the key. SHA-1 is not involved.
//!
//! Validation: this module's tests (lists, sources, precertificate
//! reconstruction, every status, policy, log list file), the `ct_sct_list`
//! fuzz target, the C ABI differential test `libssl_ct.c`.

mod log;
mod verify;

pub use log::{
    CtLog, LogEntryProblem, LogListFile, MAX_LOG_LIST_FILE, MAX_LOGS, parse_log_list_file,
};
pub use verify::{CtEvaluation, CtPolicy, SctVerifier, ValidatedSct};

use formats_store::der::{self, Reader, Tag};
use formats_store::oid::Oid;

use crate::Error;
use crate::certificate::Certificate;

/// OIDs of Certificate Transparency.
pub mod oids {
    use formats_store::oid::Oid;

    /// Embedded SCT list of a certificate (`CT Precertificate SCTs`).
    pub const PRECERT_SCTS: Oid = Oid::from_dotted("1.3.6.1.4.1.11129.2.4.2");
    /// Precertificate poison (`CT Precertificate Poison`, critical NULL).
    pub const PRECERT_POISON: Oid = Oid::from_dotted("1.3.6.1.4.1.11129.2.4.3");
    /// SCT list of an OCSP `SingleResponse` (`CT Certificate SCTs`).
    pub const OCSP_SCTS: Oid = Oid::from_dotted("1.3.6.1.4.1.11129.2.4.5");
}

/// Largest SCT list (two-byte length prefix included), as OpenSSL's
/// `MAX_SCT_LIST_SIZE`.
pub const MAX_SCT_LIST_LEN: usize = 65_535;

/// Largest number of SCTs read from one list (anti-DoS).
pub const MAX_SCTS: usize = 1024;

/// Length of a v1 log identifier (SHA-256).
pub const LOG_ID_LEN: usize = 32;

/// `HashAlgorithm.sha256` (RFC 5246 §7.4.1.4.1).
pub const HASH_SHA256: u8 = 4;
/// `SignatureAlgorithm.rsa`.
pub const SIG_RSA: u8 = 1;
/// `SignatureAlgorithm.ecdsa`.
pub const SIG_ECDSA: u8 = 3;

/// SCT version v1 (RFC 6962).
pub const VERSION_V1: u8 = 0;

/// Log entry type (RFC 6962 §3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LogEntryType {
    /// `x509_entry` (0): the whole certificate.
    X509,
    /// `precert_entry` (1): `TBSCertificate` without the SCT extension.
    Precert,
}

impl LogEntryType {
    /// Wire value.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::X509 => 0,
            Self::Precert => 1,
        }
    }
}

/// Where an SCT was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SctSource {
    /// TLS extension `signed_certificate_timestamp`.
    TlsExtension,
    /// X.509v3 extension of the certificate.
    X509Extension,
    /// Stapled OCSP response.
    OcspResponse,
}

impl SctSource {
    /// Entry type implied by the source (OpenSSL's `SCT_set_source`).
    #[must_use]
    pub const fn entry_type(self) -> LogEntryType {
        match self {
            Self::X509Extension => LogEntryType::Precert,
            Self::TlsExtension | Self::OcspResponse => LogEntryType::X509,
        }
    }
}

/// Validation status of an SCT (OpenSSL's `sct_validation_status_t`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SctStatus {
    /// Not validated yet.
    NotSet,
    /// Log identifier absent from the log list.
    UnknownLog,
    /// Signature verified, timestamp acceptable.
    Valid,
    /// Wrong signature, future timestamp, timestamp outside the log's
    /// validity interval, or certificate unsuitable for the entry type.
    Invalid,
    /// Could not be checked (precertificate SCT without the issuer,
    /// certificate both poisoned and carrying SCTs).
    Unverified,
    /// SCT version other than v1.
    UnknownVersion,
}

/// A signed certificate timestamp.
#[derive(Clone, PartialEq, Eq)]
pub struct Sct {
    /// Version byte.
    version: u8,
    /// Full encoding (`SerializedSCT` content).
    encoding: Vec<u8>,
    /// Log identifier (v1: 32 bytes; empty for another version).
    log_id: Vec<u8>,
    /// Timestamp (ms since the epoch).
    timestamp: u64,
    /// `CtExtensions`.
    extensions: Vec<u8>,
    /// `HashAlgorithm` of the signature.
    hash_alg: u8,
    /// `SignatureAlgorithm` of the signature.
    sig_alg: u8,
    /// Signature.
    signature: Vec<u8>,
}

impl core::fmt::Debug for Sct {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sct")
            .field("version", &self.version)
            .field("timestamp", &self.timestamp)
            .finish_non_exhaustive()
    }
}

/// Reads a big-endian `u16` at the head of `d`.
fn take_u16(d: &[u8]) -> Result<(usize, &[u8]), Error> {
    match d {
        [a, b, rest @ ..] => Ok((usize::from(u16::from_be_bytes([*a, *b])), rest)),
        _ => Err(Error::InvalidSct),
    }
}

/// Splits `n` bytes off the head of `d`.
fn take(d: &[u8], n: usize) -> Result<(&[u8], &[u8]), Error> {
    if n > d.len() {
        return Err(Error::InvalidSct);
    }
    Ok(d.split_at(n))
}

impl Sct {
    /// Parses one `SerializedSCT` (without its length prefix).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSct`]: empty input; v1 SCT truncated, with trailing
    /// bytes or with a signature algorithm other than SHA-256 with RSA or
    /// ECDSA.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let (&version, rest) = bytes.split_first().ok_or(Error::InvalidSct)?;
        if version != VERSION_V1 {
            return Ok(Self {
                version,
                encoding: bytes.to_vec(),
                log_id: Vec::new(),
                timestamp: 0,
                extensions: Vec::new(),
                hash_alg: 0,
                sig_alg: 0,
                signature: Vec::new(),
            });
        }
        let (log_id, rest) = take(rest, LOG_ID_LEN)?;
        let (ts, rest) = take(rest, 8)?;
        let timestamp = u64::from_be_bytes(ts.try_into().map_err(|_| Error::InvalidSct)?);
        let (n, rest) = take_u16(rest)?;
        let (extensions, rest) = take(rest, n)?;
        let (alg, rest) = take(rest, 2)?;
        let [hash_alg, sig_alg] = [alg.first().copied(), alg.get(1).copied()];
        let (hash_alg, sig_alg) = (
            hash_alg.ok_or(Error::InvalidSct)?,
            sig_alg.ok_or(Error::InvalidSct)?,
        );
        if hash_alg != HASH_SHA256 || (sig_alg != SIG_RSA && sig_alg != SIG_ECDSA) {
            return Err(Error::InvalidSct);
        }
        let (n, rest) = take_u16(rest)?;
        let (signature, rest) = take(rest, n)?;
        if !rest.is_empty() {
            return Err(Error::InvalidSct);
        }
        Ok(Self {
            version,
            encoding: bytes.to_vec(),
            log_id: log_id.to_vec(),
            timestamp,
            extensions: extensions.to_vec(),
            hash_alg,
            sig_alg,
            signature: signature.to_vec(),
        })
    }

    /// Builds a v1 SCT (log side, tests).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSct`]: extensions or signature longer than 65 535
    /// bytes, unknown signature algorithm.
    pub fn new_v1(
        log_id: [u8; LOG_ID_LEN],
        timestamp: u64,
        extensions: &[u8],
        sig_alg: u8,
        signature: &[u8],
    ) -> Result<Self, Error> {
        let len16 = |b: &[u8]| u16::try_from(b.len()).map_err(|_| Error::InvalidSct);
        let mut e = Vec::with_capacity(47 + extensions.len() + signature.len());
        e.push(VERSION_V1);
        e.extend_from_slice(&log_id);
        e.extend_from_slice(&timestamp.to_be_bytes());
        e.extend_from_slice(&len16(extensions)?.to_be_bytes());
        e.extend_from_slice(extensions);
        e.push(HASH_SHA256);
        e.push(sig_alg);
        e.extend_from_slice(&len16(signature)?.to_be_bytes());
        e.extend_from_slice(signature);
        Self::parse(&e)
    }

    /// Signs a v1 SCT with the log key `key` over `entry` (log side: test
    /// logs, interoperability tests). The log identifier is the SHA-256 of
    /// the key's DER `SubjectPublicKeyInfo`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidCtLog`] for a key other than ECDSA P-256 or RSA ≥
    /// 2048 bits; signature and encoding errors.
    pub fn sign_v1(
        key: &formats_store::key::PrivateKey,
        timestamp: u64,
        extensions: &[u8],
        entry: &SignedEntry,
    ) -> Result<Self, Error> {
        let spki = key.public_key().to_der()?;
        let log = CtLog::from_spki_der("", &spki)?;
        let (alg, code) = match log.public_key() {
            formats_store::key::PublicKey::Ec(_) => (
                formats_store::signature::SignatureAlgorithm::Ecdsa(
                    crypto_core::digest::DigestAlgorithm::Sha256,
                ),
                SIG_ECDSA,
            ),
            _ => (
                formats_store::signature::SignatureAlgorithm::RsaPkcs1(
                    crypto_core::digest::DigestAlgorithm::Sha256,
                ),
                SIG_RSA,
            ),
        };
        let data = Self::signed_data(timestamp, extensions, entry)?;
        let sig = key.sign(&alg, &data)?;
        Self::new_v1(*log.id(), timestamp, extensions, code, &sig)
    }

    /// Version byte (0: v1).
    #[must_use]
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// Is this a v1 SCT (the only version understood)?
    #[must_use]
    pub const fn is_v1(&self) -> bool {
        self.version == VERSION_V1
    }

    /// Log identifier (empty for an unknown version).
    #[must_use]
    pub fn log_id(&self) -> &[u8] {
        &self.log_id
    }

    /// Timestamp, milliseconds since the epoch (0 for an unknown version).
    #[must_use]
    pub const fn timestamp(&self) -> u64 {
        self.timestamp
    }

    /// `CtExtensions` (raw).
    #[must_use]
    pub fn extensions(&self) -> &[u8] {
        &self.extensions
    }

    /// Signature `HashAlgorithm` byte.
    #[must_use]
    pub const fn hash_algorithm(&self) -> u8 {
        self.hash_alg
    }

    /// Signature `SignatureAlgorithm` byte.
    #[must_use]
    pub const fn signature_algorithm(&self) -> u8 {
        self.sig_alg
    }

    /// Signature.
    #[must_use]
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    /// Full encoding (`SerializedSCT` content).
    #[must_use]
    pub fn encoding(&self) -> &[u8] {
        &self.encoding
    }

    /// Data covered by the signature of a v1 SCT with these fields
    /// (RFC 6962 §3.2 `digitally-signed struct`): `entry` is the
    /// [`SignedEntry`] of the certificate.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSct`]: entry longer than 2^24 − 1 bytes or
    /// extensions longer than 65 535 bytes.
    pub fn signed_data(
        timestamp: u64,
        extensions: &[u8],
        entry: &SignedEntry,
    ) -> Result<Vec<u8>, Error> {
        let (kind, body) = match entry {
            SignedEntry::X509(der) => (LogEntryType::X509, der.as_slice()),
            SignedEntry::Precert { tbs, .. } => (LogEntryType::Precert, tbs.as_slice()),
        };
        let body_len = u32::try_from(body.len())
            .ok()
            .filter(|n| *n < 1 << 24)
            .ok_or(Error::InvalidSct)?;
        let ext_len = u16::try_from(extensions.len()).map_err(|_| Error::InvalidSct)?;
        let mut out = Vec::with_capacity(16 + 32 + body.len() + extensions.len());
        out.push(VERSION_V1);
        out.push(0); // SignatureType.certificate_timestamp
        out.extend_from_slice(&timestamp.to_be_bytes());
        out.extend_from_slice(&kind.code().to_be_bytes());
        if let SignedEntry::Precert {
            issuer_key_hash, ..
        } = entry
        {
            out.extend_from_slice(issuer_key_hash);
        }
        out.extend_from_slice(body_len.to_be_bytes().get(1..).unwrap_or_default());
        out.extend_from_slice(body);
        out.extend_from_slice(&ext_len.to_be_bytes());
        out.extend_from_slice(extensions);
        Ok(out)
    }
}

/// Parses a `SignedCertificateTimestampList` (TLS encoding, two-byte length
/// prefix included).
///
/// # Errors
///
/// [`Error::InvalidSct`]: length prefix inconsistent with the data, empty or
/// overrunning element, invalid SCT, more than [`MAX_SCTS`] elements or more
/// than [`MAX_SCT_LIST_LEN`] bytes.
pub fn parse_sct_list(bytes: &[u8]) -> Result<Vec<Sct>, Error> {
    if bytes.len() > MAX_SCT_LIST_LEN {
        return Err(Error::InvalidSct);
    }
    let (n, mut rest) = take_u16(bytes)?;
    if n != rest.len() {
        return Err(Error::InvalidSct);
    }
    let mut out = Vec::new();
    while !rest.is_empty() {
        if out.len() >= MAX_SCTS {
            return Err(Error::InvalidSct);
        }
        let (n, r) = take_u16(rest)?;
        if n == 0 {
            return Err(Error::InvalidSct);
        }
        let (one, r) = take(r, n)?;
        out.push(Sct::parse(one)?);
        rest = r;
    }
    Ok(out)
}

/// Encodes SCTs as a `SignedCertificateTimestampList` (server side, TLS
/// extension or certificate extension content).
///
/// # Errors
///
/// [`Error::InvalidSct`]: list longer than [`MAX_SCT_LIST_LEN`] bytes or
/// more than [`MAX_SCTS`] elements.
pub fn encode_sct_list(scts: &[Sct]) -> Result<Vec<u8>, Error> {
    if scts.len() > MAX_SCTS {
        return Err(Error::InvalidSct);
    }
    let mut body = Vec::new();
    for s in scts {
        let n = u16::try_from(s.encoding.len()).map_err(|_| Error::InvalidSct)?;
        body.extend_from_slice(&n.to_be_bytes());
        body.extend_from_slice(&s.encoding);
    }
    let n = u16::try_from(body.len()).map_err(|_| Error::InvalidSct)?;
    let mut out = Vec::with_capacity(body.len() + 2);
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(&body);
    if out.len() > MAX_SCT_LIST_LEN {
        return Err(Error::InvalidSct);
    }
    Ok(out)
}

/// `extnValue` content of the X.509 / OCSP SCT extensions: a DER OCTET
/// STRING wrapping the TLS-encoded list.
///
/// # Errors
///
/// Encoding error.
pub fn extension_value(list: &[u8]) -> Result<Vec<u8>, Error> {
    Ok(der::to_vec(&der::OctetString(list))?)
}

/// Reads the TLS-encoded list from an extension value (DER OCTET STRING).
fn list_from_extension(value: &[u8]) -> Result<Vec<Sct>, Error> {
    let mut r = Reader::new(value);
    let inner = r.octet_string().map_err(|_| Error::InvalidSct)?;
    r.finish().map_err(|_| Error::InvalidSct)?;
    parse_sct_list(inner)
}

/// SCTs embedded in `cert` (extension `1.3.6.1.4.1.11129.2.4.2`); empty if
/// the extension is absent.
///
/// # Errors
///
/// [`Error::InvalidSct`] for a malformed extension.
pub fn certificate_scts(cert: &Certificate<'_>) -> Result<Vec<Sct>, Error> {
    match cert.extension(oids::PRECERT_SCTS) {
        Some(e) => list_from_extension(e.value),
        None => Ok(Vec::new()),
    }
}

/// SCTs carried by the `singleExtensions` of every `SingleResponse` of a
/// DER OCSP response (in response order, like OpenSSL's
/// `ct_extract_ocsp_response_scts`); empty for a response without a basic
/// response.
///
/// # Errors
///
/// Unreadable response; [`Error::InvalidSct`] for a malformed extension.
pub fn ocsp_response_scts(der: &[u8]) -> Result<Vec<Sct>, Error> {
    let r = crate::ocsp::Response::parse(der)?;
    let mut out = Vec::new();
    for single in r.basic.iter().flat_map(|b| b.responses.iter()) {
        for e in single
            .extensions
            .iter()
            .filter(|e| e.oid == oids::OCSP_SCTS)
        {
            out.extend(list_from_extension(e.value)?);
            if out.len() > MAX_SCTS {
                return Err(Error::InvalidSct);
            }
        }
    }
    Ok(out)
}

/// Signed entry of a certificate (RFC 6962 §3.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignedEntry {
    /// `x509_entry`: the whole certificate (DER).
    X509(Vec<u8>),
    /// `precert_entry`.
    Precert {
        /// SHA-256 of the issuer's DER `SubjectPublicKeyInfo`.
        issuer_key_hash: [u8; 32],
        /// `TBSCertificate` without the SCT (or poison) extension.
        tbs: Vec<u8>,
    },
}

impl SignedEntry {
    /// `precert_entry` of `cert` issued by the key `issuer_spki`.
    ///
    /// # Errors
    ///
    /// As [`precert_tbs`].
    pub fn precert(cert: &Certificate<'_>, issuer_spki: &[u8]) -> Result<Self, Error> {
        Ok(Self::Precert {
            issuer_key_hash: sha256(issuer_spki),
            tbs: precert_tbs(cert)?.ok_or(Error::InvalidSct)?,
        })
    }
}

/// SHA-256 of `data`.
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    crypto_core::digest::Sha256::digest(data)
}

/// Is `cert` a precertificate (poison extension present)?
#[must_use]
pub fn is_precertificate(cert: &Certificate<'_>) -> bool {
    cert.extension(oids::PRECERT_POISON).is_some()
}

/// `TBSCertificate` of the precertificate behind `cert` (RFC 6962 §3.2):
/// the certificate's `TBSCertificate` re-encoded without the embedded SCT
/// extension, or without the poison extension for a precertificate; the
/// extension list is dropped when it becomes empty. `None` when `cert`
/// carries neither extension.
///
/// # Errors
///
/// [`Error::InvalidSct`] when `cert` carries both extensions (OpenSSL's
/// `SCT_CTX_set1_cert` refuses it too); encoding errors.
pub fn precert_tbs(cert: &Certificate<'_>) -> Result<Option<Vec<u8>>, Error> {
    let poisoned = is_precertificate(cert);
    let with_scts = cert.extension(oids::PRECERT_SCTS).is_some();
    let target = match (poisoned, with_scts) {
        (true, true) => return Err(Error::InvalidSct),
        (true, false) => oids::PRECERT_POISON,
        (false, true) => oids::PRECERT_SCTS,
        (false, false) => return Ok(None),
    };
    without_extension(cert.tbs, target).map(Some)
}

/// Re-encodes the `TBSCertificate` `tbs` without the extension `target`.
fn without_extension(tbs: &[u8], target: Oid) -> Result<Vec<u8>, Error> {
    let mut r = Reader::new(tbs);
    let mut fields = r.sequence()?;
    r.finish()?;
    let mut items: Vec<Vec<u8>> = Vec::new();
    while !fields.is_empty() {
        let t = fields.read_tlv()?;
        if t.tag != Tag::context(3, true) {
            items.push(t.raw.to_vec());
            continue;
        }
        let mut wrap = fields.enter(&t)?;
        let mut list = wrap.sequence()?;
        wrap.finish()?;
        let mut kept: Vec<&[u8]> = Vec::new();
        while !list.is_empty() {
            let e = list.read(Tag::SEQUENCE)?;
            let mut er = list.enter(&e)?;
            if er.oid()? != target {
                kept.push(e.raw);
            }
        }
        if kept.is_empty() {
            continue;
        }
        let raws: Vec<der::Raw<'_>> = kept.into_iter().map(der::Raw).collect();
        let refs: Vec<&dyn der::Encode> = raws.iter().map(|x| x as &dyn der::Encode).collect();
        let seq = der::Constructed {
            tag: Tag::SEQUENCE,
            items: &refs,
        };
        items.push(der::to_vec(&der::Constructed {
            tag: Tag::context(3, true),
            items: &[&seq],
        })?);
    }
    let raws: Vec<der::Raw<'_>> = items.iter().map(|v| der::Raw(v)).collect();
    let refs: Vec<&dyn der::Encode> = raws.iter().map(|x| x as &dyn der::Encode).collect();
    Ok(der::to_vec(&der::Constructed {
        tag: Tag::SEQUENCE,
        items: &refs,
    })?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests;
