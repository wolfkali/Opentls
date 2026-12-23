//! DANE TLSA records (RFC 6698, usage rules of RFC 7671 and RFC 7672),
//! without any DNS: the application supplies records it has already
//! validated (DNSSEC), as with OpenSSL (`docs/specs/decisions.md` §1.32).
//!
//! A [`TlsaRecord`] holds a certificate usage ([`Usage`]), a selector
//! ([`Selector`]), a matching type (0 exact, 1 SHA-256, 2 SHA-512, or a type
//! added to [`MatchingTypes`]) and the association data. A [`Dane`] set is
//! the TLSA RRset of one destination, ordered like OpenSSL's
//! `SSL_dane_tlsa_add` (DANE usages first, digest agility of RFC 7671 §9);
//! path validation ([`crate::verify`], [`VerifyParams::dane`]) applies it:
//!
//! - DANE-EE(3): a matching end-entity certificate or key authenticates the
//!   peer on its own: no chain building, no validity dates (RFC 7671 §5.1);
//!   the name check is the caller's, skipped when
//!   [`Dane::ee_name_checks`] is off (OpenSSL's
//!   `DANE_FLAG_NO_DANE_EE_NAMECHECKS`);
//! - DANE-TA(2): a certificate of the presented chain (or one carried by a
//!   `2 0 0` record) matching the record is the trust anchor, as is a bare
//!   key of a `2 1 0` record that signs the topmost certificate
//!   (RFC 7671 §5.2); the trust store is not consulted;
//! - PKIX-TA(0) / PKIX-EE(1): ordinary validation against the trust store,
//!   plus the constraint that the record matches a CA of the path
//!   (respectively the end entity).
//!
//! Records whose usage, selector or matching type is unknown are
//! "unusable" (RFC 6698 §4.1, RFC 7671 §4): [`TlsaError::is_unusable`]
//! lets the caller skip them. SHA-1 was never a TLSA matching type, and
//! [`MatchingTypes::set`] refuses it like any extendable-output function.
//!
//! [`VerifyParams::dane`]: crate::verify::VerifyParams::dane
//!
//! Validation: this module's tests (every usage × selector × matching
//! type, digest agility, record ordering), `verify` tests (chain
//! integration) and the C differential test `libssl_dane.c`.

use core::fmt;

use crypto_core::digest::DigestAlgorithm;
use formats_store::key::PublicKey;

use crate::X509;

/// Certificate usage (RFC 6698 §2.1.1, names of RFC 7218).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Usage {
    /// PKIX-TA(0): CA constraint, with PKIX validation.
    PkixTa,
    /// PKIX-EE(1): service certificate constraint, with PKIX validation.
    PkixEe,
    /// DANE-TA(2): trust anchor assertion.
    DaneTa,
    /// DANE-EE(3): domain-issued certificate.
    DaneEe,
}

impl Usage {
    /// Usage of the wire value `v`.
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::PkixTa),
            1 => Some(Self::PkixEe),
            2 => Some(Self::DaneTa),
            3 => Some(Self::DaneEe),
            _ => None,
        }
    }

    /// Wire value.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::PkixTa => 0,
            Self::PkixEe => 1,
            Self::DaneTa => 2,
            Self::DaneEe => 3,
        }
    }

    /// `DANETLS_USAGE_BIT`.
    const fn bit(self) -> u8 {
        1 << self.to_u8()
    }
}

/// Selector (RFC 6698 §2.1.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Selector {
    /// Cert(0): the full DER certificate.
    Certificate,
    /// SPKI(1): the DER `SubjectPublicKeyInfo`.
    SubjectPublicKeyInfo,
}

impl Selector {
    /// Selector of the wire value `v`.
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Certificate),
            1 => Some(Self::SubjectPublicKeyInfo),
            _ => None,
        }
    }

    /// Wire value.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Certificate => 0,
            Self::SubjectPublicKeyInfo => 1,
        }
    }
}

/// Matching type Full(0): the data is the selected content itself.
pub const MATCHING_FULL: u8 = 0;
/// Matching type SHA2-256(1).
pub const MATCHING_SHA256: u8 = 1;
/// Matching type SHA2-512(2).
pub const MATCHING_SHA512: u8 = 2;

/// `DANETLS_PKIX_TA_MASK | DANETLS_PKIX_EE_MASK`.
pub(crate) const PKIX_MASK: u8 = 0b0011;
/// `DANETLS_DANE_TA_MASK | DANETLS_DANE_EE_MASK`.
pub(crate) const DANE_MASK: u8 = 0b1100;
/// `DANETLS_PKIX_TA_MASK | DANETLS_DANE_TA_MASK`.
pub(crate) const TA_MASK: u8 = 0b0101;
/// `DANETLS_PKIX_EE_MASK | DANETLS_DANE_EE_MASK`.
pub(crate) const EE_MASK: u8 = 0b1010;
/// `DANETLS_DANE_TA_MASK`.
pub(crate) const DANE_TA_MASK: u8 = 0b0100;

/// Refusal of a TLSA record or of a matching type setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsaError {
    /// Unknown certificate usage: unusable record (RFC 6698 §4.1).
    UnusableUsage,
    /// Unknown selector: unusable record.
    UnusableSelector,
    /// Unknown or disabled matching type: unusable record.
    UnusableMatchingType,
    /// Digest data whose length is not the digest's.
    BadDigestLength,
    /// Full(0) certificate data that is not one DER certificate with a
    /// usable public key.
    BadCertificate,
    /// Full(0) `SubjectPublicKeyInfo` data that is not one usable DER key.
    BadPublicKey,
    /// Truncated wire RDATA (fewer than 3 bytes).
    Truncated,
    /// A digest cannot be attached to matching type Full(0).
    CannotOverrideFull,
    /// Digest refused as a matching type (SHA-1, extendable output).
    ProhibitedDigest,
}

impl TlsaError {
    /// True for records that RFC 6698 §4.1 calls "unusable": to be ignored,
    /// not treated as an error of the whole RRset.
    #[must_use]
    pub const fn is_unusable(self) -> bool {
        matches!(
            self,
            Self::UnusableUsage | Self::UnusableSelector | Self::UnusableMatchingType
        )
    }
}

impl fmt::Display for TlsaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnusableUsage => "unknown TLSA certificate usage",
            Self::UnusableSelector => "unknown TLSA selector",
            Self::UnusableMatchingType => "unknown or disabled TLSA matching type",
            Self::BadDigestLength => "TLSA digest of the wrong length",
            Self::BadCertificate => "TLSA data is not a usable certificate",
            Self::BadPublicKey => "TLSA data is not a usable public key",
            Self::Truncated => "truncated TLSA record",
            Self::CannotOverrideFull => "matching type Full(0) cannot take a digest",
            Self::ProhibitedDigest => "digest refused as a TLSA matching type",
        })
    }
}

impl core::error::Error for TlsaError {}

/// Digests of the matching types and their preference ordinals (OpenSSL's
/// `mdevp` / `mdord`, RFC 7671 §9 digest agility): higher ordinals are
/// preferred, and for a given usage and selector records of a lower
/// ordinal than the best one present are ignored (Full(0) excepted).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchingTypes {
    /// Index: matching type; `None`: Full(0) or disabled.
    entries: Vec<Option<(DigestAlgorithm, u8)>>,
}

impl Default for MatchingTypes {
    /// SHA2-256(1) with ordinal 1, SHA2-512(2) with ordinal 2.
    fn default() -> Self {
        Self {
            entries: vec![
                None,
                Some((DigestAlgorithm::Sha256, 1)),
                Some((DigestAlgorithm::Sha512, 2)),
            ],
        }
    }
}

impl MatchingTypes {
    /// Only Full(0) (OpenSSL's table when `SSL_CTX_dane_mtype_set` runs
    /// before `SSL_CTX_dane_enable`).
    #[must_use]
    pub fn empty() -> Self {
        Self {
            entries: vec![None],
        }
    }

    /// Highest known matching type (`mdmax`).
    #[must_use]
    pub fn max(&self) -> u8 {
        u8::try_from(self.entries.len().saturating_sub(1)).unwrap_or(u8::MAX)
    }

    /// Sets the digest of `mtype` (`None`: disables it) and its ordinal
    /// (`SSL_CTX_dane_mtype_set`); a disabled type gets ordinal 0.
    ///
    /// # Errors
    ///
    /// [`TlsaError::CannotOverrideFull`] for a digest on Full(0),
    /// [`TlsaError::ProhibitedDigest`] for an extendable-output function.
    pub fn set(
        &mut self,
        mtype: u8,
        digest: Option<DigestAlgorithm>,
        ordinal: u8,
    ) -> Result<(), TlsaError> {
        if mtype == MATCHING_FULL && digest.is_some() {
            return Err(TlsaError::CannotOverrideFull);
        }
        if digest.is_some_and(DigestAlgorithm::is_xof) {
            return Err(TlsaError::ProhibitedDigest);
        }
        let i = usize::from(mtype);
        if self.entries.len() <= i {
            self.entries.resize(i + 1, None);
        }
        if let Some(e) = self.entries.get_mut(i) {
            *e = digest.map(|d| (d, ordinal));
        }
        Ok(())
    }

    /// Digest of `mtype` (`None`: Full(0), unknown or disabled).
    #[must_use]
    pub fn digest(&self, mtype: u8) -> Option<DigestAlgorithm> {
        self.entries
            .get(usize::from(mtype))
            .copied()
            .flatten()
            .map(|e| e.0)
    }

    /// Preference ordinal of `mtype` (0: Full, unknown or disabled).
    #[must_use]
    pub fn ordinal(&self, mtype: u8) -> u8 {
        self.entries
            .get(usize::from(mtype))
            .copied()
            .flatten()
            .map_or(0, |e| e.1)
    }

    /// Content compared with the data of a record of type `mtype`.
    fn transform(&self, mtype: u8, input: &[u8]) -> Option<Vec<u8>> {
        match self.digest(mtype) {
            None => Some(input.to_vec()),
            Some(d) => {
                let mut out = vec![0u8; d.output_len()];
                let n = crypto_core::digest::hash(d, input, &mut out).ok()?;
                out.truncate(n);
                Some(out)
            }
        }
    }
}

/// One TLSA record (RFC 6698 §2.1).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TlsaRecord {
    /// Certificate usage.
    usage: Usage,
    /// Selector.
    selector: Selector,
    /// Matching type.
    mtype: u8,
    /// Certificate association data.
    data: Vec<u8>,
}

impl TlsaRecord {
    /// Record `usage selector mtype data`, checked with the default
    /// matching types (Full, SHA2-256, SHA2-512): digest length, and for
    /// Full(0) a decodable certificate or key.
    ///
    /// # Errors
    ///
    /// [`TlsaError`]; [`TlsaError::is_unusable`] tells unusable records
    /// apart from malformed ones.
    pub fn new(usage: u8, selector: u8, mtype: u8, data: &[u8]) -> Result<Self, TlsaError> {
        Ok(checked(&MatchingTypes::default(), usage, selector, mtype, data)?.0)
    }

    /// Record from its DNS wire RDATA (RFC 6698 §2.1: usage, selector,
    /// matching type, data), checked like [`Self::new`].
    ///
    /// # Errors
    ///
    /// [`TlsaError::Truncated`] below 3 bytes, otherwise as [`Self::new`].
    pub fn from_rdata(rdata: &[u8]) -> Result<Self, TlsaError> {
        match rdata {
            [u, s, m, data @ ..] => Self::new(*u, *s, *m, data),
            _ => Err(TlsaError::Truncated),
        }
    }

    /// DNS wire RDATA.
    #[must_use]
    pub fn to_rdata(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(3 + self.data.len());
        v.extend_from_slice(&[self.usage.to_u8(), self.selector.to_u8(), self.mtype]);
        v.extend_from_slice(&self.data);
        v
    }

    /// Certificate usage.
    #[must_use]
    pub const fn usage(&self) -> Usage {
        self.usage
    }

    /// Selector.
    #[must_use]
    pub const fn selector(&self) -> Selector {
        self.selector
    }

    /// Matching type.
    #[must_use]
    pub const fn matching_type(&self) -> u8 {
        self.mtype
    }

    /// Certificate association data.
    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.data
    }
}

/// Validated parameters of a record and what Full(0) data decodes to.
type Checked = (TlsaRecord, Option<X509>, Option<PublicKey>);

/// OpenSSL's `dane_tlsa_add` checks, in its order: usage, selector,
/// matching type (known to `table`), digest length.
fn check_header(
    table: &MatchingTypes,
    usage: u8,
    selector: u8,
    mtype: u8,
    len: usize,
) -> Result<(Usage, Selector), TlsaError> {
    let u = Usage::from_u8(usage).ok_or(TlsaError::UnusableUsage)?;
    let s = Selector::from_u8(selector).ok_or(TlsaError::UnusableSelector)?;
    if mtype != MATCHING_FULL {
        let d = table.digest(mtype).ok_or(TlsaError::UnusableMatchingType)?;
        if d.output_len() == 0 || d.output_len() != len {
            return Err(TlsaError::BadDigestLength);
        }
    }
    Ok((u, s))
}

/// Full checks of a record, keeping the trust anchor certificate (usages
/// PKIX-TA and DANE-TA, `x 0 0`) or key (DANE-TA, `2 1 0`).
fn checked(
    table: &MatchingTypes,
    usage: u8,
    selector: u8,
    mtype: u8,
    data: &[u8],
) -> Result<Checked, TlsaError> {
    let (u, s) = check_header(table, usage, selector, mtype, data.len())?;
    let (mut cert, mut key) = (None, None);
    if mtype == MATCHING_FULL {
        match s {
            Selector::Certificate => {
                let x = X509::from_der(data.to_vec()).map_err(|_| TlsaError::BadCertificate)?;
                let has_key = x.cert().ok().is_some_and(|c| c.public_key().is_ok());
                if !has_key {
                    return Err(TlsaError::BadCertificate);
                }
                if u.bit() & TA_MASK != 0 {
                    cert = Some(x);
                }
            }
            Selector::SubjectPublicKeyInfo => {
                let k = PublicKey::from_der(data).map_err(|_| TlsaError::BadPublicKey)?;
                if u == Usage::DaneTa {
                    key = Some(k);
                }
            }
        }
    }
    let record = TlsaRecord {
        usage: u,
        selector: s,
        mtype,
        data: data.to_vec(),
    };
    Ok((record, cert, key))
}

/// A record of a set and the trust anchor key of a `2 1 0` record.
#[derive(Clone)]
struct Entry {
    /// Record.
    record: TlsaRecord,
    /// Bare trust anchor key (DANE-TA, SPKI, Full).
    key: Option<PublicKey>,
}

/// TLSA RRset of one destination, in OpenSSL's matching order.
#[derive(Clone, Default)]
pub struct Dane {
    /// Digests of the matching types.
    table: MatchingTypes,
    /// Records, sorted by descending usage, selector and digest ordinal.
    entries: Vec<Entry>,
    /// Certificates of `x 0 0` trust anchor records (prepended to the
    /// untrusted certificates during chain building).
    certs: Vec<X509>,
    /// Usages present (`DANETLS_USAGE_BIT`).
    umask: u8,
    /// Name check after a DANE-EE match (OpenSSL's default; RFC 7671 §5.1
    /// recommends none).
    ee_name_checks: bool,
}

impl fmt::Debug for Dane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dane")
            .field("records", &self.entries.len())
            .field("ee_name_checks", &self.ee_name_checks)
            .finish_non_exhaustive()
    }
}

impl PartialEq for Dane {
    fn eq(&self, o: &Self) -> bool {
        self.table == o.table
            && self.ee_name_checks == o.ee_name_checks
            && self.records().eq(o.records())
    }
}

impl Eq for Dane {}

impl Dane {
    /// Empty set with the default matching types; names are checked after
    /// a DANE-EE match (OpenSSL's default).
    #[must_use]
    pub fn new() -> Self {
        Self {
            ee_name_checks: true,
            ..Self::default()
        }
    }

    /// Empty set with the matching types `table`.
    #[must_use]
    pub fn with_matching_types(table: MatchingTypes) -> Self {
        Self {
            table,
            ..Self::new()
        }
    }

    /// Replaces the matching types; the order of the records already added
    /// is kept (as OpenSSL, whose connections read the context's table).
    pub fn set_matching_types(&mut self, table: MatchingTypes) {
        self.table = table;
    }

    /// Matching types in use.
    #[must_use]
    pub const fn matching_types(&self) -> &MatchingTypes {
        &self.table
    }

    /// Name check of the end entity after a DANE-EE(3) match (`true`:
    /// OpenSSL's default; `false`: RFC 7671 §5.1, OpenSSL's
    /// `DANE_FLAG_NO_DANE_EE_NAMECHECKS`).
    pub fn set_ee_name_checks(&mut self, on: bool) {
        self.ee_name_checks = on;
    }

    /// See [`Self::set_ee_name_checks`].
    #[must_use]
    pub const fn ee_name_checks(&self) -> bool {
        self.ee_name_checks
    }

    /// Checks the parameters of a record of `len` data bytes without
    /// adding it (usage, selector, matching type, digest length, in
    /// OpenSSL's order).
    ///
    /// # Errors
    ///
    /// As [`Self::add`], except for the decoding of Full(0) data.
    pub fn check_parameters(
        &self,
        usage: u8,
        selector: u8,
        mtype: u8,
        len: usize,
    ) -> Result<(), TlsaError> {
        check_header(&self.table, usage, selector, mtype, len).map(|_| ())
    }

    /// Adds a record (`SSL_dane_tlsa_add`): checked against the current
    /// matching types and inserted in matching order.
    ///
    /// # Errors
    ///
    /// [`TlsaError`]: unusable record ([`TlsaError::is_unusable`]) or
    /// malformed data; the set is unchanged.
    pub fn add(
        &mut self,
        usage: u8,
        selector: u8,
        mtype: u8,
        data: &[u8],
    ) -> Result<(), TlsaError> {
        let (record, cert, key) = checked(&self.table, usage, selector, mtype, data)?;
        if let Some(c) = cert {
            self.certs.push(c);
        }
        let (u, s, ord) = (record.usage, record.selector, self.table.ordinal(mtype));
        let pos = self
            .entries
            .iter()
            .position(|e| {
                let r = &e.record;
                !(r.usage > u
                    || (r.usage == u
                        && (r.selector > s
                            || (r.selector == s && self.table.ordinal(r.mtype) > ord))))
            })
            .unwrap_or(self.entries.len());
        self.umask |= u.bit();
        self.entries.insert(pos, Entry { record, key });
        Ok(())
    }

    /// Adds `record` (see [`Self::add`]).
    ///
    /// # Errors
    ///
    /// As [`Self::add`] (a digest length is checked again against the
    /// current matching types).
    pub fn add_record(&mut self, record: &TlsaRecord) -> Result<(), TlsaError> {
        self.add(
            record.usage.to_u8(),
            record.selector.to_u8(),
            record.mtype,
            &record.data,
        )
    }

    /// No record: DANE does not apply (OpenSSL's `DANETLS_ENABLED`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Number of records.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Records in matching order.
    pub fn records(&self) -> impl Iterator<Item = &TlsaRecord> {
        self.entries.iter().map(|e| &e.record)
    }

    /// Record `i` in matching order.
    #[must_use]
    pub fn record(&self, i: usize) -> Option<&TlsaRecord> {
        self.entries.get(i).map(|e| &e.record)
    }

    /// Certificates of `x 0 0` trust anchor records.
    pub(crate) fn certs(&self) -> &[X509] {
        &self.certs
    }

    /// Bare trust anchor keys (`2 1 0`), with their record index.
    pub(crate) fn bare_keys(&self) -> impl Iterator<Item = (usize, &PublicKey)> {
        self.entries.iter().enumerate().filter_map(|(i, e)| {
            let r = &e.record;
            if r.usage == Usage::DaneTa
                && r.selector == Selector::SubjectPublicKeyInfo
                && r.mtype == MATCHING_FULL
            {
                e.key.as_ref().map(|k| (i, k))
            } else {
                None
            }
        })
    }

    /// OpenSSL's `dane_match_cert` loop over the records whose usage is in
    /// `mask`, for a certificate `cert_der` with key `spki`: index of the
    /// first matching record and whether its usage is a DANE one.
    pub(crate) fn find(&self, cert_der: &[u8], spki: &[u8], mask: u8) -> Option<(usize, bool)> {
        if self.umask & mask == 0 {
            return None;
        }
        let (mut usage, mut selector) = (None, None);
        let mut mtype: Option<u8> = None;
        let mut ordinal = 0u8;
        let mut input: &[u8] = &[];
        let mut cmp: Option<Vec<u8>> = None;
        for (i, e) in self.entries.iter().enumerate() {
            let r = &e.record;
            if r.usage.bit() & mask == 0 {
                continue;
            }
            if usage != Some(r.usage) {
                usage = Some(r.usage);
                mtype = None;
                ordinal = self.table.ordinal(r.mtype);
            }
            if selector != Some(r.selector) {
                selector = Some(r.selector);
                input = match r.selector {
                    Selector::Certificate => cert_der,
                    Selector::SubjectPublicKeyInfo => spki,
                };
                mtype = None;
                ordinal = self.table.ordinal(r.mtype);
            } else if r.mtype != MATCHING_FULL && self.table.ordinal(r.mtype) < ordinal {
                // Digest agility (RFC 7671 §9).
                continue;
            }
            if mtype != Some(r.mtype) {
                mtype = Some(r.mtype);
                cmp = self.table.transform(r.mtype, input);
            }
            if cmp.as_deref() == Some(r.data.as_slice()) {
                return Some((i, r.usage.bit() & DANE_MASK != 0));
            }
        }
        None
    }

    /// Does `leaf` match a DANE-EE(3) record (the test OpenSSL's
    /// `dane_verify` runs first)?
    #[must_use]
    pub fn matches_end_entity(&self, leaf: &X509) -> bool {
        let Ok(c) = leaf.cert() else {
            return false;
        };
        matches!(self.find(leaf.der(), c.spki, EE_MASK), Some((_, true)))
    }

    /// Index of the first DANE-EE(3) SPKI(1) record matching the raw
    /// public key `spki` (RFC 7250 with DANE, OpenSSL's `dane_match_rpk`:
    /// neither digest agility nor other usages).
    #[must_use]
    pub fn match_raw_public_key(&self, spki: &[u8]) -> Option<usize> {
        let canonical = PublicKey::from_der(spki)
            .and_then(|k| k.to_der())
            .unwrap_or_else(|_| spki.to_vec());
        let mut mtype = MATCHING_FULL;
        let mut cmp = Some(canonical.clone());
        for (i, e) in self.entries.iter().enumerate() {
            let r = &e.record;
            if r.usage != Usage::DaneEe || r.selector != Selector::SubjectPublicKeyInfo {
                continue;
            }
            if r.mtype != mtype {
                mtype = r.mtype;
                cmp = self.table.transform(mtype, &canonical);
            }
            if cmp.as_deref() == Some(r.data.as_slice()) {
                return Some(i);
            }
        }
        None
    }

    /// Does any record have a usage in `mask`?
    pub(crate) const fn has(&self, mask: u8) -> bool {
        self.umask & mask != 0
    }
}

/// DANE outcome of a verification (OpenSSL's `mdpth`, `mtlsa`, `mcert`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaneMatch {
    /// Depth of the matched certificate (or of the topmost certificate
    /// signed by a bare trust anchor key).
    pub depth: usize,
    /// Index of the matched record in the set's matching order.
    pub index: usize,
    /// Matched record.
    pub record: TlsaRecord,
    /// Matched certificate; `None` for a bare trust anchor key (`2 1 0`)
    /// and for a raw public key.
    pub certificate: Option<X509>,
}

impl DaneMatch {
    /// The match authenticates the peer by DANE alone (DANE-TA or
    /// DANE-EE), not by PKIX.
    #[must_use]
    pub const fn is_dane(&self) -> bool {
        matches!(self.record.usage, Usage::DaneTa | Usage::DaneEe)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;
    use crate::testpki;

    fn sha(alg: DigestAlgorithm, d: &[u8]) -> Vec<u8> {
        let mut out = vec![0; alg.output_len()];
        crypto_core::digest::hash(alg, d, &mut out).unwrap();
        out
    }

    /// Association data of `x` for a selector and matching type.
    fn data(x: &X509, selector: u8, mtype: u8) -> Vec<u8> {
        let c = x.cert().unwrap();
        let input = if selector == 0 { x.der() } else { c.spki };
        match mtype {
            0 => input.to_vec(),
            1 => sha(DigestAlgorithm::Sha256, input),
            _ => sha(DigestAlgorithm::Sha512, input),
        }
    }

    #[test]
    fn every_usage_selector_and_matching_type() {
        let (root, int, leaf) = testpki::chain();
        let other = testpki::cert("other", &testpki::key(), None, testpki::CA, 9);
        for usage in 0..4u8 {
            for selector in 0..2u8 {
                for mtype in 0..3u8 {
                    let target = match usage {
                        1 | 3 => &leaf,
                        0 => &root,
                        _ => &int,
                    };
                    let mut d = Dane::new();
                    d.add(usage, selector, mtype, &data(target, selector, mtype))
                        .unwrap();
                    let mask = if usage % 2 == 1 { EE_MASK } else { TA_MASK };
                    let c = target.cert().unwrap();
                    let hit = d.find(target.der(), c.spki, mask);
                    assert_eq!(hit, Some((0, usage >= 2)), "{usage} {selector} {mtype}");
                    let o = other.cert().unwrap();
                    assert_eq!(d.find(other.der(), o.spki, mask), None);
                    // Wrong usage family: never consulted.
                    let wrong = if mask == EE_MASK { TA_MASK } else { EE_MASK };
                    assert_eq!(d.find(target.der(), c.spki, wrong), None);
                    assert_eq!(d.matches_end_entity(target), usage == 3);
                    let rec =
                        TlsaRecord::new(usage, selector, mtype, &data(target, selector, mtype))
                            .unwrap();
                    assert_eq!(TlsaRecord::from_rdata(&rec.to_rdata()).unwrap(), rec);
                }
            }
        }
    }

    #[test]
    fn unusable_and_malformed_records() {
        let (_, _, leaf) = testpki::chain();
        let d32 = [0u8; 32];
        assert_eq!(
            TlsaRecord::new(4, 0, 1, &d32),
            Err(TlsaError::UnusableUsage)
        );
        assert_eq!(
            TlsaRecord::new(255, 0, 1, &d32),
            Err(TlsaError::UnusableUsage)
        );
        assert_eq!(
            TlsaRecord::new(3, 2, 1, &d32),
            Err(TlsaError::UnusableSelector)
        );
        // SHA-1 never was a TLSA matching type; 3 and PrivMatch(255) are
        // unknown.
        for m in [3u8, 4, 255] {
            let e = TlsaRecord::new(3, 1, m, &[0u8; 20]).unwrap_err();
            assert_eq!(e, TlsaError::UnusableMatchingType);
            assert!(e.is_unusable());
        }
        assert_eq!(
            TlsaRecord::new(3, 1, 1, &[0u8; 31]),
            Err(TlsaError::BadDigestLength)
        );
        assert_eq!(
            TlsaRecord::new(3, 1, 2, &d32),
            Err(TlsaError::BadDigestLength)
        );
        assert_eq!(
            TlsaRecord::new(3, 0, 0, b"junk"),
            Err(TlsaError::BadCertificate)
        );
        assert_eq!(
            TlsaRecord::new(3, 1, 0, b"junk"),
            Err(TlsaError::BadPublicKey)
        );
        let mut trailing = leaf.der().to_vec();
        trailing.push(0);
        assert_eq!(
            TlsaRecord::new(3, 0, 0, &trailing),
            Err(TlsaError::BadCertificate)
        );
        assert!(!TlsaError::BadCertificate.is_unusable());
        assert_eq!(TlsaRecord::from_rdata(&[3, 1]), Err(TlsaError::Truncated));
    }

    #[test]
    fn matching_type_table() {
        let mut t = MatchingTypes::default();
        assert_eq!(t.max(), 2);
        assert_eq!(
            t.set(0, Some(DigestAlgorithm::Sha256), 1),
            Err(TlsaError::CannotOverrideFull)
        );
        assert_eq!(
            t.set(3, Some(DigestAlgorithm::Shake128), 1),
            Err(TlsaError::ProhibitedDigest)
        );
        t.set(5, Some(DigestAlgorithm::Sha384), 7).unwrap();
        assert_eq!(t.max(), 5);
        assert_eq!(t.digest(4), None);
        assert_eq!(t.ordinal(5), 7);
        t.set(1, None, 9).unwrap();
        assert_eq!(t.ordinal(1), 0);
        let (_, _, leaf) = testpki::chain();
        let mut d = Dane::with_matching_types(t);
        assert_eq!(
            d.add(3, 1, 1, &data(&leaf, 1, 1)),
            Err(TlsaError::UnusableMatchingType)
        );
        let c = leaf.cert().unwrap();
        d.add(3, 1, 5, &sha(DigestAlgorithm::Sha384, c.spki))
            .unwrap();
        assert!(d.matches_end_entity(&leaf));
        assert_eq!(MatchingTypes::empty().max(), 0);
    }

    #[test]
    fn ordering_and_digest_agility() {
        let (_, _, leaf) = testpki::chain();
        let c = leaf.cert().unwrap();
        let mut d = Dane::new();
        // Added in a scrambled order.
        d.add(1, 1, 1, &data(&leaf, 1, 1)).unwrap();
        d.add(3, 0, 1, &[1u8; 32]).unwrap();
        d.add(3, 1, 1, &data(&leaf, 1, 1)).unwrap();
        d.add(3, 1, 2, &[2u8; 64]).unwrap();
        d.add(3, 1, 0, &data(&leaf, 1, 0)).unwrap();
        let order: Vec<_> = d
            .records()
            .map(|r| (r.usage().to_u8(), r.selector().to_u8(), r.matching_type()))
            .collect();
        assert_eq!(
            order,
            [(3, 1, 2), (3, 1, 1), (3, 1, 0), (3, 0, 1), (1, 1, 1)]
        );
        // The SHA2-512 record (highest ordinal) does not match: the
        // SHA2-256 one is ignored (agility), Full(0) still applies.
        assert_eq!(d.find(leaf.der(), c.spki, EE_MASK), Some((2, true)));
        let mut d2 = Dane::new();
        d2.add(3, 1, 2, &[2u8; 64]).unwrap();
        d2.add(3, 1, 1, &data(&leaf, 1, 1)).unwrap();
        assert_eq!(d2.find(leaf.der(), c.spki, EE_MASK), None);
        // PKIX-EE only when no DANE record matches.
        let mut d3 = Dane::new();
        d3.add(1, 1, 1, &data(&leaf, 1, 1)).unwrap();
        d3.add(3, 1, 1, &[0u8; 32]).unwrap();
        assert_eq!(d3.find(leaf.der(), c.spki, EE_MASK), Some((1, false)));
        assert!(!d3.matches_end_entity(&leaf));
    }

    #[test]
    fn raw_public_keys_and_anchors() {
        let (root, int, leaf) = testpki::chain();
        let c = leaf.cert().unwrap();
        let mut d = Dane::new();
        d.add(3, 0, 1, &data(&leaf, 0, 1)).unwrap();
        assert_eq!(d.match_raw_public_key(c.spki), None);
        d.add(3, 1, 2, &data(&leaf, 1, 2)).unwrap();
        assert_eq!(d.match_raw_public_key(c.spki), Some(0));
        d.add(2, 1, 0, &data(&int, 1, 0)).unwrap();
        d.add(2, 0, 0, &data(&root, 0, 0)).unwrap();
        d.add(0, 0, 0, &data(&root, 0, 0)).unwrap();
        d.add(3, 0, 0, &data(&leaf, 0, 0)).unwrap();
        assert_eq!(d.certs().len(), 2);
        assert_eq!(d.bare_keys().count(), 1);
        assert!(d.has(DANE_TA_MASK) && d.has(PKIX_MASK));
        assert_eq!(d.len(), 6);
    }
}
