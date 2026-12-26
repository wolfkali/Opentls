//! Trust anchor IDs (`draft-ietf-tls-trust-anchor-ids-08` §4, §4.1), as
//! used by Merkle Tree Certificates for CA IDs, log IDs and cosigner IDs
//! (`draft-ietf-plants-merkle-tree-certs-09` §5.1 to §5.3).
//!
//! A trust anchor ID is a relative OID under `1.3.6.1.4.1`. Three forms:
//! binary (the DER contents octets of the RELATIVE-OID, at most 32 bytes),
//! ASCII (dotted decimal) and a distinguished name with a single
//! `id-rdna-trustAnchorID` attribute whose value is the RELATIVE-OID.
//!
//! Components are bounded to `u64` (the draft allows implementations to
//! bound them, MTC draft-09 §5.3.1); anything larger is refused.

use core::fmt;

use formats_store::der::{Reader, Tag};

use super::{ID_RDNA_TRUST_ANCHOR_ID, MtcError};
use crate::name::Name;

/// Largest binary trust anchor ID (draft §4).
pub const MAX_TRUST_ANCHOR_ID_LEN: usize = 32;

/// ASN.1 tag of a RELATIVE-OID.
const RELATIVE_OID: Tag = Tag(0x0D);

/// A trust anchor ID, kept in its binary representation.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct TrustAnchorId(Vec<u8>);

impl fmt::Debug for TrustAnchorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TrustAnchorId({self})")
    }
}

impl fmt::Display for TrustAnchorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, a) in self.arcs().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            write!(f, "{a}")?;
        }
        Ok(())
    }
}

/// Decodes the arcs of a valid binary form (validated at construction).
#[derive(Clone, Debug)]
pub struct Arcs<'a> {
    /// Bytes still to decode.
    rest: &'a [u8],
}

impl Iterator for Arcs<'_> {
    type Item = u64;

    fn next(&mut self) -> Option<u64> {
        let mut v = 0u64;
        while let Some((&b, rest)) = self.rest.split_first() {
            self.rest = rest;
            v = (v << 7) | u64::from(b & 0x7F);
            if b & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }
}

/// Checks a binary RELATIVE-OID: non-empty, at most 32 bytes, minimal
/// base-128 arcs (no leading `0x80`), last byte terminating an arc, every
/// arc within `u64`.
fn validate(bytes: &[u8]) -> Result<(), MtcError> {
    if bytes.is_empty() || bytes.len() > MAX_TRUST_ANCHOR_ID_LEN {
        return Err(MtcError::InvalidTrustAnchorId);
    }
    let mut start = true;
    let mut value = 0u64;
    for &b in bytes {
        if start && b == 0x80 {
            return Err(MtcError::InvalidTrustAnchorId);
        }
        if value >> 57 != 0 {
            return Err(MtcError::InvalidTrustAnchorId);
        }
        value = (value << 7) | u64::from(b & 0x7F);
        start = b & 0x80 == 0;
        if start {
            value = 0;
        }
    }
    if start {
        Ok(())
    } else {
        Err(MtcError::InvalidTrustAnchorId)
    }
}

/// Appends `arc` in base 128 (minimal).
fn push_arc(out: &mut Vec<u8>, arc: u64) {
    let mut groups = [0u8; 10];
    let mut n = 0usize;
    let mut v = arc;
    loop {
        if let Some(g) = groups.get_mut(n) {
            *g = (v & 0x7F) as u8;
        }
        n += 1;
        v >>= 7;
        if v == 0 {
            break;
        }
    }
    for i in (0..n).rev() {
        let g = groups.get(i).copied().unwrap_or(0);
        out.push(if i == 0 { g } else { g | 0x80 });
    }
}

impl TrustAnchorId {
    /// From the binary representation.
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidTrustAnchorId`]: empty, over 32 bytes, non-minimal
    /// or truncated arc, arc above `u64`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MtcError> {
        validate(bytes)?;
        Ok(Self(bytes.to_vec()))
    }

    /// From arcs (at least one).
    ///
    /// # Errors
    ///
    /// As [`TrustAnchorId::from_bytes`].
    pub fn from_arcs(arcs: &[u64]) -> Result<Self, MtcError> {
        let mut out = Vec::new();
        for &a in arcs {
            push_arc(&mut out, a);
        }
        Self::from_bytes(&out)
    }

    /// From the ASCII representation (`"32473.1"`).
    ///
    /// # Errors
    ///
    /// As [`TrustAnchorId::from_bytes`]; malformed decimal.
    pub fn from_dotted(s: &str) -> Result<Self, MtcError> {
        let arcs = s
            .split('.')
            .map(|p| {
                if p.is_empty()
                    || !p.bytes().all(|c| c.is_ascii_digit())
                    || (p.len() > 1 && p.starts_with('0'))
                {
                    return Err(MtcError::InvalidTrustAnchorId);
                }
                p.parse::<u64>().map_err(|_| MtcError::InvalidTrustAnchorId)
            })
            .collect::<Result<Vec<u64>, MtcError>>()?;
        Self::from_arcs(&arcs)
    }

    /// Binary representation.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Arcs.
    #[must_use]
    pub fn arcs(&self) -> Arcs<'_> {
        Arcs { rest: &self.0 }
    }

    /// This ID followed by `children` arcs.
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidTrustAnchorId`] if the result exceeds 32 bytes.
    pub fn child(&self, children: &[u64]) -> Result<Self, MtcError> {
        let mut out = self.0.clone();
        for &a in children {
            push_arc(&mut out, a);
        }
        Self::from_bytes(&out)
    }

    /// Log ID of issuance log `log_number` of this CA: `{caID logs(0) N}`
    /// (MTC draft-09 §5.1, §5.2).
    ///
    /// # Errors
    ///
    /// [`MtcError::Malformed`] for log number zero; as
    /// [`TrustAnchorId::child`].
    pub fn log_id(&self, log_number: u16) -> Result<Self, MtcError> {
        if log_number == 0 {
            return Err(MtcError::Malformed);
        }
        self.child(&[0, u64::from(log_number)])
    }

    /// ID of landmark `landmark` of log `log_number`: `{caID landmarks(1) N
    /// L}` (MTC draft-09 §5.1).
    ///
    /// # Errors
    ///
    /// As [`TrustAnchorId::log_id`].
    pub fn landmark_id(&self, log_number: u16, landmark: u64) -> Result<Self, MtcError> {
        if log_number == 0 {
            return Err(MtcError::Malformed);
        }
        self.child(&[1, u64::from(log_number), landmark])
    }

    /// ID of landmark group `landmark` of log `log_number`: `{caID
    /// landmarkGroups(2) N L}` (MTC draft-09 §8.2.1). It contains the CA ID
    /// (every standalone certificate) and the landmark IDs `{caID 1 N M}`
    /// for `M` in `0..=L`; a relying party whose latest trusted landmark in
    /// log `N` is `L` advertises it in TLS.
    ///
    /// # Errors
    ///
    /// As [`TrustAnchorId::log_id`].
    pub fn landmark_group_id(&self, log_number: u16, landmark: u64) -> Result<Self, MtcError> {
        if log_number == 0 {
            return Err(MtcError::Malformed);
        }
        self.child(&[2, u64::from(log_number), landmark])
    }

    /// Trust anchor group pattern of a standalone certificate of this CA,
    /// `caID.2.{0-}.{0-}` (MTC draft-09 §8.2.1): every landmark group of
    /// the CA contains the CA ID.
    ///
    /// # Errors
    ///
    /// As [`TrustAnchorIdPattern::from_ranges`].
    pub fn standalone_group_pattern(&self) -> Result<TrustAnchorIdPattern, MtcError> {
        let mut ranges: Vec<(u64, Option<u64>)> = self.arcs().map(|a| (a, Some(a))).collect();
        ranges.extend([(2, Some(2)), (0, None), (0, None)]);
        TrustAnchorIdPattern::from_ranges(&ranges)
    }

    /// Trust anchor group pattern of a landmark-relative certificate of log
    /// `log_number` built on landmark `landmark`, `caID.2.N.{L-}` (MTC
    /// draft-09 §8.2.1): landmark groups `L` and later contain it.
    ///
    /// # Errors
    ///
    /// [`MtcError::Malformed`] for log number zero; as
    /// [`TrustAnchorIdPattern::from_ranges`].
    pub fn landmark_group_pattern(
        &self,
        log_number: u16,
        landmark: u64,
    ) -> Result<TrustAnchorIdPattern, MtcError> {
        if log_number == 0 {
            return Err(MtcError::Malformed);
        }
        let n = u64::from(log_number);
        let mut ranges: Vec<(u64, Option<u64>)> = self.arcs().map(|a| (a, Some(a))).collect();
        ranges.extend([(2, Some(2)), (n, Some(n)), (landmark, None)]);
        TrustAnchorIdPattern::from_ranges(&ranges)
    }

    /// `cosigner_name` / `log_origin` of a `CosignedSubtree` (MTC draft-09
    /// §5.3.1): `oid/1.3.6.1.4.1.` followed by the ASCII representation.
    #[must_use]
    pub fn origin(&self) -> String {
        format!("oid/1.3.6.1.4.1.{self}")
    }

    /// Distinguished name for this ID (draft §4.1): one RDN, one attribute
    /// `id-rdna-trustAnchorID` holding the RELATIVE-OID.
    ///
    /// # Errors
    ///
    /// Encoding error (none for a valid ID).
    pub fn to_name_der(&self) -> Result<Vec<u8>, crate::Error> {
        let oid = crate::encode_tlv(Tag::OID, ID_RDNA_TRUST_ANCHOR_ID.as_bytes())?;
        let value = crate::encode_tlv(RELATIVE_OID, &self.0)?;
        let atv = crate::encode_tlv(Tag::SEQUENCE, &[oid, value].concat())?;
        let rdn = crate::encode_tlv(Tag::SET, &atv)?;
        crate::encode_tlv(Tag::SEQUENCE, &rdn)
    }

    /// Reads a trust anchor ID distinguished name: exactly one RDN with
    /// exactly one `id-rdna-trustAnchorID` attribute.
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidTrustAnchorId`] for any other name.
    pub fn from_name(name: &Name<'_>) -> Result<Self, MtcError> {
        let [rdn] = name.rdns.as_slice() else {
            return Err(MtcError::InvalidTrustAnchorId);
        };
        let [atv] = rdn.attrs.as_slice() else {
            return Err(MtcError::InvalidTrustAnchorId);
        };
        if atv.oid != ID_RDNA_TRUST_ANCHOR_ID || atv.value.tag != RELATIVE_OID {
            return Err(MtcError::InvalidTrustAnchorId);
        }
        Self::from_bytes(atv.value.value)
    }

    /// Reads a trust anchor ID distinguished name from its DER.
    ///
    /// # Errors
    ///
    /// As [`TrustAnchorId::from_name`]; invalid DER.
    pub fn from_name_der(der: &[u8]) -> Result<Self, MtcError> {
        let mut r = Reader::new(der);
        let name = Name::read(&mut r).map_err(|_| MtcError::InvalidTrustAnchorId)?;
        r.finish().map_err(|_| MtcError::InvalidTrustAnchorId)?;
        Self::from_name(&name)
    }
}

/// Largest trust anchor ID pattern kept (bytes): a 32-byte ID has at most
/// 32 components, two bounds of at most 10 bytes each for `u64` values.
pub const MAX_PATTERN_LEN: usize = 1024;

/// A trust anchor ID pattern (`draft-ietf-tls-trust-anchor-ids-08`
/// §5.3.1): a sequence of `(min, max)` component bounds, `max` possibly
/// infinite, kept in its byte representation (each bound in minimal
/// base 128, infinity as the single byte `0x80`). It names the trust
/// anchor groups that contain a certification path's issuer.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct TrustAnchorIdPattern(Vec<u8>);

impl fmt::Debug for TrustAnchorIdPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TrustAnchorIdPattern(")?;
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

/// Removes one encoded base-128 integer from `input` (§5.3.1): fails on
/// empty input, a non-minimal leading `0x80`, or a truncated value.
fn take_base128<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    if input.first() == Some(&0x80) {
        return None;
    }
    let end = input.iter().position(|b| b & 0x80 == 0)?;
    let (head, rest) = input.split_at_checked(end.checked_add(1)?)?;
    *input = rest;
    Some(head)
}

/// Orders two encoded base-128 integers (§5.3.1): by length, then
/// lexicographically (minimal encodings preserve the numeric order).
fn cmp_base128(a: &[u8], b: &[u8]) -> core::cmp::Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// Does `pattern` contain the trust anchor ID `id`, both in their byte
/// representations? The procedure of `draft-ietf-tls-trust-anchor-ids-08`
/// §5.3.1, defined for arbitrary byte strings: an invalid ID or pattern
/// never matches. Components are compared in their encoded form, so they
/// may exceed `u64`.
#[must_use]
pub fn pattern_contains(pattern: &[u8], id: &[u8]) -> bool {
    let mut id = id;
    let mut pattern = pattern;
    while !id.is_empty() {
        let Some(v) = take_base128(&mut id) else {
            return false;
        };
        let Some(min) = take_base128(&mut pattern) else {
            return false;
        };
        if cmp_base128(v, min).is_lt() {
            return false;
        }
        if let Some(rest) = pattern.strip_prefix(&[0x80]) {
            pattern = rest;
            continue;
        }
        let Some(max) = take_base128(&mut pattern) else {
            return false;
        };
        if cmp_base128(max, v).is_lt() {
            return false;
        }
    }
    pattern.is_empty()
}

impl TrustAnchorIdPattern {
    /// From the byte representation: whole `(min, max)` pairs, minimal
    /// encodings, `min` never infinite, at most [`MAX_PATTERN_LEN`] bytes.
    /// Components larger than `u64` are accepted (the matching compares
    /// encodings).
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidTrustAnchorId`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MtcError> {
        if bytes.is_empty() || bytes.len() > MAX_PATTERN_LEN {
            return Err(MtcError::InvalidTrustAnchorId);
        }
        let mut rest = bytes;
        while !rest.is_empty() {
            take_base128(&mut rest).ok_or(MtcError::InvalidTrustAnchorId)?;
            if let Some(r) = rest.strip_prefix(&[0x80]) {
                rest = r;
            } else {
                take_base128(&mut rest).ok_or(MtcError::InvalidTrustAnchorId)?;
            }
        }
        Ok(Self(bytes.to_vec()))
    }

    /// From `(min, max)` component bounds, `None` meaning infinity.
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidTrustAnchorId`]: no component, `max < min`, too
    /// long.
    pub fn from_ranges(ranges: &[(u64, Option<u64>)]) -> Result<Self, MtcError> {
        if ranges.is_empty() {
            return Err(MtcError::InvalidTrustAnchorId);
        }
        let mut out = Vec::new();
        for &(min, max) in ranges {
            push_arc(&mut out, min);
            match max {
                Some(m) if m < min => return Err(MtcError::InvalidTrustAnchorId),
                Some(m) => push_arc(&mut out, m),
                None => out.push(0x80),
            }
        }
        Self::from_bytes(&out)
    }

    /// Byte representation.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Does the pattern contain the ID whose byte representation is `id`?
    #[must_use]
    pub fn contains(&self, id: &[u8]) -> bool {
        pattern_contains(&self.0, id)
    }
}

/// A family of timestamped landmark groups (`draft-ietf-plants-merkle-tree-certs-09`
/// §8.2.2): trust anchor groups spanning several Merkle Tree CAs, versioned
/// like `draft-ietf-tls-trust-anchor-ids-08` §6.1, whose landmark state is
/// a tick of a predictable clock.
///
/// Given versions `V` and ticks `T`, group `base.V` contains the
/// standalone certificates of the CAs in version `V`, and group
/// `base.V.T` contains those plus the landmark-relative certificates of
/// the same CAs whose landmark was active at `start_time + T *
/// tick_duration` (seconds since the Epoch). A landmark is active from
/// `active_from` (included) to its expiry `active_until` (excluded), as in
/// [`super::landmark::LandmarkSequence::active`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimestampedLandmarkGroups {
    /// Base arc of the family.
    base: TrustAnchorId,
    /// Time of tick zero.
    start_time: u64,
    /// Seconds between ticks (non-zero).
    tick_duration: u64,
}

impl TimestampedLandmarkGroups {
    /// Family `base`, tick zero at `start_time`, one tick every
    /// `tick_duration` seconds.
    ///
    /// # Errors
    ///
    /// [`MtcError::Malformed`] for a zero tick duration.
    pub fn new(base: TrustAnchorId, start_time: u64, tick_duration: u64) -> Result<Self, MtcError> {
        if tick_duration == 0 {
            return Err(MtcError::Malformed);
        }
        Ok(Self {
            base,
            start_time,
            tick_duration,
        })
    }

    /// Base arc.
    #[must_use]
    pub const fn base(&self) -> &TrustAnchorId {
        &self.base
    }

    /// Time of tick zero (seconds since the Epoch).
    #[must_use]
    pub const fn start_time(&self) -> u64 {
        self.start_time
    }

    /// Seconds between ticks.
    #[must_use]
    pub const fn tick_duration(&self) -> u64 {
        self.tick_duration
    }

    /// Last tick at or before `time` (`None` before tick zero).
    #[must_use]
    pub fn tick_at(&self, time: u64) -> Option<u64> {
        time.checked_sub(self.start_time)
            .and_then(|d| d.checked_div(self.tick_duration))
    }

    /// Group of version `version` without landmark state, `base.V`:
    /// standalone certificates only.
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidTrustAnchorId`] if the ID exceeds 32 bytes.
    pub fn version_group_id(&self, version: u64) -> Result<TrustAnchorId, MtcError> {
        self.base.child(&[version])
    }

    /// Group `base.V.T` of version `version` at tick `tick`.
    ///
    /// # Errors
    ///
    /// As [`Self::version_group_id`].
    pub fn group_id(&self, version: u64, tick: u64) -> Result<TrustAnchorId, MtcError> {
        self.base.child(&[version, tick])
    }

    /// ID a relying party requests (§8.2.2): `base.V.T` where `T` is the
    /// tick of `landmarks_as_of`, the time up to which its landmark
    /// information is complete; `base.V` when it has none (`None`), when it
    /// is too stale for the application, or before tick zero.
    ///
    /// # Errors
    ///
    /// As [`Self::version_group_id`].
    pub fn relying_party_id(
        &self,
        version: u64,
        landmarks_as_of: Option<u64>,
    ) -> Result<TrustAnchorId, MtcError> {
        match landmarks_as_of.and_then(|t| self.tick_at(t)) {
            Some(tick) => self.group_id(version, tick),
            None => self.version_group_id(version),
        }
    }

    /// Version bounds `{V_min-V_max}` followed by `tail`.
    fn pattern(
        &self,
        v_min: u64,
        v_max: Option<u64>,
        tail: Option<(u64, Option<u64>)>,
    ) -> Result<TrustAnchorIdPattern, MtcError> {
        let mut ranges: Vec<(u64, Option<u64>)> = self.base.arcs().map(|a| (a, Some(a))).collect();
        ranges.push((v_min, v_max));
        ranges.extend(tail);
        TrustAnchorIdPattern::from_ranges(&ranges)
    }

    /// Group patterns of a standalone certificate of a CA added in version
    /// `v_min` and removed after `v_max` (`None`: still present):
    /// `base.{V_min-V_max}` and `base.{V_min-V_max}.{0-}`.
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidTrustAnchorId`] for `v_max < v_min`.
    pub fn standalone_patterns(
        &self,
        v_min: u64,
        v_max: Option<u64>,
    ) -> Result<[TrustAnchorIdPattern; 2], MtcError> {
        Ok([
            self.pattern(v_min, v_max, None)?,
            self.pattern(v_min, v_max, Some((0, None)))?,
        ])
    }

    /// Group pattern of a landmark-relative certificate of such a CA whose
    /// landmark is active from `active_from` to `active_until` (excluded):
    /// `base.{V_min-V_max}.{T_min-T_max}`, where `T_min` and `T_max` are the
    /// first and last ticks inside that interval.
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidLandmark`] when no tick falls inside the
    /// interval; [`MtcError::InvalidTrustAnchorId`] for `v_max < v_min`.
    pub fn landmark_pattern(
        &self,
        v_min: u64,
        v_max: Option<u64>,
        active_from: u64,
        active_until: u64,
    ) -> Result<TrustAnchorIdPattern, MtcError> {
        let tick = self.tick_duration;
        let t_min = match active_from.checked_sub(self.start_time) {
            None | Some(0) => 0,
            Some(d) => d.div_ceil(tick),
        };
        let t_max = active_until
            .checked_sub(1)
            .and_then(|last| self.tick_at(last))
            .ok_or(MtcError::InvalidLandmark)?;
        if t_min > t_max || active_until <= active_from {
            return Err(MtcError::InvalidLandmark);
        }
        self.pattern(v_min, v_max, Some((t_min, Some(t_max))))
    }
}
