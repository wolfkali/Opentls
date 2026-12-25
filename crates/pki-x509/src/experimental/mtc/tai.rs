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
