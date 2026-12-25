//! `MTCProof` (`draft-ietf-plants-merkle-tree-certs-09` §6.2) and the signed
//! `CosignedSubtree` (§5.3.1).
//!
//! ```text
//! opaque TrustAnchorID<1..2^8-1>;
//! struct { TrustAnchorID cosigner_id; opaque signature<0..2^16-1>; } Cosignature;
//! struct { MTCLogEntryExtension extensions<0..2^16-1>;
//!          uint48 start; uint48 end;
//!          opaque inclusion_proof<0..2^16-1>;
//!          Cosignature signatures<0..2^24-1>; } MTCProof;
//!
//! struct { uint8 label[12] = "subtree/v1\n\0";
//!          opaque cosigner_name<1..2^8-1>; uint64 timestamp;
//!          opaque log_origin<1..2^8-1>; uint64 start; uint64 end;
//!          HashValue subtree_hash; } CosignedSubtree;
//! ```
//!
//! Parsing is strict: cosignatures strictly ordered by `cosigner_id`
//! (shorter first, then lexicographic, so no duplicates), every
//! `cosigner_id` a valid trust anchor ID (at most 32 bytes), inclusion proof
//! a whole number of hashes, no trailing data. Bound: at most
//! [`MAX_COSIGNATURES`] cosignatures.

use formats_store::key::{PrivateKey, PublicKey};
use formats_store::signature::SignatureAlgorithm;

use super::tai::TrustAnchorId;
use super::tree::{HASH_LEN, MAX_PROOF_HASHES, Subtree};
use super::{MtcError, TlsReader, put_uint, put_vector};

/// Largest number of cosignatures accepted in an `MTCProof` (anti-DoS:
/// each one may cost a signature verification).
pub const MAX_COSIGNATURES: usize = 64;

/// Domain separation label of a `CosignedSubtree`.
pub const SUBTREE_LABEL: &[u8; 12] = b"subtree/v1\n\0";

/// One `Cosignature`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cosignature {
    /// `cosigner_id` (binary trust anchor ID).
    pub cosigner_id: TrustAnchorId,
    /// `signature`.
    pub signature: Vec<u8>,
}

/// Parsed `MTCProof`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MtcProof {
    /// `extensions`, kept encoded with its 2-byte length prefix (copied into
    /// the log entry).
    pub extensions: Vec<u8>,
    /// Subtree start.
    pub start: u64,
    /// Subtree end.
    pub end: u64,
    /// Concatenated inclusion proof hashes.
    pub inclusion_proof: Vec<u8>,
    /// Cosignatures, in canonical order.
    pub signatures: Vec<Cosignature>,
}

/// Canonical order of cosigner IDs: shorter first, then lexicographic.
fn id_order(a: &[u8], b: &[u8]) -> core::cmp::Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

impl MtcProof {
    /// Parses an `MTCProof` occupying all of `bytes`.
    ///
    /// # Errors
    ///
    /// [`MtcError::Malformed`]; [`MtcError::InvalidProof`] (proof length);
    /// [`MtcError::InvalidTrustAnchorId`].
    pub fn parse(bytes: &[u8]) -> Result<Self, MtcError> {
        let mut r = TlsReader::new(bytes);
        let ext_list = r.vector(2)?;
        let ext_len = ext_list.len() + 2;
        let extensions = bytes.get(..ext_len).ok_or(MtcError::Malformed)?;
        super::entry::parse_extensions(extensions)?;
        let start = r.uint(6)?;
        let end = r.uint(6)?;
        let inclusion_proof = r.vector(2)?;
        if !inclusion_proof.len().is_multiple_of(HASH_LEN)
            || inclusion_proof.len() / HASH_LEN > MAX_PROOF_HASHES
        {
            return Err(MtcError::InvalidProof);
        }
        let sig_list = r.vector(3)?;
        r.finish()?;
        let mut s = TlsReader::new(sig_list);
        let mut signatures: Vec<Cosignature> = Vec::new();
        while !s.is_empty() {
            if signatures.len() >= MAX_COSIGNATURES {
                return Err(MtcError::Malformed);
            }
            let id = s.vector(1)?;
            let signature = s.vector(2)?;
            if signatures
                .last()
                .is_some_and(|p| id_order(p.cosigner_id.as_bytes(), id).is_ge())
            {
                return Err(MtcError::Malformed);
            }
            signatures.push(Cosignature {
                cosigner_id: TrustAnchorId::from_bytes(id)?,
                signature: signature.to_vec(),
            });
        }
        Ok(Self {
            extensions: extensions.to_vec(),
            start,
            end,
            inclusion_proof: inclusion_proof.to_vec(),
            signatures,
        })
    }

    /// Encodes the proof; the cosignatures are sorted into canonical order
    /// first, duplicates refused.
    ///
    /// # Errors
    ///
    /// [`MtcError::Malformed`] (duplicate cosigner, sizes, start/end above
    /// 2^48 - 1, invalid extension list).
    pub fn encode(&self) -> Result<Vec<u8>, MtcError> {
        super::entry::parse_extensions(&self.extensions)?;
        if self.signatures.len() > MAX_COSIGNATURES {
            return Err(MtcError::Malformed);
        }
        let mut sigs: Vec<&Cosignature> = self.signatures.iter().collect();
        sigs.sort_by(|a, b| id_order(a.cosigner_id.as_bytes(), b.cosigner_id.as_bytes()));
        if sigs
            .windows(2)
            .any(|w| matches!(w, [a, b] if a.cosigner_id == b.cosigner_id))
        {
            return Err(MtcError::Malformed);
        }
        let mut sig_body = Vec::new();
        for c in sigs {
            put_vector(&mut sig_body, c.cosigner_id.as_bytes(), 1)?;
            put_vector(&mut sig_body, &c.signature, 2)?;
        }
        let mut out = self.extensions.clone();
        put_uint(&mut out, self.start, 6)?;
        put_uint(&mut out, self.end, 6)?;
        put_vector(&mut out, &self.inclusion_proof, 2)?;
        put_vector(&mut out, &sig_body, 3)?;
        Ok(out)
    }
}

/// `CosignedSubtree` to be signed by `cosigner` for `subtree` in the log
/// `log_id` (§5.3.1).
///
/// A non-zero `timestamp` signs a checkpoint and then requires `start == 0`
/// (and `end` the largest tree the cosigner observed, which only the
/// cosigner knows).
///
/// # Errors
///
/// [`MtcError::InvalidSubtree`] (invalid subtree, timestamp with
/// `start != 0`); [`MtcError::Malformed`] (origin over 255 bytes, which a
/// valid trust anchor ID cannot reach).
pub fn cosigned_subtree(
    cosigner: &TrustAnchorId,
    timestamp: u64,
    log_id: &TrustAnchorId,
    subtree: &Subtree,
) -> Result<Vec<u8>, MtcError> {
    if !super::tree::is_valid_subtree(subtree.start, subtree.end)
        || (timestamp != 0 && subtree.start != 0)
    {
        return Err(MtcError::InvalidSubtree);
    }
    let mut out = Vec::with_capacity(160);
    out.extend_from_slice(SUBTREE_LABEL);
    put_vector(&mut out, cosigner.origin().as_bytes(), 1)?;
    put_uint(&mut out, timestamp, 8)?;
    put_vector(&mut out, log_id.origin().as_bytes(), 1)?;
    put_uint(&mut out, subtree.start, 8)?;
    put_uint(&mut out, subtree.end, 8)?;
    out.extend_from_slice(&subtree.hash);
    Ok(out)
}

/// A cosigner as the relying party knows it (§7.1): ID, public key and the
/// fully specified signature algorithm.
#[derive(Clone, Debug)]
pub struct CosignerKey {
    /// Cosigner ID.
    pub id: TrustAnchorId,
    /// Public key.
    pub key: PublicKey,
    /// Signature algorithm (must match the key).
    pub algorithm: SignatureAlgorithm,
}

impl CosignerKey {
    /// Verifies `signature` over the `CosignedSubtree` for these values.
    ///
    /// # Errors
    ///
    /// As [`cosigned_subtree`]; signature error.
    pub fn verify(
        &self,
        timestamp: u64,
        log_id: &TrustAnchorId,
        subtree: &Subtree,
        signature: &[u8],
    ) -> Result<(), crate::Error> {
        if !self.algorithm.matches_key(&self.key) {
            return Err(MtcError::InvalidCaCertificate.into());
        }
        let msg = cosigned_subtree(&self.id, timestamp, log_id, subtree)?;
        Ok(self.key.verify(&self.algorithm, &msg, signature)?)
    }
}

/// Signs the `CosignedSubtree` for these values with `key` (CA or cosigner
/// side) and returns the [`Cosignature`].
///
/// # Errors
///
/// As [`cosigned_subtree`]; key cannot sign with `algorithm`.
pub fn cosign(
    cosigner: &TrustAnchorId,
    key: &PrivateKey,
    algorithm: &SignatureAlgorithm,
    timestamp: u64,
    log_id: &TrustAnchorId,
    subtree: &Subtree,
) -> Result<Cosignature, crate::Error> {
    let msg = cosigned_subtree(cosigner, timestamp, log_id, subtree)?;
    Ok(Cosignature {
        cosigner_id: cosigner.clone(),
        signature: key.sign(algorithm, &msg)?,
    })
}
