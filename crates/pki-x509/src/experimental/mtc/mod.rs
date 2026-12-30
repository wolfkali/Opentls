//! Merkle Tree Certificates, **experimental** (decisions.md §1.35), pinned to
//! `draft-ietf-plants-merkle-tree-certs-09` (D. Benjamin, D. O'Brien,
//! B. E. Westerbaan, L. Valenta, F. Valsorda, 2 December 2026), with trust
//! anchor IDs from `draft-ietf-tls-trust-anchor-ids-08`.
//!
//! A Merkle Tree CA certifies a `TBSCertificateLogEntry` by appending it to
//! an append-only issuance log; the certificate carries, instead of a
//! signature, an `MTCProof`: an inclusion proof to a subtree of the log plus
//! cosignatures on that subtree (standalone certificate), or no signature
//! when the subtree is a landmark subtree the relying party already trusts
//! (landmark-relative certificate).
//!
//! ## Layout
//!
//! - [`tree`]: subtrees (§4.1), inclusion proofs (§4.3), consistency proofs
//!   (§4.4), covering subtrees (§4.5); [`tree::MerkleTree`] builds them on
//!   the CA side.
//! - [`tai`]: trust anchor IDs (CA ID, log ID, cosigner ID), their binary,
//!   ASCII and distinguished name forms; trust anchor ID patterns, single-log
//!   landmark groups (§8.2.1) and timestamped landmark groups (§8.2.2,
//!   [`tai::TimestampedLandmarkGroups`]).
//! - [`entry`]: `MTCLogEntry` and `TBSCertificateLogEntry` (§5.2.1), derived
//!   from a `TBSCertificate` exactly as the relying party does (§7.2).
//! - [`proof`]: `MTCProof` (§6.2) and the signed `CosignedSubtree` (§5.3.1).
//! - [`landmark`]: landmark sequences and landmark subtrees (§6.4).
//! - [`verify`]: relying party configuration (§7.1, from a CA certificate
//!   per §5.5 or explicitly), certificate signature verification (§7.2),
//!   trusted subtrees checked against cosigned checkpoints (§7.4), revoked
//!   ranges (§7.5).
//! - [`issue`]: CA side: issuance log, checkpoints with CA cosignatures,
//!   standalone and landmark-relative certificates.
//! - [`convert`]: landmark-relative certificate derived from a standalone
//!   one by any party, from the log's landmarks document and tiles (§6.4.4).
//! - [`note`]: signed notes and checkpoints (C2SP `signed-note`,
//!   `tlog-checkpoint`), MTC cosignatures as note signatures.
//! - [`tlog`]: serving the log as a tiled transparency log (C2SP
//!   `tlog-tiles`, `mtc-tlog`: checkpoint, tiles, entry bundles, landmarks
//!   document), as a pure request → response function.
//! - [`witness`]: cosigner request protocol (C2SP `tlog-witness`
//!   `add-checkpoint` / `sign-subtree`): messages, witness state machine,
//!   CA-side request building and response absorption.
//! - [`state`]: versioned persistence of the CA and witness states
//!   (private keys excluded).
//!
//! ## Scope and limits
//!
//! - Only SHA-256 trees (`id-pe-mtcCertificationAuthority-SHA256`, the one
//!   extension type the draft defines).
//! - No network access (decisions.md §1.36): serving, cosigner requests
//!   and persistence are encoders, decoders and state machines; the
//!   application does HTTP and storage. TLS integration (trust anchor IDs)
//!   is in `tls-proto`'s experimental `trust_anchors` module.
//! - The draft's code points (`id-alg-mtcProof` = `1.3.6.1.5.5.7.6.67`,
//!   `id-pe-mtcCertificationAuthority-SHA256` = `1.3.6.1.5.5.7.1.38`,
//!   `id-rdna-trustAnchorID` = `1.3.6.1.5.5.7.25.3`) are those printed in the
//!   cited revisions and registered by IANA (SMI Numbers registry, checked
//!   2026-12-30, with the drafts as reference); the drafts themselves may
//!   still change until RFC publication.
//!
//! ## Anti-DoS bounds
//!
//! Proofs are at most [`tree::MAX_PROOF_HASHES`] hashes, an `MTCProof` at
//! most [`proof::MAX_COSIGNATURES`] cosignatures, a log entry at most
//! 65,535 bytes (§5.2.1), trust anchor IDs at most 32 bytes; every length
//! is checked before use, every integer operation on untrusted values is
//! checked.
//!
//! Validation: `tests.rs` (round trips CA → relying party, tampering);
//! `tests/mtc_draft09.rs` (the draft's Appendix C accumulated and large
//! vectors).

pub mod convert;
pub mod entry;
pub mod issue;
pub mod landmark;
pub mod note;
pub mod proof;
pub mod state;
pub mod tai;
pub mod tlog;
pub mod tree;
pub mod verify;
pub mod witness;

#[cfg(test)]
mod log_tests;
#[cfg(test)]
mod tests;

use core::fmt;

use formats_store::oid::Oid;

/// `id-alg-mtcProof` (draft-09 §6.2): signature algorithm of a Merkle Tree
/// certificate, parameters absent.
pub const ID_ALG_MTC_PROOF: Oid = Oid::from_dotted("1.3.6.1.5.5.7.6.67");

/// `id-pe-mtcCertificationAuthority-SHA256` (draft-09 §5.5): critical
/// extension of a Merkle Tree CA certificate.
pub const ID_PE_MTC_CA_SHA256: Oid = Oid::from_dotted("1.3.6.1.5.5.7.1.38");

/// `id-rdna-trustAnchorID` (`draft-ietf-tls-trust-anchor-ids-08` §4.1):
/// attribute type of a trust anchor ID distinguished name.
pub const ID_RDNA_TRUST_ANCHOR_ID: Oid = Oid::from_dotted("1.3.6.1.5.5.7.25.3");

/// DER of the `AlgorithmIdentifier` `{ id-alg-mtcProof }` (parameters
/// omitted), the only accepted value (draft-09 §7.2 step 1).
pub const MTC_PROOF_ALGORITHM_DER: [u8; 12] = [
    0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43,
];

/// Smallest serial number of the protocol, 2^48 (log number 1, index 0).
pub const MTC_MIN_SERIAL: u64 = 1 << 48;

/// Largest entry index in an issuance log (2^48 - 1, draft-09 §5.2).
pub const MAX_INDEX: u64 = (1 << 48) - 1;

/// Reason a Merkle Tree certificate, proof or log structure is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MtcError {
    /// Malformed TLS-presentation structure (`MTCProof`, `MTCLogEntry`,
    /// extension list), trailing data, or bound exceeded.
    Malformed,
    /// `[start, end)` is not a valid subtree (§4.1), or the index is outside
    /// it, or the subtree is not inside the tree.
    InvalidSubtree,
    /// Inclusion or consistency proof that does not evaluate or verify.
    InvalidProof,
    /// Malformed or oversized trust anchor ID, or issuer name that is not a
    /// trust anchor ID distinguished name.
    InvalidTrustAnchorId,
    /// Certificate signature algorithm is not `id-alg-mtcProof` with absent
    /// parameters (§7.2 step 1).
    NotMtcCertificate,
    /// Serial number negative, above 2^64 - 1, or with log number zero
    /// (§7.2 steps 3 and 5).
    InvalidSerial,
    /// Serial number in a revoked range (§7.5).
    Revoked,
    /// Issuer is not the configured CA.
    WrongIssuer,
    /// The subtree matches a trusted subtree but its hash differs, or no
    /// trusted subtree matches and the cosignatures do not satisfy the
    /// relying party policy (§7.2 steps 11 and 12).
    Untrusted,
    /// Invalid CA certificate (§5.5) or relying party configuration.
    InvalidCaCertificate,
    /// Invalid landmark sequence (§6.4.1) or landmark not allocated yet.
    InvalidLandmark,
    /// CA-side operation impossible: log full, entry already covered,
    /// no checkpoint covering the entry, unrecognised entry content (§5.4).
    Issuance,
    /// Persisted state whose digest, recomputed hashes or CA signatures do
    /// not match, or loaded with another key.
    Integrity,
}

impl fmt::Display for MtcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed structure",
            Self::InvalidSubtree => "invalid subtree",
            Self::InvalidProof => "invalid proof",
            Self::InvalidTrustAnchorId => "invalid trust anchor ID",
            Self::NotMtcCertificate => "not a Merkle Tree certificate",
            Self::InvalidSerial => "invalid serial number",
            Self::Revoked => "serial number in a revoked range",
            Self::WrongIssuer => "issuer is not the configured CA",
            Self::Untrusted => "subtree not trusted",
            Self::InvalidCaCertificate => "invalid Merkle Tree CA",
            Self::InvalidLandmark => "invalid landmark",
            Self::Issuance => "issuance impossible",
            Self::Integrity => "state integrity check failed",
        })
    }
}

impl From<MtcError> for crate::Error {
    fn from(e: MtcError) -> Self {
        Self::Mtc(e)
    }
}

/// Big-endian TLS-presentation reader over a borrowed buffer (no copy,
/// every read bounded by the remaining length).
#[derive(Clone, Copy, Debug)]
pub(crate) struct TlsReader<'a> {
    /// Data still to be read.
    data: &'a [u8],
}

impl<'a> TlsReader<'a> {
    /// Reader over `data`.
    pub(crate) const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// `n` bytes.
    pub(crate) fn bytes(&mut self, n: usize) -> Result<&'a [u8], MtcError> {
        let (head, rest) = self.data.split_at_checked(n).ok_or(MtcError::Malformed)?;
        self.data = rest;
        Ok(head)
    }

    /// Unsigned big-endian integer of `n` ≤ 8 bytes.
    pub(crate) fn uint(&mut self, n: usize) -> Result<u64, MtcError> {
        if n > 8 {
            return Err(MtcError::Malformed);
        }
        Ok(self
            .bytes(n)?
            .iter()
            .fold(0u64, |acc, &b| (acc << 8) | u64::from(b)))
    }

    /// `opaque x<..2^(8·n)-1>`: length prefix of `n` bytes, then content.
    pub(crate) fn vector(&mut self, n: usize) -> Result<&'a [u8], MtcError> {
        let len = usize::try_from(self.uint(n)?).map_err(|_| MtcError::Malformed)?;
        self.bytes(len)
    }

    /// True if everything was read.
    pub(crate) const fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Requires the end of the data.
    pub(crate) const fn finish(&self) -> Result<(), MtcError> {
        if self.data.is_empty() {
            Ok(())
        } else {
            Err(MtcError::Malformed)
        }
    }
}

/// Appends `value` as an `n`-byte big-endian integer, refusing values that
/// do not fit.
pub(crate) fn put_uint(out: &mut Vec<u8>, value: u64, n: usize) -> Result<(), MtcError> {
    if n < 8 && value >> (8 * n) != 0 {
        return Err(MtcError::Malformed);
    }
    let be = value.to_be_bytes();
    out.extend_from_slice(be.get(8 - n.min(8)..).ok_or(MtcError::Malformed)?);
    Ok(())
}

/// Appends `opaque x<..2^(8·n)-1>` (length prefix of `n` bytes).
pub(crate) fn put_vector(out: &mut Vec<u8>, content: &[u8], n: usize) -> Result<(), MtcError> {
    let len = u64::try_from(content.len()).map_err(|_| MtcError::Malformed)?;
    put_uint(out, len, n)?;
    out.extend_from_slice(content);
    Ok(())
}
