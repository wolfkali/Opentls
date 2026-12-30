//! Landmark-relative certificate built by a party other than the CA
//! (`draft-ietf-plants-merkle-tree-certs-09` §6.4.4, last paragraph; C2SP
//! `mtc-tlog` v0.2.0 §"Landmarks").
//!
//! The holder of a standalone certificate derives the landmark-relative one
//! from what the log publishes: the `landmarks` document and Merkle tree
//! tiles. No network access: [`LandmarkConversion::tiles`] lists the tiles
//! to fetch, [`LandmarkConversion::certificate`] assembles the certificate
//! from them.
//!
//! The document and the tiles are **not authenticated** here. The tile that
//! holds the entry must contain the entry's own hash (which refuses another
//! log's tiles), but wrong sibling hashes only show when the certificate is
//! verified: check the result with
//! [`super::verify::MtcTrustAnchor::verify_certificate`] and the trusted
//! landmark subtree before serving it. A wrong one is refused by relying
//! parties; it never makes them trust anything.
//!
//! Validation: `log_tests.rs` (`landmark_conversion*`: same bytes as the
//! CA's own certificate, over several tile levels, damaged inputs); fuzz
//! target `x509-mtc-tlog`.

use super::issue::assemble_certificate;
use super::proof::MtcProof;
use super::tai::TrustAnchorId;
use super::tlog::{LandmarksDocument, TILE_WIDTH, TileKind, TilePath, parse_tile};
use super::tree::{
    HASH_LEN, Hash, Subtree, covering_subtrees, evaluate_inclusion_proof, hash_children, hash_leaf,
    split_point,
};
use super::verify::serial_u64;
use super::{MAX_INDEX, MTC_PROOF_ALGORITHM_DER, MtcError};
use crate::experimental::raw::RawCert;
use crate::{Error, X509};

/// Tiles of one conversion, each asked once from `get`.
struct Tiles<F> {
    /// Tree size whose tiles are read.
    tree_size: u64,
    /// Source of tile contents.
    get: F,
    /// Tiles already read.
    seen: Vec<(TilePath, Vec<Hash>)>,
}

impl<F: FnMut(&TilePath) -> Result<Vec<u8>, MtcError>> Tiles<F> {
    /// Hashes `[first, first + count)` of tile level `level`, which lie in
    /// one tile (`count` is a power of two up to 128, `first` a multiple).
    fn hashes(&mut self, level: u32, first: u64, count: u64) -> Result<Vec<Hash>, MtcError> {
        let index = first / TILE_WIDTH;
        // Hashes the tree has at this level: complete 256^level subtrees.
        let total = self.tree_size >> (8 * level);
        let path = TilePath {
            kind: TileKind::Hashes(u8::try_from(level).map_err(|_| MtcError::InvalidSubtree)?),
            index,
            partial: if index < total / TILE_WIDTH {
                None
            } else {
                Some(u8::try_from(total % TILE_WIDTH).map_err(|_| MtcError::InvalidSubtree)?)
            },
        };
        let at = match self.seen.iter().position(|(p, _)| *p == path) {
            Some(i) => i,
            None => {
                let mut bytes = (self.get)(&path)?;
                // `tlog-tiles` §"Partial Tiles": a partial tile may be gone
                // once the full one exists, which starts with the same
                // hashes.
                let full = usize::try_from(TILE_WIDTH).map_err(|_| MtcError::Malformed)? * HASH_LEN;
                if path.partial.is_some() && bytes.len() == full {
                    let width = usize::try_from(path.width()).map_err(|_| MtcError::Malformed)?;
                    bytes.truncate(width * HASH_LEN);
                }
                self.seen.push((path, parse_tile(&bytes, path.width())?));
                self.seen.len() - 1
            }
        };
        let start = usize::try_from(first % TILE_WIDTH).map_err(|_| MtcError::InvalidSubtree)?;
        let count = usize::try_from(count).map_err(|_| MtcError::InvalidSubtree)?;
        self.seen
            .get(at)
            .and_then(|(_, h)| h.get(start..start + count))
            .map(<[Hash]>::to_vec)
            .ok_or(MtcError::InvalidSubtree)
    }

    /// `MTH(D[start:end])`, `start < end <= tree_size` (depth bounded by 64,
    /// as [`super::tree::MerkleTree::hash`]).
    fn mth(&mut self, start: u64, end: u64) -> Result<Hash, MtcError> {
        let n = end - start;
        if n.is_power_of_two() && start.is_multiple_of(n) {
            // Perfect subtree of height h: 2^(h mod 8) hashes of level h / 8.
            let h = n.trailing_zeros();
            let level = h / 8;
            let mut row = self.hashes(level, start >> (8 * level), 1 << (h % 8))?;
            while row.len() > 1 {
                row = row
                    .chunks_exact(2)
                    .filter_map(|p| match p {
                        [l, r] => Some(hash_children(l, r)),
                        _ => None,
                    })
                    .collect();
            }
            return row.first().copied().ok_or(MtcError::InvalidSubtree);
        }
        let k = split_point(n);
        let left = self.mth(start, start + k)?;
        let right = self.mth(start + k, end)?;
        Ok(hash_children(&left, &right))
    }
}

/// Conversion of one standalone certificate (see the module documentation).
#[derive(Clone, Debug)]
pub struct LandmarkConversion {
    /// `TBSCertificate` element, copied unchanged.
    tbs: Vec<u8>,
    /// Encoded `MTCProof.extensions`, copied unchanged.
    extensions: Vec<u8>,
    /// Hash of the certificate's log entry.
    entry_hash: Hash,
    /// Log that holds the entry.
    log_id: TrustAnchorId,
    /// Entry index.
    index: u64,
    /// Landmark number.
    landmark: u64,
    /// Landmark subtree containing the entry.
    start: u64,
    /// Its end.
    end: u64,
}

impl LandmarkConversion {
    /// Reads the certificate inputs from `standalone` (strict DER) and
    /// selects the landmark subtree of its entry (§6.4.4 steps 1 to 3) in
    /// `landmarks`, the document of the certificate's log ([`log_id_of`]).
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidLandmark`]: no landmark covers the entry yet (wait
    /// for the next one), or the document no longer reaches back to it (the
    /// entry has expired); [`MtcError::NotMtcCertificate`],
    /// [`MtcError::InvalidSerial`], [`MtcError::InvalidTrustAnchorId`],
    /// [`MtcError::Malformed`]; parse errors.
    pub fn new(standalone: &[u8], landmarks: &LandmarksDocument) -> Result<Self, Error> {
        let raw = RawCert::parse(standalone)?;
        let (log_id, index) = entry_position(&raw)?;
        let proof = MtcProof::parse(raw.cert.signature)?;
        let data = super::entry::tbs_cert_entry_data(&raw.tbs)?;
        let entry = super::entry::tbs_cert_log_entry(&proof.extensions, &data)?;
        // Lines go from the latest landmark down: the lowest landmark above
        // `index` is the one whose predecessor is not above it.
        let (landmark, covering) = landmarks
            .landmarks
            .windows(2)
            .find_map(|w| match w {
                [cur, prev] if prev.tree_size <= index && index < cur.tree_size => {
                    Some((cur.number, covering_subtrees(prev.tree_size, cur.tree_size)))
                }
                _ => None,
            })
            .ok_or(MtcError::InvalidLandmark)?;
        let (start, end) = covering?
            .into_iter()
            .find(|&(s, e)| s <= index && index < e)
            .ok_or(MtcError::InvalidLandmark)?;
        Ok(Self {
            tbs: raw.cert.tbs.to_vec(),
            extensions: proof.extensions,
            entry_hash: hash_leaf(&entry),
            log_id,
            index,
            landmark,
            start,
            end,
        })
    }

    /// Number of the landmark the certificate will be relative to.
    #[must_use]
    pub const fn landmark(&self) -> u64 {
        self.landmark
    }

    /// ID of the log the tiles come from.
    #[must_use]
    pub const fn log_id(&self) -> &TrustAnchorId {
        &self.log_id
    }

    /// Inclusion proof of the entry in the landmark subtree (§4.3), from
    /// tiles of the tree of `tree_size` entries.
    fn proof<F>(&self, tree_size: u64, get: F) -> Result<(Hash, Vec<u8>), MtcError>
    where
        F: FnMut(&TilePath) -> Result<Vec<u8>, MtcError>,
    {
        if self.end > tree_size || tree_size > MAX_INDEX {
            return Err(MtcError::InvalidSubtree);
        }
        let mut tiles = Tiles {
            tree_size,
            get,
            seen: Vec::new(),
        };
        let leaf = tiles.mth(self.index, self.index + 1)?;
        let mut siblings: Vec<Hash> = Vec::new();
        let (mut lo, mut hi) = (self.start, self.end);
        while hi - lo > 1 {
            let k = split_point(hi - lo);
            if self.index < lo + k {
                siblings.push(tiles.mth(lo + k, hi)?);
                hi = lo + k;
            } else {
                siblings.push(tiles.mth(lo, lo + k)?);
                lo += k;
            }
        }
        Ok((leaf, siblings.iter().rev().flatten().copied().collect()))
    }

    /// Tiles to fetch from the log at `tree_size`, the size of a checkpoint
    /// the log has published (at least the landmark's tree size). A partial
    /// tile that is gone may be replaced by the full tile of the same index.
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidSubtree`] (`tree_size` below the landmark's or
    /// above 2^48 - 1).
    pub fn tiles(&self, tree_size: u64) -> Result<Vec<TilePath>, MtcError> {
        let mut out = Vec::new();
        self.proof(tree_size, |p| {
            out.push(*p);
            let width = usize::try_from(p.width()).map_err(|_| MtcError::InvalidSubtree)?;
            Ok(vec![0; width * HASH_LEN])
        })?;
        Ok(out)
    }

    /// The landmark-relative certificate (§6.4.4 step 4, no cosignature) and
    /// the landmark subtree its proof evaluates to, from the contents `get`
    /// returns for each path of [`LandmarkConversion::tiles`] (same
    /// `tree_size`).
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidProof`] if the log's tile does not hold this
    /// entry's hash; [`MtcError::Malformed`] for a tile of the wrong size;
    /// the error of `get`; as [`LandmarkConversion::tiles`].
    pub fn certificate<F>(&self, tree_size: u64, get: F) -> Result<(X509, Subtree), Error>
    where
        F: FnMut(&TilePath) -> Result<Vec<u8>, MtcError>,
    {
        let (leaf, inclusion_proof) = self.proof(tree_size, get)?;
        if !crypto_core::ct::eq(&leaf, &self.entry_hash) {
            return Err(MtcError::InvalidProof.into());
        }
        let hash = evaluate_inclusion_proof(
            self.index,
            &self.entry_hash,
            self.start,
            self.end,
            &inclusion_proof,
        )?;
        let proof = MtcProof {
            extensions: self.extensions.clone(),
            start: self.start,
            end: self.end,
            inclusion_proof,
            signatures: Vec::new(),
        };
        Ok((
            assemble_certificate(&self.tbs, &proof)?,
            Subtree {
                start: self.start,
                end: self.end,
                hash,
            },
        ))
    }
}

/// Log ID and entry index of a parsed certificate (§7.2 steps 1 and 3 to 6).
fn entry_position(raw: &RawCert<'_>) -> Result<(TrustAnchorId, u64), Error> {
    if raw.tbs.signature != MTC_PROOF_ALGORITHM_DER {
        return Err(MtcError::NotMtcCertificate.into());
    }
    let serial = serial_u64(raw.cert.serial).ok_or(MtcError::InvalidSerial)?;
    let log_number = u16::try_from(serial >> 48).map_err(|_| MtcError::InvalidSerial)?;
    if log_number == 0 {
        return Err(MtcError::InvalidSerial.into());
    }
    let log_id = TrustAnchorId::from_name(&raw.cert.issuer)?.log_id(log_number)?;
    Ok((log_id, serial & MAX_INDEX))
}

/// ID of the log and index of the entry of a Merkle Tree certificate: which
/// `landmarks` document and tiles to fetch.
///
/// # Errors
///
/// [`MtcError::NotMtcCertificate`], [`MtcError::InvalidSerial`],
/// [`MtcError::InvalidTrustAnchorId`]; parse errors.
pub fn log_id_of(cert_der: &[u8]) -> Result<(TrustAnchorId, u64), Error> {
    entry_position(&RawCert::parse(cert_der)?)
}
