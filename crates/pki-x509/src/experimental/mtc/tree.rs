//! Merkle trees and subtrees (`draft-ietf-plants-merkle-tree-certs-09` §4,
//! extending RFC 9162 §2.1), SHA-256 only.
//!
//! - [`is_valid_subtree`] (§4.1), [`evaluate_inclusion_proof`] /
//!   [`verify_inclusion_proof`] (§4.3.2, §4.3.3),
//!   [`verify_consistency_proof`] (§4.4.3), [`covering_subtrees`] (§4.5.1):
//!   relying party side, on untrusted `u64` sizes (the draft's C.2 vectors
//!   go up to 2^64 - 1).
//! - [`MerkleTree`]: CA side, append-only tree with every complete node
//!   kept, so that the hash of any valid subtree and its proofs cost
//!   `O(log n)` hashes.
//!
//! Proofs are byte strings of concatenated 32-byte hashes, the form they
//! take in an `MTCProof` (§6.2). Hash comparisons use
//! [`crypto_core::ct::eq`] (the values are public; constant time costs
//! nothing here).

use crypto_core::digest::Sha256;

use super::MtcError;

/// Size of a hash (`HASH_SIZE`, SHA-256).
pub const HASH_LEN: usize = 32;

/// A tree node hash.
pub type Hash = [u8; HASH_LEN];

/// Largest number of hashes accepted in a proof: a tree of `2^64 - 1`
/// entries needs at most 64 (inclusion) and the consistency proof of a
/// subtree at most about twice the height; anything longer is refused
/// before hashing.
pub const MAX_PROOF_HASHES: usize = 128;

/// A subtree `[start, end)` and its hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Subtree {
    /// First entry.
    pub start: u64,
    /// One past the last entry.
    pub end: u64,
    /// `MTH(D[start:end])`.
    pub hash: Hash,
}

/// `MTH({d}) = HASH(0x00 || d)` (RFC 9162 §2.1.1).
#[must_use]
pub fn hash_leaf(entry: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update(&[0x00]);
    h.update(entry);
    h.finalize()
}

/// `HASH(0x01 || left || right)`.
#[must_use]
pub fn hash_children(left: &[u8], right: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update(&[0x01]);
    h.update(left);
    h.update(right);
    h.finalize()
}

/// `MTH({}) = HASH()`, hash of the empty tree.
#[must_use]
pub fn hash_empty() -> Hash {
    Sha256::digest(b"")
}

/// `[start, end)` is a valid subtree (§4.1): `start <= end` and `start` is a
/// multiple of `BIT_CEIL(end - start)`, without overflow for sizes above
/// 2^63.
#[must_use]
pub const fn is_valid_subtree(start: u64, end: u64) -> bool {
    if start > end {
        return false;
    }
    let size = end - start;
    if size > 1 << 63 {
        return start == 0;
    }
    start & (size.next_power_of_two() - 1) == 0
}

/// Largest power of two strictly smaller than `n` (`n >= 2`).
pub(super) const fn split_point(n: u64) -> u64 {
    // n >= 2, so n - 1 >= 1 and the shift is at most 63.
    1 << (63 - (n - 1).leading_zeros())
}

/// Splits a concatenated proof into hashes, refusing a length that is not a
/// multiple of [`HASH_LEN`] or above [`MAX_PROOF_HASHES`].
fn proof_hashes(proof: &[u8]) -> Result<core::slice::ChunksExact<'_, u8>, MtcError> {
    if !proof.len().is_multiple_of(HASH_LEN) || proof.len() / HASH_LEN > MAX_PROOF_HASHES {
        return Err(MtcError::InvalidProof);
    }
    Ok(proof.chunks_exact(HASH_LEN))
}

/// Evaluates the subtree inclusion proof of entry `index` (hash
/// `entry_hash`) in `[start, end)` and returns the expected subtree hash
/// (§4.3.2).
///
/// # Errors
///
/// [`MtcError::InvalidSubtree`] (invalid subtree or index outside it),
/// [`MtcError::InvalidProof`] (wrong length or shape).
pub fn evaluate_inclusion_proof(
    index: u64,
    entry_hash: &Hash,
    start: u64,
    end: u64,
    proof: &[u8],
) -> Result<Hash, MtcError> {
    if !is_valid_subtree(start, end) || index < start || index >= end {
        return Err(MtcError::InvalidSubtree);
    }
    let mut f = index - start;
    let mut s = end - start - 1;
    let mut r = *entry_hash;
    for p in proof_hashes(proof)? {
        if s == 0 {
            return Err(MtcError::InvalidProof);
        }
        if f & 1 == 1 || f == s {
            r = hash_children(p, &r);
            // f == s != 0 here when f is even, so the loop ends.
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            r = hash_children(&r, p);
        }
        f >>= 1;
        s >>= 1;
    }
    if s != 0 {
        return Err(MtcError::InvalidProof);
    }
    Ok(r)
}

/// Verifies that entry `index` (hash `entry_hash`) is in the subtree
/// `[start, end)` of hash `subtree_hash` (§4.3.3).
///
/// # Errors
///
/// As [`evaluate_inclusion_proof`]; [`MtcError::InvalidProof`] if the hashes
/// differ.
pub fn verify_inclusion_proof(
    index: u64,
    entry_hash: &Hash,
    start: u64,
    end: u64,
    proof: &[u8],
    subtree_hash: &Hash,
) -> Result<(), MtcError> {
    let expected = evaluate_inclusion_proof(index, entry_hash, start, end, proof)?;
    if crypto_core::ct::eq(&expected, subtree_hash) {
        Ok(())
    } else {
        Err(MtcError::InvalidProof)
    }
}

/// Verifies the subtree consistency proof between the subtree `[start, end)`
/// of hash `node_hash` and the tree of `n` entries of hash `root_hash`
/// (§4.4.3).
///
/// # Errors
///
/// [`MtcError::InvalidSubtree`] (invalid subtree or `end > n`),
/// [`MtcError::InvalidProof`].
pub fn verify_consistency_proof(
    n: u64,
    start: u64,
    end: u64,
    proof: &[u8],
    node_hash: &Hash,
    root_hash: &Hash,
) -> Result<(), MtcError> {
    if !is_valid_subtree(start, end) || end > n {
        return Err(MtcError::InvalidSubtree);
    }
    let mut hashes = proof_hashes(proof)?;
    if start == end {
        return if proof.is_empty() && crypto_core::ct::eq(node_hash, &hash_empty()) {
            Ok(())
        } else {
            Err(MtcError::InvalidProof)
        };
    }
    let (mut f, mut s, mut t) = (start, end - 1, n - 1);
    if s == t {
        while f != s {
            f >>= 1;
            s >>= 1;
            t >>= 1;
        }
    } else {
        while f != s && s & 1 == 1 {
            f >>= 1;
            s >>= 1;
            t >>= 1;
        }
    }
    let (mut fr, mut sr) = if f == s {
        (*node_hash, *node_hash)
    } else {
        let first: Hash = hashes
            .next()
            .and_then(|c| c.try_into().ok())
            .ok_or(MtcError::InvalidProof)?;
        (first, first)
    };
    for c in hashes {
        if t == 0 {
            return Err(MtcError::InvalidProof);
        }
        if s & 1 == 1 || s == t {
            if f < s {
                fr = hash_children(c, &fr);
            }
            sr = hash_children(c, &sr);
            // s == t != 0 when s is even, so the loop ends.
            while s & 1 == 0 && s != 0 {
                f >>= 1;
                s >>= 1;
                t >>= 1;
            }
        } else {
            sr = hash_children(&sr, c);
        }
        f >>= 1;
        s >>= 1;
        t >>= 1;
    }
    if t == 0 && crypto_core::ct::eq(&fr, node_hash) && crypto_core::ct::eq(&sr, root_hash) {
        Ok(())
    } else {
        Err(MtcError::InvalidProof)
    }
}

/// The two subtrees that efficiently cover `[start, end)` (§4.5.1): `left`
/// may start before `start`, `right` ends exactly at `end`.
///
/// # Errors
///
/// [`MtcError::InvalidSubtree`] if `start > end`.
pub const fn covering_subtrees(start: u64, end: u64) -> Result<[(u64, u64); 2], MtcError> {
    if start > end {
        return Err(MtcError::InvalidSubtree);
    }
    if end - start <= 1 {
        return Ok([(start, end), (end, end)]);
    }
    let last = end - 1;
    // start != last here, so the XOR has a most significant bit.
    let split = 63 - (start ^ last).leading_zeros();
    let mask = (1u64 << split) - 1;
    let mid = last & !mask;
    let left_split = 64 - (!start & mask).leading_zeros();
    // left_split <= split <= 63.
    let left_start = start & !((1u64 << left_split) - 1);
    Ok([(left_start, mid), (mid, end)])
}

/// Append-only Merkle tree (CA side): leaf hashes and every complete
/// internal node, level by level (`levels[h][i]` is the hash of the perfect
/// subtree `[i·2^h, (i+1)·2^h)`).
#[derive(Clone, Debug, Default)]
pub struct MerkleTree {
    /// Complete nodes per height; `levels[0]` are the leaf hashes.
    levels: Vec<Vec<Hash>>,
}

impl MerkleTree {
    /// Empty tree.
    #[must_use]
    pub const fn new() -> Self {
        Self { levels: Vec::new() }
    }

    /// Number of entries.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.levels
            .first()
            .map_or(0, |l| u64::try_from(l.len()).unwrap_or(u64::MAX))
    }

    /// True if the tree has no entry.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Appends an entry (hashed with [`hash_leaf`]) and returns its index.
    ///
    /// # Errors
    ///
    /// [`MtcError::Issuance`] once the log holds 2^48 - 1 entries (§5.2).
    pub fn push(&mut self, entry: &[u8]) -> Result<u64, MtcError> {
        self.push_hash(hash_leaf(entry))
    }

    /// Appends an already computed leaf hash and returns its index.
    ///
    /// # Errors
    ///
    /// As [`MerkleTree::push`].
    pub fn push_hash(&mut self, leaf: Hash) -> Result<u64, MtcError> {
        let index = self.len();
        if index >= super::MAX_INDEX {
            return Err(MtcError::Issuance);
        }
        let mut node = leaf;
        let mut pos = index;
        let mut height = 0usize;
        loop {
            if self.levels.len() <= height {
                self.levels.push(Vec::new());
            }
            let level = self.levels.get_mut(height).ok_or(MtcError::Issuance)?;
            level.push(node);
            if pos & 1 == 0 {
                break;
            }
            // pos is odd: its left sibling exists at pos - 1.
            let left = usize::try_from(pos - 1)
                .ok()
                .and_then(|i| level.get(i))
                .ok_or(MtcError::Issuance)?;
            node = hash_children(left, &node);
            pos >>= 1;
            height += 1;
        }
        Ok(index)
    }

    /// Hash of the perfect subtree of height `h` at position `i`.
    fn node(&self, h: u32, i: u64) -> Result<Hash, MtcError> {
        let level = usize::try_from(h)
            .ok()
            .and_then(|h| self.levels.get(h))
            .ok_or(MtcError::InvalidSubtree)?;
        usize::try_from(i)
            .ok()
            .and_then(|i| level.get(i))
            .copied()
            .ok_or(MtcError::InvalidSubtree)
    }

    /// `MTH(D[start:end])` for any `start <= end <= len` (subtrees, tree
    /// prefixes and every node of their decomposition cost `O(log n)`).
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidSubtree`] if the range is not inside the tree.
    pub fn hash(&self, start: u64, end: u64) -> Result<Hash, MtcError> {
        if start > end || end > self.len() {
            return Err(MtcError::InvalidSubtree);
        }
        self.mth(start, end)
    }

    /// Recursive `MTH` (depth bounded by 64: each step halves the size or
    /// hits a perfect node).
    fn mth(&self, start: u64, end: u64) -> Result<Hash, MtcError> {
        let n = end - start;
        if n == 0 {
            return Ok(hash_empty());
        }
        if n.is_power_of_two() && start.is_multiple_of(n) {
            return self.node(n.trailing_zeros(), start >> n.trailing_zeros());
        }
        let k = split_point(n);
        let left = self.mth(start, start + k)?;
        let right = self.mth(start + k, end)?;
        Ok(hash_children(&left, &right))
    }

    /// `[start, end)` with its hash.
    ///
    /// # Errors
    ///
    /// As [`MerkleTree::hash`].
    pub fn subtree(&self, start: u64, end: u64) -> Result<Subtree, MtcError> {
        Ok(Subtree {
            start,
            end,
            hash: self.hash(start, end)?,
        })
    }

    /// Subtree inclusion proof of entry `index` in `[start, end)` (§4.3:
    /// `PATH(index - start, D[start:end])` of RFC 9162 §2.1.3.1).
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidSubtree`] (invalid subtree, index outside it,
    /// subtree beyond the tree).
    pub fn inclusion_proof(&self, index: u64, start: u64, end: u64) -> Result<Vec<u8>, MtcError> {
        if !is_valid_subtree(start, end) || end > self.len() || index < start || index >= end {
            return Err(MtcError::InvalidSubtree);
        }
        // Iterative PATH: descend from [start, end) towards the leaf, then
        // emit the siblings from the bottom up.
        let mut siblings: Vec<Hash> = Vec::new();
        let (mut lo, mut hi) = (start, end);
        while hi - lo > 1 {
            let k = split_point(hi - lo);
            if index < lo + k {
                siblings.push(self.mth(lo + k, hi)?);
                hi = lo + k;
            } else {
                siblings.push(self.mth(lo, lo + k)?);
                lo += k;
            }
        }
        Ok(siblings.iter().rev().flatten().copied().collect())
    }

    /// Subtree consistency proof of `[start, end)` against the tree of the
    /// first `n` entries (§4.4.1, `SUBTREE_PROOF(start, end, D_n)`).
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidSubtree`] (invalid subtree, `end > n` or
    /// `n > len`).
    pub fn consistency_proof(&self, start: u64, end: u64, n: u64) -> Result<Vec<u8>, MtcError> {
        if !is_valid_subtree(start, end) || end > n || n > self.len() {
            return Err(MtcError::InvalidSubtree);
        }
        if start == end {
            return Ok(Vec::new());
        }
        // Iterative SUBTREE_SUBPROOF over the tree D[base:base + size]: the
        // hashes are appended after the recursive part, so they are
        // collected top-down and emitted reversed.
        let mut tail: Vec<Hash> = Vec::new();
        let (mut base, mut size) = (0u64, n);
        let (mut s, mut e) = (start, end);
        let mut omit_first = true;
        loop {
            if s == 0 && e == size {
                if !omit_first {
                    tail.push(self.mth(base, base + size)?);
                }
                break;
            }
            // size > 1 here: a 1-entry tree only has the subtrees [0, 0)
            // (handled above) and [0, 1) (the root case).
            let k = split_point(size);
            if e <= k {
                tail.push(self.mth(base + k, base + size)?);
                size = k;
            } else if k <= s {
                tail.push(self.mth(base, base + k)?);
                base += k;
                size -= k;
                s -= k;
                e -= k;
            } else {
                // s < k < e implies s == 0.
                tail.push(self.mth(base, base + k)?);
                base += k;
                size -= k;
                e -= k;
                omit_first = false;
            }
        }
        Ok(tail.iter().rev().flatten().copied().collect())
    }
}
