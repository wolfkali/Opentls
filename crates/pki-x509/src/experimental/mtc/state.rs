//! Persistence of a Merkle Tree CA ([`MtcCa`]) and of a [`Witness`]:
//! versioned, strict binary formats private to OpenTLS (the draft
//! prescribes none). Private keys are never stored: the application keeps
//! them in its own key store and supplies them on load, where they are
//! checked against the stored public key.
//!
//! Both formats use the TLS presentation language (big-endian integers,
//! length-prefixed vectors) and end with the SHA-256 of everything before
//! it, checked first (accidental corruption). On load everything is then
//! recomputed and checked: the Merkle tree is rebuilt from the entries,
//! every signed subtree hash and checkpoint root is recomputed, the CA's
//! own cosignatures and checkpoint signature are verified with the supplied
//! key (so a state edited without the CA key is refused), landmarks follow
//! §6.4.1. External cosignatures are kept as received (they were verified
//! when attached; relying parties verify them again).
//!
//! ```text
//! CA state, version 1:
//!   "OTLS-MTC-CA\n" | uint8 version = 1
//!   TrustAnchorID ca_id<1..2^8-1> | uint16 log_number
//!   opaque algorithm<1..2^16-1>        (AlgorithmIdentifier DER)
//!   opaque public_key<1..2^16-1>       (SubjectPublicKeyInfo DER)
//!   uint64 entry_count | MTCLogEntry entries<0..2^16-1>[entry_count]
//!   uint64 checkpoint_size
//!   uint32 subtree_count | { uint64 start; uint64 end; opaque hash[32];
//!     uint8 n; { TrustAnchorID id<1..2^8-1>; opaque sig<0..2^16-1> }[n] }
//!   uint32 landmark_count | { uint64 tree_size; uint64 expiry }
//!   uint8 has_checkpoint | [ uint64 tree_size; opaque root[32]; uint8 n;
//!     { opaque name<1..2^8-1>; uint32 key_id; opaque sig<1..2^16-1> }[n] ]
//!   opaque sha256[32]
//!
//! Witness state, version 1:
//!   "OTLS-MTC-WT\n" | uint8 version = 1
//!   TrustAnchorID id<1..2^8-1> | algorithm | public_key
//!   uint16 log_count | { TrustAnchorID log_id<1..2^8-1>; uint8 n;
//!     { TrustAnchorID id; algorithm; public_key }[n];
//!     uint64 size; opaque root[32]; uint8 has_note; [opaque note<1..2^24-1>] }
//!   opaque sha256[32]
//! ```

use crypto_core::digest::Sha256;
use formats_store::der::Reader;
use formats_store::key::{PrivateKey, PublicKey};
use formats_store::signature::SignatureAlgorithm;
use formats_store::spki::AlgorithmIdentifier;

use super::entry::LogEntry;
use super::issue::{MtcCa, PublishedCheckpoint, SignedSubtree};
use super::landmark::{Landmark, LandmarkSequence};
use super::note::{Checkpoint, Note, NoteSignature, checkpoint_signature, line_matches};
use super::proof::{Cosignature, CosignerKey, MAX_COSIGNATURES};
use super::tai::TrustAnchorId;
use super::tree::{HASH_LEN, Hash, Subtree, hash_empty, is_valid_subtree};
use super::witness::{MAX_LOG_KEYS, MAX_WITNESS_LOGS, Witness, WitnessLog};
use super::{MAX_INDEX, MtcError, TlsReader, put_uint, put_vector};
use crate::Error;

/// Magic of a CA state.
pub const CA_MAGIC: &[u8; 12] = b"OTLS-MTC-CA\n";

/// Magic of a witness state.
pub const WITNESS_MAGIC: &[u8; 12] = b"OTLS-MTC-WT\n";

/// Current format version.
pub const VERSION: u8 = 1;

/// Appends a public key and algorithm.
fn put_key(
    out: &mut Vec<u8>,
    algorithm: &SignatureAlgorithm,
    key: &PublicKey,
) -> Result<(), Error> {
    put_vector(out, &algorithm.to_der()?, 2)?;
    put_vector(out, &key.to_der()?, 2)?;
    Ok(())
}

/// Reads an algorithm and a public key, which must match.
fn read_key(r: &mut TlsReader<'_>) -> Result<(SignatureAlgorithm, PublicKey, Vec<u8>), Error> {
    let alg_der = r.vector(2)?;
    let mut d = Reader::new(alg_der);
    let alg = AlgorithmIdentifier::read(&mut d)?;
    d.finish()?;
    let algorithm = SignatureAlgorithm::from_algorithm(&alg)?;
    let spki = r.vector(2)?;
    let key = PublicKey::from_der(spki)?;
    if !algorithm.matches_key(&key) {
        return Err(MtcError::Integrity.into());
    }
    Ok((algorithm, key, spki.to_vec()))
}

/// Reads a hash.
fn read_hash(r: &mut TlsReader<'_>) -> Result<Hash, MtcError> {
    Hash::try_from(r.bytes(HASH_LEN)?).map_err(|_| MtcError::Malformed)
}

/// Checks the trailing digest and the header; returns a reader positioned
/// after the version.
fn open<'a>(bytes: &'a [u8], magic: &[u8; 12]) -> Result<TlsReader<'a>, MtcError> {
    let split = bytes
        .len()
        .checked_sub(HASH_LEN)
        .ok_or(MtcError::Malformed)?;
    let (body, digest) = bytes.split_at_checked(split).ok_or(MtcError::Malformed)?;
    if !crypto_core::ct::eq(&Sha256::digest(body), digest) {
        return Err(MtcError::Integrity);
    }
    let mut r = TlsReader::new(body);
    if r.bytes(12)? != magic || r.uint(1)? != u64::from(VERSION) {
        return Err(MtcError::Malformed);
    }
    Ok(r)
}

/// Appends the trailing digest.
fn seal(mut out: Vec<u8>) -> Vec<u8> {
    let d = Sha256::digest(&out);
    out.extend_from_slice(&d);
    out
}

/// Number of items announced, refused if the rest cannot hold `count`
/// items of at least `min` bytes (no allocation driven by the input).
fn count(r: &mut TlsReader<'_>, n: usize, remaining: usize, min: usize) -> Result<u64, MtcError> {
    let c = r.uint(n)?;
    let fits = usize::try_from(c)
        .ok()
        .and_then(|c| c.checked_mul(min))
        .is_some_and(|need| need <= remaining);
    if !fits {
        return Err(MtcError::Malformed);
    }
    Ok(c)
}

/// Serializes the state of `ca` (without its private key).
///
/// # Errors
///
/// Encoding error.
pub fn encode_ca(ca: &MtcCa) -> Result<Vec<u8>, Error> {
    let mut out = CA_MAGIC.to_vec();
    out.push(VERSION);
    put_vector(&mut out, ca.ca_id.as_bytes(), 1)?;
    put_uint(&mut out, u64::from(ca.log_number), 2)?;
    put_key(&mut out, &ca.algorithm, &ca.key.public_key())?;
    put_uint(
        &mut out,
        u64::try_from(ca.entries.len()).map_err(|_| MtcError::Malformed)?,
        8,
    )?;
    for e in &ca.entries {
        put_vector(&mut out, e, 2)?;
    }
    put_uint(&mut out, ca.checkpoint_size, 8)?;
    put_uint(
        &mut out,
        u64::try_from(ca.signed.len()).map_err(|_| MtcError::Malformed)?,
        4,
    )?;
    for s in &ca.signed {
        put_uint(&mut out, s.subtree.start, 8)?;
        put_uint(&mut out, s.subtree.end, 8)?;
        out.extend_from_slice(&s.subtree.hash);
        put_uint(
            &mut out,
            u64::try_from(s.cosignatures.len()).map_err(|_| MtcError::Malformed)?,
            1,
        )?;
        for c in &s.cosignatures {
            put_vector(&mut out, c.cosigner_id.as_bytes(), 1)?;
            put_vector(&mut out, &c.signature, 2)?;
        }
    }
    let lms = ca.landmarks.landmarks();
    put_uint(
        &mut out,
        u64::try_from(lms.len()).map_err(|_| MtcError::Malformed)?,
        4,
    )?;
    for l in lms {
        put_uint(&mut out, l.tree_size, 8)?;
        put_uint(&mut out, l.expiry, 8)?;
    }
    match &ca.latest {
        None => out.push(0),
        Some(p) => {
            out.push(1);
            put_uint(&mut out, p.tree_size, 8)?;
            out.extend_from_slice(&p.root_hash);
            put_uint(
                &mut out,
                u64::try_from(p.signatures.len()).map_err(|_| MtcError::Malformed)?,
                1,
            )?;
            for s in &p.signatures {
                put_vector(&mut out, s.name.as_bytes(), 1)?;
                put_uint(&mut out, u64::from(s.key_id), 4)?;
                put_vector(&mut out, &s.signature, 2)?;
            }
        }
    }
    Ok(seal(out))
}

/// Restores a CA from `bytes` with its private key `key` (see the module
/// documentation for the checks).
///
/// # Errors
///
/// [`MtcError::Integrity`] (digest, key not the stored one, recomputed
/// hash or CA signature mismatch); [`MtcError::Malformed`] (syntax,
/// bounds, version); [`MtcError::InvalidLandmark`]; key and algorithm
/// errors.
pub fn decode_ca(bytes: &[u8], key: PrivateKey) -> Result<MtcCa, Error> {
    let mut r = open(bytes, CA_MAGIC)?;
    let ca_id = TrustAnchorId::from_bytes(r.vector(1)?)?;
    let log_number = u16::try_from(r.uint(2)?).map_err(|_| MtcError::Malformed)?;
    let (algorithm, public, spki) = read_key(&mut r)?;
    if key.public_key().to_der()? != spki || !algorithm.matches_key(&public) {
        return Err(MtcError::Integrity.into());
    }
    let mut ca = MtcCa::new(ca_id, log_number, key, algorithm)?;
    let me = ca.cosigner_key();

    let n = count(&mut r, 8, bytes.len(), 2)?;
    if n > MAX_INDEX {
        return Err(MtcError::Malformed.into());
    }
    for _ in 0..n {
        let e = r.vector(2)?;
        LogEntry::parse(e)?;
        ca.tree.push(e)?;
        ca.entries.push(e.to_vec());
    }
    ca.checkpoint_size = r.uint(8)?;
    if ca.checkpoint_size > ca.tree.len() {
        return Err(MtcError::Integrity.into());
    }

    let n = count(&mut r, 4, bytes.len(), 2 * 8 + HASH_LEN + 1)?;
    for _ in 0..n {
        let start = r.uint(8)?;
        let end = r.uint(8)?;
        let hash = read_hash(&mut r)?;
        if !is_valid_subtree(start, end)
            || start == end
            || end > ca.checkpoint_size
            || ca
                .signed
                .iter()
                .any(|s| s.subtree.start == start && s.subtree.end == end)
        {
            return Err(MtcError::Integrity.into());
        }
        let subtree = ca.tree.subtree(start, end)?;
        if !crypto_core::ct::eq(&subtree.hash, &hash) {
            return Err(MtcError::Integrity.into());
        }
        let k = usize::try_from(r.uint(1)?).map_err(|_| MtcError::Malformed)?;
        if k == 0 || k > MAX_COSIGNATURES {
            return Err(MtcError::Malformed.into());
        }
        let mut cosignatures: Vec<Cosignature> = Vec::new();
        for _ in 0..k {
            let cosigner_id = TrustAnchorId::from_bytes(r.vector(1)?)?;
            let signature = r.vector(2)?.to_vec();
            if cosignatures.iter().any(|c| c.cosigner_id == cosigner_id) {
                return Err(MtcError::Malformed.into());
            }
            cosignatures.push(Cosignature {
                cosigner_id,
                signature,
            });
        }
        // The CA cosignature comes first and must verify with the key.
        let first = cosignatures.first().ok_or(MtcError::Malformed)?;
        if first.cosigner_id != me.id {
            return Err(MtcError::Integrity.into());
        }
        me.verify(0, &ca.log_id, &subtree, &first.signature)
            .map_err(|_| MtcError::Integrity)?;
        ca.signed.push(SignedSubtree {
            subtree,
            cosignatures,
        });
    }

    let n = count(&mut r, 4, bytes.len(), 16)?;
    let mut lms = Vec::new();
    for number in 0..n {
        lms.push(Landmark {
            number,
            tree_size: r.uint(8)?,
            expiry: r.uint(8)?,
        });
    }
    if lms.last().is_some_and(|l| l.tree_size > ca.tree.len()) {
        return Err(MtcError::Integrity.into());
    }
    ca.landmarks = LandmarkSequence::from_landmarks(lms)?;

    match r.uint(1)? {
        0 => {
            if ca.checkpoint_size != 0 || !ca.signed.is_empty() {
                return Err(MtcError::Integrity.into());
            }
        }
        1 => {
            let tree_size = r.uint(8)?;
            let root_hash = read_hash(&mut r)?;
            if tree_size != ca.checkpoint_size
                || !crypto_core::ct::eq(&ca.tree.hash(0, tree_size)?, &root_hash)
            {
                return Err(MtcError::Integrity.into());
            }
            let k = usize::try_from(r.uint(1)?).map_err(|_| MtcError::Malformed)?;
            let mut signatures = Vec::new();
            for _ in 0..k {
                let name = core::str::from_utf8(r.vector(1)?).map_err(|_| MtcError::Malformed)?;
                let key_id = u32::try_from(r.uint(4)?).map_err(|_| MtcError::Malformed)?;
                signatures.push(NoteSignature {
                    name: name.to_owned(),
                    key_id,
                    signature: r.vector(2)?.to_vec(),
                });
            }
            let p = PublishedCheckpoint {
                tree_size,
                root_hash,
                signatures,
            };
            // Same rules as the served note (names, duplicates, count).
            p.to_note(&ca.log_id)?;
            let first = p.signatures.first().ok_or(MtcError::Malformed)?;
            if !line_matches(&me, first) {
                return Err(MtcError::Integrity.into());
            }
            let sig = checkpoint_signature(first)?;
            let root = Subtree {
                start: 0,
                end: tree_size,
                hash: root_hash,
            };
            me.verify(sig.timestamp, &ca.log_id, &root, &sig.signature)
                .map_err(|_| MtcError::Integrity)?;
            ca.latest = Some(p);
        }
        _ => return Err(MtcError::Malformed.into()),
    }
    r.finish()?;
    Ok(ca)
}

/// Serializes the state of `w` (without its private key).
///
/// # Errors
///
/// Encoding error.
pub fn encode_witness(w: &Witness) -> Result<Vec<u8>, Error> {
    let mut out = WITNESS_MAGIC.to_vec();
    out.push(VERSION);
    put_vector(&mut out, w.id.as_bytes(), 1)?;
    put_key(&mut out, &w.algorithm, &w.key.public_key())?;
    put_uint(
        &mut out,
        u64::try_from(w.logs.len()).map_err(|_| MtcError::Malformed)?,
        2,
    )?;
    for l in &w.logs {
        put_vector(&mut out, l.log_id.as_bytes(), 1)?;
        put_uint(
            &mut out,
            u64::try_from(l.keys.len()).map_err(|_| MtcError::Malformed)?,
            1,
        )?;
        for k in &l.keys {
            put_vector(&mut out, k.id.as_bytes(), 1)?;
            put_key(&mut out, &k.algorithm, &k.key)?;
        }
        put_uint(&mut out, l.size, 8)?;
        out.extend_from_slice(&l.root);
        match &l.note {
            None => out.push(0),
            Some(n) => {
                out.push(1);
                put_vector(&mut out, n, 3)?;
            }
        }
    }
    Ok(seal(out))
}

/// Restores a witness from `bytes` with its private key `key`.
///
/// # Errors
///
/// As [`decode_ca`]; a stored monitoring note must parse and describe the
/// stored size and root.
pub fn decode_witness(bytes: &[u8], key: PrivateKey) -> Result<Witness, Error> {
    let mut r = open(bytes, WITNESS_MAGIC)?;
    let id = TrustAnchorId::from_bytes(r.vector(1)?)?;
    let (algorithm, _, spki) = read_key(&mut r)?;
    if key.public_key().to_der()? != spki {
        return Err(MtcError::Integrity.into());
    }
    let mut w = Witness::new(id, key, algorithm)?;
    let n = count(&mut r, 2, bytes.len(), 1)?;
    if n > u64::try_from(MAX_WITNESS_LOGS).map_err(|_| MtcError::Malformed)? {
        return Err(MtcError::Malformed.into());
    }
    for _ in 0..n {
        let log_id = TrustAnchorId::from_bytes(r.vector(1)?)?;
        let k = usize::try_from(r.uint(1)?).map_err(|_| MtcError::Malformed)?;
        if k > MAX_LOG_KEYS {
            return Err(MtcError::Malformed.into());
        }
        let mut keys = Vec::new();
        for _ in 0..k {
            let kid = TrustAnchorId::from_bytes(r.vector(1)?)?;
            let (algorithm, key, _) = read_key(&mut r)?;
            keys.push(CosignerKey {
                id: kid,
                key,
                algorithm,
            });
        }
        let size = r.uint(8)?;
        let root = read_hash(&mut r)?;
        if size > MAX_INDEX || (size == 0 && !crypto_core::ct::eq(&root, &hash_empty())) {
            return Err(MtcError::Integrity.into());
        }
        let note = match r.uint(1)? {
            0 => None,
            1 => {
                let n = r.vector(3)?;
                let parsed = Note::parse(n)?;
                let cp = Checkpoint::parse_text(parsed.text())?;
                if cp.origin != log_id.origin()
                    || cp.tree_size != size
                    || !crypto_core::ct::eq(&cp.root_hash, &root)
                {
                    return Err(MtcError::Integrity.into());
                }
                Some(n.to_vec())
            }
            _ => return Err(MtcError::Malformed.into()),
        };
        w.add_log(log_id, keys)?;
        let l: &mut WitnessLog = w.logs.last_mut().ok_or(MtcError::Malformed)?;
        l.size = size;
        l.root = root;
        l.note = note;
    }
    r.finish()?;
    Ok(w)
}
