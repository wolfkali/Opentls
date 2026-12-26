//! Cosigner request protocol, without network I/O: C2SP `tlog-witness`
//! v1.1.0 (`add-checkpoint` and `sign-subtree`, the protocol C2SP
//! `mtc-tlog` v0.2.0 §"Cosigners" names for CAs to obtain cosignatures),
//! with the MTC cosignature format of draft-09 §5.3.1 as note signatures
//! ([`super::note`]).
//!
//! - Messages: [`AddCheckpointRequest`], [`SignSubtreeRequest`] (encode and
//!   strict parse), the `409 Conflict` body, the `sign-subtree` response.
//! - Cosigner side: [`Witness`], a state machine that keeps, per log, the
//!   largest checkpoint it cosigned, verifies the log's signature and the
//!   consistency proof, and returns the cosignature or a [`WitnessError`]
//!   carrying the HTTP status the protocol prescribes. One call is one
//!   atomic step (`&mut self`); the application persists
//!   [`super::state::encode_witness`] before answering, as `tlog-witness`
//!   requires.
//! - CA side: [`add_checkpoint_request`], [`absorb_add_checkpoint`],
//!   [`sign_subtree_requests`], [`absorb_sign_subtree`] build the request
//!   bodies from an [`MtcCa`] and attach the verified cosignatures to it
//!   (checkpoint cosignatures to the published checkpoint, subtree
//!   cosignatures to the signed subtrees used in standalone certificates,
//!   §6.3 step 4).
//!
//! The monitoring endpoint `GET <prefix>/<origin hash>/checkpoint` is
//! [`Witness::monitor_checkpoint`].

use crypto_core::digest::Sha256;
use formats_store::base64;
use formats_store::key::PrivateKey;
use formats_store::signature::SignatureAlgorithm;

use super::issue::MtcCa;
use super::note::{
    self, Checkpoint, Note, NoteSignature, checkpoint_signature, cosignature_line, line_matches,
    parse_decimal, parse_hash, parse_signature_lines, verify_checkpoint_note,
};
use super::proof::{Cosignature, CosignerKey, cosign};
use super::tai::TrustAnchorId;
use super::tree::{
    HASH_LEN, Hash, Subtree, hash_empty, is_valid_subtree, verify_consistency_proof,
};
use super::verify::CheckpointSignature;
use super::{MAX_INDEX, MtcError};
use crate::Error;

/// Largest number of consistency proof lines a request may carry
/// (`tlog-witness`).
pub const MAX_PROOF_LINES: usize = 63;

/// Largest number of logs one witness follows.
pub const MAX_WITNESS_LOGS: usize = 1024;

/// Largest number of trusted keys per log.
pub const MAX_LOG_KEYS: usize = 16;

/// Content type of the `409 Conflict` body.
pub const CONTENT_TYPE_SIZE: &str = "text/x.tlog.size";

/// Splits `bytes` into the header lines (up to the first empty line) and
/// the checkpoint note after it.
fn split_request(bytes: &[u8]) -> Result<(Vec<&str>, Note), MtcError> {
    if bytes.len() > note::MAX_NOTE_LEN {
        return Err(MtcError::Malformed);
    }
    let s = core::str::from_utf8(bytes).map_err(|_| MtcError::Malformed)?;
    let (head, cp) = s.split_once("\n\n").ok_or(MtcError::Malformed)?;
    let lines: Vec<&str> = head.split('\n').collect();
    Ok((lines, Note::parse(cp.as_bytes())?))
}

/// Parses consistency proof lines.
fn parse_proof(lines: &[&str]) -> Result<Vec<Hash>, MtcError> {
    if lines.len() > MAX_PROOF_LINES {
        return Err(MtcError::Malformed);
    }
    lines.iter().map(|l| parse_hash(l)).collect()
}

/// Appends proof lines.
fn put_proof(out: &mut String, proof: &[Hash]) -> Result<(), MtcError> {
    if proof.len() > MAX_PROOF_LINES {
        return Err(MtcError::Malformed);
    }
    for h in proof {
        out.push_str(&base64::encode_to_string(h));
        out.push('\n');
    }
    Ok(())
}

/// Splits a concatenated proof into hashes.
fn proof_to_hashes(proof: &[u8]) -> Result<Vec<Hash>, MtcError> {
    if !proof.len().is_multiple_of(HASH_LEN) {
        return Err(MtcError::InvalidProof);
    }
    proof
        .chunks_exact(HASH_LEN)
        .map(|c| Hash::try_from(c).map_err(|_| MtcError::InvalidProof))
        .collect()
}

/// `add-checkpoint` request body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddCheckpointRequest {
    /// Size of the previous checkpoint the witness cosigned (0 if none).
    pub old_size: u64,
    /// Merkle consistency proof from `old_size` to the checkpoint.
    pub proof: Vec<Hash>,
    /// The checkpoint, signed by the log (at least).
    pub checkpoint: Note,
}

impl AddCheckpointRequest {
    /// Parses a request body.
    ///
    /// # Errors
    ///
    /// [`MtcError::Malformed`].
    pub fn parse(bytes: &[u8]) -> Result<Self, MtcError> {
        let (lines, checkpoint) = split_request(bytes)?;
        let (first, proof) = lines.split_first().ok_or(MtcError::Malformed)?;
        let old = first.strip_prefix("old ").ok_or(MtcError::Malformed)?;
        Ok(Self {
            old_size: parse_decimal(old, u64::MAX)?,
            proof: parse_proof(proof)?,
            checkpoint,
        })
    }

    /// Request body.
    ///
    /// # Errors
    ///
    /// [`MtcError::Malformed`] (too many proof lines, invalid note).
    pub fn encode(&self) -> Result<Vec<u8>, MtcError> {
        let mut out = format!("old {}\n", self.old_size);
        put_proof(&mut out, &self.proof)?;
        out.push('\n');
        let mut v = out.into_bytes();
        v.extend_from_slice(&self.checkpoint.encode()?);
        Ok(v)
    }
}

/// `sign-subtree` request body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignSubtreeRequest {
    /// Subtree start.
    pub start: u64,
    /// Subtree end.
    pub end: u64,
    /// Subtree hash.
    pub hash: Hash,
    /// Subtree consistency proof to the checkpoint (draft-09 §4.4).
    pub proof: Vec<Hash>,
    /// Reference checkpoint carrying exactly one signature, the witness's.
    pub checkpoint: Note,
}

impl SignSubtreeRequest {
    /// Parses a request body.
    ///
    /// # Errors
    ///
    /// [`MtcError::Malformed`].
    pub fn parse(bytes: &[u8]) -> Result<Self, MtcError> {
        let (lines, checkpoint) = split_request(bytes)?;
        let [range, hash, proof @ ..] = lines.as_slice() else {
            return Err(MtcError::Malformed);
        };
        let range = range.strip_prefix("subtree ").ok_or(MtcError::Malformed)?;
        let (start, end) = range.split_once(' ').ok_or(MtcError::Malformed)?;
        Ok(Self {
            start: parse_decimal(start, u64::MAX)?,
            end: parse_decimal(end, u64::MAX)?,
            hash: parse_hash(hash)?,
            proof: parse_proof(proof)?,
            checkpoint,
        })
    }

    /// Request body.
    ///
    /// # Errors
    ///
    /// [`MtcError::Malformed`].
    pub fn encode(&self) -> Result<Vec<u8>, MtcError> {
        let mut out = format!(
            "subtree {} {}\n{}\n",
            self.start,
            self.end,
            base64::encode_to_string(&self.hash)
        );
        put_proof(&mut out, &self.proof)?;
        out.push('\n');
        let mut v = out.into_bytes();
        v.extend_from_slice(&self.checkpoint.encode()?);
        Ok(v)
    }
}

/// Parses a `409 Conflict` body: the witness's latest size and a newline.
///
/// # Errors
///
/// [`MtcError::Malformed`].
pub fn parse_conflict_body(body: &[u8]) -> Result<u64, MtcError> {
    let s = core::str::from_utf8(body).map_err(|_| MtcError::Malformed)?;
    parse_decimal(s.strip_suffix('\n').ok_or(MtcError::Malformed)?, MAX_INDEX)
}

/// Parses a `sign-subtree` response: a base64 signature and a newline.
///
/// # Errors
///
/// [`MtcError::Malformed`].
pub fn parse_subtree_response(body: &[u8]) -> Result<Vec<u8>, MtcError> {
    let s = core::str::from_utf8(body).map_err(|_| MtcError::Malformed)?;
    let b = s.strip_suffix('\n').ok_or(MtcError::Malformed)?;
    if b.is_empty()
        || !b
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/' || c == b'=')
    {
        return Err(MtcError::Malformed);
    }
    base64::decode_public_to_vec(b.as_bytes()).map_err(|_| MtcError::Malformed)
}

/// A refused witness request, with the HTTP status `tlog-witness`
/// prescribes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WitnessError {
    /// 400: malformed request, old size above the checkpoint size, invalid
    /// subtree.
    BadRequest,
    /// 403: no valid signature from a trusted key, or a trusted key's
    /// signature fails.
    Forbidden,
    /// 404: unknown log origin.
    NotFound,
    /// 409: the old size is not the latest cosigned size (carried).
    Conflict(u64),
    /// 422: consistency proof or root hash check failed.
    Unprocessable,
    /// 500: the witness could not sign.
    Internal,
}

impl WitnessError {
    /// HTTP status code.
    #[must_use]
    pub const fn status(self) -> u16 {
        match self {
            Self::BadRequest => 400,
            Self::Forbidden => 403,
            Self::NotFound => 404,
            Self::Conflict(_) => 409,
            Self::Unprocessable => 422,
            Self::Internal => 500,
        }
    }

    /// Response body and content type, if the protocol defines one (the
    /// `409` size).
    #[must_use]
    pub fn body(self) -> Option<(&'static str, Vec<u8>)> {
        match self {
            Self::Conflict(n) => Some((CONTENT_TYPE_SIZE, format!("{n}\n").into_bytes())),
            _ => None,
        }
    }
}

/// One log a witness follows.
#[derive(Clone, Debug)]
pub struct WitnessLog {
    /// Log ID (the origin is derived from it).
    pub log_id: TrustAnchorId,
    /// Keys trusted for the log's checkpoint signatures (the CA cosigner).
    pub keys: Vec<CosignerKey>,
    /// Size of the latest cosigned checkpoint (0 if none).
    pub size: u64,
    /// Root hash of the latest cosigned checkpoint.
    pub root: Hash,
    /// Latest cosigned checkpoint note (log and witness signatures), for
    /// the monitoring endpoint.
    pub note: Option<Vec<u8>>,
}

/// A witness (cosigner) for Merkle Tree CA issuance logs.
#[derive(Debug)]
pub struct Witness {
    /// Cosigner ID.
    pub(super) id: TrustAnchorId,
    /// Signing key.
    pub(super) key: PrivateKey,
    /// Signature algorithm.
    pub(super) algorithm: SignatureAlgorithm,
    /// Followed logs.
    pub(super) logs: Vec<WitnessLog>,
}

impl Witness {
    /// Witness `id` signing with `key`.
    ///
    /// # Errors
    ///
    /// [`MtcError::Issuance`] (algorithm not matching the key).
    pub fn new(
        id: TrustAnchorId,
        key: PrivateKey,
        algorithm: SignatureAlgorithm,
    ) -> Result<Self, MtcError> {
        if !algorithm.matches_key(&key.public_key()) {
            return Err(MtcError::Issuance);
        }
        Ok(Self {
            id,
            key,
            algorithm,
            logs: Vec::new(),
        })
    }

    /// The witness as CAs and relying parties configure it.
    #[must_use]
    pub fn cosigner_key(&self) -> CosignerKey {
        CosignerKey {
            id: self.id.clone(),
            key: self.key.public_key(),
            algorithm: self.algorithm,
        }
    }

    /// Follows the log `log_id`, whose checkpoints are signed by `keys`.
    ///
    /// # Errors
    ///
    /// [`MtcError::Issuance`] (log already followed, no key or too many,
    /// too many logs).
    pub fn add_log(
        &mut self,
        log_id: TrustAnchorId,
        keys: Vec<CosignerKey>,
    ) -> Result<(), MtcError> {
        if keys.is_empty()
            || keys.len() > MAX_LOG_KEYS
            || self.logs.len() >= MAX_WITNESS_LOGS
            || self.logs.iter().any(|l| l.log_id == log_id)
        {
            return Err(MtcError::Issuance);
        }
        self.logs.push(WitnessLog {
            log_id,
            keys,
            size: 0,
            root: hash_empty(),
            note: None,
        });
        Ok(())
    }

    /// Followed logs and their state.
    #[must_use]
    pub fn logs(&self) -> &[WitnessLog] {
        &self.logs
    }

    /// Index of the log with origin `origin`.
    fn find(&self, origin: &str) -> Option<usize> {
        self.logs.iter().position(|l| l.log_id.origin() == origin)
    }

    /// Handles an `add-checkpoint` request at time `now` (seconds since the
    /// Epoch, non-zero): checks, cosigns, records the new size; returns the
    /// response body (one signature line).
    ///
    /// # Errors
    ///
    /// [`WitnessError`] as `tlog-witness` specifies; the state is unchanged
    /// on error.
    pub fn add_checkpoint(&mut self, body: &[u8], now: u64) -> Result<Vec<u8>, WitnessError> {
        let req = AddCheckpointRequest::parse(body).map_err(|_| WitnessError::BadRequest)?;
        let cp =
            Checkpoint::parse_text(req.checkpoint.text()).map_err(|_| WitnessError::BadRequest)?;
        let i = self.find(&cp.origin).ok_or(WitnessError::NotFound)?;
        let log = self.logs.get(i).ok_or(WitnessError::NotFound)?;
        let (cp, _) = verify_checkpoint_note(&req.checkpoint, &log.log_id, &log.keys).map_err(
            |e| match e {
                Error::Mtc(MtcError::Malformed) => WitnessError::BadRequest,
                _ => WitnessError::Forbidden,
            },
        )?;
        if req.old_size > cp.tree_size {
            return Err(WitnessError::BadRequest);
        }
        if req.old_size != log.size {
            return Err(WitnessError::Conflict(log.size));
        }
        if cp.tree_size == 0 && !crypto_core::ct::eq(&cp.root_hash, &hash_empty()) {
            return Err(WitnessError::Unprocessable);
        }
        if req.old_size == 0 {
            if !req.proof.is_empty() {
                return Err(WitnessError::Unprocessable);
            }
        } else {
            let proof: Vec<u8> = req.proof.iter().flatten().copied().collect();
            verify_consistency_proof(
                cp.tree_size,
                0,
                req.old_size,
                &proof,
                &log.root,
                &cp.root_hash,
            )
            .map_err(|_| WitnessError::Unprocessable)?;
        }
        if now == 0 {
            return Err(WitnessError::Internal);
        }
        let root = Subtree {
            start: 0,
            end: cp.tree_size,
            hash: cp.root_hash,
        };
        let c = cosign(
            &self.id,
            &self.key,
            &self.algorithm,
            now,
            &log.log_id,
            &root,
        )
        .map_err(|_| WitnessError::Internal)?;
        let line = cosignature_line(
            &self.cosigner_key(),
            &CheckpointSignature {
                cosigner_id: c.cosigner_id,
                timestamp: now,
                signature: c.signature,
            },
        )
        .map_err(|_| WitnessError::Internal)?;
        let response = line.to_line().map_err(|_| WitnessError::Internal)?;
        // Monitoring copy: the log signatures that verified, then ours.
        let mut sigs: Vec<NoteSignature> = req
            .checkpoint
            .signatures()
            .iter()
            .filter(|s| log.keys.iter().any(|k| line_matches(k, s)))
            .cloned()
            .collect();
        sigs.retain(|s| !(s.name == line.name && s.key_id == line.key_id));
        sigs.push(line);
        let monitor = Note::new(req.checkpoint.text().to_owned(), sigs)
            .and_then(|n| n.encode())
            .ok();
        let log = self.logs.get_mut(i).ok_or(WitnessError::Internal)?;
        log.size = cp.tree_size;
        log.root = cp.root_hash;
        log.note = monitor;
        Ok(response.into_bytes())
    }

    /// Handles a `sign-subtree` request; returns the response body (the
    /// base64 subtree cosignature and a newline).
    ///
    /// # Errors
    ///
    /// [`WitnessError`] as `tlog-witness` specifies.
    pub fn sign_subtree(&self, body: &[u8]) -> Result<Vec<u8>, WitnessError> {
        let req = SignSubtreeRequest::parse(body).map_err(|_| WitnessError::BadRequest)?;
        let cp =
            Checkpoint::parse_text(req.checkpoint.text()).map_err(|_| WitnessError::BadRequest)?;
        if req.checkpoint.signatures().len() != 1
            || !is_valid_subtree(req.start, req.end)
            || req.end > cp.tree_size
            || cp.tree_size > MAX_INDEX
        {
            return Err(WitnessError::BadRequest);
        }
        let log = self
            .find(&cp.origin)
            .and_then(|i| self.logs.get(i))
            .ok_or(WitnessError::NotFound)?;
        let me = self.cosigner_key();
        verify_checkpoint_note(&req.checkpoint, &log.log_id, core::slice::from_ref(&me))
            .map_err(|_| WitnessError::Forbidden)?;
        let proof: Vec<u8> = req.proof.iter().flatten().copied().collect();
        verify_consistency_proof(
            cp.tree_size,
            req.start,
            req.end,
            &proof,
            &req.hash,
            &cp.root_hash,
        )
        .map_err(|_| WitnessError::Unprocessable)?;
        let st = Subtree {
            start: req.start,
            end: req.end,
            hash: req.hash,
        };
        let c = cosign(&self.id, &self.key, &self.algorithm, 0, &log.log_id, &st)
            .map_err(|_| WitnessError::Internal)?;
        let mut out = base64::encode_to_string(&c.signature);
        out.push('\n');
        Ok(out.into_bytes())
    }

    /// Monitoring endpoint: the latest cosigned checkpoint of the log whose
    /// origin hashes (SHA-256, lowercase hex) to `origin_hash`.
    #[must_use]
    pub fn monitor_checkpoint(&self, origin_hash: &str) -> Option<&[u8]> {
        self.logs
            .iter()
            .find(|l| hex(&Sha256::digest(l.log_id.origin().as_bytes())) == origin_hash)
            .and_then(|l| l.note.as_deref())
    }
}

/// Lowercase hexadecimal.
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// CA side: `add-checkpoint` body for the latest checkpoint of `ca`,
/// against a witness whose latest cosigned size is `old_size` (0 at first
/// contact, or the size a `409` returned).
///
/// # Errors
///
/// [`MtcError::Issuance`] (no checkpoint, `old_size` above it); encoding
/// error.
pub fn add_checkpoint_request(ca: &MtcCa, old_size: u64) -> Result<Vec<u8>, Error> {
    let latest = ca.latest_checkpoint().ok_or(MtcError::Issuance)?;
    if old_size > latest.tree_size {
        return Err(MtcError::Issuance.into());
    }
    let proof = if old_size == 0 {
        Vec::new()
    } else {
        ca.tree().consistency_proof(0, old_size, latest.tree_size)?
    };
    Ok(AddCheckpointRequest {
        old_size,
        proof: proof_to_hashes(&proof)?,
        checkpoint: latest.to_note(ca.log_id())?,
    }
    .encode()?)
}

/// What an `add-checkpoint` exchange produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddCheckpointOutcome {
    /// The witness's verified cosignatures, now attached to the published
    /// checkpoint.
    Cosigned(Vec<CheckpointSignature>),
    /// `409`: retry with this old size.
    Conflict(u64),
}

/// CA side: absorbs the response (`status`, `body`) of `witness` to the
/// `add-checkpoint` request for the latest checkpoint. Lines from other
/// keys are ignored; the witness's lines are verified and attached.
///
/// # Errors
///
/// [`MtcError::Untrusted`] (other status, no line from the witness, a
/// line that does not verify); [`MtcError::Malformed`].
pub fn absorb_add_checkpoint(
    ca: &mut MtcCa,
    witness: &CosignerKey,
    status: u16,
    body: &[u8],
) -> Result<AddCheckpointOutcome, Error> {
    match status {
        200 => {}
        409 => return Ok(AddCheckpointOutcome::Conflict(parse_conflict_body(body)?)),
        _ => return Err(MtcError::Untrusted.into()),
    }
    let mut out = Vec::new();
    for line in parse_signature_lines(body)? {
        if !line_matches(witness, &line) {
            continue;
        }
        let sig = checkpoint_signature(&line)?;
        ca.add_checkpoint_cosignature(witness, &sig)
            .map_err(|_| MtcError::Untrusted)?;
        out.push(sig);
    }
    if out.is_empty() {
        return Err(MtcError::Untrusted.into());
    }
    Ok(AddCheckpointOutcome::Cosigned(out))
}

/// CA side: `sign-subtree` requests to `witness` for every signed subtree
/// inside the latest checkpoint that lacks its cosignature, as
/// `(start, end, body)`. The latest checkpoint must carry the witness's
/// checkpoint cosignature (from [`absorb_add_checkpoint`]), which serves as
/// the reference checkpoint.
///
/// # Errors
///
/// [`MtcError::Issuance`] (no checkpoint, no cosignature from the
/// witness on it); encoding error.
pub fn sign_subtree_requests(
    ca: &MtcCa,
    witness: &CosignerKey,
) -> Result<Vec<(u64, u64, Vec<u8>)>, Error> {
    let latest = ca.latest_checkpoint().ok_or(MtcError::Issuance)?;
    let line = latest
        .signatures
        .iter()
        .find(|l| line_matches(witness, l))
        .ok_or(MtcError::Issuance)?;
    let reference = Note::new(
        latest.checkpoint(ca.log_id()).to_text()?,
        vec![line.clone()],
    )?;
    let mut out = Vec::new();
    for s in ca.signed_subtrees() {
        let st = s.subtree;
        if st.start == st.end
            || st.end > latest.tree_size
            || s.cosignatures.iter().any(|c| c.cosigner_id == witness.id)
        {
            continue;
        }
        let proof = ca
            .tree()
            .consistency_proof(st.start, st.end, latest.tree_size)?;
        let body = SignSubtreeRequest {
            start: st.start,
            end: st.end,
            hash: st.hash,
            proof: proof_to_hashes(&proof)?,
            checkpoint: reference.clone(),
        }
        .encode()?;
        out.push((st.start, st.end, body));
    }
    Ok(out)
}

/// CA side: verifies the `sign-subtree` response `body` of `witness` for
/// `[start, end)` and attaches the cosignature to that signed subtree.
///
/// # Errors
///
/// [`MtcError::Malformed`] (body); signature error;
/// [`MtcError::Issuance`] (unknown subtree, cosignature already present).
pub fn absorb_sign_subtree(
    ca: &mut MtcCa,
    witness: &CosignerKey,
    start: u64,
    end: u64,
    body: &[u8],
) -> Result<(), Error> {
    let signature = parse_subtree_response(body)?;
    let st = ca.tree().subtree(start, end)?;
    witness.verify(0, ca.log_id(), &st, &signature)?;
    ca.add_cosignature(
        start,
        end,
        Cosignature {
            cosigner_id: witness.id.clone(),
            signature,
        },
    )?;
    Ok(())
}
