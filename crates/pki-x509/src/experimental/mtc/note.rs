//! Signed notes and checkpoints, with Merkle Tree CA cosignatures as note
//! signatures.
//!
//! - Signed notes per C2SP `signed-note` v1.1.0: a UTF-8 text ending in a
//!   newline, a blank line, then one or more lines
//!   `— <key name> base64(key ID || signature)`.
//! - Checkpoints per C2SP `tlog-checkpoint` v1.1.0: note text of at least
//!   three lines (origin, tree size in ASCII decimal, base64 root hash),
//!   then optional non-empty extension lines.
//! - MTC cosigners as note signers per C2SP `mtc-tlog` v0.2.0 §"Cosigners"
//!   and `tlog-cosignature` v1.1.0: the key name is the cosigner name
//!   `oid/1.3.6.1.4.1.<trust anchor ID>`, the signature bytes are the
//!   8-byte big-endian timestamp followed by the signature over the
//!   `CosignedSubtree` of `[0, tree_size)` (draft-09 §5.3.1). For
//!   ML-DSA-44 cosigners the key ID is the one `tlog-checkpoint` defines
//!   for signature type `0x06`; any other algorithm (the draft allows them,
//!   `mtc-tlog` does not) gets a key ID under signature type `0xFF` followed
//!   by [`PRIVATE_SIG_TYPE_ID`] and the SubjectPublicKeyInfo DER: private
//!   to OpenTLS, not interoperable.
//!
//! Parsing is strict: valid UTF-8, no control character except newline,
//! canonical base64 without whitespace, ASCII decimals without leading
//! zeros, key names without Unicode spaces or `+`, at most
//! [`MAX_NOTE_SIGNATURES`] signature lines, no two lines with the same key
//! name and key ID, at most [`MAX_NOTE_LEN`] bytes.

use crypto_core::digest::Sha256;
use crypto_core::pqc::mldsa::MlDsaParams;
use formats_store::base64;
use formats_store::key::PublicKey;
use formats_store::signature::SignatureAlgorithm;

use super::proof::CosignerKey;
use super::tai::TrustAnchorId;
use super::tree::{Hash, Subtree};
use super::verify::CheckpointSignature;
use super::{MAX_INDEX, MtcError};

/// Largest note accepted (anti-DoS; 64 ML-DSA-87 signatures fit).
pub const MAX_NOTE_LEN: usize = 1 << 20;

/// Largest number of signature lines (`signed-note` requires at least 16).
pub const MAX_NOTE_SIGNATURES: usize = 64;

/// Largest key name, cosigner name or log origin (`tlog-cosignature`).
pub const MAX_NAME_LEN: usize = 255;

/// Largest number of checkpoint extension lines.
pub const MAX_EXTENSION_LINES: usize = 16;

/// Signature type of ML-DSA-44 checkpoint cosignatures (`signed-note`,
/// `tlog-checkpoint`).
pub const SIG_TYPE_MLDSA44_COSIGNATURE: u8 = 0x06;

/// Signature type for algorithms without an assigned type (`signed-note`:
/// followed by a longer identifier).
pub const SIG_TYPE_OTHER: u8 = 0xFF;

/// OpenTLS identifier following [`SIG_TYPE_OTHER`] in the key ID of an MTC
/// cosigner whose algorithm is not ML-DSA-44 (private, not interoperable).
pub const PRIVATE_SIG_TYPE_ID: &[u8] = b"opentls/mtc-cosignature/v1\0";

/// Prefix of a signature line: em dash (U+2014) and a space.
const SIG_PREFIX: &str = "\u{2014} ";

/// One signature line of a note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteSignature {
    /// Key name.
    pub name: String,
    /// Key ID (first four bytes of the decoded signature).
    pub key_id: u32,
    /// Signature bytes after the key ID.
    pub signature: Vec<u8>,
}

/// True if `name` is a valid key name, cosigner name or origin: non-empty,
/// at most [`MAX_NAME_LEN`] bytes, no Unicode space, `+` or ASCII control
/// character.
#[must_use]
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && !name
            .chars()
            .any(|c| c.is_whitespace() || c == '+' || c < ' ')
}

/// Strict base64: only the standard alphabet and `=` (the decoder then
/// requires padding and zero unused bits, RFC 4648 §3.5).
fn strict_base64(s: &str) -> Result<Vec<u8>, MtcError> {
    if s.is_empty()
        || !s
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/' || c == b'=')
    {
        return Err(MtcError::Malformed);
    }
    base64::decode_public_to_vec(s.as_bytes()).map_err(|_| MtcError::Malformed)
}

/// Strict base64 of exactly one hash.
pub(crate) fn parse_hash(s: &str) -> Result<Hash, MtcError> {
    Hash::try_from(strict_base64(s)?.as_slice()).map_err(|_| MtcError::Malformed)
}

/// ASCII decimal without leading zeros (`0` for zero), at most `max`.
pub(crate) fn parse_decimal(s: &str, max: u64) -> Result<u64, MtcError> {
    let ok = !s.is_empty()
        && s.len() <= 20
        && s.bytes().all(|c| c.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'));
    if !ok {
        return Err(MtcError::Malformed);
    }
    let v = s.parse::<u64>().map_err(|_| MtcError::Malformed)?;
    if v > max {
        return Err(MtcError::Malformed);
    }
    Ok(v)
}

/// Checks the character rules of a note: valid UTF-8 (by type), no ASCII
/// control character (below U+0020) other than newline.
fn check_chars(s: &str) -> Result<(), MtcError> {
    if s.chars().any(|c| c != '\n' && c < ' ') {
        return Err(MtcError::Malformed);
    }
    Ok(())
}

impl NoteSignature {
    /// Parses one signature line (without its newline).
    fn parse_line(line: &str) -> Result<Self, MtcError> {
        let rest = line.strip_prefix(SIG_PREFIX).ok_or(MtcError::Malformed)?;
        let (name, b64) = rest.split_once(' ').ok_or(MtcError::Malformed)?;
        if !valid_name(name) {
            return Err(MtcError::Malformed);
        }
        let raw = strict_base64(b64)?;
        let (id, sig) = raw.split_at_checked(4).ok_or(MtcError::Malformed)?;
        if sig.is_empty() {
            return Err(MtcError::Malformed);
        }
        let key_id = u32::from_be_bytes(id.try_into().map_err(|_| MtcError::Malformed)?);
        Ok(Self {
            name: name.to_owned(),
            key_id,
            signature: sig.to_vec(),
        })
    }

    /// The line `— <name> base64(key ID || signature)` with its newline.
    ///
    /// # Errors
    ///
    /// [`MtcError::Malformed`] (invalid name, empty signature).
    pub fn to_line(&self) -> Result<String, MtcError> {
        if !valid_name(&self.name) || self.signature.is_empty() {
            return Err(MtcError::Malformed);
        }
        let mut raw = self.key_id.to_be_bytes().to_vec();
        raw.extend_from_slice(&self.signature);
        Ok(format!(
            "{SIG_PREFIX}{} {}\n",
            self.name,
            base64::encode_to_string(&raw)
        ))
    }
}

/// Parses a block of signature lines, each terminated by a newline (the
/// signatures of a note, or a `tlog-witness` `add-checkpoint` response).
///
/// # Errors
///
/// [`MtcError::Malformed`] (empty block, malformed line, more than
/// [`MAX_NOTE_SIGNATURES`] lines, duplicate name and key ID).
pub fn parse_signature_lines(bytes: &[u8]) -> Result<Vec<NoteSignature>, MtcError> {
    if bytes.len() > MAX_NOTE_LEN {
        return Err(MtcError::Malformed);
    }
    let s = core::str::from_utf8(bytes).map_err(|_| MtcError::Malformed)?;
    check_chars(s)?;
    let body = s.strip_suffix('\n').ok_or(MtcError::Malformed)?;
    let mut out: Vec<NoteSignature> = Vec::new();
    for line in body.split('\n') {
        if out.len() >= MAX_NOTE_SIGNATURES {
            return Err(MtcError::Malformed);
        }
        let sig = NoteSignature::parse_line(line)?;
        if out
            .iter()
            .any(|o| o.name == sig.name && o.key_id == sig.key_id)
        {
            return Err(MtcError::Malformed);
        }
        out.push(sig);
    }
    Ok(out)
}

/// A signed note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note {
    /// Note text, ending in a newline.
    text: String,
    /// Signature lines (at least one).
    signatures: Vec<NoteSignature>,
}

impl Note {
    /// Note of `text` (ending in a newline) with `signatures`.
    ///
    /// # Errors
    ///
    /// [`MtcError::Malformed`] (text rules, no signature, too many,
    /// duplicate name and key ID, invalid line).
    pub fn new(text: String, signatures: Vec<NoteSignature>) -> Result<Self, MtcError> {
        check_chars(&text)?;
        if !text.ends_with('\n') || signatures.is_empty() || signatures.len() > MAX_NOTE_SIGNATURES
        {
            return Err(MtcError::Malformed);
        }
        for (i, a) in signatures.iter().enumerate() {
            a.to_line()?;
            if signatures
                .iter()
                .skip(i + 1)
                .any(|b| a.name == b.name && a.key_id == b.key_id)
            {
                return Err(MtcError::Malformed);
            }
        }
        Ok(Self { text, signatures })
    }

    /// Parses a signed note: the text is separated from the signatures by
    /// the last blank line.
    ///
    /// # Errors
    ///
    /// [`MtcError::Malformed`].
    pub fn parse(bytes: &[u8]) -> Result<Self, MtcError> {
        if bytes.len() > MAX_NOTE_LEN {
            return Err(MtcError::Malformed);
        }
        let s = core::str::from_utf8(bytes).map_err(|_| MtcError::Malformed)?;
        check_chars(s)?;
        let sep = s.rfind("\n\n").ok_or(MtcError::Malformed)?;
        let text = s.get(..=sep).ok_or(MtcError::Malformed)?;
        let sigs = s.get(sep + 2..).ok_or(MtcError::Malformed)?;
        let signatures = parse_signature_lines(sigs.as_bytes())?;
        Ok(Self {
            text: text.to_owned(),
            signatures,
        })
    }

    /// Encoding: text, blank line, signature lines.
    ///
    /// # Errors
    ///
    /// [`MtcError::Malformed`] (invalid line).
    pub fn encode(&self) -> Result<Vec<u8>, MtcError> {
        let mut out = self.text.clone();
        out.push('\n');
        for s in &self.signatures {
            out.push_str(&s.to_line()?);
        }
        Ok(out.into_bytes())
    }

    /// Note text (unauthenticated until a signature is verified).
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Signature lines.
    #[must_use]
    pub fn signatures(&self) -> &[NoteSignature] {
        &self.signatures
    }
}

/// Body of a checkpoint (`tlog-checkpoint` note text).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    /// Log origin.
    pub origin: String,
    /// Tree size.
    pub tree_size: u64,
    /// Root hash.
    pub root_hash: Hash,
    /// Extension lines (opaque, not covered by MTC cosignatures).
    pub extensions: Vec<String>,
}

impl Checkpoint {
    /// Parses a checkpoint note text.
    ///
    /// # Errors
    ///
    /// [`MtcError::Malformed`].
    pub fn parse_text(text: &str) -> Result<Self, MtcError> {
        check_chars(text)?;
        let body = text.strip_suffix('\n').ok_or(MtcError::Malformed)?;
        let mut lines = body.split('\n');
        let origin = lines.next().ok_or(MtcError::Malformed)?;
        let size = lines.next().ok_or(MtcError::Malformed)?;
        let root = lines.next().ok_or(MtcError::Malformed)?;
        if !valid_name(origin) {
            return Err(MtcError::Malformed);
        }
        let tree_size = parse_decimal(size, u64::MAX)?;
        let root_hash = parse_hash(root)?;
        let mut extensions = Vec::new();
        for l in lines {
            if l.is_empty() || extensions.len() >= MAX_EXTENSION_LINES {
                return Err(MtcError::Malformed);
            }
            extensions.push(l.to_owned());
        }
        Ok(Self {
            origin: origin.to_owned(),
            tree_size,
            root_hash,
            extensions,
        })
    }

    /// Note text of this checkpoint.
    ///
    /// # Errors
    ///
    /// [`MtcError::Malformed`] (invalid origin, empty or invalid extension
    /// line).
    pub fn to_text(&self) -> Result<String, MtcError> {
        if !valid_name(&self.origin) || self.extensions.len() > MAX_EXTENSION_LINES {
            return Err(MtcError::Malformed);
        }
        let mut out = format!(
            "{}\n{}\n{}\n",
            self.origin,
            self.tree_size,
            base64::encode_to_string(&self.root_hash)
        );
        for e in &self.extensions {
            if e.is_empty() || e.contains('\n') {
                return Err(MtcError::Malformed);
            }
            out.push_str(e);
            out.push('\n');
        }
        check_chars(&out)?;
        Ok(out)
    }
}

/// Note key ID of an MTC cosigner (see the module documentation).
///
/// # Errors
///
/// Public key encoding error.
pub fn note_key_id(c: &CosignerKey) -> Result<u32, crate::Error> {
    let name = c.id.origin();
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update(b"\n");
    match (&c.algorithm, &c.key) {
        (SignatureAlgorithm::MlDsa(MlDsaParams::MlDsa44), PublicKey::MlDsa(_)) => {
            h.update(&[SIG_TYPE_MLDSA44_COSIGNATURE]);
            h.update(&c.key.key_bytes()?);
        }
        _ => {
            h.update(&[SIG_TYPE_OTHER]);
            h.update(PRIVATE_SIG_TYPE_ID);
            h.update(&c.key.to_der()?);
        }
    }
    let d = h.finalize();
    let mut id = [0u8; 4];
    id.copy_from_slice(d.get(..4).ok_or(MtcError::Malformed)?);
    Ok(u32::from_be_bytes(id))
}

/// True if `line` names `c` (same cosigner name and key ID).
#[must_use]
pub fn line_matches(c: &CosignerKey, line: &NoteSignature) -> bool {
    line.name == c.id.origin() && note_key_id(c).is_ok_and(|id| id == line.key_id)
}

/// Note signature line carrying the checkpoint cosignature `sig` of `c`.
///
/// # Errors
///
/// [`MtcError::Malformed`] (zero timestamp, cosigner ID not `c`'s);
/// public key encoding error.
pub fn cosignature_line(
    c: &CosignerKey,
    sig: &CheckpointSignature,
) -> Result<NoteSignature, crate::Error> {
    if sig.timestamp == 0 || sig.cosigner_id != c.id || sig.signature.is_empty() {
        return Err(MtcError::Malformed.into());
    }
    let mut signature = sig.timestamp.to_be_bytes().to_vec();
    signature.extend_from_slice(&sig.signature);
    Ok(NoteSignature {
        name: c.id.origin(),
        key_id: note_key_id(c)?,
        signature,
    })
}

/// Checkpoint cosignature carried by a note signature line whose name is
/// an MTC cosigner name (key ID not checked).
///
/// # Errors
///
/// [`MtcError::Malformed`] (name not `oid/1.3.6.1.4.1.<ID>`, signature
/// shorter than the timestamp, zero timestamp).
pub fn checkpoint_signature(line: &NoteSignature) -> Result<CheckpointSignature, MtcError> {
    let id = line
        .name
        .strip_prefix("oid/1.3.6.1.4.1.")
        .ok_or(MtcError::Malformed)?;
    let cosigner_id = TrustAnchorId::from_dotted(id).map_err(|_| MtcError::Malformed)?;
    let (ts, sig) = line
        .signature
        .split_at_checked(8)
        .ok_or(MtcError::Malformed)?;
    let timestamp = u64::from_be_bytes(ts.try_into().map_err(|_| MtcError::Malformed)?);
    if timestamp == 0 || sig.is_empty() {
        return Err(MtcError::Malformed);
    }
    Ok(CheckpointSignature {
        cosigner_id,
        timestamp,
        signature: sig.to_vec(),
    })
}

/// Verifies a checkpoint note of the log `log_id` against the known
/// cosigners `keys`, as `signed-note` requires: lines from unknown keys are
/// ignored, a line from a known key (same name and key ID) that does not
/// verify rejects the whole note, and at least one must verify. Returns the
/// checkpoint and the verified cosignatures (to feed
/// [`super::verify::MtcTrustAnchor::verify_checkpoint`]).
///
/// # Errors
///
/// [`MtcError::Malformed`] (note, origin other than the log's, tree size
/// above 2^48 - 1); [`MtcError::Untrusted`] (a known signature fails, or
/// none verifies).
pub fn verify_checkpoint_note(
    note: &Note,
    log_id: &TrustAnchorId,
    keys: &[CosignerKey],
) -> Result<(Checkpoint, Vec<CheckpointSignature>), crate::Error> {
    let cp = Checkpoint::parse_text(note.text())?;
    if cp.origin != log_id.origin() || cp.tree_size > MAX_INDEX {
        return Err(MtcError::Malformed.into());
    }
    let root = Subtree {
        start: 0,
        end: cp.tree_size,
        hash: cp.root_hash,
    };
    let mut verified = Vec::new();
    for line in note.signatures() {
        let Some(key) = keys.iter().find(|k| line_matches(k, line)) else {
            continue;
        };
        let sig = checkpoint_signature(line).map_err(|_| MtcError::Untrusted)?;
        key.verify(sig.timestamp, log_id, &root, &sig.signature)
            .map_err(|_| MtcError::Untrusted)?;
        verified.push(sig);
    }
    if verified.is_empty() {
        return Err(MtcError::Untrusted.into());
    }
    Ok((cp, verified))
}
