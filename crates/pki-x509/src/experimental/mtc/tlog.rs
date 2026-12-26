//! Serving an issuance log as a tiled transparency log, without network
//! I/O: the application maps HTTP requests to [`serve`] and sends back the
//! bytes.
//!
//! The draft leaves the serving protocol open (draft-09 §5.2.3, §6.4.3) and
//! cites C2SP `mtc-tlog` as the example profile. This module follows:
//!
//! - C2SP `mtc-tlog` v0.2.0 (the revision that references draft-09; the
//!   draft itself cites v0.1.0, which predates the landmark format): log
//!   prefix `<CA prefix URL>/<log number>`, log origin from the log ID, the
//!   `landmarks` document, the non-critical `id-mtcTlogPrefixURLs`
//!   extension (`1.3.6.1.4.1.64829.2.2`) of the CA certificate.
//! - C2SP `tlog-tiles` v1.0.0: `checkpoint`, `tile/<L>/<N>[.p/<W>]` and
//!   `tile/entries/<N>[.p/<W>]` (entry bundles of `uint16`-length-prefixed
//!   `MTCLogEntry` values). The log is not pruned (minimum index 0: no
//!   retention policy exists, so `tlog-tiles` forbids pruning).
//!
//! Only what the latest checkpoint covers is published: tiles and bundles
//! beyond its tree size are "not found", entries added since stay private
//! until the next checkpoint.

use formats_store::der::{Reader, Tag};
use formats_store::oid::Oid;

use super::issue::MtcCa;
use super::landmark::{Landmark, LandmarkSequence};
use super::note::parse_decimal;
use super::tree::{HASH_LEN, Hash, MerkleTree, covering_subtrees};
use super::{MAX_INDEX, MtcError, TlsReader, put_vector};
use crate::Error;
use crate::ocsp::OwnedExtension;

/// `id-mtcTlogPrefixURLs` (C2SP `mtc-tlog`): CA prefix URLs in the CA
/// certificate.
pub const ID_MTC_TLOG_PREFIX_URLS: Oid = Oid::from_dotted("1.3.6.1.4.1.64829.2.2");

/// Hashes (or entries) in a full tile.
pub const TILE_WIDTH: u64 = 256;

/// Content type of checkpoints and landmark documents.
pub const CONTENT_TYPE_TEXT: &str = "text/plain; charset=utf-8";

/// Content type of tiles and entry bundles.
pub const CONTENT_TYPE_BINARY: &str = "application/octet-stream";

/// Largest number of lines in a landmarks document (anti-DoS; the draft
/// expects a few hundred active landmarks, §6.4.2).
pub const MAX_LANDMARK_LINES: usize = 1 << 16;

/// Largest number of CA prefix URLs, and largest URL.
pub const MAX_PREFIX_URLS: usize = 16;
/// Largest CA prefix URL, in bytes.
pub const MAX_PREFIX_URL_LEN: usize = 2048;

/// Largest index path element count (`x` groups plus the last one): six
/// groups reach 10^18, beyond any tile of a 2^48-entry log.
const MAX_INDEX_GROUPS: usize = 6;

/// A landmark number and its two landmark subtrees.
pub type LandmarkSubtrees = (u64, [(u64, u64); 2]);

/// What a tile path designates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TileKind {
    /// Merkle tree tile at this level (0 to 63).
    Hashes(u8),
    /// Entry bundle.
    Entries,
}

/// A `tlog-tiles` tile or entry bundle path (after `<prefix>/`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TilePath {
    /// Tile level or entry bundle.
    pub kind: TileKind,
    /// Tile index `N`.
    pub index: u64,
    /// Width of a partial tile (1 to 255), `None` for a full tile.
    pub partial: Option<u8>,
}

/// Encodes a tile index: zero-padded 3-digit groups, all but the last
/// prefixed with `x`.
fn encode_index(mut n: u64) -> String {
    let mut groups = vec![format!("{:03}", n % 1000)];
    n /= 1000;
    while n > 0 {
        groups.push(format!("x{:03}", n % 1000));
        n /= 1000;
    }
    groups.reverse();
    groups.join("/")
}

/// Parses three ASCII digits.
fn three_digits(s: &str) -> Result<u64, MtcError> {
    if s.len() != 3 || !s.bytes().all(|c| c.is_ascii_digit()) {
        return Err(MtcError::Malformed);
    }
    s.parse::<u64>().map_err(|_| MtcError::Malformed)
}

/// Parses the index groups (canonical: no leading `x000`).
fn parse_index(groups: &[&str]) -> Result<u64, MtcError> {
    let (last, init) = groups.split_last().ok_or(MtcError::Malformed)?;
    if groups.len() > MAX_INDEX_GROUPS {
        return Err(MtcError::Malformed);
    }
    let mut n = 0u64;
    for (i, g) in init.iter().enumerate() {
        let v = three_digits(g.strip_prefix('x').ok_or(MtcError::Malformed)?)?;
        if i == 0 && v == 0 {
            return Err(MtcError::Malformed);
        }
        n = n
            .checked_mul(1000)
            .and_then(|n| n.checked_add(v))
            .ok_or(MtcError::Malformed)?;
    }
    n.checked_mul(1000)
        .and_then(|n| n.checked_add(three_digits(last).ok()?))
        .ok_or(MtcError::Malformed)
}

impl TilePath {
    /// Parses `tile/<L>/<N>[.p/<W>]` or `tile/entries/<N>[.p/<W>]`.
    ///
    /// # Errors
    ///
    /// [`MtcError::Malformed`] (any deviation from the canonical form).
    pub fn parse(path: &str) -> Result<Self, MtcError> {
        let rest = path.strip_prefix("tile/").ok_or(MtcError::Malformed)?;
        let segs: Vec<&str> = rest.split('/').collect();
        let (first, tail) = segs.split_first().ok_or(MtcError::Malformed)?;
        let kind = if *first == "entries" {
            TileKind::Entries
        } else {
            let l = parse_decimal(first, 63)?;
            TileKind::Hashes(u8::try_from(l).map_err(|_| MtcError::Malformed)?)
        };
        let partial_at = tail.len().checked_sub(2);
        let (groups, partial) = match partial_at
            .and_then(|i| tail.get(i).map(|s| (i, s)))
            .and_then(|(i, s)| s.strip_suffix(".p").map(|g| (i, g)))
        {
            Some((i, g)) => {
                let w = tail.get(i + 1).ok_or(MtcError::Malformed)?;
                let w = parse_decimal(w, 255)?;
                if w == 0 {
                    return Err(MtcError::Malformed);
                }
                let mut groups: Vec<&str> = tail.get(..i).ok_or(MtcError::Malformed)?.to_vec();
                groups.push(g);
                (
                    groups,
                    Some(u8::try_from(w).map_err(|_| MtcError::Malformed)?),
                )
            }
            None => (tail.to_vec(), None),
        };
        Ok(Self {
            kind,
            index: parse_index(&groups)?,
            partial,
        })
    }

    /// The canonical path (without the prefix).
    #[must_use]
    pub fn to_path(&self) -> String {
        let kind = match self.kind {
            TileKind::Hashes(l) => l.to_string(),
            TileKind::Entries => "entries".to_owned(),
        };
        let mut p = format!("tile/{kind}/{}", encode_index(self.index));
        if let Some(w) = self.partial {
            p.push_str(&format!(".p/{w}"));
        }
        p
    }

    /// Number of hashes or entries in this tile.
    #[must_use]
    pub fn width(&self) -> u64 {
        self.partial.map_or(TILE_WIDTH, u64::from)
    }
}

/// Number of entries one hash of a level-`level` tile covers (256^level),
/// `None` if no tile of that level fits a 2^48-entry log.
fn span(level: u8) -> Option<u64> {
    TILE_WIDTH
        .checked_pow(u32::from(level))
        .filter(|&s| s <= MAX_INDEX)
}

/// First entry and end of the entries covered by `t`, if inside a tree of
/// `size` entries.
fn covered(t: &TilePath, size: u64) -> Option<(u64, u64)> {
    let level = match t.kind {
        TileKind::Hashes(l) => l,
        TileKind::Entries => 0,
    };
    let span = span(level)?;
    let first = t.index.checked_mul(TILE_WIDTH)?;
    let start = first.checked_mul(span)?;
    let end = first.checked_add(t.width())?.checked_mul(span)?;
    (end <= size).then_some((start, end))
}

/// Contents of the Merkle tree tile `t` for the tree of the first `size`
/// entries of `tree` (concatenated hashes).
///
/// # Errors
///
/// [`MtcError::InvalidSubtree`] (not an entry tile, tile beyond `size`, or
/// `size` beyond the tree).
pub fn tile(tree: &MerkleTree, size: u64, t: &TilePath) -> Result<Vec<u8>, MtcError> {
    let TileKind::Hashes(level) = t.kind else {
        return Err(MtcError::InvalidSubtree);
    };
    if size > tree.len() {
        return Err(MtcError::InvalidSubtree);
    }
    let (start, end) = covered(t, size).ok_or(MtcError::InvalidSubtree)?;
    let span = span(level).ok_or(MtcError::InvalidSubtree)?;
    let mut out = Vec::with_capacity(usize::try_from(t.width()).unwrap_or(0) * HASH_LEN);
    let mut s = start;
    while s < end {
        out.extend_from_slice(&tree.hash(s, s + span)?);
        s += span;
    }
    Ok(out)
}

/// Splits a tile into hashes (`tile_width` of them).
///
/// # Errors
///
/// [`MtcError::Malformed`] (length not `width` hashes).
pub fn parse_tile(bytes: &[u8], width: u64) -> Result<Vec<Hash>, MtcError> {
    let n = u64::try_from(bytes.len() / HASH_LEN).map_err(|_| MtcError::Malformed)?;
    if !bytes.len().is_multiple_of(HASH_LEN) || n != width || width > TILE_WIDTH {
        return Err(MtcError::Malformed);
    }
    bytes
        .chunks_exact(HASH_LEN)
        .map(|c| Hash::try_from(c).map_err(|_| MtcError::Malformed))
        .collect()
}

/// Entry bundle `t` for the tree of the first `size` entries.
///
/// # Errors
///
/// [`MtcError::InvalidSubtree`] (not an entry bundle, beyond `size` or the
/// log); [`MtcError::Malformed`] (entry above 65,535 bytes).
pub fn entry_bundle(entries: &[Vec<u8>], size: u64, t: &TilePath) -> Result<Vec<u8>, MtcError> {
    if t.kind != TileKind::Entries {
        return Err(MtcError::InvalidSubtree);
    }
    let len = u64::try_from(entries.len()).map_err(|_| MtcError::InvalidSubtree)?;
    if size > len {
        return Err(MtcError::InvalidSubtree);
    }
    let (start, end) = covered(t, size).ok_or(MtcError::InvalidSubtree)?;
    let range = usize::try_from(start)
        .ok()
        .zip(usize::try_from(end).ok())
        .and_then(|(s, e)| entries.get(s..e))
        .ok_or(MtcError::InvalidSubtree)?;
    let mut out = Vec::new();
    for e in range {
        put_vector(&mut out, e, 2)?;
    }
    Ok(out)
}

/// Splits an entry bundle of `width` entries (monitor side; each entry is
/// to be checked against the level-0 tile with
/// [`super::tree::hash_leaf`]).
///
/// # Errors
///
/// [`MtcError::Malformed`] (truncated, trailing data, wrong count).
pub fn parse_entry_bundle(bytes: &[u8], width: u64) -> Result<Vec<&[u8]>, MtcError> {
    if width > TILE_WIDTH {
        return Err(MtcError::Malformed);
    }
    let mut r = TlsReader::new(bytes);
    let mut out = Vec::new();
    while !r.is_empty() {
        if u64::try_from(out.len()).map_err(|_| MtcError::Malformed)? >= width {
            return Err(MtcError::Malformed);
        }
        out.push(r.vector(2)?);
    }
    if u64::try_from(out.len()).map_err(|_| MtcError::Malformed)? != width {
        return Err(MtcError::Malformed);
    }
    Ok(out)
}

/// Active landmarks document (C2SP `mtc-tlog` v0.2.0 §"Landmarks"):
/// `latest_landmark`, then one line `<tree size> <expiry>` per landmark from
/// the latest down to the first expired one included.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LandmarksDocument {
    /// Number of the latest landmark.
    pub latest: u64,
    /// Landmarks `latest`, `latest - 1`, ... (numbers filled in), the last
    /// one expired.
    pub landmarks: Vec<Landmark>,
}

impl LandmarksDocument {
    /// Document for `seq` at time `now` (seconds since the Epoch): the
    /// active landmarks (expiry after `now`) and the first expired one
    /// (landmark 0 at worst).
    #[must_use]
    pub fn from_sequence(seq: &LandmarkSequence, now: u64) -> Self {
        let mut landmarks = Vec::new();
        for l in seq.landmarks().iter().rev() {
            landmarks.push(*l);
            if l.expiry <= now || l.number == 0 {
                break;
            }
        }
        Self {
            latest: seq.latest().map_or(0, |l| l.number),
            landmarks,
        }
    }

    /// Encoding (every line ends in a newline).
    #[must_use]
    pub fn encode(&self) -> String {
        let mut out = format!("{}\n", self.latest);
        for l in &self.landmarks {
            out.push_str(&format!("{} {}\n", l.tree_size, l.expiry));
        }
        out
    }

    /// Parses a document fetched at time `now`.
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidLandmark`]: syntax (extra whitespace, leading
    /// zeros, missing final newline), values above 2^48 - 1, more lines than
    /// `latest + 1`, tree sizes not strictly decreasing, expiries
    /// increasing, last landmark not expired at `now`, landmark 0 other
    /// than `0 0`.
    pub fn parse(bytes: &[u8], now: u64) -> Result<Self, MtcError> {
        let bad = |_| MtcError::InvalidLandmark;
        let s = core::str::from_utf8(bytes).map_err(|_| MtcError::InvalidLandmark)?;
        let body = s.strip_suffix('\n').ok_or(MtcError::InvalidLandmark)?;
        let mut lines = body.split('\n');
        let latest = parse_decimal(lines.next().ok_or(MtcError::InvalidLandmark)?, MAX_INDEX)
            .map_err(bad)?;
        let mut landmarks: Vec<Landmark> = Vec::new();
        for line in lines {
            if landmarks.len() >= MAX_LANDMARK_LINES {
                return Err(MtcError::InvalidLandmark);
            }
            let i = u64::try_from(landmarks.len()).map_err(|_| MtcError::InvalidLandmark)?;
            let number = latest.checked_sub(i).ok_or(MtcError::InvalidLandmark)?;
            let (size, expiry) = line.split_once(' ').ok_or(MtcError::InvalidLandmark)?;
            let l = Landmark {
                number,
                tree_size: parse_decimal(size, MAX_INDEX).map_err(bad)?,
                expiry: parse_decimal(expiry, u64::MAX).map_err(bad)?,
            };
            let ordered = landmarks
                .last()
                .is_none_or(|p| l.tree_size < p.tree_size && l.expiry <= p.expiry);
            if !ordered || (number == 0 && (l.tree_size != 0 || l.expiry != 0)) {
                return Err(MtcError::InvalidLandmark);
            }
            landmarks.push(l);
        }
        if landmarks.last().is_none_or(|l| l.expiry > now) {
            return Err(MtcError::InvalidLandmark);
        }
        Ok(Self { latest, landmarks })
    }

    /// Landmark subtrees of the landmarks active at `now` (§6.4.1): for
    /// each, its number and two subtrees, computed from the next line's
    /// tree size.
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidLandmark`] (inconsistent document).
    pub fn active_subtrees(&self, now: u64) -> Result<Vec<LandmarkSubtrees>, MtcError> {
        self.landmarks
            .windows(2)
            .filter_map(|w| match w {
                [cur, prev] if cur.expiry > now => Some(
                    covering_subtrees(prev.tree_size, cur.tree_size)
                        .map(|st| (cur.number, st))
                        .map_err(|_| MtcError::InvalidLandmark),
                ),
                _ => None,
            })
            .collect()
    }
}

/// Value of the `id-mtcTlogPrefixURLs` extension
/// (`SEQUENCE SIZE (1..MAX) OF IA5String`), non-critical.
///
/// # Errors
///
/// [`MtcError::Malformed`] (no URL, too many, empty, too long or non-ASCII
/// URL); encoding error.
pub fn prefix_urls_extension(urls: &[&str]) -> Result<OwnedExtension, Error> {
    if urls.is_empty() || urls.len() > MAX_PREFIX_URLS {
        return Err(MtcError::Malformed.into());
    }
    let mut body = Vec::new();
    for u in urls {
        if !valid_url(u.as_bytes()) {
            return Err(MtcError::Malformed.into());
        }
        body.extend_from_slice(&crate::encode_tlv(Tag::IA5_STRING, u.as_bytes())?);
    }
    Ok(OwnedExtension {
        oid: ID_MTC_TLOG_PREFIX_URLS.as_bytes().to_vec(),
        critical: false,
        value: crate::encode_tlv(Tag::SEQUENCE, &body)?,
    })
}

/// A prefix URL: non-empty, bounded, printable ASCII.
fn valid_url(u: &[u8]) -> bool {
    !u.is_empty() && u.len() <= MAX_PREFIX_URL_LEN && u.iter().all(|&c| (0x21..0x7F).contains(&c))
}

/// Parses the value of an `id-mtcTlogPrefixURLs` extension.
///
/// # Errors
///
/// [`MtcError::Malformed`] (DER, empty sequence, bounds, URL characters).
pub fn parse_prefix_urls(value: &[u8]) -> Result<Vec<String>, MtcError> {
    let mut r = Reader::new(value);
    let mut s = r.sequence().map_err(|_| MtcError::Malformed)?;
    r.finish().map_err(|_| MtcError::Malformed)?;
    let mut out = Vec::new();
    while !s.is_empty() {
        if out.len() >= MAX_PREFIX_URLS {
            return Err(MtcError::Malformed);
        }
        let t = s.read(Tag::IA5_STRING).map_err(|_| MtcError::Malformed)?;
        if !valid_url(t.value) {
            return Err(MtcError::Malformed);
        }
        out.push(String::from_utf8(t.value.to_vec()).map_err(|_| MtcError::Malformed)?);
    }
    if out.is_empty() {
        return Err(MtcError::Malformed);
    }
    Ok(out)
}

/// A response to serve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// `Content-Type`.
    pub content_type: &'static str,
    /// Body.
    pub body: Vec<u8>,
    /// Immutable resource (long-lived caching); `false` for the checkpoint
    /// and landmarks, which change.
    pub immutable: bool,
}

/// Why a request is not served.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServeError {
    /// Malformed path (HTTP 400).
    BadRequest,
    /// Unknown log, resource not published (yet), or nothing to serve
    /// (HTTP 404).
    NotFound,
}

impl ServeError {
    /// HTTP status code.
    #[must_use]
    pub const fn status(self) -> u16 {
        match self {
            Self::BadRequest => 400,
            Self::NotFound => 404,
        }
    }
}

/// Serves `path`, relative to a CA prefix URL (`<log number>/checkpoint`,
/// `<log number>/landmarks`, `<log number>/tile/...`), from the state of
/// `ca` at time `now`. No redirect, no I/O; the application adds the
/// caching headers `immutable` calls for.
///
/// # Errors
///
/// [`ServeError`].
pub fn serve(ca: &MtcCa, path: &str, now: u64) -> Result<Response, ServeError> {
    let path = path.strip_prefix('/').unwrap_or(path);
    let (log, rest) = path.split_once('/').ok_or(ServeError::BadRequest)?;
    let log = parse_decimal(log, u64::from(u16::MAX)).map_err(|_| ServeError::BadRequest)?;
    if log != u64::from(ca.log_number()) {
        return Err(ServeError::NotFound);
    }
    let published = ca.latest_checkpoint().map_or(0, |c| c.tree_size);
    match rest {
        "checkpoint" => Ok(Response {
            content_type: CONTENT_TYPE_TEXT,
            body: ca.checkpoint_note().map_err(|_| ServeError::NotFound)?,
            immutable: false,
        }),
        "landmarks" => Ok(Response {
            content_type: CONTENT_TYPE_TEXT,
            body: LandmarksDocument::from_sequence(ca.landmarks(), now)
                .encode()
                .into_bytes(),
            immutable: false,
        }),
        _ => {
            let t = TilePath::parse(rest).map_err(|_| ServeError::BadRequest)?;
            let body = match t.kind {
                TileKind::Hashes(_) => tile(ca.tree(), published, &t),
                TileKind::Entries => entry_bundle(ca.entries(), published, &t),
            }
            .map_err(|_| ServeError::NotFound)?;
            Ok(Response {
                content_type: CONTENT_TYPE_BINARY,
                body,
                immutable: true,
            })
        }
    }
}
