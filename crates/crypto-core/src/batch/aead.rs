//! Batch AEAD sealing and opening (decisions.md §1.38).
//!
//! **ChaCha20-Poly1305**: the keystream blocks that the single-message path
//! computes one at a time (the Poly1305 one-time key of block 0, and the
//! tail of each message beyond its last full group of 8 or 16 blocks) are
//! gathered across messages and computed 16 (AVX-512) or 8 (AVX2) at once,
//! one independent state per lane (`arch::chacha20_blocks_multi`). Groups of
//! full blocks keep the single-message vector kernel, and Poly1305 runs per
//! message (its IFMA path is already 8 blocks wide).
//!
//! **AES-GCM**: per message, as the single path (the stitched VAES /
//! VPCLMULQDQ loop already keeps 16 blocks in flight); the batch only
//! amortises the self-test gate and the dispatch.
//!
//! Opening: every tag is verified in constant time (`ct::eq`) before the
//! matching buffer is decrypted; a failed item keeps its ciphertext and
//! does not affect the others. Keystream blocks and one-time keys are wiped
//! after use.

use crate::Error;
use crate::aead::{AesGcm, ChaCha20Poly1305};
use crate::arch::{self, ChaChaImpl, Poly1305Impl};
use crate::cipher::chacha20::initial_state;
use crate::selftest::{Family, gate};
use crate::sys::zeroize;

/// One message to seal: key context, nonce, associated data, and the buffer
/// encrypted in place.
pub struct SealItem<'a, K> {
    /// Key context of this message (several items may share one).
    pub key: &'a K,
    /// Nonce (12 bytes for ChaCha20-Poly1305; non-empty for AES-GCM).
    pub nonce: &'a [u8],
    /// Associated data.
    pub aad: &'a [u8],
    /// Plaintext, replaced by the ciphertext.
    pub buf: &'a mut [u8],
}

/// One message to open: key context, nonce, associated data, the buffer
/// decrypted in place once its tag is verified, and the received tag.
pub struct OpenItem<'a, K> {
    /// Key context of this message (several items may share one).
    pub key: &'a K,
    /// Nonce (12 bytes for ChaCha20-Poly1305; non-empty for AES-GCM).
    pub nonce: &'a [u8],
    /// Associated data.
    pub aad: &'a [u8],
    /// Ciphertext, replaced by the plaintext only if the tag is valid.
    pub buf: &'a mut [u8],
    /// Received tag (16 bytes for ChaCha20-Poly1305; 12 to 16 for AES-GCM).
    pub tag: &'a [u8],
}

impl<K> core::fmt::Debug for SealItem<'_, K> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SealItem")
            .field("nonce_len", &self.nonce.len())
            .field("aad_len", &self.aad.len())
            .field("len", &self.buf.len())
            .finish_non_exhaustive()
    }
}

impl<K> core::fmt::Debug for OpenItem<'_, K> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OpenItem")
            .field("nonce_len", &self.nonce.len())
            .field("aad_len", &self.aad.len())
            .field("len", &self.buf.len())
            .finish_non_exhaustive()
    }
}

/// Fewest messages for which gathering ChaCha20 blocks across messages
/// beats the single path (measured, `benches/batch.rs`: with two messages
/// the multi-lane kernel already replaces two scalar block-0 computations).
const CHACHA_MIN_ITEMS: usize = 2;

/// ChaCha20 blocks waiting for a multi-lane call: the state of each block
/// and the bytes it encrypts (at most 64).
struct BlockQueue<'b> {
    /// Selected vector implementation.
    imp: ChaChaImpl,
    /// Lanes per call (8 or 16).
    lanes: usize,
    /// States of the pending blocks (secret: key words; wiped).
    states: [[u32; 16]; 16],
    /// Destinations of the pending blocks (same order as `states`).
    dst: Vec<&'b mut [u8]>,
}

impl<'b> BlockQueue<'b> {
    /// Empty queue for `imp` (which has a multi-lane kernel).
    fn new(imp: ChaChaImpl) -> Self {
        let lanes = arch::chacha20_multi_lanes(imp).clamp(1, 16);
        Self {
            imp,
            lanes,
            states: [[0; 16]; 16],
            dst: Vec::with_capacity(lanes),
        }
    }

    /// Queues the block of `state` for `dst` (at most 64 bytes); runs the
    /// kernel when every lane is taken.
    fn push(&mut self, state: &[u32; 16], dst: &'b mut [u8]) {
        if let Some(s) = self.states.get_mut(self.dst.len()) {
            *s = *state;
            self.dst.push(dst);
        }
        if self.dst.len() >= self.lanes {
            self.flush();
        }
    }

    /// Computes and XORs the pending blocks.
    fn flush(&mut self) {
        let n = self.dst.len();
        if n == 0 {
            return;
        }
        let mut ks = [[0u8; 64]; 16];
        let states = self.states.get(..n).unwrap_or(&[]);
        if !arch::chacha20_blocks_multi(self.imp, states, &mut ks) {
            for (k, st) in ks.iter_mut().zip(states) {
                *k = crate::cipher::chacha20::block(st);
            }
        }
        for (d, k) in self.dst.drain(..).zip(&ks) {
            for (b, x) in d.iter_mut().zip(k) {
                *b ^= x;
            }
        }
        zeroize(ks.as_flattened_mut());
        zeroize(self.states.as_flattened_mut());
    }
}

impl Drop for BlockQueue<'_> {
    fn drop(&mut self) {
        self.flush();
    }
}

/// Encrypts or decrypts `buf` with the ChaCha20 keystream of `key` /
/// `nonce` from counter 1: groups of full blocks with the single-message
/// kernel, the remaining blocks through `queue`.
fn chacha_xor<'b>(queue: &mut BlockQueue<'b>, key: &[u8; 32], nonce: &[u8; 12], buf: &'b mut [u8]) {
    let mut state = initial_state(key, 1, nonce);
    let n = arch::chacha20_xor_hw(queue.imp, &state, buf);
    let rest = buf.get_mut(64 * n..).unwrap_or_default();
    let mut ctr = state[12].wrapping_add(n as u32);
    for chunk in rest.chunks_mut(64) {
        state[12] = ctr;
        queue.push(&state, chunk);
        ctr = ctr.wrapping_add(1);
    }
    zeroize(&mut state);
}

/// Poly1305 one-time keys (first 32 bytes of block 0) of the messages
/// `(index, key, nonce)`, computed `lanes` at a time; `otks[index]` receives
/// the key of that message.
fn one_time_keys(imp: ChaChaImpl, jobs: &[(usize, &[u8; 32], [u8; 12])], otks: &mut [[u8; 32]]) {
    let lanes = arch::chacha20_multi_lanes(imp).clamp(1, 16);
    for chunk in jobs.chunks(lanes) {
        let mut states = [[0u32; 16]; 16];
        for (s, (_, k, n)) in states.iter_mut().zip(chunk) {
            *s = initial_state(k, 0, n);
        }
        let states_used = states.get(..chunk.len()).unwrap_or(&[]);
        let mut ks = [[0u8; 64]; 16];
        if !arch::chacha20_blocks_multi(imp, states_used, &mut ks) {
            for (k, st) in ks.iter_mut().zip(states_used) {
                *k = crate::cipher::chacha20::block(st);
            }
        }
        for ((i, _, _), k) in chunk.iter().zip(&ks) {
            if let Some(o) = otks.get_mut(*i) {
                crate::util::copy_at(o, 0, k);
            }
        }
        zeroize(ks.as_flattened_mut());
        zeroize(states.as_flattened_mut());
    }
}

/// Longest message (in Poly1305 blocks: AAD, ciphertext, lengths) sent to
/// the 8-lane Poly1305 kernel; longer ones keep the single-message path,
/// whose IFMA kernel is already 8 blocks wide (measured, `benches/batch.rs`).
const POLY_SHORT_MAX: usize = 34;
/// Fewest short messages for which the 8-lane Poly1305 kernel pays off.
const POLY_MIN_LANES: usize = 3;
/// Most Horner steps per kernel call (stack buffers of the block words).
const POLY_STEPS: usize = 32;

/// Poly1305 block count of the AEAD input `AAD ‖ pad ‖ C ‖ pad ‖ lengths`.
fn mac_blocks(aad: &[u8], ct: &[u8]) -> usize {
    aad.len().div_ceil(16) + ct.len().div_ceil(16) + 1
}

/// Little-endian words of block `b` of the AEAD Poly1305 input (every block
/// is full: the padding is part of the construction). AAD, ciphertext and
/// lengths are public: nothing to wipe.
#[inline]
fn mac_block(aad: &[u8], ct: &[u8], b: usize) -> (u64, u64) {
    let na = aad.len().div_ceil(16);
    let nc = ct.len().div_ceil(16);
    let (src, at) = if b < na {
        (aad, 16 * b)
    } else if b < na + nc {
        (ct, 16 * (b - na))
    } else {
        return (aad.len() as u64, ct.len() as u64);
    };
    let words = |x: &[u8; 16]| {
        let (w, _) = x.as_chunks::<8>();
        match w {
            [a, c] => (u64::from_le_bytes(*a), u64::from_le_bytes(*c)),
            _ => (0, 0),
        }
    };
    if let Some(full) = src.get(at..at + 16).and_then(|x| <&[u8; 16]>::try_from(x).ok()) {
        return words(full);
    }
    let mut blk = [0u8; 16];
    crate::util::copy_at(&mut blk, 0, src.get(at..).unwrap_or(&[]));
    words(&blk)
}

/// One message whose tag is computed: one-time key, AAD, ciphertext.
type MacJob<'j> = (&'j [u8; 32], &'j [u8], &'j [u8]);

/// Poly1305 tags (RFC 8439 §2.8 construction) of `jobs`: short messages
/// eight at a time through the multi-lane kernel (one message per lane, a
/// free lane takes the next message), the others one by one. Same tags as
/// [`ChaCha20Poly1305::mac_with_otk`].
fn macs(jobs: &[MacJob<'_>]) -> Vec<[u8; 16]> {
    let mut tags = vec![[0u8; 16]; jobs.len()];
    let imp = arch::poly1305_impl();
    let short: Vec<usize> = (0..jobs.len())
        .filter(|&i| {
            jobs.get(i)
                .is_some_and(|(_, a, c)| mac_blocks(a, c) <= POLY_SHORT_MAX)
        })
        .collect();
    let multi = imp != Poly1305Impl::Portable && short.len() >= POLY_MIN_LANES;
    for (i, ((k, a, c), t)) in jobs.iter().zip(tags.iter_mut()).enumerate() {
        if !(multi && short.binary_search(&i).is_ok()) {
            *t = ChaCha20Poly1305::mac_with_otk(k, a, c);
        }
    }
    if multi {
        macs_multi(imp, jobs, &short, &mut tags);
    }
    tags
}

/// Scheduler of the 8-lane Poly1305 kernel over the messages `jobs[i]`,
/// `i` in `order`; writes `tags[i]`.
fn macs_multi(imp: Poly1305Impl, jobs: &[MacJob<'_>], order: &[usize], tags: &mut [[u8; 16]]) {
    /// One busy lane: message index, next block, block count.
    #[derive(Clone, Copy)]
    struct Lane {
        /// Index in `jobs`.
        job: usize,
        /// Next block.
        blk: usize,
        /// Block count.
        nblk: usize,
    }
    let mut lanes: [Option<Lane>; 8] = [None; 8];
    let mut h = [[0u64; 8]; 3];
    let mut r = [[0u64; 8]; 5];
    let mut pads = [[0u64; 2]; 8];
    let mut lo = [[0u64; 8]; POLY_STEPS];
    let mut hi = [[0u64; 8]; POLY_STEPS];
    let mut queue = order.iter();
    loop {
        for (l, slot) in lanes.iter_mut().enumerate() {
            if slot.is_some() {
                continue;
            }
            let Some(&j) = queue.next() else { break };
            let Some((k, a, c)) = jobs.get(j) else {
                continue;
            };
            let (mut rl, pad) = crate::mac::poly1305_key_limbs(k);
            for (row, v) in r.iter_mut().zip(rl) {
                if let Some(x) = row.get_mut(l) {
                    *x = v;
                }
            }
            for row in h.iter_mut() {
                if let Some(x) = row.get_mut(l) {
                    *x = 0;
                }
            }
            if let Some(p) = pads.get_mut(l) {
                *p = pad;
            }
            zeroize(&mut rl);
            *slot = Some(Lane {
                job: j,
                blk: 0,
                nblk: mac_blocks(a, c),
            });
        }
        let Some(steps) = lanes.iter().flatten().map(|ln| ln.nblk - ln.blk).min() else {
            break;
        };
        let steps = steps.min(POLY_STEPS);
        let mut mask = 0u8;
        for (l, slot) in lanes.iter().enumerate() {
            let Some(ln) = slot else { continue };
            mask |= 1 << l;
            let (_, a, c) = jobs.get(ln.job).copied().unwrap_or((&[0; 32], &[], &[]));
            for (s, (lw, hw)) in lo.iter_mut().zip(hi.iter_mut()).take(steps).enumerate() {
                let (x, y) = mac_block(a, c, ln.blk + s);
                if let (Some(p), Some(q)) = (lw.get_mut(l), hw.get_mut(l)) {
                    *p = x;
                    *q = y;
                }
            }
        }
        let active = [mask; POLY_STEPS];
        let (lo_s, hi_s) = (lo.get(..steps).unwrap_or(&[]), hi.get(..steps).unwrap_or(&[]));
        let act = active.get(..steps).unwrap_or(&[]);
        if !arch::poly1305_multi_steps(imp, &mut h, &r, lo_s, hi_s, act) {
            break;
        }
        for (l, slot) in lanes.iter_mut().enumerate() {
            let Some(ln) = slot else { continue };
            ln.blk += steps;
            if ln.blk >= ln.nblk {
                let limbs: [u64; 3] =
                    core::array::from_fn(|k| h.get(k).and_then(|row| row.get(l)).copied().unwrap_or(0));
                let pad = pads.get(l).copied().unwrap_or_default();
                if let Some(t) = tags.get_mut(ln.job) {
                    *t = crate::mac::poly1305_tag_from_limbs(limbs, pad);
                }
                *slot = None;
            }
        }
    }
    zeroize(h.as_flattened_mut());
    zeroize(r.as_flattened_mut());
    zeroize(pads.as_flattened_mut());
    zeroize(lo.as_flattened_mut());
    zeroize(hi.as_flattened_mut());
}

/// 12-byte nonce of a ChaCha20-Poly1305 item, and the RFC 8439 length bound.
fn chacha_params(nonce: &[u8], len: usize) -> Result<[u8; 12], Error> {
    let n: [u8; 12] = nonce.try_into().map_err(|_| Error::InvalidLength)?;
    ChaCha20Poly1305::check_len_batch(len)?;
    Ok(n)
}

/// Seals every item (ChaCha20-Poly1305, RFC 8439); returns one result per
/// item, in order: the 16-byte tag, or the item's own error.
///
/// Same ciphertexts and tags as [`ChaCha20Poly1305::seal_in_place`] item by
/// item.
///
/// # Errors (per item)
///
/// [`Error::InvalidLength`] for a nonce that is not 12 bytes or a message
/// over the RFC limit (that item's buffer is left untouched);
/// [`Error::SelfTestFailed`] for every item if the AEAD self-tests failed.
pub fn chacha20poly1305_seal_many(
    items: &mut [SealItem<'_, ChaCha20Poly1305>],
) -> Vec<Result<[u8; 16], Error>> {
    if let Err(e) = gate(Family::Aead) {
        return items.iter().map(|_| Err(e)).collect();
    }
    let imp = arch::chacha_impl();
    if arch::chacha20_multi_lanes(imp) == 0 || items.len() < CHACHA_MIN_ITEMS {
        return items
            .iter_mut()
            .map(|it| match chacha_params(it.nonce, it.buf.len()) {
                Ok(n) => it.key.seal_in_place(&n, it.aad, it.buf),
                Err(e) => Err(e),
            })
            .collect();
    }
    let params: Vec<Result<[u8; 12], Error>> = items
        .iter()
        .map(|it| chacha_params(it.nonce, it.buf.len()))
        .collect();
    let jobs: Vec<(usize, &[u8; 32], [u8; 12])> = items
        .iter()
        .zip(&params)
        .enumerate()
        .filter_map(|(i, (it, p))| p.as_ref().ok().map(|n| (i, it.key.key_bytes(), *n)))
        .collect();
    let mut otks = vec![[0u8; 32]; items.len()];
    one_time_keys(imp, &jobs, &mut otks);
    drop(jobs);
    {
        let mut queue = BlockQueue::new(imp);
        for (it, p) in items.iter_mut().zip(&params) {
            if let Ok(n) = p {
                chacha_xor(&mut queue, it.key.key_bytes(), n, &mut *it.buf);
            }
        }
        queue.flush();
    }
    let jobs: Vec<MacJob<'_>> = items
        .iter()
        .zip(&params)
        .zip(&otks)
        .filter(|((_, p), _)| p.is_ok())
        .map(|((it, _), k)| (k, &*it.aad, &*it.buf))
        .collect();
    let mut tags = macs(&jobs).into_iter();
    drop(jobs);
    let out = params
        .into_iter()
        .map(|p| p.and_then(|_| tags.next().ok_or(Error::InvalidLength)))
        .collect();
    zeroize(otks.as_flattened_mut());
    out
}

/// Verifies and opens every item (ChaCha20-Poly1305, RFC 8439); returns one
/// result per item, in order.
///
/// Each tag is compared in constant time before its buffer is decrypted; an
/// item whose tag is wrong keeps its ciphertext and fails alone. Same
/// plaintexts and verdicts as [`ChaCha20Poly1305::open_in_place`] item by
/// item.
///
/// # Errors (per item)
///
/// [`Error::VerificationFailed`] for a wrong tag; [`Error::InvalidLength`]
/// for a nonce that is not 12 bytes, a tag that is not 16 bytes or a
/// message over the RFC limit; [`Error::SelfTestFailed`] for every item if
/// the AEAD self-tests failed.
pub fn chacha20poly1305_open_many(
    items: &mut [OpenItem<'_, ChaCha20Poly1305>],
) -> Vec<Result<(), Error>> {
    if let Err(e) = gate(Family::Aead) {
        return items.iter().map(|_| Err(e)).collect();
    }
    let imp = arch::chacha_impl();
    let tag_of =
        |t: &[u8]| -> Result<[u8; 16], Error> { t.try_into().map_err(|_| Error::InvalidLength) };
    if arch::chacha20_multi_lanes(imp) == 0 || items.len() < CHACHA_MIN_ITEMS {
        return items
            .iter_mut()
            .map(|it| {
                let n = chacha_params(it.nonce, it.buf.len())?;
                let t = tag_of(it.tag)?;
                it.key.open_in_place(&n, it.aad, it.buf, &t)
            })
            .collect();
    }
    let params: Vec<Result<[u8; 12], Error>> = items
        .iter()
        .map(|it| {
            let n = chacha_params(it.nonce, it.buf.len())?;
            tag_of(it.tag)?;
            Ok(n)
        })
        .collect();
    let jobs: Vec<(usize, &[u8; 32], [u8; 12])> = items
        .iter()
        .zip(&params)
        .enumerate()
        .filter_map(|(i, (it, p))| p.as_ref().ok().map(|n| (i, it.key.key_bytes(), *n)))
        .collect();
    let mut otks = vec![[0u8; 32]; items.len()];
    one_time_keys(imp, &jobs, &mut otks);
    drop(jobs);
    // Tags first, in constant time; only verified items are decrypted.
    let jobs: Vec<MacJob<'_>> = items
        .iter()
        .zip(&params)
        .zip(&otks)
        .filter(|((_, p), _)| p.is_ok())
        .map(|((it, _), k)| (k, &*it.aad, &*it.buf))
        .collect();
    let mut expected = macs(&jobs);
    drop(jobs);
    let mut exp = expected.iter();
    let verdicts: Vec<Result<[u8; 12], Error>> = items
        .iter()
        .zip(params)
        .map(|(it, p)| {
            let n = p?;
            let e = exp.next().ok_or(Error::InvalidLength)?;
            if crate::ct::eq(e, it.tag) {
                Ok(n)
            } else {
                Err(Error::VerificationFailed)
            }
        })
        .collect();
    zeroize(otks.as_flattened_mut());
    zeroize(expected.as_flattened_mut());
    {
        let mut queue = BlockQueue::new(imp);
        for (it, v) in items.iter_mut().zip(&verdicts) {
            if let Ok(n) = v {
                chacha_xor(&mut queue, it.key.key_bytes(), n, &mut *it.buf);
            }
        }
        queue.flush();
    }
    verdicts.into_iter().map(|v| v.map(|_| ())).collect()
}

/// Seals every item (AES-GCM, SP 800-38D); returns one result per item, in
/// order: the full 16-byte tag, or the item's own error. Same output as
/// [`AesGcm::seal_in_place`] item by item.
///
/// # Errors (per item)
///
/// [`Error::InvalidLength`] for an empty nonce or a message over the
/// SP 800-38D limit; [`Error::SelfTestFailed`] for every item if the AEAD
/// self-tests failed.
pub fn aes_gcm_seal_many(items: &mut [SealItem<'_, AesGcm>]) -> Vec<Result<[u8; 16], Error>> {
    if let Err(e) = gate(Family::Aead) {
        return items.iter().map(|_| Err(e)).collect();
    }
    items
        .iter_mut()
        .map(|it| it.key.seal_in_place(it.nonce, it.aad, it.buf))
        .collect()
}

/// Verifies and opens every item (AES-GCM, SP 800-38D); returns one result
/// per item, in order. Each tag ([`crate::aead::GCM_MIN_TAG_LEN`] to 16 bytes) is
/// compared in constant time before its buffer is decrypted; a failed item
/// keeps its ciphertext. Same verdicts and plaintexts as
/// [`AesGcm::open_in_place`] item by item.
///
/// # Errors (per item)
///
/// [`Error::VerificationFailed`] for a wrong tag; [`Error::InvalidLength`]
/// for an empty nonce, a tag out of bounds or a message too long;
/// [`Error::SelfTestFailed`] for every item if the AEAD self-tests failed.
pub fn aes_gcm_open_many(items: &mut [OpenItem<'_, AesGcm>]) -> Vec<Result<(), Error>> {
    if let Err(e) = gate(Family::Aead) {
        return items.iter().map(|_| Err(e)).collect();
    }
    items
        .iter_mut()
        .map(|it| it.key.open_in_place(it.nonce, it.aad, it.buf, it.tag))
        .collect()
}
