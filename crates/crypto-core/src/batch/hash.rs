//! Batch hashing (decisions.md §1.38): one digest per message, messages
//! spread over the lanes of the multi-buffer kernels.
//!
//! - SHA-256: 16 lanes (`arch::sha256_x16_lanes`, AVX-512F/BW; AVX2: two
//!   passes of 8 lanes), used only where it beats one SHA-NI compression per
//!   block (`arch::sha256_mb_preferred`, `arch::sha256_mb_breakeven`).
//!   aarch64: two messages at a time with the SHA-2 instructions, else NEON.
//! - SHA-384 / SHA-512: 8 lanes (`arch::sha512_x8_lanes`, AVX-512F/BW;
//!   aarch64: two at a time with `SHA512H`).
//! - SHA3-256 / 384 / 512, SHAKE128 / 256: 8 Keccak states
//!   (`arch::keccak_f1600_x8`, AVX-512F, else two times four in AVX2).
//!
//! Each lane carries one message: its blocks (padding included) go through
//! the kernel one per call; a lane whose message ends takes the next one.
//! When fewer lanes than the break-even remain busy, the rest of each busy
//! message is finished with the single-message compression. Digests are
//! byte-identical to [`crate::digest::hash`].

use crate::Error;
use crate::arch;
use crate::digest::sha2::{IV_256, IV_384, IV_512};
use crate::digest::sha3::{DOMAIN_SHA3, DOMAIN_SHAKE};
use crate::digest::{DigestAlgorithm, Hasher};
use crate::sys::{zeroize, zeroize_bytes};

/// Fewest messages for which the SHA-512 8-lane kernel beats one compression
/// per block (x86_64: measured, `benches/batch.rs`; aarch64: see
/// [`arch::SHA512_MB_BREAKEVEN`]).
const SHA512_MIN_LANES: usize = if arch::SHA512_MB_BREAKEVEN > 3 {
    arch::SHA512_MB_BREAKEVEN
} else {
    3
};
/// Fewest messages for which the 8-state Keccak kernel beats single
/// permutations (measured, `benches/batch.rs`).
const KECCAK_MIN_LANES: usize = 3;

/// Hashes every message of `msgs` with `alg`; digest `i` is written to
/// `out[i·out_len .. (i+1)·out_len]`. For a fixed-length hash `out_len` must
/// be its output length; for SHAKE128 / SHAKE256 it is the requested output
/// length. Same bytes as [`crate::digest::hash`] (or the XOF) message by
/// message.
///
/// # Errors
///
/// [`Error::InvalidLength`] if `out_len` is not the digest length of a
/// fixed-length hash, or if `out` is not exactly `msgs.len() · out_len`
/// bytes (nothing is written then).
pub fn hash_many(
    alg: DigestAlgorithm,
    msgs: &[&[u8]],
    out_len: usize,
    out: &mut [u8],
) -> Result<(), Error> {
    if (!alg.is_xof() && out_len != alg.output_len())
        || msgs.len().checked_mul(out_len) != Some(out.len())
    {
        return Err(Error::InvalidLength);
    }
    if out_len == 0 {
        return Ok(());
    }
    match alg {
        DigestAlgorithm::Sha256
            if arch::sha256_mb_preferred() && msgs.len() >= arch::sha256_mb_breakeven() =>
        {
            md_many::<64, 16, u32>(
                msgs,
                out,
                out_len,
                IV_256,
                arch::sha256_mb_breakeven(),
                |s, b| arch::sha256_x16_lanes(arch::sha256_mb(), s, b),
                arch::sha256_compress(),
            );
            Ok(())
        }
        DigestAlgorithm::Sha384 | DigestAlgorithm::Sha512
            if arch::sha512_mb_available() && msgs.len() >= SHA512_MIN_LANES =>
        {
            let iv = if alg == DigestAlgorithm::Sha384 {
                IV_384
            } else {
                IV_512
            };
            md_many::<128, 8, u64>(
                msgs,
                out,
                out_len,
                iv,
                SHA512_MIN_LANES,
                arch::sha512_x8_lanes,
                arch::sha512_compress(),
            );
            Ok(())
        }
        DigestAlgorithm::Sha3_256 if keccak_batch(msgs) => {
            keccak_many::<136>(msgs, out, out_len, DOMAIN_SHA3);
            Ok(())
        }
        DigestAlgorithm::Sha3_384 if keccak_batch(msgs) => {
            keccak_many::<104>(msgs, out, out_len, DOMAIN_SHA3);
            Ok(())
        }
        DigestAlgorithm::Sha3_512 if keccak_batch(msgs) => {
            keccak_many::<72>(msgs, out, out_len, DOMAIN_SHA3);
            Ok(())
        }
        DigestAlgorithm::Shake128 if keccak_batch(msgs) => {
            keccak_many::<168>(msgs, out, out_len, DOMAIN_SHAKE);
            Ok(())
        }
        DigestAlgorithm::Shake256 if keccak_batch(msgs) => {
            keccak_many::<136>(msgs, out, out_len, DOMAIN_SHAKE);
            Ok(())
        }
        _ => {
            for (m, o) in msgs.iter().zip(out.chunks_exact_mut(out_len)) {
                let mut h = Hasher::new(alg);
                h.update(m);
                if alg.is_xof() {
                    h.finalize_xof_into(o)?;
                } else {
                    h.finalize_into(o)?;
                }
            }
            Ok(())
        }
    }
}

/// Is the 8-state Keccak path worth it for `msgs`?
fn keccak_batch(msgs: &[&[u8]]) -> bool {
    msgs.len() >= KECCAK_MIN_LANES && arch::avx2_available()
}

/// Number of padded blocks of a `len`-byte message (Merkle–Damgård, block
/// of `b` bytes, length field of `b / 8` bytes).
fn md_blocks(len: usize, b: usize) -> usize {
    (len + 1 + b / 8).div_ceil(b)
}

/// Block `i` of the padded message `data` (FIPS 180-4 §5.1: `0x80`, zeros,
/// big-endian bit length in the last `B / 8` bytes) into `out`.
fn md_block<const B: usize>(data: &[u8], i: usize, out: &mut [u8; B]) {
    let start = i * B;
    if let Some(full) = data.get(start..start + B) {
        out.copy_from_slice(full);
        return;
    }
    out.fill(0);
    let rem = data.get(start..).unwrap_or(&[]);
    crate::util::copy_at(out, 0, rem);
    if let Some(at) = data.len().checked_sub(start)
        && let Some(b) = out.get_mut(at)
    {
        *b = 0x80;
    }
    if i + 1 == md_blocks(data.len(), B) {
        let bits = (data.len() as u128) << 3;
        let be = bits.to_be_bytes();
        let lf = B / 8;
        crate::util::copy_at(out, B - lf, be.get(16 - lf..).unwrap_or(&[]));
    }
}

/// Word of a Merkle–Damgård state (`u32` for SHA-256, `u64` for SHA-512).
trait MdWord: Copy + Default {
    /// Appends the big-endian bytes of `self` to `out` (prefix written).
    fn write_be(self, out: &mut [u8]) -> usize;
}

impl MdWord for u32 {
    fn write_be(self, out: &mut [u8]) -> usize {
        crate::util::copy_at(out, 0, &self.to_be_bytes())
    }
}

impl MdWord for u64 {
    fn write_be(self, out: &mut [u8]) -> usize {
        crate::util::copy_at(out, 0, &self.to_be_bytes())
    }
}

/// Digest bytes of `state` (big-endian words, truncated to `out.len()`).
fn md_digest<W: MdWord>(state: &[W; 8], out: &mut [u8]) {
    let mut at = 0;
    for w in state {
        let n = w.write_be(out.get_mut(at..).unwrap_or_default());
        at += n;
    }
}

/// One lane of the scheduler: message index, next block, block count.
#[derive(Clone, Copy)]
struct Lane {
    /// Index of the message in the batch.
    msg: usize,
    /// Next block to absorb.
    blk: usize,
    /// Padded block count.
    nblk: usize,
}

/// Merkle–Damgård batch over `L` lanes of `B`-byte blocks: `kernel` does
/// one block per lane, `single` finishes a message alone once fewer than
/// `min_active` lanes are busy.
#[allow(clippy::too_many_arguments)]
fn md_many<const B: usize, const L: usize, W: MdWord>(
    msgs: &[&[u8]],
    out: &mut [u8],
    out_len: usize,
    iv: [W; 8],
    min_active: usize,
    kernel: impl Fn(&mut [[W; 8]; L], &[[u8; B]; L]),
    single: fn(&mut [W; 8], &[[u8; B]]),
) {
    let mut lanes: [Option<Lane>; L] = [None; L];
    let mut st = [iv; L];
    let mut blocks = [[0u8; B]; L];
    let mut next = 0;
    loop {
        for (slot, s) in lanes.iter_mut().zip(st.iter_mut()) {
            if slot.is_none()
                && let Some(m) = msgs.get(next)
            {
                *slot = Some(Lane {
                    msg: next,
                    blk: 0,
                    nblk: md_blocks(m.len(), B),
                });
                *s = iv;
                next += 1;
            }
        }
        let active = lanes.iter().flatten().count();
        if active == 0 {
            break;
        }
        if active < min_active {
            let mut blk = [0u8; B];
            for (slot, s) in lanes.iter().zip(st.iter_mut()) {
                if let Some(lane) = slot {
                    let data = msgs.get(lane.msg).copied().unwrap_or(&[]);
                    for i in lane.blk..lane.nblk {
                        md_block(data, i, &mut blk);
                        single(s, core::slice::from_ref(&blk));
                    }
                    let at = lane.msg * out_len;
                    md_digest(s, out.get_mut(at..at + out_len).unwrap_or_default());
                }
            }
            zeroize_bytes(&mut blk);
            break;
        }
        for (slot, b) in lanes.iter().zip(blocks.iter_mut()) {
            if let Some(lane) = slot {
                md_block(msgs.get(lane.msg).copied().unwrap_or(&[]), lane.blk, b);
            }
        }
        kernel(&mut st, &blocks);
        for (slot, s) in lanes.iter_mut().zip(st.iter()) {
            if let Some(lane) = slot {
                lane.blk += 1;
                if lane.blk == lane.nblk {
                    let at = lane.msg * out_len;
                    md_digest(s, out.get_mut(at..at + out_len).unwrap_or_default());
                    *slot = None;
                }
            }
        }
    }
    zeroize_bytes(blocks.as_flattened_mut());
    zeroize(&mut st);
}

/// Block `i` of the Keccak-padded message `data` (rate `R`, domain byte
/// `domain`, final bit `0x80`) into `out`.
fn keccak_block<const R: usize>(data: &[u8], i: usize, domain: u8, out: &mut [u8; R]) {
    let start = i * R;
    if let Some(full) = data.get(start..start + R) {
        out.copy_from_slice(full);
        return;
    }
    out.fill(0);
    let rem = data.get(start..).unwrap_or(&[]);
    crate::util::copy_at(out, 0, rem);
    if let Some(b) = out.get_mut(rem.len()) {
        *b ^= domain;
    }
    if let Some(b) = out.last_mut() {
        *b ^= 0x80;
    }
}

/// Squeezes `out.len()` bytes from the permuted state `a` (rate `R`):
/// further permutations with the single-state function.
fn keccak_squeeze<const R: usize>(a: &mut [u64; 25], out: &mut [u8]) {
    let mut chunks = out.chunks_mut(R).peekable();
    while let Some(chunk) = chunks.next() {
        for (dst, w) in chunk.chunks_mut(8).zip(a.iter()) {
            let b = w.to_le_bytes();
            crate::util::copy_at(dst, 0, &b);
        }
        if chunks.peek().is_some() {
            arch::keccak_f1600(a);
        }
    }
}

/// Keccak batch over 8 lanes (rate `R`): one block per lane per
/// `keccak_f1600_x8` call.
fn keccak_many<const R: usize>(msgs: &[&[u8]], out: &mut [u8], out_len: usize, domain: u8) {
    let mut lanes: [Option<Lane>; 8] = [None; 8];
    // `st[j][l]` = word `j` of lane `l`.
    let mut st = [[0u64; 8]; 25];
    let mut blk = [0u8; R];
    let mut one = [0u64; 25];
    let mut next = 0;
    loop {
        for (l, slot) in lanes.iter_mut().enumerate() {
            if slot.is_none()
                && let Some(m) = msgs.get(next)
            {
                *slot = Some(Lane {
                    msg: next,
                    blk: 0,
                    nblk: m.len() / R + 1,
                });
                for w in st.iter_mut() {
                    if let Some(x) = w.get_mut(l) {
                        *x = 0;
                    }
                }
                next += 1;
            }
        }
        let active = lanes.iter().flatten().count();
        if active == 0 {
            break;
        }
        if active < KECCAK_MIN_LANES {
            for (l, slot) in lanes.iter().enumerate() {
                if let Some(lane) = slot {
                    for (o, w) in one.iter_mut().zip(&st) {
                        *o = w.get(l).copied().unwrap_or(0);
                    }
                    let data = msgs.get(lane.msg).copied().unwrap_or(&[]);
                    for i in lane.blk..lane.nblk {
                        keccak_block(data, i, domain, &mut blk);
                        for (o, c) in one.iter_mut().zip(blk.as_chunks::<8>().0) {
                            *o ^= u64::from_le_bytes(*c);
                        }
                        arch::keccak_f1600(&mut one);
                    }
                    let at = lane.msg * out_len;
                    keccak_squeeze::<R>(
                        &mut one,
                        out.get_mut(at..at + out_len).unwrap_or_default(),
                    );
                }
            }
            break;
        }
        for (l, slot) in lanes.iter().enumerate() {
            if let Some(lane) = slot {
                keccak_block(
                    msgs.get(lane.msg).copied().unwrap_or(&[]),
                    lane.blk,
                    domain,
                    &mut blk,
                );
                for (w, c) in st.iter_mut().zip(blk.as_chunks::<8>().0) {
                    if let Some(x) = w.get_mut(l) {
                        *x ^= u64::from_le_bytes(*c);
                    }
                }
            }
        }
        arch::keccak_f1600_x8(&mut st);
        for (l, slot) in lanes.iter_mut().enumerate() {
            if let Some(lane) = slot {
                lane.blk += 1;
                if lane.blk == lane.nblk {
                    for (o, w) in one.iter_mut().zip(&st) {
                        *o = w.get(l).copied().unwrap_or(0);
                    }
                    let at = lane.msg * out_len;
                    keccak_squeeze::<R>(
                        &mut one,
                        out.get_mut(at..at + out_len).unwrap_or_default(),
                    );
                    *slot = None;
                }
            }
        }
    }
    zeroize(st.as_flattened_mut());
    zeroize(&mut one);
    zeroize_bytes(&mut blk);
}
