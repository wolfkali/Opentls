//! Argon2d, Argon2i, Argon2id (RFC 9106), versions 0x10 and 0x13, with the
//! bounds of OpenSSL's default provider.
//!
//! # Memory and parallelism (DOD, no `unsafe`)
//!
//! The matrix is stored **slice by slice**: `mem[s]` holds, for slice
//! `s ∈ 0..4`, the segments of all lanes end to end. During slice `s`, each
//! lane writes only its own segment of `mem[s]` and reads, from other lanes,
//! only the other three slices (algorithm rule). Splitting with
//! `split_at_mut` thus gives each thread a disjoint `&mut` and shared `&`s:
//! parallelism via `std::thread::scope`, checked by the compiler.
//!
//! Implementation choice (§1.7): RFC 9106 reference (the authors'
//! `fill_segment`, `index_alpha`), safe parallelism by splitting memory.
//! Compression `G` in AVX2 if available (`arch::x86_64::argon2_avx2`, layout
//! of the authors' optimized code), otherwise portable
//! ([`fill_block_portable`]), bit-for-bit identical
//! (`tests::fill_block_avx2_matches_portable`). An AVX-512VL variant
//! (`VPRORQ`) measured no gain: computation is then memory-bound.
//!
//! Tests: `tests/kdf_oracles.rs` (`argon2_rfc_vectors`,
//! `argon2_matches_openssl`).

mod blake2b;
mod blake2b_compress;

use crate::Error;
use crate::secret::{Wiped, WipedVec};
use crate::util::SliceExt;
use blake2b::Blake2b;

/// Argon2 variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Argon2Variant {
    /// Data-dependent memory access.
    Argon2d = 0,
    /// Data-independent memory access.
    Argon2i = 1,
    /// Hybrid (recommended by RFC 9106).
    Argon2id = 2,
}

/// Argon2 parameters (OpenSSL parameter names in parentheses).
#[derive(Clone, Copy)]
pub struct Argon2Params<'a> {
    /// Variant (`ARGON2D`, `ARGON2I`, `ARGON2ID`).
    pub variant: Argon2Variant,
    /// Password (`pass`).
    pub password: &'a [u8],
    /// Salt (`salt`), at least 8 bytes.
    pub salt: &'a [u8],
    /// Optional secret, "pepper" (`secret`).
    pub secret: &'a [u8],
    /// Associated data (`ad`).
    pub ad: &'a [u8],
    /// Number of passes (`iter`), ≥ 1.
    pub iterations: u32,
    /// Memory in 1 KiB blocks (`memcost`), ≥ 8 × `lanes`.
    pub memory_kib: u32,
    /// Number of lanes (`lanes`), 1 ..= 2²⁴ − 1.
    pub lanes: u32,
    /// Threads (`threads`), capped at `lanes`; does not affect the result.
    pub threads: u32,
    /// Version (`version`): 0x10 or 0x13.
    pub version: u32,
}

/// Redacted `Debug`: password and secret never printed (lengths only).
impl core::fmt::Debug for Argon2Params<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Argon2Params")
            .field("variant", &self.variant)
            .field("password_len", &self.password.len())
            .field("salt", &self.salt)
            .field("secret_len", &self.secret.len())
            .field("ad", &self.ad)
            .field("iterations", &self.iterations)
            .field("memory_kib", &self.memory_kib)
            .field("lanes", &self.lanes)
            .field("threads", &self.threads)
            .field("version", &self.version)
            .finish()
    }
}

impl<'a> Argon2Params<'a> {
    /// OpenSSL defaults: `iter = 3`, `memcost = 8`, `lanes = 1`, `threads = 1`,
    /// version 0x13, no secret or associated data.
    #[must_use]
    pub fn new(variant: Argon2Variant, password: &'a [u8], salt: &'a [u8]) -> Self {
        Self {
            variant,
            password,
            salt,
            secret: &[],
            ad: &[],
            iterations: 3,
            memory_kib: 8,
            lanes: 1,
            threads: 1,
            version: 0x13,
        }
    }
}

/// Largest memory cost accepted, in KiB: 4 GiB (2²² blocks), twice the
/// first recommended RFC 9106 §4 setting. A larger request is refused with
/// [`Error::InvalidParameter`] instead of exhausting the host (the memory
/// cost may come from an untrusted encoded hash or C caller).
pub const MAX_MEMORY_KIB: u32 = 1 << 22;

/// Slices per pass (RFC 9106 §3.4).
const SYNC_POINTS: usize = 4;
/// 64-bit words per 1 KiB block.
const QWORDS: usize = 128;
/// 1 KiB Argon2 block (128 words, RFC 9106 §3.1).
type Block = [u64; QWORDS];

/// `x + y + 2·lo(x)·lo(y)` (BlaMka, RFC 9106 §3.6).
#[inline(always)]
fn bla_mka(x: u64, y: u64) -> u64 {
    let m = (x & 0xffff_ffff).wrapping_mul(y & 0xffff_ffff);
    x.wrapping_add(y).wrapping_add(m.wrapping_mul(2))
}

/// BlaMka G function on four words (RFC 9106 §3.6).
macro_rules! gb {
    ($v:ident, $a:expr, $b:expr, $c:expr, $d:expr) => {
        $v[$a] = bla_mka($v[$a], $v[$b]);
        $v[$d] = ($v[$d] ^ $v[$a]).rotate_right(32);
        $v[$c] = bla_mka($v[$c], $v[$d]);
        $v[$b] = ($v[$b] ^ $v[$c]).rotate_right(24);
        $v[$a] = bla_mka($v[$a], $v[$b]);
        $v[$d] = ($v[$d] ^ $v[$a]).rotate_right(16);
        $v[$c] = bla_mka($v[$c], $v[$d]);
        $v[$b] = ($v[$b] ^ $v[$c]).rotate_right(63);
    };
}

/// Message-less BLAKE2 round on 16 words given by their indices.
#[inline(always)]
fn round(v: &mut Block, i: [usize; 16]) {
    let mut w = [0u64; 16];
    for (dst, &k) in w.iter_mut().zip(&i) {
        *dst = v.get(k).copied().unwrap_or(0);
    }
    gb!(w, 0, 4, 8, 12);
    gb!(w, 1, 5, 9, 13);
    gb!(w, 2, 6, 10, 14);
    gb!(w, 3, 7, 11, 15);
    gb!(w, 0, 5, 10, 15);
    gb!(w, 1, 6, 11, 12);
    gb!(w, 2, 7, 8, 13);
    gb!(w, 3, 4, 9, 14);
    for (&src, &k) in w.iter().zip(&i) {
        if let Some(d) = v.get_mut(k) {
            *d = src;
        }
    }
}

/// Compression function G: `next ← G(prev, ref)` (⊕ `next` if `xor`).
fn fill_block(prev: &Block, reference: &Block, next: &mut Block, xor: bool) {
    if crate::arch::argon2_fill_block_hw(prev, reference, next, xor) {
        return;
    }
    fill_block_portable(prev, reference, next, xor);
}

/// Portable [`fill_block`] (test reference for the AVX2 kernel).
fn fill_block_portable(prev: &Block, reference: &Block, next: &mut Block, xor: bool) {
    let mut r = [0u64; QWORDS];
    for ((d, a), b) in r.iter_mut().zip(prev).zip(reference) {
        *d = a ^ b;
    }
    let mut tmp = r;
    if xor {
        for (t, n) in tmp.iter_mut().zip(next.iter()) {
            *t ^= n;
        }
    }
    for row in 0..8 {
        let b = 16 * row;
        round(&mut r, core::array::from_fn(|k| b + k));
    }
    for col in 0..8 {
        let b = 2 * col;
        round(&mut r, core::array::from_fn(|k| b + (k / 2) * 16 + (k % 2)));
    }
    for ((n, t), x) in next.iter_mut().zip(tmp).zip(r) {
        *n = t ^ x;
    }
}

/// H′ (§3.3): variable-length hash of the concatenated `pieces`.
fn h_prime(out: &mut [u8], pieces: &[&[u8]]) -> Result<(), Error> {
    let len = u32::try_from(out.len()).map_err(|_| Error::InvalidLength)?;
    if out.len() <= 64 {
        let mut h = Blake2b::with_output_len(out.len())?;
        h.update(&len.to_le_bytes());
        for p in pieces {
            h.update(p);
        }
        h.finalize_into(out);
        return Ok(());
    }
    let mut v = Wiped::new([0u8; 64]);
    let mut h = Blake2b::with_output_len(64)?;
    h.update(&len.to_le_bytes());
    for p in pieces {
        h.update(p);
    }
    h.finalize_into(&mut v);
    let mut rest = out;
    loop {
        let (head, tail) = rest.split_at_mut_clamped(32.min(rest.len()));
        crate::util::copy_at(head, 0, &v);
        rest = tail;
        if rest.len() <= 64 {
            break;
        }
        let mut h = Blake2b::with_output_len(64)?;
        h.update(&v);
        h.finalize_into(&mut v);
    }
    let mut h = Blake2b::with_output_len(rest.len())?;
    h.update(&v);
    h.finalize_into(rest);
    Ok(())
}

/// 1024 little-endian bytes → block.
fn block_from_bytes(bytes: &[u8; 1024]) -> Block {
    let mut b = [0u64; QWORDS];
    for (w, c) in b.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *w = u64::from_le_bytes(*c);
    }
    b
}

/// Instance geometry, shared (read-only) by all threads.
#[derive(Clone, Copy)]
struct Geometry {
    /// Number of lanes `p`.
    lanes: usize,
    /// Blocks per lane.
    lane_len: usize,
    /// Blocks per segment.
    seg_len: usize,
    /// Number of passes `t`.
    passes: u32,
    /// Total number of blocks `m′`.
    blocks: u32,
    /// Variant (d, i, id).
    variant: Argon2Variant,
    /// Version (0x13).
    version: u32,
}

/// Position of a block of lane `lane`, index `idx` within the lane.
#[inline]
fn locate(g: &Geometry, lane: usize, idx: usize) -> (usize, usize) {
    let slice = idx / g.seg_len;
    (slice, lane * g.seg_len + idx % g.seg_len)
}

/// Read access to the slices other than the current one.
struct Others<'a> {
    /// Already computed segments of other lanes, read-only.
    slices: [Option<&'a [Block]>; SYNC_POINTS],
}

impl Others<'_> {
    /// Block `pos` of segment `slice` of another lane (read-only, shared across
    /// threads, lock-free).
    fn get(&self, slice: usize, pos: usize) -> Option<&Block> {
        self.slices.get(slice).copied().flatten()?.get(pos)
    }
}

/// Fills segment (`pass`, `slice`) of lane `lane`.
fn fill_segment(
    g: &Geometry,
    pass: u32,
    slice: usize,
    lane: usize,
    seg: &mut [Block],
    others: &Others<'_>,
) {
    let data_independent = match g.variant {
        Argon2Variant::Argon2i => true,
        Argon2Variant::Argon2id => pass == 0 && slice < SYNC_POINTS / 2,
        Argon2Variant::Argon2d => false,
    };
    let zero = [0u64; QWORDS];
    let mut input = [0u64; QWORDS];
    let mut address = [0u64; QWORDS];
    input[0] = u64::from(pass);
    input[1] = lane as u64;
    input[2] = slice as u64;
    input[3] = u64::from(g.blocks);
    input[4] = u64::from(g.passes);
    input[5] = g.variant as u64;
    let next_addresses = |input: &mut Block, address: &mut Block| {
        input[6] += 1;
        let mut t = [0u64; QWORDS];
        fill_block(&zero, input, &mut t, false);
        fill_block(&zero, &t, address, false);
    };
    let start = if pass == 0 && slice == 0 {
        if data_independent {
            next_addresses(&mut input, &mut address);
        }
        2
    } else {
        0
    };
    for i in start..g.seg_len {
        // Previous block: in the segment, otherwise the end of the previous slice
        // (or of the lane, wrapping around).
        let prev = if i > 0 {
            seg.get(i - 1).copied()
        } else {
            let idx = (slice * g.seg_len + g.lane_len - 1) % g.lane_len;
            let (s, p) = locate(g, lane, idx);
            others.get(s, p).copied()
        }
        .unwrap_or(zero);
        let pseudo_rand = if data_independent {
            if i % QWORDS == 0 {
                next_addresses(&mut input, &mut address);
            }
            address.get(i % QWORDS).copied().unwrap_or(0)
        } else {
            prev[0]
        };
        let mut ref_lane = ((pseudo_rand >> 32) % g.lanes as u64) as usize;
        if pass == 0 && slice == 0 {
            ref_lane = lane;
        }
        let same_lane = ref_lane == lane;
        let area = if pass == 0 {
            if slice == 0 || same_lane {
                slice * g.seg_len + i - 1
            } else {
                slice * g.seg_len - usize::from(i == 0)
            }
        } else if same_lane {
            g.lane_len - g.seg_len + i - 1
        } else {
            g.lane_len - g.seg_len - usize::from(i == 0)
        } as u64;
        let j1 = pseudo_rand & 0xffff_ffff;
        let rel = (j1 * j1) >> 32;
        let rel = area - 1 - ((area * rel) >> 32);
        let start_pos = if pass != 0 && slice != SYNC_POINTS - 1 {
            ((slice + 1) * g.seg_len) as u64
        } else {
            0
        };
        let ref_idx = ((start_pos + rel) % g.lane_len as u64) as usize;
        let (rs, rp) = locate(g, ref_lane, ref_idx);
        let reference = if rs == slice {
            // Same slice: necessarily the same lane, already filled part.
            seg.get(rp - lane * g.seg_len).copied()
        } else {
            others.get(rs, rp).copied()
        }
        .unwrap_or(zero);
        let xor = g.version != 0x10 && pass != 0;
        if let Some(cur) = seg.get_mut(i) {
            fill_block(&prev, &reference, cur, xor);
        }
    }
}

/// Derives `out.len()` bytes (at least 4) with Argon2.
///
/// # Errors
///
/// [`Error::InvalidLength`] (salt < 8 bytes, output < 4 bytes, memory
/// < 8 × lanes) or [`Error::InvalidParameter`] (passes, lanes, version,
/// memory above [`MAX_MEMORY_KIB`] or that cannot be allocated: the
/// allocation is fallible, never an abort).
pub fn argon2(params: &Argon2Params<'_>, out: &mut [u8]) -> Result<(), Error> {
    // Stack of the secret calls wiped on exit (all paths).
    let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_MEDIUM }>;
    crate::selftest::gate(crate::selftest::Family::Argon2)?;
    let p = params;
    if out.len() < 4 || p.salt.len() < 8 || p.memory_kib < 8 {
        return Err(Error::InvalidLength);
    }
    if p.iterations == 0
        || p.lanes == 0
        || p.lanes > 0xff_ffff
        || p.threads == 0
        || !matches!(p.version, 0x10 | 0x13)
        || p.memory_kib > MAX_MEMORY_KIB
    {
        return Err(Error::InvalidParameter);
    }
    if u64::from(p.memory_kib) < 8 * u64::from(p.lanes) {
        return Err(Error::InvalidLength);
    }
    let lanes = p.lanes as usize;
    let seg_len = p.memory_kib as usize / (lanes * SYNC_POINTS);
    let g = Geometry {
        lanes,
        lane_len: seg_len * SYNC_POINTS,
        seg_len,
        passes: p.iterations,
        blocks: (seg_len * SYNC_POINTS * lanes) as u32,
        variant: p.variant,
        version: p.version,
    };

    // H0 (§3.2).
    let le = |x: usize| (x as u32).to_le_bytes();
    let mut h0 = Wiped::new([0u8; 64]);
    let mut h = Blake2b::with_output_len(64)?;
    for x in [
        p.lanes,
        out.len() as u32,
        p.memory_kib,
        p.iterations,
        p.version,
        p.variant as u32,
    ] {
        h.update(&x.to_le_bytes());
    }
    for field in [p.password, p.salt, p.secret, p.ad] {
        h.update(&le(field.len()));
        h.update(field);
    }
    h.finalize_into(&mut h0);

    // Each slice is wiped on `Drop`, including on error.
    // Fallible allocation: an `InvalidParameter` error, not an abort.
    let mut mem: Vec<WipedVec<u64, QWORDS>> = (0..SYNC_POINTS)
        .map(|_| WipedVec::try_zeroed(lanes * seg_len))
        .collect::<Option<_>>()
        .ok_or(Error::InvalidParameter)?;
    let mut bytes = Wiped::new([0u8; 1024]);
    if let Some(first) = mem.first_mut() {
        for (lane, seg) in first.chunks_exact_mut(seg_len).enumerate() {
            for (k, blk) in seg.iter_mut().take(2).enumerate() {
                h_prime(&mut bytes, &[&h0, &le(k), &le(lane)])?;
                *blk = block_from_bytes(&bytes.0);
            }
        }
    }
    let threads = (p.threads as usize).min(lanes);
    for pass in 0..p.iterations {
        for slice in 0..SYNC_POINTS {
            let (before, rest) = mem.split_at_mut_clamped(slice);
            let Some((current, after)) = rest.split_first_mut() else {
                return Err(Error::InvalidParameter);
            };
            let mut slices: [Option<&[Block]>; SYNC_POINTS] = [None; SYNC_POINTS];
            for (k, s) in before.iter().enumerate() {
                if let Some(d) = slices.get_mut(k) {
                    *d = Some(&**s);
                }
            }
            for (k, s) in after.iter().enumerate() {
                if let Some(d) = slices.get_mut(slice + 1 + k) {
                    *d = Some(&**s);
                }
            }
            let others = Others { slices };
            let segs = current.chunks_exact_mut(seg_len).enumerate();
            if threads <= 1 {
                for (lane, seg) in segs {
                    fill_segment(&g, pass, slice, lane, seg, &others);
                }
            } else {
                let per = lanes.div_ceil(threads);
                let mut segs: Vec<(usize, &mut [Block])> = segs.collect();
                std::thread::scope(|sc| {
                    for group in segs.chunks_mut(per) {
                        let (g, others) = (&g, &others);
                        sc.spawn(move || {
                            // Thread stack wiped on thread exit (glibc reuses stacks of finished
                            // threads without wiping them).
                            let _scrub =
                                crate::secret::StackScrub::<{ crate::secret::SCRUB_MEDIUM }>;
                            for (lane, seg) in group.iter_mut() {
                                fill_segment(g, pass, slice, *lane, seg, others);
                            }
                        });
                    }
                });
            }
        }
    }

    // Final block: XOR of the last blocks of each lane.
    let mut c = Wiped::new([0u64; QWORDS]);
    if let Some(last) = mem.last() {
        for seg in last.chunks_exact(seg_len) {
            if let Some(b) = seg.last() {
                for (x, y) in c.iter_mut().zip(b) {
                    *x ^= y;
                }
            }
        }
    }
    let mut cb = Wiped::new([0u8; 1024]);
    for (chunk, w) in cb.as_chunks_mut::<8>().0.iter_mut().zip(c.iter()) {
        *chunk = w.to_le_bytes();
    }
    h_prime(out, &[&cb])
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Memory costs above the cap are refused before any allocation; the
    /// fallible allocator path reports an error, never aborts.
    #[test]
    fn memory_cap_is_enforced() {
        let mut out = [0u8; 32];
        for m in [MAX_MEMORY_KIB + 1, u32::MAX] {
            let mut p = Argon2Params::new(Argon2Variant::Argon2id, b"pw", b"saltsalt");
            p.memory_kib = m;
            assert_eq!(argon2(&p, &mut out), Err(Error::InvalidParameter), "{m}");
        }
        assert!(WipedVec::<u64, QWORDS>::try_zeroed(usize::MAX / 8).is_none());
        assert_eq!(
            WipedVec::<u64, QWORDS>::try_zeroed(3).map(|v| v.len()),
            Some(3)
        );
    }

    /// AVX2 compression matches the portable one: random and extreme blocks,
    /// with and without XOR into the destination block (without AVX2: nothing
    /// to compare).
    #[test]
    fn fill_block_avx2_matches_portable() {
        let mut x = 0xa2c0_2b1a_ce55_0013u64;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for case in 0..200 {
            let blk = |rnd: &mut dyn FnMut() -> u64| -> Block {
                core::array::from_fn(|_| match case {
                    0 => 0,
                    1 => u64::MAX,
                    _ => rnd(),
                })
            };
            let (prev, reference, init) = (blk(&mut rnd), blk(&mut rnd), blk(&mut rnd));
            for xor in [false, true] {
                let (mut a, mut b) = (init, init);
                if !crate::arch::argon2_fill_block_hw(&prev, &reference, &mut a, xor) {
                    return;
                }
                fill_block_portable(&prev, &reference, &mut b, xor);
                assert_eq!(a, b, "case {case}, xor = {xor}");
            }
        }
    }
}
