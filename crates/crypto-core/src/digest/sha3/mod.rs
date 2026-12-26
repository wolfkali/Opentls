//! Active-set SHA-3 family (FIPS 202): SHA3-256/384/512 and SHAKE128/256
//! (extendable output). SHA3-224, original Keccak-* and cSHAKE are retired
//! (`docs/specs/decisions.md` §1.12).
//!
//! A single generic sponge `Sponge<RATE>` (rate in bytes, compile-time
//! constant) serves all variants; only the rate, the domain-separation byte
//! and the output length differ.
//!
//! Tests: `tests/digest_kat.rs` (`sha3_vectors`, `xof_reads_are_a_stream`).

pub(crate) mod keccak;

use super::engine::digest_boilerplate;
use crate::digest::sha3::keccak::f1600;
use crate::secret::Wiped;
use crate::sys::zeroize;
use crate::util::SliceExt;
use crate::util::copy_at;

/// SHA-3 domain suffix (`01` + padding, FIPS 202 §6.1).
pub(crate) const DOMAIN_SHA3: u8 = 0x06;
/// SHAKE domain suffix (`1111`, FIPS 202 §6.2).
pub(crate) const DOMAIN_SHAKE: u8 = 0x1f;

/// Keccak-f\[1600\] sponge with a rate of `RATE` bytes (multiple of 8).
///
/// While absorbing, `buf` accumulates the partial block; while squeezing it
/// holds the current output block.
#[derive(Clone)]
pub(crate) struct Sponge<const RATE: usize> {
    /// Keccak state (25 words).
    a: [u64; 25],
    /// Absorb or output buffer.
    buf: [u8; RATE],
    /// Position in the buffer.
    pos: usize,
}

impl<const RATE: usize> Sponge<RATE> {
    /// Empty Keccak-f\[1600\] sponge.
    pub(crate) const fn new() -> Self {
        Self {
            a: [0; 25],
            buf: [0; RATE],
            pos: 0,
        }
    }

    /// Absorbs one `RATE`-byte block into the state (little-endian).
    #[inline]
    fn xor_block(a: &mut [u64; 25], block: &[u8; RATE]) {
        for (lane, bytes) in a.iter_mut().zip(block.as_chunks::<8>().0) {
            *lane ^= u64::from_le_bytes(*bytes);
        }
    }

    /// Absorbs `data` (full blocks processed directly, no copy).
    pub(crate) fn absorb(&mut self, mut data: &[u8]) {
        if self.pos != 0 {
            let n = copy_at(&mut self.buf, self.pos, data);
            self.pos += n;
            data = data.get(n..).unwrap_or(&[]);
            if self.pos < RATE {
                return;
            }
            Self::xor_block(&mut self.a, &self.buf);
            f1600(&mut self.a);
            self.pos = 0;
        }
        let (blocks, tail) = data.as_chunks::<RATE>();
        for block in blocks {
            Self::xor_block(&mut self.a, block);
            f1600(&mut self.a);
        }
        self.pos = copy_at(&mut self.buf, 0, tail);
    }

    /// Squeezes `RATE` bytes from the state into the output buffer.
    fn fill_out(&mut self) {
        for (chunk, lane) in self.buf.chunks_exact_mut(8).zip(self.a) {
            chunk.copy_clamped(&lane.to_le_bytes());
        }
    }

    /// Final padding and switch to the squeezing phase.
    pub(crate) fn pad(&mut self, domain: u8) {
        if let Some(rest) = self.buf.get_mut(self.pos..) {
            rest.fill(0);
        }
        if let Some(b) = self.buf.get_mut(self.pos) {
            *b ^= domain;
        }
        if let Some(b) = self.buf.last_mut() {
            *b ^= 0x80;
        }
        Self::xor_block(&mut self.a, &self.buf);
        f1600(&mut self.a);
        self.fill_out();
        self.pos = 0;
    }

    /// Squeezes `out.len()` bytes (after [`Self::pad`]).
    pub(crate) fn squeeze(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            if self.pos == RATE {
                f1600(&mut self.a);
                self.fill_out();
                self.pos = 0;
            }
            let n = copy_at(out, 0, self.buf.get(self.pos..).unwrap_or(&[]));
            self.pos += n;
            out = core::mem::take(&mut out).get_mut(n..).unwrap_or_default();
        }
    }
}

impl<const RATE: usize> Drop for Sponge<RATE> {
    fn drop(&mut self) {
        zeroize(&mut self.a);
        zeroize(&mut self.buf);
    }
}

/// Generates a fixed-output Keccak hash.
macro_rules! keccak_fixed {
    ($(#[$doc:meta])* $name:ident, $rate:literal, $out:literal, $domain:expr, $alg:ident) => {
        $(#[$doc])*
        #[derive(Clone)]
        pub struct $name(Sponge<$rate>);

        impl $name {
            /// Digest size in bytes.
            pub const OUTPUT_LEN: usize = $out;
            /// Sponge rate (HMAC block size), in bytes.
            pub const BLOCK_LEN: usize = $rate;

            /// Creates an empty context.
            #[must_use]
            pub const fn new() -> Self {
                Self(Sponge::new())
            }

            /// Feeds data.
            #[inline]
            pub fn update(&mut self, data: &[u8]) {
                self.0.absorb(data);
            }

            /// Finishes and returns the digest.
            #[must_use]
            pub fn finalize(self) -> [u8; $out] {
                let mut out = [0u8; $out];
                self.finalize_into_prefix(&mut out);
                out
            }

            /// One-shot digest of `data`.
            #[must_use]
            pub fn digest(data: &[u8]) -> [u8; $out] {
                let mut h = Self::new();
                h.update(data);
                h.finalize()
            }

            pub(crate) fn finalize_into_prefix(self, out: &mut [u8]) {
                let mut s = self.0;
                s.pad($domain);
                let mut full = Wiped::new([0u8; $out]);
                s.squeeze(&mut full);
                copy_at(out, 0, &full);
            }
        }

        digest_boilerplate!($name, $out, $alg);
    };
}

keccak_fixed!(
    /// SHA3-256 (FIPS 202).
    Sha3_256, 136, 32, DOMAIN_SHA3, Sha3_256
);
keccak_fixed!(
    /// SHA3-384 (FIPS 202).
    Sha3_384, 104, 48, DOMAIN_SHA3, Sha3_384
);
keccak_fixed!(
    /// SHA3-512 (FIPS 202).
    Sha3_512, 72, 64, DOMAIN_SHA3, Sha3_512
);

/// Output reader of an extendable-output function (XOF).
#[derive(Clone)]
pub struct XofReader<const RATE: usize>(Sponge<RATE>);

impl<const RATE: usize> XofReader<RATE> {
    /// Fills `out` with the next output bytes.
    pub fn read(&mut self, out: &mut [u8]) {
        self.0.squeeze(out);
    }
}

impl<const RATE: usize> core::fmt::Debug for XofReader<RATE> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("XofReader { .. }")
    }
}

/// Generates SHAKE for a given rate.
macro_rules! shake {
    ($(#[$doc:meta])* $name:ident, $rate:literal, $alg:ident) => {
        $(#[$doc])*
        #[derive(Clone)]
        pub struct $name(Sponge<$rate>);

        impl $name {
            /// Sponge rate, in bytes.
            pub const BLOCK_LEN: usize = $rate;

            /// Creates an empty context.
            #[must_use]
            pub const fn new() -> Self {
                Self(Sponge::new())
            }

            /// Feeds data.
            #[inline]
            pub fn update(&mut self, data: &[u8]) {
                self.0.absorb(data);
            }

            /// Ends absorption and returns an output reader.
            #[must_use]
            pub fn finalize_xof(self) -> XofReader<$rate> {
                let mut s = self.0;
                s.pad(DOMAIN_SHAKE);
                XofReader(s)
            }

            /// Finishes and fills `out` (output length = `out.len()`).
            pub fn finalize_xof_into(self, out: &mut [u8]) {
                self.finalize_xof().read(out);
            }

            /// One-shot: `out.len()` output bytes for `data`.
            pub fn digest_xof(data: &[u8], out: &mut [u8]) {
                let mut h = Self::new();
                h.update(data);
                h.finalize_xof_into(out);
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($name), " { .. }"))
            }
        }

    };
}

shake!(
    /// SHAKE128 (FIPS 202), extendable-output function.
    Shake128, 168, Shake128
);
shake!(
    /// SHAKE256 (FIPS 202), extendable-output function.
    Shake256, 136, Shake256
);

// ------------------------------------------------- Batched SHAKE (8 lanes)

/// Reader of a batch-computed XOF ([`shake_batch`]): the first `n` blocks
/// were squeezed in parallel; the rest is squeezed by the scalar sponge,
/// positioned after those blocks. The bytes read are exactly those of a
/// separate XOF. Buffer wiped on `Drop`.
pub(crate) struct BatchXof<const RATE: usize> {
    /// Blocks already squeezed.
    prefix: Vec<u8>,
    /// Bytes of `prefix` already read.
    pos: usize,
    /// Sponge positioned after `prefix`.
    sponge: Sponge<RATE>,
}

impl<const RATE: usize> BatchXof<RATE> {
    /// Fills `out` with the next output bytes.
    pub(crate) fn read(&mut self, out: &mut [u8]) {
        let rest = self.prefix.get(self.pos..).unwrap_or(&[]);
        let n = copy_at(out, 0, rest);
        self.pos += n;
        if let Some(tail) = out.get_mut(n..)
            && !tail.is_empty()
        {
            self.sponge.squeeze(tail);
        }
    }
}

impl<const RATE: usize> Drop for BatchXof<RATE> {
    fn drop(&mut self) {
        crate::sys::zeroize_bytes(&mut self.prefix);
    }
}

/// SHAKE (rate `RATE`: 168 for SHAKE128, 136 for SHAKE256) of each entry of
/// `inputs`, whose first `nblocks` output blocks are computed **8 at a
/// time** by the 8-way Keccak permutation (`arch::keccak_f1600_x8`, AVX-512
/// if available); inputs of at most `RATE − 1` bytes (a single absorb
/// block; otherwise scalar path). Used for ML-KEM and ML-DSA matrix sampling
/// and ML-DSA ExpandMask (secret inputs: copies wiped, outputs wiped on
/// `Drop`).
pub(crate) fn shake_batch<const RATE: usize>(
    inputs: &[&[u8]],
    nblocks: usize,
) -> Vec<BatchXof<RATE>> {
    let mut out = Vec::with_capacity(inputs.len());
    let words = RATE / 8;
    for group in inputs.chunks(8) {
        if nblocks == 0 || group.iter().any(|m| m.len() >= RATE) {
            for m in group {
                let mut s = Sponge::<RATE>::new();
                s.absorb(m);
                s.pad(DOMAIN_SHAKE);
                let mut prefix = vec![0u8; nblocks * RATE];
                s.squeeze(&mut prefix);
                out.push(BatchXof {
                    prefix,
                    pos: 0,
                    sponge: s,
                });
            }
            continue;
        }
        // Word-major states: st[j][i] = word j of state i.
        let mut st = Wiped::new([[0u64; 8]; 25]);
        for (i, m) in group.iter().enumerate() {
            let mut block = [0u8; RATE];
            let n = copy_at(&mut block, 0, m);
            if let Some(b) = block.get_mut(n) {
                *b ^= DOMAIN_SHAKE;
            }
            if let Some(b) = block.last_mut() {
                *b ^= 0x80;
            }
            for (w, bytes) in st.0.iter_mut().zip(block.as_chunks::<8>().0) {
                if let Some(x) = w.get_mut(i) {
                    *x = u64::from_le_bytes(*bytes);
                }
            }
            // The input may be secret (ML-DSA ExpandMask).
            zeroize(&mut block);
        }
        let mut prefixes: Vec<Vec<u8>> = (0..group.len())
            .map(|_| vec![0u8; nblocks * RATE])
            .collect();
        for blk in 0..nblocks {
            crate::arch::keccak_f1600_x8(&mut st.0);
            // Direct 8-byte stores into the preallocated prefixes (one
            // `extend_from_slice` per word cost more than the permutation).
            for (i, p) in prefixes.iter_mut().enumerate() {
                let dst = p.get_mut(blk * RATE..(blk + 1) * RATE).unwrap_or(&mut []);
                for (d, w) in dst
                    .as_chunks_mut::<8>()
                    .0
                    .iter_mut()
                    .zip(st.0.iter().take(words))
                {
                    *d = w.get(i).copied().unwrap_or(0).to_le_bytes();
                }
            }
        }
        for (i, prefix) in prefixes.into_iter().enumerate() {
            let mut s = Sponge::<RATE>::new();
            for (a, w) in s.a.iter_mut().zip(st.0.iter()) {
                *a = w.get(i).copied().unwrap_or(0);
            }
            // Last squeezed block, fully consumed: the next squeeze permutes.
            copy_at(
                &mut s.buf,
                0,
                prefix
                    .get(prefix.len().saturating_sub(RATE)..)
                    .unwrap_or(&[]),
            );
            s.pos = RATE;
            out.push(BatchXof {
                prefix,
                pos: 0,
                sponge: s,
            });
        }
    }
    out
}

/// Streaming variant of [`shake_batch`] for rejection samplers: the SHAKE
/// (rate `RATE`) of each entry of `inputs` is squeezed block by block, **8
/// XOFs per permutation** (`arch::keccak_f1600_x8`), and each output block is
/// handed to `sink(index, block)`, which returns `true` while XOF `index`
/// needs more output. A group of 8 keeps permuting until all its XOFs are
/// done (the extra lanes cost nothing: one 8-way permutation for all). Same
/// bytes, in the same order, as separate XOFs; no intermediate buffer (the
/// per-block copy and the states are wiped: the inputs may be secret).
/// Inputs of `RATE` bytes or more take the scalar sponge.
pub(crate) fn shake_batch_until<const RATE: usize>(
    inputs: &[&[u8]],
    mut sink: impl FnMut(usize, &[u8; RATE]) -> bool,
) {
    let words = RATE / 8;
    let mut block = Wiped::new([0u8; RATE]);
    for (g, group) in inputs.chunks(8).enumerate() {
        let base = 8 * g;
        if group.iter().any(|m| m.len() >= RATE) {
            for (i, m) in group.iter().enumerate() {
                let mut s = Sponge::<RATE>::new();
                s.absorb(m);
                s.pad(DOMAIN_SHAKE);
                loop {
                    s.squeeze(&mut block.0);
                    if !sink(base + i, &block.0) {
                        break;
                    }
                }
            }
            continue;
        }
        // Word-major states: st[j][i] = word j of state i.
        let mut st = Wiped::new([[0u64; 8]; 25]);
        for (i, m) in group.iter().enumerate() {
            block.0.fill(0);
            let n = copy_at(&mut block.0, 0, m);
            if let Some(b) = block.0.get_mut(n) {
                *b ^= DOMAIN_SHAKE;
            }
            if let Some(b) = block.0.last_mut() {
                *b ^= 0x80;
            }
            for (w, bytes) in st.0.iter_mut().zip(block.0.as_chunks::<8>().0) {
                if let Some(x) = w.get_mut(i) {
                    *x = u64::from_le_bytes(*bytes);
                }
            }
        }
        let mut live = [false; 8];
        for l in live.iter_mut().take(group.len()) {
            *l = true;
        }
        while live.contains(&true) {
            crate::arch::keccak_f1600_x8(&mut st.0);
            for (i, l) in live.iter_mut().enumerate() {
                if !*l {
                    continue;
                }
                for (d, w) in block
                    .0
                    .as_chunks_mut::<8>()
                    .0
                    .iter_mut()
                    .zip(st.0.iter().take(words))
                {
                    *d = w.get(i).copied().unwrap_or(0).to_le_bytes();
                }
                *l = sink(base + i, &block.0);
            }
        }
    }
}

/// SHAKE (rate `RATE`) of each message of `inputs` (a message is the
/// concatenation of its parts, of any length), **8 messages per
/// permutation** (`arch::keccak_f1600_x8`), writing the first `OUT` bytes
/// of each output (`OUT ≤ RATE`: a single squeezed block) to `out`, in
/// order. Messages are grouped by padded length (fewest idle lanes); a lane
/// whose message is fully absorbed keeps permuting with its group and its
/// output is taken right after its last absorb permutation. Same bytes as
/// separate XOFs. **Public inputs only** (copies are not wiped): batch
/// signature verification (ML-DSA μ and challenge hashes, §1.38).
pub(crate) fn shake_many<const RATE: usize, const OUT: usize>(
    inputs: &[&[&[u8]]],
    out: &mut [[u8; OUT]],
) {
    let words = RATE / 8;
    let len = |m: &[&[u8]]| m.iter().map(|p| p.len()).sum::<usize>();
    let mut order: Vec<usize> = (0..inputs.len().min(out.len())).collect();
    order.sort_by_key(|&i| inputs.get(i).map_or(0, |m| len(m) / RATE));
    for group in order.chunks(8) {
        // Padded messages (pad10*1 with the SHAKE suffix).
        let padded: Vec<Vec<u8>> = group
            .iter()
            .map(|&i| {
                let parts = inputs.get(i).copied().unwrap_or(&[]);
                let l = len(parts);
                let mut v = Vec::with_capacity((l / RATE + 1) * RATE);
                for p in parts {
                    v.extend_from_slice(p);
                }
                v.resize((l / RATE + 1) * RATE, 0);
                if let Some(b) = v.get_mut(l) {
                    *b ^= DOMAIN_SHAKE;
                }
                if let Some(b) = v.last_mut() {
                    *b ^= 0x80;
                }
                v
            })
            .collect();
        let blocks = padded.iter().map(|v| v.len() / RATE).max().unwrap_or(0);
        let mut st = [[0u64; 8]; 25];
        for b in 0..blocks {
            for (lane, v) in padded.iter().enumerate() {
                let Some(blk) = v.get(b * RATE..(b + 1) * RATE) else {
                    continue;
                };
                for (w, ch) in st.iter_mut().zip(blk.as_chunks::<8>().0) {
                    if let Some(x) = w.get_mut(lane) {
                        *x ^= u64::from_le_bytes(*ch);
                    }
                }
            }
            crate::arch::keccak_f1600_x8(&mut st);
            for ((lane, v), &i) in padded.iter().enumerate().zip(group) {
                if v.len() / RATE != b + 1 {
                    continue;
                }
                let Some(o) = out.get_mut(i) else {
                    continue;
                };
                let mut blk = [0u8; RATE];
                for (d, w) in blk
                    .as_chunks_mut::<8>()
                    .0
                    .iter_mut()
                    .zip(st.iter().take(words))
                {
                    *d = w.get(lane).copied().unwrap_or(0).to_le_bytes();
                }
                o.copy_clamped(blk.get(..OUT).unwrap_or(&[]));
            }
        }
    }
}

#[cfg(test)]
mod batch_tests {
    use super::*;

    /// Four-state AVX2 Keccak (fallback without AVX-512) matches the portable
    /// permutation on random states (without AVX2: nothing to compare).
    #[test]
    fn batched_shake_avx2_matches_scalar() {
        let mut x = 0x6b65_6363_616b_7834u64;
        for _ in 0..50 {
            let mut st = [[0u64; 8]; 25];
            for w in st.iter_mut().flatten() {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *w = x;
            }
            let mut fast = st;
            if !crate::arch::keccak_f1600_x8_avx2(&mut fast) {
                return;
            }
            for i in 0..8 {
                let mut one: [u64; 25] = core::array::from_fn(|j| st[j][i]);
                crate::digest::sha3::keccak::f1600_body(&mut one);
                for (j, v) in one.iter().enumerate() {
                    assert_eq!(fast[j][i], *v, "state {i}, word {j}");
                }
            }
        }
    }

    /// `shake_many` matches separate SHAKE256 / SHAKE128 outputs for 0 to 19
    /// messages of mixed lengths (empty, one block, several blocks, exact
    /// multiples of the rate) given in several parts.
    #[test]
    fn shake_many_matches_scalar() {
        fn check<const RATE: usize>() {
            for count in [0usize, 1, 5, 8, 9, 19] {
                let msgs: Vec<Vec<u8>> = (0..count)
                    .map(|i| {
                        let l = [0, 1, RATE - 1, RATE, RATE + 1, 3 * RATE, 1000][i % 7] + i;
                        (0..l).map(|b| (b * 31 + i) as u8).collect()
                    })
                    .collect();
                let split: Vec<Vec<&[u8]>> = msgs
                    .iter()
                    .map(|m| {
                        let (a, b) = m.split_at(m.len() / 3);
                        vec![a, &[][..], b]
                    })
                    .collect();
                let refs: Vec<&[&[u8]]> = split.iter().map(Vec::as_slice).collect();
                let mut out = vec![[0u8; 64]; count];
                shake_many::<RATE, 64>(&refs, &mut out);
                for (m, o) in msgs.iter().zip(&out) {
                    let mut s = Sponge::<RATE>::new();
                    s.absorb(m);
                    s.pad(DOMAIN_SHAKE);
                    let mut e = [0u8; 64];
                    s.squeeze(&mut e);
                    assert_eq!(&e, o);
                }
            }
        }
        check::<136>();
        check::<168>();
    }

    /// Batched XOFs match separate XOFs (SHAKE128 and SHAKE256), for 1 to 17
    /// inputs, 0 to 6 pre-squeezed blocks, reads past the pre-squeezed blocks
    /// (continued sponge) and an over-long input (scalar path).
    #[test]
    fn batched_shake_matches_scalar() {
        fn check<const RATE: usize>() {
            for count in [1usize, 7, 8, 9, 17] {
                let seeds: Vec<Vec<u8>> = (0..count)
                    .map(|i| (0..(34 + i % 3)).map(|b| (b * 7 + i * 13) as u8).collect())
                    .collect();
                let mut seeds_ref: Vec<&[u8]> = seeds.iter().map(Vec::as_slice).collect();
                let long = vec![0x5au8; RATE + 3];
                if count == 9 {
                    seeds_ref.push(&long);
                }
                for nblocks in [0usize, 1, 3, 6] {
                    let mut batch = shake_batch::<RATE>(&seeds_ref, nblocks);
                    assert_eq!(batch.len(), seeds_ref.len());
                    for (b, m) in batch.iter_mut().zip(&seeds_ref) {
                        let mut s = Sponge::<RATE>::new();
                        s.absorb(m);
                        s.pad(DOMAIN_SHAKE);
                        let mut want = vec![0u8; 9 * RATE + 5];
                        s.squeeze(&mut want);
                        let mut got = vec![0u8; 9 * RATE + 5];
                        let (x, y) = got.split_at_mut(RATE + 1);
                        b.read(x);
                        b.read(y);
                        assert_eq!(got, want, "{count} inputs, {nblocks} blocks");
                    }
                }
            }
        }
        check::<168>();
        check::<136>();
    }

    /// Streaming batched XOFs match separate XOFs: 1 to 17 inputs, a
    /// different number of blocks per XOF, and an over-long input (scalar
    /// path).
    #[test]
    fn batched_shake_until_matches_scalar() {
        fn check<const RATE: usize>() {
            for count in [1usize, 7, 8, 9, 17] {
                let seeds: Vec<Vec<u8>> = (0..count)
                    .map(|i| (0..(34 + i % 3)).map(|b| (b * 5 + i * 11) as u8).collect())
                    .collect();
                let mut refs: Vec<&[u8]> = seeds.iter().map(Vec::as_slice).collect();
                let long = vec![0xa5u8; RATE + 3];
                if count == 9 {
                    refs.push(&long);
                }
                let want_blocks = |i: usize| 1 + (i * 7) % 5;
                let mut got: Vec<Vec<u8>> = vec![Vec::new(); refs.len()];
                shake_batch_until::<RATE>(&refs, |i, b| {
                    got[i].extend_from_slice(b);
                    got[i].len() < want_blocks(i) * RATE
                });
                for (i, m) in refs.iter().enumerate() {
                    let mut s = Sponge::<RATE>::new();
                    s.absorb(m);
                    s.pad(DOMAIN_SHAKE);
                    let mut want = vec![0u8; want_blocks(i) * RATE];
                    s.squeeze(&mut want);
                    assert_eq!(got[i], want, "{count} inputs, XOF {i}");
                }
            }
        }
        check::<168>();
        check::<136>();
    }
}
