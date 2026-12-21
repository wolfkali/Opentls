//! Generic Merkle–Damgård engine (internal SHA-1, SHA-2).
//!
//! Each engine holds: the state, a pointer to the compression function
//! (chosen once, see `arch`), a one-block partial buffer and the length
//! counter. Full blocks are compressed **in batches** straight from the
//! caller's buffer.
//!
//! Tests: `tests/digest_kat.rs`
//! (`incremental_matches_one_shot_for_every_split`,
//! `byte_by_byte_matches_one_shot`, `debug_does_not_leak_state`).

use crate::util::SliceExt;
/// Generates an engine. `$to_bytes` sets the byte order (words and length).
macro_rules! md_engine {
    ($engine:ident, $word:ty, $nwords:literal, $block:literal, $total:ty, $to_bytes:ident) => {
        #[derive(Clone)]
        pub(crate) struct $engine {
            state: [$word; $nwords],
            compress: fn(&mut [$word; $nwords], &[[u8; $block]]),
            buffer: [u8; $block],
            buffered: usize,
            /// Total length in bytes (modulo 2^bits of the counter).
            total: $total,
        }

        impl $engine {
            const LEN_FIELD: usize = core::mem::size_of::<$total>();
            const WORD: usize = core::mem::size_of::<$word>();

            #[inline]
            pub(crate) fn new(
                iv: [$word; $nwords],
                compress: fn(&mut [$word; $nwords], &[[u8; $block]]),
            ) -> Self {
                Self {
                    state: iv,
                    compress,
                    buffer: [0; $block],
                    buffered: 0,
                    total: 0,
                }
            }

            #[inline]
            pub(crate) fn update(&mut self, mut data: &[u8]) {
                self.total = self.total.wrapping_add(data.len() as $total);
                if self.buffered != 0 {
                    let n = crate::util::copy_at(&mut self.buffer, self.buffered, data);
                    self.buffered += n;
                    data = data.get(n..).unwrap_or(&[]);
                    if self.buffered < $block {
                        return;
                    }
                    (self.compress)(&mut self.state, core::slice::from_ref(&self.buffer));
                    self.buffered = 0;
                }
                let (blocks, tail) = data.as_chunks::<$block>();
                if !blocks.is_empty() {
                    (self.compress)(&mut self.state, blocks);
                }
                self.buffered = crate::util::copy_at(&mut self.buffer, 0, tail);
            }

            /// Exported state: chaining value, total length in bytes,
            /// partial block and its fill (legacy `*_CTX` structures of the
            /// C ABI).
            #[allow(dead_code)]
            pub(crate) fn export(&self) -> ([$word; $nwords], $total, [u8; $block], usize) {
                (self.state, self.total, self.buffer, self.buffered)
            }

            /// Restores an exported state (`buffered` capped at a block).
            #[allow(dead_code)]
            pub(crate) fn import(
                &mut self,
                state: [$word; $nwords],
                total: $total,
                buffer: [u8; $block],
                buffered: usize,
            ) {
                self.state = state;
                self.total = total;
                self.buffer = buffer;
                self.buffered = buffered.min($block - 1);
            }

            /// Final padding; writes the first `out.len()` bytes of the digest
            /// (truncation: SHA-384).
            pub(crate) fn finalize_into(&mut self, out: &mut [u8]) {
                let mut pad = [[0u8; $block]; 2];
                let flat = pad.as_flattened_mut();
                crate::util::copy_at(flat, 0, self.buffer.get(..self.buffered).unwrap_or(&[]));
                if let Some(marker) = flat.get_mut(self.buffered) {
                    *marker = 0x80;
                }
                let n_blocks = if self.buffered < $block - Self::LEN_FIELD {
                    1
                } else {
                    2
                };
                let bit_len = self.total << 3;
                crate::util::copy_at(
                    flat,
                    n_blocks * $block - Self::LEN_FIELD,
                    &bit_len.$to_bytes(),
                );
                (self.compress)(&mut self.state, pad.get(..n_blocks).unwrap_or(&[]));

                let mut bytes = [0u8; $nwords * core::mem::size_of::<$word>()];
                for (chunk, word) in bytes.chunks_exact_mut(Self::WORD).zip(self.state) {
                    chunk.copy_clamped(&word.$to_bytes());
                }
                crate::util::copy_at(out, 0, &bytes);
                crate::sys::zeroize(&mut bytes);
                crate::sys::zeroize(pad.as_flattened_mut());
            }
        }

        impl Drop for $engine {
            fn drop(&mut self) {
                crate::sys::zeroize(&mut self.state);
                crate::sys::zeroize(&mut self.buffer);
            }
        }
    };
}

md_engine!(EngineBe32x8, u32, 8, 64, u64, to_be_bytes);
md_engine!(EngineBe64x8, u64, 8, 128, u128, to_be_bytes);
md_engine!(EngineBe32x5, u32, 5, 64, u64, to_be_bytes);

/// Generates a public hash type from an engine.
macro_rules! md_hasher {
    ($(#[$doc:meta])* $name:ident, $engine:ty, $iv:expr, $compress:expr, $out:literal, $alg:ident) => {
        $(#[$doc])*
        #[derive(Clone)]
        pub struct $name($engine);

        impl $name {
            /// Digest size in bytes.
            pub const OUTPUT_LEN: usize = $out;
            /// Internal block size, in bytes.
            pub const BLOCK_LEN: usize = $crate::digest::DigestAlgorithm::$alg.block_len();

            /// Creates an empty hash context.
            #[must_use]
            pub fn new() -> Self {
                Self(<$engine>::new($iv, $compress))
            }

            /// Feeds data.
            #[inline]
            pub fn update(&mut self, data: &[u8]) {
                self.0.update(data);
            }

            /// Finishes and returns the digest.
            #[must_use]
            pub fn finalize(self) -> [u8; $out] {
                let mut engine = self.0;
                let mut out = [0u8; $out];
                engine.finalize_into(&mut out);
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
                let mut engine = self.0;
                engine.finalize_into(out);
            }
        }

        $crate::digest::engine::digest_boilerplate!($name, $out, $alg);
    };
}

/// `Default`, `Debug` (no state leak) and `Digest` for a hash type exposing
/// `new`, `update` and `finalize`.
macro_rules! digest_boilerplate {
    ($name:ident, $out:literal, $alg:ident) => {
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

        impl $crate::digest::Digest for $name {
            const ALGORITHM: $crate::digest::DigestAlgorithm =
                $crate::digest::DigestAlgorithm::$alg;
            type Output = [u8; $out];

            #[inline]
            fn update(&mut self, data: &[u8]) {
                $name::update(self, data);
            }

            fn finalize(self) -> Self::Output {
                $name::finalize(self)
            }
        }
    };
}

pub(crate) use {digest_boilerplate, md_hasher};
