//! BLAKE2b (RFC 7693), **internal building block of Argon2** (functions `H`
//! and `H'` of RFC 9106 §3.2). BLAKE2b-512, BLAKE2s-256 and BLAKE2MAC as
//! public digests or MACs are retired (`docs/specs/decisions.md` §1.12).
//!
//! Implementation choice (§1.7): RFC 7693 reference, generated unrolled
//! compression (`tools/gen_digests.py`).
//!
//! Tests: `tests/mac_kdf.rs` (RFC 9106 Argon2 vectors, which exercise
//! BLAKE2b and `H'`).

use super::blake2b_compress::{IV_B, compress_b};
use crate::Error;
use crate::secret::Wiped;
use crate::sys::zeroize;
use crate::util::SliceExt;
use crate::util::copy_at;

/// Generates the BLAKE2 engine (RFC 7693 §3): state, parameters, optional
/// key wiped on `Drop`. Only BLAKE2b is instantiated (Argon2).
macro_rules! blake2_engine {
    ($(#[$doc:meta])* $name:ident, $word:ty, $block:literal, $maxout:literal, $saltlen:literal,
     $compress:path, $iv:path) => {
        $(#[$doc])*
        #[derive(Clone)]
        pub(crate) struct $name {
            h: [$word; 8],
            buf: [u8; $block],
            buffered: usize,
            t: u128,
            outlen: usize,
        }

        impl $name {

            /// Creates a context with all parameters.
            ///
            /// # Errors
            ///
            /// [`Error::InvalidLength`] if `outlen` is not in `1..=64`, the key exceeds
            /// 64 bytes, or the salt or personalization exceeds 16 bytes.
            pub(crate) fn with_params(
                outlen: usize,
                key: &[u8],
                salt: &[u8],
                personal: &[u8],
            ) -> Result<Self, Error> {
                if outlen == 0
                    || outlen > $maxout
                    || key.len() > $maxout
                    || salt.len() > $saltlen
                    || personal.len() > $saltlen
                {
                    return Err(Error::InvalidLength);
                }
                Ok(Self::build(outlen, key, salt, personal))
            }

            /// Builds the context; parameters assumed already validated.
            pub(crate) fn build(outlen: usize, key: &[u8], salt: &[u8], personal: &[u8]) -> Self {
                // Parameter block (RFC 7693 §2.5): output length, key length, fanout = 1,
                // depth = 1, salt, personalization.
                const W: usize = core::mem::size_of::<$word>();
                let mut p = [0u8; 8 * W];
                p[0] = outlen as u8;
                p[1] = key.len() as u8;
                p[2] = 1;
                p[3] = 1;
                copy_at(&mut p, 4 * W, salt);
                copy_at(&mut p, 4 * W + $saltlen, personal);
                let mut h = $iv;
                for (hi, bytes) in h.iter_mut().zip(p.as_chunks::<W>().0) {
                    *hi ^= <$word>::from_le_bytes(*bytes);
                }
                let mut s = Self { h, buf: [0; $block], buffered: 0, t: 0, outlen };
                if !key.is_empty() {
                    // The key, zero-padded, forms the first block.
                    copy_at(&mut s.buf, 0, key);
                    s.buffered = $block;
                }
                s
            }

            /// Unkeyed context with an `outlen`-byte output.
            ///
            /// # Errors
            ///
            /// [`Error::InvalidLength`] if `outlen` is out of range.
            pub(crate) fn with_output_len(outlen: usize) -> Result<Self, Error> {
                Self::with_params(outlen, &[], &[], &[])
            }

            /// Feeds data.
            ///
            /// The last block is always held back: BLAKE2 must know, when compressing
            /// it, whether it is final.
            pub(crate) fn update(&mut self, mut data: &[u8]) {
                if data.is_empty() {
                    return;
                }
                if self.buffered == $block {
                    self.t = self.t.wrapping_add($block);
                    $compress(&mut self.h, &self.buf, self.t, false);
                    self.buffered = 0;
                } else if self.buffered != 0 {
                    let n = copy_at(&mut self.buf, self.buffered, data);
                    self.buffered += n;
                    data = data.get(n..).unwrap_or(&[]);
                    if data.is_empty() {
                        return;
                    }
                    self.t = self.t.wrapping_add($block);
                    $compress(&mut self.h, &self.buf, self.t, false);
                    self.buffered = 0;
                }
                // Full blocks, except the possible last data byte.
                let full = data.len().saturating_sub(1) / $block;
                let (head, tail) = data.split_at_checked(full * $block).unwrap_or((&[], data));
                for block in head.as_chunks::<$block>().0 {
                    self.t = self.t.wrapping_add($block);
                    $compress(&mut self.h, block, self.t, false);
                }
                self.buffered = copy_at(&mut self.buf, 0, tail);
            }

            /// Finishes and writes `min(out.len(), output_len)` bytes to `out`.
            pub(crate) fn finalize_into(mut self, out: &mut [u8]) {
                self.t = self.t.wrapping_add(self.buffered as u128);
                if let Some(rest) = self.buf.get_mut(self.buffered..) {
                    rest.fill(0);
                }
                $compress(&mut self.h, &self.buf, self.t, true);
                const W: usize = core::mem::size_of::<$word>();
                let mut bytes = Wiped::new([0u8; 8 * W]);
                for (chunk, w) in bytes.chunks_exact_mut(W).zip(self.h) {
                    chunk.copy_clamped(&w.to_le_bytes());
                }
                copy_at(out, 0, bytes.get(..self.outlen).unwrap_or(&[]));
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                zeroize(&mut self.h);
                zeroize(&mut self.buf);
            }
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($name), " { .. }"))
            }
        }
    };
}

blake2_engine!(
    /// Parameterized BLAKE2b (output 1..=64, key ≤ 64, salt/personalization ≤ 16).
    Blake2b, u64, 128, 64, 16, compress_b, IV_B
);
