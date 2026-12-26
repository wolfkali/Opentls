//! ChaCha20 (RFC 8439) and HChaCha20 (draft-irtf-cfrg-xchacha).
//!
//! The keystream is produced in 64-byte blocks and combined **in place**
//! with the caller's buffer. No branch or memory access depends on the key.
//!
//! OpenSSL compatibility: OpenSSL's `ChaCha20` cipher takes a 16-byte IV =
//! 32-bit counter (little-endian) ‖ 96-bit nonce, and propagates counter
//! overflow into the first nonce word. [`ChaCha20`] reproduces this; the
//! AEAD (RFC 8439) never reaches that case.
//!
//! Implementation choices (§1.7): scalar quarter round from RFC 8439 (ARX,
//! naturally constant time); full blocks combine the keystream words
//! directly with the caller's buffer, without an intermediate keystream
//! array.
//!
//! Rejected (measured, portable Rust): 4 blocks laid out as `[u32; 4]`
//! lanes, and the "row" form of a block (vectors `a, b, c, d` and diagonal
//! rotations) — the compiler does not vectorize them to SSE2 (no vector
//! rotation, deemed too costly) and both are slower than the scalar form.
//!
//! **Vector paths** (chosen once, `arch::chacha_impl`): AVX-512 (16 blocks)
//! and AVX2 (8 blocks) in word representation, for full blocks; the scalar
//! form above handles the rest and is the bit-for-bit reference
//! (`arch::x86_64::chacha20_simd`).
//!
//! Validation: through the AEAD, `tests/chacha_poly.rs`
//! (`chacha20poly1305_matches_cryptography`) and
//! `aead::chacha20poly1305::tests::hchacha20_vector`.

use crate::arch::{self, ChaChaImpl};
use crate::sys::zeroize;
use crate::util::SliceExt;

/// Constants "expand 32-byte k" (RFC 8439 §2.3).
const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// ChaCha quarter round (RFC 8439 §2.1).
macro_rules! qr {
    ($a:ident, $b:ident, $c:ident, $d:ident) => {
        $a = $a.wrapping_add($b);
        $d = ($d ^ $a).rotate_left(16);
        $c = $c.wrapping_add($d);
        $b = ($b ^ $c).rotate_left(12);
        $a = $a.wrapping_add($b);
        $d = ($d ^ $a).rotate_left(8);
        $c = $c.wrapping_add($d);
        $b = ($b ^ $c).rotate_left(7);
    };
}

/// 20 ChaCha rounds on `input`; returns the permuted state (without the
/// final addition, which the caller applies or not for ChaCha20 / HChaCha20).
#[inline(always)]
fn rounds(input: &[u32; 16]) -> [u32; 16] {
    let [
        mut x0,
        mut x1,
        mut x2,
        mut x3,
        mut x4,
        mut x5,
        mut x6,
        mut x7,
        mut x8,
        mut x9,
        mut x10,
        mut x11,
        mut x12,
        mut x13,
        mut x14,
        mut x15,
    ] = *input;
    for _ in 0..10 {
        qr!(x0, x4, x8, x12);
        qr!(x1, x5, x9, x13);
        qr!(x2, x6, x10, x14);
        qr!(x3, x7, x11, x15);
        qr!(x0, x5, x10, x15);
        qr!(x1, x6, x11, x12);
        qr!(x2, x7, x8, x13);
        qr!(x3, x4, x9, x14);
    }
    [
        x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15,
    ]
}

/// ChaCha20 keystream block (64 bytes) for state `input`.
#[inline]
pub(crate) fn block(input: &[u32; 16]) -> [u8; 64] {
    let x = rounds(input);
    let mut out = [0u8; 64];
    for ((o, xi), ii) in out.chunks_exact_mut(4).zip(x).zip(input) {
        o.copy_clamped(&xi.wrapping_add(*ii).to_le_bytes());
    }
    out
}

/// Reads `N` little-endian words.
fn le_words<const N: usize>(bytes: &[u8]) -> [u32; N] {
    let mut w = [0u32; N];
    for (wi, b) in w.iter_mut().zip(bytes.as_chunks::<4>().0) {
        *wi = u32::from_le_bytes(*b);
    }
    w
}

/// Initial state: constants ‖ key ‖ counter ‖ nonce.
pub(crate) fn initial_state(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u32; 16] {
    let k: [u32; 8] = le_words(key);
    let n: [u32; 3] = le_words(nonce);
    let [s0, s1, s2, s3] = SIGMA;
    let [k0, k1, k2, k3, k4, k5, k6, k7] = k;
    let [n0, n1, n2] = n;
    [
        s0, s1, s2, s3, k0, k1, k2, k3, k4, k5, k6, k7, counter, n0, n1, n2,
    ]
}

/// HChaCha20: derives a 32-byte subkey from `key` and a 16-byte nonce (basis
/// of XChaCha20). The subkey is returned in a [`crate::secret::SecretArray`]
/// (wiped on `Drop`, redacted `Debug`), and the intermediate state is wiped.
#[must_use]
pub(crate) fn hchacha20(key: &[u8; 32], nonce: &[u8; 16]) -> crate::secret::SecretArray<32> {
    let n: [u32; 4] = le_words(nonce);
    let [n0, n1, n2, n3] = n;
    let mut nonce12 = [0u8; 12];
    crate::util::copy_at(&mut nonce12, 0, nonce.get(4..).unwrap_or(&[]));
    let mut state = initial_state(key, n0, &nonce12);
    // Words 12..16 hold the 16 nonce bytes.
    state[12] = n0;
    state[13] = n1;
    state[14] = n2;
    state[15] = n3;
    let mut x = rounds(&state);
    let mut out = crate::secret::SecretArray::<32>::zeroed();
    let [x0, x1, x2, x3, .., x12, x13, x14, x15] = x;
    for (o, w) in out
        .expose_secret_mut()
        .chunks_exact_mut(4)
        .zip([x0, x1, x2, x3, x12, x13, x14, x15])
    {
        o.copy_clamped(&w.to_le_bytes());
    }
    zeroize(&mut state);
    zeroize(&mut x);
    out
}

/// ChaCha20 stream cipher (OpenSSL IV semantics).
#[derive(Clone)]
pub(crate) struct ChaCha20 {
    /// 16-word state (constants, key, counter, nonce).
    state: [u32; 16],
    /// Current keystream block (secret, wiped on `Drop`).
    keystream: [u8; 64],
    /// Bytes of `keystream` already consumed (64 = none available).
    used: usize,
    /// Selected vector implementation.
    imp: ChaChaImpl,
}

impl ChaCha20 {
    /// Creates a stream from the key, initial counter and nonce (RFC 8439).
    #[must_use]
    pub(crate) fn new(key: &[u8; 32], nonce: &[u8; 12], counter: u32) -> Self {
        Self {
            state: initial_state(key, counter, nonce),
            keystream: [0; 64],
            used: 64,
            imp: arch::chacha_impl(),
        }
    }

    /// Stream forced onto one implementation (bit-for-bit equality tests).
    #[cfg(test)]
    pub(crate) fn with_impl(
        key: &[u8; 32],
        nonce: &[u8; 12],
        counter: u32,
        imp: ChaChaImpl,
    ) -> Self {
        Self {
            imp,
            ..Self::new(key, nonce, counter)
        }
    }

    /// Increments the counter; overflow carries into the next word as in
    /// OpenSSL.
    #[inline(always)]
    fn advance(&mut self) {
        let (c, carry) = self.state[12].overflowing_add(1);
        self.state[12] = c;
        self.state[13] = self.state[13].wrapping_add(u32::from(carry));
    }

    /// Next keystream block (RFC 8439 §2.3); increments the counter.
    #[inline]
    fn next_block(&mut self) -> [u8; 64] {
        let ks = block(&self.state);
        self.advance();
        ks
    }

    /// XORs the keystream into `buf`, in place. Encrypts and decrypts.
    pub(crate) fn apply_keystream(&mut self, mut buf: &mut [u8]) {
        // 1. Rest of the current keystream block.
        if self.used < 64 {
            let rest = self.keystream.get(self.used..).unwrap_or(&[]);
            let n = rest.len().min(buf.len());
            for (b, k) in buf.iter_mut().zip(rest) {
                *b ^= k;
            }
            self.used += n;
            buf = core::mem::take(&mut buf).get_mut(n..).unwrap_or_default();
        }
        // 2. Full blocks: keystream words are combined directly with the
        //    buffer, without an intermediate keystream array (nor a per-block
        //    volatile wipe, which hampered the optimizer); the keystream only
        //    passes through registers and the stack of `rounds`.
        // Vector path for groups of full blocks (no 32-bit counter overflow).
        let n = arch::chacha20_xor_hw(self.imp, &self.state, buf);
        if n > 0 {
            let (c, carry) = self.state[12].overflowing_add(n as u32);
            self.state[12] = c;
            self.state[13] = self.state[13].wrapping_add(u32::from(carry));
            buf = core::mem::take(&mut buf)
                .get_mut(64 * n..)
                .unwrap_or_default();
        }
        // Remainder of 4 to 8 blocks (partial tail included; measured: below that,
        // the fixed cost of the 8-block kernel exceeds the gain): 8 keystream
        // blocks from the AVX2 kernel into a buffer wiped afterwards; unused
        // keystream bytes of the last started block are kept.
        let nb = buf.len().div_ceil(64);
        if (4..=8).contains(&nb) && self.imp != ChaChaImpl::Portable {
            let mut ks = [0u8; 512];
            if arch::chacha20_keystream8(self.imp, &self.state, &mut ks) {
                for (b, k) in buf.iter_mut().zip(ks) {
                    *b ^= k;
                }
                let partial = buf.len() % 64;
                if partial != 0 {
                    crate::util::copy_at(
                        &mut self.keystream,
                        0,
                        ks.get(64 * (nb - 1)..64 * nb).unwrap_or(&[]),
                    );
                    self.used = partial;
                }
                for _ in 0..nb {
                    self.advance();
                }
                zeroize(&mut ks);
                return;
            }
        }
        let (blocks, tail) = buf.as_chunks_mut::<64>();
        for chunk in blocks {
            let x = rounds(&self.state);
            for ((o, xi), ii) in chunk
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(x)
                .zip(&self.state)
            {
                *o = (u32::from_le_bytes(*o) ^ xi.wrapping_add(*ii)).to_le_bytes();
            }
            self.advance();
        }
        // 3. Partial tail: a new block whose remainder is kept.
        if !tail.is_empty() {
            self.keystream = self.next_block();
            for (b, k) in tail.iter_mut().zip(self.keystream) {
                *b ^= k;
            }
            self.used = tail.len();
        }
    }
}

impl Drop for ChaCha20 {
    fn drop(&mut self) {
        zeroize(&mut self.state);
        zeroize(&mut self.keystream);
    }
}

impl core::fmt::Debug for ChaCha20 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ChaCha20 { .. }")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AVX2 and AVX-512 (if present on this CPU) match the scalar form bit for
    /// bit, including split calls and 32-bit counter wrap (carry into word 13
    /// as in OpenSSL).
    #[test]
    #[allow(clippy::unwrap_used)]
    fn simd_matches_portable_bit_for_bit() {
        let mut imps = Vec::new();
        #[cfg(target_arch = "x86_64")]
        {
            if std::is_x86_feature_detected!("avx2") {
                imps.push(ChaChaImpl::Avx2);
                if std::is_x86_feature_detected!("avx512f") {
                    imps.push(ChaChaImpl::Avx512);
                }
            }
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if std::arch::is_aarch64_feature_detected!("neon") {
            imps.push(ChaChaImpl::Neon);
        }
        let mut st = 0x1234_5678_9abc_def1u64;
        let mut rnd = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st as u8
        };
        let key: [u8; 32] = core::array::from_fn(|_| rnd());
        let nonce: [u8; 12] = core::array::from_fn(|_| rnd());
        for counter in [0u32, 1, u32::MAX - 20, u32::MAX - 7, u32::MAX] {
            for len in [
                0usize, 63, 64, 65, 130, 200, 300, 447, 511, 512, 513, 1023, 1024, 1025, 1600,
                3000, 5000,
            ] {
                let data: Vec<u8> = (0..len).map(|_| rnd()).collect();
                let cut = len / 3 + 1;
                let run = |imp| {
                    let mut c = ChaCha20::with_impl(&key, &nonce, counter, imp);
                    let mut d = data.clone();
                    let (a, b) = d.split_at_mut(cut.min(len));
                    c.apply_keystream(a);
                    c.apply_keystream(b);
                    let mut more = [0u8; 100];
                    c.apply_keystream(&mut more);
                    (d, more)
                };
                let want = run(ChaChaImpl::Portable);
                for imp in &imps {
                    assert_eq!(run(*imp), want, "{imp:?} counter {counter}, {len} bytes");
                }
            }
        }
    }
}
