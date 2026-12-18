//! CMAC (NIST SP 800-38B / RFC 4493), **internal**: S2V building block of
//! AES-SIV (RFC 5297), active set `docs/specs/socle-actif.md`. Generic over
//! the block cipher, used with AES only; CMAC as a public MAC is retired
//! (decisions.md §1.12), CMAC-3DES prohibited (§1.9).
//!
//! Implementation choice (§1.7): SP 800-38B; branchless subkey doubling;
//! tag compared in constant time. Accelerated CBC-MAC chain if the cipher
//! offers one (`BlockCipher::cbc_mac`: AES-NI, round keys loaded once);
//! equality checked by
//! `cipher::aes::batch_tests::cmac_and_keywrap_hardware_match_portable`.
//!
//! Tests: `tests/aes_aead.rs` (CMAC-AES against the Python `cryptography`
//! library).

use crate::cipher::BlockCipher;
use crate::secret::Wiped;
use crate::sys::zeroize;
use crate::util::copy_at;

/// Doubling in GF(2^(8N)) (RFC 5297 `dbl`), in constant time.
pub(crate) fn dbl<const N: usize>(b: &[u8; N]) -> [u8; N] {
    let rb: u8 = if N == 16 { 0x87 } else { 0x1b };
    let msb = b.first().copied().unwrap_or(0) >> 7;
    let mut out = [0u8; N];
    let mut carry = 0u8;
    for (o, x) in out.iter_mut().rev().zip(b.iter().rev()) {
        *o = (x << 1) | carry;
        carry = x >> 7;
    }
    if let Some(last) = out.last_mut() {
        *last ^= rb & (msb.wrapping_neg());
    }
    out
}

/// CMAC over an `N`-byte block cipher.
#[derive(Clone)]
pub(crate) struct Cmac<C: BlockCipher<N>, const N: usize> {
    /// Block cipher.
    cipher: C,
    /// Subkey `K1` (secret).
    k1: [u8; N],
    /// Subkey `K2` (secret).
    k2: [u8; N],
    /// CBC-MAC state.
    state: [u8; N],
    /// Pending block (the last block is processed at finalization).
    buf: [u8; N],
    /// Pending bytes.
    buffered: usize,
}

impl<C: BlockCipher<N>, const N: usize> Cmac<C, N> {
    /// Creates a CMAC context from an already keyed cipher.
    pub(crate) fn new(cipher: C) -> Self {
        let mut l = Wiped::new([0u8; N]);
        cipher.encrypt_blocks(crate::cipher::RAW, core::slice::from_mut(&mut l.0));
        let k1 = dbl(&l.0);
        let k2 = dbl(&k1);
        Self {
            cipher,
            k1,
            k2,
            state: [0; N],
            buf: [0; N],
            buffered: 0,
        }
    }

    /// Feeds data. The last block (even if full) is held until finalization.
    pub(crate) fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if self.buffered == N {
            self.absorb_buf();
        } else if self.buffered != 0 {
            let n = copy_at(&mut self.buf, self.buffered, data);
            self.buffered += n;
            data = data.get(n..).unwrap_or(&[]);
            if data.is_empty() {
                return;
            }
            self.absorb_buf();
        }
        let full = data.len().saturating_sub(1) / N;
        let (head, tail) = data.split_at_checked(full * N).unwrap_or((&[], data));
        let blocks = head.as_chunks::<N>().0;
        if self
            .cipher
            .cbc_mac(crate::cipher::RAW, &mut self.state, blocks)
        {
            self.buffered = copy_at(&mut self.buf, 0, tail);
            return;
        }
        for block in blocks {
            for (s, b) in self.state.iter_mut().zip(block) {
                *s ^= b;
            }
            self.cipher
                .encrypt_blocks(crate::cipher::RAW, core::slice::from_mut(&mut self.state));
        }
        self.buffered = copy_at(&mut self.buf, 0, tail);
    }

    /// XORs the buffer into the state, then encrypts (one CBC-MAC block).
    fn absorb_buf(&mut self) {
        for (s, b) in self.state.iter_mut().zip(self.buf) {
            *s ^= b;
        }
        self.cipher
            .encrypt_blocks(crate::cipher::RAW, core::slice::from_mut(&mut self.state));
        self.buffered = 0;
    }

    /// Finishes and returns the full tag (`N` bytes).
    #[must_use]
    pub(crate) fn finalize(mut self) -> [u8; N] {
        let mut last = Wiped::new([0u8; N]);
        copy_at(&mut last, 0, self.buf.get(..self.buffered).unwrap_or(&[]));
        let key = if self.buffered == N {
            self.k1
        } else {
            if let Some(b) = last.get_mut(self.buffered) {
                *b = 0x80;
            }
            self.k2
        };
        for ((s, l), k) in self.state.iter_mut().zip(last.iter()).zip(key) {
            *s ^= l ^ k;
        }
        self.cipher
            .encrypt_blocks(crate::cipher::RAW, core::slice::from_mut(&mut self.state));
        self.state
    }
}

impl<C: BlockCipher<N>, const N: usize> Drop for Cmac<C, N> {
    fn drop(&mut self) {
        zeroize(&mut self.k1);
        zeroize(&mut self.k2);
        zeroize(&mut self.state);
        zeroize(&mut self.buf);
    }
}

impl<C: BlockCipher<N>, const N: usize> core::fmt::Debug for Cmac<C, N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Cmac { .. }")
    }
}
