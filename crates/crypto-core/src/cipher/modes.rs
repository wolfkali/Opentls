//! **Internal** unauthenticated modes of operation (NIST SP 800-38A).
//!
//! Since 2026-11-30 (`docs/specs/decisions.md` §1.12), no unauthenticated
//! mode is exposed outside the crate: CBC-CTS, CFB, CFB8, CFB1, OFB and XTS
//! are deleted; CTR (for AES-SIV) and CBC remain `pub(crate)` building
//! blocks. The only public outlet is the bounded exception
//! [`crate::cipher::pbes2_cbc`]: AES-CBC with PKCS#7 padding, reserved for
//! PBES2 (PKCS#8 / PKCS#12).
//!
//! Validation: `tests/aes_modes.rs` (`pbes2_cbc_matches_openssl_enc`,
//! `pkcs7_padding`); AES-SIV (`tests/aes_aead.rs`) covers CTR.

use super::BlockCipher;
use crate::Error;
use crate::sys::zeroize;

/// Number of keystream blocks produced at once (amortizes plane conversion).
const BATCH: usize = 4;

/// Blocks decrypted at once in CBC (fills the 16 VAES lanes).
const CBC_BATCH: usize = 32;

/// `dst ← dst ⊕ src`.
#[inline(always)]
fn xor_into<const N: usize>(dst: &mut [u8; N], src: &[u8; N]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= s;
    }
}

// ------------------------------------------------------------------- CBC

/// CBC — encrypts a batch of blocks; `iv` is updated (last ciphertext block)
/// so the stream can continue.
pub(crate) fn cbc_encrypt<C: BlockCipher<N>, const N: usize>(
    cipher: &C,
    iv: &mut [u8; N],
    blocks: &mut [[u8; N]],
) {
    if cipher.cbc_encrypt(crate::cipher::RAW, iv, blocks) {
        return;
    }
    for b in blocks.iter_mut() {
        xor_into(b, iv);
        cipher.encrypt_blocks(crate::cipher::RAW, core::slice::from_mut(b));
        *iv = *b;
    }
}

/// CBC — decrypts a batch of blocks (parallelized in packs); `iv` is updated
/// with the last ciphertext block.
pub(crate) fn cbc_decrypt<C: BlockCipher<N>, const N: usize>(
    cipher: &C,
    iv: &mut [u8; N],
    blocks: &mut [[u8; N]],
) {
    if cipher.cbc_decrypt(crate::cipher::RAW, iv, blocks) {
        return;
    }
    for chunk in blocks.chunks_mut(CBC_BATCH) {
        let mut saved = [[0u8; N]; CBC_BATCH];
        for (s, b) in saved.iter_mut().zip(chunk.iter()) {
            *s = *b;
        }
        cipher.decrypt_blocks(crate::cipher::RAW, chunk);
        let mut prev = *iv;
        for (b, s) in chunk.iter_mut().zip(saved) {
            xor_into(b, &prev);
            prev = s;
        }
        *iv = prev;
    }
}

// ------------------------------------------------------------------- CTR

/// CTR (SP 800-38A §6.5) with a big-endian counter over the **whole** block,
/// like OpenSSL's `AES-xxx-CTR` (internal building block of AES-SIV).
#[derive(Clone)]
pub(crate) struct Ctr<C: BlockCipher<N>, const N: usize> {
    /// Block cipher.
    cipher: C,
    /// Next counter block (big-endian).
    counter: [u8; N],
    /// Batch of precomputed keystream blocks (secret, wiped on `Drop`).
    ks: [[u8; N]; BATCH],
    /// Keystream bytes already consumed in `ks` (`N × BATCH` = empty).
    used: usize,
}

/// Increments an `N`-byte big-endian counter (modulo 2^(8N)).
#[inline]
pub(crate) fn increment_be<const N: usize>(ctr: &mut [u8; N]) {
    let mut carry = 1u16;
    for b in ctr.iter_mut().rev() {
        let s = u16::from(*b) + carry;
        *b = s as u8;
        carry = s >> 8;
    }
}

impl<C: BlockCipher<N>, const N: usize> Ctr<C, N> {
    /// Creates a CTR stream from the initial counter block.
    pub(crate) fn new(cipher: C, iv: &[u8; N]) -> Self {
        Self {
            cipher,
            counter: *iv,
            ks: [[0; N]; BATCH],
            used: N * BATCH,
        }
    }

    /// Prepares a batch of keystream blocks (successive counters): amortizes
    /// batched encryption (§1.5).
    fn refill(&mut self) {
        for k in &mut self.ks {
            *k = self.counter;
            increment_be(&mut self.counter);
        }
        self.cipher.encrypt_blocks(crate::cipher::RAW, &mut self.ks);
        self.used = 0;
    }

    /// XORs the keystream into `buf`, in place (encrypts and decrypts).
    pub(crate) fn apply_keystream(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            if self.used == N * BATCH {
                self.refill();
            }
            if let Some(k) = self.ks.as_flattened().get(self.used) {
                *b ^= k;
            }
            self.used += 1;
        }
    }
}

impl<C: BlockCipher<N>, const N: usize> Drop for Ctr<C, N> {
    fn drop(&mut self) {
        zeroize(&mut self.counter);
        zeroize(self.ks.as_flattened_mut());
    }
}

impl<C: BlockCipher<N>, const N: usize> core::fmt::Debug for Ctr<C, N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Ctr { .. }")
    }
}

// --------------------------------------------------------------- PKCS#7

/// Appends PKCS#7 padding (`N` = block size) to `data`; returns the number
/// of padding bytes added (always 1..=N).
pub(crate) fn pkcs7_pad(data: &mut Vec<u8>, block_len: usize) -> usize {
    let n = block_len - data.len() % block_len;
    data.resize(data.len() + n, n as u8);
    n
}

/// Checks PKCS#7 padding in **constant time** (with respect to content) and
/// returns the message length without padding.
///
/// # Errors
///
/// [`Error::VerificationFailed`] if the padding is invalid (deliberately
/// undetailed, to avoid creating a padding oracle).
pub(crate) fn pkcs7_unpad_len(data: &[u8], block_len: usize) -> Result<usize, Error> {
    let len = data.len();
    if len == 0 || block_len == 0 || !len.is_multiple_of(block_len) || block_len > 255 {
        return Err(Error::VerificationFailed);
    }
    let last = data.last().copied().unwrap_or(0);
    let n = usize::from(last);
    // bad ≠ 0 if n == 0 or n > block_len.
    let mut bad = u32::from(n == 0) | u32::from(n > block_len);
    // Examine the last `block_len` bytes without branching on their value.
    let tail = data.get(len - block_len..).unwrap_or(&[]);
    for (i, &b) in tail.iter().rev().enumerate() {
        let in_pad = u32::from(i < n);
        bad |= in_pad & u32::from(b != last);
    }
    if core::hint::black_box(bad) == 0 {
        Ok(len - n)
    } else {
        Err(Error::VerificationFailed)
    }
}
