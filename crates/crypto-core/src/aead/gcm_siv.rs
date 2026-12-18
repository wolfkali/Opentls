//! AES-GCM-SIV (RFC 8452): nonce-misuse-resistant AEAD.
//! 16-, 24- or 32-byte key, 12-byte nonce, 16-byte tag. RFC 8452 defines
//! only AES-128 and AES-256; the 24-byte key (AES-192) follows the same
//! derivation with a 24-byte message key, as OpenSSL's `AES-192-GCM-SIV`
//! (decisions.md §1.17: AES-192 is in the base).
//!
//! Implementation choices (§1.7): RFC 8452; per-nonce derived keys held in
//! wiping guards; tag compared in constant time.
//!
//! Validation: `tests/aes_aead.rs` (`aead_modes_match_cryptography`,
//! `parameter_validation`).

use crate::Error;
use crate::cipher::Aes;
use crate::ct;
use crate::mac::Polyval;
use crate::secret::Wiped;
use crate::sys::zeroize;
use crate::util::copy_at;

/// Maximum plaintext and AAD length: 2^36 bytes (RFC 8452 §6).
const MAX_LEN: u64 = 1 << 36;

/// AES-GCM-SIV context.
pub struct AesGcmSiv {
    /// Cipher under the master key, which derives the per-nonce keys (RFC 8452 §4).
    key_gen: Aes,
}

impl AesGcmSiv {
    /// Explicit copy of the keyed context (no implicit `Clone` on
    /// key-dependent states, decisions.md §1.1).
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self {
            key_gen: self.key_gen.duplicate(),
        }
    }

    /// Creates a context (16-, 24- or 32-byte key).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] for any other key size.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        if !matches!(key.len(), 16 | 24 | 32) {
            return Err(Error::InvalidLength);
        }
        Ok(Self {
            key_gen: Aes::new(key)?,
        })
    }

    /// Derives (authentication key, encryption key) for `nonce`.
    fn derive(&self, nonce: &[u8; 12]) -> Result<(Wiped<u8, 16>, Aes), Error> {
        // Two blocks for the authentication key, then one per 8 bytes of
        // message key (16, 24 or 32 bytes: the master key's length).
        let enc_len = self.key_gen.key_len();
        let n_blocks = 2 + enc_len / 8;
        let mut blocks = [[0u8; 16]; 6];
        for (i, b) in blocks.iter_mut().enumerate().take(n_blocks) {
            copy_at(b, 0, &(i as u32).to_le_bytes());
            copy_at(b, 4, nonce);
        }
        let used = blocks.get_mut(..n_blocks).unwrap_or(&mut []);
        self.key_gen.raw_encrypt(used);
        let mut auth = Wiped::new([0u8; 16]);
        let mut enc = Wiped::new([0u8; 32]);
        for (i, b) in used.iter().enumerate() {
            let half = b.get(..8).unwrap_or(&[]);
            if i < 2 {
                copy_at(&mut auth, 8 * i, half);
            } else {
                copy_at(&mut enc, 8 * (i - 2), half);
            }
        }
        let aes = Aes::new(enc.get(..enc_len).unwrap_or(&[]));
        zeroize(blocks.as_flattened_mut());
        Ok((auth, aes?))
    }

    /// AES-GCM-SIV tag (RFC 8452 §4): POLYVAL, XOR with the nonce, top bit
    /// cleared, then encryption under the message key.
    fn tag(auth: &[u8; 16], enc: &Aes, nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> [u8; 16] {
        let mut p = Polyval::new(auth);
        p.update_padded(aad);
        p.update_padded(pt);
        let mut len_block = [0u8; 16];
        copy_at(&mut len_block, 0, &((aad.len() as u64) << 3).to_le_bytes());
        copy_at(&mut len_block, 8, &((pt.len() as u64) << 3).to_le_bytes());
        p.update_blocks(core::slice::from_ref(&len_block));
        let mut s = p.finalize();
        for (si, ni) in s.iter_mut().zip(nonce) {
            *si ^= ni;
        }
        s[15] &= 0x7f;
        enc.encrypt_block(&mut s);
        s
    }

    /// CTR with a 32-bit little-endian counter in the first 4 bytes.
    fn ctr(enc: &Aes, tag: &[u8; 16], buf: &mut [u8]) {
        let mut ctr = *tag;
        ctr[15] |= 0x80;
        for chunk in buf.chunks_mut(64) {
            let mut ks = [[0u8; 16]; 4];
            for k in &mut ks {
                *k = ctr;
                let mut c = [0u8; 4];
                copy_at(&mut c, 0, ctr.get(..4).unwrap_or(&[]));
                copy_at(
                    &mut ctr,
                    0,
                    &u32::from_le_bytes(c).wrapping_add(1).to_le_bytes(),
                );
            }
            enc.raw_encrypt(&mut ks);
            for (b, k) in chunk.iter_mut().zip(ks.as_flattened()) {
                *b ^= k;
            }
            zeroize(ks.as_flattened_mut());
        }
    }

    /// RFC 8452 §6 bounds: AAD and text ≤ 2³⁶ bytes.
    fn check(aad: &[u8], len: usize) -> Result<(), Error> {
        if aad.len() as u64 > MAX_LEN || len as u64 > MAX_LEN {
            Err(Error::InvalidLength)
        } else {
            Ok(())
        }
    }

    /// Encrypts `buf` in place and returns the tag.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if the AAD or the message exceeds 2^36 bytes.
    pub fn seal_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; 16], Error> {
        crate::selftest::gate(crate::selftest::Family::AeadSiv)?;
        Self::check(aad, buf.len())?;
        let (auth, enc) = self.derive(nonce)?;
        let tag = Self::tag(&auth.0, &enc, nonce, aad, buf);
        Self::ctr(&enc, &tag, buf);
        Ok(tag)
    }

    /// Decrypts `buf` in place and verifies the tag; on failure the buffer is
    /// zeroed.
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] if the tag is invalid.
    pub fn open_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), Error> {
        crate::selftest::gate(crate::selftest::Family::AeadSiv)?;
        Self::check(aad, buf.len())?;
        let (auth, enc) = self.derive(nonce)?;
        Self::ctr(&enc, tag, buf);
        let mut expected = Self::tag(&auth.0, &enc, nonce, aad, buf);
        let ok = ct::eq(&expected, tag);
        zeroize(&mut expected);
        if ok {
            Ok(())
        } else {
            zeroize(buf);
            Err(Error::VerificationFailed)
        }
    }
}

impl core::fmt::Debug for AesGcmSiv {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AesGcmSiv { .. }")
    }
}
