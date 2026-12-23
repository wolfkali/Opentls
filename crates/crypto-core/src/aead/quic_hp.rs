//! QUIC header protection (RFC 9001 §5.4), reused by DTLS 1.3 to encrypt
//! record numbers (RFC 9147 §4.2.3, key `sn_key`): 5-byte mask derived from
//! a 16-byte ciphertext sample. Only DTLS 1.3 (`tls-proto::dtls`) uses it
//! since the QUIC transport was removed (decisions.md §1.21).
//!
//! - AES (§5.4.3): `mask = AES-ECB(hp_key, sample)` truncated to 5 bytes;
//! - ChaCha20 (§5.4.4): `counter = sample[0..4]` (little-endian),
//!   `nonce = sample[4..16]`, `mask = ChaCha20(hp_key, counter, nonce,
//!   {0,0,0,0,0})`.
//!
//! Bounded ECB exception (`docs/specs/decisions.md` §1.19, §1.20): one
//! block is encrypted per call and only the mask leaves; raw block
//! encryption stays internal to the crate.
//!
//! Validation: RFC 9001 appendix A vectors (this module's tests).

use crate::Error;
use crate::cipher::chacha20::{block, initial_state};
use crate::cipher::{Aes, BlockCipher};
use crate::policy::exception::{self, Exception};
use crate::secret::SecretArray;

/// Header protection key for one direction (`quic hp`).
pub enum QuicHeaderProtection {
    /// AES-128 or AES-256 (AES-GCM suites).
    Aes(Box<Aes>),
    /// ChaCha20 (ChaCha20-Poly1305 suite), key wiped on `Drop`.
    ChaCha20(SecretArray<32>),
}

impl core::fmt::Debug for QuicHeaderProtection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Aes(_) => "QuicHeaderProtection(AES, redacted)",
            Self::ChaCha20(_) => "QuicHeaderProtection(ChaCha20, redacted)",
        })
    }
}

impl QuicHeaderProtection {
    /// AES key (16 or 32 bytes).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] for any other size.
    pub fn aes(key: &[u8]) -> Result<Self, Error> {
        if key.len() != 16 && key.len() != 32 {
            return Err(Error::InvalidLength);
        }
        // Bounded one-block ECB exception (decisions.md §1.19, §1.20).
        exception::grant(Exception::HeaderProtectionMask);
        Ok(Self::Aes(Box::new(Aes::new(key)?)))
    }

    /// ChaCha20 key (32 bytes).
    #[must_use]
    pub fn chacha20(key: &[u8; 32]) -> Self {
        exception::grant(Exception::HeaderProtectionMask);
        Self::ChaCha20(SecretArray::new(*key))
    }

    /// 5-byte mask for `sample`.
    #[must_use]
    pub fn mask(&self, sample: &[u8; 16]) -> [u8; 5] {
        let mut out = [0u8; 5];
        match self {
            Self::Aes(a) => {
                let mut b = *sample;
                a.encrypt_blocks(crate::cipher::RAW, core::slice::from_mut(&mut b));
                crate::util::copy_at(&mut out, 0, b.get(..5).unwrap_or(&[]));
            }
            Self::ChaCha20(k) => {
                let (c, n) = sample.split_at(4);
                let counter = u32::from_le_bytes([
                    c.first().copied().unwrap_or(0),
                    c.get(1).copied().unwrap_or(0),
                    c.get(2).copied().unwrap_or(0),
                    c.get(3).copied().unwrap_or(0),
                ]);
                let mut nonce = [0u8; 12];
                crate::util::copy_at(&mut nonce, 0, n);
                let mut state = initial_state(k.expose_secret(), counter, &nonce);
                let mut ks = block(&state);
                crate::util::copy_at(&mut out, 0, ks.get(..5).unwrap_or(&[]));
                crate::sys::zeroize(&mut ks);
                crate::sys::zeroize(&mut state);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 9001 appendix A.2 (AES-128) and A.5 (ChaCha20).
    #[test]
    fn rfc9001_masks() {
        let hp = QuicHeaderProtection::aes(&hex("9f50449e04a0e810283a1e9933adedd2")).unwrap();
        let s: [u8; 16] = hex("d1b1c98dd7689fb8ec11d242b123dc9b").try_into().unwrap();
        assert_eq!(hp.mask(&s).to_vec(), hex("437b9aec36"));
        let hp = QuicHeaderProtection::aes(&hex("c206b8d9b9f0f37644430b490eeaa314")).unwrap();
        let s: [u8; 16] = hex("2cd0991cd25b0aac406a5816b6394100").try_into().unwrap();
        assert_eq!(hp.mask(&s).to_vec(), hex("2ec0d8356a"));
        let k: [u8; 32] = hex("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4")
            .try_into()
            .unwrap();
        let hp = QuicHeaderProtection::chacha20(&k);
        let s: [u8; 16] = hex("5e5cd55c41f69080575d7999c25a5bfb").try_into().unwrap();
        assert_eq!(hp.mask(&s).to_vec(), hex("aefefe7d03"));
    }
}
