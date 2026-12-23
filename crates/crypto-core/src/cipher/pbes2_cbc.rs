//! **Bounded exception**: AES-CBC with PKCS#7 padding, reserved for PBES2
//! (`docs/specs/decisions.md` §1.12).
//!
//! Unauthenticated CBC is prohibited (`CLAUDE.md` §0.2). Yet it remains the
//! only encryption that OpenSSL reads and writes in
//! `EncryptedPrivateKeyInfo` (PKCS#8) and in PKCS#12 encrypted bags ("AEAD
//! ciphers not supported"). This deliberately narrow API serves only
//! `formats_store::pkcs5`:
//!
//! - **AES only** (type [`Aes`], 128/192/256 bits depending on the key), no
//!   generic cipher;
//! - no streaming, no CTS, no implicit IV: the caller supplies the random
//!   PBES2 IV;
//! - the padding check is constant time and its failure is
//!   indistinguishable from a wrong password ([`Error::VerificationFailed`]).
//!
//! Integrity is provided by the PBMAC1 MAC in PKCS#12. PKCS#8 has no MAC:
//! a documented limitation of the standard.
//!
//! Validation: `tests/aes_modes.rs` (`pbes2_cbc_matches_openssl_enc`,
//! `pkcs7_padding`); PKCS#8 / PKCS#12 differential tests in `formats-store`.

use super::Aes;
use super::modes;
use crate::Error;
use crate::policy::exception::{self, Exception};

/// Encrypts a batch of blocks in place with AES-CBC; `iv` becomes the last
/// ciphertext block. The caller adds PKCS#7 padding with [`pkcs7_pad`].
pub fn encrypt(aes: &Aes, iv: &mut [u8; 16], blocks: &mut [[u8; 16]]) {
    exception::grant(Exception::AesCbcInPbes2);
    modes::cbc_encrypt(aes, iv, blocks);
}

/// Decrypts a batch of blocks in place with AES-CBC; `iv` becomes the last
/// ciphertext block received. Padding is then checked with
/// [`pkcs7_unpad_len`].
pub fn decrypt(aes: &Aes, iv: &mut [u8; 16], blocks: &mut [[u8; 16]]) {
    exception::grant(Exception::AesCbcInPbes2);
    modes::cbc_decrypt(aes, iv, blocks);
}

/// Appends 1 to 16 bytes of PKCS#7 padding; returns its length.
pub fn pkcs7_pad(data: &mut Vec<u8>) -> usize {
    modes::pkcs7_pad(data, 16)
}

/// Checks PKCS#7 padding (16-byte blocks) in **constant time** and returns
/// the message length without padding.
///
/// # Errors
///
/// [`Error::VerificationFailed`] if the padding is invalid, without detail
/// (no padding oracle).
pub fn pkcs7_unpad_len(data: &[u8]) -> Result<usize, Error> {
    modes::pkcs7_unpad_len(data, 16)
}
