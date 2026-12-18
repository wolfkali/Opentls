//! AES-CBC with PKCS#7 padding for PBES2 ([`crate::pkcs5`]), **the only
//! bounded CBC exception** (`docs/specs/decisions.md` §1.12): encrypted
//! PKCS#8 and encrypted PKCS#12 bags. Camellia, ARIA and SM4 are removed.
//!
//! Decryption failures are uniform ([`Error::DecryptionFailed`]:
//! no padding oracle) and the plaintext stays in protected memory.
//!
//! Validation: module tests; PKCS#8 / PKCS#12 differential tests
//! against OpenSSL (`tests/pkcs5_oracles.rs`, `tests/pkcs12_oracles.rs`).

use crypto_core::cipher::{Aes, pbes2_cbc};
use crypto_core::secret::{SecretArray, SecretBytes};

use crate::Error;

/// Encrypts `plain` with AES-CBC and PKCS#7 padding, into a protected buffer.
///
/// # Errors
///
/// Invalid key size; size beyond the addressable range.
pub(crate) fn encrypt_padded(
    key: &[u8],
    iv: &[u8; 16],
    plain: &[u8],
) -> Result<SecretBytes, Error> {
    let aes = Aes::new(key)?;
    let pad = 16 - plain.len() % 16;
    let total = plain.len().checked_add(pad).ok_or(Error::TooLarge)?;
    let mut buf = SecretBytes::zeroed(total);
    {
        let b = buf.expose_secret_mut();
        let (head, tail) = b
            .split_at_mut_checked(plain.len())
            .ok_or(Error::OutputSize)?;
        head.copy_from_slice(plain);
        // `pad` ≤ 16: exact conversion.
        tail.fill(pad as u8);
        let mut chain = *iv;
        pbes2_cbc::encrypt(&aes, &mut chain, b.as_chunks_mut::<16>().0);
    }
    Ok(buf)
}

/// Decrypts (AES-CBC) and removes the padding; plaintext in protected memory.
///
/// # Errors
///
/// [`Error::DecryptionFailed`] for any failure (key, length, padding).
pub(crate) fn decrypt_padded(key: &[u8], iv: &[u8; 16], ct: &[u8]) -> Result<SecretBytes, Error> {
    if ct.is_empty() || !ct.len().is_multiple_of(16) {
        return Err(Error::DecryptionFailed);
    }
    let aes = Aes::new(key).map_err(|_| Error::DecryptionFailed)?;
    // Last block first, on the stack (wiped on drop): its padding gives
    // the exact plaintext size, so the protected buffer (a locked
    // allocation, costly) is allocated once, without a trimmed copy.
    let split = ct.len() - 16;
    let (head, tail) = ct.split_at_checked(split).ok_or(Error::DecryptionFailed)?;
    let mut chain = match head.len() {
        0 => *iv,
        n => <[u8; 16]>::try_from(head.get(n - 16..).unwrap_or(&[]))
            .map_err(|_| Error::DecryptionFailed)?,
    };
    let mut last =
        SecretArray::<16>::new(<[u8; 16]>::try_from(tail).map_err(|_| Error::DecryptionFailed)?);
    pbes2_cbc::decrypt(
        &aes,
        &mut chain,
        core::slice::from_mut(last.expose_secret_mut()),
    );
    let n_last =
        pbes2_cbc::pkcs7_unpad_len(last.expose_secret()).map_err(|_| Error::DecryptionFailed)?;
    let mut out = SecretBytes::zeroed(split + n_last);
    let (body, end) = out.expose_secret_mut().split_at_mut(split);
    body.copy_from_slice(head);
    let mut chain = *iv;
    pbes2_cbc::decrypt(&aes, &mut chain, body.as_chunks_mut::<16>().0);
    end.copy_from_slice(last.expose_secret().get(..n_last).unwrap_or(&[]));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_all_key_sizes() {
        let iv = [9u8; 16];
        for key_len in [16usize, 24, 32] {
            let key = vec![0x31u8; key_len];
            for len in [0usize, 15, 16, 40] {
                let plain = vec![0xC3u8; len];
                let ct = encrypt_padded(&key, &iv, &plain).unwrap();
                let back = decrypt_padded(&key, &iv, ct.expose_secret()).unwrap();
                assert!(back.ct_eq(&plain), "{key_len} {len}");
            }
        }
        assert!(decrypt_padded(&[0x31; 16], &iv, &[0u8; 16]).is_err());
    }
}
