//! TPM key derivations with SHA-256: `KDFa` (Part 1 §11.4.10.2, SP 800-108
//! counter mode with HMAC) and `KDFe` (Part 1 §11.4.10.3, SP 800-56A
//! one-step), and the XOR parameter obfuscation (Part 1 §11.4.7.3).
//!
//! The TCG publishes no test vectors. The expected values of the tests were
//! computed twice outside this project: with the `KBKDFHMAC` and
//! `ConcatKDFHash` classes of Python `cryptography`, and from the formulas
//! with Python `hmac` / `hashlib`. The software TPM confirms them end to end
//! (`swtpm_tests`).

use crate::Error;
use crypto_core::ct::wipe;
use crypto_core::digest::Sha256;
use crypto_core::mac::Hmac;
use crypto_core::secret::SecretBytes;

/// `KDFa(SHA-256, key, label, u, v, 8·out.len())` into `out`. `label` is
/// given without its terminating zero.
pub(super) fn kdfa(
    key: &[u8],
    label: &[u8],
    u: &[u8],
    v: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let bits = u32::try_from(out.len())
        .ok()
        .and_then(|n| n.checked_mul(8))
        .ok_or(Error::TooLarge)?;
    for (i, chunk) in (1u32..).zip(out.chunks_mut(32)) {
        let mut h = Hmac::<Sha256>::new(key);
        for part in [&i.to_be_bytes(), label, &[0], u, v, &bits.to_be_bytes()] {
            h.update(part);
        }
        let mut block = h.finalize();
        for (o, b) in chunk.iter_mut().zip(block.iter()) {
            *o = *b;
        }
        wipe(&mut block);
    }
    Ok(())
}

/// `KDFe(SHA-256, z, label, party_u, party_v, 256)`.
pub(super) fn kdfe(z: &[u8], label: &[u8], party_u: &[u8], party_v: &[u8]) -> SecretBytes {
    let mut h = Sha256::default();
    for part in [&1u32.to_be_bytes(), z, label, &[0], party_u, party_v] {
        h.update(part);
    }
    let mut block = h.finalize();
    let out = SecretBytes::from_slice(&block);
    wipe(&mut block);
    out
}

/// XORs `data` in place with the mask derived from `key` (session key, then
/// authorization value) and the two nonces, newer first.
pub(super) fn xor_obfuscate(
    key: &[u8],
    nonce_newer: &[u8],
    nonce_older: &[u8],
    data: &mut [u8],
) -> Result<(), Error> {
    let mut mask = SecretBytes::zeroed(data.len());
    kdfa(
        key,
        b"XOR",
        nonce_newer,
        nonce_older,
        mask.expose_secret_mut(),
    )?;
    for (d, m) in data.iter_mut().zip(mask.expose_secret()) {
        *d ^= m;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lowercase hexadecimal.
    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn independent_known_answers() {
        let key: Vec<u8> = (0..32).collect();
        let (u, v) = ([0x11; 32], [0x22; 32]);
        let mut a = [0; 32];
        kdfa(&key, b"ATH", &u, &v, &mut a).unwrap();
        assert_eq!(
            hex(&a),
            "a8679444f320a6d0a02c03cac153c458f28758eca056594e887fcefdc2d7e95b"
        );
        // Three blocks, the last one truncated.
        let mut x = [0; 70];
        xor_obfuscate(&key, &u, &v, &mut x).unwrap();
        assert_eq!(
            hex(&x),
            "2f7a768012497ffe57d7b11f66907381cfb68586210b59e805630853f6a7a766\
             44aa2eb2fc09a933dc5c5e8aaba1964e7bed54ce1e8c242b8d8710e1e3e3fb22\
             2f93d9c12be6"
        );
        assert_eq!(
            hex(kdfe(&[0xA5; 32], b"SECRET", &u, &v).expose_secret()),
            "0ea9db9d91b72b37ad3cbf4171299e14931a8bc523e4eb2641063430330a7cd3"
        );
    }
}
