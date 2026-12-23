//! PASETO cryptographic constructions (decisions.md §1.24): PAE encoding
//! and the full authenticated `v5.local` construction (AES-256-CTR +
//! HMAC-SHA-384, *encrypt-then-MAC*).
//!
//! Bounded exception: CTR mode, removed from the public API (§1.12), is used
//! only here, inside the construction; it is never exposed on its own. The
//! tag is verified in constant time before any decryption.
//!
//! The token format (header, base64url, footer, refused versions) is in
//! `formats_store::paseto`.
//!
//! Tests: `v5.json` vectors from `paseto-standard/test-vectors`
//! (`formats-store` tests), module tests (CTR counter, PAE).

use crate::Error;
use crate::cipher::Aes;
use crate::digest::DigestAlgorithm;
use crate::mac::HmacAny;
use crate::secret::SecretBytes;

/// `v5.local.` header (trailing dot included).
pub const V5_LOCAL_HEADER: &[u8] = b"v5.local.";
/// `v5.local` nonce size.
pub const V5_NONCE_LEN: usize = 32;
/// `v5.local` HMAC-SHA-384 tag size.
pub const V5_TAG_LEN: usize = 48;
/// `v5.local` key size.
pub const V5_KEY_LEN: usize = 32;

/// `PAE(pieces)`: number of pieces, then each piece's length, as 64-bit
/// little-endian integers with the top bit cleared.
#[must_use]
pub fn pae(pieces: &[&[u8]]) -> Vec<u8> {
    /// `LE64` (top bit cleared).
    fn le64(n: usize) -> [u8; 8] {
        let v = u64::try_from(n).unwrap_or(u64::MAX) & (u64::MAX >> 1);
        v.to_le_bytes()
    }
    let total: usize = pieces.iter().map(|p| p.len() + 8).sum::<usize>() + 8;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&le64(pieces.len()));
    for p in pieces {
        out.extend_from_slice(&le64(p.len()));
        out.extend_from_slice(p);
    }
    out
}

/// `v5.local` keys derived from `k` and the nonce.
struct V5Keys {
    /// AES-256 key.
    ek: SecretBytes,
    /// Initial counter block.
    n2: [u8; 16],
    /// HMAC-SHA-384 key.
    ak: SecretBytes,
}

/// Derives `Ek`, `n2` and `Ak` (HKDF-SHA-384, empty salt, `n` in `info`).
fn v5_keys(k: &[u8], n: &[u8; V5_NONCE_LEN]) -> Result<V5Keys, Error> {
    if k.len() != V5_KEY_LEN {
        return Err(Error::InvalidLength);
    }
    let info = |label: &[u8]| {
        let mut v = label.to_vec();
        v.extend_from_slice(n);
        v
    };
    let mut tmp = SecretBytes::zeroed(48);
    crate::kdf::hkdf(
        DigestAlgorithm::Sha384,
        &[],
        k,
        &info(b"paseto-encryption-key"),
        tmp.expose_secret_mut(),
    )?;
    let mut ak = SecretBytes::zeroed(48);
    crate::kdf::hkdf(
        DigestAlgorithm::Sha384,
        &[],
        k,
        &info(b"paseto-auth-key-for-aead"),
        ak.expose_secret_mut(),
    )?;
    let t = tmp.expose_secret();
    let ek = SecretBytes::from_slice(t.get(..32).ok_or(Error::InvalidLength)?);
    let n2: [u8; 16] = t
        .get(32..48)
        .and_then(|s| s.try_into().ok())
        .ok_or(Error::InvalidLength)?;
    Ok(V5Keys { ek, n2, ak })
}

/// In-place AES-256-CTR: first key-stream block = `AES(Ek, n2)`, counter
/// incremented as a 128-bit big-endian integer (modulo 2^128).
fn ctr(ek: &[u8], n2: [u8; 16], buf: &mut [u8]) -> Result<(), Error> {
    // Bounded AES-256-CTR exception (decisions.md §1.24).
    crate::policy::exception::grant(crate::policy::exception::Exception::AesCtrInPasetoV5);
    let aes = Aes::new(ek)?;
    let mut counter = u128::from_be_bytes(n2);
    for chunk in buf.chunks_mut(16) {
        let mut ks = counter.to_be_bytes();
        aes.encrypt_block(&mut ks);
        for (b, k) in chunk.iter_mut().zip(ks) {
            *b ^= k;
        }
        counter = counter.wrapping_add(1);
    }
    Ok(())
}

/// Tag `HMAC-SHA-384(Ak, PAE(h, n, c, f, i))`.
fn v5_tag(keys: &V5Keys, n: &[u8], c: &[u8], f: &[u8], i: &[u8]) -> Result<HmacAny, Error> {
    let mut m = HmacAny::new(DigestAlgorithm::Sha384, keys.ak.expose_secret())?;
    m.update(&pae(&[V5_LOCAL_HEADER, n, c, f, i]));
    Ok(m)
}

/// Seals `m` (`v5.local`) with key `k` (32 bytes) and nonce `n` (32 random
/// bytes, supplied by the caller); returns `(c, t)`.
///
/// # Errors
///
/// Wrong key size; primitive failure.
pub fn v5_local_seal(
    k: &[u8],
    n: &[u8; V5_NONCE_LEN],
    m: &[u8],
    footer: &[u8],
    implicit: &[u8],
) -> Result<(Vec<u8>, [u8; V5_TAG_LEN]), Error> {
    let keys = v5_keys(k, n)?;
    let mut c = m.to_vec();
    ctr(keys.ek.expose_secret(), keys.n2, &mut c)?;
    let mut t = [0u8; V5_TAG_LEN];
    v5_tag(&keys, n, &c, footer, implicit)?.finalize_into(&mut t)?;
    Ok((c, t))
}

/// Opens `(c, t)` (`v5.local`): tag verified in constant time, then
/// decryption; plaintext in protected memory.
///
/// # Errors
///
/// [`Error::VerificationFailed`] if the tag does not match; wrong key size.
pub fn v5_local_open(
    k: &[u8],
    n: &[u8; V5_NONCE_LEN],
    c: &[u8],
    t: &[u8],
    footer: &[u8],
    implicit: &[u8],
) -> Result<SecretBytes, Error> {
    let keys = v5_keys(k, n)?;
    if t.len() != V5_TAG_LEN {
        return Err(Error::VerificationFailed);
    }
    v5_tag(&keys, n, c, footer, implicit)?.verify(t)?;
    let mut out = SecretBytes::from_slice(c);
    ctr(keys.ek.expose_secret(), keys.n2, out.expose_secret_mut())?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pae_matches_specification() {
        assert_eq!(pae(&[]), [0u8; 8]);
        assert_eq!(
            pae(&[b""]),
            [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            pae(&[b"test"]),
            [
                1, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, b't', b'e', b's', b't'
            ]
        );
    }

    /// Full 128-bit counter (Common.md: carry up to the leftmost byte, wrap to
    /// zero).
    #[test]
    fn ctr_counter_wraps_on_128_bits() {
        let key = [9u8; 32];
        let aes = Aes::new(&key).unwrap();
        for (start, next) in [
            (0xffu128, 0x100u128),
            (0xffff_ffff, 0x1_0000_0000),
            (u128::MAX, 0),
        ] {
            let mut buf = [0u8; 32];
            ctr(&key, start.to_be_bytes(), &mut buf).unwrap();
            let mut b2 = next.to_be_bytes();
            aes.encrypt_block(&mut b2);
            assert_eq!(&buf[16..], &b2);
        }
    }

    #[test]
    fn seal_open_and_tamper() {
        let k = [7u8; 32];
        let n = [1u8; 32];
        let (c, t) = v5_local_seal(&k, &n, b"bonjour", b"f", b"i").unwrap();
        assert_eq!(
            v5_local_open(&k, &n, &c, &t, b"f", b"i")
                .unwrap()
                .expose_secret(),
            b"bonjour"
        );
        assert_eq!(
            v5_local_open(&k, &n, &c, &t, b"g", b"i").map(|_| ()),
            Err(Error::VerificationFailed)
        );
        assert_eq!(
            v5_local_open(&k, &n, &c, &t, b"f", b"").map(|_| ()),
            Err(Error::VerificationFailed)
        );
        let mut bad = c.clone();
        bad[0] ^= 1;
        assert_eq!(
            v5_local_open(&k, &n, &bad, &t, b"f", b"i").map(|_| ()),
            Err(Error::VerificationFailed)
        );
        assert_eq!(
            v5_local_seal(&[0u8; 16], &n, b"", b"", b"").map(|_| ()),
            Err(Error::InvalidLength)
        );
    }
}
