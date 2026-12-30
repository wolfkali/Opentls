//! ChaCha20-Poly1305 (RFC 8439 §2.8) and XChaCha20-Poly1305
//! (draft-irtf-cfrg-xchacha, 192-bit nonce).
//!
//! Encryption and decryption **in place**. On decryption the tag is verified
//! (in constant time) **before** any decryption: on failure the buffer stays
//! encrypted and no plaintext is ever exposed.
//!
//! Validation: `tests/chacha_poly.rs`
//! (`chacha20poly1305_matches_cryptography`,
//! `xchacha20poly1305_is_hchacha_then_chacha`, `hchacha20_vector` from the
//! XChaCha draft); `tests::long_message_known_answers`,
//! `tests::tampered_messages_write_nothing`.

use crate::Error;
use crate::cipher::chacha20::{ChaCha20, block, hchacha20, initial_state};
use crate::mac::Poly1305;
use crate::secret::Wiped;
use crate::sys::zeroize;

/// ChaCha20-Poly1305 (RFC 8439), 96-bit nonce.
pub struct ChaCha20Poly1305 {
    /// 256-bit key (wiped on `Drop`).
    key: [u8; 32],
}

impl ChaCha20Poly1305 {
    /// Explicit copy of the keyed context (no implicit `Clone` on
    /// key-dependent states, decisions.md §1.1).
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self { key: self.key }
    }

    /// Key size in bytes.
    pub const KEY_LEN: usize = 32;
    /// Tag size in bytes.
    pub const TAG_LEN: usize = 16;
    /// Nonce size in bytes.
    pub const NONCE_LEN: usize = 12;

    /// Creates a context for `key`.
    #[must_use]
    pub fn new(key: &[u8; 32]) -> Self {
        Self { key: *key }
    }

    /// Poly1305 tag over `AAD ‖ pad ‖ C ‖ pad ‖ len(AAD) ‖ len(C)` with the
    /// one-time key from block 0 (RFC 8439 §2.8); the key is wiped after use.
    fn mac(&self, nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
        let mut block0 = block(&initial_state(&self.key, 0, nonce));
        let mut otk = Wiped::new([0u8; 32]);
        crate::util::copy_at(&mut otk, 0, &block0);
        zeroize(&mut block0);
        Self::mac_with_otk(&otk.0, aad, ct)
    }

    /// Key bytes (batch API, `crate::batch`: the states of several messages
    /// are built side by side).
    pub(crate) fn key_bytes(&self) -> &[u8; 32] {
        &self.key
    }

    /// RFC 8439 length bound, for the batch API.
    pub(crate) fn check_len_batch(len: usize) -> Result<(), Error> {
        Self::check_len(len)
    }

    /// Poly1305 tag of [`Self::mac`] from an already computed one-time key
    /// `otk` (first 32 bytes of keystream block 0).
    pub(crate) fn mac_with_otk(otk: &[u8; 32], aad: &[u8], ct: &[u8]) -> [u8; 16] {
        let mut p = Poly1305::new(otk);
        p.update(aad);
        p.pad16();
        p.update(ct);
        p.pad16();
        p.update(&(aad.len() as u64).to_le_bytes());
        p.update(&(ct.len() as u64).to_le_bytes());
        p.finalize()
    }

    /// Maximum message length: 2^32 − 1 blocks of 64 bytes (RFC 8439).
    fn check_len(len: usize) -> Result<(), Error> {
        if len as u128 > (u128::from(u32::MAX)) * 64 {
            Err(Error::InvalidLength)
        } else {
            Ok(())
        }
    }

    /// Encrypts `buf` in place and returns the tag.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if the message exceeds the RFC limit.
    pub fn seal_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; 16], Error> {
        crate::selftest::gate(crate::selftest::Family::Aead)?;
        Self::check_len(buf.len())?;
        ChaCha20::new(&self.key, nonce, 1).apply_keystream(buf);
        Ok(self.mac(nonce, aad, buf))
    }

    /// Verifies `tag`, then decrypts `buf` in place.
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] if the tag is invalid (the buffer is then
    /// left untouched, encrypted).
    pub fn open_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), Error> {
        crate::selftest::gate(crate::selftest::Family::Aead)?;
        Self::check_len(buf.len())?;
        let mut expected = self.mac(nonce, aad, buf);
        let ok = crate::ct::eq(&expected, tag);
        zeroize(&mut expected);
        if !ok {
            return Err(Error::VerificationFailed);
        }
        ChaCha20::new(&self.key, nonce, 1).apply_keystream(buf);
        Ok(())
    }

    /// **Streaming** encryption for `nonce`: associated data, then plaintext in
    /// chunks, tag at the end ([`ChaCha20Poly1305Sealer::finish`]). Same result
    /// as [`ChaCha20Poly1305::seal_in_place`] on the concatenated chunks. No
    /// decryption counterpart (plaintext must only come out after the tag is
    /// verified).
    ///
    /// # Errors
    ///
    /// AEAD family self-tests failed.
    pub fn sealer(&self, nonce: &[u8; 12]) -> Result<ChaCha20Poly1305Sealer, Error> {
        crate::selftest::gate(crate::selftest::Family::Aead)?;
        let mut block0 = block(&initial_state(&self.key, 0, nonce));
        let mut otk = Wiped::new([0u8; 32]);
        crate::util::copy_at(&mut otk, 0, &block0);
        zeroize(&mut block0);
        Ok(ChaCha20Poly1305Sealer {
            stream: ChaCha20::new(&self.key, nonce, 1),
            mac: Poly1305::new(&otk.0),
            aad_len: 0,
            ct_len: 0,
            in_text: false,
        })
    }
}

/// Streaming ChaCha20-Poly1305 encryption (see [`ChaCha20Poly1305::sealer`]);
/// keystream and Poly1305 state wiped on drop.
pub struct ChaCha20Poly1305Sealer {
    /// ChaCha20 stream (initial counter 1).
    stream: ChaCha20,
    /// MAC in progress.
    mac: Poly1305,
    /// Associated data length.
    aad_len: u64,
    /// Ciphertext length.
    ct_len: u64,
    /// `true` from the first plaintext byte on.
    in_text: bool,
}

impl ChaCha20Poly1305Sealer {
    /// Adds associated data (before any plaintext).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] once plaintext has started.
    pub fn aad(&mut self, aad: &[u8]) -> Result<(), Error> {
        if self.in_text {
            return Err(Error::InvalidInput);
        }
        self.aad_len = self
            .aad_len
            .checked_add(aad.len() as u64)
            .ok_or(Error::InvalidLength)?;
        self.mac.update(aad);
        Ok(())
    }

    /// Encrypts `buf` in place (next plaintext chunk).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] beyond 2^32 blocks of 64 bytes.
    pub fn encrypt(&mut self, buf: &mut [u8]) -> Result<(), Error> {
        let total = self
            .ct_len
            .checked_add(buf.len() as u64)
            .filter(|&l| u128::from(l) <= u128::from(u32::MAX) * 64)
            .ok_or(Error::InvalidLength)?;
        if !self.in_text {
            self.mac.pad16();
            self.in_text = true;
        }
        self.stream.apply_keystream(buf);
        self.mac.update(buf);
        self.ct_len = total;
        Ok(())
    }

    /// Finishes and returns the 16-byte tag.
    #[must_use]
    pub fn finish(self) -> [u8; 16] {
        let Self {
            mut mac,
            aad_len,
            ct_len,
            ..
        } = self;
        // Padding of the last field (associated data or ciphertext).
        mac.pad16();
        mac.update(&aad_len.to_le_bytes());
        mac.update(&ct_len.to_le_bytes());
        mac.finalize()
    }
}

impl core::fmt::Debug for ChaCha20Poly1305Sealer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ChaCha20Poly1305Sealer { .. }")
    }
}

/// XChaCha20-Poly1305: 192-bit nonce, can be drawn at random with no
/// practical collision risk.
pub struct XChaCha20Poly1305 {
    /// 256-bit key (wiped on `Drop`).
    key: [u8; 32],
}

impl XChaCha20Poly1305 {
    /// Explicit copy of the keyed context (no implicit `Clone` on
    /// key-dependent states, decisions.md §1.1).
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self { key: self.key }
    }

    /// Key size in bytes.
    pub const KEY_LEN: usize = 32;
    /// Tag size in bytes.
    pub const TAG_LEN: usize = 16;
    /// Nonce size in bytes.
    pub const NONCE_LEN: usize = 24;

    /// Creates a context for `key`.
    #[must_use]
    pub fn new(key: &[u8; 32]) -> Self {
        Self { key: *key }
    }

    /// Derives the HChaCha20 subkey and the 12-byte XChaCha20 nonce
    /// (draft-irtf-cfrg-xchacha §2.3); the subkey is secret.
    fn inner(&self, nonce: &[u8; 24]) -> (ChaCha20Poly1305, [u8; 12]) {
        let mut n16 = [0u8; 16];
        let mut n12 = [0u8; 12];
        crate::util::copy_at(&mut n16, 0, nonce.get(..16).unwrap_or(&[]));
        crate::util::copy_at(&mut n12, 4, nonce.get(16..).unwrap_or(&[]));
        let sub = hchacha20(&self.key, &n16);
        (ChaCha20Poly1305::new(sub.expose_secret()), n12)
    }

    /// Encrypts `buf` in place and returns the tag.
    ///
    /// # Errors
    ///
    /// See [`ChaCha20Poly1305::seal_in_place`].
    pub fn seal_in_place(
        &self,
        nonce: &[u8; 24],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; 16], Error> {
        let (aead, n) = self.inner(nonce);
        aead.seal_in_place(&n, aad, buf)
    }

    /// Verifies `tag`, then decrypts `buf` in place.
    ///
    /// # Errors
    ///
    /// See [`ChaCha20Poly1305::open_in_place`].
    pub fn open_in_place(
        &self,
        nonce: &[u8; 24],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), Error> {
        let (aead, n) = self.inner(nonce);
        aead.open_in_place(&n, aad, buf, tag)
    }
}

/// Implements `Drop` (key wiping) and a redacted `Debug`.
macro_rules! drop_debug {
    ($t:ident) => {
        impl Drop for $t {
            fn drop(&mut self) {
                zeroize(&mut self.key);
            }
        }
        impl core::fmt::Debug for $t {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($t), " { .. }"))
            }
        }
    };
}
drop_debug!(ChaCha20Poly1305);
drop_debug!(XChaCha20Poly1305);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::chacha20::hchacha20;

    /// Lowercase hex.
    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Tags of long messages (long enough for the vector Poly1305) computed by
    /// OpenSSL 4.0.4 through Python `cryptography`: key `00 01 02…`, nonce
    /// `40 41 … 4b`, byte `i` of the message `7i + ⌊i / 256⌋ mod 256`.
    #[test]
    fn long_message_known_answers() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce: [u8; 12] = core::array::from_fn(|i| 0x40 + i as u8);
        for (len, want) in [
            (1000usize, 0x4565a7aeff256e8b92731d9c9ac62ebe_u128),
            (16384, 0xcb4d065a829bcf2eef08fef0d8d7f50b),
            (16401, 0x5644913edad492d68fcfa7578ceeb107),
        ] {
            let mut m: Vec<u8> = (0..len).map(|i| (i * 7 + (i >> 8)) as u8).collect();
            let tag = ChaCha20Poly1305::new(&key)
                .seal_in_place(&nonce, b"opentls long message", &mut m)
                .unwrap();
            assert_eq!(u128::from_be_bytes(tag), want, "{len}");
        }
    }

    /// One flipped bit in the tag, the ciphertext or the AAD: opening fails
    /// and the buffer still holds the ciphertext, byte for byte.
    #[test]
    fn tampered_messages_write_nothing() {
        let aead = ChaCha20Poly1305::new(&[0x3c; 32]);
        for len in [0usize, 1, 511, 512, 513, 1024, 4099] {
            let mut ct: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let aad = [7u8; 20];
            let tag = aead.seal_in_place(&[9; 12], &aad, &mut ct).unwrap();
            let refused = |aad: &[u8], sent: &[u8], tag: &[u8; 16]| {
                let mut buf = sent.to_vec();
                let r = aead.open_in_place(&[9; 12], aad, &mut buf, tag);
                assert_eq!(r, Err(Error::VerificationFailed), "{len}");
                assert_eq!(buf, sent, "{len}");
            };
            for bit in 0..128 {
                let mut t = tag;
                t[bit / 8] ^= 1 << (bit % 8);
                refused(&aad, &ct, &t);
            }
            for at in [0, len / 2, len.saturating_sub(1)] {
                let mut c = ct.clone();
                if let Some(b) = c.get_mut(at) {
                    *b ^= 0x80;
                    refused(&aad, &c, &tag);
                }
            }
            refused(&aad[1..], &ct, &tag);
        }
    }

    /// HChaCha20: vector §2.2.1 of draft-irtf-cfrg-xchacha.
    #[test]
    fn hchacha20_vector() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce = [
            0, 0, 0, 0x09, 0, 0, 0, 0x4a, 0, 0, 0, 0, 0x31, 0x41, 0x59, 0x27,
        ];
        assert_eq!(
            hex(hchacha20(&key, &nonce).expose_secret()),
            "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"
        );
    }

    /// XChaCha20-Poly1305 = HChaCha20 then ChaCha20-Poly1305 (subkey,
    /// nonce `0⁴ ‖ nonce[16..24]`).
    #[test]
    fn xchacha20poly1305_is_hchacha_then_chacha() {
        let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(7));
        let nonce: [u8; 24] = core::array::from_fn(|i| (i as u8).wrapping_mul(13) ^ 0x5a);
        let msg: Vec<u8> = (0..300u16).map(|i| (i % 251) as u8).collect();
        let mut a = msg.clone();
        let tag = XChaCha20Poly1305::new(&key)
            .seal_in_place(&nonce, b"ad", &mut a)
            .unwrap();
        let mut n16 = [0u8; 16];
        n16.copy_from_slice(&nonce[..16]);
        let sub = hchacha20(&key, &n16);
        let mut n12 = [0u8; 12];
        n12[4..].copy_from_slice(&nonce[16..]);
        let mut b = msg.clone();
        let tag2 = ChaCha20Poly1305::new(sub.expose_secret())
            .seal_in_place(&n12, b"ad", &mut b)
            .unwrap();
        assert_eq!((a.clone(), tag), (b, tag2));
        XChaCha20Poly1305::new(&key)
            .open_in_place(&nonce, b"ad", &mut a, &tag)
            .unwrap();
        assert_eq!(a, msg);
    }
}
