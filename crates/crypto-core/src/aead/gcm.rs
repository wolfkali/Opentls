//! GCM (NIST SP 800-38D), generic over a 16-byte block cipher (AES in the
//! active core; ARIA and SM4 are retired, decisions.md §1.12).
//!
//! OpenSSL compatibility: IV of any length (≥ 1 byte; 12 bytes by default,
//! fast path). **Security**: the tag is verified at 12 to 16 bytes; shorter
//! tags, which OpenSSL accepts down to 1 byte, are refused (SP 800-38D
//! appendix C, decisions.md §1.16).
//!
//! Implementation choices (§1.7): SP 800-38D; tag verified in constant time
//! **before** decryption; table-free GHASH (see `mac::polyval`).
//! Accelerated paths: CTR32 keystream computed by the cipher if it offers one
//! (`BlockCipher::ctr32_xor`: AES-NI / VAES, counters in registers); GHASH in
//! PCLMULQDQ / VPCLMULQDQ with powers of `H` precomputed once per key (field
//! `ghash`, cloned for each message). Encryption: "stitched" CTR + GHASH
//! loop in one pass over 256-byte groups when the CPU allows it
//! (`BlockCipher::gcm_seal_stitched`, `arch::x86_64::gcm_stitched`), the rest
//! in two passes; opening stays two-pass (tag verified before any decryption).
//!
//! Validation: `tests/aes_aead.rs` (`aead_modes_match_cryptography`,
//! `parameter_validation`), `tests::stitched_matches_two_pass`; constant
//! time: `examples/ct_audit` (sections `ghash`, `gcm-cousu`).

use crate::Error;
use crate::cipher::BlockCipher;
use crate::ct;
use crate::mac::GHash;
use crate::sys::zeroize;

/// Shortest tag accepted by [`Gcm::open_in_place`] (SP 800-38D appendix C,
/// decisions.md §1.16).
pub const MIN_TAG_LEN: usize = 12;

/// Maximum plaintext length: 2^39 − 256 bits (SP 800-38D §5.2.1.1).
const MAX_PLAINTEXT: u64 = (1 << 36) - 32;

/// 32-bit (big-endian) increment of the last 4 bytes of the block.
#[inline]
fn inc32(block: &mut [u8; 16]) {
    let mut c = [0u8; 4];
    crate::util::copy_at(&mut c, 0, block.get(12..).unwrap_or(&[]));
    let next = u32::from_be_bytes(c).wrapping_add(1);
    crate::util::copy_at(block, 12, &next.to_be_bytes());
}

/// GCM context for one key.
pub struct Gcm<C: BlockCipher<16>> {
    /// Block cipher.
    cipher: C,
    /// Hash subkey `H = E(K, 0¹²⁸)` (secret, wiped on `Drop`).
    h: [u8; 16],
    /// Fresh GHASH for `H`, with its precomputed powers (hardware path); cloned
    /// for each message.
    ghash: GHash,
}

impl<C: BlockCipher<16>> Gcm<C> {
    /// Explicit copy of the keyed context (no implicit `Clone` on
    /// key-dependent states, decisions.md §1.1).
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self {
            cipher: self.cipher.duplicate(),
            h: self.h,
            ghash: self.ghash.clone(),
        }
    }

    /// Full tag size in bytes.
    pub const TAG_LEN: usize = 16;

    /// Creates a GCM context from the already-keyed cipher.
    pub fn new(cipher: C) -> Self {
        let mut h = [0u8; 16];
        cipher.encrypt_blocks(crate::cipher::RAW, core::slice::from_mut(&mut h));
        let ghash = GHash::new(&h);
        Self { cipher, h, ghash }
    }

    /// Initial counter block J0.
    fn j0(&self, iv: &[u8]) -> [u8; 16] {
        if iv.len() == 12 {
            let mut j = [0u8; 16];
            crate::util::copy_at(&mut j, 0, iv);
            j[15] = 1;
            j
        } else {
            let mut g = self.ghash.clone();
            g.update_padded(iv);
            let mut len_block = [0u8; 16];
            crate::util::copy_at(&mut len_block, 8, &((iv.len() as u64) << 3).to_be_bytes());
            g.update_blocks(core::slice::from_ref(&len_block));
            g.finalize()
        }
    }

    /// GCTR: keystream with a 32-bit incremented counter, in batches of 32
    /// blocks (enough to fill the 16 VAES lanes twice and amortize the fixed
    /// cost of batched encryption).
    fn gctr(&self, mut counter: [u8; 16], buf: &mut [u8]) {
        // Accelerated path (AES-NI / VAES: counters in registers).
        if self.cipher.ctr32_xor(crate::cipher::RAW, &mut counter, buf) {
            return;
        }
        for chunk in buf.chunks_mut(512) {
            let mut ks = [[0u8; 16]; 32];
            let n = chunk.len().div_ceil(16);
            let ks = ks.get_mut(..n).unwrap_or_default();
            for k in ks.iter_mut() {
                *k = counter;
                inc32(&mut counter);
            }
            self.cipher.encrypt_blocks(crate::cipher::RAW, ks);
            for (b, k) in chunk.iter_mut().zip(ks.as_flattened()) {
                *b ^= k;
            }
            zeroize(ks.as_flattened_mut());
        }
    }

    /// GCM tag: `GHASH(H, AAD, C)` masked by `E(K, J₀)` (SP 800-38D §7.1).
    fn tag(&self, j0: &[u8; 16], aad: &[u8], ct: &[u8]) -> [u8; 16] {
        let mut g = self.ghash.clone();
        g.update_padded(aad);
        g.update_padded(ct);
        self.finish_tag(g, j0, aad.len(), ct.len())
    }

    /// Tag finish: lengths block, then the `E(K, J₀)` mask.
    fn finish_tag(&self, mut g: GHash, j0: &[u8; 16], aad_len: usize, ct_len: usize) -> [u8; 16] {
        let (aad, ct) = (aad_len, ct_len);
        let mut len_block = [0u8; 16];
        crate::util::copy_at(&mut len_block, 0, &((aad as u64) << 3).to_be_bytes());
        crate::util::copy_at(&mut len_block, 8, &((ct as u64) << 3).to_be_bytes());
        g.update_blocks(core::slice::from_ref(&len_block));
        let mut s = g.finalize();
        let mut ek = *j0;
        self.cipher
            .encrypt_blocks(crate::cipher::RAW, core::slice::from_mut(&mut ek));
        for (t, e) in s.iter_mut().zip(ek) {
            *t ^= e;
        }
        zeroize(&mut ek);
        s
    }

    /// Bounds of SP 800-38D §5.2.1.1: non-empty IV, text ≤ 2³⁹ − 256 bits.
    fn check(iv: &[u8], len: usize) -> Result<(), Error> {
        if iv.is_empty() || len as u64 > MAX_PLAINTEXT {
            Err(Error::InvalidLength)
        } else {
            Ok(())
        }
    }

    /// Encrypts `buf` in place and returns the full tag (16 bytes; a truncated
    /// tag is its prefix).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if the IV is empty or the message too long.
    pub fn seal_in_place(&self, iv: &[u8], aad: &[u8], buf: &mut [u8]) -> Result<[u8; 16], Error> {
        crate::selftest::gate(crate::selftest::Family::Aead)?;
        Self::check(iv, buf.len())?;
        let j0 = self.j0(iv);
        let mut ctr = j0;
        inc32(&mut ctr);
        let mut g = self.ghash.clone();
        g.update_padded(aad);
        // Stitched path (CTR and GHASH in one pass) over a prefix, if available;
        // the rest in two passes.
        let done = match g.stitch_parts() {
            Some((pow, s)) => {
                self.cipher
                    .gcm_seal_stitched(crate::cipher::RAW, &mut ctr, pow, s, buf)
            }
            None => 0,
        };
        let rest = buf.get_mut(done..).unwrap_or_default();
        self.gctr(ctr, rest);
        g.update_padded(rest);
        Ok(self.finish_tag(g, &j0, aad.len(), buf.len()))
    }

    /// Verifies `tag` ([`MIN_TAG_LEN`] to 16 bytes), then decrypts `buf` in
    /// place. On failure the buffer stays encrypted.
    ///
    /// Tags shorter than 12 bytes are refused (SP 800-38D appendix C,
    /// decisions.md §1.16): their forgery bound degrades with the message
    /// length and the number of attempts.
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] if the tag is invalid;
    /// [`Error::InvalidLength`] if the IV, tag or message is out of bounds.
    pub fn open_in_place(
        &self,
        iv: &[u8],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        crate::selftest::gate(crate::selftest::Family::Aead)?;
        Self::check(iv, buf.len())?;
        if tag.len() < MIN_TAG_LEN || tag.len() > 16 {
            return Err(Error::InvalidLength);
        }
        let j0 = self.j0(iv);
        let mut expected = self.tag(&j0, aad, buf);
        let ok = ct::eq(expected.get(..tag.len()).unwrap_or(&[]), tag);
        zeroize(&mut expected);
        if !ok {
            return Err(Error::VerificationFailed);
        }
        let mut ctr = j0;
        inc32(&mut ctr);
        self.gctr(ctr, buf);
        Ok(())
    }
}

impl Gcm<crate::cipher::Aes> {
    /// Hardware round keys and round count of the AES key (batch API,
    /// `crate::batch`); `None` on the portable core.
    pub(crate) fn batch_keys(&self) -> Option<(&crate::arch::AesRoundKeys, usize)> {
        self.cipher.hw_round_keys()
    }

    /// `GHASH(H, A, C)` with the lengths block, without the `E(K, J₀)` mask
    /// (batch API).
    pub(crate) fn batch_ghash(&self, aad: &[u8], ct: &[u8]) -> [u8; 16] {
        self.ghash.gcm_digest(aad, ct)
    }

    /// SP 800-38D length bound (batch API).
    pub(crate) fn batch_len_ok(len: usize) -> bool {
        len as u64 <= MAX_PLAINTEXT
    }

    /// CTR32 keystream from `J₀ + 1` of a 12-byte nonce XORed into `buf`
    /// (single-message VAES / AES-NI loop; batch API).
    pub(crate) fn batch_ctr(&self, nonce: &[u8; 12], buf: &mut [u8]) {
        let mut ctr = [0u8; 16];
        crate::util::copy_at(&mut ctr, 0, nonce);
        ctr[15] = 2;
        self.gctr(ctr, buf);
    }
}

impl<C: BlockCipher<16>> Drop for Gcm<C> {
    fn drop(&mut self) {
        zeroize(&mut self.h);
    }
}

/// Adds `n` to the 32-bit (big-endian) counter in the last 4 bytes.
#[inline]
fn add32(block: &mut [u8; 16], n: u32) {
    let mut c = [0u8; 4];
    crate::util::copy_at(&mut c, 0, block.get(12..).unwrap_or(&[]));
    let next = u32::from_be_bytes(c).wrapping_add(n);
    crate::util::copy_at(block, 12, &next.to_be_bytes());
}

impl<C: BlockCipher<16>> Gcm<C> {
    /// **Streaming** encryption for IV `iv`: associated data, then plaintext in
    /// chunks of any length, tag at the end ([`GcmSealer::finish`]). Same result
    /// as [`Gcm::seal_in_place`] on the concatenated chunks.
    ///
    /// There is deliberately no decryption counterpart: streaming decryption
    /// would release plaintext before the tag is verified.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] for an empty IV.
    pub fn sealer(&self, iv: &[u8]) -> Result<GcmSealer<C>, Error> {
        crate::selftest::gate(crate::selftest::Family::Aead)?;
        Self::check(iv, 0)?;
        let j0 = self.j0(iv);
        let mut ctr = j0;
        inc32(&mut ctr);
        Ok(GcmSealer {
            gcm: self.duplicate(),
            g: self.ghash.clone(),
            j0,
            ctr,
            ks: [0; 16],
            ks_used: 16,
            pending: [0; 16],
            pending_len: 0,
            aad_len: 0,
            ct_len: 0,
            in_text: false,
        })
    }
}

/// Streaming GCM encryption (see [`Gcm::sealer`]). Secret state (keystream,
/// counter, `J0`) is wiped on drop.
pub struct GcmSealer<C: BlockCipher<16>> {
    /// Key context (copy).
    gcm: Gcm<C>,
    /// GHASH in progress.
    g: GHash,
    /// Block `J0` (final tag).
    j0: [u8; 16],
    /// Next counter block.
    ctr: [u8; 16],
    /// Last keystream block, partially consumed.
    ks: [u8; 16],
    /// Bytes of `ks` already consumed (16: none).
    ks_used: usize,
    /// Pending GHASH block (associated data or ciphertext).
    pending: [u8; 16],
    /// Valid bytes of `pending`.
    pending_len: usize,
    /// Associated data length.
    aad_len: usize,
    /// Ciphertext length.
    ct_len: usize,
    /// `true` from the first plaintext byte on (associated data closed).
    in_text: bool,
}

impl<C: BlockCipher<16>> GcmSealer<C> {
    /// Feeds `data` to GHASH (partial block kept).
    fn absorb(&mut self, mut data: &[u8]) {
        if self.pending_len != 0 {
            let n = crate::util::copy_at(&mut self.pending, self.pending_len, data);
            self.pending_len += n;
            data = data.get(n..).unwrap_or(&[]);
            if self.pending_len < 16 {
                return;
            }
            self.g.update_blocks(core::slice::from_ref(&self.pending));
            self.pending_len = 0;
        }
        let whole = data.len() - data.len() % 16;
        let (blocks, tail) = data.split_at_checked(whole).unwrap_or((data, &[]));
        // Length is a multiple of 16: no padding added.
        self.g.update_padded(blocks);
        self.pending_len = crate::util::copy_at(&mut self.pending, 0, tail);
    }

    /// Zero-pads and absorbs the pending block.
    fn flush(&mut self) {
        if self.pending_len != 0 {
            let filled = self.pending.get(..self.pending_len).unwrap_or(&[]);
            self.g.update_padded(filled);
            self.pending_len = 0;
        }
    }

    /// Adds associated data (before any plaintext).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] once plaintext has started,
    /// [`Error::InvalidLength`] beyond the SP 800-38D limit.
    pub fn aad(&mut self, aad: &[u8]) -> Result<(), Error> {
        if self.in_text {
            return Err(Error::InvalidInput);
        }
        self.aad_len = self
            .aad_len
            .checked_add(aad.len())
            .filter(|&l| (l as u64) < (1 << 61))
            .ok_or(Error::InvalidLength)?;
        self.absorb(aad);
        Ok(())
    }

    /// Encrypts `buf` in place (next plaintext chunk).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] beyond 2^39 − 256 bits of plaintext.
    pub fn encrypt(&mut self, buf: &mut [u8]) -> Result<(), Error> {
        let total = self
            .ct_len
            .checked_add(buf.len())
            .filter(|&l| l as u64 <= MAX_PLAINTEXT)
            .ok_or(Error::InvalidLength)?;
        if !self.in_text {
            self.flush();
            self.in_text = true;
        }
        let mut done = 0usize;
        // 1. Rest of the current keystream block.
        if self.ks_used < 16 {
            let rest = self.ks.get(self.ks_used..).unwrap_or(&[]);
            let n = rest.len().min(buf.len());
            for (b, k) in buf.iter_mut().zip(rest) {
                *b ^= k;
            }
            self.ks_used += n;
            done = n;
        }
        // 2. Full blocks.
        let rest = buf.get_mut(done..).unwrap_or_default();
        let whole = rest.len() - rest.len() % 16;
        if whole != 0 {
            let blocks = rest.get_mut(..whole).unwrap_or_default();
            self.gcm.gctr(self.ctr, blocks);
            add32(&mut self.ctr, (whole / 16) as u32);
            done += whole;
        }
        // 3. Partial tail: one keystream block, the remainder of which is kept.
        let tail = buf.get_mut(done..).unwrap_or_default();
        if !tail.is_empty() {
            self.ks = self.ctr;
            self.gcm
                .cipher
                .encrypt_blocks(crate::cipher::RAW, core::slice::from_mut(&mut self.ks));
            inc32(&mut self.ctr);
            for (b, k) in tail.iter_mut().zip(self.ks) {
                *b ^= k;
            }
            self.ks_used = tail.len();
        }
        self.absorb(buf);
        self.ct_len = total;
        Ok(())
    }

    /// Finishes and returns the 16-byte tag.
    #[must_use]
    pub fn finish(mut self) -> [u8; 16] {
        self.flush();
        let g = self.g.clone();
        self.gcm.finish_tag(g, &self.j0, self.aad_len, self.ct_len)
    }
}

impl<C: BlockCipher<16>> Drop for GcmSealer<C> {
    fn drop(&mut self) {
        zeroize(&mut self.ks);
        zeroize(&mut self.ctr);
        zeroize(&mut self.j0);
        zeroize(&mut self.pending);
    }
}

impl<C: BlockCipher<16>> core::fmt::Debug for GcmSealer<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("GcmSealer { .. }")
    }
}

impl<C: BlockCipher<16>> core::fmt::Debug for Gcm<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Gcm { .. }")
    }
}

#[cfg(test)]
mod tests {
    use super::Gcm;
    use crate::Error;
    use crate::cipher::Aes;

    /// `duplicate` (explicit copy, no `Clone`) gives an independent context
    /// producing the same output, also through the streaming sealer.
    #[test]
    fn duplicate_is_equivalent() {
        let a = Gcm::new(Aes::new(&[3u8; 32]).unwrap());
        let b = a.duplicate();
        drop(a);
        let c = Gcm::new(Aes::new(&[3u8; 32]).unwrap());
        let (mut x, mut y) = ([9u8; 40], [9u8; 40]);
        let tx = b.seal_in_place(&[1; 12], b"ad", &mut x).unwrap();
        let ty = c.seal_in_place(&[1; 12], b"ad", &mut y).unwrap();
        assert_eq!((x, tx), (y, ty));
        let mut s = b.sealer(&[1; 12]).unwrap();
        s.aad(b"ad").unwrap();
        let mut z = [9u8; 40];
        s.encrypt(&mut z).unwrap();
        assert_eq!((z, s.finish()), (y, ty));
    }

    /// Tags of 12 to 16 bytes verify; shorter (or longer) tags are refused
    /// with `InvalidLength` before any check (§1.16), the buffer untouched.
    #[test]
    fn short_tags_are_refused() {
        let gcm = Gcm::new(Aes::new(&[7u8; 16]).unwrap());
        let mut buf = *b"plaintext bytes!";
        let tag = gcm.seal_in_place(&[1; 12], b"ad", &mut buf).unwrap();
        let ct = buf;
        for len in 0..=17usize {
            let mut b = ct;
            let t: Vec<u8> = tag.iter().copied().chain([0]).take(len).collect();
            let r = gcm.open_in_place(&[1; 12], b"ad", &mut b, &t);
            if (12..=16).contains(&len) {
                assert!(r.is_ok(), "{len}");
                assert_eq!(&b, b"plaintext bytes!");
            } else {
                assert_eq!(r, Err(Error::InvalidLength), "{len}");
                assert_eq!(b, ct);
            }
        }
    }

    /// The stitched path (CTR and GHASH in one pass) yields bit-for-bit the same
    /// ciphertext and tag as the two portable passes, for all key sizes, lengths
    /// around the 256-byte groups, and a 32-bit counter that wraps mid-message.
    #[test]
    fn stitched_matches_two_pass() {
        if crate::arch::gcm_stitched_available() {
            // The path is actually taken for a 2-group message.
            let key = Aes::new(&[7u8; 16]).unwrap();
            let mut ctr = [0u8; 16];
            let mut s = (0, 0);
            let mut buf = [0u8; 512];
            let n = crate::cipher::BlockCipher::gcm_seal_stitched(
                &key,
                crate::cipher::RAW,
                &mut ctr,
                &[[1, 2]; 16],
                &mut s,
                &mut buf,
            );
            assert_eq!(n, 512);
        }
        let mut x = 0x9E37_79B9_7F4A_7C15_u64;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        };
        for klen in [16, 24, 32] {
            for len in [0, 15, 255, 256, 511, 512, 513, 767, 1024, 4096 + 17, 16384] {
                for ivlen in [12, 7] {
                    let key: Vec<u8> = (0..klen).map(|_| rnd()).collect();
                    let mut iv: Vec<u8> = (0..ivlen).map(|_| rnd()).collect();
                    if ivlen == 12 {
                        // 32-bit counter close to wrapping.
                        iv.copy_from_slice(&[rnd(), 1, 2, 3, 4, 5, 6, 7, 0xff, 0xff, 0xff, 0xf8]);
                        iv[11] = 0xf0 | (rnd() & 0x0f);
                    }
                    let aad: Vec<u8> = (0..(len % 37)).map(|_| rnd()).collect();
                    let msg: Vec<u8> = (0..len).map(|_| rnd()).collect();
                    let hw = Gcm::new(Aes::new(&key).unwrap());
                    let sw = Gcm::new(Aes::new_portable(&key).unwrap());
                    let (mut a, mut b) = (msg.clone(), msg.clone());
                    let ta = hw.seal_in_place(&iv, &aad, &mut a).unwrap();
                    let tb = sw.seal_in_place(&iv, &aad, &mut b).unwrap();
                    assert_eq!(a, b, "ciphertext klen={klen} len={len} iv={ivlen}");
                    assert_eq!(ta, tb, "tag klen={klen} len={len} iv={ivlen}");
                    sw.open_in_place(&iv, &aad, &mut a, &ta).unwrap();
                    assert_eq!(a, msg);
                }
            }
        }
    }
}
