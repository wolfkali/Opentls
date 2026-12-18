//! CTR_DRBG (NIST SP 800-90A Rev. 1 §10.2.1) over AES-128/192/256, with or
//! without a derivation function. This is OpenSSL's default mechanism
//! (AES-256-CTR with derivation).
//!
//! Tests: `tests/drbg.rs` (`cavp_vectors`: NIST CAVP vectors from
//! `tests/data/drbg_cavp.txt`); startup self-test (`rand::self_test`).

use crate::util::SliceExt;
use core::fmt;

use super::check_request;
use crate::Error;
use crate::cipher::Aes;
use crate::secret::Wiped;
use crate::sys::zeroize;
use crate::util::{copy_at, prefix, prefix_mut};

/// Maximum seed length: 32-byte key + 16-byte block.
const MAX_SEED_LEN: usize = 48;
/// Blocks encrypted at once during generation (DOD batch).
const BATCH: usize = 32;

/// CTR_DRBG-AES.
pub struct CtrDrbg {
    /// AES key size (16, 24 or 32).
    key_len: usize,
    /// Derivation function enabled (SP 800-90A §10.3.2).
    use_df: bool,
    /// AES under the state key `Key` (secret).
    cipher: Aes,
    /// Counter `V` (secret).
    v: [u8; 16],
    /// Calls since the last (re)seed.
    reseed_counter: u64,
}

/// "BCC" CBC-MAC (§10.3.3) fed in pieces, no allocation.
struct Bcc<'a> {
    /// Cipher under the derivation key.
    cipher: &'a Aes,
    /// Chaining value.
    chain: [u8; 16],
    /// Block being filled.
    buf: [u8; 16],
    /// Bytes present in `buf`.
    fill: usize,
}

impl<'a> Bcc<'a> {
    /// Empty BCC chain (SP 800-90A §10.3.3).
    fn new(cipher: &'a Aes) -> Self {
        Self {
            cipher,
            chain: [0; 16],
            buf: [0; 16],
            fill: 0,
        }
    }

    /// Absorbs data into BCC in 16-byte blocks.
    fn absorb(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let n = copy_at(&mut self.buf, self.fill, data);
            self.fill += n;
            data = data.get(n..).unwrap_or(&[]);
            if self.fill == 16 {
                for (c, b) in self.chain.iter_mut().zip(self.buf) {
                    *c ^= b;
                }
                self.cipher.encrypt_block(&mut self.chain);
                self.fill = 0;
            }
        }
    }

    /// Zero-pads the last block and returns the result.
    fn finish(mut self) -> [u8; 16] {
        if self.fill != 0 {
            let zeros = [0u8; 16];
            let pad = 16 - self.fill;
            self.absorb(prefix(&zeros, pad));
        }
        let out = self.chain;
        zeroize(&mut self.chain);
        zeroize(&mut self.buf);
        out
    }
}

/// Block_Cipher_df (§10.3.2): `out ← df(concatenated pieces)`.
fn block_cipher_df(key_len: usize, pieces: &[&[u8]], out: &mut [u8]) -> Result<(), Error> {
    let total: usize = pieces.iter().map(|p| p.len()).sum();
    let l = u32::try_from(total).map_err(|_| Error::InvalidLength)?;
    let n = u32::try_from(out.len()).map_err(|_| Error::InvalidLength)?;
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = i as u8;
    }
    let cipher = Aes::new(prefix(&k, key_len))?;
    let mut temp = Wiped::new([0u8; MAX_SEED_LEN]);
    for (i, chunk) in prefix_mut(&mut temp, key_len + 16)
        .chunks_mut(16)
        .enumerate()
    {
        let mut iv = [0u8; 16];
        copy_at(&mut iv, 0, &(i as u32).to_be_bytes());
        let mut bcc = Bcc::new(&cipher);
        bcc.absorb(&iv);
        bcc.absorb(&l.to_be_bytes());
        bcc.absorb(&n.to_be_bytes());
        for p in pieces {
            bcc.absorb(p);
        }
        bcc.absorb(&[0x80]);
        let mut block = bcc.finish();
        chunk.copy_clamped(prefix(&block, chunk.len()));
        zeroize(&mut block);
    }
    let cipher = Aes::new(prefix(&temp, key_len))?;
    let mut x = Wiped::new([0u8; 16]);
    copy_at(&mut x, 0, temp.get(key_len..).unwrap_or(&[]));
    for chunk in out.chunks_mut(16) {
        cipher.encrypt_block(&mut x.0);
        chunk.copy_clamped(prefix(&x, chunk.len()));
    }
    Ok(())
}

/// Increments the 128-bit counter `V` (big-endian, modulo 2¹²⁸).
#[inline]
fn inc128(v: &mut [u8; 16]) {
    *v = u128::from_be_bytes(*v).wrapping_add(1).to_be_bytes();
}

impl CtrDrbg {
    /// Instantiates the generator for AES-`key_len·8`.
    ///
    /// - With derivation (`use_df`): `entropy` of at least `key_len` bytes,
    ///   `entropy ‖ nonce ‖ pers` goes through Block_Cipher_df.
    /// - Without derivation: `entropy` of exactly `key_len + 16` bytes, `pers`
    ///   of at most that; `nonce` must be empty.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if a length is out of spec.
    pub fn new(
        key_len: usize,
        use_df: bool,
        entropy: &[u8],
        nonce: &[u8],
        pers: &[u8],
    ) -> Result<Self, Error> {
        if !matches!(key_len, 16 | 24 | 32) {
            return Err(Error::InvalidLength);
        }
        let mut drbg = Self {
            key_len,
            use_df,
            cipher: Aes::new(prefix(&[0u8; 32], key_len))?,
            v: [0; 16],
            reseed_counter: 1,
        };
        if !use_df && !nonce.is_empty() {
            return Err(Error::InvalidParameter);
        }
        let mut seed = Wiped::new([0u8; MAX_SEED_LEN]);
        drbg.seed_material(entropy, &[nonce, pers], &mut seed.0)?;
        let r = drbg.update(&seed.0);
        r?;
        Ok(drbg)
    }

    /// `seedlen` = key size + 16 (SP 800-90A table 3).
    fn seed_len(&self) -> usize {
        self.key_len + 16
    }

    /// Security strength, in bits.
    #[must_use]
    pub fn security_strength(&self) -> usize {
        self.key_len * 8
    }

    /// Builds the seed from entropy and the public inputs.
    fn seed_material(
        &self,
        entropy: &[u8],
        extra: &[&[u8]],
        seed: &mut [u8; MAX_SEED_LEN],
    ) -> Result<(), Error> {
        let sl = self.seed_len();
        if self.use_df {
            if entropy.len() < self.key_len {
                return Err(Error::InvalidLength);
            }
            let mut pieces: [&[u8]; 3] = [entropy, &[], &[]];
            for (dst, src) in pieces.iter_mut().skip(1).zip(extra) {
                *dst = src;
            }
            block_cipher_df(self.key_len, &pieces, prefix_mut(seed, sl))
        } else {
            let tail: usize = extra.iter().map(|p| p.len()).sum();
            if entropy.len() != sl || tail > sl {
                return Err(Error::InvalidLength);
            }
            copy_at(seed, 0, entropy);
            let mut at = 0;
            for p in extra {
                for (s, b) in seed.iter_mut().skip(at).zip(p.iter()) {
                    *s ^= b;
                }
                at += p.len();
            }
            Ok(())
        }
    }

    /// CTR_DRBG_Update (§10.2.1.2).
    fn update(&mut self, provided: &[u8; MAX_SEED_LEN]) -> Result<(), Error> {
        let sl = self.seed_len();
        let mut temp = Wiped::new([[0u8; 16]; 3]);
        let blocks = temp.get_mut(..sl.div_ceil(16)).unwrap_or(&mut []);
        for b in blocks.iter_mut() {
            inc128(&mut self.v);
            *b = self.v;
        }
        self.cipher.raw_encrypt(blocks);
        let flat = temp.as_flattened_mut();
        for (t, p) in flat.iter_mut().zip(provided.iter()).take(sl) {
            *t ^= p;
        }
        self.cipher = Aes::new(prefix(flat, self.key_len))?;
        copy_at(&mut self.v, 0, flat.get(self.key_len..).unwrap_or(&[]));
        zeroize(flat);
        Ok(())
    }

    /// Reseeds with `entropy` and additional input `addin`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if a length is out of spec.
    pub fn reseed(&mut self, entropy: &[u8], addin: &[u8]) -> Result<(), Error> {
        let mut seed = Wiped::new([0u8; MAX_SEED_LEN]);
        self.seed_material(entropy, &[addin], &mut seed.0)?;
        let r = self.update(&seed.0);
        r?;
        self.reseed_counter = 1;
        Ok(())
    }

    /// Fills `out` (at most [`super::MAX_REQUEST_LEN`] bytes).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if the request or `addin` is too long,
    /// [`Error::ReseedRequired`] if the reseed interval is reached.
    pub fn generate(&mut self, out: &mut [u8], addin: &[u8]) -> Result<(), Error> {
        check_request(out.len(), self.reseed_counter)?;
        let sl = self.seed_len();
        let mut add = Wiped::new([0u8; MAX_SEED_LEN]);
        if !addin.is_empty() {
            if self.use_df {
                block_cipher_df(self.key_len, &[addin], prefix_mut(&mut add, sl))?;
            } else if addin.len() > sl {
                return Err(Error::InvalidLength);
            } else {
                copy_at(&mut add, 0, addin);
            }
            self.update(&add.0)?;
        }
        // Key stream: counters are written straight into the caller's buffer,
        // then encrypted in batches, with no copy.
        let (blocks, rest) = out.as_chunks_mut::<16>();
        for batch in blocks.chunks_mut(BATCH) {
            for b in batch.iter_mut() {
                inc128(&mut self.v);
                *b = self.v;
            }
            self.cipher.raw_encrypt(batch);
        }
        if !rest.is_empty() {
            inc128(&mut self.v);
            let mut last = self.v;
            self.cipher.encrypt_block(&mut last);
            copy_at(rest, 0, &last);
            zeroize(&mut last);
        }
        let r = self.update(&add.0);
        r?;
        self.reseed_counter += 1;
        Ok(())
    }
}

impl Drop for CtrDrbg {
    fn drop(&mut self) {
        zeroize(&mut self.v);
    }
}

impl fmt::Debug for CtrDrbg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let df = if self.use_df { "df" } else { "no-df" };
        write!(f, "CtrDrbg<AES-{}, {df}> {{ .. }}", self.key_len * 8)
    }
}
