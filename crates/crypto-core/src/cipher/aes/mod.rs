//! AES-128/192/256 (FIPS 197), constant time.
//!
//! Implementation chosen once at run time (`arch::aes_impl`): **VAES
//! AVX-512** (16 blocks per iteration), **AES-NI** (8 interleaved blocks),
//! otherwise the **portable fixsliced** core of `cipher::aes::portable`
//! (packs of 4 blocks), which is the reference: the hardware paths match it
//! bit for bit (`arch::tests`). A call on a batch of blocks amortizes the
//! fixed cost; modes that chain blocks (CBC encryption) process one block at
//! a time.
//!
//! Validation: `tests/aes_modes.rs` (`fips197_appendix_c`,
//! `pbes2_cbc_matches_openssl_enc`), `tests::batching_is_transparent`,
//! AEAD and key-wrap modes in `tests/aes_aead.rs`; constant time:
//! `examples/ct_audit` (section `aes`).

pub(crate) mod portable;

use crate::Error;
use crate::arch::{self, AesImpl, AesRoundKeys};
use crate::cipher::BlockCipher;
use crate::cipher::aes::portable::{decrypt4_fs, encrypt4_fs, key_planes, shift_rows_k, sub_word};
use crate::secret::Wiped;
use crate::sys::zeroize;
use crate::util::copy_at;

/// Key schedule round constants (FIPS 197 §5.2).
const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// Key schedules of an [`Aes`] context, wiped on `Drop`.
struct Keys {
    /// Fixsliced encryption round keys (`SR⁻ⁱ(Kᵢ)`), replicated across the
    /// 4 blocks.
    enc: [[u64; 8]; 15],
    /// Fixsliced decryption round keys (`SR^(N−r)(K_r)` = `SR^N(enc[r])`),
    /// computed on first decryption only: encryption-only uses (CTR, GCM, CMAC,
    /// DRBG...) do not pay for them.
    dec: std::sync::OnceLock<[[u64; 8]; 15]>,
    /// Round keys in AES-instruction format (hardware implementation only).
    hw_enc: AesRoundKeys,
    /// Hardware decryption keys (equivalent form), computed on first
    /// decryption.
    hw_dec: std::sync::OnceLock<AesRoundKeys>,
}

impl Keys {
    /// All zero, on the heap.
    fn zeroed() -> Box<Self> {
        Box::new(Self {
            enc: [[0; 8]; 15],
            dec: std::sync::OnceLock::new(),
            hw_enc: [[0; 16]; 15],
            hw_dec: std::sync::OnceLock::new(),
        })
    }
}

/// AES with a 128-, 192- or 256-bit key.
pub struct Aes {
    /// Key schedules, written in place on the heap: moving the context copies
    /// a pointer, never the keys.
    keys: Box<Keys>,
    /// Number of rounds (10, 12 or 14).
    rounds: usize,
    /// Selected implementation.
    imp: AesImpl,
}

impl Aes {
    /// Explicit copy of the keyed context (round keys included), wiped on
    /// `Drop` like the original. No implicit `Clone` on key-dependent
    /// states (decisions.md §1.1). The decryption keys are derived again if
    /// needed.
    #[must_use]
    pub fn duplicate(&self) -> Self {
        let mut keys = Keys::zeroed();
        keys.enc = self.keys.enc;
        keys.hw_enc = self.keys.hw_enc;
        Self {
            keys,
            rounds: self.rounds,
            imp: self.imp,
        }
    }

    /// Block size, in bytes.
    pub const BLOCK_LEN: usize = 16;

    /// Creates an AES context (16-, 24- or 32-byte key).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] for any other key size.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        Self::with_impl(key, arch::aes_impl())
    }

    /// Context forced onto the portable core (reference for bit-for-bit
    /// equality tests against the hardware paths).
    #[cfg(test)]
    pub(crate) fn new_portable(key: &[u8]) -> Result<Self, Error> {
        Self::with_impl(key, AesImpl::Portable)
    }

    /// Context for implementation `imp`.
    fn with_impl(key: &[u8], imp: AesImpl) -> Result<Self, Error> {
        let (nk, rounds) = match key.len() {
            16 => (4, 10),
            24 => (6, 12),
            32 => (8, 14),
            _ => return Err(Error::InvalidLength),
        };
        // Hardware path: key schedule via `AESKEYGENASSIST` (128, 192 and
        // 256 bits).
        let mut keys = Keys::zeroed();
        if arch::aes_expand_key_hw(imp, key, &mut keys.hw_enc) {
            return Ok(Self { keys, rounds, imp });
        }
        // Key schedule (FIPS 197 §5.2), 4-byte words.
        let mut w = [[0u8; 4]; 60];
        for (wi, k) in w.iter_mut().zip(key.as_chunks::<4>().0) {
            *wi = *k;
        }
        let total = 4 * (rounds + 1);
        for i in nk..total {
            let mut temp = w.get(i - 1).copied().unwrap_or_default();
            if i % nk == 0 {
                temp.rotate_left(1);
                temp = sub_word(temp);
                temp[0] ^= RCON.get(i / nk - 1).copied().unwrap_or(0);
            } else if nk > 6 && i % nk == 4 {
                temp = sub_word(temp);
            }
            let back = w.get(i - nk).copied().unwrap_or_default();
            if let Some(slot) = w.get_mut(i) {
                for ((s, b), t) in slot.iter_mut().zip(back).zip(temp) {
                    *s = b ^ t;
                }
            }
            zeroize(&mut temp);
        }
        // Round keys in instruction format (hardware paths).
        if imp != AesImpl::Portable {
            for (r, k) in keys.hw_enc.iter_mut().take(rounds + 1).enumerate() {
                for c in 0..4 {
                    let word = w.get(4 * r + c).copied().unwrap_or_default();
                    copy_at(k, 4 * c, &word);
                }
            }
            zeroize(w.as_flattened_mut());
            return Ok(Self { keys, rounds, imp });
        }
        // Conversion to fixsliced planes: each round key replicated across the 4
        // blocks, then pre-permuted for encryption and decryption.
        for (r, e) in keys.enc.iter_mut().take(rounds + 1).enumerate() {
            let mut bytes = Wiped::new([0u8; 16]);
            for c in 0..4 {
                let word = w.get(4 * r + c).copied().unwrap_or_default();
                copy_at(&mut bytes, 4 * c, &word);
            }
            *e = key_planes(&bytes.0);
            shift_rows_k(e, (4 - r as u32 % 4) % 4);
        }
        zeroize(w.as_flattened_mut());
        Ok(Self { keys, rounds, imp })
    }

    /// Encryption round keys (fixsliced form).
    fn enc_keys(&self) -> &[[u64; 8]] {
        self.keys.enc.get(..=self.rounds).unwrap_or(&[])
    }

    /// Decryption round keys (computed at construction).
    fn dec_keys(&self) -> &[[u64; 8]] {
        let init = || {
            self.keys.dec.get_or_init(|| {
                let mut d = self.keys.enc;
                for k in d.iter_mut().take(self.rounds + 1) {
                    shift_rows_k(k, self.rounds as u32 % 4);
                }
                d
            })
        };
        let dec = match self.keys.dec.get() {
            Some(dec) => dec,
            None => crate::secret::scrubbed::<{ crate::secret::SCRUB_SMALL }, _>(init),
        };
        dec.get(..=self.rounds).unwrap_or(&[])
    }

    /// Key size in bytes.
    #[must_use]
    pub const fn key_len(&self) -> usize {
        match self.rounds {
            10 => 16,
            12 => 24,
            _ => 32,
        }
    }

    /// Applies `f` in packs of 4 blocks (fixslicing width); the last incomplete
    /// pack goes through a buffer that is wiped afterwards.
    fn process(rk: &[[u64; 8]], blocks: &mut [[u8; 16]], f: fn(&[[u64; 8]], &mut [u8; 64])) {
        let (quads, rest) = blocks.as_chunks_mut::<4>();
        for quad in quads {
            if let Ok(bytes) = <&mut [u8; 64]>::try_from(quad.as_flattened_mut()) {
                f(rk, bytes);
            }
        }
        if !rest.is_empty() {
            let mut bytes = Wiped::new([0u8; 64]);
            copy_at(&mut bytes, 0, rest.as_flattened());
            f(rk, &mut bytes.0);
            for (blk, chunk) in rest.iter_mut().zip(bytes.as_chunks::<16>().0) {
                *blk = *chunk;
            }
        }
    }

    /// Encrypts a batch of blocks in place (raw, internal primitive: ECB is not
    /// exposed, see [`crate::cipher::RawBlocks`]).
    pub(crate) fn raw_encrypt(&self, blocks: &mut [[u8; 16]]) {
        if self.imp == AesImpl::Portable {
            Self::process(self.enc_keys(), blocks, encrypt4_fs);
        } else {
            arch::aes_hw(self.imp, &self.keys.hw_enc, self.rounds, blocks, false);
        }
    }

    /// Decrypts a batch of blocks in place (raw, internal primitive).
    pub(crate) fn raw_decrypt(&self, blocks: &mut [[u8; 16]]) {
        if self.imp == AesImpl::Portable {
            Self::process(self.dec_keys(), blocks, decrypt4_fs);
        } else {
            let dk = self.hw_dec_keys();
            arch::aes_hw(self.imp, dk, self.rounds, blocks, true);
        }
    }

    /// Hardware decryption keys, derived on first use. The derivation returns
    /// them by value: the stack it used is wiped, once per context.
    fn hw_dec_keys(&self) -> &AesRoundKeys {
        let init = || {
            self.keys.hw_dec.get_or_init(|| {
                arch::aes_dec_keys(self.imp, &self.keys.hw_enc, self.rounds).unwrap_or_default()
            })
        };
        match self.keys.hw_dec.get() {
            Some(dk) => dk,
            None => crate::secret::scrubbed::<{ crate::secret::SCRUB_SMALL }, _>(init),
        }
    }

    /// Encrypts one block in place (internal).
    pub(crate) fn encrypt_block(&self, block: &mut [u8; 16]) {
        self.raw_encrypt(core::slice::from_mut(block));
    }

    /// Decrypts one block in place (internal).
    pub(crate) fn decrypt_block(&self, block: &mut [u8; 16]) {
        self.raw_decrypt(core::slice::from_mut(block));
    }

    /// AES-KW W / W⁻¹ loop in hardware (`dec`: decryption as the block
    /// function); returns `false` without doing anything on the portable path.
    pub(crate) fn kw_hw(
        &self,
        dec: bool,
        unwrap: bool,
        a: &mut [u8; 8],
        r: &mut [[u8; 8]],
    ) -> bool {
        if self.imp == AesImpl::Portable {
            return false;
        }
        let keys = if dec {
            self.hw_dec_keys()
        } else {
            &self.keys.hw_enc
        };
        arch::aes_kw_hw(self.imp, keys, self.rounds, dec, unwrap, a, r)
    }
}

impl Aes {
    /// Hardware round keys (instruction layout) and round count, for the
    /// multi-key batch kernel (`crate::batch`); `None` on the portable core.
    pub(crate) fn hw_round_keys(&self) -> Option<(&AesRoundKeys, usize)> {
        (self.imp != AesImpl::Portable).then_some((&self.keys.hw_enc, self.rounds))
    }
}

impl BlockCipher<16> for Aes {
    fn encrypt_blocks(&self, _: crate::cipher::RawBlocks, blocks: &mut [[u8; 16]]) {
        self.raw_encrypt(blocks);
    }
    fn decrypt_blocks(&self, _: crate::cipher::RawBlocks, blocks: &mut [[u8; 16]]) {
        self.raw_decrypt(blocks);
    }
    fn duplicate(&self) -> Self {
        Aes::duplicate(self)
    }
    fn ctr32_xor(&self, _: crate::cipher::RawBlocks, ctr: &mut [u8; 16], buf: &mut [u8]) -> bool {
        arch::aes_ctr32_hw(self.imp, &self.keys.hw_enc, self.rounds, ctr, buf)
    }
    fn cbc_mac(
        &self,
        _: crate::cipher::RawBlocks,
        state: &mut [u8; 16],
        blocks: &[[u8; 16]],
    ) -> bool {
        arch::aes_cbc_mac_hw(self.imp, &self.keys.hw_enc, self.rounds, state, blocks)
    }
    fn gcm_seal_stitched(
        &self,
        _: crate::cipher::RawBlocks,
        ctr: &mut [u8; 16],
        pow: &[[u64; 2]; 16],
        s: &mut (u64, u64),
        buf: &mut [u8],
    ) -> usize {
        arch::aes_gcm_seal_hw(self.imp, &self.keys.hw_enc, self.rounds, ctr, pow, s, buf)
    }
    fn cbc_encrypt(
        &self,
        _: crate::cipher::RawBlocks,
        iv: &mut [u8; 16],
        blocks: &mut [[u8; 16]],
    ) -> bool {
        arch::aes_cbc_encrypt_hw(self.imp, &self.keys.hw_enc, self.rounds, iv, blocks)
    }
    fn cbc_decrypt(
        &self,
        _: crate::cipher::RawBlocks,
        iv: &mut [u8; 16],
        blocks: &mut [[u8; 16]],
    ) -> bool {
        if self.imp == AesImpl::Portable {
            return false;
        }
        let dk = self.hw_dec_keys();
        arch::aes_cbc_decrypt_hw(self.imp, dk, self.rounds, iv, blocks)
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        zeroize(self.enc.as_flattened_mut());
        if let Some(d) = self.dec.get_mut() {
            zeroize(d.as_flattened_mut());
        }
        zeroize(self.hw_enc.as_flattened_mut());
        if let Some(d) = self.hw_dec.get_mut() {
            zeroize(d.as_flattened_mut());
        }
    }
}

impl core::fmt::Debug for Aes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Aes{} {{ .. }}", self.key_len() * 8)
    }
}

#[cfg(test)]
mod batch_tests {
    use super::Aes;

    /// Every hardware kernel of this CPU, one operation at a time, and the
    /// creation of a context: the stack holds none of the round keys
    /// afterwards (one of them is enough to recover an AES-128 key).
    /// Without debug assertions only (release and release-test profiles; on
    /// aarch64 through `scripts/check.sh --aarch64`): with them, the load
    /// intrinsics copy the keys through the stack.
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        not(debug_assertions)
    ))]
    #[test]
    fn kernels_leave_no_round_key_on_the_stack() {
        use crate::arch::{self, AesImpl};
        let mut imps = vec![arch::aes_impl()];
        #[cfg(target_arch = "x86_64")]
        {
            if std::is_x86_feature_detected!("aes") {
                imps.push(AesImpl::Ni);
            }
            if std::is_x86_feature_detected!("vaes") && arch::avx2_available() {
                imps.push(AesImpl::Vaes256);
            }
        }
        imps.retain(|&i| i != AesImpl::Portable);
        let mut bad = Vec::new();
        for (klen, rounds) in [(16usize, 10usize), (24, 12), (32, 14)] {
            let key: Vec<u8> = (0..klen).map(|i| (i * 37 + 11) as u8).collect();
            for &imp in &imps {
                let mut rk = [[0u8; 16]; 15];
                assert!(arch::aes_expand_key_hw(imp, &key, &mut rk));
                let dk = arch::aes_dec_keys(imp, &rk, rounds).unwrap();
                let gcm = crate::aead::Gcm::new(Aes::with_impl(&key, imp).unwrap());
                let mut check = |name: &str, f: &(dyn Fn() + Sync)| {
                    let left = crate::sys::stack_probe::residue(f);
                    let n = (rk.iter().chain(&dk))
                        .flat_map(|k| k.as_chunks::<8>().0)
                        .map(|w| u64::from_le_bytes(*w))
                        .filter(|w| *w != 0 && left.contains(w))
                        .count();
                    if n != 0 {
                        bad.push(format!("AES-{} {imp:?} {name}: {n}", 8 * klen));
                    }
                };
                check("context", &|| {
                    let aes = Aes::with_impl(&key, imp).unwrap();
                    let _ = aes.hw_dec_keys();
                });
                // One block, then vector groups with a tail.
                for n in [1usize, 45] {
                    let blocks = || vec![[3u8; 16]; n];
                    check("encrypt", &|| {
                        arch::aes_hw(imp, &rk, rounds, &mut blocks(), false);
                    });
                    check("decrypt", &|| {
                        arch::aes_hw(imp, &dk, rounds, &mut blocks(), true);
                    });
                    check("CTR32", &|| {
                        let mut b = blocks();
                        arch::aes_ctr32_hw(imp, &rk, rounds, &mut [9; 16], b.as_flattened_mut());
                    });
                    check("CBC encryption", &|| {
                        arch::aes_cbc_encrypt_hw(imp, &rk, rounds, &mut [9; 16], &mut blocks());
                    });
                    check("CBC decryption", &|| {
                        arch::aes_cbc_decrypt_hw(imp, &dk, rounds, &mut [9; 16], &mut blocks());
                    });
                    check("CBC-MAC", &|| {
                        arch::aes_cbc_mac_hw(imp, &rk, rounds, &mut [9; 16], &blocks());
                    });
                    check("GCM", &|| {
                        let mut b = blocks();
                        assert!(
                            gcm.seal_in_place(&[1; 12], b"aad", b.as_flattened_mut())
                                .is_ok()
                        );
                    });
                    check("multi-key", &|| {
                        arch::aes_encrypt_multi_key(imp, &vec![&rk; n], rounds, &mut blocks());
                    });
                    for (k, dec) in [(&rk, false), (&dk, true)] {
                        check("KW", &|| {
                            let (mut a, mut r) = ([5u8; 8], vec![[6u8; 8]; n]);
                            arch::aes_kw_hw(imp, k, rounds, dec, dec, &mut a, &mut r);
                        });
                    }
                }
            }
        }
        assert!(
            bad.is_empty(),
            "round-key words left on the stack: {bad:#?}"
        );
    }

    /// Batches of 1 to 9 blocks (packs of 4 + remainder) give the same result
    /// as block by block, and decryption inverts.
    #[test]
    fn batching_is_transparent() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let aes = Aes::new(&key).unwrap();
        for n in 1..=9usize {
            let data: Vec<[u8; 16]> = (0..n)
                .map(|b| core::array::from_fn(|i| (b * 16 + i) as u8))
                .collect();
            let mut batch = data.clone();
            aes.raw_encrypt(&mut batch);
            let mut single = data.clone();
            for b in &mut single {
                aes.encrypt_block(b);
            }
            assert_eq!(batch, single);
            aes.raw_decrypt(&mut batch);
            assert_eq!(batch, data);
        }
    }

    /// The hardware key schedule (`AESKEYGENASSIST`, 128, 192 and 256 bits)
    /// gives the same round keys as FIPS 197 §5.2 (re-implemented here word by
    /// word), for pseudo-random keys and edge-case keys; any other length is
    /// refused without writing anything.
    #[test]
    fn hardware_key_schedule_matches_portable() {
        use crate::arch::{AesImpl, aes_expand_key_hw, aes_impl};
        if aes_impl() == AesImpl::Portable {
            return;
        }
        let reference = |key: &[u8]| -> [[u8; 16]; 15] {
            let nk = key.len() / 4;
            let rounds = nk + 6;
            let mut w: Vec<[u8; 4]> = key.chunks(4).map(|c| [c[0], c[1], c[2], c[3]]).collect();
            for i in nk..4 * (rounds + 1) {
                let mut t = w[i - 1];
                if i % nk == 0 {
                    t.rotate_left(1);
                    t = super::sub_word(t);
                    t[0] ^= super::RCON[i / nk - 1];
                } else if nk > 6 && i % nk == 4 {
                    t = super::sub_word(t);
                }
                let b = w[i - nk];
                w.push(core::array::from_fn(|j| b[j] ^ t[j]));
            }
            let mut rk = [[0u8; 16]; 15];
            for (r, k) in rk.iter_mut().take(rounds + 1).enumerate() {
                for c in 0..4 {
                    k[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
                }
            }
            rk
        };
        let mut x = 0x2545_F491_4F6C_DD1D_u64;
        for klen in [16usize, 24, 32] {
            for t in 0..200 {
                let key: Vec<u8> = (0..klen)
                    .map(|_| {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        match t {
                            0 => 0,
                            1 => 0xff,
                            _ => x as u8,
                        }
                    })
                    .collect();
                let mut rk = [[0u8; 16]; 15];
                assert!(aes_expand_key_hw(aes_impl(), &key, &mut rk));
                assert_eq!(rk, reference(&key), "klen={klen} t={t}");
            }
        }
        let mut rk = [[0u8; 16]; 15];
        assert!(!aes_expand_key_hw(aes_impl(), &[0; 20], &mut rk));
        assert_eq!(rk, [[0u8; 16]; 15]);
    }

    /// Hardware CBC-MAC (CMAC) and AES-KW / KWP loops (forward and inverse),
    /// keys in registers: same results as the portable core, three key sizes,
    /// all available implementations.
    #[test]
    fn cmac_and_keywrap_hardware_match_portable() {
        use crate::arch::AesImpl;
        use crate::cipher::keywrap as kw;
        use crate::mac::Cmac;
        let mut imps = Vec::new();
        #[cfg(target_arch = "x86_64")]
        {
            if std::is_x86_feature_detected!("aes") {
                imps.push(AesImpl::Ni);
            }
            if std::is_x86_feature_detected!("aes")
                && std::is_x86_feature_detected!("avx2")
                && std::is_x86_feature_detected!("vaes")
            {
                imps.push(AesImpl::Vaes256);
            }
            if std::is_x86_feature_detected!("aes")
                && std::is_x86_feature_detected!("avx512f")
                && std::is_x86_feature_detected!("vaes")
            {
                imps.push(AesImpl::Vaes512);
            }
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
        {
            imps.push(AesImpl::Ce);
        }
        let mut st = 0x0123_4567_cafe_f00du64;
        let mut rnd = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st as u8
        };
        type Wrap = fn(&Aes, &[u8], &mut [u8]) -> Result<usize, crate::Error>;
        let pairs: [(Wrap, Wrap, bool); 4] = [
            (kw::aes_key_wrap, kw::aes_key_unwrap, false),
            (kw::aes_key_wrap_inv, kw::aes_key_unwrap_inv, false),
            (kw::aes_key_wrap_pad, kw::aes_key_unwrap_pad, true),
            (kw::aes_key_wrap_pad_inv, kw::aes_key_unwrap_pad_inv, true),
        ];
        for klen in [16usize, 24, 32] {
            let key: Vec<u8> = (0..klen).map(|_| rnd()).collect();
            let reference = Aes::new_portable(&key).unwrap();
            for imp in &imps {
                let hw = Aes::with_impl(&key, *imp).unwrap();
                for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 100, 1000] {
                    let data: Vec<u8> = (0..len).map(|_| rnd()).collect();
                    let mut a = Cmac::new(&reference);
                    let mut b = Cmac::new(&hw);
                    for chunk in data.chunks(7) {
                        a.update(chunk);
                    }
                    b.update(&data);
                    assert_eq!(
                        a.finalize(),
                        b.finalize(),
                        "{imp:?} CMAC-{}, {len} B",
                        klen * 8
                    );
                }
                for (wrap, unwrap, pad) in pairs {
                    for len in (1usize..=72).filter(|l| pad || (l % 8 == 0 && *l >= 16)) {
                        let k: Vec<u8> = (0..len).map(|_| rnd()).collect();
                        let mut wa = vec![0u8; len + 16];
                        let mut wb = vec![0u8; len + 16];
                        let na = wrap(&reference, &k, &mut wa).unwrap();
                        let nb = wrap(&hw, &k, &mut wb).unwrap();
                        assert_eq!(wa.get(..na), wb.get(..nb), "{imp:?} KW, {len} B");
                        let mut back = vec![0u8; len + 16];
                        let n = unwrap(&hw, wb.get(..nb).unwrap(), &mut back).unwrap();
                        assert_eq!(back.get(..n), Some(&k[..]), "{imp:?} KW⁻¹, {len} B");
                        wb[0] ^= 1;
                        assert!(unwrap(&hw, wb.get(..nb).unwrap(), &mut back).is_err());
                    }
                }
            }
        }
    }

    /// Hardware paths available on this CPU (AES-NI, VAES) match the portable
    /// core bit for bit, in encryption and decryption, for the three key sizes
    /// and batches of 0 to 100 blocks.
    #[test]
    fn hardware_matches_portable_bit_for_bit() {
        use crate::arch::AesImpl;
        use crate::cipher::BlockCipher;
        let mut imps = Vec::new();
        #[cfg(target_arch = "x86_64")]
        {
            if std::is_x86_feature_detected!("aes") {
                imps.push(AesImpl::Ni);
            }
            if std::is_x86_feature_detected!("aes")
                && std::is_x86_feature_detected!("avx2")
                && std::is_x86_feature_detected!("vaes")
            {
                imps.push(AesImpl::Vaes256);
            }
            if std::is_x86_feature_detected!("aes")
                && std::is_x86_feature_detected!("avx512f")
                && std::is_x86_feature_detected!("vaes")
            {
                imps.push(AesImpl::Vaes512);
            }
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
        {
            imps.push(AesImpl::Ce);
        }
        let mut st = 0x9e37_79b9_7f4a_7c15u64;
        let mut rnd = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st as u8
        };
        for klen in [16usize, 24, 32] {
            let key: Vec<u8> = (0..klen).map(|_| rnd()).collect();
            let reference = Aes::new_portable(&key).unwrap();
            for imp in &imps {
                let hw = Aes::with_impl(&key, *imp).unwrap();
                for n in (0..=40usize).chain([63, 64, 65, 100]) {
                    let data: Vec<[u8; 16]> =
                        (0..n).map(|_| core::array::from_fn(|_| rnd())).collect();
                    let (mut a, mut b) = (data.clone(), data.clone());
                    reference.raw_encrypt(&mut a);
                    hw.raw_encrypt(&mut b);
                    assert_eq!(a, b, "{imp:?} AES-{} encryption, {n} blocks", klen * 8);
                    hw.raw_decrypt(&mut b);
                    assert_eq!(b, data, "{imp:?} AES-{} decryption, {n} blocks", klen * 8);
                }
                // GCM CTR32: counter close to wrapping modulo 2³², lengths not multiples
                // of 16.
                for len in [
                    0usize, 1, 15, 16, 17, 127, 128, 129, 255, 256, 257, 1000, 4099,
                ] {
                    let mut ctr0: [u8; 16] = core::array::from_fn(|_| rnd());
                    ctr0[12..].copy_from_slice(&0xffff_fff0u32.to_be_bytes());
                    let data: Vec<u8> = (0..len).map(|_| rnd()).collect();
                    let mut want = data.clone();
                    let mut c = ctr0;
                    for chunk in want.chunks_mut(16) {
                        let mut ks = [c];
                        reference.raw_encrypt(&mut ks);
                        for (d, k) in chunk.iter_mut().zip(ks[0]) {
                            *d ^= k;
                        }
                        let n = u32::from_be_bytes(c[12..].try_into().unwrap()).wrapping_add(1);
                        c[12..].copy_from_slice(&n.to_be_bytes());
                    }
                    let mut got = data.clone();
                    let mut c2 = ctr0;
                    assert!(hw.ctr32_xor(crate::cipher::RAW, &mut c2, &mut got));
                    assert_eq!(got, want, "{imp:?} CTR32, {len} bytes");
                    assert_eq!(c2, c, "{imp:?} CTR32 counter, {len} bytes");
                    assert!(!reference.ctr32_xor(crate::cipher::RAW, &mut c2, &mut got));
                }
                // CBC (sequential encryption).
                for n in [0usize, 1, 2, 7, 8, 9, 15, 16, 17, 33, 47, 64, 100] {
                    let data: Vec<[u8; 16]> =
                        (0..n).map(|_| core::array::from_fn(|_| rnd())).collect();
                    let iv0: [u8; 16] = core::array::from_fn(|_| rnd());
                    let (mut a, mut b) = (data.clone(), data.clone());
                    let (mut iva, mut ivb) = (iv0, iv0);
                    crate::cipher::modes::cbc_encrypt(&reference, &mut iva, &mut a);
                    crate::cipher::modes::cbc_encrypt(&hw, &mut ivb, &mut b);
                    assert_eq!((&a, iva), (&b, ivb), "{imp:?} CBC, {n} blocks");
                    let (mut iva2, mut ivb2) = (iv0, iv0);
                    crate::cipher::modes::cbc_decrypt(&reference, &mut iva2, &mut a);
                    crate::cipher::modes::cbc_decrypt(&hw, &mut ivb2, &mut b);
                    assert_eq!(
                        (&a, iva2),
                        (&data, ivb2),
                        "{imp:?} CBC decryption, {n} blocks"
                    );
                    assert_eq!(b, data, "{imp:?} CBC round trip, {n} blocks");
                }
            }
        }
    }
}
