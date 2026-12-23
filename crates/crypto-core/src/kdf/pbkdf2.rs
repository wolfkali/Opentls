//! PBKDF2 (RFC 8018 §5.2 / NIST SP 800-132) with HMAC.
//!
//! The HMAC key is processed **once** per call. For SHA-256, SHA-384 and
//! SHA-512 the iteration loop is dedicated: the chaining values after the
//! `K ⊕ ipad` and `K ⊕ opad` blocks are precomputed as raw state words, and
//! since `U_{j-1}` (h_len bytes) always fits in a single padded block after
//! the 64/128-byte pad block, each iteration is exactly two compression-
//! function calls (inner, then outer) on copies of those words, with the
//! padding and length field prebuilt once (like OpenSSL's and Go's loops).
//! The compression function is the process-wide one (`arch`: SHA-NI,
//! AVX2/AVX-512 or portable). Other digests (SHA-3) keep the generic path
//! (keyed `HmacAny` duplicated per iteration).
//!
//! Every temporary holding key-dependent data (pads, chaining values,
//! working block, running XOR) is a [`Wiped`] guard: it is overwritten in
//! place on each iteration and wiped once, on drop.
//!
//! Tests: `tests/mac_kdf.rs` (`pbkdf2_sha256_known_values`,
//! `pbkdf2_matches_openssl`, `kdf_parameter_errors`,
//! `pbkdf2_fast_path_matches_generic_hmac`).

use crate::Error;
use crate::arch;
use crate::digest::sha2::{IV_256, IV_384, IV_512};
use crate::digest::{DigestAlgorithm, MAX_OUTPUT_LEN, hash};
use crate::mac::HmacAny;
use crate::secret::Wiped;
use crate::util::SliceExt;

/// Derives `out.len()` bytes from `password` and `salt` with `iterations`
/// iterations of HMAC-`alg`.
///
/// Like OpenSSL's default provider, no lower bound is imposed on the salt or
/// the iteration count (a "strict SP 800-132" mode is a matter of the
/// calling layer's policy).
///
/// # Errors
///
/// [`Error::InvalidParameter`] if `iterations == 0`; [`Error::InvalidLength`]
/// if `out` is empty or too long; [`Error::Unsupported`] for an XOF.
pub fn pbkdf2_hmac(
    alg: DigestAlgorithm,
    password: &[u8],
    salt: &[u8],
    iterations: u64,
    out: &mut [u8],
) -> Result<(), Error> {
    crate::selftest::gate(crate::selftest::Family::Kdf)?;
    if iterations == 0 {
        return Err(Error::InvalidParameter);
    }
    let h_len = alg.output_len();
    if out.is_empty() || h_len == 0 || out.len() as u128 > u128::from(u32::MAX) * h_len as u128 {
        return Err(Error::InvalidLength);
    }
    match alg {
        DigestAlgorithm::Sha256 => {
            Sha256Loop::new(password)?.derive(password, salt, iterations, out)
        }
        DigestAlgorithm::Sha384 => {
            Sha512Loop::new(alg, password, IV_384)?.derive(password, salt, iterations, out)
        }
        DigestAlgorithm::Sha512 => {
            Sha512Loop::new(alg, password, IV_512)?.derive(password, salt, iterations, out)
        }
        _ => pbkdf2_generic(alg, password, salt, iterations, out),
    }
}

/// Generic path: keyed [`HmacAny`] duplicated per iteration.
fn pbkdf2_generic(
    alg: DigestAlgorithm,
    password: &[u8],
    salt: &[u8],
    iterations: u64,
    out: &mut [u8],
) -> Result<(), Error> {
    let h_len = alg.output_len();
    let keyed = HmacAny::new(alg, password)?;
    let mut u = Wiped::new([0u8; MAX_OUTPUT_LEN]);
    let mut t = Wiped::new([0u8; MAX_OUTPUT_LEN]);
    for (i, block) in out.chunks_mut(h_len).enumerate() {
        let index = (i as u32).wrapping_add(1);
        let mut mac = keyed.duplicate();
        mac.update(salt);
        mac.update(&index.to_be_bytes());
        mac.finalize_into(&mut u.0)?;
        t.0 = u.0;
        for _ in 1..iterations {
            let mut mac = keyed.duplicate();
            mac.update(u.get(..h_len).unwrap_or(&[]));
            mac.finalize_into(&mut u)?;
            for (ti, ui) in t.iter_mut().zip(u.iter()) {
                *ti ^= ui;
            }
        }
        crate::util::copy_at(block, 0, &t);
    }
    Ok(())
}

/// Generates the dedicated PBKDF2 loop of one Merkle–Damgård SHA-2 digest.
///
/// `$word`: state word; `$block`: block size in bytes; `$len_field`: size of
/// the big-endian bit-length field of the padding.
macro_rules! sha2_loop {
    ($(#[$doc:meta])* $name:ident, $word:ty, $block:literal, $len_field:literal,
     $compress:ty) => {
        $(#[$doc])*
        struct $name {
            /// Digest algorithm (output length, key hashing).
            alg: DigestAlgorithm,
            /// Process-wide compression function.
            compress: $compress,
            /// Chaining value after the `K ⊕ ipad` block (secret).
            inner: Wiped<$word, 8>,
            /// Chaining value after the `K ⊕ opad` block (secret).
            outer: Wiped<$word, 8>,
        }

        impl $name {
            /// Word size, in bytes.
            const WORD: usize = core::mem::size_of::<$word>();

            /// Precomputes both keyed chaining values from `iv` (RFC 2104
            /// §2: key hashed if longer than a block, then zero-padded).
            fn with_iv(alg: DigestAlgorithm, key: &[u8], iv: [$word; 8]) -> Result<Self, Error> {
                let compress = Self::compress_fn();
                let mut k = Wiped::new([0u8; $block]);
                if key.len() > $block {
                    hash(alg, key, &mut k)?;
                } else {
                    crate::util::copy_at(&mut k, 0, key);
                }
                let mut pad = Wiped::new([0u8; $block]);
                let mut inner = Wiped::new(iv);
                let mut outer = Wiped::new(iv);
                for (p, kb) in pad.iter_mut().zip(k.iter()) {
                    *p = kb ^ 0x36;
                }
                compress(&mut inner.0, core::slice::from_ref(&pad.0));
                for (p, kb) in pad.iter_mut().zip(k.iter()) {
                    *p = kb ^ 0x5c;
                }
                compress(&mut outer.0, core::slice::from_ref(&pad.0));
                Ok(Self {
                    alg,
                    compress,
                    inner,
                    outer,
                })
            }

            /// Fills `out` (`T_1 || T_2 || …`, last block truncated).
            fn derive(
                &self,
                password: &[u8],
                salt: &[u8],
                iterations: u64,
                out: &mut [u8],
            ) -> Result<(), Error> {
                let h_len = self.alg.output_len();
                let h_words = h_len / Self::WORD;
                // `U_1` goes through the generic HMAC (salt of any length);
                // it also runs the HMAC self-test gate.
                let keyed = HmacAny::new(self.alg, password)?;
                // Single padded block holding `U_{j-1}`: the message is
                // `pad block || U_{j-1}` for both the inner and the outer
                // hash, so the padding and length are identical.
                let mut block = Wiped::new([0u8; $block]);
                if let Some(marker) = block.get_mut(h_len) {
                    *marker = 0x80;
                }
                let bits = ((($block + h_len) as u128) << 3).to_be_bytes();
                crate::util::copy_at(
                    &mut block,
                    $block - $len_field,
                    bits.get(16 - $len_field..).unwrap_or(&[]),
                );
                let mut u1 = Wiped::new([0u8; MAX_OUTPUT_LEN]);
                let mut state = Wiped::new([0 as $word; 8]);
                let mut t = Wiped::new([0 as $word; 8]);
                for (i, chunk) in out.chunks_mut(h_len).enumerate() {
                    let index = (i as u32).wrapping_add(1);
                    let mut mac = keyed.duplicate();
                    mac.update(salt);
                    mac.update(&index.to_be_bytes());
                    mac.finalize_into(&mut u1.0)?;
                    crate::util::copy_at(&mut block, 0, u1.get(..h_len).unwrap_or(&[]));
                    for (tw, bytes) in t.iter_mut().zip(block.chunks_exact(Self::WORD)) {
                        let mut w = [0u8; Self::WORD];
                        w.copy_clamped(bytes);
                        *tw = <$word>::from_be_bytes(w);
                    }
                    for _ in 1..iterations {
                        state.0 = self.inner.0;
                        (self.compress)(&mut state.0, core::slice::from_ref(&block.0));
                        Self::store(&mut block, &state, h_words);
                        state.0 = self.outer.0;
                        (self.compress)(&mut state.0, core::slice::from_ref(&block.0));
                        Self::store(&mut block, &state, h_words);
                        for (tw, sw) in t.iter_mut().zip(state.iter()) {
                            *tw ^= sw;
                        }
                    }
                    Self::store(&mut block, &t, h_words);
                    crate::util::copy_at(chunk, 0, block.get(..h_len).unwrap_or(&[]));
                }
                Ok(())
            }

            /// Writes the first `h_words` words of `state` big-endian at the
            /// start of `block`.
            #[inline(always)]
            fn store(block: &mut [u8], state: &[$word], h_words: usize) {
                for (bytes, w) in block.chunks_exact_mut(Self::WORD).zip(state.iter().take(h_words)) {
                    bytes.copy_clamped(&w.to_be_bytes());
                }
            }
        }
    };
}

sha2_loop!(
    /// Dedicated PBKDF2-HMAC-SHA-256 loop.
    Sha256Loop, u32, 64, 8, arch::Sha256Compress
);
sha2_loop!(
    /// Dedicated PBKDF2-HMAC-SHA-384 / SHA-512 loop.
    Sha512Loop, u64, 128, 16, arch::Sha512Compress
);

impl Sha256Loop {
    /// Keyed SHA-256 loop.
    fn new(key: &[u8]) -> Result<Self, Error> {
        Self::with_iv(DigestAlgorithm::Sha256, key, IV_256)
    }

    /// Selected SHA-256 compression function.
    fn compress_fn() -> arch::Sha256Compress {
        arch::sha256_compress()
    }
}

impl Sha512Loop {
    /// Keyed SHA-384 or SHA-512 loop (`iv` selects the variant).
    fn new(alg: DigestAlgorithm, key: &[u8], iv: [u64; 8]) -> Result<Self, Error> {
        Self::with_iv(alg, key, iv)
    }

    /// Selected SHA-512 compression function.
    fn compress_fn() -> arch::Sha512Compress {
        arch::sha512_compress()
    }
}
