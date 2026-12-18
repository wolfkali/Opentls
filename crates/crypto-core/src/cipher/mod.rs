//! Active-core symmetric ciphers (`docs/specs/socle-actif.md` §2): AES and
//! AES-KW / AES-KWP key wrapping. Authenticated modes (AEAD) are in
//! [`crate::aead`].
//!
//! SM4, Camellia, ARIA and SEED are retired (`docs/specs/decisions.md`
//! §1.12); raw ChaCha20 and HChaCha20 only serve the AEADs and stay
//! internal; so do the unauthenticated modes (module `modes`), except for
//! the bounded [`pbes2_cbc`] exception.
//!
//! Validation: see each cipher; `tests/aes_modes.rs`.

pub(crate) mod aes;
pub(crate) mod chacha20;
pub mod keywrap;
pub(crate) mod modes;
pub mod pbes2_cbc;

pub use aes::Aes;

/// Access token for raw block operations.
///
/// Encrypting blocks independently is ECB mode, which is prohibited
/// (decisions.md §1.9). The token can only be built inside the crate:
/// outside `crypto-core`, a block cipher can only be used through an AEAD
/// ([`crate::aead`]), key wrapping ([`keywrap`]) or the PBES2 exception
/// ([`pbes2_cbc`]).
#[derive(Clone, Copy)]
pub struct RawBlocks(());

/// Internal token (see [`RawBlocks`]).
pub(crate) const RAW: RawBlocks = RawBlocks(());

/// Block cipher with `N`-byte blocks, working on batches of blocks in place
/// (implementations parallelize within a batch).
///
/// Both methods require a [`RawBlocks`]: only the crate's internal
/// constructions can call them.
pub trait BlockCipher<const N: usize> {
    /// Encrypts each block of `blocks` independently (raw primitive).
    fn encrypt_blocks(&self, token: RawBlocks, blocks: &mut [[u8; N]]);
    /// Decrypts each block of `blocks` independently (raw primitive).
    fn decrypt_blocks(&self, token: RawBlocks, blocks: &mut [[u8; N]]);

    /// Explicit copy of the keyed cipher (no implicit `Clone` on
    /// key-dependent states, decisions.md §1.1).
    #[must_use]
    fn duplicate(&self) -> Self
    where
        Self: Sized;

    /// GCM CTR32 keystream (increment modulo 2³² of the last 4 bytes of `ctr`,
    /// which is advanced) XORed into `buf`, if the cipher has an accelerated
    /// path; otherwise returns `false` without doing anything.
    fn ctr32_xor(&self, _token: RawBlocks, _ctr: &mut [u8; N], _buf: &mut [u8]) -> bool {
        false
    }

    /// CBC-MAC (`state ← E(state ⊕ bᵢ)`) via an accelerated path that keeps
    /// the keys in registers (CMAC); otherwise returns `false` without doing
    /// anything.
    fn cbc_mac(&self, _token: RawBlocks, _state: &mut [u8; N], _blocks: &[[u8; N]]) -> bool {
        false
    }

    /// "Stitched" GCM: CTR32 keystream XORed into a prefix of `buf` and absorbed
    /// at the same time into the GHASH accumulator `s` (powers `pow`,
    /// `H₁₆ … H₁` in POLYVAL convention); `ctr` is advanced. Returns the length
    /// of the processed prefix (multiple of 16, 0 without a stitched path).
    fn gcm_seal_stitched(
        &self,
        _token: RawBlocks,
        _ctr: &mut [u8; N],
        _pow: &[[u64; 2]; 16],
        _s: &mut (u64, u64),
        _buf: &mut [u8],
    ) -> usize {
        0
    }

    /// CBC encryption (`iv` updated) via an accelerated path, if any; otherwise
    /// returns `false` without doing anything.
    fn cbc_encrypt(&self, _token: RawBlocks, _iv: &mut [u8; N], _blocks: &mut [[u8; N]]) -> bool {
        false
    }

    /// CBC decryption (`iv` updated) via an accelerated path, if any; otherwise
    /// returns `false` without doing anything.
    fn cbc_decrypt(&self, _token: RawBlocks, _iv: &mut [u8; N], _blocks: &mut [[u8; N]]) -> bool {
        false
    }
}

impl<const N: usize, T: BlockCipher<N>> BlockCipher<N> for &T {
    fn encrypt_blocks(&self, token: RawBlocks, blocks: &mut [[u8; N]]) {
        (**self).encrypt_blocks(token, blocks);
    }
    fn decrypt_blocks(&self, token: RawBlocks, blocks: &mut [[u8; N]]) {
        (**self).decrypt_blocks(token, blocks);
    }
    fn duplicate(&self) -> Self {
        self
    }
    fn ctr32_xor(&self, token: RawBlocks, ctr: &mut [u8; N], buf: &mut [u8]) -> bool {
        (**self).ctr32_xor(token, ctr, buf)
    }
    fn cbc_mac(&self, token: RawBlocks, state: &mut [u8; N], blocks: &[[u8; N]]) -> bool {
        (**self).cbc_mac(token, state, blocks)
    }
    fn gcm_seal_stitched(
        &self,
        token: RawBlocks,
        ctr: &mut [u8; N],
        pow: &[[u64; 2]; 16],
        s: &mut (u64, u64),
        buf: &mut [u8],
    ) -> usize {
        (**self).gcm_seal_stitched(token, ctr, pow, s, buf)
    }
    fn cbc_encrypt(&self, token: RawBlocks, iv: &mut [u8; N], blocks: &mut [[u8; N]]) -> bool {
        (**self).cbc_encrypt(token, iv, blocks)
    }
    fn cbc_decrypt(&self, token: RawBlocks, iv: &mut [u8; N], blocks: &mut [[u8; N]]) -> bool {
        (**self).cbc_decrypt(token, iv, blocks)
    }
}
