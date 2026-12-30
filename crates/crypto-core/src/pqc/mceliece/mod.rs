//! Classic McEliece KEM (decisions.md §1.35): key generation,
//! encapsulation and decapsulation for the ten non-`pc` parameter sets.
//!
//! # Warning: security estimates lowered in 2026
//!
//! - The German BSI has advised since **1 October 2026** against using
//!   Classic McEliece in new developments, and names FrodoKEM and ML-KEM as
//!   preferable (HQC once standardised); it recommends Classic McEliece only
//!   in hybrid use with a classical key agreement, and will revise its entry
//!   in TR-02102-1 in early 2027
//!   (<https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/Classic-McEliece_261001.html>).
//! - Structural key-recovery attacks are now estimated below the cost of
//!   generic decoding on which the parameter sets were chosen: Ghoshal,
//!   Ishai, Jain and Sun (<https://eprint.iacr.org/2026/1630>); Saarinen,
//!   `2^126.77` (`348864`) to `2^145.22` (`460896`) bit operations
//!   (<https://eprint.iacr.org/2026/1786>); Weis, `2^89` to `2^98` bit
//!   operations per run, `2^107` to `2^117` with memory access charged, one
//!   run being enough for one of the two attacks
//!   (<https://eprint.iacr.org/2026/1984>, revision of 6 October 2026).
//! - These are preprints whose costs rest on heuristic assumptions, tested
//!   on small keys only. No practical attack on a parameter set of this
//!   module is known (BSI, same notice).
//!
//! Prefer ML-KEM. Where this KEM is used, combine its shared secret with
//! that of a classical key agreement. Checked 2026-12-30; the primitive and
//! its sets are unchanged, what to do with them is an open project decision
//! (`docs/specs/crypto-core.md` §1.5).
//!
//! # Specification implemented
//!
//! **Classic McEliece is not a NIST standard**: NIST did not select it at
//! the end of round 4 (March 2025, HQC selected). This module implements
//! the Classic McEliece team's **"Classic McEliece: conservative code-based
//! cryptography: cryptosystem specification", round-4 version of
//! 2022-10-23** (`mceliece-spec-20221023.pdf`, SHA-256
//! `dcc6878852ef8a00a7bedd859da661770cf85d2c3d9239e06d25e4a0d365fd12`),
//! bit for bit as its reference implementation
//! (`mceliece-20221023.tar.gz`, `Reference_Implementation/kem/*`). The
//! team's ISO/IEC draft "Information security — Encryption algorithms —
//! Part 1978: Classic McEliece" (`iso-mceliece-20230419.pdf`, SHA-256
//! `81b06779c1c6898c21dda44f3e2635c13da0f33927bd408e6f9d013720d9a487`)
//! specifies the same functions for the `6688128`, `6960119` and
//! `8192128` families (the draft lists only those). The standard,
//! **ISO/IEC 18033-2:2006/Amd 2:2026** (June 2026, clause 13), covers the
//! `460896`, `6688128`, `6960119` and `8192128` families with their `f`,
//! `pc` and `pcf` variants, not `348864`, according to the team's ISO page
//! (<https://classic.mceliece.org/iso.html>); its full text (paid) was not
//! available and was not checked. Where the ISO draft leaves a
//! choice, this module is **Narrowly Decoded** (ISO 9.2.1): public keys
//! and ciphertexts with non-zero padding bits are refused (only
//! `6960119*` has padding bits).
//! Not implemented: the `pc` ("plaintext confirmation") sets, and any TLS
//! group (decisions.md §1.35: no code point, and keys of 260 KB to 1.3 MB
//! do not fit a handshake).
//!
//! # Formats (specification §3 / ISO 9.2)
//!
//! - public key: `T`, the `mt × k` right block of the (semi-)systematic
//!   parity-check matrix, row by row, each row padded to a byte;
//! - ciphertext: the syndrome `C` (`mt` bits, padded to a byte);
//! - private key: `δ (32) ‖ c (8) ‖ g (2t) ‖ α (control bits of a Beneš
//!   network, (2m − 1)·2^(m−4) bytes) ‖ s (n/8)`; `δ` is the seed of the
//!   successful key generation attempt, so [`McElieceDecapsKey::from_seed`]
//!   on it reproduces the key;
//! - session key: `SHAKE256(b ‖ e ‖ C)`, 32 bytes, `b = 1` after a
//!   successful decoding, `b = 0` with `e = s` otherwise (implicit
//!   rejection).
//!
//! # Constant time
//!
//! Key generation (Gaussian eliminations by masks, sorting networks for
//! the field ordering and the control bits), fixed-weight vector
//! generation, encoding and decoding (syndromes, Berlekamp–Massey, root
//! search over the whole support, masked final check and implicit
//! rejection) follow the constant-time reference implementation; see the
//! submodules. dudect probes: `ct_probes` (`scripts/ct-audit.sh`).
//!
//! # Memory
//!
//! Public keys (261 120 to 1 357 824 bytes) and the elimination matrix
//! (up to 1.7 MB) live on the heap with fallible allocation: an allocator
//! refusal yields [`Error::InvalidParameter`] (as Argon2id), never an
//! abort. Every secret working buffer is wiped on drop; the private key
//! lives in [`SecretBytes`].
//!
//! # Provenance and licence
//!
//! Transcription of the Classic McEliece reference implementation (Daniel
//! J. Bernstein, Tung Chou, Tanja Lange, Ingo von Maurich, Rafael
//! Misoczki, Ruben Niederhagen, Edoardo Persichetti, Christiane Peters,
//! Peter Schwabe, Nicolas Sendrier, Jakub Szefer, Wen Wang, and the
//! control bits code of Daniel J. Bernstein), released into the public
//! domain by its authors.
//!
//! Validation: `tests::kat_*` (official KAT `kat_kem.rsp`, first vector of
//! each set, reproduced through the NIST CTR_DRBG), `tests/pqc_mceliece.rs`
//! (API, implicit rejection, strict decoding).

mod benes;
mod decode;
mod gf;
mod keygen;
mod sort;

use crate::Error;
use crate::digest::Shake256;
use crate::secret::{SecretArray, SecretBytes};
use gf::Gf;

/// Bounds-checked read (`0` / default out of range: never reached, a
/// debug assertion guards it in tests).
#[inline]
fn rd<T: Copy + Default>(s: &[T], i: usize) -> T {
    debug_assert!(i < s.len(), "mceliece: read out of range");
    s.get(i).copied().unwrap_or_default()
}

/// Bounds-checked write (ignored out of range: never reached, a debug
/// assertion guards it in tests).
#[inline]
fn wr<T>(s: &mut [T], i: usize, v: T) {
    debug_assert!(i < s.len(), "mceliece: write out of range");
    if let Some(x) = s.get_mut(i) {
        *x = v;
    }
}

/// In-place update `s[i] = f(s[i])` (ignored out of range: never reached,
/// a debug assertion guards it in tests).
#[inline]
fn upd<T: Copy>(s: &mut [T], i: usize, f: impl FnOnce(T) -> T) {
    debug_assert!(i < s.len(), "mceliece: update out of range");
    if let Some(x) = s.get_mut(i) {
        *x = f(*x);
    }
}

/// Heap working buffer, allocated fallibly and wiped on drop (every
/// intermediate of key generation and decoding is secret-derived).
struct Buf<T: Copy + Default>(Vec<T>);

impl<T: Copy + Default> Buf<T> {
    /// `len` default values.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if the allocator refuses.
    fn new(len: usize) -> Result<Self, Error> {
        let mut v = Vec::new();
        v.try_reserve_exact(len)
            .map_err(|_| Error::InvalidParameter)?;
        v.resize(len, T::default());
        Ok(Self(v))
    }
}

impl<T: Copy + Default> core::ops::Deref for Buf<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T: Copy + Default> core::ops::DerefMut for Buf<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.0
    }
}

impl<T: Copy + Default> Drop for Buf<T> {
    fn drop(&mut self) {
        crate::sys::zeroize(&mut self.0);
    }
}

/// Zeroed public byte vector, allocated fallibly.
fn try_vec(len: usize) -> Result<Vec<u8>, Error> {
    let mut v = Vec::new();
    v.try_reserve_exact(len)
        .map_err(|_| Error::InvalidParameter)?;
    v.resize(len, 0);
    Ok(v)
}

/// Session key length (bytes).
pub const MCELIECE_SS_LEN: usize = 32;

/// Key generation seed length (`δ`, bytes).
pub const MCELIECE_SEED_LEN: usize = 32;

/// Parameter set (specification §7). The `f` sets produce the same keys'
/// sizes and the same ciphertexts, with a faster key generation
/// (semi-systematic form, `(µ, ν) = (32, 64)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum McElieceParams {
    /// mceliece348864 (`m = 12, n = 3488, t = 64`).
    McEliece348864,
    /// mceliece348864f.
    McEliece348864f,
    /// mceliece460896 (`m = 13, n = 4608, t = 96`).
    McEliece460896,
    /// mceliece460896f.
    McEliece460896f,
    /// mceliece6688128 (`m = 13, n = 6688, t = 128`).
    McEliece6688128,
    /// mceliece6688128f.
    McEliece6688128f,
    /// mceliece6960119 (`m = 13, n = 6960, t = 119`).
    McEliece6960119,
    /// mceliece6960119f.
    McEliece6960119f,
    /// mceliece8192128 (`m = 13, n = 8192, t = 128`).
    McEliece8192128,
    /// mceliece8192128f.
    McEliece8192128f,
}

impl McElieceParams {
    /// All parameter sets.
    pub const ALL: [Self; 10] = [
        Self::McEliece348864,
        Self::McEliece348864f,
        Self::McEliece460896,
        Self::McEliece460896f,
        Self::McEliece6688128,
        Self::McEliece6688128f,
        Self::McEliece6960119,
        Self::McEliece6960119f,
        Self::McEliece8192128,
        Self::McEliece8192128f,
    ];

    /// Name (as in the specification and the KAT files).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::McEliece348864 => "mceliece348864",
            Self::McEliece348864f => "mceliece348864f",
            Self::McEliece460896 => "mceliece460896",
            Self::McEliece460896f => "mceliece460896f",
            Self::McEliece6688128 => "mceliece6688128",
            Self::McEliece6688128f => "mceliece6688128f",
            Self::McEliece6960119 => "mceliece6960119",
            Self::McEliece6960119f => "mceliece6960119f",
            Self::McEliece8192128 => "mceliece8192128",
            Self::McEliece8192128f => "mceliece8192128f",
        }
    }

    /// `true` for the `f` (semi-systematic) sets.
    #[must_use]
    pub const fn semi_systematic(self) -> bool {
        matches!(
            self,
            Self::McEliece348864f
                | Self::McEliece460896f
                | Self::McEliece6688128f
                | Self::McEliece6960119f
                | Self::McEliece8192128f
        )
    }

    /// `m` (`q = 2^m`).
    const fn m(self) -> usize {
        match self {
            Self::McEliece348864 | Self::McEliece348864f => 12,
            _ => 13,
        }
    }

    /// Code length `n`.
    const fn n(self) -> usize {
        match self {
            Self::McEliece348864 | Self::McEliece348864f => 3488,
            Self::McEliece460896 | Self::McEliece460896f => 4608,
            Self::McEliece6688128 | Self::McEliece6688128f => 6688,
            Self::McEliece6960119 | Self::McEliece6960119f => 6960,
            Self::McEliece8192128 | Self::McEliece8192128f => 8192,
        }
    }

    /// Number of errors `t`.
    const fn t(self) -> usize {
        match self {
            Self::McEliece348864 | Self::McEliece348864f => 64,
            Self::McEliece460896 | Self::McEliece460896f => 96,
            Self::McEliece6960119 | Self::McEliece6960119f => 119,
            _ => 128,
        }
    }

    /// The field `F_q`.
    const fn field(self) -> gf::Field {
        gf::Field { m: self.m() as u32 }
    }

    /// Low terms `(j, c_j)` of `F(y) = y^t + Σ c_j y^j` (specification §7).
    const fn ext_reduction(self) -> &'static [(usize, Gf)] {
        match self {
            // y^64 + y^3 + y + z
            Self::McEliece348864 | Self::McEliece348864f => &[(3, 1), (1, 1), (0, 2)],
            // y^96 + y^10 + y^9 + y^6 + 1
            Self::McEliece460896 | Self::McEliece460896f => &[(10, 1), (9, 1), (6, 1), (0, 1)],
            // y^119 + y^8 + 1
            Self::McEliece6960119 | Self::McEliece6960119f => &[(8, 1), (0, 1)],
            // y^128 + y^7 + y^2 + y + 1
            _ => &[(7, 1), (2, 1), (1, 1), (0, 1)],
        }
    }

    /// `mt`, the number of rows of the parity-check matrix.
    const fn mt(self) -> usize {
        self.m() * self.t()
    }

    /// Bytes per public key row (`⌈k/8⌉`, `k = n − mt`).
    const fn pk_row_bytes(self) -> usize {
        (self.n() - self.mt()).div_ceil(8)
    }

    /// Control bits size (bytes).
    const fn cond_bytes(self) -> usize {
        (2 * self.m() - 1) << (self.m() - 4)
    }

    /// Public key size (bytes).
    #[must_use]
    pub const fn pk_len(self) -> usize {
        self.mt() * self.pk_row_bytes()
    }

    /// Private key size (bytes).
    #[must_use]
    pub const fn sk_len(self) -> usize {
        32 + 8 + 2 * self.t() + self.cond_bytes() + self.n() / 8
    }

    /// Ciphertext size (bytes).
    #[must_use]
    pub const fn ct_len(self) -> usize {
        self.mt().div_ceil(8)
    }

    /// Offsets of `g`, the control bits and `s` in the private key.
    const fn sk_offsets(self) -> (usize, usize, usize) {
        let g = 40;
        let cb = g + 2 * self.t();
        (g, cb, cb + self.cond_bytes())
    }
}

/// `SHAKE256(b ‖ v ‖ C)`, the 32-byte session key.
fn session_key(b: u8, v: &[u8], c: &[u8]) -> SecretArray<MCELIECE_SS_LEN> {
    let mut h = Shake256::new();
    h.update(&[b]);
    h.update(v);
    h.update(c);
    let mut k = SecretArray::<MCELIECE_SS_LEN>::zeroed();
    h.finalize_xof_into(k.expose_secret_mut());
    k
}

/// Upper bound on `FixedWeight` attempts with fresh randomness. Each
/// attempt succeeds with probability above 1/3; a generator that fails
/// this many times is broken.
const MAX_FIXED_WEIGHT_ATTEMPTS: usize = 1000;

/// `FixedWeight` (specification §2.4.4 / ISO 8.4): a uniform weight-`t`
/// vector `e` (`n/8` bytes) from 16-bit samples, `τ = 2t` of them (`t` when
/// `n = q`). Selection of the first `t` in-range samples, repetition test
/// and expansion run in constant time; only the attempt outcome (too few
/// samples in range, or a repetition) is branched on, as in the reference.
fn fixed_weight(
    p: McElieceParams,
    fill: &mut dyn FnMut(&mut [u8]) -> Result<(), Error>,
    e: &mut [u8],
) -> Result<(), Error> {
    let (n, t) = (p.n(), p.t());
    let full = n == 1 << p.m();
    let tau = if full { t } else { 2 * t };
    let mask = p.field().mask();
    let mut bytes = Buf::<u8>::new(2 * tau)?;
    let mut ind = Buf::<u16>::new(t)?;
    for _ in 0..MAX_FIXED_WEIGHT_ATTEMPTS {
        fill(&mut bytes)?;
        let nums = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([rd(c, 0), rd(c, 1)]) & mask);
        let mut count = 0u32;
        if full {
            for (o, d) in ind.iter_mut().zip(nums) {
                *o = d;
            }
            count = t as u32;
        } else {
            ind.iter_mut().for_each(|x| *x = 0);
            for d in nums {
                // take = in range and fewer than t taken (masks).
                let in_range = (u32::from(d).wrapping_sub(n as u32) >> 31).wrapping_neg();
                let room = (count.wrapping_sub(t as u32) >> 31).wrapping_neg();
                let take = in_range & room;
                for (s, o) in ind.iter_mut().enumerate() {
                    let here = ((s as u32 ^ count).wrapping_sub(1) >> 31).wrapping_neg();
                    let sel = (take & here) as u16;
                    *o ^= sel & (*o ^ d);
                }
                count += take & 1;
            }
        }
        // Fewer than t samples in range (public retry).
        if count < t as u32 {
            continue;
        }
        let mut eq = 0u32;
        for (i, &a) in ind.iter().enumerate() {
            for &b in ind.iter().take(i) {
                eq |= (u32::from(a ^ b).wrapping_sub(1)) >> 31;
            }
        }
        // Repeated position (public retry).
        if eq != 0 {
            continue;
        }
        for (i, o) in e.iter_mut().enumerate() {
            let mut v = 0u8;
            for &a in ind.iter() {
                let same = ((i as u32 ^ u32::from(a >> 3)).wrapping_sub(1) >> 31) as u8;
                v |= (1u8 << (a & 7)) & same.wrapping_neg();
            }
            *o = v;
        }
        return Ok(());
    }
    Err(Error::EntropySource)
}

/// `Encode(e, T)` (specification §2.2.3): `C = H·e` with `H = (I_mt | T)`.
fn encode(p: McElieceParams, pk: &[u8], e: &[u8], c: &mut [u8]) -> Result<(), Error> {
    let mt = p.mt();
    let rb = p.pk_row_bytes();
    // Bits mt … n − 1 of e, packed as the rows of T.
    let mut tail = Buf::<u8>::new(rb)?;
    let sh = mt % 8;
    for (b, o) in tail.iter_mut().enumerate() {
        let i = mt / 8 + b;
        let lo = rd(e, i) >> sh;
        let hi = if sh == 0 {
            0
        } else {
            e.get(i + 1).copied().unwrap_or(0) << (8 - sh)
        };
        *o = lo | hi;
    }
    c.iter_mut().for_each(|x| *x = 0);
    for (i, row) in pk.chunks_exact(rb).enumerate().take(mt) {
        let mut acc = 0u8;
        for (&a, &b) in row.iter().zip(tail.iter()) {
            acc ^= a & b;
        }
        acc ^= acc >> 4;
        acc ^= acc >> 2;
        acc ^= acc >> 1;
        let bit = (acc ^ (rd(e, i / 8) >> (i % 8))) & 1;
        wr(c, i / 8, rd(c, i / 8) | (bit << (i % 8)));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Public key
// ---------------------------------------------------------------------------

/// Classic McEliece public (encapsulation) key.
#[derive(Clone)]
pub struct McElieceEncapsKey {
    /// Parameter set.
    params: McElieceParams,
    /// Encoded key `T`.
    pk: Vec<u8>,
}

impl PartialEq for McElieceEncapsKey {
    fn eq(&self, other: &Self) -> bool {
        self.params == other.params && self.pk == other.pk
    }
}

impl Eq for McElieceEncapsKey {}

impl McElieceEncapsKey {
    /// Imports an encoded public key (strict: exact size, zero padding bits
    /// at the end of every row — Narrowly Decoded, ISO 9.2.1).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] for a wrong size, [`Error::InvalidInput`]
    /// for non-zero padding bits, [`Error::InvalidParameter`] if the copy
    /// cannot be allocated.
    pub fn from_bytes(params: McElieceParams, pk: &[u8]) -> Result<Self, Error> {
        if pk.len() != params.pk_len() {
            return Err(Error::InvalidLength);
        }
        let k = params.n() - params.mt();
        if !k.is_multiple_of(8) {
            let pad = pk
                .chunks_exact(params.pk_row_bytes())
                .filter_map(|r| r.last())
                .fold(0u8, |acc, &b| acc | (b >> (k % 8)));
            if pad != 0 {
                return Err(Error::InvalidInput);
            }
        }
        let mut v = try_vec(pk.len())?;
        v.copy_from_slice(pk);
        Ok(Self { params, pk: v })
    }

    /// Parameter set.
    #[must_use]
    pub fn params(&self) -> McElieceParams {
        self.params
    }

    /// Key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.pk
    }

    /// Encapsulation (`Encap`, specification §2.4.5): returns
    /// (ciphertext, 32-byte session key).
    ///
    /// # Errors
    ///
    /// Random generator errors, [`Error::InvalidParameter`] if a buffer
    /// cannot be allocated, [`Error::SelfTestFailed`] (module error state).
    pub fn encapsulate(&self) -> Result<(Vec<u8>, SecretArray<MCELIECE_SS_LEN>), Error> {
        crate::selftest::gate(crate::selftest::Family::McEliece)?;
        self.encaps_with(&mut |b: &mut [u8]| crate::rand::priv_bytes(b))
    }

    /// Encapsulation drawing its randomness from `fill` (KAT, self-test).
    pub(crate) fn encaps_with(
        &self,
        fill: &mut dyn FnMut(&mut [u8]) -> Result<(), Error>,
    ) -> Result<(Vec<u8>, SecretArray<MCELIECE_SS_LEN>), Error> {
        let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_MEDIUM }>;
        let p = self.params;
        let mut e = Buf::<u8>::new(p.n() / 8)?;
        fixed_weight(p, fill, &mut e)?;
        let mut c = try_vec(p.ct_len())?;
        encode(p, &self.pk, &e, &mut c)?;
        let k = session_key(1, &e, &c);
        Ok((c, k))
    }
}

impl core::fmt::Debug for McElieceEncapsKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "McElieceEncapsKey({})", self.params.name())
    }
}

// ---------------------------------------------------------------------------
// Private key
// ---------------------------------------------------------------------------

/// Classic McEliece private (decapsulation) key, with its public key when
/// it was generated here.
pub struct McElieceDecapsKey {
    /// Parameter set.
    params: McElieceParams,
    /// Encoded private key (protected memory).
    sk: SecretBytes,
    /// Matching public key, if known (generated keys).
    public: Option<McElieceEncapsKey>,
}

impl McElieceDecapsKey {
    /// Generates a key pair from a random 32-byte seed `δ`. With extended
    /// pairwise tests enabled ([`crate::selftest::set_full_pairwise_tests`]),
    /// runs an encapsulation / decapsulation PCT.
    ///
    /// # Errors
    ///
    /// Random generator errors, [`Error::InvalidParameter`] if a buffer
    /// cannot be allocated, [`Error::SelfTestFailed`] (failed PCT or module
    /// error state).
    pub fn generate(params: McElieceParams) -> Result<Self, Error> {
        crate::selftest::gate(crate::selftest::Family::McEliece)?;
        let mut seed = SecretArray::<MCELIECE_SEED_LEN>::zeroed();
        crate::rand::priv_bytes(seed.expose_secret_mut())?;
        let key = Self::from_seed(params, seed.expose_secret())?;
        if crate::selftest::full_pct() {
            let (ct, ss) = key.encaps_key()?.encapsulate()?;
            let back = key.decapsulate(&ct)?;
            crate::selftest::pct(crate::ct::eq(back.expose_secret(), ss.expose_secret()))?;
        }
        Ok(key)
    }

    /// Deterministic key generation `SeededKeyGen(δ)` (specification
    /// §2.4.6): attempts that fail (no irreducible polynomial, repeated
    /// ordering value, no (semi-)systematic form) continue with the next
    /// seed `δ'` drawn from the previous expansion. The private key stores
    /// the seed of the successful attempt.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if a buffer cannot be allocated,
    /// [`Error::FaultDetected`] in the never-observed case of 256 failed
    /// attempts.
    pub fn from_seed(
        params: McElieceParams,
        seed: &[u8; MCELIECE_SEED_LEN],
    ) -> Result<Self, Error> {
        let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_LARGE }>;
        let mut sk = SecretBytes::zeroed(params.sk_len());
        let mut pk = try_vec(params.pk_len())?;
        keygen::keygen(params, seed, sk.expose_secret_mut(), &mut pk)?;
        Ok(Self {
            params,
            sk,
            public: Some(McElieceEncapsKey { params, pk }),
        })
    }

    /// Imports an encoded private key (strict: exact size; column
    /// selection `c` equal to `2^32 − 1` for the systematic sets, with 32
    /// bits set below `2^64` for the `f` sets; every coefficient of `g`
    /// below `2^m`). The public key is not stored in the private key: it is
    /// recomputed on demand by [`Self::encaps_key`].
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] for a wrong size, [`Error::InvalidInput`]
    /// for a malformed key.
    pub fn from_bytes(params: McElieceParams, sk: &[u8]) -> Result<Self, Error> {
        if sk.len() != params.sk_len() {
            return Err(Error::InvalidLength);
        }
        let (g_off, cb_off, _) = params.sk_offsets();
        let mut cw = [0u8; 8];
        cw.copy_from_slice(sk.get(32..40).ok_or(Error::InvalidLength)?);
        let c = u64::from_le_bytes(cw);
        let c_ok = if params.semi_systematic() {
            c.count_ones() == 32
        } else {
            c == 0xFFFF_FFFF
        };
        let high = !params.field().mask();
        let g_bad = sk
            .get(g_off..cb_off)
            .ok_or(Error::InvalidLength)?
            .chunks_exact(2)
            .fold(0u16, |acc, b| {
                acc | (u16::from_le_bytes([rd(b, 0), rd(b, 1)]) & high)
            });
        if !c_ok || g_bad != 0 {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            params,
            sk: SecretBytes::from_slice(sk),
            public: None,
        })
    }

    /// Parameter set.
    #[must_use]
    pub fn params(&self) -> McElieceParams {
        self.params
    }

    /// Encoded private key (secret).
    #[must_use]
    pub fn to_bytes(&self) -> SecretBytes {
        self.sk.duplicate()
    }

    /// Matching public key: a copy of the generated one, or recomputed from
    /// `(g, α)` (the systematic form of the parity-check matrix in the
    /// private key's ordering, which also covers the `f` sets: their
    /// ordering already contains the pivot column moves).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] if the private key has no such form
    /// (inconsistent key), [`Error::InvalidParameter`] if a buffer cannot be
    /// allocated.
    pub fn encaps_key(&self) -> Result<McElieceEncapsKey, Error> {
        if let Some(pk) = &self.public {
            let mut v = try_vec(pk.pk.len())?;
            v.copy_from_slice(&pk.pk);
            return Ok(McElieceEncapsKey {
                params: self.params,
                pk: v,
            });
        }
        let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_LARGE }>;
        let p = self.params;
        let (g_off, cb_off, s_off) = p.sk_offsets();
        let sk = self.sk.expose_secret();
        let mut g = Buf::<Gf>::new(p.t() + 1)?;
        for (o, b) in g
            .iter_mut()
            .zip(sk.get(g_off..cb_off).unwrap_or(&[]).chunks_exact(2))
        {
            *o = u16::from_le_bytes([rd(b, 0), rd(b, 1)]);
        }
        wr(&mut g, p.t(), 1);
        let mut l = Buf::<Gf>::new(p.n())?;
        decode::support(p, sk.get(cb_off..s_off).unwrap_or(&[]), &mut l)?;
        let mut pk = try_vec(p.pk_len())?;
        match keygen::matgen(p, &g, &l, None, &mut pk)? {
            Some(_) => Ok(McElieceEncapsKey { params: p, pk }),
            None => Err(Error::InvalidInput),
        }
    }

    /// Decapsulation (`Decap`, specification §2.4.7) with implicit
    /// rejection: a ciphertext that does not decode to a weight-`t` error
    /// yields `SHAKE256(0 ‖ s ‖ C)`, without error and in the same time.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] for a wrong ciphertext size,
    /// [`Error::InvalidInput`] for non-zero padding bits (Narrowly Decoded;
    /// `6960119*` only — both checks read public data),
    /// [`Error::InvalidParameter`] if a buffer cannot be allocated,
    /// [`Error::SelfTestFailed`] (module error state).
    pub fn decapsulate(&self, c: &[u8]) -> Result<SecretArray<MCELIECE_SS_LEN>, Error> {
        let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_LARGE }>;
        crate::selftest::gate(crate::selftest::Family::McEliece)?;
        self.decaps_inner(c)
    }

    /// Decapsulation without the self-test gate.
    pub(crate) fn decaps_inner(&self, c: &[u8]) -> Result<SecretArray<MCELIECE_SS_LEN>, Error> {
        let p = self.params;
        if c.len() != p.ct_len() {
            return Err(Error::InvalidLength);
        }
        let tail = p.mt() % 8;
        if tail != 0 && c.last().is_some_and(|&b| b >> tail != 0) {
            return Err(Error::InvalidInput);
        }
        let (g_off, cb_off, s_off) = p.sk_offsets();
        let sk = self.sk.expose_secret();
        let mut g = Buf::<Gf>::new(p.t())?;
        for (o, b) in g
            .iter_mut()
            .zip(sk.get(g_off..cb_off).unwrap_or(&[]).chunks_exact(2))
        {
            *o = u16::from_le_bytes([rd(b, 0), rd(b, 1)]) & p.field().mask();
        }
        let mut e = Buf::<u8>::new(p.n() / 8)?;
        let ok = decode::decrypt(p, &g, sk.get(cb_off..s_off).unwrap_or(&[]), c, &mut e)?;
        // Implicit rejection: v = e on success, s otherwise (masked select).
        let s = sk.get(s_off..).unwrap_or(&[]);
        for (v, &si) in e.iter_mut().zip(s) {
            *v = (*v & ok) | (si & !ok);
        }
        Ok(session_key(ok & 1, &e, c))
    }
}

impl core::fmt::Debug for McElieceDecapsKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "McElieceDecapsKey({}, ..)", self.params.name())
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod ct_probes;
