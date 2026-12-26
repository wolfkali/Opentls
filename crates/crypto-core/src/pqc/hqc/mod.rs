//! HQC key encapsulation (decisions.md §1.35): HQC-1, HQC-3, HQC-5.
//!
//! # Specification implemented
//!
//! NIST selected HQC for standardisation in March 2025 (NIST IR 8545); the
//! standard (announced as FIPS 207, "HQC-KEM") had no public draft the
//! project could obtain at the time of writing (2026-12-25). This module
//! implements **"Hamming Quasi-Cyclic (HQC)", specification version 5.1
//! (2026-11-09)**, the post-selection specification of the HQC team that
//! NIST is standardising (`https://pqc-hqc.org/doc/hqc_specifications_v5.1.pdf`,
//! SHA-256 `45be0bc16b6a44836a5f6d9f7bafbaf39e368d0bceac6aa1fea64d1320471b2f`),
//! bit for bit as its reference implementation **v5.1.1**
//! (`https://gitlab.com/pqc-hqc/hqc`, commit `0b97cb0c`, 2026-12-15,
//! public domain): keys, ciphertexts and shared secrets are identical to
//! the official KAT files (`tests/data/hqc/`). Version 5.1 differs from
//! version 5.0 (2025-08-22) in the weights `ω`, `ω_r` (DFR analysis), the
//! `GF(2^8)` polynomial (`0x11B`), the RM(1, 7) generator matrix, the
//! compressed decapsulation key (`dk = seed_KEM`) and the XOF domain
//! separator; 5.0 already had the salted `SFO⊥̸_m` transform with
//! `(ek, salt)` bound into `K` and `θ` (fixing the version 4 rejection
//! flaw). Points where FIPS 207 may still differ (unverified): byte
//! encodings, domain separators, decapsulation key format, input checks.
//!
//! # Scheme (specification §3.6, §3.7)
//!
//! - `KeyGen(seed_KEM)`: `seed_PKE ‖ σ ← SHAKE256(seed_KEM ‖ k/8)`;
//!   `(seed_dk, seed_ek) ← I(seed_PKE)` (SHA3-512); `y, x ←
//!   SampleFixedWeightVect$(seed_dk, ω)`; `h ← SampleVect(seed_ek)`;
//!   `s = x + h·y`; `ek = seed_ek ‖ s`, `dk = seed_KEM` (32 bytes).
//! - `Encaps(ek)`: random `m` (`k/8` bytes) and `salt` (16 bytes);
//!   `K ‖ θ ← G(H(ek) ‖ m ‖ salt)`; `r2, e, r1 ← SampleFixedWeightVect(θ)`;
//!   `u = r1 + h·r2`, `v = C.Encode(m) + Truncate(s·r2 + e)`;
//!   `c = u ‖ v ‖ salt`.
//! - `Decaps(dk, c)`: `m' = C.Decode(v − Truncate(u·y))`, re-encryption
//!   with `θ'`, and **implicit rejection**: `K' = K̄ = J(H(ek) ‖ σ ‖ c)`
//!   unless the re-encrypted ciphertext equals `c` (constant-time
//!   comparison and masked selection).
//!
//! `G`, `I` are SHA3-512 and `H`, `J` SHA3-256, each with a final domain
//! byte (`0`, `2`, `1`, `3`).
//!
//! # Encodings and input checks
//!
//! - encapsulation key `seed_ek ‖ s` (`32 + ⌈n/8⌉` bytes): exact length
//!   ([`Error::InvalidLength`]) and the unused high bits of `s` must be
//!   zero ([`Error::InvalidInput`]): one encoding per key. The
//!   specification defines no key check; this one mirrors the FIPS 203
//!   modulus check and refuses only encodings the key generation never
//!   produces.
//! - decapsulation key: the 32-byte `seed_KEM` (the v5.1 compressed
//!   format), from which everything is re-derived on import; the expanded
//!   key (`y`, `σ`, `H(ek)`, `h`) is cached in memory, as the
//!   specification allows.
//! - ciphertext `u ‖ v ‖ salt`: exact length only ([`Error::InvalidLength`]);
//!   any other malformation (non-zero unused bits of `u` included) leads
//!   to the implicit-rejection key, never to an error, exactly as in the
//!   reference (the re-encrypted `u'` always has zero unused bits).
//!
//! # Constant time
//!
//! No branch and no memory index depends on a secret: products by
//! barrel-shifter rotations (`vect`), fixed-weight sampling with masked
//! duplicate checks, Reed–Muller decoding by Hadamard transform and masked
//! peak search, Reed–Solomon decoding in the reference's branch-free
//! Berlekamp form, `GF(2^8)` multiplication without tables (`gf`), masked
//! selection of `K'` / `K̄`. The only data-dependent loop is the rejection
//! sampling of `SampleSupport1` in key generation, whose iteration count
//! depends on the XOF output as the specification mandates (it reveals
//! the number of rejected 24-bit candidates, not the accepted positions).
//! dudect probes: `ct_probes` (`scripts/ct-audit.sh`).
//!
//! Secrets (`seed_KEM`, `σ`, supports, dense secret vectors, decoder
//! state) live in wiped containers; the shared secret is a
//! [`SecretArray`]. TLS: experimental groups with private-use code points
//! in `tls-proto` (`kx::HQC_GROUPS`, decisions.md §1.36).
//!
//! Validation: `tests::kat_*` (official KAT subset, NIST CTR_DRBG seeding),
//! `tests/pqc_hqc.rs` (API, implicit rejection, strict lengths).

mod code;
mod gf;
mod vect;

use crate::Error;
use crate::digest::{Sha3_256, Sha3_512, Shake256, XofReader};
use crate::secret::{SecretArray, SecretBytes, SecretLimbs, Wiped};
use crate::util::SliceExt;
use vect::Support;

/// Seed size (bytes): `seed_KEM`, `seed_PKE`, `seed_ek`, `seed_dk`, `θ`.
pub const HQC_SEED_LEN: usize = 32;
/// Salt size (bytes).
pub const HQC_SALT_LEN: usize = 16;
/// Shared secret size (bytes).
pub const HQC_SHARED_SECRET_LEN: usize = 32;

/// Domain separator of `G`.
const DOM_G: u8 = 0;
/// Domain separator of `H`.
const DOM_H: u8 = 1;
/// Domain separator of `I`.
const DOM_I: u8 = 2;
/// Domain separator of `J`.
const DOM_J: u8 = 3;

/// Bounds-checked read (`0` / default out of range: never reached, a
/// debug assertion guards it in tests).
#[inline]
fn rd<T: Copy + Default>(s: &[T], i: usize) -> T {
    debug_assert!(i < s.len(), "hqc: read out of range");
    s.get(i).copied().unwrap_or_default()
}

/// Bounds-checked write (ignored out of range: never reached, a debug
/// assertion guards it in tests).
#[inline]
fn wr<T>(s: &mut [T], i: usize, v: T) {
    debug_assert!(i < s.len(), "hqc: write out of range");
    if let Some(x) = s.get_mut(i) {
        *x = v;
    }
}

/// Parameter set (specification v5.1, table 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HqcParams {
    /// HQC-1 (NIST category 1, formerly hqc-128).
    Hqc1,
    /// HQC-3 (NIST category 3, formerly hqc-192).
    Hqc3,
    /// HQC-5 (NIST category 5, formerly hqc-256).
    Hqc5,
}

impl HqcParams {
    /// Name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Hqc1 => "HQC-1",
            Self::Hqc3 => "HQC-3",
            Self::Hqc5 => "HQC-5",
        }
    }

    /// Length `n` of the ambient space (bits).
    const fn n(self) -> usize {
        match self {
            Self::Hqc1 => 17_669,
            Self::Hqc3 => 35_851,
            Self::Hqc5 => 57_637,
        }
    }

    /// Reed–Solomon length `n1`.
    const fn n1(self) -> usize {
        match self {
            Self::Hqc1 => 46,
            Self::Hqc3 => 56,
            Self::Hqc5 => 90,
        }
    }

    /// Duplicated Reed–Muller length `n2` (bits).
    const fn n2(self) -> usize {
        match self {
            Self::Hqc1 => 384,
            Self::Hqc3 | Self::Hqc5 => 640,
        }
    }

    /// Message size `k / 8` (bytes).
    const fn k(self) -> usize {
        match self {
            Self::Hqc1 => 16,
            Self::Hqc3 => 24,
            Self::Hqc5 => 32,
        }
    }

    /// Reed–Solomon correction capacity `δ = (n1 − k) / 2`.
    const fn delta(self) -> usize {
        (self.n1() - self.k()) / 2
    }

    /// RM(1, 7) multiplicity `n2 / 128`.
    const fn mult(self) -> usize {
        self.n2() / 128
    }

    /// Weight `ω` of `x, y`.
    const fn omega(self) -> usize {
        match self {
            Self::Hqc1 => 67,
            Self::Hqc3 => 101,
            Self::Hqc5 => 132,
        }
    }

    /// Weight `ω_r = ω_e` of `r1, r2, e`.
    const fn omega_r(self) -> usize {
        match self {
            Self::Hqc1 => 76,
            Self::Hqc3 => 114,
            Self::Hqc5 => 150,
        }
    }

    /// `rejection_threshold_n` (table 4): largest multiple of `n` `≤ 2^24`.
    const fn rejection_threshold(self) -> u32 {
        ((1u32 << 24) / self.n() as u32) * self.n() as u32
    }

    /// Barrett constant `⌊2^32 / n⌋`.
    const fn barrett_mu(self) -> u64 {
        (1u64 << 32) / self.n() as u64
    }

    /// `⌈n / 64⌉`.
    const fn n_words(self) -> usize {
        self.n().div_ceil(64)
    }

    /// `⌈n / 8⌉`.
    const fn n_bytes(self) -> usize {
        self.n().div_ceil(8)
    }

    /// `n1·n2` (bits).
    const fn n1n2(self) -> usize {
        self.n1() * self.n2()
    }

    /// Encapsulation key size (bytes).
    #[must_use]
    pub const fn ek_len(self) -> usize {
        HQC_SEED_LEN + self.n_bytes()
    }

    /// Decapsulation key size (bytes): the seed `seed_KEM`.
    #[must_use]
    pub const fn dk_len(self) -> usize {
        HQC_SEED_LEN
    }

    /// Ciphertext size (bytes).
    #[must_use]
    pub const fn ct_len(self) -> usize {
        self.n_bytes() + self.n1n2() / 8 + HQC_SALT_LEN
    }

    /// Shared secret size (bytes).
    #[must_use]
    pub const fn ss_len(self) -> usize {
        HQC_SHARED_SECRET_LEN
    }

    /// Size of the encapsulated message `m` (`k / 8` bytes), the input of
    /// [`HqcEncapsKey::encapsulate_deterministic`].
    #[must_use]
    pub const fn msg_len(self) -> usize {
        self.k()
    }
}

/// SHAKE256 XOF over the concatenation of `parts`.
fn xof(parts: &[&[u8]]) -> XofReader<136> {
    let mut sh = Shake256::new();
    for p in parts {
        sh.update(p);
    }
    sh.finalize_xof()
}

/// `H(ek) = SHA3-256(ek ‖ 1)`.
fn hash_h(ek: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(ek);
    h.update(&[DOM_H]);
    h.finalize()
}

/// `G(H(ek) ‖ m ‖ salt) = SHA3-512(… ‖ 0)`: `K ‖ θ`.
fn hash_g(hek: &[u8; 32], m: &[u8], salt: &[u8]) -> Wiped<u8, 64> {
    let mut h = Sha3_512::new();
    h.update(hek);
    h.update(m);
    h.update(salt);
    h.update(&[DOM_G]);
    Wiped::new(h.finalize())
}

// ---------------------------------------------------------------------------
// HQC-PKE
// ---------------------------------------------------------------------------

/// `HQC-PKE.Encrypt(ek, m, θ)`, written as `u ‖ v` into `out`
/// (`⌈n/8⌉ + n1·n2/8` bytes).
fn pke_encrypt(ek: &HqcEncapsKey, m: &[u8], theta: &[u8], out: &mut [u8]) {
    let p = ek.params;
    let wn = p.n_words();
    let mut x = xof(&[theta]);
    let r2 = vect::support2(p, &mut x, p.omega_r());
    let e = vect::support2(p, &mut x, p.omega_r());
    let r1 = vect::support2(p, &mut x, p.omega_r());

    // u = r1 + h·r2 (public once computed).
    let mut u = SecretLimbs::zeroed(wn);
    vect::from_support(&r1, &mut u);
    vect::mul_sparse_acc(p, &ek.h, &r2, &mut u);

    // v = C.Encode(m) + Truncate(s·r2 + e).
    let mut t = SecretLimbs::zeroed(wn);
    vect::from_support(&e, &mut t);
    vect::mul_sparse_acc(p, &ek.s, &r2, &mut t);
    vect::truncate(&mut t, p.n1n2());
    let mut v = SecretLimbs::zeroed(p.n1n2() / 64);
    code::encode(p, m, &mut v);
    for (a, &b) in v.iter_mut().zip(t.iter()) {
        *a ^= b;
    }

    let (cu, cv) = out.split_at_mut_clamped(p.n_bytes());
    vect::store(&u, cu);
    vect::store(&v, cv);
}

/// `HQC-PKE.Decrypt(y, u ‖ v)`: writes `m` (`k/8` bytes).
fn pke_decrypt(p: HqcParams, y: &Support, c: &[u8], m: &mut [u8]) {
    let wn = p.n_words();
    let (cu, rest) = c.split_at_clamped(p.n_bytes());
    let cv = rest.get(..p.n1n2() / 8).unwrap_or_default();
    let mut u = SecretLimbs::zeroed(wn);
    vect::load(cu, &mut u);
    // Unused bits of a malformed u are ignored here; the re-encryption
    // comparison rejects such a ciphertext anyway.
    vect::truncate(&mut u, p.n());
    let mut t = SecretLimbs::zeroed(wn);
    vect::mul_sparse_acc(p, &u, y, &mut t);
    let mut v = SecretLimbs::zeroed(p.n1n2() / 64);
    vect::load(cv, &mut v);
    for (a, &b) in v.iter_mut().zip(t.iter()) {
        *a ^= b;
    }
    code::decode(p, &v, m);
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// HQC encapsulation key (public).
#[derive(Clone)]
pub struct HqcEncapsKey {
    /// Parameter set.
    params: HqcParams,
    /// Encoding `seed_ek ‖ s`.
    ek: Vec<u8>,
    /// `h` expanded from `seed_ek`.
    h: Vec<u64>,
    /// `s`.
    s: Vec<u64>,
    /// `H(ek)`.
    hek: [u8; 32],
}

impl PartialEq for HqcEncapsKey {
    fn eq(&self, other: &Self) -> bool {
        self.params == other.params && self.ek == other.ek
    }
}

impl Eq for HqcEncapsKey {}

impl HqcEncapsKey {
    /// Imports an encapsulation key (exact length, unused bits of `s`
    /// zero).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] for a wrong size, [`Error::InvalidInput`]
    /// if the unused high bits of `s` are not zero.
    pub fn from_bytes(params: HqcParams, ek: &[u8]) -> Result<Self, Error> {
        if ek.len() != params.ek_len() {
            return Err(Error::InvalidLength);
        }
        let (seed_ek, sb) = ek.split_at_clamped(HQC_SEED_LEN);
        // Bits n.. of the last byte (n is never a multiple of 8 here).
        if sb.last().is_some_and(|&b| b >> (params.n() % 8) != 0) {
            return Err(Error::InvalidInput);
        }
        let mut s = vec![0u64; params.n_words()];
        vect::load(sb, &mut s);
        Ok(Self::from_parts(params, seed_ek, s))
    }

    /// Key from `seed_ek` and `s` (expands `h`, hashes the encoding).
    fn from_parts(params: HqcParams, seed_ek: &[u8], s: Vec<u64>) -> Self {
        let mut ek = vec![0u8; params.ek_len()];
        let (a, b) = ek.split_at_mut_clamped(HQC_SEED_LEN);
        a.copy_clamped(seed_ek);
        vect::store(&s, b);
        let mut h = vec![0u64; params.n_words()];
        vect::sample_vect(params, &mut xof(&[seed_ek]), &mut h);
        let hek = hash_h(&ek);
        Self {
            params,
            ek,
            h,
            s,
            hek,
        }
    }

    /// Key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.ek
    }

    /// Parameter set.
    #[must_use]
    pub fn params(&self) -> HqcParams {
        self.params
    }

    /// Encapsulation with fresh `m` and salt; returns (ciphertext,
    /// 32-byte shared secret).
    ///
    /// # Errors
    ///
    /// Random generator errors; [`Error::SelfTestFailed`] (module error
    /// state).
    pub fn encapsulate(&self) -> Result<(Vec<u8>, SecretArray<32>), Error> {
        crate::selftest::gate(crate::selftest::Family::Hqc)?;
        let mut m = SecretArray::<32>::zeroed();
        let k = self.params.k();
        let mb = m.expose_secret_mut().get_mut(..k).unwrap_or_default();
        crate::rand::priv_bytes(mb)?;
        let mut salt = [0u8; HQC_SALT_LEN];
        crate::rand::bytes(&mut salt)?;
        let mb = m.expose_secret().get(..k).unwrap_or_default();
        Ok(self.encaps_internal(mb, &salt))
    }

    /// Deterministic encapsulation (`Encaps_internal` with explicit `m`,
    /// `k/8` bytes, and salt). **Not a production API**: hidden from the
    /// documentation, public only for validation tests; a reused `m`
    /// reuses the shared secret.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `m` is not `k/8` bytes;
    /// [`Error::SelfTestFailed`] (module error state).
    #[doc(hidden)]
    pub fn encapsulate_deterministic(
        &self,
        m: &[u8],
        salt: &[u8; HQC_SALT_LEN],
    ) -> Result<(Vec<u8>, SecretArray<32>), Error> {
        crate::selftest::gate(crate::selftest::Family::Hqc)?;
        if m.len() != self.params.k() {
            return Err(Error::InvalidLength);
        }
        Ok(self.encaps_internal(m, salt))
    }

    /// `Encaps_internal`, without gate (`m` has `k/8` bytes).
    pub(crate) fn encaps_internal(
        &self,
        m: &[u8],
        salt: &[u8; HQC_SALT_LEN],
    ) -> (Vec<u8>, SecretArray<32>) {
        let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_LARGE }>;
        let p = self.params;
        let g = hash_g(&self.hek, m, salt);
        let (k, theta) = g.0.split_at_clamped(32);
        let mut c = vec![0u8; p.ct_len()];
        let (body, tail) = c.split_at_mut_clamped(p.ct_len() - HQC_SALT_LEN);
        pke_encrypt(self, m, theta, body);
        tail.copy_clamped(salt);
        let mut key = SecretArray::<32>::zeroed();
        key.expose_secret_mut().copy_clamped(k);
        (c, key)
    }
}

impl core::fmt::Debug for HqcEncapsKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "HqcEncapsKey({})", self.params.name())
    }
}

/// HQC decapsulation key (secret): the seed `seed_KEM` and its cached
/// expansion.
pub struct HqcDecapsKey {
    /// Parameter set.
    params: HqcParams,
    /// `seed_KEM` (the encoded decapsulation key).
    seed: SecretArray<HQC_SEED_LEN>,
    /// `σ` (first `k/8` bytes used).
    sigma: SecretArray<32>,
    /// Support of `y`.
    y: Support,
    /// Matching encapsulation key.
    ek: HqcEncapsKey,
}

impl HqcDecapsKey {
    /// Generates a key pair (random `seed_KEM`). With full pairwise tests
    /// enabled (`selftest::set_full_pairwise_tests`), an encapsulation /
    /// decapsulation round trip is checked.
    ///
    /// # Errors
    ///
    /// Random generator errors; [`Error::SelfTestFailed`] if the PCT fails.
    pub fn generate(params: HqcParams) -> Result<Self, Error> {
        crate::selftest::gate(crate::selftest::Family::Hqc)?;
        let mut seed = SecretArray::<HQC_SEED_LEN>::zeroed();
        crate::rand::priv_bytes(seed.expose_secret_mut())?;
        let key = Self::from_seed(params, seed.expose_secret());
        if crate::selftest::full_pct() {
            let (ct, ss) = key.ek.encapsulate()?;
            let back = key.decapsulate(&ct)?;
            crate::selftest::pct(crate::ct::eq(back.expose_secret(), ss.expose_secret()))?;
        }
        Ok(key)
    }

    /// Deterministic key generation (`KeyGen_internal`) from `seed_KEM`.
    #[must_use]
    pub fn from_seed(params: HqcParams, seed: &[u8; HQC_SEED_LEN]) -> Self {
        let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_LARGE }>;
        let p = params;
        let k = p.k();
        let mut kx = xof(&[seed, &[k as u8]]);
        let mut seed_pke = Wiped::new([0u8; HQC_SEED_LEN]);
        kx.read(&mut seed_pke.0);
        let mut sigma = SecretArray::<32>::zeroed();
        kx.read(sigma.expose_secret_mut().get_mut(..k).unwrap_or_default());

        // HQC-PKE.Keygen(seed_PKE).
        let mut ih = Sha3_512::new();
        ih.update(&seed_pke.0);
        ih.update(&[DOM_I]);
        let seeds = Wiped::new(ih.finalize());
        let (seed_dk, seed_ek) = seeds.0.split_at_clamped(HQC_SEED_LEN);
        let mut dx = xof(&[seed_dk]);
        let y = vect::support1(p, &mut dx, p.omega());
        let xs = vect::support1(p, &mut dx, p.omega());
        let mut h = vec![0u64; p.n_words()];
        vect::sample_vect(p, &mut xof(&[seed_ek]), &mut h);
        let mut s = SecretLimbs::zeroed(p.n_words());
        vect::from_support(&xs, &mut s);
        vect::mul_sparse_acc(p, &h, &y, &mut s);
        let ek = HqcEncapsKey::from_parts(p, seed_ek, s.to_vec());
        Self {
            params,
            seed: SecretArray::new(*seed),
            sigma,
            y,
            ek,
        }
    }

    /// Imports a decapsulation key (`seed_KEM`, 32 bytes) and re-derives
    /// the key pair.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `dk` is not 32 bytes.
    pub fn from_bytes(params: HqcParams, dk: &[u8]) -> Result<Self, Error> {
        let seed: &[u8; HQC_SEED_LEN] = dk.try_into().map_err(|_| Error::InvalidLength)?;
        Ok(Self::from_seed(params, seed))
    }

    /// Parameter set.
    #[must_use]
    pub fn params(&self) -> HqcParams {
        self.params
    }

    /// Associated encapsulation key.
    #[must_use]
    pub fn encaps_key(&self) -> HqcEncapsKey {
        self.ek.clone()
    }

    /// Encoded decapsulation key `seed_KEM` (secret).
    #[must_use]
    pub fn to_bytes(&self) -> SecretBytes {
        SecretBytes::from_slice(self.seed.expose_secret())
    }

    /// Decapsulation with implicit rejection: an invalid ciphertext of the
    /// right length yields the pseudo-random `J(H(ek) ‖ σ ‖ c)`, without
    /// error.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if the ciphertext does not have the right
    /// size; [`Error::SelfTestFailed`] (module error state).
    pub fn decapsulate(&self, c: &[u8]) -> Result<SecretArray<32>, Error> {
        crate::selftest::gate(crate::selftest::Family::Hqc)?;
        self.decaps_internal(c)
    }

    /// `Decaps_internal`, without gate.
    fn decaps_internal(&self, c: &[u8]) -> Result<SecretArray<32>, Error> {
        let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_LARGE }>;
        let p = self.params;
        if c.len() != p.ct_len() {
            return Err(Error::InvalidLength);
        }
        let k = p.k();
        let (body, salt) = c.split_at_clamped(p.ct_len() - HQC_SALT_LEN);
        let mut m = Wiped::new([0u8; 32]);
        let mb = m.0.get_mut(..k).unwrap_or_default();
        pke_decrypt(p, &self.y, body, mb);
        let g = hash_g(&self.ek.hek, m.0.get(..k).unwrap_or_default(), salt);
        let (kp, theta) = g.0.split_at_clamped(32);
        let mut c2 = vec![0u8; p.ct_len() - HQC_SALT_LEN];
        pke_encrypt(&self.ek, m.0.get(..k).unwrap_or_default(), theta, &mut c2);
        // K̄ = J(H(ek) ‖ σ ‖ c).
        let mut j = Sha3_256::new();
        j.update(&self.ek.hek);
        j.update(self.sigma.expose_secret().get(..k).unwrap_or_default());
        j.update(c);
        j.update(&[DOM_J]);
        let kbar = Wiped::new(j.finalize());
        // The salt of c' is the salt of c: comparing the bodies suffices.
        let same = crate::ct::eq(&c2, body);
        let mask = 0u8.wrapping_sub(u8::from(same));
        let mut key = SecretArray::<32>::zeroed();
        for ((o, &a), &b) in key.expose_secret_mut().iter_mut().zip(kp).zip(&kbar.0) {
            *o = (a & mask) | (b & !mask);
        }
        Ok(key)
    }
}

impl core::fmt::Debug for HqcDecapsKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "HqcDecapsKey({}, ..)", self.params.name())
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod ct_probes;
