//! Cryptographic random generation (`docs/specs/crypto-core.md` §1.7).
//!
//! # Two levels
//!
//! - **Deterministic mechanisms** SP 800-90A ([`HmacDrbg`], [`HashDrbg`],
//!   [`CtrDrbg`], or the [`Drbg`] enum): the caller supplies entropy, nonce
//!   and personalization; useful for KAT tests and specialized
//!   constructions.
//! - **Process generator** ([`bytes`], [`priv_bytes`]): equivalents of
//!   `RAND_bytes` / `RAND_priv_bytes`. Like OpenSSL 3+, one public and one
//!   private instance **per thread** (no global lock), AES-256 CTR_DRBG
//!   with derivation, seeded by the kernel (`getrandom`), reseeded every
//!   2¹⁶ requests or 7 minutes, and immediately after a `fork()`
//!   (`pthread_atfork` handler).
//!
//! A self-test (CAVP KAT) runs once before the first byte is served; on
//! failure, all requests fail.
//!
//! Implementation choice (§1.7): SP 800-90A Rev. 1; OpenSSL 3 architecture
//! (public/private instances per thread) without a shared parent seed (each
//! thread seeds from the kernel: no global lock); `fork()` detection via
//! `pthread_atfork` like BoringSSL/OpenSSL.
//!
//! Tests: `tests/drbg.rs` (`process_rng_basics`,
//! `threads_have_independent_streams`, `output_looks_uniform`);
//! `tests/rand_fork.rs` (`child_stream_differs_from_parent`).

mod ctr_drbg;
mod hash_drbg;
mod hmac_drbg;

use crate::util::SliceExt;
use core::cell::RefCell;
use std::sync::OnceLock;
use std::thread::LocalKey;
use std::time::{Duration, Instant};

pub use ctr_drbg::CtrDrbg;
pub use hash_drbg::HashDrbg;
pub use hmac_drbg::HmacDrbg;

use crate::Error;
use crate::digest::DigestAlgorithm;
use crate::secret::Wiped;
use crate::sys::{entropy, zeroize};

/// Maximum `generate` request size, in bytes (2¹⁹ bits, the SP 800-90A
/// limit for all three mechanisms, same as OpenSSL).
pub const MAX_REQUEST_LEN: usize = 1 << 16;

/// Request count beyond which a reseed is required (SP 800-90A: 2⁴⁸).
pub const RESEED_INTERVAL: u64 = 1 << 48;

/// Per-request limits (SP 800-90A table 3) and forced reseed.
fn check_request(len: usize, reseed_counter: u64) -> Result<(), Error> {
    if len > MAX_REQUEST_LEN {
        return Err(Error::InvalidLength);
    }
    if reseed_counter > RESEED_INTERVAL {
        return Err(Error::ReseedRequired);
    }
    Ok(())
}

/// Security strength of a hash-based DRBG, in bits (OpenSSL rule: 64 bits
/// per 8 bytes of digest, capped at 256).
fn digest_strength(alg: DigestAlgorithm) -> Result<usize, Error> {
    if alg.is_xof() {
        return Err(Error::Unsupported);
    }
    Ok((64 * (alg.output_len() / 8)).min(256))
}

/// Choice of an SP 800-90A mechanism (algorithm as data).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrbgKind {
    /// CTR_DRBG-AES with a `key_len`-byte key.
    Ctr {
        /// 16, 24 or 32.
        key_len: usize,
        /// Block_Cipher_df derivation function.
        use_df: bool,
    },
    /// Hash_DRBG.
    Hash(DigestAlgorithm),
    /// HMAC_DRBG.
    Hmac(DigestAlgorithm),
}

impl DrbgKind {
    /// OpenSSL's default mechanism: AES-256 CTR_DRBG with derivation.
    pub const DEFAULT: Self = Self::Ctr {
        key_len: 32,
        use_df: true,
    };
}

/// DRBG whose mechanism is chosen at run time.
///
/// Variants are stored without `Box` (zero allocation, decisions.md §1.5),
/// hence the accepted size gap between CTR_DRBG and the others.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Drbg {
    /// CTR_DRBG.
    Ctr(CtrDrbg),
    /// Hash_DRBG.
    Hash(HashDrbg),
    /// HMAC_DRBG.
    Hmac(HmacDrbg),
}

impl Drbg {
    /// Instantiates mechanism `kind`.
    ///
    /// # Errors
    ///
    /// See each mechanism's constructors.
    pub fn new(kind: DrbgKind, entropy: &[u8], nonce: &[u8], pers: &[u8]) -> Result<Self, Error> {
        Ok(match kind {
            DrbgKind::Ctr { key_len, use_df } => {
                Self::Ctr(CtrDrbg::new(key_len, use_df, entropy, nonce, pers)?)
            }
            DrbgKind::Hash(alg) => Self::Hash(HashDrbg::new(alg, entropy, nonce, pers)?),
            DrbgKind::Hmac(alg) => Self::Hmac(HmacDrbg::new(alg, entropy, nonce, pers)?),
        })
    }

    /// Reseeds.
    ///
    /// # Errors
    ///
    /// See each mechanism's `reseed` method.
    pub fn reseed(&mut self, entropy: &[u8], addin: &[u8]) -> Result<(), Error> {
        match self {
            Self::Ctr(d) => d.reseed(entropy, addin),
            Self::Hash(d) => d.reseed(entropy, addin),
            Self::Hmac(d) => d.reseed(entropy, addin),
        }
    }

    /// Produces `out.len()` bytes (at most [`MAX_REQUEST_LEN`]).
    ///
    /// # Errors
    ///
    /// See each mechanism's `generate` method.
    pub fn generate(&mut self, out: &mut [u8], addin: &[u8]) -> Result<(), Error> {
        match self {
            Self::Ctr(d) => d.generate(out, addin),
            Self::Hash(d) => d.generate(out, addin),
            Self::Hmac(d) => d.generate(out, addin),
        }
    }

    /// Security strength, in bits.
    #[must_use]
    pub fn security_strength(&self) -> usize {
        match self {
            Self::Ctr(d) => d.security_strength(),
            Self::Hash(d) => d.security_strength(),
            Self::Hmac(d) => d.security_strength(),
        }
    }
}

// ---------------------------------------------------------------------------
// Process generator
// ---------------------------------------------------------------------------

/// Requests served before reseeding (OpenSSL, secondary DRBGs).
const RESEED_REQUESTS: u32 = 1 << 16;
/// Maximum seed age (OpenSSL, secondary DRBGs: 7 minutes).
const RESEED_TIME: Duration = Duration::from_secs(7 * 60);
/// Entropy requested from the kernel: 256 bits + 128-bit nonce.
const ENTROPY_LEN: usize = 32;
/// Nonce requested from the kernel at instantiation (128 bits).
const NONCE_LEN: usize = 16;

/// Per-thread generator: no global lock (§8); reseeded after `fork()`,
/// every N calls and past a time limit.
struct ThreadRng {
    /// Thread generator.
    drbg: CtrDrbg,
    /// `fork()` counter at seeding time (detection in the child).
    fork_token: u64,
    /// Requests since seeding.
    requests: u32,
    /// Seeding instant (periodic reseed).
    seeded_at: Instant,
}

thread_local! {
    static PUBLIC: RefCell<Option<ThreadRng>> = const { RefCell::new(None) };
    static PRIVATE: RefCell<Option<ThreadRng>> = const { RefCell::new(None) };
}

/// Personalization of the public generator (non-secret randomness: IVs,
/// salts).
const PERS_PUBLIC: &[u8] = b"OpenTLS SP 800-90A CTR_DRBG public";
/// Personalization of the private generator (keys, nonces): stream
/// separate from the public one, so published randomness reveals nothing
/// about the private state.
const PERS_PRIVATE: &[u8] = b"OpenTLS SP 800-90A CTR_DRBG private";

/// Fills `buf` directly from the kernel entropy source, without a DRBG
/// (equivalent of OpenSSL's "seed source").
///
/// # Errors
///
/// [`Error::EntropySource`] if the kernel provides no entropy.
pub fn os_entropy(buf: &mut [u8]) -> Result<(), Error> {
    seed_source(buf)
}

/// Seed source of the process generators: the kernel, or the thread's
/// deterministic stream once [`fuzzing_reset`] has been called (feature
/// `fuzzing-rng` only).
fn seed_source(buf: &mut [u8]) -> Result<(), Error> {
    #[cfg(feature = "fuzzing-rng")]
    {
        let done = FUZZ_SEED
            .try_with(|c| match c.try_borrow_mut() {
                Ok(mut g) => g.as_mut().map(|d| d.generate(buf, &[])),
                Err(_) => Some(Err(Error::EntropySource)),
            })
            .ok()
            .flatten();
        if let Some(r) = done {
            return r;
        }
    }
    entropy::fill(buf)
}

#[cfg(feature = "fuzzing-rng")]
thread_local! {
    /// Deterministic seed stream of the thread ([`fuzzing_reset`]).
    static FUZZ_SEED: RefCell<Option<HmacDrbg>> = const { RefCell::new(None) };
}

/// **Fuzzing only** (feature `fuzzing-rng`, never enabled in a shipped
/// build): from now on, the calling thread's generators ([`bytes`],
/// [`priv_bytes`], [`os_entropy`]) are seeded from a deterministic stream
/// derived from `seed`; their current state is discarded. Calling it at the
/// start of each fuzz input makes the run reproducible (same key shares,
/// same handshake keys).
///
/// # Errors
///
/// [`Error::EntropySource`] if the thread storage is unavailable.
#[cfg(feature = "fuzzing-rng")]
pub fn fuzzing_reset(seed: &[u8]) -> Result<(), Error> {
    let d = HmacDrbg::new_unchecked(
        crate::digest::DigestAlgorithm::Sha256,
        seed,
        b"",
        b"OpenTLS fuzzing seed stream",
    )?;
    let set = |slot: &'static LocalKey<RefCell<Option<ThreadRng>>>| {
        slot.try_with(|c| c.try_borrow_mut().map(|mut s| *s = None).is_ok())
            .unwrap_or(false)
    };
    let ok = FUZZ_SEED
        .try_with(|c| c.try_borrow_mut().map(|mut g| *g = Some(d)).is_ok())
        .unwrap_or(false);
    if ok && set(&PUBLIC) && set(&PRIVATE) {
        Ok(())
    } else {
        Err(Error::EntropySource)
    }
}

/// Random bytes for public use (nonces, IVs, salts) — `RAND_bytes`.
///
/// # Errors
///
/// [`Error::EntropySource`] or [`Error::SelfTestFailed`]; `buf` is then
/// zeroed.
pub fn bytes(buf: &mut [u8]) -> Result<(), Error> {
    fill_from(&PUBLIC, PERS_PUBLIC, buf)
}

/// Random bytes for secrets (private keys) — `RAND_priv_bytes`. Instance
/// separate from [`bytes`], so public outputs never reveal anything about
/// the state producing keys.
///
/// # Errors
///
/// Same as [`bytes`].
pub fn priv_bytes(buf: &mut [u8]) -> Result<(), Error> {
    fill_from(&PRIVATE, PERS_PRIVATE, buf)
}

/// Fills `buf` from thread generator `slot` (public or private, separated
/// by personalization `pers`).
fn fill_from(
    slot: &'static LocalKey<RefCell<Option<ThreadRng>>>,
    pers: &[u8],
    buf: &mut [u8],
) -> Result<(), Error> {
    let r = crate::selftest::gate(crate::selftest::Family::Drbg).and_then(|()| {
        slot.try_with(|cell| match cell.try_borrow_mut() {
            Ok(mut state) => fill_state(&mut state, pers, buf),
            Err(_) => Err(Error::EntropySource),
        })
        // Thread storage already destroyed (call from a destructor): ephemeral
        // instance.
        .unwrap_or_else(|_| fill_state(&mut None, pers, buf))
    });
    if r.is_err() {
        zeroize(buf);
    }
    r
}

/// Fresh entropy + nonce from the kernel.
fn fresh_seed(seed: &mut [u8; ENTROPY_LEN + NONCE_LEN]) -> Result<(), Error> {
    seed_source(seed)
}

/// Creates or reseeds the state if needed (fork, counter, age), then
/// generates.
fn fill_state(state: &mut Option<ThreadRng>, pers: &[u8], buf: &mut [u8]) -> Result<(), Error> {
    let token = entropy::fork_token();
    let mut seed = Wiped::new([0u8; ENTROPY_LEN + NONCE_LEN]);
    let r = (|| {
        match state {
            Some(rng)
                if rng.fork_token == token
                    && rng.requests < RESEED_REQUESTS
                    && rng.seeded_at.elapsed() < RESEED_TIME => {}
            Some(rng) => {
                fresh_seed(&mut seed.0)?;
                let (e, _) = seed.split_at_clamped(ENTROPY_LEN);
                rng.drbg.reseed(e, b"reseed")?;
                rng.fork_token = token;
                rng.requests = 0;
                rng.seeded_at = Instant::now();
            }
            None => {
                fresh_seed(&mut seed.0)?;
                let (e, n) = seed.split_at_clamped(ENTROPY_LEN);
                *state = Some(ThreadRng {
                    drbg: CtrDrbg::new(32, true, e, n, pers)?,
                    fork_token: token,
                    requests: 0,
                    seeded_at: Instant::now(),
                });
            }
        }
        let rng = state.as_mut().ok_or(Error::EntropySource)?;
        for chunk in buf.chunks_mut(MAX_REQUEST_LEN) {
            rng.drbg.generate(chunk, &[])?;
            rng.requests = rng.requests.saturating_add(1);
        }
        Ok(())
    })();
    if r.is_err() {
        // Dubious state: restart from a full instantiation.
        *state = None;
    }
    r
}

// ---------------------------------------------------------------------------
// Self-test (FIPS 140-3: KAT before use)
// ---------------------------------------------------------------------------

/// CAVP 14.3, `drbgvectors_no_reseed/CTR_DRBG.rsp`, [AES-256 use df],
/// COUNT = 0 (empty personalization and additional inputs).
const KAT_E: [u8; 32] = [
    0x36, 0x40, 0x19, 0x40, 0xfa, 0x8b, 0x1f, 0xba, 0x91, 0xa1, 0x66, 0x1f, 0x21, 0x1d, 0x78, 0xa0,
    0xb9, 0x38, 0x9a, 0x74, 0xe5, 0xbc, 0xcf, 0xec, 0xe8, 0xd7, 0x66, 0xaf, 0x1a, 0x6d, 0x3b, 0x14,
];
/// Nonce of the same test vector.
const KAT_N: [u8; 16] = [
    0x49, 0x6f, 0x25, 0xb0, 0xf1, 0x30, 0x1b, 0x4f, 0x50, 0x1b, 0xe3, 0x03, 0x80, 0xa1, 0x37, 0xeb,
];
/// Expected output after two `generate` calls (CAVP protocol).
const KAT_OUT: [u8; 64] = [
    0x58, 0x62, 0xeb, 0x38, 0xbd, 0x55, 0x8d, 0xd9, 0x78, 0xa6, 0x96, 0xe6, 0xdf, 0x16, 0x47, 0x82,
    0xdd, 0xd8, 0x87, 0xe7, 0xe9, 0xa6, 0xc9, 0xf3, 0xf1, 0xfb, 0xaf, 0xb7, 0x89, 0x41, 0xb5, 0x35,
    0xa6, 0x49, 0x12, 0xdf, 0xd2, 0x24, 0xc6, 0xdc, 0x74, 0x54, 0xe5, 0x25, 0x0b, 0x3d, 0x97, 0x16,
    0x5e, 0x16, 0x26, 0x0c, 0x2f, 0xaf, 0x1c, 0xc7, 0x73, 0x5c, 0xb7, 0x5f, 0xb4, 0xf0, 0x7e, 0x1d,
];

/// CTR_DRBG known-answer test (NIST CAVP vector).
fn run_kat() -> bool {
    let Ok(mut d) = CtrDrbg::new(32, true, &KAT_E, &KAT_N, &[]) else {
        return false;
    };
    let mut out = [0u8; 64];
    d.generate(&mut out, &[]).is_ok()
        && d.generate(&mut out, &[]).is_ok()
        && crate::ct::eq(&out, &KAT_OUT)
}

/// Runs (once per process) the KAT of the default mechanism.
///
/// # Errors
///
/// [`Error::SelfTestFailed`] if the result differs from the expected vector.
pub fn self_test() -> Result<(), Error> {
    static RESULT: OnceLock<bool> = OnceLock::new();
    if *RESULT.get_or_init(run_kat) {
        Ok(())
    } else {
        Err(Error::SelfTestFailed)
    }
}
