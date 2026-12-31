//! SLH-DSA (FIPS 205): the 12 parameter sets (SHA2 / SHAKE,
//! 128 / 192 / 256, `s` / `f`), "pure" signature with context,
//! randomised or deterministic.
//!
//! Implementation choices (§1.7): transcription of FIPS 205
//! (algorithms 1–24); 32-byte addresses (and the 22-byte compressed form
//! for the SHA2 instances); WOTS+ (w = 16), XMSS, hypertree,
//! FORS. Hash-based signature: constant-time by
//! construction (no secret-dependent arithmetic other than
//! fixed-length hash calls). References: FIPS 205, SPHINCS+
//! (PQClean), slhdsa-c.
//!
//! Performance:
//! - SHA-256/512 state precomputed after the `PK.seed ‖ 0…` block;
//! - **direct path** for F, H and PRF: the final block (compressed address,
//!   inputs, padding, length) is built on the stack and compressed
//!   only once from that state, without the generic hash engine;
//!   with SHAKE, `PK.seed ‖ ADRS ‖ inputs` fits in one block (one
//!   permutation). Buffers wiped when the inputs are secret;
//! - **multi-buffer** (`Mb`, `Lanes`): these one-block hashes are
//!   independent across WOTS+ chains, FORS leaves and Merkle nodes, so they
//!   are computed 16 at a time (SHA-256, AVX-512F/BW; AVX2 without SHA-NI)
//!   or 8 at a time (SHA-512 for the H of the `n > 16` sets, AVX-512F/BW;
//!   Keccak, AVX-512F or AVX2). WOTS+ chains are scheduled over the lanes
//!   (longest first, several key pairs together); FORS trees are computed
//!   whole and their levels batched; FORS verification advances the `k`
//!   paths together. Below the break-even number of useful lanes, one call
//!   per hash. Same bytes as the scalar path (test
//!   `multibuffer_matches_scalar`).
//!
//! Rejected (measured): two-way interleaved SHA-NI compression to
//! pair the independent WOTS+ chains (only +5 % for
//! verification: on this processor, the SHA unit is
//! throughput-bound, two interleaved blocks cost two blocks); the 16-lane
//! AVX-512 kernel is about 2.7 times faster per block than SHA-NI.
//!
//! Validation: test `signature_sizes_match_fips205`; `tests/pqc_slhdsa.rs`
//! (`slhdsa_fast_variants_match_openssl`,
//! `slhdsa_small_variants_match_openssl`).
//! OpenSSL options: internal interface (`message-encoding:0`) (tests `slhdsa_raw_encoding_matches_openssl`).

use crate::Error;
use crate::arch;
use crate::digest::sha2::{IV_256, IV_512};
use crate::digest::sha3::keccak::f1600;
use crate::digest::{Digest, Sha256, Sha512, Shake256};
use crate::mac::Hmac;
use crate::secret::SecretBytes;
use crate::util::SliceExt;

/// Parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub enum SlhDsaParams {
    Sha2_128s,
    Sha2_128f,
    Sha2_192s,
    Sha2_192f,
    Sha2_256s,
    Sha2_256f,
    Shake128s,
    Shake128f,
    Shake192s,
    Shake192f,
    Shake256s,
    Shake256f,
}

/// Numeric parameters of an SLH-DSA set (FIPS 205 table 2).
#[derive(Clone, Copy)]
struct P {
    /// Hash size `n`.
    n: usize,
    /// Total height `h`.
    h: usize,
    /// Number of layers `d`.
    d: usize,
    /// Height of an XMSS tree `h′`.
    hp: usize,
    /// Height of a FORS tree `a`.
    a: usize,
    /// Number of FORS trees `k`.
    k: usize,
    /// Digest size `m`.
    m: usize,
    /// SHA-2 family (otherwise SHAKE).
    sha2: bool,
}

/// `lg w` (FIPS 205 table 2).
const LG_W: usize = 4;
/// Winternitz parameter `w = 16`.
const W: u32 = 16;

impl SlhDsaParams {
    /// All parameter sets.
    pub const ALL: [Self; 12] = [
        Self::Sha2_128s,
        Self::Sha2_128f,
        Self::Sha2_192s,
        Self::Sha2_192f,
        Self::Sha2_256s,
        Self::Sha2_256f,
        Self::Shake128s,
        Self::Shake128f,
        Self::Shake192s,
        Self::Shake192f,
        Self::Shake256s,
        Self::Shake256f,
    ];

    /// Parameters of the set.
    const fn p(self) -> P {
        let (n, h, d, hp, a, k, m) = match self {
            Self::Sha2_128s | Self::Shake128s => (16, 63, 7, 9, 12, 14, 30),
            Self::Sha2_128f | Self::Shake128f => (16, 66, 22, 3, 6, 33, 34),
            Self::Sha2_192s | Self::Shake192s => (24, 63, 7, 9, 14, 17, 39),
            Self::Sha2_192f | Self::Shake192f => (24, 66, 22, 3, 8, 33, 42),
            Self::Sha2_256s | Self::Shake256s => (32, 64, 8, 8, 14, 22, 47),
            Self::Sha2_256f | Self::Shake256f => (32, 68, 17, 4, 9, 35, 49),
        };
        let sha2 = matches!(
            self,
            Self::Sha2_128s
                | Self::Sha2_128f
                | Self::Sha2_192s
                | Self::Sha2_192f
                | Self::Sha2_256s
                | Self::Sha2_256f
        );
        P {
            n,
            h,
            d,
            hp,
            a,
            k,
            m,
            sha2,
        }
    }

    /// OpenSSL name (`SLH-DSA-SHA2-128s`…).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha2_128s => "SLH-DSA-SHA2-128s",
            Self::Sha2_128f => "SLH-DSA-SHA2-128f",
            Self::Sha2_192s => "SLH-DSA-SHA2-192s",
            Self::Sha2_192f => "SLH-DSA-SHA2-192f",
            Self::Sha2_256s => "SLH-DSA-SHA2-256s",
            Self::Sha2_256f => "SLH-DSA-SHA2-256f",
            Self::Shake128s => "SLH-DSA-SHAKE-128s",
            Self::Shake128f => "SLH-DSA-SHAKE-128f",
            Self::Shake192s => "SLH-DSA-SHAKE-192s",
            Self::Shake192f => "SLH-DSA-SHAKE-192f",
            Self::Shake256s => "SLH-DSA-SHAKE-256s",
            Self::Shake256f => "SLH-DSA-SHAKE-256f",
        }
    }

    /// Size of the seed / half key (`n`).
    #[must_use]
    pub const fn n(self) -> usize {
        self.p().n
    }

    /// Number of WOTS+ chains `len` (FIPS 205 §5).
    const fn len(self) -> usize {
        2 * self.p().n + 3
    }

    /// Size of a signature.
    #[must_use]
    pub const fn sig_len(self) -> usize {
        let p = self.p();
        p.n * (1 + p.k * (1 + p.a) + p.h + p.d * self.len())
    }
}

// ---------------------------------------------------------------------------
// Addresses
// ---------------------------------------------------------------------------

/// WOTS_HASH address type (FIPS 205 §4.2).
const WOTS_HASH: u32 = 0;
/// WOTS_PK address type.
const WOTS_PK: u32 = 1;
/// TREE address type.
const TREE: u32 = 2;
/// FORS_TREE address type.
const FORS_TREE: u32 = 3;
/// FORS_ROOTS address type.
const FORS_ROOTS: u32 = 4;
/// WOTS_PRF address type.
const WOTS_PRF: u32 = 5;
/// FORS_PRF address type.
const FORS_PRF: u32 = 6;

/// 32-byte ADRS address (FIPS 205 §4.2), uncompressed form; the
/// SHA-2 compressed form is derived on use.
#[derive(Clone, Copy, Default)]
struct Adrs([u8; 32]);

impl Adrs {
    /// Writes the big-endian word at byte `at`.
    fn set_u32(&mut self, at: usize, v: u32) {
        if let Some(s) = self.0.get_mut(at..at + 4) {
            s.copy_clamped(&v.to_be_bytes());
        }
    }
    /// Reads the big-endian word at byte `at`.
    fn get_u32(&self, at: usize) -> u32 {
        let mut b = [0u8; 4];
        b.copy_clamped(self.0.get(at..at + 4).unwrap_or(&[0; 4]));
        u32::from_be_bytes(b)
    }
    /// Hypertree layer.
    fn set_layer(&mut self, l: u32) {
        self.set_u32(0, l);
    }
    /// Tree address (96 bits, 64 used here).
    fn set_tree(&mut self, t: u64) {
        self.set_u32(4, 0);
        if let Some(s) = self.0.get_mut(8..16) {
            s.copy_clamped(&t.to_be_bytes());
        }
    }
    /// Address type; resets the following words to zero (FIPS 205 §4.2).
    fn set_type_and_clear(&mut self, t: u32) {
        self.set_u32(16, t);
        if let Some(s) = self.0.get_mut(20..32) {
            s.fill(0);
        }
    }
    /// Key pair index.
    fn set_keypair(&mut self, i: u32) {
        self.set_u32(20, i);
    }
    /// Key pair index.
    fn keypair(&self) -> u32 {
        self.get_u32(20)
    }
    /// Chain index.
    fn set_chain(&mut self, i: u32) {
        self.set_u32(24, i);
    }
    /// Height in the tree.
    fn set_tree_height(&mut self, i: u32) {
        self.set_u32(24, i);
    }
    /// Hash index in the chain.
    fn set_hash(&mut self, i: u32) {
        self.set_u32(28, i);
    }
    /// Index in the tree.
    fn set_tree_index(&mut self, i: u32) {
        self.set_u32(28, i);
    }
    /// Index in the tree.
    fn tree_index(&self) -> u32 {
        self.get_u32(28)
    }
    /// Compressed form (22 bytes) of the SHA2 instances.
    fn compressed(&self) -> [u8; 22] {
        let a = &self.0;
        let mut c = [0u8; 22];
        c[0] = a[3];
        c[1..9].copy_clamped(&a[8..16]);
        c[9] = a[19];
        c[10..22].copy_clamped(&a[20..32]);
        c
    }
}

// ---------------------------------------------------------------------------
// Hash functions (FIPS 205 §11)
// ---------------------------------------------------------------------------

/// Public context: parameter set and `PK.seed`.
struct Ctx<'a> {
    /// Parameter set.
    ps: SlhDsaParams,
    /// Numeric parameters.
    p: P,
    /// `PK.seed`.
    pk_seed: &'a [u8],
    /// Hash inputs may be secret (signing,
    /// generation): the direct-path buffers are then wiped.
    secret: bool,
    /// SHA-256 having absorbed the constant block `PK.seed ‖ 0^(64−n)` (intermediate
    /// state, standard technique of SPHINCS+ implementations):
    /// each call only compresses the address and the inputs.
    s256: Sha256,
    /// Same for SHA-512 and the block `PK.seed ‖ 0^(128−n)` (`n > 16`).
    s512: Sha512,
    /// State words of `s256` (one-block direct path).
    st256: [u32; 8],
    /// State words of `s512` (one-block direct path).
    st512: [u64; 8],
    /// SHA-256 compression selected for this process.
    c256: arch::Sha256Compress,
    /// SHA-512 compression selected for this process.
    c512: arch::Sha512Compress,
    /// Multi-buffer backend of the one-block hashes ([`Ctx::run`]).
    mb: Mb,
}

/// Multi-buffer backend of the one-block tweakable hashes (F, PRF, and H when
/// it uses SHA-256 or SHAKE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mb {
    /// One [`Ctx::thash`] per lane (reference path).
    Scalar,
    /// Sixteen SHA-256 blocks per call ([`arch::sha256_x16`]).
    Sha256(arch::Sha256Mb),
    /// Eight Keccak-f\[1600\] permutations per call
    /// ([`arch::keccak_f1600_x8`]).
    Keccak,
}

impl Mb {
    /// Backend chosen for this CPU: SHA-256 multi-buffer when it beats one
    /// compression per block ([`arch::sha256_mb_preferred`]), Keccak ×8 with
    /// AVX2 or AVX-512F, otherwise scalar.
    fn detect(sha2: bool) -> Self {
        #[cfg(test)]
        if let Some(m) = FORCE_MB.with(core::cell::Cell::get) {
            return m;
        }
        if sha2 {
            if arch::sha256_mb_preferred() {
                return Self::Sha256(arch::sha256_mb());
            }
        } else if arch::avx2_available() {
            return Self::Keccak;
        }
        Self::Scalar
    }

    /// Number of lanes processed together.
    const fn lanes(self) -> usize {
        match self {
            Self::Keccak => 8,
            Self::Scalar | Self::Sha256(_) => MAXL,
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Backend imposed by the tests (multi-buffer ≡ scalar comparison).
    static FORCE_MB: core::cell::Cell<Option<Mb>> = const { core::cell::Cell::new(None) };
}

/// Maximum number of lanes.
const MAXL: usize = 16;

/// Work area of the multi-buffer hashes: per-lane address, input and output,
/// and the word-interleaved SIMD buffers. Holds secrets when signing: wiped on
/// `Drop` if `secret`.
struct Lanes {
    /// Wipe on `Drop`.
    secret: bool,
    /// Address of each lane.
    adrs: [Adrs; MAXL],
    /// Input of each lane (`n` or `2n` bytes used).
    inp: [[u8; 64]; MAXL],
    /// Output of each lane (`n` bytes used).
    out: [[u8; 32]; MAXL],
    /// SHA-256 block of each lane.
    blocks: [[u8; 64]; MAXL],
    /// SHA-256 state of each lane after its block.
    res: [[u32; 8]; MAXL],
    /// SHA-512 blocks of eight lanes.
    blocks512: [[u8; 128]; 8],
    /// SHA-512 states of eight lanes after their block.
    res512: [[u64; 8]; 8],
    /// Keccak states (`ks[j][l]`).
    ks: [[u64; 8]; 25],
}

impl Lanes {
    /// Zeroed work area.
    fn new(secret: bool) -> Self {
        Self {
            secret,
            adrs: [Adrs::default(); MAXL],
            inp: [[0; 64]; MAXL],
            out: [[0; 32]; MAXL],
            blocks: [[0; 64]; MAXL],
            res: [[0; 8]; MAXL],
            blocks512: [[0; 128]; 8],
            res512: [[0; 8]; 8],
            ks: [[0; 8]; 25],
        }
    }
}

impl Drop for Lanes {
    fn drop(&mut self) {
        if self.secret {
            crate::sys::zeroize(self.inp.as_flattened_mut());
            crate::sys::zeroize(self.out.as_flattened_mut());
            crate::sys::zeroize(self.blocks.as_flattened_mut());
            crate::sys::zeroize(self.res.as_flattened_mut());
            crate::sys::zeroize(self.blocks512.as_flattened_mut());
            crate::sys::zeroize(self.res512.as_flattened_mut());
            crate::sys::zeroize(self.ks.as_flattened_mut());
        }
    }
}

impl<'a> Ctx<'a> {
    /// Context and precomputed intermediate states.
    fn new(ps: SlhDsaParams, p: P, pk_seed: &'a [u8], secret: bool) -> Self {
        let zeros = [0u8; 128];
        let mut s256 = Sha256::new();
        let mut s512 = Sha512::new();
        let c256 = arch::sha256_compress();
        let c512 = arch::sha512_compress();
        let mut st256 = IV_256;
        let mut st512 = IV_512;
        if p.sha2 {
            s256.update(pk_seed);
            s256.update(zeros.get(..64usize.saturating_sub(p.n)).unwrap_or(&[]));
            let mut b = [0u8; 64];
            crate::util::copy_at(&mut b, 0, pk_seed);
            c256(&mut st256, &[b]);
            if p.n > 16 {
                s512.update(pk_seed);
                s512.update(zeros.get(..128usize.saturating_sub(p.n)).unwrap_or(&[]));
                let mut b = [0u8; 128];
                crate::util::copy_at(&mut b, 0, pk_seed);
                c512(&mut st512, &[b]);
            }
        }
        Self {
            ps,
            p,
            pk_seed,
            secret,
            s256,
            s512,
            st256,
            st512,
            c256,
            c512,
            mb: Mb::detect(p.sha2),
        }
    }
}

/// Copies `parts` end to end into `blk` starting at `at`; returns the
/// end position.
fn fill(blk: &mut [u8], mut at: usize, parts: &[&[u8]]) -> usize {
    for x in parts {
        at += crate::util::copy_at(blk, at, x);
    }
    at
}

/// Final SHA-256 block of a message of `64 + total` bytes whose last `total`
/// bytes are already in `blk` (`total ≤ 55`): FIPS 180-4 §5.1.1 padding.
fn pad256(blk: &mut [u8; 64], total: usize) {
    if let Some(b) = blk.get_mut(total) {
        *b = 0x80;
    }
    blk[56..].copy_clamped(&(((64 + total) as u64) * 8).to_be_bytes());
}

/// First `n` big-endian bytes of a SHA-256 state.
fn out256(st: &[u32; 8], out: &mut [u8]) {
    for (o, w) in out.chunks_mut(4).zip(st) {
        o.copy_clamped(w.to_be_bytes().get(..o.len()).unwrap_or(&[]));
    }
}

impl Ctx<'_> {
    /// `F`, `H`, `T_l` (and `PRF` with `big = false`).
    ///
    /// Direct path (SHA2): when the compressed address and the inputs
    /// fit in a single block (always the case for F, PRF and H), the final
    /// block (address, inputs, padding, length) is built on the
    /// stack and compressed **once** from the precomputed state, without
    /// going through the generic engine (cloning, buffer, finalisation).
    /// Direct path (SHAKE): `PK.seed ‖ ADRS ‖ inputs` fits in one block
    /// of 136 bytes, a single permutation. Results identical to the generic
    /// path (vectors and oracles of `tests/pqc_slhdsa.rs`).
    fn thash(&self, adrs: &Adrs, inputs: &[&[u8]], big: bool, out: &mut [u8]) {
        let n = self.p.n;
        let ilen: usize = inputs.iter().map(|i| i.len()).sum();
        if self.p.sha2 {
            let ac = adrs.compressed();
            let total = 22 + ilen;
            if big && n > 16 {
                if total <= 111 {
                    let mut blk = [0u8; 128];
                    let end = fill(&mut blk, 0, &[&ac]);
                    fill(&mut blk, end, inputs);
                    if let Some(b) = blk.get_mut(total) {
                        *b = 0x80;
                    }
                    blk[112..].copy_clamped(&(((128 + total) as u128) * 8).to_be_bytes());
                    let mut st = self.st512;
                    (self.c512)(&mut st, &[blk]);
                    for (o, w) in out.chunks_mut(8).zip(&st) {
                        o.copy_clamped(w.to_be_bytes().get(..o.len()).unwrap_or(&[]));
                    }
                    if self.secret {
                        crate::sys::zeroize(&mut blk);
                        crate::sys::zeroize(&mut st);
                    }
                    return;
                }
            } else if total <= 55 {
                let mut blk = [0u8; 64];
                let end = fill(&mut blk, 0, &[&ac]);
                fill(&mut blk, end, inputs);
                pad256(&mut blk, total);
                let mut st = self.st256;
                (self.c256)(&mut st, &[blk]);
                out256(&st, out);
                if self.secret {
                    crate::sys::zeroize(&mut blk);
                    crate::sys::zeroize(&mut st);
                }
                return;
            }
            self.thash_generic(&ac, inputs, big, out);
        } else {
            let total = n + 32 + ilen;
            if total < 136 {
                let mut blk = [0u8; 136];
                let end = fill(&mut blk, 0, &[self.pk_seed, &adrs.0]);
                fill(&mut blk, end, inputs);
                if let Some(b) = blk.get_mut(total) {
                    *b ^= 0x1f;
                }
                blk[135] ^= 0x80;
                let mut st = [0u64; 25];
                for (lane, b) in st.iter_mut().zip(blk.as_chunks::<8>().0) {
                    *lane = u64::from_le_bytes(*b);
                }
                f1600(&mut st);
                for (o, w) in out.chunks_mut(8).zip(&st) {
                    o.copy_clamped(w.to_le_bytes().get(..o.len()).unwrap_or(&[]));
                }
                if self.secret {
                    crate::sys::zeroize(&mut blk);
                    crate::sys::zeroize(&mut st);
                }
                return;
            }
            let mut h = Shake256::new();
            h.update(self.pk_seed);
            h.update(&adrs.0);
            for i in inputs {
                h.update(i);
            }
            h.finalize_xof_into(out);
        }
    }

    /// Generic SHA2 path (multi-block inputs: `T_l`).
    fn thash_generic(&self, ac: &[u8; 22], inputs: &[&[u8]], big: bool, out: &mut [u8]) {
        let n = self.p.n;
        if big && n > 16 {
            let mut h = self.s512.clone();
            h.update(ac);
            for i in inputs {
                h.update(i);
            }
            let d = h.finalize();
            out.copy_clamped(d.get(..n).unwrap_or(&[]));
        } else {
            let mut h = self.s256.clone();
            h.update(ac);
            for i in inputs {
                h.update(i);
            }
            let d = h.finalize();
            out.copy_clamped(d.get(..n).unwrap_or(&[]));
        }
    }

    /// The lanes `l` of `lz` set in the mask `act`: `out[l] = T(adrs[l],
    /// inp[l][..ilen])` (`ilen = n`: F or PRF; `ilen = 2n`: H).
    /// Multi-buffer backends compute every lane (the others are ignored),
    /// unless too few lanes are useful (then one call per useful lane, see
    /// [`arch::sha256_mb_breakeven`]); the SHA-512 H of the `n > 16` sets
    /// stays one call per lane.
    fn run(&self, lz: &mut Lanes, act: u32, ilen: usize) {
        let n = self.p.n;
        let big = ilen > n;
        let useful = act.count_ones() as usize;
        match self.mb {
            Mb::Sha256(imp) if !(big && n > 16) && useful >= arch::sha256_mb_breakeven() => {
                self.run_sha256(imp, lz, ilen);
            }
            // H with SHA-512 (`n > 16`): eight lanes per call, which costs
            // about as much as one or two single compressions with AVX-512.
            Mb::Sha256(_)
                if big
                    && n > 16
                    && useful >= arch::SHA512_MB_BREAKEVEN
                    && arch::sha512_mb_available() =>
            {
                self.run_sha512(lz, act);
            }
            // Eight permutations cost about two single ones.
            Mb::Keccak if useful >= 2 => self.run_keccak(lz, ilen),
            _ => {
                for (l, ((a, i), o)) in lz.adrs.iter().zip(&lz.inp).zip(&mut lz.out).enumerate() {
                    if (act >> l) & 1 == 1 {
                        self.thash(
                            a,
                            &[i.get(..ilen).unwrap_or(&[])],
                            big,
                            o.get_mut(..n).unwrap_or(&mut []),
                        );
                    }
                }
            }
        }
    }

    /// [`Ctx::run`] with SHA-256, sixteen lanes: one block per lane
    /// (`22 + ilen ≤ 55` bytes), compressed from the precomputed state.
    fn run_sha256(&self, imp: arch::Sha256Mb, lz: &mut Lanes, ilen: usize) {
        let two = ilen > self.p.n;
        match self.p.n {
            16 => self.run_sha256_n::<16>(imp, lz, two),
            24 => self.run_sha256_n::<24>(imp, lz, two),
            _ => self.run_sha256_n::<32>(imp, lz, two),
        }
    }

    /// [`Ctx::run_sha256`] for `n = N` (fixed-size copies), input of `N`
    /// bytes, or `2N` if `two`.
    fn run_sha256_n<const N: usize>(&self, imp: arch::Sha256Mb, lz: &mut Lanes, two: bool) {
        let ilen = if two { 2 * N } else { N };
        let len_bits = (((64 + 22 + ilen) as u64) * 8).to_be_bytes();
        let Lanes {
            adrs,
            inp,
            out,
            blocks,
            res,
            ..
        } = lz;
        // Blocks built in `lz` (wiped on `Drop` when secret), not on the
        // stack.
        for ((a, i), b) in adrs.iter().zip(inp.iter()).zip(blocks.iter_mut()) {
            let a = &a.0;
            b[0] = a[3];
            b[1..9].copy_from_slice(&a[8..16]);
            b[9] = a[19];
            b[10..22].copy_from_slice(&a[20..32]);
            if two {
                if let (Some(d), Some(x)) = (b.get_mut(22..22 + 2 * N), i.get(..2 * N)) {
                    d.copy_from_slice(x);
                }
            } else if let (Some(d), Some(x)) = (b.get_mut(22..22 + N), i.get(..N)) {
                d.copy_from_slice(x);
            }
            if let Some(t) = b.get_mut(22 + ilen..56) {
                t.fill(0);
            }
            if let Some(x) = b.get_mut(22 + ilen) {
                *x = 0x80;
            }
            b[56..].copy_from_slice(&len_bits);
        }
        arch::sha256_x16_blocks(imp, &self.st256, blocks, res);
        for (o, r) in out.iter_mut().zip(res.iter()) {
            for (ob, x) in o.as_chunks_mut::<4>().0.iter_mut().zip(r).take(N / 4) {
                *ob = x.to_be_bytes();
            }
        }
    }

    /// [`Ctx::run`] for H with SHA-512 (`n > 16`, input `2n`): one block
    /// per lane (`22 + 2n ≤ 86` bytes) from the precomputed state, eight
    /// lanes per call (calls whose eight lanes are all idle are skipped).
    fn run_sha512(&self, lz: &mut Lanes, act: u32) {
        match self.p.n {
            24 => self.run_sha512_n::<24>(lz, act),
            _ => self.run_sha512_n::<32>(lz, act),
        }
    }

    /// [`Ctx::run_sha512`] for `n = N` (fixed-size copies).
    fn run_sha512_n<const N: usize>(&self, lz: &mut Lanes, act: u32) {
        let len_bits = (((128 + 22 + 2 * N) as u128) * 8).to_be_bytes();
        let Lanes {
            adrs,
            inp,
            out,
            blocks512,
            res512,
            ..
        } = lz;
        for (g, ((ad, ip), op)) in adrs
            .chunks(8)
            .zip(inp.chunks(8))
            .zip(out.chunks_mut(8))
            .enumerate()
        {
            if (act >> (8 * g)) & 0xff == 0 {
                continue;
            }
            for ((a, i), b) in ad.iter().zip(ip).zip(blocks512.iter_mut()) {
                let a = &a.0;
                b[0] = a[3];
                b[1..9].copy_from_slice(&a[8..16]);
                b[9] = a[19];
                b[10..22].copy_from_slice(&a[20..32]);
                if let (Some(d), Some(x)) = (b.get_mut(22..22 + 2 * N), i.get(..2 * N)) {
                    d.copy_from_slice(x);
                }
                if let Some(t) = b.get_mut(22 + 2 * N..112) {
                    t.fill(0);
                }
                if let Some(x) = b.get_mut(22 + 2 * N) {
                    *x = 0x80;
                }
                b[112..].copy_from_slice(&len_bits);
            }
            arch::sha512_x8_blocks(&self.st512, blocks512, res512);
            for (o, r) in op.iter_mut().zip(res512.iter()) {
                for (ob, x) in o.as_chunks_mut::<8>().0.iter_mut().zip(r).take(N / 8) {
                    *ob = x.to_be_bytes();
                }
            }
        }
    }

    /// [`Ctx::run`] with SHAKE256, eight lanes: `PK.seed ‖ ADRS ‖ input`
    /// fits in one 136-byte block (`n + 32 + ilen ≤ 128`).
    fn run_keccak(&self, lz: &mut Lanes, ilen: usize) {
        let two = ilen > self.p.n;
        match self.p.n {
            16 => self.run_keccak_n::<16>(lz, two),
            24 => self.run_keccak_n::<24>(lz, two),
            _ => self.run_keccak_n::<32>(lz, two),
        }
    }

    /// [`Ctx::run_keccak`] for `n = N` (fixed-size copies).
    fn run_keccak_n<const N: usize>(&self, lz: &mut Lanes, two: bool) {
        // `n` is a multiple of 8: every field starts on a state word, so the
        // words are placed directly (no byte block).
        let ilen = if two { 2 * N } else { N };
        let (sw, iw) = (N / 8, ilen / 8);
        let Lanes {
            adrs, inp, out, ks, ..
        } = lz;
        let mut seed = [0u8; N];
        seed.copy_clamped(self.pk_seed);
        for (row, c) in ks.iter_mut().zip(seed.as_chunks::<8>().0) {
            *row = [u64::from_le_bytes(*c); 8];
        }
        for row in ks.iter_mut().skip(sw + 4 + iw) {
            *row = [0; 8];
        }
        for (l, (a, i)) in adrs.iter().zip(inp.iter()).enumerate().take(8) {
            let words =
                a.0.as_chunks::<8>()
                    .0
                    .iter()
                    .chain(i.as_chunks::<8>().0.iter().take(iw));
            for (row, c) in ks.iter_mut().skip(sw).zip(words) {
                if let Some(x) = row.get_mut(l) {
                    *x = u64::from_le_bytes(*c);
                }
            }
        }
        // SHAKE padding: `0x1F` after the message, `0x80` in byte 135.
        if let Some(row) = ks.get_mut(sw + 4 + iw) {
            *row = [0x1f; 8];
        }
        for x in &mut ks[16] {
            *x ^= 0x80 << 56;
        }
        arch::keccak_f1600_x8(ks);
        for (l, o) in out.iter_mut().enumerate().take(8) {
            for (ob, row) in o
                .as_chunks_mut::<8>()
                .0
                .iter_mut()
                .zip(ks.iter())
                .take(N / 8)
            {
                *ob = row.get(l).copied().unwrap_or(0).to_le_bytes();
            }
        }
    }

    /// `count` independent hashes in groups of lanes: `setup(state, i,
    /// adrs, input)` prepares hash `i` (`ilen`-byte input), `finish(state,
    /// i, output)` receives its `n`-byte result. All the inputs of a group are
    /// read before its results are delivered (in-place updates are safe when
    /// result `i` does not overwrite an input of a later hash).
    fn batch<S: ?Sized>(
        &self,
        lz: &mut Lanes,
        state: &mut S,
        count: usize,
        ilen: usize,
        setup: impl Fn(&S, usize, &mut Adrs, &mut [u8]),
        mut finish: impl FnMut(&mut S, usize, &[u8]),
    ) {
        let n = self.p.n;
        let lanes = self.mb.lanes();
        let mut base = 0;
        while base < count {
            let cnt = (count - base).min(lanes);
            for (l, (a, i)) in lz.adrs.iter_mut().zip(&mut lz.inp).enumerate().take(cnt) {
                setup(state, base + l, a, i.get_mut(..ilen).unwrap_or(&mut []));
            }
            self.run(lz, (1u32 << cnt) - 1, ilen);
            for (l, o) in lz.out.iter().enumerate().take(cnt) {
                finish(state, base + l, o.get(..n).unwrap_or(&[]));
            }
            base += cnt;
        }
    }

    /// One Merkle level, in place: node `j < count` becomes
    /// `H(adrs(height h, index idx0 + j), nodes[2j], nodes[2j + 1])`.
    fn level(
        &self,
        lz: &mut Lanes,
        nodes: &mut [u8],
        h: u32,
        count: usize,
        idx0: u32,
        adrs: &Adrs,
    ) {
        let n = self.p.n;
        let mut a0 = *adrs;
        a0.set_tree_height(h);
        self.batch(
            lz,
            nodes,
            count,
            2 * n,
            |nodes, j, a, inp| {
                *a = a0;
                a.set_tree_index(idx0 + j as u32);
                inp.copy_clamped(nodes.get(2 * j * n..(2 * j + 2) * n).unwrap_or(&[]));
            },
            |nodes, j, o| {
                crate::util::copy_at(nodes, j * n, o);
            },
        );
    }

    /// Internal levels of a Merkle tree (XMSS or FORS): `nodes`
    /// holds the `2^z` leaves of the subtree whose first one has
    /// index `first`; at each level `h`, node `j` replaces in place
    /// the pair `(2j, 2j + 1)`. The root ends up in the first `n`
    /// bytes. `adrs` already carries the type and the key pair.
    fn merkle_levels(&self, lz: &mut Lanes, nodes: &mut [u8], first: u32, z: u32, adrs: &Adrs) {
        for h in 1..=z {
            self.level(lz, nodes, h, 1usize << (z - h), first >> h, adrs);
        }
    }

    /// chain (FIPS 205 algorithm 5), in place, on many chains at once:
    /// chain `c` (value `vals[c·n..]`) belongs to the WOTS+ pair
    /// `bases[c / len]` (type WOTS_HASH, key pair set) with chain index
    /// `c mod len`, starts at `start[c]` and takes `steps[c]` steps. Each
    /// lane takes the next pending chain (longest first) as soon as its own is done, so the
    /// lanes stay busy whatever the chain lengths. The values never leave
    /// `vals` and `lz` (wiped if secret).
    fn chains(
        &self,
        lz: &mut Lanes,
        vals: &mut [u8],
        bases: &[Adrs],
        len: usize,
        start: &[u32],
        steps: &[u32],
    ) {
        /// Idle lane.
        const IDLE: usize = usize::MAX;
        let n = self.p.n;
        let lanes = self.mb.lanes();
        let count = start.len().min(steps.len());
        // Longest chains first (LPT order): the lanes finish together. The
        // lengths are public (they are the digits of the signed message).
        let mut order: Vec<usize> = (0..count).collect();
        order.sort_by_key(|&c| core::cmp::Reverse(steps.get(c).copied().unwrap_or(0)));
        // (chain, current step, end step) per lane.
        let mut slot = [(IDLE, 0u32, 0u32); MAXL];
        let mut next = 0;
        loop {
            let mut act = 0u32;
            for (l, s) in slot.iter_mut().enumerate().take(lanes) {
                while s.0 == IDLE && next < count {
                    let ci = order.get(next).copied().unwrap_or(0);
                    let (s0, st) = (
                        start.get(ci).copied().unwrap_or(0),
                        steps.get(ci).copied().unwrap_or(0),
                    );
                    if st > 0 {
                        *s = (ci, s0, s0 + st);
                        if let Some(i) = lz.inp.get_mut(l) {
                            i.get_mut(..n)
                                .unwrap_or(&mut [])
                                .copy_clamped(vals.get(ci * n..(ci + 1) * n).unwrap_or(&[]));
                        }
                        // Chain address set once; only the hash index
                        // changes from step to step.
                        if let Some(a) = lz.adrs.get_mut(l) {
                            *a = bases.get(ci / len.max(1)).copied().unwrap_or_default();
                            a.set_chain((ci % len.max(1)) as u32);
                        }
                    }
                    next += 1;
                }
                if s.0 != IDLE {
                    act |= 1 << l;
                    if let Some(a) = lz.adrs.get_mut(l) {
                        a.set_hash(s.1);
                    }
                }
            }
            if act == 0 {
                break;
            }
            self.run(lz, act, n);
            for (s, (i, o)) in slot
                .iter_mut()
                .zip(lz.inp.iter_mut().zip(&lz.out))
                .take(lanes)
            {
                if s.0 == IDLE {
                    continue;
                }
                i[..32].copy_from_slice(o);
                s.1 += 1;
                if s.1 == s.2 {
                    crate::util::copy_at(vals, s.0 * n, i.get(..n).unwrap_or(&[]));
                    s.0 = IDLE;
                }
            }
        }
    }

    /// H: hash of two nodes.
    fn h(&self, adrs: &Adrs, l: &[u8], r: &[u8], out: &mut [u8]) {
        self.thash(adrs, &[l, r], true, out);
    }
}

/// PRF_msg: signature randomiser `R` (deterministic if `opt_rand = PK.seed`).
fn prf_msg(p: P, sk_prf: &[u8], opt_rand: &[u8], msg: &[&[u8]], out: &mut [u8]) {
    if p.sha2 {
        if p.n == 16 {
            let mut m = Hmac::<Sha256>::new(sk_prf);
            m.update(opt_rand);
            for x in msg {
                m.update(x);
            }
            out.copy_clamped(m.finalize().get(..p.n).unwrap_or(&[]));
        } else {
            let mut m = Hmac::<Sha512>::new(sk_prf);
            m.update(opt_rand);
            for x in msg {
                m.update(x);
            }
            out.copy_clamped(m.finalize().get(..p.n).unwrap_or(&[]));
        }
    } else {
        let mut h = Shake256::new();
        h.update(sk_prf);
        h.update(opt_rand);
        for x in msg {
            h.update(x);
        }
        h.finalize_xof_into(out);
    }
}

/// MGF1 with the hash function `D`.
fn mgf1<D: Digest>(seed: &[u8], out: &mut [u8]) {
    for (i, chunk) in out.chunks_mut(D::ALGORITHM.output_len()).enumerate() {
        let mut h = D::default();
        h.update(seed);
        h.update(&(i as u32).to_be_bytes());
        let d = h.finalize();
        chunk.copy_clamped(d.as_ref().get(..chunk.len()).unwrap_or(&[]));
    }
}

/// H_msg: message digest.
fn h_msg(p: P, r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg: &[&[u8]], out: &mut [u8]) {
    if p.sha2 {
        if p.n == 16 {
            let mut h = Sha256::new();
            for x in [r, pk_seed, pk_root].into_iter().chain(msg.iter().copied()) {
                h.update(x);
            }
            let d = h.finalize();
            let mut seed = Vec::with_capacity(2 * p.n + 32);
            seed.extend_from_slice(r);
            seed.extend_from_slice(pk_seed);
            seed.extend_from_slice(&d);
            mgf1::<Sha256>(&seed, out);
        } else {
            let mut h = Sha512::new();
            for x in [r, pk_seed, pk_root].into_iter().chain(msg.iter().copied()) {
                h.update(x);
            }
            let d = h.finalize();
            let mut seed = Vec::with_capacity(2 * p.n + 64);
            seed.extend_from_slice(r);
            seed.extend_from_slice(pk_seed);
            seed.extend_from_slice(&d);
            mgf1::<Sha512>(&seed, out);
        }
    } else {
        let mut h = Shake256::new();
        for x in [r, pk_seed, pk_root].into_iter().chain(msg.iter().copied()) {
            h.update(x);
        }
        h.finalize_xof_into(out);
    }
}

/// `base_2^b` (algorithm 4).
fn base_2b(x: &[u8], b: usize, out_len: usize) -> Vec<u32> {
    let mut out = Vec::with_capacity(out_len);
    let mut idx = 0;
    let mut bits = 0usize;
    let mut total: u64 = 0;
    for _ in 0..out_len {
        while bits < b {
            total = (total << 8) | u64::from(x.get(idx).copied().unwrap_or(0));
            idx += 1;
            bits += 8;
        }
        bits -= b;
        out.push(((total >> bits) & ((1 << b) - 1)) as u32);
    }
    out
}

/// Big-endian bytes → integer (FIPS 205 algorithm 1).
fn to_int(x: &[u8]) -> u64 {
    x.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b))
}

// ---------------------------------------------------------------------------
// Signing parallelism
// ---------------------------------------------------------------------------

/// Maximum number of signing threads (0 = automatic).
static SIGN_THREADS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Sets the maximum number of threads used by SLH-DSA **signing**:
/// `0` (default) = number of available cores (`available_parallelism`,
/// capped at 8), `1` = no extra thread (signing entirely
/// in the calling thread, e.g. behind a C ABI that requires it).
/// The threads (`std::thread::scope`) work on independent subtrees
/// (FORS trees, leaves of an XMSS tree) and disjoint
/// buffers: no shared state or lock, result identical byte for
/// byte whatever the setting. Verification remains sequential.
pub fn set_signing_threads(n: usize) {
    SIGN_THREADS.store(n, core::sync::atomic::Ordering::Relaxed);
}

/// Effective number of threads for `jobs` independent tasks.
fn threads_for(jobs: usize) -> usize {
    let cfg = SIGN_THREADS.load(core::sync::atomic::Ordering::Relaxed);
    let max = if cfg == 0 {
        static AUTO: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        *AUTO.get_or_init(|| std::thread::available_parallelism().map_or(1, |n| n.get().min(8)))
    } else {
        cfg
    };
    max.min(jobs).max(1)
}

/// Applies `f(index, chunk)` to each `chunk`-byte chunk of
/// `out`, spread over threads (`std::thread::scope`) if `parallel` and
/// more than one chunk; otherwise in the calling thread.
fn for_each_chunk<F>(out: &mut [u8], chunk: usize, parallel: bool, f: F)
where
    F: Fn(usize, &mut [u8]) + Sync,
{
    let jobs = out.len().div_ceil(chunk.max(1));
    let t = if parallel { threads_for(jobs) } else { 1 };
    if t <= 1 {
        for (i, c) in out.chunks_mut(chunk.max(1)).enumerate() {
            f(i, c);
        }
        return;
    }
    // Consecutive chunks per thread (static balancing: equal tasks).
    let per = jobs.div_ceil(t);
    std::thread::scope(|sc| {
        for (g, group) in out.chunks_mut(per * chunk.max(1)).enumerate() {
            let f = &f;
            sc.spawn(move || {
                // Thread stack wiped on exit (glibc reuses the stacks
                // of finished threads without wiping them).
                let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_LARGE }>;
                for (j, c) in group.chunks_mut(chunk.max(1)).enumerate() {
                    f(g * per + j, c);
                }
            });
        }
    });
}

// ---------------------------------------------------------------------------
// WOTS+, XMSS, hypertree, FORS
// ---------------------------------------------------------------------------

/// WOTS+ message: `len1` digits of M then the checksum.
fn wots_msg(ps: SlhDsaParams, m: &[u8]) -> Vec<u32> {
    let len1 = 2 * ps.p().n;
    let mut msg = base_2b(m, LG_W, len1);
    let csum: u32 = msg.iter().map(|&v| W - 1 - v).sum::<u32>() << 4;
    msg.extend(base_2b(&(csum as u16).to_be_bytes(), LG_W, 3));
    msg
}

/// WOTS+ secret keys (PRF, FIPS 205 algorithm 6 line 4) of the pairs
/// `bases` (one per pair, type WOTS_HASH, key pair set), `len` per pair,
/// written into `vals`.
fn wots_sks(c: &Ctx<'_>, lz: &mut Lanes, sk_seed: &[u8], bases: &[Adrs], vals: &mut [u8]) {
    let (n, len) = (c.p.n, c.ps.len());
    c.batch(
        lz,
        vals,
        bases.len() * len,
        n,
        |_, i, a, inp| {
            let b = bases.get(i / len).copied().unwrap_or_default();
            *a = b;
            a.set_type_and_clear(WOTS_PRF);
            a.set_keypair(b.keypair());
            a.set_chain((i % len) as u32);
            inp.copy_clamped(sk_seed);
        },
        |vals, i, o| {
            crate::util::copy_at(vals, i * n, o);
        },
    );
}

/// Number of WOTS+ public keys computed together (chains of several pairs
/// share the lanes): at most 8, and never more than one XMSS tree.
fn leaf_group(p: P) -> usize {
    (1usize << p.hp).min(8)
}

/// wots_pkGen (FIPS 205 algorithm 6) for the `out.len() / n` consecutive
/// pairs `first…` of the XMSS tree designated by `tree` (layer and tree
/// address): their public keys are written into `out`. The secret keys are
/// replaced in place by the chain ends (public), in a buffer wiped on
/// `Drop`.
fn wots_pk_gen(
    c: &Ctx<'_>,
    lz: &mut Lanes,
    sk_seed: &[u8],
    tree: &Adrs,
    first: u32,
    out: &mut [u8],
) {
    let (n, len) = (c.p.n, c.ps.len());
    let g = out.len() / n;
    let bases: Vec<Adrs> = (first..)
        .take(g)
        .map(|k| {
            let mut a = *tree;
            a.set_type_and_clear(WOTS_HASH);
            a.set_keypair(k);
            a
        })
        .collect();
    let mut vals = crate::secret::SecretBuf::zeroed(g * len * n);
    wots_sks(c, lz, sk_seed, &bases, &mut vals);
    let starts = vec![0u32; g * len];
    let steps = vec![W - 1; g * len];
    c.chains(lz, &mut vals, &bases, len, &starts, &steps);
    for ((b, pk), v) in bases
        .iter()
        .zip(out.chunks_mut(n))
        .zip(vals.chunks(len * n))
    {
        let mut pk_adrs = *b;
        pk_adrs.set_type_and_clear(WOTS_PK);
        pk_adrs.set_keypair(b.keypair());
        c.thash(&pk_adrs, &[v], true, pk);
    }
}

/// wots_sign (FIPS 205 algorithm 7); `adrs`: type WOTS_HASH, key pair set.
fn wots_sign(c: &Ctx<'_>, lz: &mut Lanes, m: &[u8], sk_seed: &[u8], adrs: &Adrs, sig: &mut [u8]) {
    let msg = wots_msg(c.ps, m);
    wots_sks(c, lz, sk_seed, &[*adrs], sig);
    let starts = vec![0u32; msg.len()];
    c.chains(lz, sig, &[*adrs], c.ps.len(), &starts, &msg);
}

/// wots_pkFromSig (FIPS 205 algorithm 8).
fn wots_pk_from_sig(
    c: &Ctx<'_>,
    lz: &mut Lanes,
    sig: &[u8],
    m: &[u8],
    adrs: &mut Adrs,
    out: &mut [u8],
) {
    let n = c.p.n;
    let len = c.ps.len();
    let msg = wots_msg(c.ps, m);
    let mut buf = [0u8; 67 * 32];
    let vals = buf.get_mut(..len * n).unwrap_or(&mut []);
    crate::util::copy_at(vals, 0, sig);
    let steps: Vec<u32> = msg.iter().map(|&v| W - 1 - v).collect();
    c.chains(lz, vals, &[*adrs], len, &msg, &steps);
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(WOTS_PK);
    pk_adrs.set_keypair(adrs.keypair());
    c.thash(&pk_adrs, &[vals], true, out);
}

/// xmss_node (FIPS 205 algorithm 9), computed level by level: the
/// `2^z` leaves (WOTS+ public keys, by groups of [`leaf_group`]), then the
/// internal nodes ([`Ctx::merkle_levels`]). Same result as the standard's
/// recursion.
fn xmss_node(c: &Ctx<'_>, sk_seed: &[u8], i: u32, z: u32, adrs: &mut Adrs, out: &mut [u8]) {
    let n = c.p.n;
    let first = i << z;
    let mut nodes = vec![0u8; (1usize << z) * n];
    let g = leaf_group(c.p).min(1 << z);
    let tree = *adrs;
    // Independent groups of leaves: in parallel.
    for_each_chunk(&mut nodes, g * n, c.secret, |k, leaves| {
        let mut lz = Lanes::new(c.secret);
        wots_pk_gen(c, &mut lz, sk_seed, &tree, first + (k * g) as u32, leaves);
    });
    adrs.set_type_and_clear(TREE);
    let mut lz = Lanes::new(c.secret);
    c.merkle_levels(&mut lz, &mut nodes, first, z, adrs);
    out.copy_clamped(nodes.get(..n).unwrap_or(&[]));
}

/// xmss_sign (FIPS 205 algorithm 10) from the `2^h′` leaves already
/// computed (`nodes`, consumed): the tree is reduced level by level,
/// recording the sibling node of each level (authentication path);
/// the root ends up in the first `n` bytes of `nodes`. Same result
/// as algorithm 10 (which recomputes one subtree per level).
#[allow(clippy::too_many_arguments)]
fn xmss_sign(
    c: &Ctx<'_>,
    lz: &mut Lanes,
    m: &[u8],
    sk_seed: &[u8],
    idx: u32,
    adrs: &mut Adrs,
    nodes: &mut [u8],
    sig: &mut [u8],
) {
    let n = c.p.n;
    let hp = c.p.hp as u32;
    let wlen = c.ps.len() * n;
    let (wsig, auth) = sig.split_at_mut_clamped(wlen.min(sig.len()));
    let mut tree = *adrs;
    tree.set_type_and_clear(TREE);
    for (j, slot) in auth.chunks_mut(n).enumerate().take(c.p.hp) {
        let sib = ((idx >> j) ^ 1) as usize;
        slot.copy_clamped(nodes.get(sib * n..(sib + 1) * n).unwrap_or(&[]));
        // Level j → j + 1, in place.
        let h = j as u32 + 1;
        c.level(lz, nodes, h, 1usize << (hp - h), 0, &tree);
    }
    adrs.set_type_and_clear(WOTS_HASH);
    adrs.set_keypair(idx);
    wots_sign(c, lz, m, sk_seed, adrs, wsig);
}

/// xmss_pkFromSig (FIPS 205 algorithm 11).
fn xmss_pk_from_sig(
    c: &Ctx<'_>,
    lz: &mut Lanes,
    idx: u32,
    sig: &[u8],
    m: &[u8],
    adrs: &mut Adrs,
    out: &mut [u8],
) {
    let n = c.p.n;
    let wlen = c.ps.len() * n;
    let (wsig, auth) = sig.split_at_clamped(wlen.min(sig.len()));
    adrs.set_type_and_clear(WOTS_HASH);
    adrs.set_keypair(idx);
    let mut node = [0u8; 32];
    wots_pk_from_sig(c, lz, wsig, m, adrs, node.get_mut(..n).unwrap_or(&mut []));
    adrs.set_type_and_clear(TREE);
    adrs.set_tree_index(idx);
    let mut tmp = [0u8; 32];
    for (k, a) in auth.chunks(n).enumerate().take(c.p.hp) {
        adrs.set_tree_height(k as u32 + 1);
        let cur = node;
        let cur = cur.get(..n).unwrap_or(&[]);
        let t = tmp.get_mut(..n).unwrap_or(&mut []);
        if (idx >> k) & 1 == 0 {
            adrs.set_tree_index(adrs.tree_index() / 2);
            c.h(adrs, cur, a, t);
        } else {
            adrs.set_tree_index((adrs.tree_index() - 1) / 2);
            c.h(adrs, a, cur, t);
        }
        node.get_mut(..n).unwrap_or(&mut []).copy_clamped(t);
    }
    out.copy_clamped(node.get(..n).unwrap_or(&[]));
}

/// ht_sign (FIPS 205 algorithm 12). The XMSS tree of each layer only
/// depends on `(layer, idx_tree)`, not on the signed message: the leaves
/// of the `d` trees are computed **in a single batch** (groups of
/// [`leaf_group`] leaves, in parallel, see [`set_signing_threads`]), then
/// each layer is reduced and signs the root of the previous one. The root
/// of a layer is that of its tree (equal to the standard's
/// `xmss_pkFromSig`). Same result as algorithm 12.
fn ht_sign(c: &Ctx<'_>, m: &[u8], sk_seed: &[u8], idx_tree: u64, idx_leaf: u32, sig: &mut [u8]) {
    let n = c.p.n;
    let (d, hp) = (c.p.d, c.p.hp);
    let xlen = (hp + c.ps.len()) * n;
    // (tree address, signed leaf) of each layer.
    let mut layers = Vec::with_capacity(d);
    let (mut t, mut l) = (idx_tree, idx_leaf);
    for j in 0..d {
        if j > 0 {
            l = (t & ((1u64 << hp) - 1)) as u32;
            t >>= hp;
        }
        let mut a = Adrs::default();
        a.set_layer(j as u32);
        a.set_tree(t);
        layers.push((a, l));
    }
    let tree_len = (1usize << hp) * n;
    let g = leaf_group(c.p);
    let mut leaves = vec![0u8; d * tree_len];
    // A group never straddles two trees (`g` divides `2^h′`).
    for_each_chunk(&mut leaves, g * n, true, |k, group| {
        let first = k * g;
        if let Some((a, _)) = layers.get(first >> hp) {
            let mut lz = Lanes::new(true);
            wots_pk_gen(
                c,
                &mut lz,
                sk_seed,
                a,
                (first & ((1 << hp) - 1)) as u32,
                group,
            );
        }
    });
    let mut lz = Lanes::new(true);
    let mut msg = [0u8; 32];
    crate::util::copy_at(&mut msg, 0, m);
    for ((part, (a, l)), nodes) in sig
        .chunks_mut(xlen)
        .zip(layers.iter())
        .zip(leaves.chunks_mut(tree_len))
    {
        let mut adrs = *a;
        xmss_sign(
            c,
            &mut lz,
            msg.get(..n).unwrap_or(&[]),
            sk_seed,
            *l,
            &mut adrs,
            nodes,
            part,
        );
        crate::util::copy_at(&mut msg, 0, nodes.get(..n).unwrap_or(&[]));
    }
}

/// ht_verify (FIPS 205 algorithm 13).
fn ht_verify(
    c: &Ctx<'_>,
    m: &[u8],
    sig: &[u8],
    mut idx_tree: u64,
    mut idx_leaf: u32,
    pk_root: &[u8],
) -> bool {
    let n = c.p.n;
    let xlen = (c.p.hp + c.ps.len()) * n;
    let mut lz = Lanes::new(false);
    let mut adrs = Adrs::default();
    adrs.set_tree(idx_tree);
    let mut node = [0u8; 32];
    crate::util::copy_at(&mut node, 0, m);
    let mut r = [0u8; 32];
    for (j, part) in sig.chunks(xlen).enumerate().take(c.p.d) {
        if j > 0 {
            idx_leaf = (idx_tree & ((1u64 << c.p.hp) - 1)) as u32;
            idx_tree >>= c.p.hp;
            adrs.set_layer(j as u32);
            adrs.set_tree(idx_tree);
        }
        xmss_pk_from_sig(
            c,
            &mut lz,
            idx_leaf,
            part,
            node.get(..n).unwrap_or(&[]),
            &mut adrs,
            r.get_mut(..n).unwrap_or(&mut []),
        );
        node = r;
    }
    crate::ct::eq(node.get(..n).unwrap_or(&[]), pk_root)
}

/// fors_sign (FIPS 205 algorithm 16). Each of the `k` trees is computed
/// whole (the `2^a` secret keys by PRF (algorithm 14), the leaves `F(sk)`,
/// then the levels, in a buffer wiped on `Drop`), recording the revealed
/// secret key and the authentication path: same result as the standard,
/// which recomputes one subtree per level (algorithm 15).
fn fors_sign(c: &Ctx<'_>, md: &[u8], sk_seed: &[u8], adrs: &mut Adrs, sig: &mut [u8]) {
    let (n, a) = (c.p.n, c.p.a);
    let idx = base_2b(md, a, c.p.k);
    let base = *adrs;
    // The k FORS trees are independent: one thread per group of trees.
    for_each_chunk(sig, (a + 1) * n, true, |i, part| {
        let v = idx.get(i).copied().unwrap_or(0) as usize;
        let off = (i << a) as u32;
        let mut lz = Lanes::new(true);
        let mut nodes = crate::secret::SecretBuf::zeroed((1usize << a) * n);
        let (sk, auth) = part.split_at_mut_clamped(n.min(part.len()));
        c.batch(
            &mut lz,
            &mut *nodes,
            1 << a,
            n,
            |_, j, ad, inp| {
                *ad = base;
                ad.set_type_and_clear(FORS_PRF);
                ad.set_keypair(base.keypair());
                ad.set_tree_index(off + j as u32);
                inp.copy_clamped(sk_seed);
            },
            |nodes, j, o| {
                crate::util::copy_at(nodes, j * n, o);
            },
        );
        sk.copy_clamped(nodes.get(v * n..(v + 1) * n).unwrap_or(&[]));
        let mut leaf = base;
        leaf.set_tree_height(0);
        c.batch(
            &mut lz,
            &mut *nodes,
            1 << a,
            n,
            |nodes, j, ad, inp| {
                *ad = leaf;
                ad.set_tree_index(off + j as u32);
                inp.copy_clamped(nodes.get(j * n..(j + 1) * n).unwrap_or(&[]));
            },
            |nodes, j, o| {
                crate::util::copy_at(nodes, j * n, o);
            },
        );
        for (j, slot) in auth.chunks_mut(n).enumerate().take(a) {
            let sib = (v >> j) ^ 1;
            slot.copy_clamped(nodes.get(sib * n..(sib + 1) * n).unwrap_or(&[]));
            let h = j as u32 + 1;
            c.level(
                &mut lz,
                &mut nodes,
                h,
                1usize << (a - j - 1),
                off >> h,
                &base,
            );
        }
    });
    *adrs = base;
}

/// fors_pkFromSig (FIPS 205 algorithm 17): the `k` paths progress together,
/// one level at a time (independent hashes, multi-buffer).
fn fors_pk_from_sig(c: &Ctx<'_>, sig: &[u8], md: &[u8], adrs: &mut Adrs, out: &mut [u8]) {
    let (n, a, k) = (c.p.n, c.p.a, c.p.k);
    let idx = base_2b(md, a, k);
    let part = (a + 1) * n;
    let mut roots = vec![0u8; k * n];
    let mut lz = Lanes::new(false);
    let base = *adrs;
    let leaf_index = |i: usize| ((i << a) as u32) + idx.get(i).copied().unwrap_or(0);
    c.batch(
        &mut lz,
        &mut *roots,
        k,
        n,
        |_, i, ad, inp| {
            *ad = base;
            ad.set_tree_height(0);
            ad.set_tree_index(leaf_index(i));
            inp.copy_clamped(sig.get(i * part..i * part + n).unwrap_or(&[]));
        },
        |roots, i, o| {
            crate::util::copy_at(roots, i * n, o);
        },
    );
    for j in 0..a {
        c.batch(
            &mut lz,
            &mut *roots,
            k,
            2 * n,
            |roots, i, ad, inp| {
                *ad = base;
                ad.set_tree_height(j as u32 + 1);
                ad.set_tree_index(leaf_index(i) >> (j + 1));
                let node = roots.get(i * n..(i + 1) * n).unwrap_or(&[]);
                let at = i * part + (j + 1) * n;
                let aj = sig.get(at..at + n).unwrap_or(&[]);
                let (l, r) = if (leaf_index(i) >> j) & 1 == 0 {
                    (node, aj)
                } else {
                    (aj, node)
                };
                let end = crate::util::copy_at(inp, 0, l);
                crate::util::copy_at(inp, end, r);
            },
            |roots, i, o| {
                crate::util::copy_at(roots, i * n, o);
            },
        );
    }
    let mut pk_adrs = base;
    pk_adrs.set_type_and_clear(FORS_ROOTS);
    pk_adrs.set_keypair(base.keypair());
    c.thash(&pk_adrs, &[&roots], true, out);
}

/// Splitting of the message digest into (md, idx_tree, idx_leaf).
fn split_digest(p: P, digest: &[u8]) -> (Vec<u8>, u64, u32) {
    let md_len = (p.k * p.a).div_ceil(8);
    let tree_bits = p.h - p.h / p.d;
    let tree_len = tree_bits.div_ceil(8);
    let leaf_bits = p.h / p.d;
    let leaf_len = leaf_bits.div_ceil(8);
    let md = digest.get(..md_len).unwrap_or(&[]).to_vec();
    let t = to_int(digest.get(md_len..md_len + tree_len).unwrap_or(&[]));
    let l = to_int(
        digest
            .get(md_len + tree_len..md_len + tree_len + leaf_len)
            .unwrap_or(&[]),
    );
    let tmask = if tree_bits >= 64 {
        u64::MAX
    } else {
        (1u64 << tree_bits) - 1
    };
    (md, t & tmask, (l & ((1u64 << leaf_bits) - 1)) as u32)
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// SLH-DSA public key (`PK.seed ‖ PK.root`).
#[derive(Clone, PartialEq, Eq)]
pub struct SlhDsaPublicKey {
    /// Parameter set.
    params: SlhDsaParams,
    /// Public key `PK.seed ‖ PK.root`.
    pk: Vec<u8>,
}

impl SlhDsaPublicKey {
    /// Parameter set.
    #[must_use]
    pub fn params(&self) -> SlhDsaParams {
        self.params
    }

    /// Imports a public key (2n bytes).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if the size is incorrect.
    pub fn from_bytes(params: SlhDsaParams, pk: &[u8]) -> Result<Self, Error> {
        if pk.len() != 2 * params.n() {
            return Err(Error::InvalidLength);
        }
        Ok(Self {
            params,
            pk: pk.to_vec(),
        })
    }

    /// Key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.pk
    }

    /// Verifies a "pure" signature with context (≤ 255 bytes).
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] if the signature is invalid.
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), Error> {
        let ctx_len = u8::try_from(ctx.len()).map_err(|_| Error::VerificationFailed)?;
        let hdr = [0u8, ctx_len];
        self.verify_parts(&[&hdr, ctx, msg], sig)
    }

    /// Verifies on the internal interface (OpenSSL's `message-encoding = 0`):
    /// `msg` is `M'` as is, without a context prefix.
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] if the signature is invalid.
    pub fn verify_raw(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        self.verify_parts(&[msg], sig)
    }

    /// slh_verify_internal (FIPS 205 algorithm 20) on `M'` in pieces.
    fn verify_parts(&self, parts: &[&[u8]], sig: &[u8]) -> Result<(), Error> {
        crate::selftest::gate(crate::selftest::Family::SlhDsa)?;
        let fail = Error::VerificationFailed;
        let ps = self.params;
        let p = ps.p();
        let n = p.n;
        if sig.len() != ps.sig_len() {
            return Err(fail);
        }
        let (pk_seed, pk_root) = self.pk.split_at_clamped(n);
        let c = Ctx::new(ps, p, pk_seed, false);
        let (r, rest) = sig.split_at_clamped(n);
        let (sig_fors, sig_ht) = rest.split_at_clamped(p.k * (p.a + 1) * n);
        let mut digest = vec![0u8; p.m];
        h_msg(p, r, pk_seed, pk_root, parts, &mut digest);
        let (md, idx_tree, idx_leaf) = split_digest(p, &digest);
        let mut adrs = Adrs::default();
        adrs.set_tree(idx_tree);
        adrs.set_type_and_clear(FORS_TREE);
        adrs.set_keypair(idx_leaf);
        let mut pk_fors = vec![0u8; n];
        fors_pk_from_sig(&c, sig_fors, &md, &mut adrs, &mut pk_fors);
        if ht_verify(&c, &pk_fors, sig_ht, idx_tree, idx_leaf, pk_root) {
            Ok(())
        } else {
            Err(fail)
        }
    }
}

impl core::fmt::Debug for SlhDsaPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SlhDsaPublicKey({})", self.params.name())
    }
}

/// SLH-DSA private key (`SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`).
pub struct SlhDsaPrivateKey {
    /// Parameter set.
    params: SlhDsaParams,
    /// Private key `SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`, in protected memory.
    sk: SecretBytes,
    /// Associated public key.
    public: SlhDsaPublicKey,
}

impl SlhDsaPrivateKey {
    /// Parameter set.
    #[must_use]
    pub fn params(&self) -> SlhDsaParams {
        self.params
    }

    /// Generates a key.
    ///
    /// # Errors
    ///
    /// Random generator errors.
    pub fn generate(params: SlhDsaParams) -> Result<Self, Error> {
        crate::selftest::gate(crate::selftest::Family::SlhDsa)?;
        let mut seed = SecretBytes::zeroed(3 * params.n());
        crate::rand::priv_bytes(seed.expose_secret_mut())?;
        let key = Self::from_seed(params, seed.expose_secret())?;
        if crate::selftest::full_pct() {
            // PCT (IG 10.3.A): sign then verify.
            let sig = key.sign(crate::selftest::PCT_MSG, &[], false)?;
            crate::selftest::pct(
                key.public_key()
                    .verify(crate::selftest::PCT_MSG, &[], &sig)
                    .is_ok(),
            )?;
        }
        Ok(key)
    }

    /// Derivation from `SK.seed ‖ SK.prf ‖ PK.seed` (3n bytes, OpenSSL's
    /// `seed` parameter), algorithm 18.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if the seed is not 3n bytes.
    pub fn from_seed(params: SlhDsaParams, seed: &[u8]) -> Result<Self, Error> {
        // Stack of the secret calls wiped on exit (all paths).
        let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_LARGE }>;
        let p = params.p();
        let n = p.n;
        if seed.len() != 3 * n {
            return Err(Error::InvalidLength);
        }
        let sk_seed = seed.get(..n).unwrap_or(&[]);
        let pk_seed = seed.get(2 * n..).unwrap_or(&[]);
        let c = Ctx::new(params, p, pk_seed, true);
        let mut adrs = Adrs::default();
        adrs.set_layer(p.d as u32 - 1);
        let mut root = vec![0u8; n];
        xmss_node(&c, sk_seed, 0, p.hp as u32, &mut adrs, &mut root);
        let mut sk = SecretBytes::zeroed(4 * n);
        sk.expose_secret_mut()
            .get_mut(..3 * n)
            .unwrap_or(&mut [])
            .copy_clamped(seed);
        sk.expose_secret_mut()
            .get_mut(3 * n..)
            .unwrap_or(&mut [])
            .copy_clamped(&root);
        let mut pk = pk_seed.to_vec();
        pk.extend_from_slice(&root);
        Ok(Self {
            params,
            sk,
            public: SlhDsaPublicKey { params, pk },
        })
    }

    /// Imports a complete private key `SK.seed ‖ SK.prf ‖ PK.seed ‖
    /// PK.root` (4n bytes, RFC 9909): the root is recomputed from the
    /// seed and must be identical to `PK.root` (constant-time
    /// comparison). Cost: one XMSS tree of the top layer.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if the key is not 4n bytes;
    /// [`Error::InvalidInput`] if `PK.root` does not match.
    pub fn from_bytes(params: SlhDsaParams, sk: &[u8]) -> Result<Self, Error> {
        let n = params.n();
        if sk.len() != 4 * n {
            return Err(Error::InvalidLength);
        }
        let key = Self::from_seed(params, sk.get(..3 * n).unwrap_or(&[]))?;
        if key.sk.ct_eq(sk) {
            Ok(key)
        } else {
            Err(Error::InvalidInput)
        }
    }

    /// Public key.
    #[must_use]
    pub fn public_key(&self) -> &SlhDsaPublicKey {
        &self.public
    }

    /// Complete private key (secret).
    #[must_use]
    pub fn to_bytes(&self) -> SecretBytes {
        self.sk.duplicate()
    }

    /// Signs `msg` (pure, context ≤ 255 bytes). `deterministic` uses
    /// `opt_rand = PK.seed` (FIPS 205 §10.2.1, OpenSSL's `deterministic`
    /// parameter); otherwise `opt_rand` is random.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if the context exceeds 255 bytes.
    pub fn sign(&self, msg: &[u8], ctx: &[u8], deterministic: bool) -> Result<Vec<u8>, Error> {
        let ctx_len = u8::try_from(ctx.len()).map_err(|_| Error::InvalidLength)?;
        let hdr = [0u8, ctx_len];
        self.sign_parts(&[&hdr, ctx, msg], deterministic)
    }

    /// Signs on the internal interface (OpenSSL's `message-encoding = 0`):
    /// `msg` is `M'` as is, without a context prefix.
    ///
    /// # Errors
    ///
    /// Random generator errors (non-deterministic signature).
    pub fn sign_raw(&self, msg: &[u8], deterministic: bool) -> Result<Vec<u8>, Error> {
        self.sign_parts(&[msg], deterministic)
    }

    /// slh_sign_internal (FIPS 205 algorithm 19) on `M'` in pieces.
    fn sign_parts(&self, parts: &[&[u8]], deterministic: bool) -> Result<Vec<u8>, Error> {
        // Stack of the secret calls wiped on exit (all paths).
        let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_LARGE }>;
        crate::selftest::gate(crate::selftest::Family::SlhDsa)?;
        let ps = self.params;
        let p = ps.p();
        let n = p.n;
        let sk = self.sk.expose_secret();
        let (sk_seed, rest) = sk.split_at_clamped(n);
        let (sk_prf, rest) = rest.split_at_clamped(n);
        let (pk_seed, pk_root) = rest.split_at_clamped(n);
        let mut opt = SecretBytes::zeroed(n);
        if deterministic {
            opt.expose_secret_mut().copy_clamped(pk_seed);
        } else {
            crate::rand::bytes(opt.expose_secret_mut())?;
        }
        let mut sig = vec![0u8; ps.sig_len()];
        let (r, rest) = sig.split_at_mut_clamped(n);
        prf_msg(p, sk_prf, opt.expose_secret(), parts, r);
        let c = Ctx::new(ps, p, pk_seed, true);
        let mut digest = vec![0u8; p.m];
        h_msg(p, r, pk_seed, pk_root, parts, &mut digest);
        let (md, idx_tree, idx_leaf) = split_digest(p, &digest);
        let (sig_fors, sig_ht) = rest.split_at_mut_clamped(p.k * (p.a + 1) * n);
        let mut adrs = Adrs::default();
        adrs.set_tree(idx_tree);
        adrs.set_type_and_clear(FORS_TREE);
        adrs.set_keypair(idx_leaf);
        fors_sign(&c, &md, sk_seed, &mut adrs, sig_fors);
        let mut pk_fors = vec![0u8; n];
        fors_pk_from_sig(&c, sig_fors, &md, &mut adrs, &mut pk_fors);
        ht_sign(&c, &pk_fors, sk_seed, idx_tree, idx_leaf, sig_ht);
        Ok(sig)
    }
}

impl core::fmt::Debug for SlhDsaPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SlhDsaPrivateKey({}, ..)", self.params.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_sizes_match_fips205() {
        assert_eq!(SlhDsaParams::Sha2_128s.sig_len(), 7856);
        assert_eq!(SlhDsaParams::Shake128f.sig_len(), 17088);
        assert_eq!(SlhDsaParams::Sha2_192s.sig_len(), 16224);
        assert_eq!(SlhDsaParams::Shake192f.sig_len(), 35664);
        assert_eq!(SlhDsaParams::Sha2_256s.sig_len(), 29792);
        assert_eq!(SlhDsaParams::Shake256f.sig_len(), 49856);
    }

    /// Multi-threaded signing is identical byte for byte to
    /// signing in the calling thread alone (deterministic signature).
    #[test]
    fn threaded_signing_is_identical() {
        for ps in [SlhDsaParams::Sha2_128f, SlhDsaParams::Shake128f] {
            let k = SlhDsaPrivateKey::from_seed(ps, &[7u8; 48]).unwrap();
            set_signing_threads(1);
            let one = k.sign(b"msg", b"ctx", true).unwrap();
            set_signing_threads(4);
            let four = k.sign(b"msg", b"ctx", true).unwrap();
            set_signing_threads(0);
            assert_eq!(one, four);
            assert!(k.public_key().verify(b"msg", b"ctx", &four).is_ok());
        }
    }

    /// Every multi-buffer backend available on this CPU (SHA-256 ×16 in
    /// AVX-512F, in two AVX2 passes and portable; Keccak ×8) gives the same
    /// keys and signatures, byte for byte, as the scalar path, for the twelve
    /// sets (deterministic signature, then cross verification).
    #[test]
    fn multibuffer_matches_scalar() {
        use crate::arch::Sha256Mb;
        #[cfg_attr(
            not(any(target_arch = "x86_64", target_arch = "aarch64")),
            allow(unused_mut)
        )]
        let mut sha = vec![Mb::Sha256(Sha256Mb::Portable)];
        #[cfg(target_arch = "x86_64")]
        {
            if std::is_x86_feature_detected!("avx2") {
                sha.push(Mb::Sha256(Sha256Mb::Avx2));
                if std::is_x86_feature_detected!("avx512f") {
                    sha.push(Mb::Sha256(Sha256Mb::Avx512));
                }
            }
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        sha.extend([Mb::Sha256(Sha256Mb::Neon), Mb::Sha256(Sha256Mb::Ce)]);
        let with = |mb: Mb, ps: SlhDsaParams, seed: &[u8]| {
            FORCE_MB.with(|f| f.set(Some(mb)));
            let k = SlhDsaPrivateKey::from_seed(ps, seed).unwrap();
            let sig = k.sign(b"multi-buffer", b"ctx", true).unwrap();
            let ok = k.public_key().verify(b"multi-buffer", b"ctx", &sig).is_ok();
            let mut bad = sig.clone();
            bad[sig.len() / 2] ^= 1;
            let ko = k
                .public_key()
                .verify(b"multi-buffer", b"ctx", &bad)
                .is_err();
            FORCE_MB.with(|f| f.set(None));
            (k.public_key().as_bytes().to_vec(), sig, ok, ko)
        };
        for ps in SlhDsaParams::ALL {
            // The `s` sets are slow in debug: only the fast ones there.
            if cfg!(debug_assertions) && matches!(ps.p().hp, 8 | 9) {
                continue;
            }
            let seed: Vec<u8> = (0..3 * ps.n() as u8).collect();
            let reference = with(Mb::Scalar, ps, &seed);
            assert!(reference.2 && reference.3);
            let backends = if ps.p().sha2 {
                sha.clone()
            } else {
                vec![Mb::Keccak]
            };
            for mb in backends {
                assert_eq!(with(mb, ps, &seed), reference, "{} {mb:?}", ps.name());
            }
        }
    }

    /// Complete key import: round trip; wrong `PK.root` refused.
    #[test]
    fn full_key_import_checks_root() {
        let ps = SlhDsaParams::Sha2_128f;
        let key = SlhDsaPrivateKey::from_seed(ps, &[3u8; 48]).unwrap();
        let sk = key.to_bytes();
        let back = SlhDsaPrivateKey::from_bytes(ps, sk.expose_secret()).unwrap();
        assert_eq!(back.public_key(), key.public_key());
        let mut bad = sk.expose_secret().to_vec();
        bad[63] ^= 0x80;
        assert_eq!(
            SlhDsaPrivateKey::from_bytes(ps, &bad).err(),
            Some(Error::InvalidInput)
        );
        assert_eq!(
            SlhDsaPrivateKey::from_bytes(ps, &bad[1..]).err(),
            Some(Error::InvalidLength)
        );
    }
}
