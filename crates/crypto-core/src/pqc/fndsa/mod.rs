//! FN-DSA / Falcon (decisions.md §1.35): Falcon-512 and Falcon-1024 key
//! generation, signing and verification.
//!
//! # Specification implemented
//!
//! FIPS 206 (FN-DSA) is **not published** at the time of writing
//! (checked 2026-12-30): no final text and no initial public draft could be
//! obtained. This module therefore implements **Falcon specification
//! v1.2 (round 3 of the NIST PQC process, 2020-10-01)**, the algorithm FIPS
//! 206 is announced to standardise, bit for bit as its reference
//! implementation (`falcon-round3.zip`, `Reference_Implementation/
//! falcon{512,1024}/falcon{512,1024}int`, the integer-only "FPEMU"
//! variant): keys and signatures are byte-identical to the official KAT
//! files (`tests/data/fndsa/`). The parameter sets are named FN-DSA-512 and
//! FN-DSA-1024 after FIPS 206; their wire format is Falcon round 3 until
//! FIPS 206 is published. Points where FIPS 206 is expected to differ, all
//! **unverified** (sources: NIST presentations and pqc-forum messages of
//! 2025-2026, not the standard):
//! - domain separation: separate pure and pre-hash ("HashFN-DSA") modes,
//!   probably with a context string as in FIPS 204 (here: no context, no
//!   pre-hash, the message is hashed as `SHAKE256(r ‖ m)`);
//! - the public key hashed into `HashToPoint` (BUFF transform), the salt
//!   drawn once outside the restart loop, hedged (not purely random)
//!   signing;
//! - signing arithmetic: NIST plans (pqc-forum, "New plan for FN-DSA",
//!   2026-09-28) to specify only fixed-point arithmetic (32.32 in key
//!   generation, 64.64 in signing) instead of binary64, with one approved
//!   signing procedure checked by exact KATs, further ones possibly in later
//!   Special Publications, and extra checks in key generation; signatures would then differ from these, while verification
//!   (integer only) would not be affected by that change;
//! - encodings: header bytes, salt length (40 bytes here), padded or
//!   unpadded signatures, private key format (the IETF draft
//!   `draft-ietf-lamps-fn-dsa-certificates-00` plans a 32-byte seed; here,
//!   Falcon's `f ‖ g ‖ F` encoding and a 48-byte key generation seed).
//!
//! # Formats (specification §3.11)
//!
//! - public key: header `0x00 + logn`, then `h` over 14 bits per
//!   coefficient (897 / 1793 bytes);
//! - private key: header `0x50 + logn`, then `f, g` (6 / 5 bits) and `F`
//!   (8 bits), signed fixed-width (1281 / 2305 bytes); `G` is recomputed;
//! - signature: header `0x30 + logn` (compressed format), 40-byte salt,
//!   compressed `s₂`, zero padding to the fixed size (666 / 1280 bytes).
//!   Only this padded format is accepted (no unpadded or uncompressed
//!   variant): one encoding per signature.
//!
//! # Constant time
//!
//! Key generation and signing never use the hardware FPU: floating-point
//! values are emulated with integers (module `fpr`), the Gaussian samplers scan
//! their whole tables, and the remaining loops are those of the reference
//! (rejection loops whose iteration count is independent of the secret).
//! Verification and `HashToPoint` handle public data only. dudect probes:
//! `ct_probes` below (`scripts/ct-audit.sh`).
//!
//! # Provenance and licence
//!
//! Transcription of the Falcon reference implementation (Thomas Pornin),
//! distributed under the MIT licence:
//!
//! > Copyright (c) 2017-2019 Falcon Project
//! >
//! > Permission is hereby granted, free of charge, to any person obtaining
//! > a copy of this software and associated documentation files (the
//! > "Software"), to deal in the Software without restriction, including
//! > without limitation the rights to use, copy, modify, merge, publish,
//! > distribute, sublicense, and/or sell copies of the Software, and to
//! > permit persons to whom the Software is furnished to do so, subject to
//! > the following conditions:
//! >
//! > The above copyright notice and this permission notice shall be
//! > included in all copies or substantial portions of the Software.
//! >
//! > THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
//! > EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
//! > MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
//! > IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
//! > CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
//! > TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
//! > SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
//!
//! Validation: `tests::kat_*` (official round-3 KAT, deterministic subset
//! reproduced through the NIST CTR_DRBG), `tests/pqc_fndsa.rs` (API,
//! tampering, strict decoding).

mod codec;
mod fft;
mod fpr;
mod keygen;
mod prng;
mod sign;
mod tables;
mod vrfy;

use crate::Error;
use crate::digest::{Shake256, XofReader};
use crate::secret::SecretBytes;
use crate::sys::zeroize;

/// Modulus `q = 12289`.
const Q: u32 = 12289;
/// Salt length (bytes).
const NONCE_LEN: usize = 40;
/// Key generation seed length (bytes) used by [`FnDsaPrivateKey::generate`]
/// (the reference's NIST wrapper).
pub const FNDSA_SEED_LEN: usize = 48;

/// Bounds-checked read (`0` / default out of range: never reached, a
/// debug assertion guards it in tests).
#[inline]
fn rd<T: Copy + Default>(s: &[T], i: usize) -> T {
    debug_assert!(i < s.len(), "fndsa: read out of range");
    s.get(i).copied().unwrap_or_default()
}

/// Bounds-checked write (ignored out of range: never reached, a debug
/// assertion guards it in tests).
#[inline]
fn wr<T>(s: &mut [T], i: usize, v: T) {
    debug_assert!(i < s.len(), "fndsa: write out of range");
    if let Some(x) = s.get_mut(i) {
        *x = v;
    }
}

/// Parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FnDsaParams {
    /// FN-DSA-512 (Falcon-512, NIST category 1).
    FnDsa512,
    /// FN-DSA-1024 (Falcon-1024, NIST category 5).
    FnDsa1024,
}

impl FnDsaParams {
    /// Name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FnDsa512 => "FN-DSA-512",
            Self::FnDsa1024 => "FN-DSA-1024",
        }
    }

    /// `log₂ n`.
    const fn logn(self) -> u32 {
        match self {
            Self::FnDsa512 => 9,
            Self::FnDsa1024 => 10,
        }
    }

    /// Degree `n`.
    const fn n(self) -> usize {
        1 << self.logn()
    }

    /// Bits per coefficient of `f, g` in the private key.
    const fn fg_bits(self) -> u32 {
        match self {
            Self::FnDsa512 => 6,
            Self::FnDsa1024 => 5,
        }
    }

    /// Public key size (bytes).
    #[must_use]
    pub const fn pk_len(self) -> usize {
        1 + (14 * self.n()).div_ceil(8)
    }

    /// Private key size (bytes).
    #[must_use]
    pub const fn sk_len(self) -> usize {
        1 + 2 * (self.fg_bits() as usize * self.n()).div_ceil(8) + self.n()
    }

    /// Signature size (bytes, padded format).
    #[must_use]
    pub const fn sig_len(self) -> usize {
        match self {
            Self::FnDsa512 => 666,
            Self::FnDsa1024 => 1280,
        }
    }
}

/// `HashToPoint(r ‖ m)`.
fn hash_message(nonce: &[u8], msg: &[u8], n: usize) -> Vec<u16> {
    let mut sh = Shake256::new();
    sh.update(nonce);
    sh.update(msg);
    let mut xof = sh.finalize_xof();
    let mut hm = vec![0u16; n];
    vrfy::hash_to_point(&mut xof, &mut hm);
    hm
}

/// SHAKE256 stream seeded with `seed` (the reference's
/// `inner_shake256_init / inject / flip`).
fn shake_stream(seed: &[u8]) -> XofReader<136> {
    let mut sh = Shake256::new();
    sh.update(seed);
    sh.finalize_xof()
}

// ---------------------------------------------------------------------------
// Public key
// ---------------------------------------------------------------------------

/// FN-DSA public key.
#[derive(Clone)]
pub struct FnDsaPublicKey {
    /// Parameter set.
    params: FnDsaParams,
    /// Encoding (header + `h`).
    pk: Vec<u8>,
    /// `h` in NTT Montgomery form.
    h_ntt: Vec<u16>,
}

impl PartialEq for FnDsaPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.params == other.params && self.pk == other.pk
    }
}

impl Eq for FnDsaPublicKey {}

impl FnDsaPublicKey {
    /// Parameter set.
    #[must_use]
    pub fn params(&self) -> FnDsaParams {
        self.params
    }

    /// Imports an encoded public key (strict: size, header `0x00 + logn`,
    /// every coefficient `< q`, padding bits zero).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] for a wrong size, [`Error::InvalidInput`]
    /// for a malformed encoding.
    pub fn from_bytes(params: FnDsaParams, pk: &[u8]) -> Result<Self, Error> {
        if pk.len() != params.pk_len() {
            return Err(Error::InvalidLength);
        }
        let (hdr, body) = pk.split_first().ok_or(Error::InvalidLength)?;
        if u32::from(*hdr) != params.logn() {
            return Err(Error::InvalidInput);
        }
        let mut h = vec![0u16; params.n()];
        codec::modq_decode(&mut h, body).ok_or(Error::InvalidInput)?;
        Ok(Self::from_h(params, pk.to_vec(), h))
    }

    /// Key from its encoding and decoded `h`.
    fn from_h(params: FnDsaParams, pk: Vec<u8>, mut h: Vec<u16>) -> Self {
        vrfy::to_ntt_monty(&mut h, params.logn());
        Self {
            params,
            pk,
            h_ntt: h,
        }
    }

    /// Key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.pk
    }

    /// Verifies a signature (padded compressed format, exact size).
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] if the signature is malformed or
    /// invalid.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        crate::selftest::gate(crate::selftest::Family::FnDsa)?;
        if self.verify_inner(msg, sig) {
            Ok(())
        } else {
            Err(Error::VerificationFailed)
        }
    }

    /// Decoding and verification.
    fn verify_inner(&self, msg: &[u8], sig: &[u8]) -> bool {
        let p = self.params;
        if sig.len() != p.sig_len() {
            return false;
        }
        let Some((hdr, rest)) = sig.split_first() else {
            return false;
        };
        if u32::from(*hdr) != 0x30 + p.logn() {
            return false;
        }
        let Some((nonce, enc)) = rest.split_at_checked(NONCE_LEN) else {
            return false;
        };
        let mut s2 = vec![0i16; p.n()];
        let Some(used) = codec::comp_decode(&mut s2, enc) else {
            return false;
        };
        // Padding: zero bytes only.
        if enc
            .get(used..)
            .is_none_or(|pad| pad.iter().any(|&b| b != 0))
        {
            return false;
        }
        let hm = hash_message(nonce, msg, p.n());
        vrfy::verify_raw(&hm, &s2, &self.h_ntt, p.logn())
    }
}

impl core::fmt::Debug for FnDsaPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "FnDsaPublicKey({})", self.params.name())
    }
}

// ---------------------------------------------------------------------------
// Private key
// ---------------------------------------------------------------------------

/// Secret polynomials `f, g, F, G`, wiped on drop.
struct Basis {
    /// `f`.
    f: Vec<i8>,
    /// `g`.
    g: Vec<i8>,
    /// `F`.
    ff: Vec<i8>,
    /// `G`.
    gg: Vec<i8>,
}

impl Drop for Basis {
    fn drop(&mut self) {
        zeroize(&mut self.f);
        zeroize(&mut self.g);
        zeroize(&mut self.ff);
        zeroize(&mut self.gg);
    }
}

/// FN-DSA private key.
pub struct FnDsaPrivateKey {
    /// Parameter set.
    params: FnDsaParams,
    /// Encoded private key (protected memory).
    sk: SecretBytes,
    /// Secret basis.
    basis: Basis,
    /// Matching public key.
    public: FnDsaPublicKey,
}

impl FnDsaPrivateKey {
    /// Parameter set.
    #[must_use]
    pub fn params(&self) -> FnDsaParams {
        self.params
    }

    /// Generates a key (random 48-byte seed), with a pairwise consistency
    /// test (sign, then verify).
    ///
    /// # Errors
    ///
    /// Random generator errors; [`Error::SelfTestFailed`] if the PCT fails.
    pub fn generate(params: FnDsaParams) -> Result<Self, Error> {
        crate::selftest::gate(crate::selftest::Family::FnDsa)?;
        let mut seed = crate::secret::SecretArray::<FNDSA_SEED_LEN>::zeroed();
        crate::rand::priv_bytes(seed.expose_secret_mut())?;
        let key = Self::from_seed(params, seed.expose_secret());
        let sig = key.sign(crate::selftest::PCT_MSG)?;
        crate::selftest::pct(
            key.public_key()
                .verify(crate::selftest::PCT_MSG, &sig)
                .is_ok(),
        )?;
        Ok(key)
    }

    /// Deterministic key generation from a seed (Falcon round-3 key
    /// generation driven by `SHAKE256(seed)`, as the reference's NIST
    /// wrapper with a 48-byte seed). Every seed gives a valid key.
    #[must_use]
    pub fn from_seed(params: FnDsaParams, seed: &[u8]) -> Self {
        let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_LARGE }>;
        let mut rng = shake_stream(seed);
        let mut kp = keygen::keygen(&mut rng, params.logn());
        let mut sk = SecretBytes::zeroed(params.sk_len());
        // Cannot fail: sizes are fixed and key generation bounds the
        // coefficients to the encodable ranges.
        let _ = encode_sk(params, &kp.f, &kp.g, &kp.ff, sk.expose_secret_mut());
        let mut pk = vec![0u8; params.pk_len()];
        if let Some((hdr, body)) = pk.split_first_mut() {
            *hdr = params.logn() as u8;
            let _ = codec::modq_encode(body, &kp.h);
        }
        let public = FnDsaPublicKey::from_h(params, pk, core::mem::take(&mut kp.h));
        Self {
            params,
            sk,
            basis: Basis {
                f: core::mem::take(&mut kp.f),
                g: core::mem::take(&mut kp.g),
                ff: core::mem::take(&mut kp.ff),
                gg: core::mem::take(&mut kp.gg),
            },
            public,
        }
    }

    /// Imports an encoded private key (strict: size, header `0x50 + logn`,
    /// minimal values refused, padding bits zero, `f` invertible modulo
    /// `q`, recomputed `G` in range). The public key is derived.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] for a wrong size; [`Error::InvalidInput`] if
    /// the key is malformed or inconsistent.
    pub fn from_bytes(params: FnDsaParams, sk: &[u8]) -> Result<Self, Error> {
        let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_LARGE }>;
        if sk.len() != params.sk_len() {
            return Err(Error::InvalidLength);
        }
        let n = params.n();
        let logn = params.logn();
        let (hdr, body) = sk.split_first().ok_or(Error::InvalidLength)?;
        if u32::from(*hdr) != 0x50 + logn {
            return Err(Error::InvalidInput);
        }
        let fg_len = (params.fg_bits() as usize * n).div_ceil(8);
        let (ef, rest) = body.split_at_checked(fg_len).ok_or(Error::InvalidLength)?;
        let (eg, eff) = rest.split_at_checked(fg_len).ok_or(Error::InvalidLength)?;
        let mut basis = Basis {
            f: vec![0; n],
            g: vec![0; n],
            ff: vec![0; n],
            gg: Vec::new(),
        };
        let ok = codec::trim_i8_decode(&mut basis.f, params.fg_bits(), ef).is_some()
            & codec::trim_i8_decode(&mut basis.g, params.fg_bits(), eg).is_some()
            & codec::trim_i8_decode(&mut basis.ff, 8, eff).is_some();
        if !ok {
            return Err(Error::InvalidInput);
        }
        basis.gg = vrfy::complete_private(&basis.f, &basis.g, &basis.ff, logn)
            .ok_or(Error::InvalidInput)?;
        let h = vrfy::compute_public(&basis.f, &basis.g, logn).ok_or(Error::InvalidInput)?;
        let mut pk = vec![0u8; params.pk_len()];
        if let Some((hdr, body)) = pk.split_first_mut() {
            *hdr = logn as u8;
            codec::modq_encode(body, &h).ok_or(Error::InvalidInput)?;
        }
        Ok(Self {
            params,
            sk: SecretBytes::from_slice(sk),
            basis,
            public: FnDsaPublicKey::from_h(params, pk, h),
        })
    }

    /// Public key.
    #[must_use]
    pub fn public_key(&self) -> &FnDsaPublicKey {
        &self.public
    }

    /// Encoded private key (secret).
    #[must_use]
    pub fn to_bytes(&self) -> SecretBytes {
        self.sk.duplicate()
    }

    /// Signs `msg` (random 40-byte salt, padded compressed format).
    ///
    /// # Errors
    ///
    /// Random generator errors.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_LARGE }>;
        crate::selftest::gate(crate::selftest::Family::FnDsa)?;
        let p = self.params;
        loop {
            let mut nonce = [0u8; NONCE_LEN];
            crate::rand::bytes(&mut nonce)?;
            let mut seed = crate::secret::SecretArray::<48>::zeroed();
            crate::rand::priv_bytes(seed.expose_secret_mut())?;
            let s2 = self.sign_s2(msg, &nonce, seed.expose_secret());
            if let Some(sig) = encode_sig(p, &nonce, &s2) {
                return Ok(sig);
            }
        }
    }

    /// Signs with an explicit salt and sampler seed: `s₂` (the core of
    /// the reference's `crypto_sign`, used by the KAT and the self-test).
    fn sign_s2(&self, msg: &[u8], nonce: &[u8; NONCE_LEN], seed: &[u8]) -> Vec<i16> {
        let p = self.params;
        let hm = hash_message(nonce, msg, p.n());
        let mut rng = shake_stream(seed);
        let b = &self.basis;
        sign::sign_dyn(&mut rng, &b.f, &b.g, &b.ff, &b.gg, &hm, p.logn())
    }

    /// Deterministic signing with explicit salt and seed, padded format
    /// (self-test; `None` in the improbable case where `s₂` does not fit).
    pub(crate) fn sign_with(
        &self,
        msg: &[u8],
        nonce: &[u8; NONCE_LEN],
        seed: &[u8],
    ) -> Option<Vec<u8>> {
        let s2 = self.sign_s2(msg, nonce, seed);
        encode_sig(self.params, nonce, &s2)
    }
}

impl core::fmt::Debug for FnDsaPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "FnDsaPrivateKey({}, ..)", self.params.name())
    }
}

/// Private key encoding `0x50 + logn ‖ f ‖ g ‖ F`.
fn encode_sk(p: FnDsaParams, f: &[i8], g: &[i8], ff: &[i8], out: &mut [u8]) -> Option<()> {
    let fg_len = (p.fg_bits() as usize * p.n()).div_ceil(8);
    let (hdr, body) = out.split_first_mut()?;
    *hdr = 0x50 + p.logn() as u8;
    let (ef, rest) = body.split_at_mut_checked(fg_len)?;
    let (eg, eff) = rest.split_at_mut_checked(fg_len)?;
    codec::trim_i8_encode(ef, f, p.fg_bits())?;
    codec::trim_i8_encode(eg, g, p.fg_bits())?;
    codec::trim_i8_encode(eff, ff, 8)
}

/// Padded signature `0x30 + logn ‖ r ‖ compress(s₂) ‖ 0…`; `None` if
/// `s₂` does not fit (the caller signs again).
fn encode_sig(p: FnDsaParams, nonce: &[u8; NONCE_LEN], s2: &[i16]) -> Option<Vec<u8>> {
    let mut sig = vec![0u8; p.sig_len()];
    let (hdr, rest) = sig.split_first_mut()?;
    *hdr = 0x30 + p.logn() as u8;
    let (r, enc) = rest.split_at_mut_checked(NONCE_LEN)?;
    r.copy_from_slice(nonce);
    codec::comp_encode(enc, s2)?;
    Some(sig)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod ct_probes;
