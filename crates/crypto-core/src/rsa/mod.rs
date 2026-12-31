//! RSA (PKCS #1 v2.2 / RFC 8017, FIPS 186-5): **two-factor** keys,
//! PKCS#1 v1.5 and PSS signatures, OAEP encryption, key generation. Raw
//! operations without padding are internal to the crate. RSASVE and
//! multi-prime RSA are removed (`docs/specs/decisions.md` §1.12): a
//! key with more than two factors is refused on import.
//!
//! # Policy (decisions.md §1.9)
//!
//! - Moduli of **fewer than 2048 bits are refused** everywhere (generation, import,
//!   signing, verification, encryption): [`Error::Prohibited`]. OpenSSL
//!   goes down to 512 bits: deliberate deviation.
//! - **No PKCS#1 v1.5 encryption** (Bleichenbacher, Marvin): only OAEP
//!   is provided.
//! - **SHA-1 unusable**: it is not a `DigestAlgorithm`
//!   (`docs/specs/decisions.md` §1.11), so neither signatures nor OAEP
//!   can use it.
//!
//! # Security
//!
//! - Constant-time private operation (Montgomery, fixed window), with
//!   systematic **blinding** and **verification** of the result with the
//!   public exponent (protection against CRT faults, like OpenSSL).
//! - Secrets wiped on release.
//!
//! Implementation choices (§1.7): structure of BoringSSL's `rsa_impl.c`
//! (CRT + cached blinding + result verification), constant-time OAEP
//! decoding; **exact port of OpenSSL** only for what is
//! observable through the ABI: PSS salt rules (−1 to −4). Generation:
//! FIPS 186-5 B.3.3 (probable primes), `d = e⁻¹ mod λ(n)` with
//! `d > 2^(n/2)` (SP 800-56B), like OpenSSL ≥ 3;
//! λ = lcm(p − 1, q − 1).
//!
//! Validation: `tests/rsa_oracles.rs` (`generated_keys_pass_openssl_check`,
//! `pkcs1v15_signatures_are_identical`, `pss_interoperates`,
//! `oaep_encryption_interoperates`, `rsa_policy_refusals`); constant
//! time: `examples/ct_audit` (section `rsa`).

mod padding;

use crate::util::SliceExt;
use core::fmt;

pub use padding::PssSaltLen;

use crate::Error;
use crate::bigint::{
    self, Monty, bit_len_vartime, from_be_bytes, gcd_odd, inv_mod_pow2, lt_mask, mul_wide,
    random_prime, resized, sub_assign, to_be_bytes,
};
use crate::digest::DigestAlgorithm;
use crate::policy::exception::{self, Exception};
use crate::secret::{KeyLimbs, SecretBuf, SecretBytes, SecretLimbs};
use crate::sys::zeroize;

/// Minimum modulus size accepted for any key (generation, import,
/// use): 2048 bits. OpenSSL goes down to 512; deliberate deviation
/// (decisions.md §1.9), refused with [`Error::Prohibited`].
pub const RSA_MIN_MODULUS_BITS: usize = crate::policy::MIN_RSA_BITS;
/// Maximum number of factors of a key (OpenSSL's `RSA_MAX_PRIME_NUM`).
pub const RSA_MAX_PRIMES: usize = 5;
/// Maximum modulus size (OpenSSL `OPENSSL_RSA_MAX_MODULUS_BITS`).
pub const RSA_MAX_MODULUS_BITS: usize = 16384;
/// Above this modulus size, the public exponent is limited to 64
/// bits (OpenSSL `OPENSSL_RSA_SMALL_MODULUS_BITS`).
pub const RSA_SMALL_MODULUS_BITS: usize = 3072;
/// Default public exponent: 65537.
pub const RSA_DEFAULT_E: u64 = 65537;

/// RSA public key.
#[derive(Clone)]
pub struct RsaPublicKey {
    /// Montgomery context of `n`.
    monty: Monty,
    /// Public exponent `e`.
    e: SecretLimbs,
    /// Size of `n` in bits.
    bits: usize,
}

impl RsaPublicKey {
    /// Builds a public key from `n` and `e` (big-endian).
    ///
    /// # Errors
    ///
    /// - [`Error::Prohibited`] if `n` has fewer than 2048 bits (§1.9);
    /// - [`Error::InvalidInput`] if `n` is even or too large, or if `e` is
    ///   even, ≤ 1, ≥ n, or exceeds 64 bits for a modulus of more than 3072
    ///   bits (rules of `rsa_ossl_public_encrypt`).
    pub fn new(n: &[u8], e: &[u8]) -> Result<Self, Error> {
        let mut nl = SecretLimbs::zeroed(bigint::limbs_for_bits(n.len() * 8).max(1));
        from_be_bytes(n, &mut nl)?;
        let bits = bit_len_vartime(&nl);
        if bits > RSA_MAX_MODULUS_BITS {
            return Err(Error::InvalidInput);
        }
        if bits < RSA_MIN_MODULUS_BITS {
            return Err(crate::policy::prohibited(
                "RSA < 2048 bits",
                crate::policy::SHORT_RSA,
            ));
        }
        let monty = Monty::new(&nl)?;
        let mut el = SecretLimbs::zeroed(bigint::limbs_for_bits(e.len() * 8).max(1));
        from_be_bytes(e, &mut el)?;
        let e_bits = bit_len_vartime(&el);
        let e_odd = el.first().is_some_and(|w| w & 1 == 1);
        if e_bits < 2 || !e_odd || e_bits > bits {
            return Err(Error::InvalidInput);
        }
        if bits > RSA_SMALL_MODULUS_BITS && e_bits > 64 {
            return Err(Error::InvalidInput);
        }
        let e = resized(&el, bigint::limbs_for_bits(e_bits));
        if lt_mask(&e, monty.modulus()) == 0 {
            return Err(Error::InvalidInput);
        }
        Ok(Self { monty, e, bits })
    }

    /// Number of bits of the modulus.
    #[must_use]
    pub fn bits(&self) -> usize {
        self.bits
    }

    /// Estimated security strength, in bits (`EVP_PKEY_get_security_bits`).
    #[must_use]
    pub fn security_bits(&self) -> u16 {
        bigint::ifc_ffc_security_bits(self.bits)
    }

    /// Modulus size in bytes (`RSA_size`).
    #[must_use]
    pub fn size(&self) -> usize {
        self.bits.div_ceil(8)
    }

    /// Modulus `n` in big-endian without leading zeros.
    #[must_use]
    pub fn n(&self) -> Vec<u8> {
        be_minimal(self.monty.modulus())
    }

    /// Public exponent `e` in big-endian without leading zeros.
    #[must_use]
    pub fn e(&self) -> Vec<u8> {
        be_minimal(&self.e)
    }

    /// Loads `input` (at most `size()` bytes) as an integer < n.
    fn load(&self, input: &[u8]) -> Result<SecretLimbs, Error> {
        if input.len() > self.size() {
            return Err(Error::InvalidLength);
        }
        let mut x = SecretLimbs::zeroed(self.monty.len());
        from_be_bytes(input, &mut x)?;
        if lt_mask(&x, self.monty.modulus()) == 0 {
            // "data too large for modulus"
            return Err(Error::InvalidInput);
        }
        Ok(x)
    }

    /// Raw public operation `out ← input^e mod n`, without padding;
    /// `out` is `size()` bytes. **Internal to the crate**: RSA without
    /// padding (`RSA_NO_PADDING`) is never exposed (decisions.md §1.9);
    /// only the complete schemes (PKCS#1 v1.5 signature, PSS, OAEP) are
    /// exposed.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] / [`Error::InvalidInput`] if the input is
    /// too long or ≥ n; [`Error::OutputTooSmall`] if `out` is too short.
    pub(crate) fn raw_public(&self, input: &[u8], out: &mut [u8]) -> Result<(), Error> {
        crate::selftest::gate(crate::selftest::Family::Rsa)?;
        let k = self.size();
        let got = out.len();
        let out = out
            .get_mut(..k)
            .ok_or(Error::OutputTooSmall { needed: k, got })?;
        let x = self.load(input)?;
        let mut y = SecretLimbs::zeroed(self.monty.len());
        self.monty.pow_vartime(&x, &self.e, &mut y);
        to_be_bytes(&y, out)
    }

    /// Verifies an RSASSA-PKCS1-v1_5 signature over the digest `digest`
    /// (DigestInfo of `alg`; `None`: raw data like `pkeyutl
    /// -verify` without a digest).
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] if the signature is invalid.
    pub fn verify_pkcs1v15(
        &self,
        alg: Option<DigestAlgorithm>,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        exception::grant(pkcs1v15_exception(alg));
        self.verify_pkcs1v15_untraced(alg, digest, signature)
    }

    /// [`Self::verify_pkcs1v15`] without the exception trace (pairwise
    /// consistency test).
    fn verify_pkcs1v15_untraced(
        &self,
        alg: Option<DigestAlgorithm>,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        let k = self.size();
        if signature.len() != k {
            return Err(Error::VerificationFailed);
        }
        let mut em = SecretBuf::zeroed(k);
        self.raw_public(signature, &mut em)
            .map_err(|_| Error::VerificationFailed)?;
        let mut expected = SecretBuf::zeroed(k);
        padding::emsa_pkcs1_encode(alg, digest, &mut expected)?;
        if crate::ct::eq(&em, &expected) {
            Ok(())
        } else {
            Err(Error::VerificationFailed)
        }
    }

    /// Recovers the data signed with PKCS#1 v1.5 (type 1)
    /// (`pkeyutl -verifyrecover`).
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] if the encoding is invalid.
    pub fn verify_recover_pkcs1v15(&self, signature: &[u8]) -> Result<Vec<u8>, Error> {
        exception::grant(Exception::RsaPkcs1v15WithoutDigest);
        let mut em = SecretBuf::zeroed(self.size());
        self.raw_public(signature, &mut em)
            .map_err(|_| Error::VerificationFailed)?;
        padding::type1_decode(&em).map(<[u8]>::to_vec)
    }

    /// Verifies an RSASSA-PSS signature.
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] if the signature is invalid.
    pub fn verify_pss(
        &self,
        alg: DigestAlgorithm,
        mgf1: DigestAlgorithm,
        digest: &[u8],
        salt_len: PssSaltLen,
        signature: &[u8],
    ) -> Result<(), Error> {
        if signature.len() != self.size() {
            return Err(Error::VerificationFailed);
        }
        let mut em = SecretBuf::zeroed(self.size());
        self.raw_public(signature, &mut em)
            .map_err(|_| Error::VerificationFailed)?;
        padding::pss_verify(alg, mgf1, digest, salt_len, self.bits, &em).map(|_| ())
    }

    /// Encrypts `msg` with RSAES-OAEP (OpenSSL's default, SHA-1 /
    /// MGF1-SHA-1, is not available: SHA-1 is not a
    /// `DigestAlgorithm`, §1.11).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if the message is too long.
    pub fn encrypt_oaep(
        &self,
        alg: DigestAlgorithm,
        mgf1: DigestAlgorithm,
        label: &[u8],
        msg: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error> {
        let mut em = SecretBuf::zeroed(self.size());
        padding::oaep_encode(alg, mgf1, label, msg, &mut em)?;

        self.raw_public(&em, out)
    }
}

impl fmt::Debug for RsaPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RsaPublicKey({} bits)", self.bits)
    }
}

/// CRT parameters of a private key (secrets wiped on `Drop`).
struct Crt {
    /// Montgomery context of `p`.
    mp: Monty,
    /// Montgomery context of `q`.
    mq: Monty,
    /// Factor `p`.
    p: KeyLimbs,
    /// Factor `q`.
    q: KeyLimbs,
    /// `d mod (p − 1)`.
    dp: KeyLimbs,
    /// `d mod (q − 1)`.
    dq: KeyLimbs,
    /// `q⁻¹ mod p`.
    qinv: KeyLimbs,
}

/// Blinding pair `(r^e, r⁻¹) mod n` (secret).
struct Blinding {
    /// `r^e mod n` (mask applied to the input).
    re: KeyLimbs,
    /// `r⁻¹ mod n` (unmasking of the output).
    rinv: KeyLimbs,
}

/// Two-factor RSA private key (without factors, the private operation is
/// done directly with `d`, like OpenSSL).
///
/// Like OpenSSL's `BN_BLINDING`, the blinding pair is kept and
/// renewed on each use by squaring (`r ← r²`), which avoids
/// one modular inversion per operation. The lock is never waited on:
/// if another thread holds it, a fresh pair is computed.
pub struct RsaPrivateKey {
    /// Associated public key.
    public: RsaPublicKey,
    /// Private exponent `d`.
    d: KeyLimbs,
    /// CRT components, if available.
    crt: Option<Crt>,
    /// Spare blinding pair (taken then put back on each operation; per-key lock, never global).
    blinding: std::sync::Mutex<Option<Blinding>>,
}

/// CRT components in big-endian (`p`, `q`, `dP`, `dQ`, `qInv`).
#[derive(Clone, Copy)]
pub struct RsaCrtComponents<'a> {
    /// First factor.
    pub p: &'a [u8],
    /// Second factor.
    pub q: &'a [u8],
    /// `d mod (p − 1)`.
    pub dp: &'a [u8],
    /// `d mod (q − 1)`.
    pub dq: &'a [u8],
    /// `q⁻¹ mod p`.
    pub qinv: &'a [u8],
}

/// Redacted `Debug`: no factor or private exponent is printed.
impl core::fmt::Debug for RsaCrtComponents<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RsaCrtComponents(..)")
    }
}

/// Input of exact length `len` (modulus size) → secret words.
fn load_exact(bytes: &[u8], len: usize) -> Result<SecretLimbs, Error> {
    let mut v = SecretLimbs::zeroed(len);
    from_be_bytes(bytes, &mut v)?;
    Ok(v)
}

/// Like [`load_exact`], directly in protected memory (long-lived key).
fn load_key(bytes: &[u8], len: usize) -> Result<KeyLimbs, Error> {
    Ok(KeyLimbs::from_slice(&load_exact(bytes, len)?))
}

/// Minimal big-endian encoding (`BN_bn2bin`).
fn be_minimal(a: &[u64]) -> Vec<u8> {
    let bytes = bit_len_vartime(a).div_ceil(8).max(1);
    let mut out = vec![0u8; bytes];
    let _ = to_be_bytes(a, &mut out);
    out
}

/// Exports a secret integer on its minimal length (length revealed,
/// value not) in a container wiped on release.
fn be_secret(a: &[u64]) -> SecretBytes {
    let bytes = bit_len_vartime(a).div_ceil(8).max(1);
    let mut out = SecretBytes::zeroed(bytes);
    let _ = to_be_bytes(a, out.expose_secret_mut());
    out
}

impl RsaPrivateKey {
    /// Builds a private key from its components (big-endian).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] if a component is inconsistent with the
    /// modulus (even factor, excessive size…).
    pub fn new(
        n: &[u8],
        e: &[u8],
        d: &[u8],
        crt: Option<RsaCrtComponents<'_>>,
    ) -> Result<Self, Error> {
        let public = RsaPublicKey::new(n, e)?;
        let len = public.monty.len();
        let d = load_key(d, len)?;
        let crt = match crt {
            None => None,
            Some(c) => {
                let p = load_exact(c.p, len)?;
                let q = load_exact(c.q, len)?;
                let mp = Monty::new(&p)?;
                let mq = Monty::new(&q)?;
                let (lp, lq) = (mp.len(), mq.len());
                let crt = Crt {
                    p: KeyLimbs::resized(&p, lp),
                    q: KeyLimbs::resized(&q, lq),
                    dp: load_key(c.dp, lp)?,
                    dq: load_key(c.dq, lq)?,
                    qinv: load_key(c.qinv, lp)?,
                    mp,
                    mq,
                };
                if lt_mask(&crt.qinv, crt.mp.modulus()) == 0 {
                    return Err(Error::InvalidInput);
                }
                Some(crt)
            }
        };
        Ok(Self {
            public,
            d,
            crt,
            blinding: std::sync::Mutex::new(None),
        })
    }

    /// Associated public key.
    #[must_use]
    pub fn public_key(&self) -> &RsaPublicKey {
        &self.public
    }

    /// Private exponent `d` (big-endian), wiped on release.
    #[must_use]
    pub fn d(&self) -> SecretBytes {
        be_secret(&self.d)
    }

    /// CRT components `(p, q, dP, dQ, qInv)` if present, wiped on
    /// release.
    #[must_use]
    pub fn crt_components(&self) -> Option<[SecretBytes; 5]> {
        self.crt.as_ref().map(|c| {
            [
                be_secret(&c.p),
                be_secret(&c.q),
                be_secret(&c.dp),
                be_secret(&c.dq),
                be_secret(&c.qinv),
            ]
        })
    }

    /// `a·b mod n` (a, b < n).
    fn mul_mod_n(&self, a: &[u64], b: &[u64], out: &mut [u64]) {
        let m = &self.public.monty;
        let mut am = SecretLimbs::zeroed(m.len());
        m.to_mont(a, &mut am);
        m.mul(&am, b, out);
    }

    /// Private exponentiation without blinding (CRT if available).
    fn private_core(&self, c: &[u64], out: &mut [u64]) {
        // Stack of the secret calls wiped on exit (all paths).
        let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_MEDIUM }>;
        let m = &self.public.monty;
        let Some(crt) = &self.crt else {
            m.pow(c, &self.d, out);
            return;
        };
        let (lp, lq) = (crt.mp.len(), crt.mq.len());
        let mut cp = SecretLimbs::zeroed(lp);
        let mut cq = SecretLimbs::zeroed(lq);
        crt.mp.reduce(c, &mut cp);
        crt.mq.reduce(c, &mut cq);
        let mut m1 = SecretLimbs::zeroed(lp);
        let mut m2 = SecretLimbs::zeroed(lq);
        // Interleaved exponentiations modulo p and q (instruction-level
        // parallelism between the two independent chains).
        Monty::pow_pair(
            &crt.mp, &cp, &crt.dp, &mut m1, &crt.mq, &cq, &crt.dq, &mut m2,
        );
        // h = qInv·(m1 − m2) mod p
        let mut m2p = SecretLimbs::zeroed(lp);
        crt.mp.reduce(&m2, &mut m2p);
        crt.mp.sub_mod(&mut m1, &m2p);
        let mut t = SecretLimbs::zeroed(lp);
        crt.mp.to_mont(&m1, &mut t);
        let mut h = SecretLimbs::zeroed(lp);
        crt.mp.mul(&t, &crt.qinv, &mut h);
        // m = m2 + h·q
        let mut wide = SecretLimbs::zeroed(lp + lq + 1);
        mul_wide(&h, &crt.q, &mut wide);
        bigint::add_assign(&mut wide, &m2);
        for (o, w) in out.iter_mut().zip(&wide) {
            *o = *w;
        }
        for v in [
            &mut cp, &mut cq, &mut m1, &mut m2, &mut m2p, &mut t, &mut h, &mut wide,
        ] {
            zeroize(v);
        }
    }

    /// Raw private operation `out ← input^d mod n`, blinded and verified.
    /// **Internal to the crate** (RSA without padding never exposed, §1.9).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] if the input is ≥ n; random generator
    /// errors.
    pub(crate) fn raw_private(&self, input: &[u8], out: &mut [u8]) -> Result<(), Error> {
        crate::selftest::gate(crate::selftest::Family::Rsa)?;
        let k = self.public.size();
        let got = out.len();
        let out = out
            .get_mut(..k)
            .ok_or(Error::OutputTooSmall { needed: k, got })?;
        let c = self.public.load(input)?;
        let m = &self.public.monty;
        let len = m.len();
        // Blinding: c' = c·r^e, with (r^e, r⁻¹) cached.
        let blind = self.take_blinding()?;
        let (re, rinv) = (&blind.re, &blind.rinv);
        let mut cb = SecretLimbs::zeroed(len);
        self.mul_mod_n(&c, re, &mut cb);
        let mut mb = SecretLimbs::zeroed(len);
        self.private_core(&cb, &mut mb);
        // Verification with the public exponent (CRT faults); on a
        // mismatch, recompute without CRT, like OpenSSL.
        let mut check = SecretLimbs::zeroed(len);
        m.pow_vartime(&mb, &self.public.e, &mut check);
        if bigint::eq_mask(&check, &cb) == 0 {
            m.pow(&cb, &self.d, &mut mb);
        }
        let mut res = SecretLimbs::zeroed(len);
        self.mul_mod_n(&mb, rinv, &mut res);
        let rr = to_be_bytes(&res, out);
        self.store_blinding(blind);
        rr
    }

    /// Fresh pair: random invertible r, r^e and r⁻¹.
    fn fresh_blinding(&self) -> Result<Blinding, Error> {
        let m = &self.public.monty;
        let len = m.len();
        let mut r = SecretLimbs::zeroed(len);
        let mut rinv = SecretLimbs::zeroed(len);
        let mut bytes = SecretBuf::zeroed(len * 8 + 8);
        let mut wide = SecretLimbs::zeroed(len + 1);
        loop {
            crate::rand::priv_bytes(&mut bytes)?;
            from_be_bytes(&bytes, &mut wide)?;
            m.reduce(&wide, &mut r);
            if m.inv(&r, &mut rinv) == u64::MAX {
                break;
            }
        }
        let mut re = SecretLimbs::zeroed(len);
        m.pow_vartime(&r, &self.public.e, &mut re);
        Ok(Blinding {
            re: KeyLimbs::from_slice(&re),
            rinv: KeyLimbs::from_slice(&rinv),
        })
    }

    /// Takes the cached pair (or computes one), never waiting.
    fn take_blinding(&self) -> Result<Blinding, Error> {
        let cached = self.blinding.try_lock().ok().and_then(|mut g| g.take());
        match cached {
            Some(b) => Ok(b),
            None => self.fresh_blinding(),
        }
    }

    /// Renews the pair (r ← r²) and puts it back in the cache.
    /// The update is done **in place** in protected memory: no
    /// allocation or system call per operation.
    fn store_blinding(&self, mut b: Blinding) {
        let len = self.public.monty.len();
        let mut t = SecretLimbs::zeroed(len);
        self.mul_mod_n(&b.re, &b.re, &mut t);
        b.re.copy_clamped(&t);
        self.mul_mod_n(&b.rinv, &b.rinv, &mut t);
        b.rinv.copy_clamped(&t);
        if let Ok(mut g) = self.blinding.try_lock() {
            *g = Some(b);
        }
    }

    /// Signs the digest `digest` with RSASSA-PKCS1-v1_5 (deterministic).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if the digest does not match `alg` or
    /// if the modulus is too small.
    pub fn sign_pkcs1v15(
        &self,
        alg: Option<DigestAlgorithm>,
        digest: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error> {
        exception::grant(pkcs1v15_exception(alg));
        self.sign_pkcs1v15_untraced(alg, digest, out)
    }

    /// [`Self::sign_pkcs1v15`] without the exception trace (pairwise
    /// consistency test).
    fn sign_pkcs1v15_untraced(
        &self,
        alg: Option<DigestAlgorithm>,
        digest: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error> {
        let mut em = SecretBuf::zeroed(self.public.size());
        padding::emsa_pkcs1_encode(alg, digest, &mut em)?;
        self.raw_private(&em, out)
    }

    /// Signs the digest `digest` with RSASSA-PSS (random salt).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if the salt length does not fit.
    pub fn sign_pss(
        &self,
        alg: DigestAlgorithm,
        mgf1: DigestAlgorithm,
        digest: &[u8],
        salt_len: PssSaltLen,
        out: &mut [u8],
    ) -> Result<(), Error> {
        let mut em = SecretBuf::zeroed(self.public.size());
        padding::pss_encode(alg, mgf1, digest, salt_len, self.public.bits, &mut em)?;
        self.raw_private(&em, out)
    }

    /// Decrypts with RSAES-OAEP.
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] if decryption fails.
    pub fn decrypt_oaep(
        &self,
        alg: DigestAlgorithm,
        mgf1: DigestAlgorithm,
        label: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let mut em = SecretBuf::zeroed(self.public.size());
        self.raw_private(ciphertext, &mut em)?;

        padding::oaep_decode(alg, mgf1, label, &em, out)
    }

    /// Generates a `bits`-bit key (2048 ..= 16384, [`RSA_MIN_MODULUS_BITS`]
    /// ..= [`RSA_MAX_MODULUS_BITS`]) with public exponent
    /// `e` (odd, ≥ 3; OpenSSL: 65537 by default). Factors of
    /// `⌈bits/2⌉` and `⌊bits/2⌋` bits with the two top bits set, `gcd(e, p−1)
    /// = gcd(e, q−1) = 1`, `|p − q| > 2^(bits/2 − 100)`,
    /// `d = e⁻¹ mod lcm(p−1, q−1)` with `d > 2^(bits/2)` (SP 800-56B), and
    /// `p > q`.
    ///
    /// # Errors
    ///
    /// [`Error::Prohibited`] below 2048 bits (§1.9);
    /// [`Error::InvalidParameter`] above 16384 bits or for a refused exponent.
    pub fn generate(bits: usize, e: &[u8]) -> Result<Self, Error> {
        const PRIMES: usize = 2;
        // Stack of the secret calls wiped on exit (all paths).
        let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_MEDIUM }>;
        crate::selftest::gate(crate::selftest::Family::Rsa)?;
        if bits < RSA_MIN_MODULUS_BITS {
            return Err(crate::policy::prohibited(
                "RSA < 2048 bits",
                crate::policy::SHORT_RSA,
            ));
        }
        if bits > RSA_MAX_MODULUS_BITS {
            return Err(Error::InvalidParameter);
        }
        let mut el = SecretLimbs::zeroed(bigint::limbs_for_bits(e.len() * 8).max(1));
        from_be_bytes(e, &mut el)?;
        let e_bits = bit_len_vartime(&el);
        if e_bits < 2 || el.first().is_none_or(|w| w & 1 == 0) || e_bits >= bits / PRIMES {
            return Err(Error::InvalidParameter);
        }
        let el = resized(&el, bigint::limbs_for_bits(e_bits));
        let me = Monty::new(&el)?;
        let coprime_to_e = |p: &[u64]| {
            let mut pm1 = p.to_vec();
            sub_assign(&mut pm1, &[1]);
            let mut r = SecretLimbs::zeroed(me.len());
            me.reduce(&pm1, &mut r);
            let mut inv = SecretLimbs::zeroed(me.len());
            me.inv(&r, &mut inv) == u64::MAX
        };
        let (quo, rmd) = (bits / PRIMES, bits % PRIMES);
        loop {
            let mut fs: Vec<SecretLimbs> = Vec::with_capacity(PRIMES);
            for i in 0..PRIMES {
                let b = quo + usize::from(i < rmd);
                let f = loop {
                    let f = random_prime(b, coprime_to_e)?;
                    if fs.iter().all(|g| far_apart(g, &f, quo)) {
                        break f;
                    }
                };
                fs.push(f);
            }
            // p > q, like OpenSSL.
            if let [p, q, ..] = fs.as_mut_slice() {
                let len = p.len().max(q.len());
                if lt_mask(&resized(p, len), &resized(q, len)) != 0 {
                    core::mem::swap(p, q);
                }
            }
            if let Some(key) = Self::from_primes(&fs, &el, bits)? {
                key.pairwise_test()?;
                return Ok(key);
            }
        }
    }

    /// PCT (IG 10.3.A): PKCS#1 v1.5 SHA-256 signature then verification.
    ///
    /// # Errors
    ///
    /// [`Error::SelfTestFailed`] (module in error state) on failure.
    fn pairwise_test(&self) -> Result<(), Error> {
        let mut dg = [0u8; 32];
        crate::digest::hash(DigestAlgorithm::Sha256, crate::selftest::PCT_MSG, &mut dg)?;
        let mut sig = vec![0u8; self.public.size()];
        let signed = self.sign_pkcs1v15_untraced(Some(DigestAlgorithm::Sha256), &dg, &mut sig);
        crate::selftest::pct(
            signed.is_ok()
                && self
                    .public
                    .verify_pkcs1v15_untraced(Some(DigestAlgorithm::Sha256), &dg, &sig)
                    .is_ok(),
        )
    }

    /// Assembles a key from its two factors (p > q); `None` if
    /// the modulus does not have exactly `bits` bits, if `d` is too small or if
    /// a coefficient does not exist.
    fn from_primes(fs: &[SecretLimbs], e: &[u64], bits: usize) -> Result<Option<Self>, Error> {
        let len = bigint::limbs_for_bits(bits);
        let [p, q] = fs else {
            return Err(Error::InvalidParameter);
        };
        let n = product(fs);
        if bit_len_vartime(&n) != bits {
            return Ok(None);
        }
        let n = resized(&n, len);
        let minus1 = |f: &[u64]| {
            let mut v = SecretLimbs::from_slice(f);
            sub_assign(&mut v, &[1]);
            v
        };
        // λ = lcm(p − 1, q − 1)
        let lambda = lcm_even(&minus1(p), &minus1(q), len);
        let d = inv_e_mod_even(e, &lambda)?;
        // d > 2^(bits/2)
        if bit_len_vartime(&d) <= bits / 2 {
            return Ok(None);
        }
        let dp = inv_e_mod_even(e, &minus1(p))?;
        let dq = inv_e_mod_even(e, &minus1(q))?;
        let mp = Monty::new(p)?;
        let mq = Monty::new(q)?;
        let mut qmodp = SecretLimbs::zeroed(mp.len());
        mp.reduce(q, &mut qmodp);
        let mut qinv = SecretLimbs::zeroed(mp.len());
        if mp.inv(&qmodp, &mut qinv) == 0 {
            return Ok(None);
        }
        let nmon = Monty::new(&n)?;
        let public = RsaPublicKey {
            monty: nmon,
            e: SecretLimbs::from_slice(e),
            bits,
        };
        Ok(Some(Self {
            blinding: std::sync::Mutex::new(None),
            d: KeyLimbs::resized(&d, len),
            crt: Some(Crt {
                p: KeyLimbs::resized(p, mp.len()),
                q: KeyLimbs::resized(q, mq.len()),
                dp: KeyLimbs::resized(&dp, mp.len()),
                dq: KeyLimbs::resized(&dq, mq.len()),
                qinv: KeyLimbs::from_slice(&qinv),
                mp,
                mq,
            }),
            public,
        }))
    }

    /// Two-factor key from `(n, e, d, p, q)`, the form of OpenSSH
    /// keys (`openssh-key-v1`), which store neither dP nor dQ: these
    /// are recomputed (`e⁻¹ mod (p − 1)`, `e⁻¹ mod (q − 1)`, identical to
    /// `d mod (p − 1)` / `d mod (q − 1)` for a valid `d`), as well as
    /// `qInv`, then the whole key is checked ([`RsaPrivateKey::check`]).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] for inconsistent components; errors
    /// from [`RsaPrivateKey::new`] (minimum size, §1.9).
    pub fn from_factors(n: &[u8], e: &[u8], d: &[u8], p: &[u8], q: &[u8]) -> Result<Self, Error> {
        let public = RsaPublicKey::new(n, e)?;
        let len = public.monty.len();
        let minus1 = |f: &[u64]| {
            let mut v = SecretLimbs::from_slice(f);
            sub_assign(&mut v, &[1]);
            v
        };
        let pl = load_exact(p, len)?;
        let ql = load_exact(q, len)?;
        let mp = Monty::new(&pl)?;
        let dp = inv_e_mod_even(&public.e, &minus1(&pl))?;
        let dq = inv_e_mod_even(&public.e, &minus1(&ql))?;
        let mut qmodp = SecretLimbs::zeroed(mp.len());
        mp.reduce(&ql, &mut qmodp);
        let mut qinv = SecretLimbs::zeroed(mp.len());
        if mp.inv(&qmodp, &mut qinv) == 0 {
            return Err(Error::InvalidInput);
        }
        let (dp, dq, qinv) = (be_secret(&dp), be_secret(&dq), be_secret(&qinv));
        let key = Self::new(
            n,
            e,
            d,
            Some(RsaCrtComponents {
                p,
                q,
                dp: dp.expose_secret(),
                dq: dq.expose_secret(),
                qinv: qinv.expose_secret(),
            }),
        )?;
        key.check()?;
        Ok(key)
    }

    /// Consistency check (`RSA_check_key`): p and q prime, n = p·q,
    /// `d·e ≡ 1 mod lcm(p−1, q−1)`, and consistency of dP, dQ, qInv.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] if the key is inconsistent,
    /// [`Error::Unsupported`] without CRT components.
    pub fn check(&self) -> Result<(), Error> {
        let crt = self.crt.as_ref().ok_or(Error::Unsupported)?;
        let bad = Err(Error::InvalidInput);
        let rounds = bigint::mr_rounds(self.public.bits / 2);
        if !bigint::is_probable_prime(&crt.p, rounds)?
            || !bigint::is_probable_prime(&crt.q, rounds)?
        {
            return bad;
        }
        let fs = [
            SecretLimbs::from_slice(&crt.p),
            SecretLimbs::from_slice(&crt.q),
        ];
        let n = product(&fs);
        let modulus = self.public.monty.modulus();
        if bit_len_vartime(&n) > self.public.bits
            || bigint::eq_mask(&resized(&n, modulus.len()), modulus) == 0
        {
            return bad;
        }
        // e·dᵢ ≡ 1 (mod rᵢ − 1) and d ≡ dᵢ (mod rᵢ − 1) for p and q.
        for (prime, dx) in [(&crt.p, &crt.dp), (&crt.q, &crt.dq)] {
            let mut pm1 = prime.duplicate();
            sub_assign(&mut pm1, &[1]);
            let want = inv_e_mod_even(&self.public.e, &pm1)?;
            let want_d = bigint::mod_any(&self.d, &pm1);
            if bigint::eq_mask(&want, dx) == 0 || bigint::eq_mask(&want_d, dx) == 0 {
                return bad;
            }
        }
        let mut qinv = SecretLimbs::zeroed(crt.mp.len());
        let mut qmodp = SecretLimbs::zeroed(crt.mp.len());
        crt.mp.reduce(&crt.q, &mut qmodp);
        crt.mp.inv(&qmodp, &mut qinv);
        if bigint::eq_mask(&qinv, &crt.qinv) == 0 {
            return bad;
        }
        Ok(())
    }
}

impl fmt::Debug for RsaPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RsaPrivateKey({} bits, ..)", self.public.bits)
    }
}

/// Product `r₁·…·r_k` over the sum of the sizes (no overflow).
fn product(fs: &[SecretLimbs]) -> SecretLimbs {
    let total: usize = fs.iter().map(|f| f.len()).sum();
    let mut acc = SecretLimbs::zeroed(total.max(1));
    if let Some(w) = acc.first_mut() {
        *w = 1;
    }
    for f in fs {
        let mut t = SecretLimbs::zeroed(total + f.len());
        mul_wide(&acc, f, &mut t);
        acc = resized(&t, total.max(1));
    }
    acc
}

/// `lcm(a, b)` for even `a`, `b`, reduced to `len` words: `a·b / gcd(a, b)`
/// by exact division (inverse of the odd part of the GCD modulo
/// `2^w`), without long division.
fn lcm_even(a: &[u64], b: &[u64], len: usize) -> SecretLimbs {
    let mut prod = SecretLimbs::zeroed(a.len() + b.len());
    mul_wide(a, b, &mut prod);
    let (ta, tb) = (trailing_zeros(a), trailing_zeros(b));
    let mut ao = SecretLimbs::from_slice(a);
    let mut bo = SecretLimbs::from_slice(b);
    shr_bits(&mut ao, ta);
    shr_bits(&mut bo, tb);
    // `bingcd` requires y < m: gcd(a, b) = gcd(a mod b, b).
    let ar = resized(&bigint::mod_any(&ao, &bo), bo.len());
    let mut g = SecretLimbs::zeroed(bo.len());
    gcd_odd(&ar, &bo, &mut g);
    shr_bits(&mut prod, ta.min(tb));
    let mut ginv = SecretLimbs::zeroed(prod.len());
    inv_mod_pow2(&g, &mut ginv);
    let mut t = SecretLimbs::zeroed(2 * prod.len());
    mul_wide(&prod, &ginv, &mut t);
    // The quotient is only exact modulo 2^(64·|prod|): high words discarded.
    resized(t.get(..prod.len()).unwrap_or(&[]), len)
}

/// `|p − q| > 2^(bits − 100)` (bits of q); variable time on
/// candidates.
fn far_apart(p: &[u64], q: &[u64], bits: usize) -> bool {
    let len = p.len().max(q.len());
    let (mut a, mut b) = (resized(p, len), resized(q, len));
    if lt_mask(&a, &b) != 0 {
        core::mem::swap(&mut a, &mut b);
    }
    sub_assign(&mut a, &b);
    bits <= 100 || bit_len_vartime(&a) > bits - 100
}

/// Number of trailing zero bits (public value: `p − 1`, `q − 1`).
fn trailing_zeros(a: &[u64]) -> usize {
    let mut n = 0;
    for &w in a {
        if w == 0 {
            n += 64;
        } else {
            return n + w.trailing_zeros() as usize;
        }
    }
    n
}

/// `a ← a >> k` (k public).
fn shr_bits(a: &mut [u64], k: usize) {
    for _ in 0..k {
        bigint::shr1(a, 0);
    }
}

/// `e⁻¹ mod m` for odd public `e` and even (secret) `m`: with
/// `y = m⁻¹ mod e`, `d' = (m·y − 1)/e` (exact division by inverse
/// modulo 2^k) and `d = m − d'`.
fn inv_e_mod_even(e: &[u64], m: &[u64]) -> Result<SecretLimbs, Error> {
    let me = Monty::new(e)?;
    let mut mm = SecretLimbs::zeroed(me.len());
    me.reduce(m, &mut mm);
    let mut y = SecretLimbs::zeroed(me.len());
    if me.inv(&mm, &mut y) == 0 {
        return Err(Error::InvalidParameter);
    }
    let len = m.len();
    let mut t = SecretLimbs::zeroed(len + y.len());
    mul_wide(m, &y, &mut t);
    sub_assign(&mut t, &[1]);
    let mut einv = SecretLimbs::zeroed(len);
    inv_mod_pow2(e, &mut einv);
    let mut q = SecretLimbs::zeroed(2 * len);
    mul_wide(&resized(&t, len), &einv, &mut q);
    let mut d = SecretLimbs::from_slice(m);
    sub_assign(&mut d, q.get(..len).unwrap_or(&[]));
    Ok(d)
}

/// Registry entry for a PKCS#1 v1.5 signature with digest `alg`
/// (`None`: no `DigestInfo`, C ABI only; decisions.md §1.25).
const fn pkcs1v15_exception(alg: Option<DigestAlgorithm>) -> Exception {
    match alg {
        Some(_) => Exception::RsaPkcs1v15Signature,
        None => Exception::RsaPkcs1v15WithoutDigest,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Generated keys: `check` (including d ≡ dᵢ mod rᵢ − 1) over several
    /// draws (`lcm_even` regression: exact quotient kept beyond
    /// its validity width when the GCD of the odd parts is > 1).
    /// After a signature, the stack holds no word of the CRT components nor of
    /// `d`.
    #[test]
    fn private_operation_leaves_no_secret_on_the_stack() {
        let k = RsaPrivateKey::generate(2048, &[1, 0, 1]).unwrap();
        let left = crate::sys::stack_probe::residue(|| {
            let mut sig = [0u8; 256];
            let alg = Some(DigestAlgorithm::Sha256);
            assert!(k.sign_pkcs1v15(alg, &[1; 32], &mut sig).is_ok());
        });
        let crt = k.crt.as_ref().unwrap();
        let found = |w: &[u64]| w.iter().filter(|w| left.contains(w)).count();
        assert_eq!(
            [
                found(crt.mp.modulus()),
                found(crt.mq.modulus()),
                found(&crt.dp),
                found(&crt.dq),
                found(&k.d)
            ],
            [0; 5],
            "words of p, q, dP, dQ, d left on the stack"
        );
    }

    #[test]
    fn generated_keys_are_consistent() {
        for _ in 0..6 {
            let k = RsaPrivateKey::generate(2048, &[1, 0, 1]).unwrap();
            k.check().unwrap();
        }
    }
}

/// *dudect* probes on RSA-OAEP decryption with **chosen** encoded messages
/// (built with the internal raw public operation, which the public API does
/// not expose): the failure causes must be indistinguishable from one
/// another (Manger 2001: first byte `Y ≠ 0` vs a later check), and the
/// separator position (secret plaintext length) must not show. The
/// success / failure bit itself is returned by the API (informational row
/// in `examples/ct_audit.rs`). Ignored by default: `scripts/ct-audit.sh`
/// (release).
#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod ct_probes {
    use super::*;
    use crate::testkit::{Rng, assert_constant_time};
    use std::hint::black_box;

    /// Modulus size (RSA-2048) and SHA-256 digest size.
    const K: usize = 256;
    /// SHA-256 output size.
    const H: usize = 32;
    /// SHA-256 everywhere (digest and MGF1).
    const ALG: DigestAlgorithm = DigestAlgorithm::Sha256;

    /// Shape of a crafted encoded message.
    #[derive(Clone, Copy)]
    enum Em {
        /// Well-formed, message of the given length.
        Valid(usize),
        /// First byte `Y` non-zero, otherwise well-formed (16-byte message).
        YNonZero,
        /// lHash' ≠ lHash (16-byte message).
        BadLHash,
        /// No 0x01 separator (padding all zero).
        NoSeparator,
        /// A byte other than 0x00 / 0x01 in PS (16-byte message).
        BadPadding,
    }

    /// Builds `Y ‖ maskedSeed ‖ maskedDB` (empty label) of the given shape.
    fn craft(shape: Em, r: &mut Rng) -> Vec<u8> {
        let mut db = vec![0u8; K - H - 1];
        crate::digest::hash(ALG, &[], &mut db[..H]).unwrap();
        let mlen = match shape {
            Em::Valid(n) => n,
            Em::NoSeparator => 0,
            _ => 16,
        };
        let dlen = db.len();
        if !matches!(shape, Em::NoSeparator) {
            db[dlen - mlen - 1] = 1;
            for b in &mut db[dlen - mlen..] {
                *b = r.next() as u8;
            }
        }
        match shape {
            Em::BadLHash => db[(r.next() as usize) % H] ^= 0x40,
            Em::BadPadding => db[H + 8] = 0x02,
            _ => {}
        }
        let mut seed = [0u8; H];
        seed.iter_mut().for_each(|b| *b = r.next() as u8);
        padding::mgf1_xor(ALG, &seed, &mut db).unwrap();
        padding::mgf1_xor(ALG, &db, &mut seed).unwrap();
        let mut em = vec![0u8; K];
        if matches!(shape, Em::YNonZero) {
            // 1..=0x7f: still below the modulus (top bit set).
            em[0] = 1 + (r.next() % 0x7f) as u8;
        }
        em[1..=H].copy_from_slice(&seed);
        em[H + 1..].copy_from_slice(&db);
        em
    }

    /// OAEP decoding alone (synthetic EMs, `out` of `out_len` bytes).
    /// `oaep_decode_masked`, not `oaep_decode`: the latter ends with a branch on
    /// the outcome, which is public, and whose cost shows between a valid and an
    /// invalid message depending on where the linker places the code (checked by
    /// neutralising that single branch in a binary that showed it).
    fn decode(label: &str, a: Em, b: Em, out_len: usize) {
        assert_constant_time(
            label,
            200_000,
            1,
            |c, r| craft(if c == 0 { a } else { b }, r),
            |em| {
                let mut out = [0u8; K];
                let out = &mut out[..out_len];
                let _ = black_box(padding::oaep_decode_masked(ALG, ALG, &[], em, out));
            },
        );
    }

    #[test]
    #[ignore = "dudect: scripts/ct-audit.sh"]
    fn ct_rsa_oaep_decode() {
        decode(
            "RSA-OAEP decode: Y ≠ 0 / bad lHash",
            Em::YNonZero,
            Em::BadLHash,
            K,
        );
        decode(
            "RSA-OAEP decode: bad lHash / no separator",
            Em::BadLHash,
            Em::NoSeparator,
            K,
        );
        decode(
            "RSA-OAEP decode: bad lHash / bad PS byte",
            Em::BadLHash,
            Em::BadPadding,
            K,
        );
        decode(
            "RSA-OAEP decode: bad lHash / too long for out",
            Em::BadLHash,
            Em::Valid(64),
            32,
        );
        decode(
            "RSA-OAEP decode: 1 B / 190 B message",
            Em::Valid(1),
            Em::Valid(K - 2 * H - 2),
            K,
        );
        decode(
            "RSA-OAEP decode: 16 B message / bad lHash",
            Em::Valid(16),
            Em::BadLHash,
            K,
        );
    }

    /// Complete decryption (raw private operation included) of crafted EMs.
    fn decrypt(key: &RsaPrivateKey, label: &str, a: Em, b: Em, out_len: usize) {
        assert_constant_time(
            label,
            4_000,
            1,
            |c, r| {
                let em = craft(if c == 0 { a } else { b }, r);
                let mut ct = vec![0u8; K];
                key.public_key().raw_public(&em, &mut ct).unwrap();
                ct
            },
            |ct| {
                let mut out = [0u8; K];
                black_box(
                    key.decrypt_oaep(ALG, ALG, &[], ct, &mut out[..out_len])
                        .is_ok(),
                );
            },
        );
    }

    #[test]
    #[ignore = "dudect: scripts/ct-audit.sh"]
    fn ct_rsa_oaep_decrypt() {
        let key = RsaPrivateKey::generate(2048, &[1, 0, 1]).unwrap();
        decrypt(
            &key,
            "RSA-2048 OAEP decrypt: Y ≠ 0 / bad lHash",
            Em::YNonZero,
            Em::BadLHash,
            K,
        );
        decrypt(
            &key,
            "RSA-2048 OAEP decrypt: bad lHash / no separator",
            Em::BadLHash,
            Em::NoSeparator,
            K,
        );
        decrypt(
            &key,
            "RSA-2048 OAEP decrypt: bad lHash / too long",
            Em::BadLHash,
            Em::Valid(64),
            32,
        );
        decrypt(
            &key,
            "RSA-2048 OAEP decrypt: 1 B / 190 B message",
            Em::Valid(1),
            Em::Valid(K - 2 * H - 2),
            K,
        );
    }
}
