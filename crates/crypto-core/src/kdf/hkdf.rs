//! HKDF (RFC 5869 / NIST SP 800-56C), used notably by TLS 1.3.
//!
//! All three OpenSSL modes are covered: `EXTRACT_AND_EXPAND` ([`hkdf`]),
//! `EXTRACT_ONLY` ([`hkdf_extract`]) and `EXPAND_ONLY` ([`hkdf_expand`]).
//!
//! Tests: `tests/mac_kdf.rs` (`hkdf_rfc5869_case1`, `hkdf_matches_openssl`,
//! `kdf_parameter_errors`).

use crate::Error;
use crate::digest::{DigestAlgorithm, MAX_OUTPUT_LEN};
use crate::mac::HmacAny;
use crate::secret::Wiped;
use crate::util::copy_at;

/// HKDF-Extract: `PRK = HMAC(salt, IKM)`. Writes the PRK at the start of
/// `prk` and returns its length (= digest size).
///
/// An empty salt equals an all-zero salt of digest size (HMAC property, per
/// RFC 5869 §2.2).
///
/// # Errors
///
/// [`Error::OutputTooSmall`] if `prk` is too short; [`Error::Unsupported`]
/// for an XOF.
pub fn hkdf_extract(
    alg: DigestAlgorithm,
    salt: &[u8],
    ikm: &[u8],
    prk: &mut [u8],
) -> Result<usize, Error> {
    crate::selftest::gate(crate::selftest::Family::Kdf)?;
    let mut mac = HmacAny::new(alg, salt)?;
    mac.update(ikm);
    mac.finalize_into(prk)
}

/// HKDF-Expand: fills all of `okm` from `prk` and `info`.
///
/// # Errors
///
/// [`Error::InvalidLength`] if `okm` is empty or exceeds `255 × HashLen`
/// bytes; [`Error::Unsupported`] for an XOF.
pub fn hkdf_expand(
    alg: DigestAlgorithm,
    prk: &[u8],
    info: &[u8],
    okm: &mut [u8],
) -> Result<(), Error> {
    crate::selftest::gate(crate::selftest::Family::Kdf)?;
    check_okm(alg, okm)?;
    HkdfPrk::new(alg, prk)?.expand(info, okm)
}

/// Refuses an empty output, one longer than `255 × HashLen`, or an XOF.
fn check_okm(alg: DigestAlgorithm, okm: &[u8]) -> Result<(), Error> {
    let hash_len = alg.output_len();
    if okm.is_empty() || hash_len == 0 || okm.len() > 255 * hash_len {
        return Err(Error::InvalidLength);
    }
    Ok(())
}

/// A PRK keyed once for any number of HKDF-Expand calls: the HMAC state after
/// absorbing `PRK ⊕ ipad` / `PRK ⊕ opad` is kept, each expansion copies it
/// instead of hashing the two pad blocks again. Output identical to
/// [`hkdf_expand`] with the same PRK.
///
/// Used by the TLS 1.3 key schedule, which expands each secret several times
/// (traffic secrets, key, IV, `finished`, …). The keyed state is derived from
/// the secret: wiped on drop (the hash contexts zeroize themselves), never
/// printed, no implicit `Clone` (decisions.md §1.1).
pub struct HkdfPrk {
    /// HMAC keyed with the PRK, never finalized itself.
    keyed: HmacAny,
}

impl HkdfPrk {
    /// Keys HMAC-`alg` with `prk`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for an XOF.
    pub fn new(alg: DigestAlgorithm, prk: &[u8]) -> Result<Self, Error> {
        crate::selftest::gate(crate::selftest::Family::Kdf)?;
        Ok(Self {
            keyed: HmacAny::new(alg, prk)?,
        })
    }

    /// Hash function.
    #[must_use]
    pub fn algorithm(&self) -> DigestAlgorithm {
        self.keyed.algorithm()
    }

    /// Explicit copy of the keyed state.
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self {
            keyed: self.keyed.duplicate(),
        }
    }

    /// HKDF-Expand: fills all of `okm` from this PRK and `info`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `okm` is empty or exceeds
    /// `255 × HashLen` bytes.
    pub fn expand(&self, info: &[u8], okm: &mut [u8]) -> Result<(), Error> {
        let alg = self.algorithm();
        check_okm(alg, okm)?;
        let hash_len = alg.output_len();
        let mut t = Wiped::new([0u8; MAX_OUTPUT_LEN]);
        let mut t_len = 0usize;
        for (i, chunk) in okm.chunks_mut(hash_len).enumerate() {
            let mut mac = self.keyed.duplicate();
            mac.update(t.get(..t_len).unwrap_or(&[]));
            mac.update(info);
            mac.update(&[(i as u8).wrapping_add(1)]);
            t_len = mac.finalize_into(&mut t)?;
            copy_at(chunk, 0, &t);
        }
        Ok(())
    }
}

impl core::fmt::Debug for HkdfPrk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "HkdfPrk<{}> {{ .. }}", self.algorithm().name())
    }
}

/// Full HKDF (extract then expand): fills `okm`.
///
/// # Errors
///
/// See [`hkdf_extract`] and [`hkdf_expand`].
pub fn hkdf(
    alg: DigestAlgorithm,
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    okm: &mut [u8],
) -> Result<(), Error> {
    let mut prk = Wiped::new([0u8; MAX_OUTPUT_LEN]);

    hkdf_extract(alg, salt, ikm, &mut prk)
        .and_then(|n| hkdf_expand(alg, prk.get(..n).unwrap_or(&[]), info, okm))
}
