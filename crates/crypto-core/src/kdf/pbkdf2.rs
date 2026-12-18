//! PBKDF2 (RFC 8018 §5.2 / NIST SP 800-132) with HMAC.
//!
//! The HMAC context is keyed **once** with the password, then cloned on
//! each iteration (no recomputation of `ipad`/`opad`).
//!
//! Tests: `tests/mac_kdf.rs` (`pbkdf2_sha256_known_values`,
//! `pbkdf2_matches_openssl`, `kdf_parameter_errors`).

use crate::Error;
use crate::digest::{DigestAlgorithm, MAX_OUTPUT_LEN};
use crate::mac::HmacAny;
use crate::secret::Wiped;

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
