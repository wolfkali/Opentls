//! AES-KW key wrapping (RFC 3394 / SP 800-38F) and AES-KWP with padding
//! (RFC 5649) — OpenSSL's `id-aesNNN-wrap` / `id-aesNNN-wrap-pad`.
//!
//! Unwrapping checks integrity in constant time and writes no output data
//! on failure.
//!
//! Implementation choices (§1.7): RFC 3394 / 5649; ICV compared in constant
//! time; intermediate buffers wiped. With AES-NI the whole W / W⁻¹ loop runs
//! in `arch::x86_64::aes_ni::kw_wrap` / `kw_unwrap` (round keys and `A` in
//! registers); equality checked by
//! `cipher::aes::batch_tests::cmac_and_keywrap_hardware_match_portable`.
//!
//! *Inverse* variants (OpenSSL's `AES-*-WRAP-INV`, `AES-*-WRAP-PAD-INV`):
//! the forward block function is AES decryption (SP 800-38F §5.1).
//!
//! Validation: `tests/aes_aead.rs` (KW and KWP compared against the Python
//! `cryptography` library, round trip included); `tests/aes_modes.rs`
//! (`inverse_wrap_matches_openssl_evp`: inverse variants against OpenSSL's
//! EVP); RFC 3394 / RFC 5649 KATs in `selftest` (family `KeyWrap`).

use super::Aes;
use crate::Error;
use crate::ct;
use crate::secret::Wiped;
use crate::sys::zeroize;
use crate::util::SliceExt;
use crate::util::copy_at;

/// Default KW IV (RFC 3394 §2.2.3.1).
const KW_IV: [u8; 8] = [0xa6; 8];
/// Prefix of the KWP alternative IV (RFC 5649 §3).
const KWP_PREFIX: [u8; 4] = [0xa6, 0x59, 0x59, 0xa6];

/// "Forward" block function of the wrap: AES encryption, or decryption for
/// the *inverse* variant (allowed by SP 800-38F §5.1; OpenSSL's
/// `AES-*-WRAP-INV`).
fn forward(aes: &Aes, inv: bool, b: &mut [u8; 16]) {
    if inv {
        aes.decrypt_block(b);
    } else {
        aes.encrypt_block(b);
    }
}

/// Inverse block function of [`forward`].
fn backward(aes: &Aes, inv: bool, b: &mut [u8; 16]) {
    forward(aes, !inv, b);
}

/// SP 800-38F algorithm W on `a` (8 bytes) and semiblocks `r`.
fn wrap_core(aes: &Aes, inv: bool, a: &mut [u8; 8], r: &mut [[u8; 8]]) {
    // Hardware path: same loop, keys in registers.
    if aes.kw_hw(inv, false, a, r) {
        return;
    }
    let n = r.len() as u64;
    for j in 0..6u64 {
        for (i, ri) in r.iter_mut().enumerate() {
            let mut b = Wiped::new([0u8; 16]);
            copy_at(&mut b, 0, a);
            copy_at(&mut b, 8, ri);
            forward(aes, inv, &mut b.0);
            let t = n * j + i as u64 + 1;
            copy_at(a, 0, b.get(..8).unwrap_or(&[]));
            for (x, y) in a.iter_mut().zip(t.to_be_bytes()) {
                *x ^= y;
            }
            copy_at(ri, 0, b.get(8..).unwrap_or(&[]));
        }
    }
}

/// Algorithm W⁻¹.
fn unwrap_core(aes: &Aes, inv: bool, a: &mut [u8; 8], r: &mut [[u8; 8]]) {
    // Hardware path: inverse of `wrap_core`'s block function.
    if aes.kw_hw(!inv, true, a, r) {
        return;
    }
    let n = r.len() as u64;
    for j in (0..6u64).rev() {
        for (i, ri) in r.iter_mut().enumerate().rev() {
            let t = n * j + i as u64 + 1;
            for (x, y) in a.iter_mut().zip(t.to_be_bytes()) {
                *x ^= y;
            }
            let mut b = Wiped::new([0u8; 16]);
            copy_at(&mut b, 0, a);
            copy_at(&mut b, 8, ri);
            backward(aes, inv, &mut b.0);
            copy_at(a, 0, b.get(..8).unwrap_or(&[]));
            copy_at(ri, 0, b.get(8..).unwrap_or(&[]));
        }
    }
}

/// AES-KW: wraps `key` (multiple of 8, ≥ 16 bytes) into `out`
/// (`key.len() + 8` bytes).
///
/// # Errors
///
/// [`Error::InvalidLength`] if the lengths are unsuitable.
pub fn aes_key_wrap(aes: &Aes, key: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    aes_key_wrap_with(aes, false, key, out)
}

/// Core of [`aes_key_wrap`] (`inv`: inverse block function variant).
fn aes_key_wrap_with(aes: &Aes, inv: bool, key: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    crate::selftest::gate(crate::selftest::Family::KeyWrap)?;
    if key.len() < 16 || !key.len().is_multiple_of(8) || out.len() < key.len() + 8 {
        return Err(Error::InvalidLength);
    }
    let mut a = KW_IV;
    let (head, body) = out.split_at_mut_clamped(8);
    let body = body.get_mut(..key.len()).unwrap_or(&mut []);
    body.copy_clamped(key);
    wrap_core(aes, inv, &mut a, body.as_chunks_mut::<8>().0);
    head.copy_clamped(&a);
    Ok(key.len() + 8)
}

/// AES-KW: unwraps `wrapped` into `out` (`wrapped.len() − 8` bytes).
///
/// # Errors
///
/// [`Error::VerificationFailed`] if the integrity check fails;
/// [`Error::InvalidLength`] if the lengths are unsuitable.
pub fn aes_key_unwrap(aes: &Aes, wrapped: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    aes_key_unwrap_with(aes, false, wrapped, out)
}

/// Core of [`aes_key_unwrap`] (`inv`: inverse block function variant).
fn aes_key_unwrap_with(
    aes: &Aes,
    inv: bool,
    wrapped: &[u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    crate::selftest::gate(crate::selftest::Family::KeyWrap)?;
    if wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) || out.len() < wrapped.len() - 8 {
        return Err(Error::InvalidLength);
    }
    let n = wrapped.len() - 8;
    let mut a = [0u8; 8];
    copy_at(&mut a, 0, wrapped.get(..8).unwrap_or(&[]));
    let mut r = wrapped.get(8..).unwrap_or(&[]).to_vec();
    unwrap_core(aes, inv, &mut a, r.as_chunks_mut::<8>().0);
    let ok = ct::eq(&a, &KW_IV);
    if ok {
        copy_at(out, 0, &r);
    }
    zeroize(&mut r);
    if ok {
        Ok(n)
    } else {
        Err(Error::VerificationFailed)
    }
}

/// AES-KWP: wraps `key` (1 to 2^32 − 1 bytes) into `out` (length rounded up
/// to a multiple of 8, + 8).
///
/// # Errors
///
/// [`Error::InvalidLength`] if the lengths are unsuitable.
pub fn aes_key_wrap_pad(aes: &Aes, key: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    aes_key_wrap_pad_with(aes, false, key, out)
}

/// Core of [`aes_key_wrap_pad`] (`inv`: inverse block function variant).
fn aes_key_wrap_pad_with(aes: &Aes, inv: bool, key: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    crate::selftest::gate(crate::selftest::Family::KeyWrap)?;
    let padded = key.len().div_ceil(8) * 8;
    if key.is_empty() || key.len() as u64 > u64::from(u32::MAX) || out.len() < padded + 8 {
        return Err(Error::InvalidLength);
    }
    let mut a = [0u8; 8];
    copy_at(&mut a, 0, &KWP_PREFIX);
    copy_at(&mut a, 4, &(key.len() as u32).to_be_bytes());
    let out = out.get_mut(..padded + 8).unwrap_or(&mut []);
    out.fill(0);
    copy_at(out, 8, key);
    if padded == 8 {
        // Single-semiblock case: one direct AES encryption of A ‖ P.
        let mut b = Wiped::new([0u8; 16]);
        copy_at(&mut b, 0, &a);
        copy_at(&mut b, 8, out.get(8..).unwrap_or(&[]));
        forward(aes, inv, &mut b.0);
        copy_at(out, 0, &b);
    } else {
        let (head, body) = out.split_at_mut_clamped(8);
        wrap_core(aes, inv, &mut a, body.as_chunks_mut::<8>().0);
        head.copy_clamped(&a);
    }
    Ok(padded + 8)
}

/// AES-KWP: unwraps `wrapped` into `out`; returns the key length.
///
/// # Errors
///
/// [`Error::VerificationFailed`] if the integrity, the declared length or
/// the padding is invalid.
pub fn aes_key_unwrap_pad(aes: &Aes, wrapped: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    aes_key_unwrap_pad_with(aes, false, wrapped, out)
}

/// Core of [`aes_key_unwrap_pad`] (`inv`: inverse block function variant).
fn aes_key_unwrap_pad_with(
    aes: &Aes,
    inv: bool,
    wrapped: &[u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    crate::selftest::gate(crate::selftest::Family::KeyWrap)?;
    if wrapped.len() < 16 || !wrapped.len().is_multiple_of(8) {
        return Err(Error::InvalidLength);
    }
    let mut a = [0u8; 8];
    let mut r = wrapped.get(8..).unwrap_or(&[]).to_vec();
    if wrapped.len() == 16 {
        let mut b = Wiped::new([0u8; 16]);
        copy_at(&mut b, 0, wrapped);
        backward(aes, inv, &mut b.0);
        copy_at(&mut a, 0, &b);
        copy_at(&mut r, 0, b.get(8..).unwrap_or(&[]));
    } else {
        copy_at(&mut a, 0, wrapped.get(..8).unwrap_or(&[]));
        unwrap_core(aes, inv, &mut a, r.as_chunks_mut::<8>().0);
    }
    let padded = r.len();
    let mut mli_bytes = [0u8; 4];
    copy_at(&mut mli_bytes, 0, a.get(4..).unwrap_or(&[]));
    let mli = u32::from_be_bytes(mli_bytes) as usize;
    // Combined checks, no early exit on content.
    let prefix_ok = ct::eq(a.get(..4).unwrap_or(&[]), &KWP_PREFIX);
    // Branch-free bounds on the declared length (MLI, decrypted hence secret):
    // `padded − 8 < mli ≤ padded` and `mli ≤ out.len()` read from the sign bit
    // of differences (all values < 2⁶²); a `&&` here compiled to a branch
    // (dudect: |t| ≈ 11 between wrong padding and out-of-bounds MLI).
    let (m, pd, ol) = (mli as u64, padded as u64, out.len() as u64);
    let len_bad = (pd.wrapping_sub(m) | (m + 7).wrapping_sub(pd) | ol.wrapping_sub(m)) >> 63;
    let mut pad_acc = 0u8;
    for (i, b) in r.iter().enumerate() {
        let past = ((mli as u64).wrapping_sub(i as u64 + 1) >> 63) as u8;
        pad_acc |= b & past.wrapping_neg();
    }
    let flags = u64::from(!prefix_ok) | len_bad | u64::from(pad_acc);
    let ok = core::hint::black_box(flags) == 0;
    if ok {
        copy_at(out, 0, r.get(..mli).unwrap_or(&[]));
    }
    zeroize(&mut r);
    if ok {
        Ok(mli)
    } else {
        Err(Error::VerificationFailed)
    }
}

/// Inverse variant of AES-KW (OpenSSL's `AES-*-WRAP-INV`): forward block
/// function = AES decryption (SP 800-38F §5.1).
///
/// # Errors
///
/// As [`aes_key_wrap`].
pub fn aes_key_wrap_inv(aes: &Aes, key: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    aes_key_wrap_with(aes, true, key, out)
}

/// Unwrapping for the inverse AES-KW variant.
///
/// # Errors
///
/// As [`aes_key_unwrap`].
pub fn aes_key_unwrap_inv(aes: &Aes, wrapped: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    aes_key_unwrap_with(aes, true, wrapped, out)
}

/// Inverse variant of AES-KWP (OpenSSL's `AES-*-WRAP-PAD-INV`).
///
/// # Errors
///
/// Like [`aes_key_wrap_pad`].
pub fn aes_key_wrap_pad_inv(aes: &Aes, key: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    aes_key_wrap_pad_with(aes, true, key, out)
}

/// Unwrapping for the inverse AES-KWP variant.
///
/// # Errors
///
/// As [`aes_key_unwrap_pad`].
pub fn aes_key_unwrap_pad_inv(aes: &Aes, wrapped: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    aes_key_unwrap_pad_with(aes, true, wrapped, out)
}

#[cfg(test)]
mod proofs {
    /// The branch-free check of the declared length and padding is equivalent
    /// to its naive form, for every MLI (including extremes), every `padded`
    /// and every relevant output size.
    #[test]
    fn proof_kwp_length_check_matches_naive() {
        let mlis = (0u64..80).chain([u64::from(u32::MAX), u64::from(u32::MAX) - 7, 1 << 31]);
        for mli in mlis {
            for padded in (8u64..=64).step_by(8) {
                for ol in [0u64, 1, 7, 8, 16, 33, 64, 1 << 40] {
                    let naive = mli <= padded && mli + 8 > padded && ol >= mli;
                    let bad = (padded.wrapping_sub(mli)
                        | (mli + 7).wrapping_sub(padded)
                        | ol.wrapping_sub(mli))
                        >> 63;
                    assert_eq!(bad == 0, naive, "mli {mli} padded {padded} out {ol}");
                }
            }
            for i in 0u64..80 {
                assert_eq!((mli.wrapping_sub(i + 1) >> 63) == 1, i >= mli);
            }
        }
    }
}
