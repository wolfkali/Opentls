//! Randomness (`RAND_bytes`, `RAND_priv_bytes` and their `_ex` variants).
//!
//! Delegated to the two DRBG instances of `crypto_core::rand` (public and
//! private, separated as in OpenSSL). The bytes go through an internal
//! buffer wiped after copying: no mutable slice is created over the
//! caller's memory.
//!
//! `RAND_seed` and `RAND_add` have no effect: the DRBG is fed by the
//! kernel (`getrandom`) and reseeds itself (including after `fork`); a
//! contribution from the caller is neither needed nor taken into account.

use core::ffi::{c_int, c_uint, c_void};

use crate::err::{lib, raise, reason};
use crate::ffi;

/// Size of the chunks produced at a time.
const CHUNK: usize = 4096;

/// Maximum security strength of the DRBGs (bits).
const STRENGTH: c_uint = 256;

/// Requested strength above the DRBG's: same errors as OpenSSL
/// (`insufficient drbg strength`, then `generate error`).
fn too_strong(func: &core::ffi::CStr) -> c_int {
    raise!(lib::PROV, reason::PROV_INSUFFICIENT_DRBG_STRENGTH, func);
    raise!(lib::EVP, reason::EVP_GENERATE_ERROR, func);
    0
}

/// Fills `num` bytes at `buf` with `fill`; 1 on success.
///
/// # Safety
///
/// `buf` must be valid for writes over `num` bytes.
unsafe fn fill_out(
    buf: *mut u8,
    num: usize,
    fill: fn(&mut [u8]) -> Result<(), crypto_core::Error>,
    func: &core::ffi::CStr,
) -> c_int {
    if num == 0 {
        return 1;
    }
    if buf.is_null() {
        raise!(lib::RAND, reason::PASSED_NULL_PARAMETER, func);
        return 0;
    }
    let mut tmp = [0u8; CHUNK];
    let mut done = 0;
    let mut ok = true;
    while done < num {
        let n = (num - done).min(CHUNK);
        let Some(chunk) = tmp.get_mut(..n) else { break };
        if fill(chunk).is_err() {
            ok = false;
            break;
        }
        // SAFETY: `buf` valid over `num` bytes, `done + n ≤ num`.
        unsafe { ffi::write(buf.wrapping_add(done), chunk) };
        done += n;
    }
    // SAFETY: local buffer of `CHUNK` bytes.
    unsafe { crate::mem::OPENSSL_cleanse(tmp.as_mut_ptr().cast(), CHUNK) };
    if !ok {
        raise!(lib::RAND, reason::RAND_GENERATE_ERROR, func);
        return 0;
    }
    1
}

/// `RAND_bytes`: 1 on success, 0 otherwise (`num < 0`: 0 without an error,
/// like OpenSSL).
///
/// # Safety
///
/// `buf` must be valid for writes over `num` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn RAND_bytes(buf: *mut u8, num: c_int) -> c_int {
    ffi::guard(0, || {
        let Ok(num) = usize::try_from(num) else {
            return 0;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `fill_out`.
        unsafe { fill_out(buf, num, crypto_core::rand::bytes, c"RAND_bytes") }
    })
}

/// `RAND_priv_bytes`: like `RAND_bytes`, instance reserved for secrets.
///
/// # Safety
///
/// `buf` must be valid for writes over `num` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn RAND_priv_bytes(buf: *mut u8, num: c_int) -> c_int {
    ffi::guard(0, || {
        let Ok(num) = usize::try_from(num) else {
            return 0;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `fill_out`.
        unsafe { fill_out(buf, num, crypto_core::rand::priv_bytes, c"RAND_priv_bytes") }
    })
}

/// `RAND_bytes_ex`: `ctx` ignored (default context); requested strength
/// at most 256 bits.
///
/// # Safety
///
/// `buf` must be valid for writes over `num` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn RAND_bytes_ex(
    _ctx: *mut c_void,
    buf: *mut u8,
    num: usize,
    strength: c_uint,
) -> c_int {
    ffi::guard(0, || {
        if strength > STRENGTH {
            return too_strong(c"RAND_bytes_ex");
        }
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `fill_out`.
        unsafe { fill_out(buf, num, crypto_core::rand::bytes, c"RAND_bytes_ex") }
    })
}

/// `RAND_priv_bytes_ex`.
///
/// # Safety
///
/// `buf` must be valid for writes over `num` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn RAND_priv_bytes_ex(
    _ctx: *mut c_void,
    buf: *mut u8,
    num: usize,
    strength: c_uint,
) -> c_int {
    ffi::guard(0, || {
        if strength > STRENGTH {
            return too_strong(c"RAND_priv_bytes_ex");
        }
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `fill_out`.
        unsafe {
            fill_out(
                buf,
                num,
                crypto_core::rand::priv_bytes,
                c"RAND_priv_bytes_ex",
            )
        }
    })
}

/// `RAND_status`: 1 (the DRBG seeds itself from the kernel).
#[unsafe(no_mangle)]
pub extern "C" fn RAND_status() -> c_int {
    crate::ffi::guard(0, || 1)
}

/// `RAND_poll`: 1.
#[unsafe(no_mangle)]
pub extern "C" fn RAND_poll() -> c_int {
    crate::ffi::guard(0, || 1)
}

/// `RAND_keep_random_devices_open`: no effect (no device is opened: the DRBG
/// is fed by `getrandom`, usable after a `chroot`).
#[unsafe(no_mangle)]
pub extern "C" fn RAND_keep_random_devices_open(_keep: c_int) {
    crate::ffi::guard((), || {})
}

/// `RAND_seed`: no effect (see the module header).
#[unsafe(no_mangle)]
pub extern "C" fn RAND_seed(_buf: *const c_void, _num: c_int) {
    crate::ffi::guard((), || {})
}

/// `RAND_add`: no effect (see the module header).
#[unsafe(no_mangle)]
pub extern "C" fn RAND_add(_buf: *const c_void, _num: c_int, _randomness: f64) {
    crate::ffi::guard((), || {})
}

#[cfg(test)]
// Tests: sequences of calls to the C API under a single contract (valid
// local buffers), documented per block rather than per call.
#[allow(
    clippy::multiple_unsafe_ops_per_block,
    clippy::undocumented_unsafe_blocks
)]
mod tests {
    use super::*;

    #[test]
    fn rand_bytes_fills_and_rejects_negative() {
        let mut b = [0u8; 10_000];
        // SAFETY: buffer of 10,000 bytes.
        assert_eq!(unsafe { RAND_bytes(b.as_mut_ptr(), 10_000) }, 1);
        assert!(b.iter().any(|&x| x != 0));
        // SAFETY: negative length refused before writing.
        assert_eq!(unsafe { RAND_bytes(b.as_mut_ptr(), -1) }, 0);
        // SAFETY: zero length.
        assert_eq!(unsafe { RAND_priv_bytes(core::ptr::null_mut(), 0) }, 1);
    }
}
