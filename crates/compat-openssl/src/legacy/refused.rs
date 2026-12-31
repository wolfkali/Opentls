//! Functions imported by OpenSSH, **exported and refused** (CLAUDE.md
//! §0.2, decisions.md §1.28): finite-field Diffie-Hellman objects and raw
//! AES blocks.
//!
//! ## `AES_set_encrypt_key` / `AES_encrypt` (raw blocks: ECB)
//!
//! OpenSSH's UMAC (`umac-64`, `umac-128`) derives its keys and its one-time
//! pads from these two functions and **ignores the failure** of
//! `AES_set_encrypt_key`; `AES_encrypt` returns `void`. What `AES_encrypt`
//! writes must therefore be safe for a caller that goes on:
//!
//! - leaving the output untouched would hand back the plaintext (in-place
//!   call) or stale memory;
//! - a constant output (zeros) would give a MAC whose key and pad are known
//!   to everybody: an attacker could forge it;
//! - **fresh random bytes** are neither: the MAC, the keystream or the
//!   derived key depends on a value nobody knows, differs at each call and
//!   never matches the peer's. The connection fails ("Corrupted MAC on
//!   input") and nothing leaks.
//!
//! The output is thus one block of the private random generator, and the
//! refusal is recorded on the error queue. If the generator itself fails,
//! no safe output exists and no error can be returned: the process is
//! aborted (as OpenSSL's `OPENSSL_die`).

use core::ffi::{CStr, c_int, c_uchar, c_void};

use super::{refuse, zero};
use crate::bn::Bignum;
use crate::ffi;

/// Size of `AES_KEY` (`rd_key[60]` and `rounds`).
const AES_KEY_LEN: usize = 244;
/// AES block size.
const AES_BLOCK: usize = 16;

/// Aborts the process when dropped: held by [`AES_encrypt`] until the output
/// is safe, so that neither an early return nor a panic leaves it untouched.
struct AbortOnDrop;

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        std::process::abort();
    }
}

/// Records the refusal of raw AES blocks.
fn refuse_aes(func: &CStr) {
    refuse(func, "AES-128-ECB");
}

/// `AES_set_encrypt_key`: refused, -1 (as for a null key); the schedule is
/// zeroed.
///
/// # Safety
///
/// `key`: null or a writable `AES_KEY`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AES_set_encrypt_key(
    _user_key: *const c_uchar,
    _bits: c_int,
    key: *mut c_void,
) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: `key`: null or `AES_KEY_LEN` writable bytes (contract).
        unsafe { zero(key, AES_KEY_LEN) };
        refuse_aes(c"AES_set_encrypt_key");
        -1
    })
}

/// `AES_encrypt`: refused; the output block is filled with fresh random
/// bytes, never the input nor a predictable value (see the module
/// documentation).
///
/// # Safety
///
/// `out`: null or 16 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AES_encrypt(_in: *const c_uchar, out: *mut c_uchar, _key: *const c_void) {
    ffi::guard((), || {
        let pending = AbortOnDrop;
        let mut block = [0u8; AES_BLOCK];
        if crypto_core::rand::priv_bytes(&mut block).is_err() {
            // No safe output: `pending` aborts.
            return;
        }
        // SAFETY: `out`: null (nothing written) or 16 writable bytes
        // (contract).
        unsafe { ffi::write(out, &block) };
        core::mem::forget(pending);
        refuse_aes(c"AES_encrypt");
    });
}

/// `DH_new`: `NULL`, finite-field DH is refused; no `DH` object ever
/// exists.
#[unsafe(no_mangle)]
pub extern "C" fn DH_new() -> *mut c_void {
    ffi::guard(core::ptr::null_mut(), || {
        refuse(c"DH_new", "DH");
        core::ptr::null_mut()
    })
}

/// `DH_set0_pqg`: refused (0); the caller keeps its `BIGNUM`s.
#[unsafe(no_mangle)]
pub extern "C" fn DH_set0_pqg(
    _dh: *mut c_void,
    _p: *mut Bignum,
    _q: *mut Bignum,
    _g: *mut Bignum,
) -> c_int {
    ffi::guard(0, || {
        refuse(c"DH_set0_pqg", "DH");
        0
    })
}

/// `DH_set0_key`: refused (0); the caller keeps its `BIGNUM`s.
#[unsafe(no_mangle)]
pub extern "C" fn DH_set0_key(
    _dh: *mut c_void,
    _pub_key: *mut Bignum,
    _priv_key: *mut Bignum,
) -> c_int {
    ffi::guard(0, || {
        refuse(c"DH_set0_key", "DH");
        0
    })
}

/// `DH_get0_pqg`: refused, outputs set to `NULL`.
///
/// # Safety
///
/// `p`, `q`, `g`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn DH_get0_pqg(
    _dh: *const c_void,
    p: *mut *const Bignum,
    q: *mut *const Bignum,
    g: *mut *const Bignum,
) {
    ffi::guard((), || {
        for out in [p, q, g] {
            // SAFETY: null or writable (contract).
            unsafe { ffi::set(out, core::ptr::null()) };
        }
        refuse(c"DH_get0_pqg", "DH");
    });
}

/// `DH_get0_key`: refused, outputs set to `NULL`.
///
/// # Safety
///
/// `pub_key`, `priv_key`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn DH_get0_key(
    _dh: *const c_void,
    pub_key: *mut *const Bignum,
    priv_key: *mut *const Bignum,
) {
    ffi::guard((), || {
        for out in [pub_key, priv_key] {
            // SAFETY: null or writable (contract).
            unsafe { ffi::set(out, core::ptr::null()) };
        }
        refuse(c"DH_get0_key", "DH");
    });
}

#[cfg(test)]
#[allow(
    clippy::multiple_unsafe_ops_per_block,
    clippy::undocumented_unsafe_blocks
)]
mod tests {
    use super::*;

    #[test]
    fn aes_blocks_are_unpredictable() {
        unsafe {
            let mut ks = [0xAAu8; AES_KEY_LEN];
            assert_eq!(
                AES_set_encrypt_key([7; 16].as_ptr(), 128, ks.as_mut_ptr().cast()),
                -1
            );
            assert_eq!(ks, [0; AES_KEY_LEN]);
            let msg = [0x11u8; 16];
            let (mut a, mut b) = (msg, [0u8; 16]);
            // In place, then out of place: never the input, never a constant.
            AES_encrypt(a.as_ptr(), a.as_mut_ptr(), ks.as_ptr().cast());
            AES_encrypt(msg.as_ptr(), b.as_mut_ptr(), ks.as_ptr().cast());
            assert_ne!(a, msg);
            assert_ne!(b, msg);
            assert_ne!(b, [0; 16]);
            assert_ne!(a, b);
            AES_encrypt(msg.as_ptr(), core::ptr::null_mut(), core::ptr::null());
            assert!(crate::err::peek_code().is_some());
            crate::err::clear();
        }
    }
}
