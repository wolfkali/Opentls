//! `libcrypto` SRP verifier base and `COMP_get_type`, exported for the v1
//! target programs (Apache `mod_ssl`) and refused (decisions.md §1.28):
//! SRP is outside the active core, compression does not exist.
//!
//! Validation: `tests/diff/policy_libssl_v1w1_refused.c`.

use crate::err::{lib, raise, reason};
use crate::ffi;
use core::ffi::{c_char, c_int, c_void};

/// `SRP_ERR_OPEN_FILE`.
const SRP_ERR_OPEN_FILE: c_int = 3;

/// `SRP_VBASE_new`: null (SRP not provided).
#[unsafe(no_mangle)]
pub extern "C" fn SRP_VBASE_new(_seed_key: *mut c_char) -> *mut c_void {
    ffi::guard(core::ptr::null_mut(), || {
        raise!(
            lib::CRYPTO,
            reason::UNSUPPORTED,
            c"SRP_VBASE_new",
            "SRP is not provided by OpenTLS (outside the supported algorithm set)"
        );
        core::ptr::null_mut()
    })
}

/// `SRP_VBASE_free`: nothing to free (no base can exist).
#[unsafe(no_mangle)]
pub extern "C" fn SRP_VBASE_free(_vb: *mut c_void) {
    ffi::guard((), || ());
}

/// `SRP_VBASE_init`: `SRP_ERR_OPEN_FILE`.
#[unsafe(no_mangle)]
pub extern "C" fn SRP_VBASE_init(_vb: *mut c_void, _file: *mut c_char) -> c_int {
    ffi::guard(SRP_ERR_OPEN_FILE, || SRP_ERR_OPEN_FILE)
}

/// `SRP_VBASE_get1_by_user`: null.
#[unsafe(no_mangle)]
pub extern "C" fn SRP_VBASE_get1_by_user(_vb: *mut c_void, _user: *mut c_char) -> *mut c_void {
    ffi::guard(core::ptr::null_mut(), core::ptr::null_mut)
}

/// `SRP_user_pwd_free`: nothing to free.
#[unsafe(no_mangle)]
pub extern "C" fn SRP_user_pwd_free(_u: *mut c_void) {
    ffi::guard((), || ());
}

/// `COMP_get_type`: `NID_undef` (no compression method exists).
#[unsafe(no_mangle)]
pub extern "C" fn COMP_get_type(_m: *const c_void) -> c_int {
    ffi::guard(0, || 0)
}
