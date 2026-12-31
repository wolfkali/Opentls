//! `CONF` objects without content (`NCONF_new`, `NCONF_free`).
//!
//! The configuration parser is removed (decisions.md §1.12: `conf`). What a
//! program may still need is the empty object: HAProxy
//! (`generate-certificates`) creates one with `NCONF_new(NULL)` and passes
//! it to `X509V3_EXT_nconf`, whose OpenTLS version never reads it. No
//! function loads, sets or reads a section: `NCONF_load`,
//! `NCONF_get_string`… are not exported. A custom `CONF_METHOD` (an
//! application parser) is refused with an explicit error.
//!
//! Validation: `tests/diff/libcrypto_haproxy.c`,
//! `tests/diff/policy_haproxy.c`.

use core::ffi::{c_int, c_void};

use crate::err::{raise, reason};
use crate::ffi;

/// `ERR_LIB_CONF`.
const LIB_CONF: c_int = 14;

/// `CONF`: always empty.
pub struct Conf {
    /// Gives the object a size (distinct addresses, as allocated objects).
    _opaque: u8,
}

/// `NCONF_new`: empty configuration; `NULL` for a non-null method (no
/// configuration parser in OpenTLS).
#[unsafe(no_mangle)]
pub extern "C" fn NCONF_new(meth: *mut c_void) -> *mut Conf {
    ffi::guard(core::ptr::null_mut(), || {
        if !meth.is_null() {
            raise!(
                LIB_CONF,
                reason::UNSUPPORTED,
                c"NCONF_new",
                "configuration files are not provided by OpenTLS (CONF_METHOD refused)"
            );
            return core::ptr::null_mut();
        }
        ffi::into_raw(Conf { _opaque: 0 })
    })
}

/// `NCONF_free` (null: nothing).
///
/// # Safety
///
/// `conf`: null or from [`NCONF_new`], not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NCONF_free(conf: *mut Conf) {
    // SAFETY: (a)–(b) null or allocated by `NCONF_new`, not yet freed
    // (contract); (c) ownership handed over.
    ffi::guard((), || unsafe { ffi::free(conf) });
}
