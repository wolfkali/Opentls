//! `d2i_SSL_SESSION` through the C ABI.
#![no_main]

#[path = "compat_common.rs"]
mod common;

use opentls_crypto::ssl::session;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    common::abort_on_panic();
    let Ok(len) = std::ffi::c_long::try_from(data.len()) else { return };
    // SAFETY: `p` points into `data`, readable over `len` bytes; the session
    // is freed by `SSL_SESSION_free`.
    unsafe {
        let mut p = data.as_ptr();
        session::SSL_SESSION_free(session::d2i_SSL_SESSION(std::ptr::null_mut(), &raw mut p, len));
        opentls_crypto::err::ERR_clear_error();
    }
});
