//! `d2i_X509` / `d2i_X509_REQ` through the C ABI: no panic, and an accepted
//! certificate re-encodes to the bytes consumed.
#![no_main]

#[path = "compat_common.rs"]
mod common;

use opentls_crypto::{x509, x509_req};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    common::abort_on_panic();
    let Ok(len) = std::ffi::c_long::try_from(data.len()) else { return };
    // SAFETY: `p` points into `data`, readable over `len` bytes; the returned
    // objects are freed by their own `*_free`.
    unsafe {
        let mut p = data.as_ptr();
        let x = x509::d2i_X509(std::ptr::null_mut(), &raw mut p, len);
        if !x.is_null() {
            let used = p.offset_from(data.as_ptr()) as usize;
            let mut out = std::ptr::null_mut();
            let n = x509::i2d_X509(x, &raw mut out);
            assert!(n >= 0 && n as usize == used, "re-encoding differs in length");
            assert_eq!(std::slice::from_raw_parts(out, used), &data[..used], "re-encoding differs");
            opentls_crypto::mem::CRYPTO_free(out.cast(), std::ptr::null(), 0);
            x509::X509_free(x);
        }
        let mut p = data.as_ptr();
        let r = x509_req::d2i_X509_REQ(std::ptr::null_mut(), &raw mut p, len);
        x509_req::X509_REQ_free(r);
        opentls_crypto::err::ERR_clear_error();
    }
});
