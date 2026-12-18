//! ECH configuration parsing through the C ABI:
//! `OSSL_ECHSTORE_read_echconfiglist` (Base64 or binary) and
//! `OSSL_ECHSTORE_read_pem`.
#![no_main]

#[path = "compat_common.rs"]
mod common;

use opentls_crypto::{bio, ssl::ech};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    common::abort_on_panic();
    let Ok(len) = std::ffi::c_int::try_from(data.len()) else { return };
    // SAFETY: memory BIOs over `data` (read only, alive during the calls);
    // stores and BIOs freed by their own `*_free`.
    unsafe {
        let es = ech::OSSL_ECHSTORE_new(std::ptr::null_mut(), std::ptr::null());
        let b = bio::BIO_new_mem_buf(data.as_ptr().cast(), len);
        ech::OSSL_ECHSTORE_read_echconfiglist(es, b);
        bio::BIO_free(b);
        let b = bio::BIO_new_mem_buf(data.as_ptr().cast(), len);
        ech::OSSL_ECHSTORE_read_pem(es, b, 1);
        bio::BIO_free(b);
        ech::OSSL_ECHSTORE_free(es);
        opentls_crypto::err::ERR_clear_error();
    }
});
