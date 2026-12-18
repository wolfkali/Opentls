//! PEM readers through the C ABI (`PEM_read_bio_X509`,
//! `PEM_read_bio_PrivateKey`, `PEM_read_bio_PUBKEY`), one memory BIO each.
#![no_main]

#[path = "compat_common.rs"]
mod common;

use opentls_crypto::{bio, pem, pkey, x509};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    common::abort_on_panic();
    let Ok(len) = std::ffi::c_int::try_from(data.len()) else { return };
    // SAFETY: memory BIOs over `data` (read only, alive during the calls);
    // every object is freed by its own `*_free`.
    unsafe {
        let b = bio::BIO_new_mem_buf(data.as_ptr().cast(), len);
        x509::X509_free(x509::PEM_read_bio_X509(b, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()));
        bio::BIO_free(b);
        let b = bio::BIO_new_mem_buf(data.as_ptr().cast(), len);
        pkey::EVP_PKEY_free(pem::PEM_read_bio_PrivateKey(b, std::ptr::null_mut(), None, std::ptr::null_mut()));
        bio::BIO_free(b);
        let b = bio::BIO_new_mem_buf(data.as_ptr().cast(), len);
        pkey::EVP_PKEY_free(pem::PEM_read_bio_PUBKEY(b, std::ptr::null_mut(), None, std::ptr::null_mut()));
        bio::BIO_free(b);
        opentls_crypto::err::ERR_clear_error();
    }
});
