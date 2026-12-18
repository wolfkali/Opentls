//! `d2i_AutoPrivateKey` and `d2i_PUBKEY` through the C ABI.
#![no_main]

#[path = "compat_common.rs"]
mod common;

use opentls_crypto::{pem, pkey};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    common::abort_on_panic();
    let Ok(len) = std::ffi::c_long::try_from(data.len()) else { return };
    // SAFETY: `p` points into `data`, readable over `len` bytes; keys freed
    // by `EVP_PKEY_free`.
    unsafe {
        let mut p = data.as_ptr();
        pkey::EVP_PKEY_free(pem::d2i_AutoPrivateKey(std::ptr::null_mut(), &raw mut p, len));
        let mut p = data.as_ptr();
        pkey::EVP_PKEY_free(pem::d2i_PUBKEY(std::ptr::null_mut(), &raw mut p, len));
        opentls_crypto::err::ERR_clear_error();
    }
});
