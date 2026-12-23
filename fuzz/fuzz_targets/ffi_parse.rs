//! Parsing entry points of the native C ABI (`opentls-ffi`,
//! decisions.md §1.34): certificate from PEM and DER, trust store PEM
//! bundle, identity from PEM (plain and password-protected key), each fed
//! the input; then every accessor of a parsed certificate. The first byte
//! splits the rest into chain and key for the identity calls.
#![no_main]

#[path = "compat_common.rs"]
mod common;

use libfuzzer_sys::fuzz_target;
use opentls_ffi::{buffer, pki};
use std::ptr::null_mut;

fuzz_target!(|data: &[u8]| {
    common::abort_on_panic();
    let split = data.first().map_or(0, |&b| usize::from(b)).min(data.len());
    let (chain, key) = data.split_at(split);
    // SAFETY: every pointer is a live local slice or a handle just returned
    // by the library; each handle is freed once by its own `*_free`.
    unsafe {
        for parse in [pki::otls_certificate_from_pem, pki::otls_certificate_from_der] {
            let mut c = null_mut();
            if parse(data.as_ptr(), data.len(), &mut c) == 0 {
                let mut b = null_mut();
                for get in [
                    pki::otls_certificate_to_pem,
                    pki::otls_certificate_to_der,
                    pki::otls_certificate_subject,
                    pki::otls_certificate_issuer,
                    pki::otls_certificate_serial_hex,
                ] {
                    get(c, &mut b);
                    buffer::otls_buffer_free(b);
                    b = null_mut();
                }
                let mut t = 0i64;
                pki::otls_certificate_not_before(c, &mut t);
                pki::otls_certificate_not_after(c, &mut t);
            }
            pki::otls_certificate_free(c);
        }
        let mut s = null_mut();
        pki::otls_trust_store_new(&mut s);
        pki::otls_trust_store_add_pem(s, data.as_ptr(), data.len(), null_mut());
        pki::otls_trust_store_free(s);
        let mut id = null_mut();
        pki::otls_identity_from_pem(chain.as_ptr(), chain.len(), key.as_ptr(), key.len(), &mut id);
        pki::otls_identity_free(id);
        let mut id = null_mut();
        pki::otls_identity_from_pem_with_password(
            chain.as_ptr(), chain.len(), key.as_ptr(), key.len(), b"pw".as_ptr(), 2, &mut id,
        );
        pki::otls_identity_free(id);
    }
});
