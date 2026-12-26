//! Raw keys of the types added by decisions.md §1.36 through the C ABI
//! (`EVP_PKEY_new_raw_public_key_ex` / `_private_key_ex`, then
//! `EVP_DigestVerify` with the rest of the input as signature, and
//! `EVP_PKEY_decapsulate` for the KEMs): composite ML-DSA, LMS / HSS,
//! XMSS, XMSS^MT, FN-DSA, HQC (variable-length parsers of untrusted keys
//! and signatures).
//!
//! Input: type selector, private flag, 2-byte big-endian key length, key,
//! signature or ciphertext.
#![no_main]

#[path = "compat_common.rs"]
mod common;

use libfuzzer_sys::fuzz_target;
use opentls_crypto::{digest, pkey};
use std::ffi::CStr;
use std::ptr::{null, null_mut};

/// Types fuzzed (Classic McEliece keys are 261 KB and more: left out).
const NAMES: &[&CStr] = &[
    c"LMS",
    c"XMSS",
    c"XMSSMT",
    c"FN-DSA-512",
    c"FN-DSA-1024",
    c"MLDSA44-Ed25519-SHA512",
    c"MLDSA65-ECDSA-P256-SHA512",
    c"MLDSA44-RSA2048-PSS-SHA256",
    c"MLDSA87-Ed448-SHAKE256",
    c"HQC-1",
];

fuzz_target!(|data: &[u8]| {
    common::abort_on_panic();
    let [sel, private, h, l, rest @ ..] = data else { return };
    let Some(name) = NAMES.get(usize::from(*sel) % NAMES.len()) else { return };
    let n = usize::from(u16::from_be_bytes([*h, *l])).min(rest.len());
    let (key, tail) = rest.split_at(n);
    // SAFETY: `name` a C string; `key` / `tail` readable over their
    // lengths; every object freed by its own `*_free`.
    unsafe {
        let k = if private & 1 == 1 {
            pkey::EVP_PKEY_new_raw_private_key_ex(
                null_mut(),
                name.as_ptr(),
                null(),
                key.as_ptr(),
                key.len(),
            )
        } else {
            pkey::EVP_PKEY_new_raw_public_key_ex(
                null_mut(),
                name.as_ptr(),
                null(),
                key.as_ptr(),
                key.len(),
            )
        };
        if !k.is_null() {
            let m = digest::EVP_MD_CTX_new();
            if pkey::EVP_DigestVerifyInit_ex(m, null_mut(), null(), null_mut(), null(), k, null())
                == 1
            {
                pkey::EVP_DigestVerify(m, tail.as_ptr(), tail.len(), b"msg".as_ptr(), 3);
            }
            digest::EVP_MD_CTX_free(m);
            let c = pkey::EVP_PKEY_CTX_new_from_pkey(null_mut(), k, null());
            if pkey::EVP_PKEY_decapsulate_init(c, null()) == 1 {
                let mut out = [0u8; 64];
                let mut ol = out.len();
                pkey::EVP_PKEY_decapsulate(c, out.as_mut_ptr(), &raw mut ol, tail.as_ptr(), tail.len());
            }
            pkey::EVP_PKEY_CTX_free(c);
            pkey::EVP_PKEY_free(k);
        }
        opentls_crypto::err::ERR_clear_error();
    }
});
