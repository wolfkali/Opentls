//! `OSSL_PARAM` decoding: arrays built from the input (known key, type,
//! arbitrary value and size) given to AES-GCM, HMAC and HKDF contexts.
#![no_main]

#[path = "compat_common.rs"]
mod common;

use opentls_crypto::params::{self, OsslParam};
use opentls_crypto::{cipher, evp_kdf, mac};
use libfuzzer_sys::fuzz_target;

const KEYS: [&[u8]; 12] = [
    b"ivlen\0", b"taglen\0", b"tag\0", b"tlsaad\0", b"digest\0", b"key\0", b"salt\0",
    b"info\0", b"mode\0", b"properties\0", b"size\0", b"padding\0",
];

fuzz_target!(|data: &[u8]| {
    common::abort_on_panic();
    // Records: [key index, type, length, value…].
    let mut values: Vec<Vec<u8>> = Vec::new();
    let mut rest = data;
    let mut specs = Vec::new();
    while let [k, t, l, tail @ ..] = rest {
        let n = usize::from(*l).min(tail.len());
        values.push(tail[..n].to_vec());
        specs.push((usize::from(*k) % KEYS.len(), *t % 4));
        rest = &tail[n..];
        if specs.len() == 8 {
            break;
        }
    }
    // SAFETY: keys are static NUL-terminated strings; values live in
    // `values` (not moved after this point) for the whole calls; contexts
    // are freed by their own `*_free`.
    unsafe {
        let mut ps: Vec<OsslParam> = specs
            .iter()
            .zip(values.iter_mut())
            .map(|(&(k, t), v)| {
                let key = KEYS[k].as_ptr().cast();
                match t {
                    0 => params::OSSL_PARAM_construct_BN(key, v.as_mut_ptr(), v.len()),
                    1 => params::OSSL_PARAM_construct_octet_string(key, v.as_mut_ptr().cast(), v.len()),
                    2 => {
                        v.push(0);
                        params::OSSL_PARAM_construct_utf8_string(key, v.as_mut_ptr().cast(), v.len() - 1)
                    }
                    _ => params::OSSL_PARAM_construct_octet_string(key, std::ptr::null_mut(), v.len()),
                }
            })
            .collect();
        ps.push(params::OSSL_PARAM_construct_end());

        let c = cipher::EVP_CIPHER_CTX_new();
        let key = [7u8; 32];
        let iv = [9u8; 12];
        cipher::EVP_EncryptInit_ex(c, cipher::EVP_aes_256_gcm(), std::ptr::null_mut(), key.as_ptr(), iv.as_ptr());
        cipher::EVP_CIPHER_CTX_set_params(c, ps.as_ptr());
        cipher::EVP_CIPHER_CTX_free(c);

        let m = mac::EVP_MAC_fetch(std::ptr::null_mut(), c"HMAC".as_ptr(), std::ptr::null());
        let mc = mac::EVP_MAC_CTX_new(m);
        mac::EVP_MAC_CTX_set_params(mc, ps.as_ptr());
        mac::EVP_MAC_CTX_free(mc);
        mac::EVP_MAC_free(m);

        let k = evp_kdf::EVP_KDF_fetch(std::ptr::null_mut(), c"HKDF".as_ptr(), std::ptr::null());
        let kc = evp_kdf::EVP_KDF_CTX_new(k);
        evp_kdf::EVP_KDF_CTX_set_params(kc, ps.as_ptr());
        evp_kdf::EVP_KDF_CTX_free(kc);
        evp_kdf::EVP_KDF_free(k);
        opentls_crypto::err::ERR_clear_error();
    }
});
