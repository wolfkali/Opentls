//! `PKCS12` through the C ABI: `d2i_PKCS12`, re-encoding,
//! `PKCS12_mac_present`, `PKCS12_verify_mac` (fixed password, first input
//! bytes as password, empty password) and `PKCS12_parse` with every output
//! and with partial outputs. On failure, `PKCS12_parse` must leave no
//! object to the caller (OpenSSL's contract: `*pkey`, `*cert` null, `*ca`
//! untouched).
//!
//! The C ABI uses the default PBKDF2 bounds of `formats_store` (millions of
//! iterations per file), which a mutated iteration count reaches: an input
//! whose derivations exceed a low bound (checked first through
//! `formats_store` with the same password) only goes through the cheap
//! calls.
#![no_main]

#[path = "compat_common.rs"]
mod common;

use std::ffi::{c_char, c_int, c_long};
use std::ptr::{null, null_mut};

use formats_store::pkcs5::DecryptLimits;
use formats_store::pkcs12::{self, ParseOptions};
use libfuzzer_sys::fuzz_target;
use opentls_crypto::{err, mem, pkcs12 as p12, pkey, stack, x509};

/// Low PBKDF2 bounds for the pre-check.
const LIMITS: DecryptLimits = DecryptLimits {
    max_pbkdf2_iterations: 2048,
    max_total_pbkdf2_iterations: 8192,
};

/// Do the derivations under `pw` stay within [`LIMITS`]?
fn bounded(der: &[u8], pw: &[u8]) -> bool {
    let opts = ParseOptions {
        limits: LIMITS,
        allow_no_mac: true,
    };
    let limit =
        |r: Result<(), formats_store::Error>| !matches!(r, Err(formats_store::Error::KdfLimit));
    limit(pkcs12::verify_mac_only(der, pw, &opts).map(|_| ()))
        && limit(pkcs12::parse(der, pw, &opts).map(|_| ()))
}

/// Frees a stack of certificates.
unsafe fn free_certs(st: *mut stack::Stack) {
    // SAFETY: `st` null or a stack of certificates handed over.
    unsafe {
        for i in 0..stack::OPENSSL_sk_num(st) {
            x509::X509_free(stack::OPENSSL_sk_value(st, i).cast());
        }
        stack::OPENSSL_sk_free(st);
    }
}

/// `PKCS12_parse` with the outputs selected by `mask` (1: key, 2:
/// certificate, 4: other certificates).
unsafe fn parse(o: *mut p12::Pkcs12, pass: *const c_char, mask: u8) {
    // SAFETY: `o` live; outputs are locals, freed here.
    unsafe {
        let (mut k, mut c, mut ca) = (null_mut(), null_mut(), null_mut());
        let pk = if mask & 1 != 0 {
            &raw mut k
        } else {
            null_mut()
        };
        let pc = if mask & 2 != 0 {
            &raw mut c
        } else {
            null_mut()
        };
        let pca = if mask & 4 != 0 {
            &raw mut ca
        } else {
            null_mut()
        };
        if p12::PKCS12_parse(o, pass, pk, pc, pca) != 1 {
            assert!(
                k.is_null() && c.is_null() && ca.is_null(),
                "PKCS12_parse failed but left objects"
            );
        }
        pkey::EVP_PKEY_free(k);
        x509::X509_free(c);
        free_certs(ca);
    }
}

fuzz_target!(|data: &[u8]| {
    common::abort_on_panic();
    let Ok(len) = c_long::try_from(data.len()) else {
        return;
    };
    // SAFETY: `p` points into `data`, readable over `len` bytes; passwords
    // are NUL-terminated locals; every object is freed by its own `*_free`.
    unsafe {
        let mut p = data.as_ptr();
        let o = p12::d2i_PKCS12(null_mut(), &raw mut p, len);
        if o.is_null() {
            err::ERR_clear_error();
            return;
        }
        let consumed = p.offset_from(data.as_ptr()) as usize;
        let der = &data[..consumed];
        let mut out = null_mut();
        let n = p12::i2d_PKCS12(o, &raw mut out);
        assert!(
            n >= 0 && n as usize == consumed,
            "re-encoding differs in length"
        );
        assert_eq!(
            std::slice::from_raw_parts(out, consumed),
            der,
            "re-encoding differs"
        );
        mem::CRYPTO_free(out.cast(), null(), 0);
        let _ = p12::PKCS12_mac_present(o);

        // Passwords: fixed, first bytes of the input (up to a NUL), empty.
        let prefix = common::c_string(&data[..data.len().min(8)]);
        let passwords: [&[u8]; 3] = [b"pw\0", &prefix, b"\0"];
        for pw in passwords {
            let text = &pw[..pw.len() - 1];
            if !bounded(der, text) {
                continue;
            }
            let pass = pw.as_ptr().cast::<c_char>();
            let _ = p12::PKCS12_verify_mac(o, pass, -1);
            let _ = p12::PKCS12_verify_mac(o, pass, c_int::try_from(text.len()).unwrap_or(0));
            if text.is_empty() {
                let _ = p12::PKCS12_verify_mac(o, null(), 0);
                parse(o, null(), 7);
            }
            for mask in [7, 1, 2, 4, 0] {
                parse(o, pass, mask);
            }
        }
        p12::PKCS12_free(o);
        err::ERR_clear_error();
    }
});
