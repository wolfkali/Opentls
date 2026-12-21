//! Key derivation: `PKCS5_PBKDF2_HMAC`; `EVP_PBE_scrypt` exported refused.
//!
//! The iteration count is the caller's (decisions.md §1.10 only sets the
//! default for containers created by OpenTLS). A null `digest` would mean
//! SHA-1 and `PKCS5_PBKDF2_HMAC_SHA1` imposes SHA-1: both are refused with
//! the policy text (§1.11: SHA-1 only as an identifier).

use core::ffi::{c_char, c_int};

use crate::digest::{self, EvpMd};
use crate::err::{self, lib, raise, reason};
use crate::ffi;

/// OpenSSL function name for an invalid iteration count.
const LOWER_BOUND: &core::ffi::CStr = c"lower_bound_check_passed";

/// `PKCS5_PBKDF2_HMAC`: `keylen` bytes into `out`; 1 on success.
///
/// `pass` null: empty password; `passlen == -1`: `strlen(pass)`.
///
/// # Safety
///
/// `pass` valid over `passlen` bytes (or a C string if `-1`); `salt` over
/// `saltlen` bytes; `out` writable over `keylen` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PKCS5_PBKDF2_HMAC(
    pass: *const c_char,
    passlen: c_int,
    salt: *const u8,
    saltlen: c_int,
    iter: c_int,
    digest: *const EvpMd,
    keylen: c_int,
    out: *mut u8,
) -> c_int {
    ffi::guard(0, || {
        let Some(alg) = digest::algorithm_refusing_sha1(
            digest,
            c"PKCS5_PBKDF2_HMAC",
            "PBKDF2-HMAC-SHA1",
            "HMAC-SHA1",
        ) else {
            if !digest::is_sha1(digest)
                && let Err(e) = crypto_core::policy::check_name("HMAC-SHA1")
            {
                err::prohibited(c"PKCS5_PBKDF2_HMAC", "PBKDF2-HMAC-SHA1", &e);
            }
            return 0;
        };
        // SAFETY: password: C string (`-1`) or `passlen` bytes
        // (contract); null: empty.
        let password = if pass.is_null() {
            Some(&[][..])
        } else if passlen == -1 {
            // SAFETY: valid C string (contract).
            unsafe { ffi::cstr(pass) }
        } else {
            // SAFETY: `passlen` readable bytes (contract).
            unsafe { ffi::bytes_int(pass.cast(), passlen) }
        };
        // SAFETY: `salt` valid over `saltlen` bytes (contract).
        let salt = unsafe { ffi::bytes_int(salt, saltlen) };
        let (Some(password), Some(salt), Ok(keylen)) = (password, salt, usize::try_from(keylen))
        else {
            raise!(
                lib::EVP,
                reason::PASSED_INVALID_ARGUMENT,
                c"PKCS5_PBKDF2_HMAC"
            );
            return 0;
        };
        if iter < 0 {
            raise!(
                lib::CRYPTO,
                reason::CRYPTO_PARAM_NEGATIVE_UNSUPPORTED,
                c"general_set_uint"
            );
            return 0;
        }
        if iter < 1 {
            raise!(lib::PROV, reason::PROV_INVALID_ITERATION_COUNT, LOWER_BOUND);
            return 0;
        }
        if keylen == 0 {
            return 1;
        }
        let mut key = Vec::new();
        if key.try_reserve_exact(keylen).is_err() {
            raise!(lib::EVP, reason::MALLOC_FAILURE, c"PKCS5_PBKDF2_HMAC");
            return 0;
        }
        key.resize(keylen, 0);
        let iterations = u64::from(iter.unsigned_abs());
        let r = crypto_core::kdf::pbkdf2_hmac(alg, password, salt, iterations, &mut key);
        // SAFETY: `out` valid over `keylen` bytes (contract).
        let ok = r.is_ok() && unsafe { ffi::write(out, &key) };
        // SAFETY: local buffer of `keylen` bytes.
        unsafe { crate::mem::OPENSSL_cleanse(key.as_mut_ptr().cast(), key.len()) };
        if !ok {
            raise!(
                lib::PROV,
                reason::PROV_INVALID_KEY_LENGTH,
                c"PKCS5_PBKDF2_HMAC"
            );
            return 0;
        }
        1
    })
}

/// `PKCS5_PBKDF2_HMAC_SHA1`: refused (SHA-1, decisions.md §1.11), 0 and an
/// explicit text.
#[unsafe(no_mangle)]
pub extern "C" fn PKCS5_PBKDF2_HMAC_SHA1(
    _pass: *const c_char,
    _passlen: c_int,
    _salt: *const u8,
    _saltlen: c_int,
    _iter: c_int,
    _keylen: c_int,
    _out: *mut u8,
) -> c_int {
    ffi::guard(0, || {
        if let Err(e) = crypto_core::policy::check_name("HMAC-SHA1") {
            err::prohibited(c"PKCS5_PBKDF2_HMAC_SHA1", "PBKDF2-HMAC-SHA1", &e);
        }
        0
    })
}

/// `EVP_PBE_scrypt`: refused (scrypt removed from OpenTLS, decisions.md
/// §1.12), 0 and an explicit text, parameter check included (`key` null).
/// Exported so that programs referencing it (Python's `_hashlib`) load.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn EVP_PBE_scrypt(
    _pass: *const c_char,
    _passlen: usize,
    _salt: *const u8,
    _saltlen: usize,
    _n: u64,
    _r: u64,
    _p: u64,
    _maxmem: u64,
    _key: *mut u8,
    _keylen: usize,
) -> c_int {
    ffi::guard(0, || {
        if let Err(e) = crypto_core::policy::check_name("scrypt") {
            err::prohibited(c"EVP_PBE_scrypt", "scrypt", &e);
        }
        0
    })
}

#[cfg(test)]
// Tests: sequences of C API calls under one contract (valid local
// buffers), documented per block rather than per call.
#[allow(
    clippy::multiple_unsafe_ops_per_block,
    clippy::undocumented_unsafe_blocks
)]
mod tests {
    use super::*;
    use crate::digest::EVP_sha256;

    #[test]
    fn rfc7914_vector_and_errors() {
        // RFC 7914 §11: PBKDF2-HMAC-SHA256("passwd", "salt", 1, 64).
        let mut out = [0u8; 64];
        // SAFETY: valid buffers.
        let r = unsafe {
            PKCS5_PBKDF2_HMAC(
                c"passwd".as_ptr(),
                6,
                b"salt".as_ptr(),
                4,
                1,
                EVP_sha256(),
                64,
                out.as_mut_ptr(),
            )
        };
        assert_eq!(r, 1);
        assert_eq!(out.get(..4), Some(&[0x55, 0xac, 0x04, 0x6e][..]));
        err::clear();
        // SAFETY: refused before any write.
        let r = unsafe {
            PKCS5_PBKDF2_HMAC(
                c"p".as_ptr(),
                -1,
                b"s".as_ptr(),
                1,
                0,
                EVP_sha256(),
                32,
                out.as_mut_ptr(),
            )
        };
        assert_eq!(r, 0);
        assert_eq!(err::peek_code(), Some(0x1C80_007B));
        err::clear();
        assert_eq!(
            PKCS5_PBKDF2_HMAC_SHA1(
                core::ptr::null(),
                0,
                core::ptr::null(),
                0,
                1,
                20,
                out.as_mut_ptr()
            ),
            0
        );
        assert!(
            err::last_data()
                .unwrap_or_default()
                .starts_with("PBKDF2-HMAC-SHA1 (HMAC-SHA1) is prohibited")
        );
        err::clear();
    }
}
