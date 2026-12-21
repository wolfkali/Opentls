//! `EVP_Cipher` and `EVP_CIPHER_CTX_get_updated_iv` (libfido2,
//! libk5crypto; decisions.md §1.28).
//!
//! `EVP_Cipher` follows OpenSSL's provider path for the ciphers OpenTLS
//! offers (AEAD and key wrapping, all "custom cipher" in OpenSSL): it
//! returns the number of bytes written, or -1 on error. A null input
//! finishes the operation (`EVP_CipherFinal_ex`: tag computed or checked),
//! a null output with an input feeds associated data. The AEAD rules of
//! the other entry points apply (decryption in a single update, tag set
//! first, decisions.md §1.16).

use core::ffi::{c_int, c_uchar, c_void};

use super::{EVP_CipherFinal_ex, EVP_CipherUpdate, EvpCipherCtx, ctx_ref};
use crate::err::{lib, raise, reason};
use crate::ffi;

/// `EVP_Cipher`: bytes written, or -1.
///
/// # Safety
///
/// `ctx`: valid context; `out`: null or large enough for `inl` bytes;
/// `in_`: null or `inl` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_Cipher(
    ctx: *mut EvpCipherCtx,
    out: *mut c_uchar,
    in_: *const c_uchar,
    inl: u32,
) -> c_int {
    ffi::guard(-1, || {
        let mut outl: c_int = 0;
        let ok = if in_.is_null() {
            // SAFETY: contract forwarded (`out` is never written by `Final`).
            unsafe { EVP_CipherFinal_ex(ctx, out, &raw mut outl) }
        } else {
            let Ok(n) = c_int::try_from(inl) else {
                raise!(lib::EVP, reason::EVP_INVALID_LENGTH, c"EVP_Cipher");
                return -1;
            };
            // SAFETY: contract forwarded.
            unsafe { EVP_CipherUpdate(ctx, out, &raw mut outl, in_, n) }
        };
        if ok == 1 { outl } else { -1 }
    })
}

/// `EVP_CIPHER_CTX_get_updated_iv`: copies the current IV (`len` ≥ IV
/// length); 0 if no IV is set.
///
/// # Safety
///
/// `ctx`: valid context; `buf`: `len` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_CIPHER_CTX_get_updated_iv(
    ctx: *mut EvpCipherCtx,
    buf: *mut c_void,
    len: usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) null (gives `None`) or a live context (C contract); (b)
        // valid; (c) shared borrow during the call.
        let Some(c) = (unsafe { ctx_ref(ctx) }) else {
            return 0;
        };
        let Some(iv) = c.iv.as_deref().and_then(|v| v.get(..c.iv_len)) else {
            return 0;
        };
        if len < iv.len() {
            raise!(
                lib::PROV,
                reason::PROV_INVALID_IV_LENGTH,
                c"EVP_CIPHER_CTX_get_updated_iv"
            );
            return 0;
        }
        // SAFETY: `buf`: `len ≥ iv.len()` writable bytes (contract).
        c_int::from(unsafe { ffi::write(buf.cast(), iv) })
    })
}
