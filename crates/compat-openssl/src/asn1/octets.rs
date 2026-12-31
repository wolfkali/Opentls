//! `d2i_ASN1_OCTET_STRING` (OpenSSH reads the `CKA_EC_POINT` attribute of
//! PKCS#11 tokens with it): strict DER, by `formats-store`.

use core::ffi::{c_long, c_uchar};

use formats_store::der::Reader;

use super::{ASN1_STRING_free, AsnString, V_ASN1_OCTET_STRING};
use crate::ffi;
use crate::x509::{asn1_error, d2i_input, d2i_output};

/// Frees a string (`d2i_output` callback).
///
/// # Safety
///
/// `s`: null or an owned string.
unsafe fn free_string(s: *mut AsnString) {
    // SAFETY: ownership handed over (contract).
    unsafe { ASN1_STRING_free(s) };
}

/// `d2i_ASN1_OCTET_STRING`: `OCTET STRING` at `*inp` (data may follow);
/// `*inp` advanced on success. Constructed and non-minimal encodings (BER)
/// are refused.
///
/// # Safety
///
/// `a`: null or writable (`*a` null or a string handed over); `inp`: null
/// or pointer to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn d2i_ASN1_OCTET_STRING(
    a: *mut *mut AsnString,
    inp: *mut *const c_uchar,
    len: c_long,
) -> *mut AsnString {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: `inp` null or readable over `len` bytes (contract).
        let Some(der) = (unsafe { d2i_input(inp, len) }) else {
            return core::ptr::null_mut();
        };
        let mut r = Reader::new(der);
        let Ok(content) = r.octet_string() else {
            asn1_error(c"ASN1_OCTET_STRING");
            return core::ptr::null_mut();
        };
        let s = ffi::into_raw(AsnString::new(V_ASN1_OCTET_STRING, content));
        // SAFETY: `a` null or writable, `inp` non-null (read above).
        unsafe { d2i_output(a, inp, s, der.len() - r.remaining().len(), free_string) };
        s
    })
}
