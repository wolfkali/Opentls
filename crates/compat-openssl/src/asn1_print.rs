//! ASN.1 printing and generic BIO coding (v1 targets, worker 4):
//! `ASN1_STRING_print(_ex)`, `ASN1_GENERALIZEDTIME_print`,
//! `i2a_ASN1_INTEGER`, `i2a_ASN1_STRING`, `i2a_ASN1_OBJECT`, `ASN1_d2i_bio` / `ASN1_i2d_bio`
//! (behind `d2i_OCSP_RESPONSE_bio`, `i2d_OCSP_REQUEST_bio`…),
//! `d2i_DISPLAYTEXT`, `a2i_IPADDRESS` and `OBJ_create`.
//!
//! Text formats come from `pki_x509::display` (port of OpenSSL's
//! `a_strex.c`), parsing from `pki-x509`; this module only moves bytes
//! between the C objects and those functions.
//!
//! Deviation: `OBJ_create` registers nothing (the object table is
//! OpenSSL's static one): an already known OID or name gives OpenSSL's
//! `OBJ_R_OID_EXISTS`, any new object is refused with
//! `ERR_R_UNSUPPORTED` and an explicit text (`NID_undef` returned).

use core::ffi::{c_char, c_int, c_long, c_uchar, c_ulong, c_void};

use formats_store::der::Reader;
use pki_x509::display;

use crate::asn1::{self, AsnString};
use crate::bio::{Bio, bio_mut};
use crate::err::{lib, raise, reason};
use crate::ffi;
use crate::obj::AsnObject;

/// `ASN1_R_NOT_ENOUGH_DATA` (first error of `asn1_d2i_read_bio` at EOF).
const ASN1_R_NOT_ENOUGH_DATA: c_int = 142;
/// `ASN1_R_MSTRING_WRONG_TAG`.
const ASN1_R_MSTRING_WRONG_TAG: c_int = 139;
/// `OBJ_R_OID_EXISTS`.
const OBJ_R_OID_EXISTS: c_int = 102;
/// `V_ASN1_NEG` flag of the integer types.
const V_ASN1_NEG: c_int = 0x100;

/// `d2i_of_void`.
pub type D2iOfVoid =
    Option<unsafe extern "C" fn(*mut *mut c_void, *mut *const c_uchar, c_long) -> *mut c_void>;
/// `i2d_of_void`.
pub type I2dOfVoid = Option<unsafe extern "C" fn(*const c_void, *mut *mut c_uchar) -> c_int>;

/// Writes `data` to `bp`; `false` if the BIO is null or the write fails.
///
/// # Safety
///
/// `bp`: null or live BIO.
unsafe fn put(bp: *mut Bio, data: &[u8]) -> bool {
    // SAFETY: (a)–(c) `bp`: null or a live BIO of this library used by
    // this thread only (C contract), see `bio_mut`.
    unsafe { bio_mut(bp) }.is_some_and(|b| b.write_all(data))
}

/// `ASN1_STRING_print`: bytes, non-printable ones as `.`.
///
/// # Safety
///
/// `bp`: live BIO; `v`: null or valid string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_STRING_print(bp: *mut Bio, v: *const AsnString) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `v`: null or a live string (C contract), shared
        // borrow.
        let Some(s) = (unsafe { asn1::string(v) }) else {
            return 0;
        };
        // SAFETY: `bp` contract forwarded.
        c_int::from(unsafe { put(bp, &display::asn1_string_print(s.bytes())) })
    })
}

/// `ASN1_STRING_print_ex`: number of bytes written, -1 on error.
///
/// # Safety
///
/// `out`: live BIO; `str_`: null or valid string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_STRING_print_ex(
    out: *mut Bio,
    str_: *const AsnString,
    flags: c_ulong,
) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) `str_`: null or a live string (C contract).
        let Some(s) = (unsafe { asn1::string(str_) }) else {
            return -1;
        };
        let tag = u8::try_from(s.kind() & 0x1F).unwrap_or(0);
        let fl = u32::try_from(flags & 0xFFFF_FFFF).unwrap_or(0);
        let Ok(text) = display::asn1_string_print_ex(tag, s.bytes(), fl) else {
            return -1;
        };
        // SAFETY: `out` contract forwarded.
        if !unsafe { put(out, &text) } && !text.is_empty() {
            return -1;
        }
        c_int::try_from(text.len()).unwrap_or(-1)
    })
}

/// `ASN1_GENERALIZEDTIME_print`: 0 for another type.
///
/// # Safety
///
/// `bp`: live BIO; `a`: null or valid string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_GENERALIZEDTIME_print(bp: *mut Bio, a: *const AsnString) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `a`: null or a live string (C contract).
        match unsafe { asn1::string(a) } {
            Some(s) if s.kind() == asn1::V_ASN1_GENERALIZEDTIME => {
                // SAFETY: contracts forwarded.
                unsafe { asn1::ASN1_TIME_print(bp, a) }
            }
            _ => 0,
        }
    })
}

/// `i2a_ASN1_STRING`: uppercase hex (`0` for an empty string, `\` + newline
/// every 35 bytes); number of characters written, 0 for a null string. The
/// type argument is unused, as in OpenSSL.
///
/// # Safety
///
/// `bp`: live BIO; `a`: null or valid string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn i2a_ASN1_STRING(bp: *mut Bio, a: *const AsnString, _type: c_int) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) `a`: null or a live string (C contract).
        let Some(s) = (unsafe { asn1::string(a) }) else {
            return 0;
        };
        let text = display::i2a_string(s.bytes());
        // SAFETY: `bp` contract forwarded.
        if unsafe { put(bp, text.as_bytes()) } {
            c_int::try_from(text.len()).unwrap_or(-1)
        } else {
            -1
        }
    })
}

/// `i2a_ASN1_INTEGER`: uppercase hex of the magnitude (`-` first if
/// negative, `00` for an empty one, `\` + newline every 35 bytes); number of
/// characters written.
///
/// # Safety
///
/// `bp`: live BIO; `a`: null or valid integer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn i2a_ASN1_INTEGER(bp: *mut Bio, a: *const AsnString) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) `a`: null or a live string (C contract).
        let Some(s) = (unsafe { asn1::string(a) }) else {
            return 0;
        };
        let mut text = String::new();
        if s.kind() & V_ASN1_NEG != 0 {
            text.push('-');
        }
        if s.bytes().is_empty() {
            text.push_str("00");
        }
        for (i, b) in s.bytes().iter().enumerate() {
            if i != 0 && i % 35 == 0 {
                text.push_str("\\\n");
            }
            text.push_str(&format!("{b:02X}"));
        }
        // SAFETY: `bp` contract forwarded.
        if unsafe { put(bp, text.as_bytes()) } {
            c_int::try_from(text.len()).unwrap_or(-1)
        } else {
            -1
        }
    })
}

/// `i2a_ASN1_OBJECT`: name or dotted form (`NULL` for an empty object,
/// `<INVALID>` for an invalid encoding); number of characters written.
///
/// # Safety
///
/// `bp`: live BIO; `a`: null or valid object.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn i2a_ASN1_OBJECT(bp: *mut Bio, a: *const AsnObject) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: `a`: null or a valid object (contract); null buffer: only
        // the length is computed.
        let n = unsafe { crate::obj::OBJ_obj2txt(core::ptr::null_mut(), 0, a, 0) };
        let text: Vec<u8> = match usize::try_from(n) {
            Ok(0) => b"NULL".to_vec(),
            Ok(len) => {
                let mut buf = vec![0u8; len + 1];
                let cap = c_int::try_from(buf.len()).unwrap_or(c_int::MAX);
                // SAFETY: `buf` writable over `cap` bytes; `a` as above.
                unsafe { crate::obj::OBJ_obj2txt(buf.as_mut_ptr().cast::<c_char>(), cap, a, 0) };
                buf.truncate(len);
                buf
            }
            Err(_) => b"<INVALID>".to_vec(),
        };
        // SAFETY: `bp` contract forwarded.
        if unsafe { put(bp, &text) } {
            c_int::try_from(text.len()).unwrap_or(-1)
        } else {
            -1
        }
    })
}

/// `ASN1_d2i_bio`: reads one DER element from `in_` and decodes it with
/// `d2i` (`xnew` is not used, as in OpenSSL).
///
/// # Safety
///
/// `d2i`: a `d2i_*` function of this library or the caller; `in_`: live
/// BIO; `x`: null or writable (`d2i` conventions).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_d2i_bio(
    _xnew: Option<unsafe extern "C" fn() -> *mut c_void>,
    d2i: D2iOfVoid,
    in_: *mut Bio,
    x: *mut *mut c_void,
) -> *mut c_void {
    ffi::guard(core::ptr::null_mut(), || {
        let Some(d2i) = d2i else {
            return core::ptr::null_mut();
        };
        // SAFETY: (a)–(c) `in_`: null or a live BIO (C contract).
        let Some(bio) = (unsafe { bio_mut(in_) }) else {
            return core::ptr::null_mut();
        };
        let der = bio.with_input(|input| match Reader::new(input).read_tlv() {
            Ok(t) => (t.raw.len(), Some(t.raw.to_vec())),
            Err(_) => {
                raise!(lib::ASN1, ASN1_R_NOT_ENOUGH_DATA, c"asn1_d2i_read_bio");
                (input.len(), None)
            }
        });
        let Some(Some(der)) = der else {
            return core::ptr::null_mut();
        };
        let Ok(len) = c_long::try_from(der.len()) else {
            return core::ptr::null_mut();
        };
        let mut p = der.as_ptr();
        // SAFETY: `der` readable over `len` bytes and alive for the call;
        // `x` forwarded under the caller's `d2i` contract.
        unsafe { d2i(x, &raw mut p, len) }
    })
}

/// `ASN1_i2d_bio`: encodes `x` with `i2d` and writes it to `out` (1, or 0).
///
/// # Safety
///
/// `i2d`: an `i2d_*` function; `out`: live BIO; `x`: object for `i2d`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_i2d_bio(i2d: I2dOfVoid, out: *mut Bio, x: *const c_void) -> c_int {
    ffi::guard(0, || {
        let Some(i2d) = i2d else {
            return 0;
        };
        // SAFETY: length only (null output), `x` per the caller's contract.
        let n = unsafe { i2d(x, core::ptr::null_mut()) };
        let Some(len) = usize::try_from(n).ok().filter(|&l| l > 0) else {
            return 0;
        };
        let mut buf = vec![0u8; len];
        let mut p = buf.as_mut_ptr();
        // SAFETY: `buf` writable over the `len` bytes announced by `i2d`.
        let m = unsafe { i2d(x, &raw mut p) };
        if usize::try_from(m).ok() != Some(len) {
            return 0;
        }
        // SAFETY: `out` contract forwarded.
        c_int::from(unsafe { put(out, &buf) })
    })
}

/// `d2i_DISPLAYTEXT`: `IA5String`, `VisibleString`, `BMPString` or
/// `UTF8String`.
///
/// # Safety
///
/// `a`: null or writable (`*a` null or string handed over); `pp`: buffer
/// readable over `length` bytes, advanced.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn d2i_DISPLAYTEXT(
    a: *mut *mut AsnString,
    pp: *mut *const c_uchar,
    length: c_long,
) -> *mut AsnString {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: `pp` readable over `length` bytes (C contract).
        let Some(data) = (unsafe { crate::x509::d2i_input(pp, length) }) else {
            return core::ptr::null_mut();
        };
        let Ok((tag, content, used)) = pki_x509::extension::display_text(data) else {
            raise!(lib::ASN1, ASN1_R_MSTRING_WRONG_TAG, c"asn1_check_tlen");
            return core::ptr::null_mut();
        };
        let s = ffi::into_raw(AsnString::new(c_int::from(tag), content));
        // SAFETY: (a)–(c) `a` and `pp` come unchanged from the caller, whose
        // contract covers that of `d2i_output`.
        unsafe { crate::x509::d2i_output(a, pp, s, used, free_string) };
        s
    })
}

/// `free` callback of `d2i_output`.
///
/// # Safety
///
/// `p`: null or string handed over.
unsafe fn free_string(p: *mut AsnString) {
    // SAFETY: string allocated by this library and handed over.
    unsafe { asn1::ASN1_STRING_free(p) };
}

/// `a2i_IPADDRESS`: 4 or 16-byte `ASN1_OCTET_STRING`, null (no error) if
/// the text is not an IP address.
///
/// # Safety
///
/// `ipasc`: null or valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn a2i_IPADDRESS(ipasc: *const c_char) -> *mut AsnString {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: bounded C string (contract).
        let Some(t) = (unsafe { ffi::cstr(ipasc) }) else {
            return core::ptr::null_mut();
        };
        pki_x509::hostname::parse_ip(t).map_or(core::ptr::null_mut(), |ip| {
            ffi::into_raw(AsnString::new(asn1::V_ASN1_OCTET_STRING, &ip))
        })
    })
}

/// `OBJ_create`: no registration (see the module documentation).
///
/// # Safety
///
/// `oid`, `sn`, `ln`: null or valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OBJ_create(
    oid: *const c_char,
    sn: *const c_char,
    ln: *const c_char,
) -> c_int {
    ffi::guard(0, || {
        if oid.is_null() && sn.is_null() && ln.is_null() {
            raise!(lib::OBJ, reason::PASSED_INVALID_ARGUMENT, c"OBJ_create");
            return 0;
        }
        // SAFETY: null or valid C strings (contract).
        let named = (!sn.is_null() && unsafe { crate::obj::OBJ_sn2nid(sn) } != 0)
            || (!ln.is_null() && unsafe { crate::obj::OBJ_ln2nid(ln) } != 0);
        if named {
            raise!(lib::OBJ, OBJ_R_OID_EXISTS, c"OBJ_create");
            return 0;
        }
        if !oid.is_null() {
            // SAFETY: valid C string (contract).
            let o = unsafe { crate::obj::OBJ_txt2obj(oid, 1) };
            if o.is_null() {
                return 0;
            }
            // SAFETY: object returned just above.
            let nid = unsafe { crate::obj::OBJ_obj2nid(o) };
            // SAFETY: same object, freed once.
            unsafe { crate::obj::ASN1_OBJECT_free(o) };
            if nid != 0 {
                raise!(lib::OBJ, OBJ_R_OID_EXISTS, c"OBJ_create");
                return 0;
            }
        }
        raise!(
            lib::OBJ,
            reason::UNSUPPORTED,
            c"OBJ_create",
            "object registration is not provided by OpenTLS (static OpenSSL 4.0 object table)"
        );
        0
    })
}
