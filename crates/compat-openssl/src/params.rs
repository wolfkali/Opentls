//! `OSSL_PARAM` arrays (terminated by an entry with a null key): reading
//! and writing of the integer, UTF-8 string and octet string types used by
//! the `*_set_params` / `*_get_params` entry points; an unknown key is
//! ignored, as OpenSSL providers do.

use core::ffi::{CStr, c_char, c_uchar, c_uint, c_void};

use crate::ffi;

pub mod bld;

/// `OSSL_PARAM_INTEGER`.
const OSSL_PARAM_INTEGER: c_uint = 1;
/// `OSSL_PARAM_UNSIGNED_INTEGER`.
const OSSL_PARAM_UNSIGNED_INTEGER: c_uint = 2;

/// Maximum number of entries walked (guards against looping over an array
/// without terminator).
const MAX_PARAMS: usize = 1024;

/// `OSSL_PARAM` (OpenSSL C layout).
#[repr(C)]
pub struct OsslParam {
    /// Parameter name (null: end of array).
    key: *const c_char,
    /// `OSSL_PARAM_*`.
    data_type: c_uint,
    /// Value.
    data: *mut c_void,
    /// Value size.
    data_size: usize,
    /// Size written (output parameters).
    return_size: usize,
}

/// Decoded parameter.
pub(crate) struct Param<'a> {
    /// Name.
    pub(crate) key: &'a [u8],
    /// Raw entry.
    raw: &'a OsslParam,
}

impl Param<'_> {
    /// Non-negative integer value (`size_t`, `unsigned int`, `uint64_t`,
    /// non-negative `int`…); `None` if the type or size does not fit.
    pub(crate) fn as_usize(&self) -> Option<usize> {
        let p = self.raw;
        if p.data.is_null() {
            return None;
        }
        let v: u64 = match (p.data_type, p.data_size) {
            (OSSL_PARAM_UNSIGNED_INTEGER, 8) => {
                // SAFETY: (a) non-null, unaligned read; (b) 8 bytes
                // announced by `data_size`; (c) read-only (contract).
                unsafe { p.data.cast::<u64>().read_unaligned() }
            }
            (OSSL_PARAM_UNSIGNED_INTEGER, 4) => {
                // SAFETY: likewise, 4 bytes.
                u64::from(unsafe { p.data.cast::<u32>().read_unaligned() })
            }
            (OSSL_PARAM_INTEGER, 8) => {
                // SAFETY: likewise, 8 bytes.
                u64::try_from(unsafe { p.data.cast::<i64>().read_unaligned() }).ok()?
            }
            (OSSL_PARAM_INTEGER, 4) => {
                // SAFETY: likewise, 4 bytes.
                u64::try_from(unsafe { p.data.cast::<i32>().read_unaligned() }).ok()?
            }
            _ => return None,
        };
        usize::try_from(v).ok()
    }
}

impl Param<'_> {
    /// Octet string (`OSSL_PARAM_OCTET_STRING`): `Some(None)` if the value is
    /// absent (null pointer, size only), `None` if the type does not fit.
    pub(crate) fn octets(&self) -> Option<Option<&[u8]>> {
        let p = self.raw;
        if p.data_type != OSSL_PARAM_OCTET_STRING {
            return None;
        }
        if p.data.is_null() {
            return Some(None);
        }
        // SAFETY: (a) non-null; (b) `data_size` readable bytes (`OSSL_PARAM`
        // contract); (c) read-only during the call.
        Some(unsafe { ffi::bytes(p.data.cast::<u8>(), p.data_size) })
    }

    /// UTF-8 string (`OSSL_PARAM_UTF8_STRING`), without trailing NULs.
    pub(crate) fn utf8(&self) -> Option<&str> {
        let p = self.raw;
        if p.data_type != OSSL_PARAM_UTF8_STRING || p.data.is_null() {
            return None;
        }
        // SAFETY: (a) non-null; (b) `data_size` readable bytes (`OSSL_PARAM`
        // contract), bounded; (c) read-only during the call.
        let b = unsafe { ffi::bytes(p.data.cast::<u8>(), p.data_size.min(ffi::MAX_CSTR)) }?;
        let end = b.iter().position(|&x| x == 0).unwrap_or(b.len());
        core::str::from_utf8(b.get(..end)?).ok()
    }

    /// Unsigned integer of any size (`OSSL_PARAM_construct_BN`, native order)
    /// as a big-endian value, in a wiped container.
    pub(crate) fn uint_be(&self) -> Option<crypto_core::secret::SecretBytes> {
        let p = self.raw;
        if p.data_type != OSSL_PARAM_UNSIGNED_INTEGER || p.data.is_null() || p.data_size > 1024 {
            return None;
        }
        // SAFETY: (a) non-null; (b) `data_size` readable bytes (`OSSL_PARAM`
        // contract), bounded; (c) read-only during the call.
        let b = unsafe { ffi::bytes(p.data.cast::<u8>(), p.data_size) }?;
        let mut v = crypto_core::secret::SecretBytes::from_slice(b);
        if cfg!(target_endian = "little") {
            v.expose_secret_mut().reverse();
        }
        Some(v)
    }

    /// Announced size of the value.
    pub(crate) fn data_size(&self) -> usize {
        self.raw.data_size
    }
}

/// Output parameter (`*_get_params`): writes the value and
/// `return_size`.
pub(crate) struct ParamOut {
    /// Entry of the caller's array.
    raw: *mut OsslParam,
    /// Name (bounded copy).
    pub(crate) key: Vec<u8>,
}

impl ParamOut {
    /// Writes a non-negative integer (`size_t`, `unsigned int`, `int`…).
    pub(crate) fn set_usize(&self, v: usize) -> bool {
        // SAFETY: (a) non-null, aligned entry of the caller's array
        // (checked by `parse_mut`); (b) whole structure; (c) exclusive
        // access during the call (contract).
        let p = unsafe { &mut *self.raw };
        if p.data.is_null() {
            return false;
        }
        let ok = match (p.data_type, p.data_size) {
            (OSSL_PARAM_UNSIGNED_INTEGER, 8) => {
                let Ok(x) = u64::try_from(v) else {
                    return false;
                };
                // SAFETY: (a) non-null, unaligned write; (b) 8 bytes
                // announced; (c) caller's buffer, exclusive.
                unsafe { p.data.cast::<u64>().write_unaligned(x) };
                true
            }
            (OSSL_PARAM_UNSIGNED_INTEGER, 4) => {
                let Ok(x) = u32::try_from(v) else {
                    return false;
                };
                // SAFETY: likewise, 4 bytes.
                unsafe { p.data.cast::<u32>().write_unaligned(x) };
                true
            }
            (OSSL_PARAM_INTEGER, 8) => {
                let Ok(x) = i64::try_from(v) else {
                    return false;
                };
                // SAFETY: likewise, 8 bytes.
                unsafe { p.data.cast::<i64>().write_unaligned(x) };
                true
            }
            (OSSL_PARAM_INTEGER, 4) => {
                let Ok(x) = i32::try_from(v) else {
                    return false;
                };
                // SAFETY: likewise, 4 bytes.
                unsafe { p.data.cast::<i32>().write_unaligned(x) };
                true
            }
            _ => false,
        };
        if ok {
            p.return_size = p.data_size;
        }
        ok
    }

    /// Writes a NUL-terminated UTF-8 string (`return_size`: without the NUL);
    /// without a buffer, only reports the size.
    pub(crate) fn set_utf8(&self, v: &CStr) -> bool {
        // SAFETY: voir `set_usize`.
        let p = unsafe { &mut *self.raw };
        if p.data_type != OSSL_PARAM_UTF8_STRING {
            return false;
        }
        let bytes = v.to_bytes_with_nul();
        p.return_size = v.to_bytes().len();
        if p.data.is_null() {
            return true;
        }
        if p.data_size < bytes.len() {
            return false;
        }
        // SAFETY: (a) non-null; (b) `data_size ≥ bytes.len()` writable
        // bytes (contract); (c) caller's buffer, distinct.
        unsafe { ffi::write(p.data.cast::<u8>(), bytes) }
    }

    /// Writes an octet string; without a buffer, only reports the required
    /// size.
    pub(crate) fn set_octets(&self, v: &[u8]) -> bool {
        // SAFETY: voir `set_usize`.
        let p = unsafe { &mut *self.raw };
        if p.data_type != OSSL_PARAM_OCTET_STRING {
            return false;
        }
        p.return_size = v.len();
        if p.data.is_null() {
            return true;
        }
        if p.data_size < v.len() {
            return false;
        }
        // SAFETY: (a) non-null; (b) `data_size ≥ v.len()` writable bytes
        // (contract); (c) caller's buffer, distinct from `v` (internal
        // data).
        unsafe { ffi::write(p.data.cast::<u8>(), v) }
    }
}

/// Mutable entries of an `OSSL_PARAM` array (`*_get_params`).
///
/// # Safety
///
/// `p` must be null or point to a terminated, mutable `OSSL_PARAM` array,
/// valid and with no other access during the call.
pub(crate) unsafe fn parse_mut(p: *mut OsslParam) -> Option<Vec<ParamOut>> {
    let mut out = Vec::new();
    if p.is_null() {
        return Some(out);
    }
    for i in 0..MAX_PARAMS {
        let raw = p.wrapping_add(i);
        // SAFETY: (a) non-null, aligned; (b) `i` does not go past the
        // terminator; (c) only the key is read.
        let key = unsafe { (*raw).key };
        if key.is_null() {
            return Some(out);
        }
        // SAFETY: key: valid C string (contract).
        let key = unsafe { ffi::cstr(key) }?.to_vec();
        out.push(ParamOut { raw, key });
    }
    None
}

/// Entries of an `OSSL_PARAM` array (empty if `p` is null); `None` if the
/// array exceeds [`MAX_PARAMS`] entries or contains an unreadable key.
///
/// # Safety
///
/// `p` must be null or point to a terminated `OSSL_PARAM` array, valid
/// during `'a`.
pub(crate) unsafe fn parse<'a>(p: *const OsslParam) -> Option<Vec<Param<'a>>> {
    let mut out = Vec::new();
    if p.is_null() {
        return Some(out);
    }
    for i in 0..MAX_PARAMS {
        // SAFETY: (a) non-null, aligned (C array of `OSSL_PARAM`); (b) `i`
        // does not go past the terminator, which stops the loop; (c) read-only
        // during `'a` (contract).
        let raw: &'a OsslParam = unsafe { &*p.wrapping_add(i) };
        if raw.key.is_null() {
            return Some(out);
        }
        // SAFETY: key: valid C string (contract).
        let key = unsafe { ffi::cstr(raw.key) }?;
        out.push(Param { key, raw });
    }
    None
}

/// `OSSL_PARAM_UTF8_STRING`.
const OSSL_PARAM_UTF8_STRING: c_uint = 4;
/// `OSSL_PARAM_OCTET_STRING`.
const OSSL_PARAM_OCTET_STRING: c_uint = 5;
/// `OSSL_PARAM_UNMODIFIED`: `return_size` of a parameter not yet written.
const OSSL_PARAM_UNMODIFIED: usize = usize::MAX;

/// `OSSL_PARAM` entry (`OSSL_PARAM_construct_*` constructors, which neither
/// read nor write the value: they record its address).
const fn param(
    key: *const c_char,
    data_type: c_uint,
    data: *mut c_void,
    data_size: usize,
) -> OsslParam {
    OsslParam {
        key,
        data_type,
        data,
        data_size,
        return_size: OSSL_PARAM_UNMODIFIED,
    }
}

/// Declares an integer constructor.
macro_rules! construct_int {
    ($($(#[$d:meta])* $name:ident: $t:ty => $kind:ident;)+) => {$(
        $(#[$d])*
        #[unsafe(no_mangle)]
        pub extern "C" fn $name(key: *const c_char, buf: *mut $t) -> OsslParam {
            crate::ffi::guard(OSSL_PARAM_construct_end(), || {
                param(key, $kind, buf.cast(), size_of::<$t>())
            })
        }
    )+};
}

construct_int! {
    /// `OSSL_PARAM_construct_int`.
    OSSL_PARAM_construct_int: core::ffi::c_int => OSSL_PARAM_INTEGER;
    /// `OSSL_PARAM_construct_uint`.
    OSSL_PARAM_construct_uint: c_uint => OSSL_PARAM_UNSIGNED_INTEGER;
    /// `OSSL_PARAM_construct_long`.
    OSSL_PARAM_construct_long: core::ffi::c_long => OSSL_PARAM_INTEGER;
    /// `OSSL_PARAM_construct_ulong`.
    OSSL_PARAM_construct_ulong: core::ffi::c_ulong => OSSL_PARAM_UNSIGNED_INTEGER;
    /// `OSSL_PARAM_construct_int32`.
    OSSL_PARAM_construct_int32: i32 => OSSL_PARAM_INTEGER;
    /// `OSSL_PARAM_construct_uint32`.
    OSSL_PARAM_construct_uint32: u32 => OSSL_PARAM_UNSIGNED_INTEGER;
    /// `OSSL_PARAM_construct_int64`.
    OSSL_PARAM_construct_int64: i64 => OSSL_PARAM_INTEGER;
    /// `OSSL_PARAM_construct_uint64`.
    OSSL_PARAM_construct_uint64: u64 => OSSL_PARAM_UNSIGNED_INTEGER;
    /// `OSSL_PARAM_construct_size_t`.
    OSSL_PARAM_construct_size_t: usize => OSSL_PARAM_UNSIGNED_INTEGER;
}

/// `OSSL_PARAM_construct_utf8_string`: `bsize == 0` and `buf` non-null:
/// size `strlen(buf)`, as OpenSSL.
///
/// # Safety
///
/// `buf`, if `bsize == 0`, must be null or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_PARAM_construct_utf8_string(
    key: *const c_char,
    buf: *mut c_char,
    bsize: usize,
) -> OsslParam {
    crate::ffi::guard(OSSL_PARAM_construct_end(), || {
        let size = if bsize == 0 && !buf.is_null() {
            // SAFETY: valid C string (contract).
            unsafe { ffi::cstr(buf) }.map_or(0, <[u8]>::len)
        } else {
            bsize
        };
        param(key, OSSL_PARAM_UTF8_STRING, buf.cast(), size)
    })
}

/// `OSSL_PARAM_construct_BN`: unsigned integer of `bsize` bytes in native
/// order (as `BN_bn2nativepad`).
#[unsafe(no_mangle)]
pub extern "C" fn OSSL_PARAM_construct_BN(
    key: *const c_char,
    buf: *mut c_uchar,
    bsize: usize,
) -> OsslParam {
    crate::ffi::guard(OSSL_PARAM_construct_end(), || {
        param(key, OSSL_PARAM_UNSIGNED_INTEGER, buf.cast(), bsize)
    })
}

/// `OSSL_PARAM_construct_octet_string`.
#[unsafe(no_mangle)]
pub extern "C" fn OSSL_PARAM_construct_octet_string(
    key: *const c_char,
    buf: *mut c_void,
    bsize: usize,
) -> OsslParam {
    crate::ffi::guard(OSSL_PARAM_construct_end(), || {
        param(key, OSSL_PARAM_OCTET_STRING, buf, bsize)
    })
}

/// `OSSL_PARAM_construct_end`: terminator.
#[unsafe(no_mangle)]
pub extern "C" fn OSSL_PARAM_construct_end() -> OsslParam {
    param(core::ptr::null(), 0, core::ptr::null_mut(), 0)
}
