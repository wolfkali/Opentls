//! `OSSL_PARAM_BLD` (building an `OSSL_PARAM` array that owns its values)
//! and the array helpers `OSSL_PARAM_free`, `OSSL_PARAM_locate`,
//! `OSSL_PARAM_merge`, `OSSL_PARAM_get_BN`,
//! `OSSL_PARAM_get_octet_string_ptr` (`crypto/param_build.c`,
//! `crypto/params.c`), used by libcurl, libssh, libfido2 and libunbound.
//!
//! `OSSL_PARAM_BLD_to_param` returns ONE block from the libc allocator:
//! the array, then the keys and values (8-byte aligned). Its terminator
//! carries the type `OSSL_PARAM_ALLOCATED_END` and, in `data_size`, the
//! size of the block, so that `OSSL_PARAM_free` wipes all of it (values
//! may be private numbers) before freeing.
//!
//! Deviation: keys are copied into the block (OpenSSL keeps the caller's
//! key pointers).

use core::ffi::{c_char, c_int, c_uint, c_void};

use crypto_core::secret::SecretBytes;

use super::{
    OSSL_PARAM_INTEGER, OSSL_PARAM_OCTET_STRING, OSSL_PARAM_UNMODIFIED,
    OSSL_PARAM_UNSIGNED_INTEGER, OSSL_PARAM_UTF8_STRING, OsslParam,
};
use crate::bn::Bignum;
use crate::err::{lib, raise, reason};
use crate::ffi;

/// `OSSL_PARAM_OCTET_PTR`.
const OSSL_PARAM_OCTET_PTR: c_uint = 7;
/// `OSSL_PARAM_ALLOCATED_END` (terminator of a built array).
const OSSL_PARAM_ALLOCATED_END: c_uint = 127;
/// `CRYPTO_R_PARAM_OF_INCOMPATIBLE_TYPE`.
const R_INCOMPATIBLE_TYPE: c_int = 129;
/// `ERR_R_BN_LIB` (common reason).
const R_BN_LIB: c_int = 3 | (0x2 << 18);
/// `CRYPTO_R_NO_PARAMS_TO_MERGE`.
const R_NO_PARAMS_TO_MERGE: c_int = 131;
/// `OSSL_PARAM_MERGE_LIST_MAX`.
const MERGE_LIST_MAX: usize = 128;
/// Largest number of entries walked in a caller's array.
const MAX_WALK: usize = 4096;
/// Largest value accepted by the builder (anti-DoS bound, 16 MiB).
const MAX_VALUE: usize = 16 << 20;

/// One entry of the builder.
struct Item {
    /// Key (NUL-terminated).
    key: std::ffi::CString,
    /// `OSSL_PARAM_*`.
    kind: c_uint,
    /// Value as stored (wiped).
    value: SecretBytes,
    /// `data_size` announced (a UTF-8 string excludes its NUL).
    size: usize,
}

/// `OSSL_PARAM_BLD`.
#[derive(Default)]
pub struct ParamBld {
    /// Entries, in push order.
    items: Vec<Item>,
}

/// `OSSL_PARAM_BLD_new`.
#[unsafe(no_mangle)]
pub extern "C" fn OSSL_PARAM_BLD_new() -> *mut ParamBld {
    ffi::guard(core::ptr::null_mut(), || ffi::into_raw(ParamBld::default()))
}

/// `OSSL_PARAM_BLD_free`.
///
/// # Safety
///
/// `bld`: null or from `OSSL_PARAM_BLD_new`, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_PARAM_BLD_free(bld: *mut ParamBld) {
    // SAFETY: ownership handed over (contract).
    ffi::guard((), || unsafe { ffi::free(bld) });
}

/// Adds an entry; 0 on failure.
///
/// # Safety
///
/// `bld`: null or a live builder; `key`: null or a C string.
unsafe fn push(
    bld: *mut ParamBld,
    key: *const c_char,
    kind: c_uint,
    value: SecretBytes,
    size: usize,
) -> c_int {
    // SAFETY: (a)–(c) null or live builder, exclusive (contract).
    let Some(b) = (unsafe { ffi::handle_mut(bld) }) else {
        raise!(lib::CRYPTO, reason::PASSED_NULL_PARAMETER, c"param_push");
        return 0;
    };
    // SAFETY: bounded C string or null (contract).
    let Some(k) = (unsafe { ffi::cstr(key) }).and_then(|k| std::ffi::CString::new(k).ok()) else {
        raise!(lib::CRYPTO, reason::PASSED_NULL_PARAMETER, c"param_push");
        return 0;
    };
    if value.len() > MAX_VALUE {
        raise!(lib::CRYPTO, reason::PASSED_INVALID_ARGUMENT, c"param_push");
        return 0;
    }
    b.items.push(Item {
        key: k,
        kind,
        value,
        size,
    });
    1
}

/// Native-endian form of a big-endian value.
fn native(mut be: Vec<u8>) -> SecretBytes {
    if cfg!(target_endian = "little") {
        be.reverse();
    }
    SecretBytes::from_vec(be)
}

/// Two's complement (big-endian, `width` bytes) of `-mag`.
fn negate(mag: &[u8], width: usize) -> Vec<u8> {
    let mut v = vec![0u8; width];
    let off = width.saturating_sub(mag.len());
    if let Some(d) = v.get_mut(off..) {
        d.copy_from_slice(
            mag.get(mag.len().saturating_sub(width)..)
                .unwrap_or_default(),
        );
    }
    let mut carry = 1u16;
    for b in v.iter_mut().rev() {
        let x = u16::from(!*b) + carry;
        *b = (x & 0xff) as u8;
        carry = x >> 8;
    }
    v
}

/// `OSSL_PARAM_BLD_push_BN`: unsigned integer of `BN_num_bytes` bytes (at
/// least one), or signed (`OSSL_PARAM_INTEGER`, one more byte) if
/// negative.
///
/// # Safety
///
/// `bld`: null or a live builder; `key`: null or a C string; `bn`: null
/// or a valid `BIGNUM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_PARAM_BLD_push_BN(
    bld: *mut ParamBld,
    key: *const c_char,
    bn: *const Bignum,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: null or valid `BIGNUM` (contract).
        let mag = unsafe { crate::bn::magnitude(bn) }.unwrap_or_default();
        // SAFETY: as above.
        let neg = unsafe { crate::bn::is_negative(bn) };
        let (kind, value) = if neg {
            (OSSL_PARAM_INTEGER, native(negate(&mag, mag.len() + 1)))
        } else {
            let mut be = mag;
            if be.is_empty() {
                be.push(0);
            }
            (OSSL_PARAM_UNSIGNED_INTEGER, native(be))
        };
        let size = value.len();
        // SAFETY: contract forwarded.
        unsafe { push(bld, key, kind, value, size) }
    })
}

/// `OSSL_PARAM_BLD_push_utf8_string` (`bsize == 0`: `strlen(buf)`).
///
/// # Safety
///
/// `bld`, `key` as [`OSSL_PARAM_BLD_push_BN`]; `buf`: readable over
/// `bsize` bytes, or a C string if `bsize == 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_PARAM_BLD_push_utf8_string(
    bld: *mut ParamBld,
    key: *const c_char,
    buf: *const c_char,
    bsize: usize,
) -> c_int {
    ffi::guard(0, || {
        let s = if bsize == 0 {
            // SAFETY: C string (contract), bounded.
            unsafe { ffi::cstr_bounded(buf, MAX_VALUE) }
        } else {
            // SAFETY: `buf` readable over `bsize` bytes (contract).
            unsafe { ffi::bytes(buf.cast(), bsize) }
        };
        let Some(s) = s else {
            raise!(
                lib::CRYPTO,
                reason::PASSED_NULL_PARAMETER,
                c"OSSL_PARAM_BLD_push_utf8_string"
            );
            return 0;
        };
        let mut v = Vec::with_capacity(s.len() + 1);
        v.extend_from_slice(s);
        v.push(0);
        // SAFETY: contract forwarded.
        unsafe {
            push(
                bld,
                key,
                OSSL_PARAM_UTF8_STRING,
                SecretBytes::from_vec(v),
                s.len(),
            )
        }
    })
}

/// `OSSL_PARAM_BLD_push_octet_string`.
///
/// # Safety
///
/// `bld`, `key` as [`OSSL_PARAM_BLD_push_BN`]; `buf`: readable over
/// `bsize` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_PARAM_BLD_push_octet_string(
    bld: *mut ParamBld,
    key: *const c_char,
    buf: *const c_void,
    bsize: usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: `buf` readable over `bsize` bytes (contract).
        let Some(s) = (unsafe { ffi::bytes(buf.cast(), bsize) }) else {
            raise!(
                lib::CRYPTO,
                reason::PASSED_NULL_PARAMETER,
                c"OSSL_PARAM_BLD_push_octet_string"
            );
            return 0;
        };
        // SAFETY: contract forwarded.
        unsafe {
            push(
                bld,
                key,
                OSSL_PARAM_OCTET_STRING,
                SecretBytes::from_slice(s),
                bsize,
            )
        }
    })
}

/// `OSSL_PARAM_BLD_push_int`: signed native `int`.
///
/// # Safety
///
/// `bld`, `key` as [`OSSL_PARAM_BLD_push_BN`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_PARAM_BLD_push_int(
    bld: *mut ParamBld,
    key: *const c_char,
    val: c_int,
) -> c_int {
    ffi::guard(0, || {
        let v = val.to_ne_bytes();
        // SAFETY: contract forwarded.
        unsafe {
            push(
                bld,
                key,
                OSSL_PARAM_INTEGER,
                SecretBytes::from_slice(&v),
                v.len(),
            )
        }
    })
}

/// Terminator of a block of `total` bytes allocated by `CRYPTO_zalloc`
/// (array first): `OSSL_PARAM_free` wipes the whole block. Also used by
/// `EVP_PKEY_todata`.
pub(crate) fn allocated_end(total: usize) -> OsslParam {
    OsslParam {
        key: core::ptr::null(),
        data_type: OSSL_PARAM_ALLOCATED_END,
        data: core::ptr::null_mut(),
        data_size: total,
        return_size: 0,
    }
}

/// Rounds up to a multiple of 8.
const fn align8(n: usize) -> usize {
    n.saturating_add(7) & !7
}

/// `OSSL_PARAM_BLD_to_param`: one block (freed by `OSSL_PARAM_free`); the
/// builder is emptied.
///
/// # Safety
///
/// `bld`: null or a live builder.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_PARAM_BLD_to_param(bld: *mut ParamBld) -> *mut OsslParam {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) null or live builder, exclusive (contract).
        let Some(b) = (unsafe { ffi::handle_mut(bld) }) else {
            raise!(
                lib::CRYPTO,
                reason::PASSED_NULL_PARAMETER,
                c"OSSL_PARAM_BLD_to_param"
            );
            return core::ptr::null_mut();
        };
        let items = core::mem::take(&mut b.items);
        let head = align8((items.len() + 1) * core::mem::size_of::<OsslParam>());
        let mut total = head;
        for it in &items {
            total = total
                .saturating_add(align8(it.key.as_bytes_with_nul().len()))
                .saturating_add(align8(it.value.len().max(1)));
        }
        // SAFETY: allocator without precondition (file not read).
        let block = unsafe { crate::mem::CRYPTO_zalloc(total, core::ptr::null(), 0) }.cast::<u8>();
        if block.is_null() {
            return core::ptr::null_mut();
        }
        let params = block.cast::<OsslParam>();
        let mut off = head;
        for (i, it) in items.iter().enumerate() {
            let key = block.wrapping_add(off);
            // SAFETY: `key` inside the block (sizes summed above), distinct
            // from the source.
            unsafe { ffi::write(key, it.key.as_bytes_with_nul()) };
            off += align8(it.key.as_bytes_with_nul().len());
            let data = block.wrapping_add(off);
            // SAFETY: as above.
            unsafe { ffi::write(data, it.value.expose_secret()) };
            off += align8(it.value.len().max(1));
            let p = OsslParam {
                key: key.cast(),
                data_type: it.kind,
                data: data.cast(),
                data_size: it.size,
                return_size: OSSL_PARAM_UNMODIFIED,
            };
            // SAFETY: (a) 8-aligned slot of the array (malloc alignment);
            // (b) `i < items.len()`, inside `head`; (c) block not shared yet.
            unsafe { params.wrapping_add(i).write(p) };
        }
        let end = OsslParam {
            key: core::ptr::null(),
            data_type: OSSL_PARAM_ALLOCATED_END,
            data: core::ptr::null_mut(),
            data_size: total,
            return_size: 0,
        };
        // SAFETY: last slot of the array, inside `head`.
        unsafe { params.wrapping_add(items.len()).write(end) };
        params
    })
}

/// Number of entries before the terminator of `p` (`None`: unterminated
/// within the bound).
///
/// # Safety
///
/// `p`: non-null terminated array.
unsafe fn count(p: *const OsslParam) -> Option<usize> {
    (0..MAX_WALK).find(|&i| {
        // SAFETY: (a) aligned array; (b) `i` does not go past the
        // terminator, which stops the search; (c) read only.
        unsafe { (*p.wrapping_add(i)).key }.is_null()
    })
}

/// `OSSL_PARAM_free`: wipes a block built by `OSSL_PARAM_BLD_to_param`,
/// then frees the array (`OSSL_PARAM_merge`, `OSSL_PARAM_dup` results).
///
/// # Safety
///
/// `p`: null or an array allocated by OpenTLS, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_PARAM_free(p: *mut OsslParam) {
    ffi::guard((), || {
        if p.is_null() {
            return;
        }
        // SAFETY: terminated array (contract).
        if let Some(n) = unsafe { count(p) } {
            // SAFETY: terminator of the array.
            let end = unsafe { &*p.wrapping_add(n) };
            if end.data_type == OSSL_PARAM_ALLOCATED_END {
                let total = end.data_size;
                // SAFETY: built block of `total` bytes (`to_param`).
                unsafe { crate::mem::cleanse(p.cast(), total) };
            }
        }
        // SAFETY: allocated by the libc allocator (contract).
        unsafe { crate::mem::CRYPTO_free(p.cast(), core::ptr::null(), 0) };
    });
}

/// Entry of `p` named `key`.
///
/// # Safety
///
/// `p`: null or a terminated array; `key`: null or a C string.
unsafe fn locate(p: *const OsslParam, key: *const c_char) -> *const OsslParam {
    // SAFETY: bounded C string or null (contract).
    let Some(k) = (unsafe { ffi::cstr(key) }) else {
        return core::ptr::null();
    };
    if p.is_null() {
        return core::ptr::null();
    }
    for i in 0..MAX_WALK {
        let e = p.wrapping_add(i);
        // SAFETY: entry before or at the terminator.
        let ek = unsafe { (*e).key };
        if ek.is_null() {
            break;
        }
        // SAFETY: entry key: C string (contract).
        if unsafe { ffi::cstr(ek) } == Some(k) {
            return e;
        }
    }
    core::ptr::null()
}

/// `OSSL_PARAM_locate`.
///
/// # Safety
///
/// See `locate`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_PARAM_locate(
    p: *mut OsslParam,
    key: *const c_char,
) -> *mut OsslParam {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: contract forwarded.
        unsafe { locate(p, key) }.cast_mut()
    })
}

/// `OSSL_PARAM_locate_const`.
///
/// # Safety
///
/// See `locate`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_PARAM_locate_const(
    p: *const OsslParam,
    key: *const c_char,
) -> *const OsslParam {
    // SAFETY: contract forwarded.
    ffi::guard(core::ptr::null(), || unsafe { locate(p, key) })
}

/// Entries of an array (at most `MERGE_LIST_MAX`), sorted by key
/// (case-insensitive).
///
/// # Safety
///
/// `p`: null or a terminated array.
unsafe fn sorted(p: *const OsslParam) -> Vec<(Vec<u8>, *const OsslParam)> {
    let mut v = Vec::new();
    if p.is_null() {
        return v;
    }
    for i in 0..MERGE_LIST_MAX {
        let e = p.wrapping_add(i);
        // SAFETY: entry before or at the terminator.
        let k = unsafe { (*e).key };
        // SAFETY: entry key: C string (contract).
        let Some(k) = (unsafe { ffi::cstr(k) }) else {
            break;
        };
        v.push((k.to_ascii_lowercase(), e));
    }
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

/// `OSSL_PARAM_merge`: new array (shallow copies) of the entries of `p1`
/// and `p2` sorted by key; on equal keys, `p2` wins.
///
/// # Safety
///
/// `p1`, `p2`: null or terminated arrays.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_PARAM_merge(
    p1: *const OsslParam,
    p2: *const OsslParam,
) -> *mut OsslParam {
    ffi::guard(core::ptr::null_mut(), || {
        if p1.is_null() && p2.is_null() {
            raise!(
                lib::CRYPTO,
                reason::PASSED_NULL_PARAMETER,
                c"OSSL_PARAM_merge"
            );
            return core::ptr::null_mut();
        }
        // SAFETY: contract forwarded.
        let l1 = unsafe { sorted(p1) };
        // SAFETY: contract forwarded.
        let l2 = unsafe { sorted(p2) };
        if l1.is_empty() && l2.is_empty() {
            raise!(lib::CRYPTO, R_NO_PARAMS_TO_MERGE, c"OSSL_PARAM_merge");
            return core::ptr::null_mut();
        }
        let mut out: Vec<*const OsslParam> = Vec::with_capacity(l1.len() + l2.len());
        let (mut i, mut j) = (0, 0);
        loop {
            match (l1.get(i), l2.get(j)) {
                (None, None) => break,
                (Some(a), None) => {
                    out.push(a.1);
                    i += 1;
                }
                (None, Some(b)) => {
                    out.push(b.1);
                    j += 1;
                }
                (Some(a), Some(b)) => match a.0.cmp(&b.0) {
                    core::cmp::Ordering::Equal => {
                        out.push(b.1);
                        i += 1;
                        j += 1;
                    }
                    core::cmp::Ordering::Greater => {
                        out.push(b.1);
                        j += 1;
                    }
                    core::cmp::Ordering::Less => {
                        out.push(a.1);
                        i += 1;
                    }
                },
            }
        }
        let size = (out.len() + 1) * core::mem::size_of::<OsslParam>();
        // SAFETY: allocator without precondition.
        let arr =
            unsafe { crate::mem::CRYPTO_zalloc(size, core::ptr::null(), 0) }.cast::<OsslParam>();
        if arr.is_null() {
            return core::ptr::null_mut();
        }
        for (n, e) in out.iter().enumerate() {
            // SAFETY: (a)–(c) source entry readable (contract); bitwise
            // copy of a plain C structure.
            let entry = unsafe { e.read() };
            // SAFETY: (a) aligned slot of the new array; (b) `n <
            // out.len()`; (c) array not shared yet.
            unsafe { arr.wrapping_add(n).write(entry) };
        }
        // The terminator stays zeroed (`OSSL_PARAM_END`).
        arr
    })
}

/// Entry behind `p` with `val` checked (errors as OpenSSL).
///
/// # Safety
///
/// `p`: null or a valid entry.
unsafe fn entry<'a>(
    p: *const OsslParam,
    val_null: bool,
    func: &core::ffi::CStr,
) -> Option<&'a OsslParam> {
    // SAFETY: (a)–(c) null or valid entry (contract).
    match unsafe { p.as_ref() } {
        Some(e) if !val_null => Some(e),
        _ => {
            raise!(lib::CRYPTO, reason::PASSED_NULL_PARAMETER, func);
            None
        }
    }
}

/// `OSSL_PARAM_get_BN`: unsigned or signed integer of any size, native
/// order.
///
/// # Safety
///
/// `p`: null or a valid entry; `val`: null or writable (`*val` null or a
/// valid `BIGNUM`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_PARAM_get_BN(p: *const OsslParam, val: *mut *mut Bignum) -> c_int {
    const FUNC: &core::ffi::CStr = c"OSSL_PARAM_get_BN";
    ffi::guard(0, || {
        // SAFETY: contract forwarded.
        let Some(e) = (unsafe { entry(p, val.is_null(), FUNC) }) else {
            return 0;
        };
        if e.data_type != OSSL_PARAM_UNSIGNED_INTEGER && e.data_type != OSSL_PARAM_INTEGER {
            raise!(lib::CRYPTO, R_INCOMPATIBLE_TYPE, FUNC);
            raise!(lib::CRYPTO, R_BN_LIB, FUNC);
            return 0;
        }
        if e.data.is_null() || e.data_size > MAX_VALUE {
            raise!(lib::CRYPTO, reason::PASSED_NULL_PARAMETER, FUNC);
            return 0;
        }
        // SAFETY: `data_size` readable bytes (`OSSL_PARAM` contract).
        let Some(raw) = (unsafe { ffi::bytes(e.data.cast::<u8>(), e.data_size) }) else {
            return 0;
        };
        let mut be = SecretBytes::from_slice(raw);
        if cfg!(target_endian = "little") {
            be.expose_secret_mut().reverse();
        }
        let neg = e.data_type == OSSL_PARAM_INTEGER
            && be.expose_secret().first().is_some_and(|&b| b & 0x80 != 0);
        let mag = if neg {
            SecretBytes::from_vec(negate(be.expose_secret(), be.len()))
        } else {
            be
        };
        // SAFETY: `val` writable, `*val` null or valid (contract).
        if !unsafe { crate::bn::store(val, mag.expose_secret()) } {
            return 0;
        }
        if neg {
            // SAFETY: `val` non-null and readable (contract).
            let bn = unsafe { val.read() };
            // SAFETY: `*val` set just above to a valid `BIGNUM`.
            unsafe { crate::bn::set_negative(bn) };
        }
        1
    })
}

/// `OSSL_PARAM_get_octet_string_ptr`: address of the value (octet string
/// or octet pointer) without copy.
///
/// # Safety
///
/// `p`: null or a valid entry; `val`: null or writable; `used_len`: null
/// or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_PARAM_get_octet_string_ptr(
    p: *const OsslParam,
    val: *mut *const c_void,
    used_len: *mut usize,
) -> c_int {
    const FUNC: &core::ffi::CStr = c"OSSL_PARAM_get_octet_string_ptr";
    ffi::guard(0, || {
        // SAFETY: contract forwarded.
        let Some(e) = (unsafe { entry(p, val.is_null(), FUNC) }) else {
            return 0;
        };
        let ptr = match e.data_type {
            OSSL_PARAM_OCTET_PTR if !e.data.is_null() => {
                // SAFETY: an octet pointer entry holds a `void *`
                // (`OSSL_PARAM` contract); unaligned read.
                unsafe { e.data.cast::<*const c_void>().read_unaligned() }
            }
            OSSL_PARAM_OCTET_STRING => e.data.cast_const(),
            _ => {
                raise!(lib::CRYPTO, R_INCOMPATIBLE_TYPE, c"get_string_ptr_internal");
                return 0;
            }
        };
        // SAFETY: optional output (contract).
        unsafe { ffi::set(used_len, e.data_size) };
        // SAFETY: `val` non-null (checked), writable (contract).
        unsafe { ffi::set(val, ptr) };
        1
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn twos_complement() {
        assert_eq!(negate(&[0x01], 2), vec![0xff, 0xff]);
        assert_eq!(negate(&[0x80], 2), vec![0xff, 0x80]);
        assert_eq!(negate(&[0xff, 0xff], 2), vec![0x00, 0x01]);
    }
}
