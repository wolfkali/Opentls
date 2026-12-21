//! Memory (`CRYPTO_malloc`, `CRYPTO_free`, … `OPENSSL_cleanse`,
//! `CRYPTO_memcmp`).
//!
//! Every block returned to C by these functions comes from the libc
//! allocator, so that `OPENSSL_free` (macro of `CRYPTO_free`) can free
//! whatever OpenTLS or the caller allocated, as with OpenSSL. The `clear_`
//! variants wipe the content before freeing.

use core::ffi::{c_char, c_int, c_void};
use core::sync::atomic::{Ordering, compiler_fence};

use crate::err::{lib, raise, reason};
use crate::ffi;

unsafe extern "C" {
    /// libc `malloc`.
    fn malloc(n: usize) -> *mut c_void;
    /// libc `calloc`.
    fn calloc(n: usize, size: usize) -> *mut c_void;
    /// libc `realloc`.
    fn realloc(p: *mut c_void, n: usize) -> *mut c_void;
    /// libc `free`.
    fn free(p: *mut c_void);
}

/// Records an allocation failure (`ERR_R_MALLOC_FAILURE`).
fn alloc_failed(func: &core::ffi::CStr) {
    raise!(lib::CRYPTO, reason::MALLOC_FAILURE, func);
}

/// Wipes `len` bytes at `p` with volatile writes the compiler cannot
/// elide.
///
/// # Safety
///
/// `p` must be writable over `len` bytes (or `len == 0`).
pub(crate) unsafe fn cleanse(p: *mut u8, len: usize) {
    for i in 0..len {
        // SAFETY: (a) non-null (tested by the caller), alignment 1;
        // (b) `i < len`, inside the block; (c) exclusive access (contract).
        unsafe { p.wrapping_add(i).write_volatile(0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// `CRYPTO_malloc`: `num` uninitialized bytes; `num == 0`: null.
///
/// # Safety
///
/// No precondition (`file` is not read).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CRYPTO_malloc(
    num: usize,
    _file: *const c_char,
    _line: c_int,
) -> *mut c_void {
    ffi::guard(core::ptr::null_mut(), || {
        if num == 0 {
            return core::ptr::null_mut();
        }
        // SAFETY: `malloc` has no precondition.
        let p = unsafe { malloc(num) };
        if p.is_null() {
            alloc_failed(c"CRYPTO_malloc");
        }
        p
    })
}

/// `CRYPTO_zalloc`: like `CRYPTO_malloc`, zeroed.
///
/// # Safety
///
/// No precondition.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CRYPTO_zalloc(
    num: usize,
    _file: *const c_char,
    _line: c_int,
) -> *mut c_void {
    ffi::guard(core::ptr::null_mut(), || {
        if num == 0 {
            return core::ptr::null_mut();
        }
        // SAFETY: `calloc` has no precondition.
        let p = unsafe { calloc(1, num) };
        if p.is_null() {
            alloc_failed(c"CRYPTO_zalloc");
        }
        p
    })
}

/// `CRYPTO_realloc`: `ptr` null: `CRYPTO_malloc`; `num == 0`: frees and
/// returns null.
///
/// # Safety
///
/// `ptr` must be null or come from the libc allocator.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CRYPTO_realloc(
    ptr: *mut c_void,
    num: usize,
    file: *const c_char,
    line: c_int,
) -> *mut c_void {
    ffi::guard(core::ptr::null_mut(), || {
        if ptr.is_null() {
            // SAFETY: no precondition.
            return unsafe { CRYPTO_malloc(num, file, line) };
        }
        if num == 0 {
            // SAFETY: `ptr` comes from the libc (contract).
            unsafe { free(ptr) };
            return core::ptr::null_mut();
        }
        // SAFETY: `ptr` comes from the libc (contract).
        let p = unsafe { realloc(ptr, num) };
        if p.is_null() {
            alloc_failed(c"CRYPTO_realloc");
        }
        p
    })
}

/// `CRYPTO_free` (`OPENSSL_free`): nothing if `ptr` is null.
///
/// # Safety
///
/// `ptr` must be null or come from the libc allocator, not freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CRYPTO_free(ptr: *mut c_void, _file: *const c_char, _line: c_int) {
    crate::ffi::guard((), || {
        if !ptr.is_null() {
            // SAFETY: `ptr` comes from the libc, not freed (contract).
            unsafe { free(ptr) };
        }
    })
}

/// `CRYPTO_clear_free`: wipes `num` bytes then frees.
///
/// # Safety
///
/// `ptr` must be null or come from the libc, valid over `num` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CRYPTO_clear_free(
    ptr: *mut c_void,
    num: usize,
    file: *const c_char,
    line: c_int,
) {
    crate::ffi::guard((), || {
        if ptr.is_null() {
            return;
        }
        // SAFETY: block valid over `num` bytes (contract).
        unsafe { cleanse(ptr.cast(), num) };
        // SAFETY: (a)–(b) `ptr`: null or allocated by the matching constructor
        // and not yet freed (C contract); (c) ownership handed over, not used
        // afterwards.
        unsafe { CRYPTO_free(ptr, file, line) };
    })
}

/// `CRYPTO_clear_realloc`: reallocation that wipes the old block (or the
/// dropped part if it shrinks).
///
/// # Safety
///
/// `ptr` must be null or come from the libc, valid over `old_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CRYPTO_clear_realloc(
    ptr: *mut c_void,
    old_len: usize,
    num: usize,
    file: *const c_char,
    line: c_int,
) -> *mut c_void {
    ffi::guard(core::ptr::null_mut(), || {
        if ptr.is_null() {
            // SAFETY: no precondition.
            return unsafe { CRYPTO_malloc(num, file, line) };
        }
        if num == 0 {
            // SAFETY: block valid over `old_len` bytes (contract).
            unsafe { CRYPTO_clear_free(ptr, old_len, file, line) };
            return core::ptr::null_mut();
        }
        if num < old_len {
            // SAFETY: the tail `[num, old_len)` is inside the block (contract).
            unsafe { cleanse(ptr.cast::<u8>().wrapping_add(num), old_len - num) };
            return ptr;
        }
        // SAFETY: no precondition.
        let p = unsafe { CRYPTO_malloc(num, file, line) };
        if !p.is_null() {
            // SAFETY: `ptr` valid over `old_len ≤ num` bytes, `p` over
            // `num`; distinct blocks (fresh allocation).
            unsafe { core::ptr::copy_nonoverlapping(ptr.cast::<u8>(), p.cast::<u8>(), old_len) };
            // SAFETY: old block valid over `old_len` bytes.
            unsafe { CRYPTO_clear_free(ptr, old_len, file, line) };
        }
        p
    })
}

/// Copies `src` into a fresh libc block, followed by a NUL if `nul`.
fn dup(src: &[u8], nul: bool, file: *const c_char, line: c_int) -> *mut c_void {
    let n = src.len() + usize::from(nul);
    // SAFETY: no precondition.
    let p = unsafe { CRYPTO_malloc(n.max(1), file, line) };
    if !p.is_null() {
        let mut v = src.to_vec();
        if nul {
            v.push(0);
        }
        // SAFETY: fresh block of `n ≥ v.len()` bytes.
        unsafe { ffi::write(p.cast(), &v) };
    }
    p
}

/// `CRYPTO_strdup` (`OPENSSL_strdup`).
///
/// # Safety
///
/// `s` must be null or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CRYPTO_strdup(
    s: *const c_char,
    file: *const c_char,
    line: c_int,
) -> *mut c_char {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: valid C string or null (contract).
        match unsafe { ffi::cstr(s) } {
            Some(b) => dup(b, true, file, line).cast(),
            None => core::ptr::null_mut(),
        }
    })
}

/// `CRYPTO_strndup` (`OPENSSL_strndup`): at most `n` bytes, then a NUL.
///
/// # Safety
///
/// `s` must be null or point to a C string, or at least `n` readable
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CRYPTO_strndup(
    s: *const c_char,
    n: usize,
    file: *const c_char,
    line: c_int,
) -> *mut c_char {
    ffi::guard(core::ptr::null_mut(), || {
        if s.is_null() {
            return core::ptr::null_mut();
        }
        let base = s.cast::<u8>();
        let mut len = 0;
        // SAFETY: byte-by-byte read up to the NUL or `n` (contract).
        while len < n && unsafe { base.wrapping_add(len).read() } != 0 {
            len += 1;
        }
        // SAFETY: the `len` bytes have just been read.
        let b = unsafe { ffi::bytes(base, len) }.unwrap_or_default();
        dup(b, true, file, line).cast()
    })
}

/// `CRYPTO_memdup` (`OPENSSL_memdup`): null if `data` is null or
/// `siz ≥ INT_MAX`.
///
/// # Safety
///
/// `data` must be null or readable over `siz` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CRYPTO_memdup(
    data: *const c_void,
    siz: usize,
    file: *const c_char,
    line: c_int,
) -> *mut c_void {
    ffi::guard(core::ptr::null_mut(), || {
        if data.is_null() || siz >= c_int::MAX as usize {
            return core::ptr::null_mut();
        }
        // SAFETY: `data` valid over `siz` bytes (contract).
        match unsafe { ffi::bytes(data.cast(), siz) } {
            Some(b) => dup(b, false, file, line),
            None => core::ptr::null_mut(),
        }
    })
}

/// `OPENSSL_cleanse`: wipes `len` bytes (writes the compiler cannot
/// elide).
///
/// # Safety
///
/// `ptr` must be null or writable over `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_cleanse(ptr: *mut c_void, len: usize) {
    crate::ffi::guard((), || {
        if !ptr.is_null() {
            // SAFETY: block valid over `len` bytes (contract).
            unsafe { cleanse(ptr.cast(), len) };
        }
    })
}

/// `CRYPTO_memcmp`: constant-time comparison; 0 if equal, 1 otherwise (as
/// OpenSSL's x86_64 assembly version).
///
/// # Safety
///
/// `a` and `b` must be readable over `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CRYPTO_memcmp(a: *const c_void, b: *const c_void, len: usize) -> c_int {
    ffi::guard(1, || {
        // SAFETY: blocks valid over `len` bytes (contract).
        let (Some(a), Some(b)) = (unsafe { ffi::bytes(a.cast(), len) }, unsafe {
            ffi::bytes(b.cast(), len)
        }) else {
            return 1;
        };
        c_int::from(!crypto_core::ct::eq(a, b))
    })
}

/// `CRYPTO_secure_clear_free`: OpenTLS has no separate secure heap
/// (`CRYPTO_secure_malloc` would come from the same allocator), so this
/// is `CRYPTO_clear_free`: wipes `num` bytes, then frees.
///
/// # Safety
///
/// `ptr` must be null or come from the libc allocator, valid over `num`
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CRYPTO_secure_clear_free(
    ptr: *mut c_void,
    num: usize,
    file: *const c_char,
    line: c_int,
) {
    // SAFETY: contract forwarded.
    crate::ffi::guard((), || unsafe { CRYPTO_clear_free(ptr, num, file, line) });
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

    #[test]
    fn alloc_roundtrip() {
        // SAFETY: calls conform to the API.
        unsafe {
            assert!(CRYPTO_malloc(0, core::ptr::null(), 0).is_null());
            let p = CRYPTO_strdup(c"abc".as_ptr(), core::ptr::null(), 0);
            assert_eq!(ffi::cstr(p), Some(&b"abc"[..]));
            let q = CRYPTO_strndup(c"abcdef".as_ptr(), 2, core::ptr::null(), 0);
            assert_eq!(ffi::cstr(q), Some(&b"ab"[..]));
            let r = CRYPTO_clear_realloc(p.cast(), 4, 16, core::ptr::null(), 0);
            assert_eq!(ffi::cstr(r.cast()), Some(&b"abc"[..]));
            CRYPTO_clear_free(r, 16, core::ptr::null(), 0);
            CRYPTO_free(q.cast(), core::ptr::null(), 0);
            assert_eq!(
                CRYPTO_memcmp(c"ab".as_ptr().cast(), c"ac".as_ptr().cast(), 2),
                1
            );
            assert_eq!(
                CRYPTO_memcmp(c"ab".as_ptr().cast(), c"ab".as_ptr().cast(), 2),
                0
            );
        }
    }
}
