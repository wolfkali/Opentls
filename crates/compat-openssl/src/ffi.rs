//! Safeguards shared by all C entry points (`docs/specs/compat-openssl.md`
//! §2): panic interception, pointer and length reading, bounded C strings,
//! opaque handles.
//!
//! Every `unsafe` read or write of caller memory is concentrated here; API
//! modules only handle already validated slices.

use core::ffi::{c_char, c_int};
use std::panic::{AssertUnwindSafe, catch_unwind};

/// Maximum length of a C string read (algorithm name, properties…),
/// terminator excluded: beyond it, the string is refused without reading
/// further.
pub(crate) const MAX_CSTR: usize = 4096;

/// Runs `f` while intercepting any panic: it is recorded on the error
/// stack (`ERR_R_INTERNAL_ERROR`) and `fail` is returned. No panic thus
/// crosses the C boundary (CLAUDE.md §0.3).
pub(crate) fn guard<R>(fail: R, f: impl FnOnce() -> R) -> R {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(_) => {
            crate::err::internal_panic();
            fail
        }
    }
}

/// Read-only slice over `len` bytes of the caller. `len == 0` gives an
/// empty slice without reading `ptr` (which may then be null, as OpenSSL
/// accepts); otherwise `None` if `ptr` is null or `len` exceeds
/// `isize::MAX`.
///
/// # Safety
///
/// If `len > 0` and `ptr` is non-null, `ptr` must be readable over `len`
/// bytes, unmodified during `'a` (C API contract).
pub(crate) unsafe fn bytes<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() || isize::try_from(len).is_err() {
        return None;
    }
    // SAFETY: (a) `ptr` non-null, alignment 1; (b) `len ≤ isize::MAX`
    // (both checked above), validity over `len` bytes guaranteed by the
    // caller; (c) read-only during `'a`, no concurrent write (C API
    // contract).
    Some(unsafe { core::slice::from_raw_parts(ptr, len) })
}

/// Like [`bytes`], for a signed C length: `None` if negative.
///
/// # Safety
///
/// See [`bytes`].
pub(crate) unsafe fn bytes_int<'a>(ptr: *const u8, len: c_int) -> Option<&'a [u8]> {
    let len = usize::try_from(len).ok()?;
    // SAFETY: [`bytes`] contract, passed on by the caller.
    unsafe { bytes(ptr, len) }
}

/// Relative position of two caller buffers (input / output of an
/// `*Update` call).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Overlap {
    /// Disjoint (or one of them empty).
    None,
    /// Same start address: in-place operation.
    Exact,
    /// Any other intersection.
    Partial,
}

/// Compares the address ranges `[a, a + alen)` and `[b, b + blen)` without
/// dereferencing anything (CLAUDE.md §0.3.2: overlap checked before a slice
/// is created over one buffer while the other is written).
pub(crate) fn overlap(a: *const u8, alen: usize, b: *const u8, blen: usize) -> Overlap {
    if alen == 0 || blen == 0 || a.is_null() || b.is_null() {
        return Overlap::None;
    }
    let (x, y) = (a.addr(), b.addr());
    if x == y {
        return Overlap::Exact;
    }
    let x_end = x.saturating_add(alen);
    let y_end = y.saturating_add(blen);
    if x < y_end && y < x_end {
        Overlap::Partial
    } else {
        Overlap::None
    }
}

/// Copies `src` into caller memory. Empty `src`: nothing is written (and
/// `dst` may be null). `false` if `dst` is null.
///
/// `src` always belongs to OpenTLS (local buffer), so it cannot overlap
/// `dst`.
///
/// # Safety
///
/// `dst` must be writable over `src.len()` bytes.
pub(crate) unsafe fn write(dst: *mut u8, src: &[u8]) -> bool {
    if src.is_empty() {
        return true;
    }
    if dst.is_null() {
        return false;
    }
    // SAFETY: (a) `dst` non-null, alignment 1; (b) validity over
    // `src.len()` bytes guaranteed by the caller; (c) `src` is an OpenTLS
    // internal buffer, distinct from caller memory: no overlap.
    unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len()) };
    true
}

/// Writes `v` into `*p` if `p` is non-null (optional output parameter,
/// like `unsigned int *s` of `EVP_DigestFinal_ex`).
///
/// # Safety
///
/// `p`, if non-null, must be writable for one `T`.
pub(crate) unsafe fn set<T>(p: *mut T, v: T) {
    if !p.is_null() {
        // SAFETY: (a) non-null; unaligned write, so no alignment
        // requirement; (b) validity for one `T` guaranteed by the caller;
        // (c) exclusive access during the call (C API contract).
        unsafe { p.write_unaligned(v) };
    }
}

/// Reads a NUL-terminated C string of at most [`MAX_CSTR`] bytes. `None`
/// if `p` is null or no terminator is found within the bound (reading then
/// stops at `MAX_CSTR + 1` bytes).
///
/// # Safety
///
/// `p`, if non-null, must point to a valid C string (or at least
/// `MAX_CSTR + 1` readable bytes), unmodified during `'a`.
pub(crate) unsafe fn cstr<'a>(p: *const c_char) -> Option<&'a [u8]> {
    // SAFETY: (a)–(b) `p`: null (refused) or a NUL-terminated C string (C
    // contract), read at most up to the `ffi` bound; (c) read only during the
    // call.
    unsafe { cstr_bounded(p, MAX_CSTR) }
}

/// Like [`cstr`], with bound `max` (data longer than a name: PEM text of
/// `BIO_puts`, `BIO_new_mem_buf(…, -1)`).
///
/// # Safety
///
/// `p`, if non-null, must point to a valid C string (or at least `max + 1`
/// readable bytes), unmodified during `'a`.
pub(crate) unsafe fn cstr_bounded<'a>(p: *const c_char, max: usize) -> Option<&'a [u8]> {
    if p.is_null() {
        return None;
    }
    let base = p.cast::<u8>();
    for n in 0..=max {
        let at = base.wrapping_add(n);
        // SAFETY: (a) non-null, alignment 1; (b) `n` is at most the index
        // of the terminator (the loop stops at the first NUL), hence within
        // the valid C string promised by the caller; (c) read-only.
        if unsafe { at.read() } == 0 {
            // SAFETY: the `n` bytes before the terminator have just been read
            // one by one: they are valid (same contract).
            return unsafe { bytes(base, n) };
        }
    }
    None
}

/// Like [`cstr`], as UTF-8 (algorithm names are ASCII); `None` otherwise.
///
/// # Safety
///
/// See [`cstr`].
pub(crate) unsafe fn cstr_utf8<'a>(p: *const c_char) -> Option<&'a str> {
    // SAFETY: [`cstr`] contract, passed on by the caller.
    core::str::from_utf8(unsafe { cstr(p) }?).ok()
}

/// Allocates an opaque handle handed to C (freed by [`free`]).
pub(crate) fn into_raw<T>(v: T) -> *mut T {
    Box::into_raw(Box::new(v))
}

/// Frees a handle created by [`into_raw`] (nothing if `p` is null); the
/// destructor of `T` wipes its secrets.
///
/// # Safety
///
/// `p` must be null or come from [`into_raw`] for the same `T`, not freed
/// yet and not used afterwards.
pub(crate) unsafe fn free<T>(p: *mut T) {
    if !p.is_null() {
        // SAFETY: (a) non-null, allocated by `Box` (contract) hence aligned;
        // (b) a valid `T`; (c) the caller gives up ownership: no other
        // access.
        drop(unsafe { Box::from_raw(p) });
    }
}

/// Takes back ownership of a handle created by [`into_raw`] (`None` if
/// null): object handed over by the caller (`X509_REQ_set0_signature`…).
///
/// # Safety
///
/// As [`free`]: `p` null or from [`into_raw`] for the same `T`, not freed,
/// not used by the caller afterwards.
pub(crate) unsafe fn take<T>(p: *mut T) -> Option<T> {
    if p.is_null() {
        return None;
    }
    // SAFETY: (a) non-null, allocated by `Box` (contract) hence aligned; (b) a
    // valid `T`; (c) ownership transferred: no other access.
    Some(*unsafe { Box::from_raw(p) })
}

/// Mutable reference to a handle (`None` if null).
///
/// # Safety
///
/// `p` must be null or come from [`into_raw`] for the same `T`, not freed,
/// with no other access during `'a`.
pub(crate) unsafe fn handle_mut<'a, T>(p: *mut T) -> Option<&'a mut T> {
    // SAFETY: (a) nullness tested by `as_mut`, alignment guaranteed by
    // `Box`; (b) a valid `T`; (c) exclusive access promised by the caller.
    unsafe { p.as_mut() }
}

/// Shared reference to a handle (`None` if null).
///
/// # Safety
///
/// `p` must be null or come from [`into_raw`] for the same `T`, not freed,
/// with no write during `'a`.
pub(crate) unsafe fn handle<'a, T>(p: *const T) -> Option<&'a T> {
    // SAFETY: (a) nullness tested by `as_ref`, alignment guaranteed by
    // `Box`; (b) a valid `T`; (c) no concurrent write (contract).
    unsafe { p.as_ref() }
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
    fn cstr_is_bounded() {
        let long = vec![b'a'; MAX_CSTR + 8];
        let mut z = long.clone();
        z.push(0);
        // Terminator beyond the bound: refused.
        // SAFETY: `z` is a valid C string.
        assert_eq!(unsafe { cstr(z.as_ptr().cast()) }, None);
        // SAFETY: valid C string.
        assert_eq!(
            unsafe { cstr(c"SHA2-256".as_ptr()) },
            Some(&b"SHA2-256"[..])
        );
        // SAFETY: null pointer accepted.
        assert_eq!(unsafe { cstr(core::ptr::null()) }, None);
    }

    #[test]
    fn overlap_classification() {
        let buf = [0u8; 64];
        let p = buf.as_ptr();
        assert_eq!(overlap(p, 32, p, 32), Overlap::Exact);
        assert_eq!(overlap(p, 32, p.wrapping_add(4), 32), Overlap::Partial);
        assert_eq!(overlap(p.wrapping_add(4), 32, p, 32), Overlap::Partial);
        assert_eq!(overlap(p, 32, p.wrapping_add(32), 32), Overlap::None);
        assert_eq!(overlap(p.wrapping_add(32), 32, p, 32), Overlap::None);
        assert_eq!(overlap(p, 0, p, 32), Overlap::None);
        assert_eq!(overlap(core::ptr::null(), 8, p, 8), Overlap::None);
    }

    #[test]
    fn empty_and_null_slices() {
        // SAFETY: zero length: `ptr` is not read.
        assert_eq!(unsafe { bytes(core::ptr::null(), 0) }, Some(&[][..]));
        // SAFETY: null pointer refused before reading.
        assert_eq!(unsafe { bytes(core::ptr::null(), 3) }, None);
        // SAFETY: negative length refused before reading.
        assert_eq!(unsafe { bytes_int(b"abc".as_ptr(), -1) }, None);
    }

    #[test]
    fn guard_catches_panics() {
        crate::err::clear();
        #[allow(clippy::panic)]
        let r = guard(0, || -> i32 { panic!("test") });
        assert_eq!(r, 0);
        assert_eq!(
            crate::err::peek_code(),
            Some(crate::err::INTERNAL_ERROR_CODE)
        );
        crate::err::clear();
    }
}
