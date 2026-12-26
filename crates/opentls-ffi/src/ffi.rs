//! Safeguards shared by every C entry point (`docs/specs/opentls-ffi.md`
//! §3, CLAUDE.md §0.3): panic interception, pointer and length checks,
//! bounded C strings, opaque handles.
//!
//! Every `unsafe` access to caller memory is concentrated here; the API
//! modules only handle already validated references and slices.

use crate::buffer::OtlsBuffer;
use crate::error::{self, Failure};
use core::ffi::{c_char, c_int};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Largest input buffer accepted by any entry point (anti-DoS cap,
/// `OTLS_MAX_INPUT` in `opentls.h`): 64 MiB.
pub const MAX_INPUT: usize = 64 << 20;

/// Largest C string read (host name, file path), terminator excluded
/// (`OTLS_MAX_CSTRING` in `opentls.h`).
pub const MAX_CSTRING: usize = 4096;

/// Runs a status-returning entry point: clears the thread's last error,
/// runs `f` with panics intercepted, records the failure if any and
/// returns its status (`OTLS_OK` on success). No panic crosses the C
/// boundary (CLAUDE.md §0.3).
pub(crate) fn call(f: impl FnOnce() -> Result<(), Failure>) -> c_int {
    error::clear();
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => error::OK,
        Ok(Err(e)) => error::record(e),
        Err(_) => error::record(Failure::internal()),
    }
}

/// Runs an entry point that does not return a status (accessors, `*_free`):
/// a panic is recorded as the thread's last error and `fail` is returned.
pub(crate) fn guard<R>(fail: R, f: impl FnOnce() -> R) -> R {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(_) => {
            error::record(Failure::internal());
            fail
        }
    }
}

/// Read-only slice over `len` bytes of the caller. `len == 0` gives an
/// empty slice without reading `ptr` (which may then be NULL); otherwise
/// NULL is refused, and so is `len` above [`MAX_INPUT`].
///
/// # Safety
///
/// If `len > 0` and `ptr` is non-null, `ptr` must be readable over `len`
/// bytes and not modified during `'a` (C API contract).
pub(crate) unsafe fn bytes<'a>(
    ptr: *const u8,
    len: usize,
    what: &'static str,
) -> Result<&'a [u8], Failure> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(Failure::null(what));
    }
    if len > MAX_INPUT {
        return Err(Failure::too_large(what));
    }
    // SAFETY: (a) `ptr` non-null (checked), alignment 1; (b) `len` ≤
    // MAX_INPUT < isize::MAX, validity over `len` bytes promised by the
    // caller; (c) read only during `'a`, no concurrent write (C contract).
    Ok(unsafe { core::slice::from_raw_parts(ptr, len) })
}

/// Writable slice over `len` bytes of the caller (receive buffers).
/// `len == 0` gives an empty slice (`ptr` may be NULL); NULL is refused
/// otherwise, and so is `len` above [`MAX_INPUT`].
///
/// # Safety
///
/// If `len > 0` and `ptr` is non-null, `ptr` must be writable over `len`
/// bytes, with no other access during `'a`.
pub(crate) unsafe fn bytes_mut<'a>(
    ptr: *mut u8,
    len: usize,
    what: &'static str,
) -> Result<&'a mut [u8], Failure> {
    if len == 0 {
        return Ok(&mut []);
    }
    if ptr.is_null() {
        return Err(Failure::null(what));
    }
    if len > MAX_INPUT {
        return Err(Failure::too_large(what));
    }
    // SAFETY: (a) `ptr` non-null (checked), alignment 1; (b) `len` ≤
    // MAX_INPUT < isize::MAX, writable over `len` bytes (caller contract);
    // (c) exclusive access during `'a` (caller contract), distinct from
    // any OpenTLS allocation.
    Ok(unsafe { core::slice::from_raw_parts_mut(ptr, len) })
}

/// Read-only array of `count` values of type `T` (arrays of pointers or
/// lengths). `count == 0` gives an empty slice without reading `ptr`
/// (which may then be NULL); otherwise NULL, a misaligned pointer and
/// `count` above `max` are refused.
///
/// # Safety
///
/// If `count > 0` and `ptr` is non-null and aligned, `ptr` must be
/// readable for `count` values of `T`, not modified during `'a`.
pub(crate) unsafe fn array<'a, T>(
    ptr: *const T,
    count: usize,
    max: usize,
    what: &'static str,
) -> Result<&'a [T], Failure> {
    if count == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(Failure::null(what));
    }
    if count > max
        || count
            .checked_mul(size_of::<T>())
            .is_none_or(|b| b > MAX_INPUT)
    {
        return Err(Failure::too_large(what));
    }
    if !ptr.is_aligned() {
        return Err(Failure::invalid(what, "misaligned array"));
    }
    // SAFETY: (a) `ptr` non-null and aligned (checked); (b) `count` values,
    // at most MAX_INPUT bytes < isize::MAX, readable (caller contract);
    // (c) read only during `'a`, no concurrent write (C contract).
    Ok(unsafe { core::slice::from_raw_parts(ptr, count) })
}

/// Byte range `[ptr, ptr + count·size_of::<T>())` of an array, for
/// overlap checks.
pub(crate) fn span<T>(ptr: *const T, count: usize) -> core::ops::Range<usize> {
    let start = ptr.addr();
    start..start.saturating_add(count.saturating_mul(size_of::<T>()))
}

/// Do two byte ranges overlap?
pub(crate) fn overlaps(a: &core::ops::Range<usize>, b: &core::ops::Range<usize>) -> bool {
    a.start < b.end && b.start < a.end
}

/// Reads a NUL-terminated UTF-8 C string of at most [`MAX_CSTRING`] bytes.
/// NULL, a missing terminator within the bound (reading stops at
/// `MAX_CSTRING + 1` bytes) and invalid UTF-8 are refused.
///
/// # Safety
///
/// `p`, if non-null, must point to a NUL-terminated string (or at least
/// `MAX_CSTRING + 1` readable bytes), not modified during `'a`.
pub(crate) unsafe fn cstr<'a>(p: *const c_char, what: &'static str) -> Result<&'a str, Failure> {
    if p.is_null() {
        return Err(Failure::null(what));
    }
    let base = p.cast::<u8>();
    for n in 0..=MAX_CSTRING {
        let at = base.wrapping_add(n);
        // SAFETY: (a) non-null, alignment 1; (b) `n` is at most the index
        // of the terminator (the loop stops at the first NUL), hence inside
        // the C string promised by the caller; (c) read only.
        if unsafe { at.read() } == 0 {
            // SAFETY: the `n` bytes before the terminator were just read one
            // by one: valid under the same contract.
            let raw = unsafe { bytes(base, n, what) }?;
            return core::str::from_utf8(raw).map_err(|_| Failure::invalid(what, "not UTF-8"));
        }
    }
    Err(Failure::too_large(what))
}

/// Allocates an opaque handle handed to C (freed by [`free`]).
pub(crate) fn into_raw<T>(v: T) -> *mut T {
    Box::into_raw(Box::new(v))
}

/// Frees a handle created by [`into_raw`]; nothing if `p` is NULL. The
/// destructor of `T` wipes its secrets.
///
/// # Safety
///
/// `p` must be NULL or come from [`into_raw`] for the same `T`, not freed
/// yet and not used afterwards.
pub(crate) unsafe fn free<T>(p: *mut T) {
    if !p.is_null() {
        // SAFETY: (a) non-null, allocated by `Box` (contract) hence aligned;
        // (b) a valid `T`; (c) the caller gives up ownership: no other
        // access.
        drop(unsafe { Box::from_raw(p) });
    }
}

/// Shared reference to a handle; NULL is refused.
///
/// # Safety
///
/// `p` must be NULL or a live handle of type `T` handed out by this
/// library, with no write to it during `'a`.
pub(crate) unsafe fn handle<'a, T>(p: *const T, what: &'static str) -> Result<&'a T, Failure> {
    // SAFETY: (a) nullness tested by `as_ref`, alignment guaranteed by the
    // `Box` that allocated it; (b) a valid `T` (contract); (c) no concurrent
    // write (contract).
    unsafe { p.as_ref() }.ok_or_else(|| Failure::null(what))
}

/// Exclusive reference to a handle; NULL is refused.
///
/// # Safety
///
/// `p` must be NULL or a live handle of type `T` handed out by this
/// library, with no other access during `'a`.
pub(crate) unsafe fn handle_mut<'a, T>(
    p: *mut T,
    what: &'static str,
) -> Result<&'a mut T, Failure> {
    // SAFETY: (a) nullness tested by `as_mut`, alignment guaranteed by the
    // `Box`; (b) a valid `T` (contract); (c) exclusive access promised by
    // the caller.
    unsafe { p.as_mut() }.ok_or_else(|| Failure::null(what))
}

/// Output slot of a C function (`T *out`): NULL is refused. The slot is
/// written only through [`Out::set`].
pub(crate) struct Out<T> {
    /// Caller's slot, non-null.
    ptr: *mut T,
}

impl<T> Out<T> {
    /// Checks `ptr` before any work is done, so that a NULL output pointer
    /// never wastes or leaks a result.
    pub(crate) fn new(ptr: *mut T, what: &'static str) -> Result<Self, Failure> {
        if ptr.is_null() {
            Err(Failure::null(what))
        } else {
            Ok(Self { ptr })
        }
    }

    /// Writes `v` into the caller's slot.
    ///
    /// # Safety
    ///
    /// The slot must be writable for one `T` (caller contract), with no
    /// other access during the call.
    pub(crate) unsafe fn set(self, v: T) {
        // SAFETY: (a) non-null (checked by `new`); unaligned write, so no
        // alignment requirement; (b) writable for one `T` (contract); (c)
        // exclusive access during the call (contract).
        unsafe { self.ptr.write_unaligned(v) };
    }
}

impl<T> Out<*mut T> {
    /// Moves `v` into a new handle and writes it into the slot.
    ///
    /// # Safety
    ///
    /// As [`Out::set`].
    pub(crate) unsafe fn set_handle(self, v: T) {
        // SAFETY: contract of `set`, passed on by the caller.
        unsafe { self.set(into_raw(v)) };
    }
}

/// Optional input bytes: NULL means "absent" (`len` must then be 0);
/// otherwise as [`bytes`] (a non-null pointer with `len == 0` is an empty
/// value, for example an empty password).
///
/// # Safety
///
/// As [`bytes`].
pub(crate) unsafe fn opt_bytes<'a>(
    ptr: *const u8,
    len: usize,
    what: &'static str,
) -> Result<Option<&'a [u8]>, Failure> {
    if ptr.is_null() {
        if len == 0 {
            return Ok(None);
        }
        return Err(Failure::null(what));
    }
    // SAFETY: contract passed on.
    unsafe { bytes(ptr, len, what) }.map(Some)
}

/// Optional time (`const int64_t *`, seconds since the Unix epoch): NULL
/// means "now" (`None`).
///
/// # Safety
///
/// `p` NULL or readable for one `int64_t`.
pub(crate) unsafe fn opt_time(p: *const i64) -> Result<Option<SystemTime>, Failure> {
    if p.is_null() {
        return Ok(None);
    }
    // SAFETY: (a) non-null (checked); unaligned read, no alignment
    // requirement; (b) readable for one `int64_t` (contract); (c) read only.
    let secs = unsafe { p.read_unaligned() };
    from_unix_seconds(secs).map(Some)
}

/// `SystemTime` of `secs` seconds since the Unix epoch.
pub(crate) fn from_unix_seconds(secs: i64) -> Result<SystemTime, Failure> {
    let d = Duration::from_secs(secs.unsigned_abs());
    if secs >= 0 {
        UNIX_EPOCH.checked_add(d)
    } else {
        UNIX_EPOCH.checked_sub(d)
    }
    .ok_or_else(|| Failure::invalid("time", "out of range"))
}

/// Seconds since the Unix epoch (negative before 1970), saturated.
pub(crate) fn unix_seconds(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => i64::try_from(e.duration().as_secs()).map_or(i64::MIN, |s| -s),
    }
}

/// Checks the output slot `out`, runs `f` and stores its result in a new
/// handle.
///
/// # Safety
///
/// `out` writable for one pointer.
pub(crate) unsafe fn out_handle<T>(
    out: *mut *mut T,
    f: impl FnOnce() -> Result<T, Failure>,
) -> Result<(), Failure> {
    let out = Out::new(out, "out")?;
    let v = f()?;
    // SAFETY: contract passed on.
    unsafe { out.set_handle(v) };
    Ok(())
}

/// Checks the output slot `out`, runs `f` and stores its bytes in a new
/// `otls_buffer` (wiped on free).
///
/// # Safety
///
/// `out` writable for one pointer.
pub(crate) unsafe fn out_buffer(
    out: *mut *mut OtlsBuffer,
    f: impl FnOnce() -> Result<Vec<u8>, Failure>,
) -> Result<(), Failure> {
    // SAFETY: contract passed on.
    unsafe { out_handle(out, || f().map(OtlsBuffer::from_vec)) }
}

/// Checks the output slot `out`, runs `f` and stores its value.
///
/// # Safety
///
/// `out` writable for one `T`.
pub(crate) unsafe fn out_value<T>(
    out: *mut T,
    f: impl FnOnce() -> Result<T, Failure>,
) -> Result<(), Failure> {
    let out = Out::new(out, "out")?;
    let v = f()?;
    // SAFETY: contract passed on.
    unsafe { out.set(v) };
    Ok(())
}

/// C boolean: 1 or 0.
pub(crate) const fn c_bool(b: bool) -> c_int {
    if b { 1 } else { 0 }
}

#[cfg(test)]
// Tests: calls with valid local buffers, one contract per block.
#[allow(
    clippy::multiple_unsafe_ops_per_block,
    clippy::undocumented_unsafe_blocks,
    clippy::unwrap_used
)]
mod tests {
    use super::*;

    #[test]
    fn bytes_checks_null_and_cap() {
        unsafe {
            assert_eq!(bytes(core::ptr::null(), 0, "x").unwrap(), b"");
            assert!(bytes(core::ptr::null(), 1, "x").is_err());
            let v = [1u8, 2, 3];
            assert_eq!(bytes(v.as_ptr(), 3, "x").unwrap(), &v);
            assert!(bytes(v.as_ptr(), MAX_INPUT + 1, "x").is_err());
        }
    }

    #[test]
    fn cstr_is_bounded_and_utf8() {
        unsafe {
            assert_eq!(cstr(c"abc".as_ptr(), "s").unwrap(), "abc");
            assert!(cstr(core::ptr::null(), "s").is_err());
            assert!(cstr(c"\xff".as_ptr(), "s").is_err());
            let long = vec![b'a'; MAX_CSTRING + 8];
            let mut long = long;
            long.push(0);
            assert!(cstr(long.as_ptr().cast(), "s").is_err());
        }
    }

    #[test]
    fn guard_and_call_catch_panics() {
        #[allow(clippy::panic)]
        let s = call(|| panic!("boom"));
        assert_eq!(s, error::INTERNAL);
        #[allow(clippy::panic)]
        let v = guard(7, || panic!("boom"));
        assert_eq!(v, 7);
        assert_eq!(call(|| Ok(())), error::OK);
    }
}
