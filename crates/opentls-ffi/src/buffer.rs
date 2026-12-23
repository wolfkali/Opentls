//! Output buffers (`otls_buffer`): every variable-length result is returned
//! as an opaque buffer owned by the caller and freed by `otls_buffer_free`,
//! which wipes it. No caller-provided size query.

use crate::ffi;
use core::sync::atomic::{Ordering, compiler_fence};

/// Opaque `otls_buffer`: bytes followed by one NUL byte that is not counted
/// in the length, so that a text result can be read as a C string.
pub struct OtlsBuffer {
    /// Content plus the trailing NUL.
    bytes: Vec<u8>,
}

/// Only the length: a buffer may hold secrets (opened plaintext, QUIC
/// traffic secrets).
impl core::fmt::Debug for OtlsBuffer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OtlsBuffer")
            .field("len", &self.len())
            .finish()
    }
}

/// Overwrites `bytes` with zeros in a way the compiler keeps.
fn wipe(bytes: &mut [u8]) {
    for b in bytes {
        // SAFETY: (a) `b` is a valid, aligned `&mut u8`; (b) one byte;
        // (c) exclusive access through `&mut`. Volatile so that the
        // compiler does not remove the write to memory about to be freed.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

impl OtlsBuffer {
    /// Buffer holding a copy of `data`.
    pub(crate) fn new(data: &[u8]) -> Self {
        let mut bytes = Vec::with_capacity(data.len().saturating_add(1));
        bytes.extend_from_slice(data);
        bytes.push(0);
        Self { bytes }
    }

    /// Buffer taking `data`. The NUL is appended in place when `data` has
    /// spare capacity; otherwise the content is copied into an exact-size
    /// allocation and `data` is wiped before being freed, so that no copy
    /// of a secret is left behind by a reallocation.
    pub(crate) fn from_vec(mut data: Vec<u8>) -> Self {
        if data.len() < data.capacity() {
            data.push(0);
            return Self { bytes: data };
        }
        let buf = Self::new(&data);
        wipe(&mut data);
        buf
    }

    /// Length without the trailing NUL.
    fn len(&self) -> usize {
        self.bytes.len().saturating_sub(1)
    }
}

impl Drop for OtlsBuffer {
    /// Wipes the content: a buffer may hold secret material (decrypted
    /// data, keys exported under a password).
    fn drop(&mut self) {
        wipe(&mut self.bytes);
    }
}

/// Pointer to the content of `buf` (followed by a NUL byte); NULL if `buf`
/// is NULL. Valid until `otls_buffer_free(buf)`.
///
/// # Safety
///
/// `buf` must be NULL or a live buffer returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_buffer_data(buf: *const OtlsBuffer) -> *const u8 {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: (a)–(c) `buf`: NULL (refused) or a live buffer (contract),
        // read only.
        match unsafe { ffi::handle(buf, "buf") } {
            Ok(b) => b.bytes.as_ptr(),
            Err(_) => core::ptr::null(),
        }
    })
}

/// Length of the content of `buf` in bytes (trailing NUL excluded); 0 if
/// `buf` is NULL.
///
/// # Safety
///
/// `buf` must be NULL or a live buffer returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_buffer_len(buf: *const OtlsBuffer) -> usize {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `buf`: NULL (refused) or a live buffer (contract),
        // read only.
        unsafe { ffi::handle(buf, "buf") }.map_or(0, OtlsBuffer::len)
    })
}

/// Wipes and frees `buf`; nothing if NULL.
///
/// # Safety
///
/// `buf` must be NULL or a buffer returned by this library, not freed yet
/// and not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_buffer_free(buf: *mut OtlsBuffer) {
    ffi::guard((), || {
        // SAFETY: (a)–(c) `buf`: NULL or a live buffer whose ownership the
        // caller gives up (contract).
        unsafe { ffi::free(buf) }
    });
}

#[cfg(test)]
#[allow(
    clippy::undocumented_unsafe_blocks,
    clippy::multiple_unsafe_ops_per_block
)]
mod tests {
    use super::*;

    #[test]
    fn buffer_is_nul_terminated() {
        let b = ffi::into_raw(OtlsBuffer::new(b"abc"));
        unsafe {
            assert_eq!(otls_buffer_len(b), 3);
            let p = otls_buffer_data(b);
            assert_eq!(core::slice::from_raw_parts(p, 4), b"abc\0");
            otls_buffer_free(b);
            otls_buffer_free(core::ptr::null_mut());
            assert_eq!(otls_buffer_len(core::ptr::null()), 0);
            assert!(otls_buffer_data(core::ptr::null()).is_null());
        }
        let e = OtlsBuffer::from_vec(Vec::new());
        assert_eq!(e.len(), 0);
    }

    #[test]
    fn from_vec_appends_nul_without_losing_content() {
        // Full vector: copied into a new allocation.
        let full = vec![7u8; 5];
        assert_eq!(full.len(), full.capacity());
        let b = OtlsBuffer::from_vec(full);
        assert_eq!(b.bytes, [7, 7, 7, 7, 7, 0]);
        // Spare capacity: the NUL is appended in place.
        let mut spare = Vec::with_capacity(8);
        spare.extend_from_slice(b"xyz");
        let p = spare.as_ptr();
        let b = OtlsBuffer::from_vec(spare);
        assert_eq!(b.bytes, b"xyz\0");
        assert_eq!(b.bytes.as_ptr(), p);
    }

    #[test]
    fn debug_shows_only_the_length() {
        let b = OtlsBuffer::new(b"top secret");
        let s = format!("{b:?}");
        assert_eq!(s, "OtlsBuffer { len: 10 }");
    }
}
