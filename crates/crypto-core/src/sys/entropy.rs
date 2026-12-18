//! Kernel entropy (`docs/specs/crypto-core.md` §1.7) and `fork()` detection.
//!
//! - Linux/Android: `getrandom(2)` without flags, which blocks until the
//!   kernel pool is initialised and never blocks afterwards; falls back to
//!   `/dev/urandom` if the system call is missing (kernel < 3.17) or filtered
//!   (seccomp).
//! - macOS/iOS/BSD/illumos: `getentropy(3)` in chunks of 256 bytes.
//! - Windows: `ProcessPrng` (bcryptprimitives.dll), like the Rust standard
//!   library.
//! - Other Unix: `/dev/urandom`.
//!
//! Validation: tests `fills_large_and_small_buffers`,
//! `fork_token_is_stable_without_fork`; `tests/rand_fork.rs`.

use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::Once;

use crate::Error;

/// Fills `buf` with bytes from the operating system's generator.
///
/// # Errors
///
/// [`Error::EntropySource`] if the source is unavailable or fails.
pub(crate) fn fill(buf: &mut [u8]) -> Result<(), Error> {
    if buf.is_empty() {
        return Ok(());
    }
    imp::fill(buf)
}

/// Fallback: read `/dev/urandom` (systems without `getrandom`).
#[cfg(unix)]
#[allow(dead_code)]
fn urandom(buf: &mut [u8]) -> Result<(), Error> {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(buf))
        .map_err(|_| Error::EntropySource)
}

/// `getrandom(2)` system call (Linux/Android).
#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use core::ffi::{c_uint, c_void};
    use std::io::ErrorKind;

    use crate::Error;

    unsafe extern "C" {
        /// `ssize_t getrandom(void *buf, size_t buflen, unsigned int flags)`
        /// (glibc ≥ 2.25, musl ≥ 1.1.20, bionic).
        fn getrandom(buf: *mut c_void, buflen: usize, flags: c_uint) -> isize;
    }

    /// Fills `buf`; retries after `EINTR` and partial reads.
    pub(super) fn fill(mut buf: &mut [u8]) -> Result<(), Error> {
        while !buf.is_empty() {
            // SAFETY: `buf` is a live mutable slice: the pointer is
            // valid for writes of `buf.len()` bytes and unaliased for the duration
            // of the call; the kernel never writes beyond `buflen`.
            let r = unsafe { getrandom(buf.as_mut_ptr().cast(), buf.len(), 0) };
            if r < 0 {
                match std::io::Error::last_os_error().kind() {
                    ErrorKind::Interrupted => continue,
                    // ENOSYS (old kernel) or EPERM (seccomp): fall back.
                    ErrorKind::Unsupported | ErrorKind::PermissionDenied => {
                        return super::urandom(buf);
                    }
                    _ => return Err(Error::EntropySource),
                }
            }
            let n = usize::try_from(r).map_err(|_| Error::EntropySource)?;
            if n == 0 {
                return Err(Error::EntropySource);
            }
            buf = buf.get_mut(n..).ok_or(Error::EntropySource)?;
        }
        Ok(())
    }
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "openbsd",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    target_os = "illumos",
    target_os = "solaris"
))]
mod imp {
    use core::ffi::{c_int, c_void};

    use crate::Error;

    unsafe extern "C" {
        /// `int getentropy(void *buf, size_t buflen)`, `buflen <= 256`.
        fn getentropy(buf: *mut c_void, buflen: usize) -> c_int;
    }

    pub(super) fn fill(buf: &mut [u8]) -> Result<(), Error> {
        for chunk in buf.chunks_mut(256) {
            // SAFETY: `chunk` is a live mutable slice of at most 256
            // bytes (the `getentropy` limit), valid for writes and unaliased
            // for the duration of the call.
            let r = unsafe { getentropy(chunk.as_mut_ptr().cast(), chunk.len()) };
            if r != 0 {
                return Err(Error::EntropySource);
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
mod imp {
    use crate::Error;

    #[link(name = "bcryptprimitives", kind = "raw-dylib")]
    unsafe extern "system" {
        /// `BOOL ProcessPrng(PBYTE pbData, SIZE_T cbData)`; always returns
        /// TRUE according to the documentation.
        fn ProcessPrng(pbdata: *mut u8, cbdata: usize) -> i32;
    }

    pub(super) fn fill(buf: &mut [u8]) -> Result<(), Error> {
        // SAFETY: `buf` is a live mutable slice, valid for writes of
        // `buf.len()` bytes and unaliased for the duration of the call.
        let ok = unsafe { ProcessPrng(buf.as_mut_ptr(), buf.len()) };
        if ok == 0 {
            Err(Error::EntropySource)
        } else {
            Ok(())
        }
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "openbsd",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    target_os = "illumos",
    target_os = "solaris",
    windows
)))]
mod imp {
    use crate::Error;

    #[cfg(unix)]
    pub(super) fn fill(buf: &mut [u8]) -> Result<(), Error> {
        super::urandom(buf)
    }

    #[cfg(not(unix))]
    pub(super) fn fill(_buf: &mut [u8]) -> Result<(), Error> {
        Err(Error::EntropySource)
    }
}

// ---------------------------------------------------------------------------
// fork() detection
// ---------------------------------------------------------------------------

/// Number of `fork()` calls undergone by this process (incremented in the child).
static FORK_GENERATION: AtomicU64 = AtomicU64::new(0);
/// True if the `pthread_atfork` handler was successfully installed.
static ATFORK_INSTALLED: AtomicU64 = AtomicU64::new(0);
/// One-time registration of the `pthread_atfork` handler.
static REGISTER: Once = Once::new();

#[cfg(unix)]
unsafe extern "C" {
    /// `int pthread_atfork(void (*prepare)(void), void (*parent)(void),
    /// void (*child)(void))`.
    fn pthread_atfork(
        prepare: Option<unsafe extern "C" fn()>,
        parent: Option<unsafe extern "C" fn()>,
        child: Option<unsafe extern "C" fn()>,
    ) -> core::ffi::c_int;
}

/// Runs in the child right after `fork()`: a single atomic
/// operation, async-signal-safe.
#[cfg(unix)]
extern "C" fn on_fork_child() {
    FORK_GENERATION.fetch_add(1, Ordering::Relaxed);
}

/// Installs the `fork()` handler (once).
fn register() {
    #[cfg(unix)]
    {
        // SAFETY: `on_fork_child` is an `extern "C"` function without
        // arguments, with static lifetime, that only performs an atomic
        // increment; the other two handlers are null (allowed by
        // POSIX). Called only once thanks to `Once`.
        let r = unsafe { pthread_atfork(None, None, Some(on_fork_child)) };
        if r == 0 {
            ATFORK_INSTALLED.store(1, Ordering::Relaxed);
        }
    }
}

/// Token that changes on every `fork()`: the `pthread_atfork` counter if the
/// handler is installed, otherwise the PID (slower but safe fallback).
pub(crate) fn fork_token() -> u64 {
    REGISTER.call_once(register);
    if ATFORK_INSTALLED.load(Ordering::Relaxed) == 1 {
        FORK_GENERATION.load(Ordering::Relaxed)
    } else {
        (1 << 63) | u64::from(std::process::id())
    }
}

#[cfg(test)]
mod tests {
    use super::{fill, fork_token};

    #[test]
    fn fills_large_and_small_buffers() {
        for len in [0usize, 1, 16, 255, 256, 257, 4096, 100_000] {
            let mut a = vec![0u8; len];
            let mut b = vec![0u8; len];
            fill(&mut a).unwrap();
            fill(&mut b).unwrap();
            if len >= 16 {
                assert_ne!(a, b, "len={len}");
                assert!(a.iter().any(|&x| x != 0));
            }
        }
    }

    #[test]
    fn fork_token_is_stable_without_fork() {
        assert_eq!(fork_token(), fork_token());
    }
}
