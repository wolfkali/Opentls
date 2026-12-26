//! Status codes (`otls_status`), the per-thread last error
//! (`otls_last_error_message`, `otls_last_error_alert`,
//! `otls_last_error_certificate`) and the library version (`otls_version`).
//!
//! Status values are `opentls::Error::code()` (`docs/specs/opentls-api.md`
//! §6.5.1), unchanged; values from 1000 are specific to the C ABI
//! (`docs/specs/opentls-ffi.md` §4).

use core::ffi::{c_char, c_int};
use std::borrow::Cow;
use std::cell::Cell;
use std::ffi::CString;
use std::sync::OnceLock;

/// `OTLS_OK`.
pub const OK: c_int = 0;
/// `OTLS_ERR_IO`: transport error (including a truncated stream).
pub const IO: c_int = 1;
/// `OTLS_ERR_PROTOCOL`: protocol violation detected locally.
pub const PROTOCOL: c_int = 2;
/// `OTLS_ERR_ALERT_RECEIVED`: fatal alert received from the peer.
pub const ALERT_RECEIVED: c_int = 3;
/// `OTLS_ERR_CERTIFICATE`: certificate chain refused (reason:
/// `otls_last_error_certificate`).
pub const CERTIFICATE: c_int = 4;
/// `OTLS_ERR_PROHIBITED`: refused by the security policy (CLAUDE.md §0.2).
pub const PROHIBITED: c_int = 5;
/// `OTLS_ERR_CONFIG`: invalid configuration.
pub const CONFIG: c_int = 6;
/// `OTLS_ERR_INVALID_INPUT`: invalid argument, input too large, call out of
/// sequence.
pub const INVALID_INPUT: c_int = 7;
/// `OTLS_ERR_DECRYPTION`: wrong password or damaged protected input.
pub const DECRYPTION: c_int = 8;
/// `OTLS_ERR_CRYPTO`: failure of a primitive or of the random generator.
pub const CRYPTO: c_int = 9;
/// `OTLS_ERR_CLOSED`: connection closed or already failed.
pub const CLOSED: c_int = 10;
/// `OTLS_ERR_POLICY`: the security profile cannot be met.
pub const POLICY: c_int = 11;
/// `OTLS_ERR_BAD_SIGNATURE`: a signature does not verify.
pub const BAD_SIGNATURE: c_int = 12;
/// `OTLS_ERR_INTERNAL`: panic caught at the C boundary (a bug).
pub const INTERNAL: c_int = 1000;
/// `OTLS_ERR_NULL_POINTER`: a required pointer argument was NULL.
pub const NULL_POINTER: c_int = 1001;

/// Failure of an entry point, as recorded for `otls_last_error_*`.
#[derive(Debug)]
pub(crate) struct Failure {
    /// `otls_status` value returned.
    status: c_int,
    /// Constant explanation (never peer data, keys or passwords).
    message: Cow<'static, str>,
    /// TLS alert code involved, if any.
    alert: Option<u8>,
    /// `OTLS_CERT_*` reason, 0 if none.
    certificate: c_int,
}

impl Failure {
    /// Failure with no alert and no certificate reason.
    fn plain(status: c_int, message: impl Into<Cow<'static, str>>) -> Self {
        Self {
            status,
            message: message.into(),
            alert: None,
            certificate: 0,
        }
    }

    /// A required pointer argument `what` was NULL.
    pub(crate) fn null(what: &'static str) -> Self {
        Self::plain(NULL_POINTER, format!("{what}: NULL pointer"))
    }

    /// Input `what` exceeds its cap.
    pub(crate) fn too_large(what: &'static str) -> Self {
        Self::plain(INVALID_INPUT, format!("{what}: input too large"))
    }

    /// Input `what` is invalid (`why`).
    pub(crate) fn invalid(what: &'static str, why: &'static str) -> Self {
        Self::plain(INVALID_INPUT, format!("{what}: {why}"))
    }

    /// `otls_status` value of this failure.
    pub(crate) fn status(&self) -> c_int {
        self.status
    }

    /// `failed` of `count` signatures of a batch did not verify.
    pub(crate) fn bad_signatures(failed: usize, count: usize) -> Self {
        Self::plain(
            BAD_SIGNATURE,
            format!("{failed} of {count} signatures did not verify"),
        )
    }

    /// Panic caught at the C boundary.
    pub(crate) fn internal() -> Self {
        Self::plain(INTERNAL, "internal error (panic caught at the C boundary)")
    }
}

impl From<opentls::Error> for Failure {
    fn from(e: opentls::Error) -> Self {
        Self {
            status: e.code(),
            message: Cow::Owned(e.to_string()),
            alert: e.alert(),
            certificate: e.certificate_error().map_or(0, |c| c.code()),
        }
    }
}

/// Last error of the thread.
struct Last {
    /// Message as a C string (NUL bytes of the text replaced).
    message: CString,
    /// Alert code, -1 if none.
    alert: c_int,
    /// `OTLS_CERT_*` reason.
    certificate: c_int,
}

thread_local! {
    /// Last error recorded on this thread (`None`: last call succeeded).
    static LAST: Cell<Option<Last>> = const { Cell::new(None) };
}

/// Runs `f` on the thread's last error. `None` if thread-local storage is
/// being destroyed (the thread is exiting).
fn with_last<R>(f: impl FnOnce(&mut Option<Last>) -> R) -> Option<R> {
    LAST.try_with(|cell| {
        // `take` / `set` move the `Last` value, not the heap buffer of its
        // `CString`: pointers returned by `otls_last_error_message` stay
        // valid.
        let mut last = cell.take();
        let r = f(&mut last);
        cell.set(last);
        r
    })
    .ok()
}

/// Clears the thread's last error (start of every status-returning call).
pub(crate) fn clear() {
    let _ = with_last(|l| *l = None);
}

/// Records `f` as the thread's last error; returns its status.
pub(crate) fn record(f: Failure) -> c_int {
    let text: Vec<u8> = f
        .message
        .bytes()
        .map(|b| if b == 0 { b' ' } else { b })
        .collect();
    let message = CString::new(text).unwrap_or_default();
    let alert = f.alert.map_or(-1, c_int::from);
    let _ = with_last(|l| {
        *l = Some(Last {
            message,
            alert,
            certificate: f.certificate,
        });
    });
    f.status
}

/// Message of the last error of the calling thread, as a NUL-terminated
/// string; empty string if the last status-returning call succeeded. Never
/// NULL. The pointer stays valid until the next `otls_*` call on the same
/// thread (other than `otls_last_error_*`).
#[unsafe(no_mangle)]
pub extern "C" fn otls_last_error_message() -> *const c_char {
    crate::ffi::guard(c"".as_ptr(), || {
        with_last(|l| l.as_ref().map(|l| l.message.as_ptr()))
            .flatten()
            .unwrap_or(c"".as_ptr())
    })
}

/// TLS alert code (0 to 255) involved in the last error of the calling
/// thread (sent or received), or -1.
#[unsafe(no_mangle)]
pub extern "C" fn otls_last_error_alert() -> c_int {
    crate::ffi::guard(-1, || {
        with_last(|l| l.as_ref().map_or(-1, |l| l.alert)).unwrap_or(-1)
    })
}

/// `OTLS_CERT_*` reason of the last error of the calling thread when its
/// status is `OTLS_ERR_CERTIFICATE`, otherwise 0 (`OTLS_CERT_NONE`).
#[unsafe(no_mangle)]
pub extern "C" fn otls_last_error_certificate() -> c_int {
    crate::ffi::guard(0, || {
        with_last(|l| l.as_ref().map_or(0, |l| l.certificate)).unwrap_or(0)
    })
}

/// `opentls::version()` as a C string, built on first use.
static VERSION: OnceLock<CString> = OnceLock::new();

/// Library version and build (`opentls::version()`, for example
/// `"OpenTLS 0.1.0 (x86_64, release)"`), a static NUL-terminated string.
#[unsafe(no_mangle)]
pub extern "C" fn otls_version() -> *const c_char {
    crate::ffi::guard(c"OpenTLS".as_ptr(), || {
        VERSION
            .get_or_init(|| CString::new(opentls::version()).unwrap_or_default())
            .as_ptr()
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::undocumented_unsafe_blocks)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    fn message() -> String {
        unsafe { CStr::from_ptr(otls_last_error_message()) }
            .to_str()
            .unwrap()
            .to_owned()
    }

    #[test]
    fn last_error_is_per_call_and_per_thread() {
        clear();
        assert_eq!(message(), "");
        assert_eq!(otls_last_error_alert(), -1);
        assert_eq!(record(Failure::null("out")), NULL_POINTER);
        assert_eq!(message(), "out: NULL pointer");
        std::thread::spawn(|| assert_eq!(message(), ""))
            .join()
            .unwrap();
        clear();
        assert_eq!(message(), "");
    }

    #[test]
    fn interior_nul_is_replaced() {
        record(Failure::plain(INVALID_INPUT, "a\0b"));
        assert_eq!(message(), "a b");
    }

    #[test]
    fn status_is_the_native_code() {
        let e = opentls::Certificate::from_pem(b"junk").unwrap_err();
        let code = e.code();
        assert_eq!(record(Failure::from(e)), code);
        assert_eq!(otls_last_error_certificate(), 0);
    }

    #[test]
    fn version_is_a_c_string() {
        let v = unsafe { CStr::from_ptr(otls_version()) };
        assert!(v.to_str().unwrap().starts_with("OpenTLS "));
    }
}
