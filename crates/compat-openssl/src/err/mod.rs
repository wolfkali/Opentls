//! Per-thread error stack (`ERR_*`), behaving like OpenSSL 4.0.
//!
//! Same structure as OpenSSL (`crypto/err/err.c`): a ring of
//! `ERR_NUM_ERRORS` slots per thread (15 usable errors, the oldest is
//! overwritten), marks (`ERR_set_mark`), an optional text per error. The
//! observable behaviour depends on it: number of errors kept, lifetime of the
//! pointers returned by `ERR_get_error_all` (until the slot is reused), texts
//! of `ERR_error_string_n` and `ERR_print_errors_fp`.
//!
//! The state is thread-local (`thread_local!`, no global lock) and never
//! borrowed reentrantly: a failed borrow just skips the operation, without
//! panicking.
//!
//! Security policy rejections: `prohibited`.

mod strings;

use core::cell::RefCell;
use core::ffi::{CStr, c_char, c_int, c_ulong, c_void};
use std::ffi::CString;

use crate::ffi;

/// Size of a thread's error ring (`ERR_NUM_ERRORS`).
pub(crate) const ERR_NUM_ERRORS: usize = 16;
/// Maximum size of a formatted text (`ERR_MAX_DATA_SIZE`).
pub(crate) const ERR_MAX_DATA_SIZE: usize = 1024;
/// Buffer size of one `ERR_print_errors_cb` line (`ERR_PRINT_BUF_SIZE`).
const ERR_PRINT_BUF_SIZE: usize = 4096;
/// The text was allocated (`ERR_TXT_MALLOCED`).
const ERR_TXT_MALLOCED: c_int = 0x01;
/// The text is a string (`ERR_TXT_STRING`).
const ERR_TXT_STRING: c_int = 0x02;
/// System error: `errno` in the low bits (`ERR_SYSTEM_FLAG`).
const ERR_SYSTEM_FLAG: c_ulong = 0x8000_0000;
/// Library shift within a code (`ERR_LIB_OFFSET`).
const ERR_LIB_OFFSET: u32 = 23;
/// Library mask (`ERR_LIB_MASK`).
const ERR_LIB_MASK: c_ulong = 0xFF;
/// Reason mask, flags included (`ERR_REASON_MASK`).
const ERR_REASON_MASK: c_ulong = 0x7F_FFFF;

/// Libraries (`ERR_LIB_*`).
pub(crate) mod lib {
    use core::ffi::c_int;
    /// `ERR_LIB_SYS`.
    pub(crate) const SYS: c_int = 2;
    /// `ERR_LIB_RSA`.
    pub(crate) const RSA: c_int = 4;
    /// `ERR_LIB_EVP`.
    pub(crate) const EVP: c_int = 6;
    /// `ERR_LIB_OBJ`.
    pub(crate) const OBJ: c_int = 8;
    /// `ERR_LIB_EC`.
    pub(crate) const EC: c_int = 16;
    /// `ERR_LIB_CRYPTO`.
    pub(crate) const CRYPTO: c_int = 15;
    /// `ERR_LIB_RAND`.
    pub(crate) const RAND: c_int = 36;
    /// `ERR_LIB_PEM`.
    pub(crate) const PEM: c_int = 9;
    /// `ERR_LIB_ASN1`.
    pub(crate) const ASN1: c_int = 13;
    /// `ERR_LIB_X509`.
    pub(crate) const X509: c_int = 11;
    /// `ERR_LIB_X509V3`.
    pub(crate) const X509V3: c_int = 34;
    /// `ERR_LIB_BIO`.
    pub(crate) const BIO: c_int = 32;
    /// `ERR_LIB_PKCS12`.
    pub(crate) const PKCS12: c_int = 35;
    /// `ERR_LIB_OCSP`.
    pub(crate) const OCSP: c_int = 39;
    /// `ERR_LIB_PROV`.
    pub(crate) const PROV: c_int = 57;
    /// `ERR_LIB_OSSL_ENCODER`.
    pub(crate) const ENCODER: c_int = 59;
    /// `ERR_LIB_OSSL_DECODER`.
    pub(crate) const DECODER: c_int = 60;
}

/// Raisons (`ERR_R_*`, `EVP_R_*`, `PROV_R_*`, `RAND_R_*`).
pub(crate) mod reason {
    use core::ffi::c_int;
    /// `ERR_RFLAG_COMMON`.
    const COMMON: c_int = 0x2 << 18;
    /// `ERR_R_FATAL`.
    const FATAL: c_int = (0x1 << 18) | COMMON;
    /// `ERR_R_MALLOC_FAILURE`.
    pub(crate) const MALLOC_FAILURE: c_int = 256 | FATAL;
    /// `ERR_R_PASSED_NULL_PARAMETER`.
    pub(crate) const PASSED_NULL_PARAMETER: c_int = 258 | FATAL;
    /// `ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED`.
    pub(crate) const SHOULD_NOT_HAVE_BEEN_CALLED: c_int = 257 | FATAL;
    /// `ERR_R_INTERNAL_ERROR`.
    pub(crate) const INTERNAL_ERROR: c_int = 259 | FATAL;
    /// `ERR_R_PASSED_INVALID_ARGUMENT`.
    pub(crate) const PASSED_INVALID_ARGUMENT: c_int = 262 | COMMON;
    /// `ERR_R_UNSUPPORTED`.
    pub(crate) const UNSUPPORTED: c_int = 268 | COMMON;
    /// `ERR_R_EVP_LIB`.
    pub(crate) const EVP_LIB: c_int = 6 | COMMON;
    /// `EVP_R_FINAL_ERROR`.
    pub(crate) const EVP_FINAL_ERROR: c_int = 188;
    /// `EVP_R_UPDATE_ERROR`.
    pub(crate) const EVP_UPDATE_ERROR: c_int = 189;
    /// `EVP_R_NO_DIGEST_SET`.
    pub(crate) const EVP_NO_DIGEST_SET: c_int = 139;
    /// `EVP_R_MESSAGE_DIGEST_IS_NULL`.
    pub(crate) const EVP_MESSAGE_DIGEST_IS_NULL: c_int = 159;
    /// `EVP_R_INVALID_NULL_ALGORITHM`.
    pub(crate) const EVP_INVALID_NULL_ALGORITHM: c_int = 218;
    /// `EVP_R_INVALID_LENGTH`.
    pub(crate) const EVP_INVALID_LENGTH: c_int = 221;
    /// `EVP_R_PARTIALLY_OVERLAPPING`.
    pub(crate) const EVP_PARTIALLY_OVERLAPPING: c_int = 162;
    /// `PROV_R_INVALID_ITERATION_COUNT`.
    pub(crate) const PROV_INVALID_ITERATION_COUNT: c_int = 123;
    /// `PROV_R_INVALID_KEY_LENGTH`.
    pub(crate) const PROV_INVALID_KEY_LENGTH: c_int = 105;
    /// `PROV_R_INSUFFICIENT_DRBG_STRENGTH`.
    pub(crate) const PROV_INSUFFICIENT_DRBG_STRENGTH: c_int = 181;
    /// `EVP_R_GENERATE_ERROR`.
    pub(crate) const EVP_GENERATE_ERROR: c_int = 214;
    /// `CRYPTO_R_PARAM_UNSIGNED_INTEGER_NEGATIVE_VALUE_UNSUPPORTED`.
    pub(crate) const CRYPTO_PARAM_NEGATIVE_UNSUPPORTED: c_int = 125;
    /// `RAND_R_GENERATE_ERROR`.
    pub(crate) const RAND_GENERATE_ERROR: c_int = 112;
    /// `EC_R_POINT_IS_NOT_ON_CURVE`.
    pub(crate) const EC_POINT_IS_NOT_ON_CURVE: c_int = 107;
    /// `EC_R_INVALID_CURVE`.
    pub(crate) const EC_INVALID_CURVE: c_int = 141;
    /// `EVP_R_COMMAND_NOT_SUPPORTED`.
    pub(crate) const EVP_COMMAND_NOT_SUPPORTED: c_int = 147;
    /// `EVP_R_INVALID_DIGEST`.
    pub(crate) const EVP_INVALID_DIGEST: c_int = 152;
    /// `EVP_R_PROVIDER_KEYMGMT_FAILURE`.
    pub(crate) const EVP_PROVIDER_KEYMGMT_FAILURE: c_int = 233;
    /// `PROV_R_MISMATCHING_DOMAIN_PARAMETERS`.
    pub(crate) const PROV_MISMATCHING_DOMAIN_PARAMETERS: c_int = 203;
    /// `RSA_R_BAD_SIGNATURE`.
    pub(crate) const RSA_BAD_SIGNATURE: c_int = 104;
    /// `RSA_R_DATA_TOO_LARGE_FOR_KEY_SIZE`.
    pub(crate) const RSA_DATA_TOO_LARGE_FOR_KEY_SIZE: c_int = 110;
    /// `RSA_R_WRONG_SIGNATURE_LENGTH`.
    pub(crate) const RSA_WRONG_SIGNATURE_LENGTH: c_int = 119;
    /// `RSA_R_OAEP_DECODING_ERROR`.
    pub(crate) const RSA_OAEP_DECODING_ERROR: c_int = 121;
    /// `RSA_R_INVALID_PSS_PARAMETERS`.
    pub(crate) const RSA_INVALID_PSS_PARAMETERS: c_int = 149;
    /// `ERR_R_RSA_LIB` (raison commune).
    pub(crate) const RSA_LIB: c_int = 4 | COMMON;
    /// `PROV_R_NOT_SUPPORTED`.
    pub(crate) const PROV_NOT_SUPPORTED: c_int = 136;
    /// `PROV_R_BAD_LENGTH`.
    pub(crate) const PROV_BAD_LENGTH: c_int = 142;
    /// `PROV_R_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE`.
    pub(crate) const PROV_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE: c_int = 165;
    /// `PROV_R_INVALID_PADDING_MODE`.
    pub(crate) const PROV_INVALID_PADDING_MODE: c_int = 168;
    /// `PROV_R_INVALID_SIGNATURE_SIZE`.
    pub(crate) const PROV_INVALID_SIGNATURE_SIZE: c_int = 179;
    /// `EVP_R_DIFFERENT_KEY_TYPES`.
    pub(crate) const EVP_DIFFERENT_KEY_TYPES: c_int = 101;
    /// `EVP_R_PROVIDER_SIGNATURE_FAILURE`.
    pub(crate) const EVP_PROVIDER_SIGNATURE_FAILURE: c_int = 234;
    /// `OBJ_R_UNKNOWN_NID`.
    pub(crate) const OBJ_UNKNOWN_NID: c_int = 101;
    /// `EVP_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE`.
    pub(crate) const EVP_OPERATION_NOT_SUPPORTED_FOR_KEYTYPE: c_int = 150;
    /// `EVP_R_OPERATION_NOT_INITIALIZED`.
    pub(crate) const EVP_OPERATION_NOT_INITIALIZED: c_int = 151;
    /// `EVP_R_NO_KEY_SET`.
    pub(crate) const EVP_NO_KEY_SET: c_int = 154;
    /// `EVP_R_UNSUPPORTED_ALGORITHM`.
    pub(crate) const EVP_UNSUPPORTED_ALGORITHM: c_int = 156;
    /// `EVP_R_UNKNOWN_BITS`.
    pub(crate) const EVP_UNKNOWN_BITS: c_int = 166;
    /// `EVP_R_UNKNOWN_MAX_SIZE`.
    pub(crate) const EVP_UNKNOWN_MAX_SIZE: c_int = 167;
    /// `EVP_R_UNKNOWN_SECURITY_BITS`.
    pub(crate) const EVP_UNKNOWN_SECURITY_BITS: c_int = 168;
    /// `EVP_R_KEY_SETUP_FAILED`.
    pub(crate) const EVP_KEY_SETUP_FAILED: c_int = 180;
    /// `PROV_R_OUTPUT_BUFFER_TOO_SMALL`.
    pub(crate) const PROV_OUTPUT_BUFFER_TOO_SMALL: c_int = 106;
    /// `PROV_R_INVALID_DIGEST`.
    pub(crate) const PROV_INVALID_DIGEST: c_int = 122;
    /// `PROV_R_FAILED_DURING_DERIVATION`.
    pub(crate) const PROV_FAILED_DURING_DERIVATION: c_int = 164;
    /// `PROV_R_NOT_A_PRIVATE_KEY`.
    pub(crate) const PROV_NOT_A_PRIVATE_KEY: c_int = 221;
    /// `PROV_R_INVALID_EDDSA_INSTANCE_FOR_ATTEMPTED_OPERATION`.
    pub(crate) const PROV_INVALID_EDDSA_INSTANCE: c_int = 243;
    /// `EVP_R_BUFFER_TOO_SMALL`.
    pub(crate) const EVP_BUFFER_TOO_SMALL: c_int = 155;
    /// `PROV_R_INVALID_SALT_LENGTH`.
    pub(crate) const PROV_INVALID_SALT_LENGTH: c_int = 112;
    /// `PROV_R_PSS_SALTLEN_TOO_SMALL`.
    pub(crate) const PROV_PSS_SALTLEN_TOO_SMALL: c_int = 172;
    /// `PROV_R_DIGEST_NOT_ALLOWED`.
    pub(crate) const PROV_DIGEST_NOT_ALLOWED: c_int = 174;
    /// `PROV_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE`.
    pub(crate) const PROV_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE: c_int = 178;
    /// `PROV_R_INVALID_MODE`.
    pub(crate) const PROV_INVALID_MODE: c_int = 125;
    /// `PROV_R_MISSING_KEY`.
    pub(crate) const PROV_MISSING_KEY: c_int = 128;
    /// `PROV_R_MISSING_MESSAGE_DIGEST`.
    pub(crate) const PROV_MISSING_MESSAGE_DIGEST: c_int = 129;
    /// `PROV_R_MISSING_PASS`.
    pub(crate) const PROV_MISSING_PASS: c_int = 130;
    /// `PROV_R_MISSING_SALT`.
    pub(crate) const PROV_MISSING_SALT: c_int = 131;
    /// `PROV_R_WRONG_OUTPUT_BUFFER_SIZE`.
    pub(crate) const PROV_WRONG_OUTPUT_BUFFER_SIZE: c_int = 139;
    /// `PROV_R_XOF_DIGESTS_NOT_ALLOWED`.
    pub(crate) const PROV_XOF_DIGESTS_NOT_ALLOWED: c_int = 183;
    /// `PROV_R_INVALID_OUTPUT_LENGTH`.
    pub(crate) const PROV_INVALID_OUTPUT_LENGTH: c_int = 217;
    /// `PROV_R_INVALID_THREAD_POOL_SIZE`.
    pub(crate) const PROV_INVALID_THREAD_POOL_SIZE: c_int = 234;
    /// `PROV_R_INVALID_MEMORY_SIZE`.
    pub(crate) const PROV_INVALID_MEMORY_SIZE: c_int = 235;
    /// `CRYPTO_R_TOO_SMALL_BUFFER`.
    pub(crate) const CRYPTO_TOO_SMALL_BUFFER: c_int = 116;
    /// `EVP_R_INPUT_NOT_INITIALIZED`.
    pub(crate) const EVP_INPUT_NOT_INITIALIZED: c_int = 111;
    /// `EVP_R_INITIALIZATION_ERROR`.
    pub(crate) const EVP_INITIALIZATION_ERROR: c_int = 134;
    /// `EVP_R_INVALID_KEY_LENGTH`.
    pub(crate) const EVP_INVALID_KEY_LENGTH: c_int = 130;
    /// `EVP_R_NO_CIPHER_SET`.
    pub(crate) const EVP_NO_CIPHER_SET: c_int = 131;
    /// `EVP_R_CTRL_OPERATION_NOT_IMPLEMENTED`.
    pub(crate) const EVP_CTRL_NOT_IMPLEMENTED: c_int = 133;
    /// `EVP_R_INVALID_OPERATION`.
    pub(crate) const EVP_INVALID_OPERATION: c_int = 148;
    /// `EVP_R_NO_OPERATION_SET`.
    pub(crate) const EVP_NO_OPERATION_SET: c_int = 149;
    /// `PROV_R_CIPHER_OPERATION_FAILED`.
    pub(crate) const PROV_CIPHER_OPERATION_FAILED: c_int = 102;
    /// `PROV_R_FAILED_TO_GET_PARAMETER`.
    pub(crate) const PROV_FAILED_TO_GET_PARAMETER: c_int = 103;
    /// `PROV_R_INVALID_IV_LENGTH`.
    pub(crate) const PROV_INVALID_IV_LENGTH: c_int = 109;
    /// `PROV_R_INVALID_TAG`.
    pub(crate) const PROV_INVALID_TAG: c_int = 110;
    /// `PROV_R_NO_KEY_SET`.
    pub(crate) const PROV_NO_KEY_SET: c_int = 114;
    /// `PROV_R_INVALID_TAG_LENGTH`.
    pub(crate) const PROV_INVALID_TAG_LENGTH: c_int = 118;
    /// `PROV_R_TAG_NOT_SET`.
    pub(crate) const PROV_TAG_NOT_SET: c_int = 119;
    /// `PROV_R_TAG_NOT_NEEDED`.
    pub(crate) const PROV_TAG_NOT_NEEDED: c_int = 120;
    /// `PROV_R_INVALID_INPUT_LENGTH`.
    pub(crate) const PROV_INVALID_INPUT_LENGTH: c_int = 230;
    /// `PROV_R_UPDATE_CALL_OUT_OF_ORDER`.
    pub(crate) const PROV_UPDATE_CALL_OUT_OF_ORDER: c_int = 240;
}

/// Full code of the internal error raised when a panic is caught
/// (`ERR_PACK(ERR_LIB_CRYPTO, 0, ERR_R_INTERNAL_ERROR)`).
#[cfg(test)]
pub(crate) const INTERNAL_ERROR_CODE: c_ulong = pack(lib::CRYPTO, reason::INTERNAL_ERROR);

/// `ERR_PACK(lib, 0, reason)`.
const fn pack(lib: c_int, reason: c_int) -> c_ulong {
    (((lib as c_ulong) & ERR_LIB_MASK) << ERR_LIB_OFFSET) | ((reason as c_ulong) & ERR_REASON_MASK)
}

/// `ERR_GET_LIB`.
const fn get_lib(e: c_ulong) -> c_ulong {
    if e & ERR_SYSTEM_FLAG != 0 {
        lib::SYS as c_ulong
    } else {
        (e >> ERR_LIB_OFFSET) & ERR_LIB_MASK
    }
}

/// `ERR_GET_REASON`.
const fn get_reason(e: c_ulong) -> c_ulong {
    if e & ERR_SYSTEM_FLAG != 0 {
        e & (i32::MAX as c_ulong)
    } else {
        e & ERR_REASON_MASK
    }
}

/// One ring slot (OpenSSL's `err_buffer[i]`, `err_file[i]`, ...).
struct Slot {
    /// Error code (0: empty slot).
    code: c_ulong,
    /// Source file (owned copy; `None`: `""`).
    file: Option<CString>,
    /// Line (`-1` if unknown).
    line: c_int,
    /// Function (owned copy; `None`: `""`).
    func: Option<CString>,
    /// Attached text, NUL-terminated. The buffer is kept (emptied) when the slot
    /// is cleared, as in OpenSSL: a pointer already returned stays valid until
    /// the slot is reused.
    data: Option<Vec<u8>>,
    /// `ERR_TXT_*`.
    data_flags: c_int,
    /// Number of marks set on this slot.
    marks: c_int,
}

impl Slot {
    /// Empty slot.
    const fn new() -> Self {
        Self {
            code: 0,
            file: None,
            line: -1,
            func: None,
            data: None,
            data_flags: 0,
            marks: 0,
        }
    }

    /// `err_clear_data(es, i, 0)`: the buffer is emptied but kept.
    fn clear_data(&mut self) {
        if let Some(d) = self.data.as_mut() {
            d.clear();
            d.push(0);
            self.data_flags = ERR_TXT_MALLOCED;
        } else {
            self.data_flags = 0;
        }
    }

    /// `err_clear(es, i, 0)`.
    fn clear(&mut self) {
        self.clear_data();
        self.marks = 0;
        self.code = 0;
        self.line = -1;
        self.file = None;
        self.func = None;
    }

    /// Replaces the text (`ERR_TXT_MALLOCED | ERR_TXT_STRING`).
    fn set_data(&mut self, text: &[u8]) {
        let d = self.data.get_or_insert_with(Vec::new);
        d.clear();
        d.extend(text.iter().copied().take_while(|&b| b != 0));
        d.push(0);
        self.data_flags = ERR_TXT_MALLOCED | ERR_TXT_STRING;
    }
}

/// Error state of a thread (`ERR_STATE`).
struct State {
    /// The ring.
    slots: [Slot; ERR_NUM_ERRORS],
    /// Index of the most recent error.
    top: usize,
    /// Index before the oldest (sentinel slot).
    bottom: usize,
}

/// Previous index in the ring.
const fn prev(i: usize) -> usize {
    if i > 0 { i - 1 } else { ERR_NUM_ERRORS - 1 }
}

/// Next index in the ring.
const fn next(i: usize) -> usize {
    (i + 1) % ERR_NUM_ERRORS
}

/// Read requested from `get_error_values`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Removes the oldest (`ERR_get_error*`).
    Pop,
    /// Reads the oldest (`ERR_peek_error*`).
    Peek,
    /// Reads the most recent (`ERR_peek_last_error*`).
    PeekLast,
}

/// Values of one error; pointers valid until the slot is reused.
struct Values {
    /// Code.
    code: c_ulong,
    /// File (`""` if unknown).
    file: *const c_char,
    /// Ligne.
    line: c_int,
    /// Function (`""` if unknown).
    func: *const c_char,
    /// Text (`""` if none).
    data: *const c_char,
    /// `ERR_TXT_*` (0 if there is no text).
    flags: c_int,
}

/// Pointer to an owned C string, or `""`.
fn ptr_or_empty(s: Option<&CString>) -> *const c_char {
    s.map_or(c"".as_ptr(), |c| c.as_ptr())
}

impl State {
    /// Empty state.
    const fn new() -> Self {
        Self {
            slots: [const { Slot::new() }; ERR_NUM_ERRORS],
            top: 0,
            bottom: 0,
        }
    }

    /// Slot `i` (always present: `i < ERR_NUM_ERRORS`).
    fn slot(&mut self, i: usize) -> Option<&mut Slot> {
        self.slots.get_mut(i)
    }

    /// `ERR_new`: reserves a slot at the top, overwriting the oldest when the
    /// ring is full.
    fn new_entry(&mut self) {
        self.top = next(self.top);
        if self.top == self.bottom {
            self.bottom = next(self.bottom);
        }
        let top = self.top;
        if let Some(s) = self.slot(top) {
            s.clear();
        }
    }

    /// `get_error_values`.
    fn values(&mut self, mode: Mode, want_data: bool) -> Option<Values> {
        if self.bottom == self.top {
            return None;
        }
        let i = if mode == Mode::PeekLast {
            self.top
        } else {
            next(self.bottom)
        };
        if mode == Mode::Pop {
            self.bottom = i;
        }
        let s = self.slot(i)?;
        let code = s.code;
        if mode == Mode::Pop {
            s.code = 0;
        }
        let (data, flags) = if want_data {
            match s.data.as_ref() {
                Some(d) => (d.as_ptr().cast::<c_char>(), s.data_flags),
                None => (c"".as_ptr(), 0),
            }
        } else {
            if mode == Mode::Pop {
                s.clear_data();
            }
            (c"".as_ptr(), 0)
        };
        Some(Values {
            code,
            file: ptr_or_empty(s.file.as_ref()),
            line: s.line,
            func: ptr_or_empty(s.func.as_ref()),
            data,
            flags,
        })
    }

    /// `ERR_clear_error`.
    fn clear_all(&mut self) {
        for s in &mut self.slots {
            s.clear();
        }
        self.top = 0;
        self.bottom = 0;
    }
}

thread_local! {
    /// State of the current thread.
    static STATE: RefCell<State> = const { RefCell::new(State::new()) };
}

/// Applies `f` to the thread state; `None` if the thread storage is destroyed
/// or already borrowed (never panics).
fn with<R>(f: impl FnOnce(&mut State) -> R) -> Option<R> {
    STATE
        .try_with(|cell| cell.try_borrow_mut().ok().map(|mut s| f(&mut s)))
        .ok()
        .flatten()
}

/// Bounded copy of a string for `ERR_set_debug`.
///
/// # Safety
///
/// See [`ffi::cstr`].
unsafe fn owned(p: *const c_char) -> Option<CString> {
    // SAFETY: `ffi::cstr` contract, forwarded from the caller.
    CString::new(unsafe { ffi::cstr(p) }?).ok()
}

/// Pushes a complete error (what `ERR_raise_data` and the API functions do
/// on failure).
pub(crate) fn raise_at(
    lib: c_int,
    reason: c_int,
    func: &CStr,
    file: &str,
    line: u32,
    data: Option<&str>,
) {
    with(|st| {
        st.new_entry();
        let top = st.top;
        if let Some(s) = st.slot(top) {
            s.file = CString::new(file).ok();
            s.line = c_int::try_from(line).unwrap_or(c_int::MAX);
            s.func = Some(func.to_owned());
            s.code = code_for(lib, reason);
            match data {
                Some(d) => {
                    let n = d.len().min(ERR_MAX_DATA_SIZE - 1);
                    s.set_data(d.as_bytes().get(..n).unwrap_or_default());
                }
                None => s.clear_data(),
            }
        }
    });
}

/// Code of an error (`ERR_SYSTEM_FLAG | errno` for `ERR_LIB_SYS`).
fn code_for(lib: c_int, reason: c_int) -> c_ulong {
    if lib == lib::SYS {
        ERR_SYSTEM_FLAG | (c_ulong::from(reason.unsigned_abs()) & (i32::MAX as c_ulong))
    } else {
        pack(lib, reason)
    }
}

/// Raises a `(lib, reason)` error at the current location, with the API
/// function name and an optional text.
macro_rules! raise {
    ($lib:expr, $reason:expr, $func:expr) => {
        $crate::err::raise_at($lib, $reason, $func, file!(), line!(), None)
    };
    ($lib:expr, $reason:expr, $func:expr, $data:expr) => {
        $crate::err::raise_at($lib, $reason, $func, file!(), line!(), Some($data))
    };
}
pub(crate) use raise;

/// Security policy rejection of an algorithm: same code as OpenSSL for an
/// unavailable algorithm (`error:0308010C:digital envelope routines::unsupported`),
/// so callers handle it the same way, followed by an explicit text naming the
/// requested algorithm and the reason ("`MD5 is prohibited by the OpenTLS
/// security policy: broken hash function (…); use SHA-256/384/512 or
/// SHA3-256/384/512`"). When the rule covers a family
/// ("`SHA-224 / truncated SHA-2 / …`"), the family is repeated in parentheses.
pub(crate) fn prohibited(func: &CStr, requested: &str, e: &crypto_core::Error) {
    raise!(
        lib::EVP,
        reason::UNSUPPORTED,
        func,
        &prohibited_text(requested, e)
    );
}

/// Text of a rejection (see [`prohibited`]).
fn prohibited_text(requested: &str, e: &crypto_core::Error) -> String {
    match e {
        crypto_core::Error::Prohibited { algorithm, reason } => {
            let family = if algorithm.eq_ignore_ascii_case(requested) {
                String::new()
            } else {
                format!(" ({algorithm})")
            };
            format!("{requested}{family} is prohibited by the OpenTLS security policy: {reason}")
        }
        other => format!("{requested}: {other}"),
    }
}

/// Algorithm known to OpenSSL, absent from OpenTLS but not prohibited
/// (outside the active core, `docs/specs/socle-actif.md`): same code as
/// [`prohibited`], explicit text.
pub(crate) fn not_provided(func: &CStr, name: &str) {
    raise!(
        lib::EVP,
        reason::UNSUPPORTED,
        func,
        &format!("{name} is not provided by OpenTLS (outside the supported algorithm set)")
    );
}

/// Name unknown to both OpenSSL and OpenTLS: OpenSSL's exact text (default
/// context, null properties).
pub(crate) fn fetch_unknown(func: &CStr, name: &str) {
    raise!(
        lib::EVP,
        reason::UNSUPPORTED,
        func,
        &format!("Global default library context, Algorithm ({name} : 0), Properties (<null>)")
    );
}

/// Panic caught at the C boundary (see `ffi::guard`).
pub(crate) fn internal_panic() {
    raise!(
        lib::CRYPTO,
        reason::INTERNAL_ERROR,
        c"OpenTLS",
        "OpenTLS: internal error intercepted at the C ABI boundary"
    );
}

/// Clears the thread's stack (tests and `ERR_clear_error`).
pub(crate) fn clear() {
    with(State::clear_all);
}

/// Code of the oldest error, without removing it (tests).
#[cfg(test)]
pub(crate) fn peek_code() -> Option<c_ulong> {
    with(|s| s.values(Mode::Peek, false).map(|v| v.code)).flatten()
}

/// Text of the most recent error (tests).
#[cfg(test)]
pub(crate) fn last_data() -> Option<String> {
    with(|s| {
        s.values(Mode::PeekLast, true).map(|v| {
            // SAFETY: `v.data` points to a C string of the thread state, or `""`,
            // valid until the next change to the stack.
            let b = unsafe { ffi::cstr(v.data) }.unwrap_or_default();
            String::from_utf8_lossy(b).into_owned()
        })
    })
    .flatten()
}

// ---------------------------------------------------------------------------
// Reading the stack.
// ---------------------------------------------------------------------------

/// Shared read: writes the requested (non-null) output parameters.
///
/// # Safety
///
/// Every non-null pointer must be valid for writes.
unsafe fn read(
    mode: Mode,
    file: *mut *const c_char,
    line: *mut c_int,
    func: *mut *const c_char,
    data: *mut *const c_char,
    flags: *mut c_int,
) -> c_ulong {
    let want_data = !data.is_null();
    let Some(Some(v)) = with(|s| s.values(mode, want_data)) else {
        return 0;
    };
    // SAFETY: every non-null output is valid for writes (contract).
    unsafe {
        ffi::set(file, v.file);
    }
    // SAFETY: (a) `line`: nullness tested by `ffi::set`, unaligned write; (b)
    // writable for one value (C contract); (c) exclusive during the call.
    unsafe {
        ffi::set(line, v.line);
    }
    // SAFETY: (a) `func`: nullness tested by `ffi::set`, unaligned write; (b)
    // writable for one value (C contract); (c) exclusive during the call.
    unsafe {
        ffi::set(func, v.func);
    }
    // SAFETY: (a) `data`: nullness tested by `ffi::set`, unaligned write; (b)
    // writable for one value (C contract); (c) exclusive during the call.
    unsafe {
        ffi::set(data, v.data);
    }
    // SAFETY: (a) `flags`: nullness tested by `ffi::set`, unaligned write; (b)
    // writable for one value (C contract); (c) exclusive during the call.
    unsafe {
        ffi::set(flags, v.flags);
    }
    v.code
}

/// Declares a stack-reading entry point: parameters, then the five outputs
/// passed to [`read`] (`file, line, func, data, flags`, `N` for an absent
/// output).
macro_rules! reader {
    ($(#[$d:meta])* $name:ident, $mode:expr, ($($p:ident: $t:ty),*),
     [$file:expr, $line:expr, $func:expr, $data:expr, $flags:expr]) => {
        $(#[$d])*
        ///
        /// # Safety
        ///
        /// Every non-null output pointer must be valid for writes.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name($($p: $t),*) -> c_ulong {
            // SAFETY: outputs supplied by the caller (contract).
            ffi::guard(0, || unsafe { read($mode, $file, $line, $func, $data, $flags) })
        }
    };
}

/// Absent output.
const N: *mut core::ffi::c_void = core::ptr::null_mut();

/// Output string pointer.
type S = *mut *const c_char;
/// Integer output.
type I = *mut c_int;

reader!(
    /// `ERR_get_error_all`: removes the oldest error.
    ERR_get_error_all, Mode::Pop,
    (file: S, line: I, func: S, data: S, flags: I),
    [file, line, func, data, flags]
);
reader!(
    /// `ERR_get_error_line`.
    ERR_get_error_line, Mode::Pop, (file: S, line: I),
    [file, line, N.cast(), N.cast(), N.cast()]
);
reader!(
    /// `ERR_get_error_line_data`.
    ERR_get_error_line_data, Mode::Pop, (file: S, line: I, data: S, flags: I),
    [file, line, N.cast(), data, flags]
);
reader!(
    /// `ERR_peek_error_all`.
    ERR_peek_error_all, Mode::Peek,
    (file: S, line: I, func: S, data: S, flags: I),
    [file, line, func, data, flags]
);
reader!(
    /// `ERR_peek_error_line`.
    ERR_peek_error_line, Mode::Peek, (file: S, line: I),
    [file, line, N.cast(), N.cast(), N.cast()]
);
reader!(
    /// `ERR_peek_error_line_data`.
    ERR_peek_error_line_data, Mode::Peek, (file: S, line: I, data: S, flags: I),
    [file, line, N.cast(), data, flags]
);
reader!(
    /// `ERR_peek_error_func`.
    ERR_peek_error_func, Mode::Peek, (func: S),
    [N.cast(), N.cast(), func, N.cast(), N.cast()]
);
reader!(
    /// `ERR_peek_error_data`.
    ERR_peek_error_data, Mode::Peek, (data: S, flags: I),
    [N.cast(), N.cast(), N.cast(), data, flags]
);
reader!(
    /// `ERR_peek_last_error_all`.
    ERR_peek_last_error_all, Mode::PeekLast,
    (file: S, line: I, func: S, data: S, flags: I),
    [file, line, func, data, flags]
);
reader!(
    /// `ERR_peek_last_error_line`.
    ERR_peek_last_error_line, Mode::PeekLast, (file: S, line: I),
    [file, line, N.cast(), N.cast(), N.cast()]
);
reader!(
    /// `ERR_peek_last_error_line_data`.
    ERR_peek_last_error_line_data, Mode::PeekLast, (file: S, line: I, data: S, flags: I),
    [file, line, N.cast(), data, flags]
);
reader!(
    /// `ERR_peek_last_error_func`.
    ERR_peek_last_error_func, Mode::PeekLast, (func: S),
    [N.cast(), N.cast(), func, N.cast(), N.cast()]
);
reader!(
    /// `ERR_peek_last_error_data`.
    ERR_peek_last_error_data, Mode::PeekLast, (data: S, flags: I),
    [N.cast(), N.cast(), N.cast(), data, flags]
);

/// `ERR_get_error`: removes and returns the oldest error (0 if the stack is
/// empty).
#[unsafe(no_mangle)]
pub extern "C" fn ERR_get_error() -> c_ulong {
    ffi::guard(0, || {
        with(|s| s.values(Mode::Pop, false).map_or(0, |v| v.code)).unwrap_or(0)
    })
}

/// `ERR_peek_error`: oldest error, without removing it.
#[unsafe(no_mangle)]
pub extern "C" fn ERR_peek_error() -> c_ulong {
    ffi::guard(0, || {
        with(|s| s.values(Mode::Peek, false).map_or(0, |v| v.code)).unwrap_or(0)
    })
}

/// `ERR_peek_last_error`: most recent error, without removing it.
#[unsafe(no_mangle)]
pub extern "C" fn ERR_peek_last_error() -> c_ulong {
    ffi::guard(0, || {
        with(|s| s.values(Mode::PeekLast, false).map_or(0, |v| v.code)).unwrap_or(0)
    })
}

/// `ERR_clear_error`: clears the thread's stack.
#[unsafe(no_mangle)]
pub extern "C" fn ERR_clear_error() {
    ffi::guard((), clear);
}

// ---------------------------------------------------------------------------
// Writing (C macros `ERR_raise` / `ERR_raise_data`).
// ---------------------------------------------------------------------------

/// `ERR_new`: reserves a slot (first step of `ERR_raise`).
#[unsafe(no_mangle)]
pub extern "C" fn ERR_new() {
    ffi::guard((), || {
        with(State::new_entry);
    });
}

/// `ERR_set_debug`: file, line and function of the current error. The
/// strings are copied (bounded to `MAX_CSTR` bytes).
///
/// # Safety
///
/// `file` and `func`, if non-null, must be valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ERR_set_debug(file: *const c_char, line: c_int, func: *const c_char) {
    ffi::guard((), || {
        // SAFETY: valid or null C strings (contract).
        let file = unsafe { owned(file) };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `owned`.
        let func = unsafe { owned(func) };
        with(|st| {
            let top = st.top;
            if let Some(s) = st.slot(top) {
                s.file = file;
                s.line = line;
                s.func = func;
            }
        });
    });
}

/// End of `ERR_set_error` / `ERR_vset_error` (`c/varargs.c` formats the
/// text): sets the current error's code and text (null `data`: no text).
///
/// # Safety
///
/// `data`, if non-null, must be a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn opentls_err_set_error(lib: c_int, reason: c_int, data: *const c_char) {
    ffi::guard((), || {
        // SAFETY: valid or null C string (contract).
        let text = unsafe { ffi::cstr(data) }.map(<[u8]>::to_vec);
        let has_fmt = !data.is_null();
        with(|st| {
            let top = st.top;
            if let Some(s) = st.slot(top) {
                s.clear_data();
                s.code = code_for(lib, reason);
                if has_fmt {
                    // Text too long or unreadable: empty, like OpenSSL's `BIO_vsnprintf`, which
                    // fails on truncation.
                    s.set_data(text.as_deref().unwrap_or_default());
                }
            }
        });
    });
}

/// Start of `ERR_add_error_vdata`: the current error gets an empty text if it
/// has none; otherwise additions are appended to it.
#[unsafe(no_mangle)]
pub extern "C" fn opentls_err_add_data_begin() {
    ffi::guard((), || {
        with(|st| {
            let top = st.top;
            if let Some(s) = st.slot(top)
                && s.data_flags & (ERR_TXT_MALLOCED | ERR_TXT_STRING)
                    != (ERR_TXT_MALLOCED | ERR_TXT_STRING)
            {
                s.set_data(b"");
            }
        });
    });
}

/// Appends a piece to the current error's text (`ERR_add_error_data`; null
/// argument: `"<NULL>"`).
///
/// # Safety
///
/// `part`, if non-null, must be a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn opentls_err_add_data(part: *const c_char) {
    ffi::guard((), || {
        // SAFETY: valid or null C string (contract).
        let part = if part.is_null() {
            &b"<NULL>"[..]
        } else {
            // SAFETY: valid C string (contract).
            unsafe { ffi::cstr(part) }.unwrap_or_default()
        };
        with(|st| {
            let top = st.top;
            if let Some(s) = st.slot(top)
                && let Some(d) = s.data.as_mut()
            {
                d.pop();
                d.extend_from_slice(part);
                d.push(0);
            }
        });
    });
}

// ---------------------------------------------------------------------------
// Marques.
// ---------------------------------------------------------------------------

/// `ERR_set_mark`: marks the most recent error (0 if the stack is empty).
#[unsafe(no_mangle)]
pub extern "C" fn ERR_set_mark() -> c_int {
    ffi::guard(0, || {
        with(|st| {
            if st.bottom == st.top {
                return 0;
            }
            let top = st.top;
            st.slot(top).map_or(0, |s| {
                s.marks = s.marks.saturating_add(1);
                1
            })
        })
        .unwrap_or(0)
    })
}

/// `ERR_pop_to_mark`: removes the errors after the last mark and removes the
/// mark (0 if there was no mark: the stack is cleared).
#[unsafe(no_mangle)]
pub extern "C" fn ERR_pop_to_mark() -> c_int {
    ffi::guard(0, || {
        with(|st| {
            while st.bottom != st.top {
                let top = st.top;
                let Some(s) = st.slot(top) else { return 0 };
                if s.marks != 0 {
                    s.marks -= 1;
                    return 1;
                }
                s.clear();
                st.top = prev(top);
            }
            0
        })
        .unwrap_or(0)
    })
}

/// Index of the last marked slot and number of errors after it.
fn last_mark(st: &State) -> (Option<usize>, c_int) {
    let (mut top, mut count) = (st.top, 0);
    while st.bottom != top {
        if st.slots.get(top).is_some_and(|s| s.marks != 0) {
            return (Some(top), count);
        }
        count += 1;
        top = prev(top);
    }
    (None, count)
}

/// `ERR_clear_last_mark`: removes the last mark without removing any error.
#[unsafe(no_mangle)]
pub extern "C" fn ERR_clear_last_mark() -> c_int {
    ffi::guard(0, || {
        with(|st| match last_mark(st).0 {
            Some(i) => st.slot(i).map_or(0, |s| {
                s.marks -= 1;
                1
            }),
            None => 0,
        })
        .unwrap_or(0)
    })
}

/// `ERR_count_to_mark`: number of errors after the last mark (all of them
/// if there is none).
#[unsafe(no_mangle)]
pub extern "C" fn ERR_count_to_mark() -> c_int {
    ffi::guard(0, || with(|st| last_mark(st).1).unwrap_or(0))
}

/// `ERR_pop`: removes the most recent error.
#[unsafe(no_mangle)]
pub extern "C" fn ERR_pop() -> c_int {
    ffi::guard(0, || {
        with(|st| {
            if st.bottom == st.top {
                return 0;
            }
            let top = st.top;
            if let Some(s) = st.slot(top) {
                s.clear();
            }
            st.top = prev(top);
            1
        })
        .unwrap_or(0)
    })
}

// ---------------------------------------------------------------------------
// Texts.
// ---------------------------------------------------------------------------

/// Lookup in a sorted table.
fn lookup(table: &'static [(u32, &'static CStr)], key: c_ulong) -> Option<&'static CStr> {
    let key = u32::try_from(key).ok()?;
    table
        .binary_search_by_key(&key, |&(k, _)| k)
        .ok()
        .and_then(|i| table.get(i))
        .map(|&(_, s)| s)
}

/// Library name of an error.
fn lib_name(e: c_ulong) -> Option<&'static CStr> {
    lookup(strings::LIBS, get_lib(e))
}

/// `SSL routines` reasons loaded (`OPENSSL_init_ssl`, called by
/// `SSL_CTX_new`): as with OpenSSL, an application using only libcrypto does
/// not see them.
static SSL_STRINGS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Loads the `SSL routines` reasons (libssl).
pub(crate) fn load_ssl_strings() {
    SSL_STRINGS.store(true, core::sync::atomic::Ordering::Relaxed);
}

/// Reason text (library-specific, then common). `None` for a system error.
fn reason_text(e: c_ulong) -> Option<&'static CStr> {
    if e & ERR_SYSTEM_FLAG != 0 {
        return None;
    }
    let (l, r) = (get_lib(e), get_reason(e));
    if l == 20 && !SSL_STRINGS.load(core::sync::atomic::Ordering::Relaxed) {
        return lookup(strings::COMMON, r);
    }
    lookup(strings::REASONS, (l << ERR_LIB_OFFSET) | r).or_else(|| lookup(strings::COMMON, r))
}

/// System message for `errno` (`strerror`), without the suffix added by the
/// standard library.
fn strerror(errno: c_ulong) -> Option<String> {
    let code = i32::try_from(errno).ok()?;
    let s = std::io::Error::from_raw_os_error(code).to_string();
    let suffix = format!(" (os error {code})");
    Some(s.strip_suffix(&suffix).unwrap_or(&s).to_owned())
}

/// `ossl_err_string_int`: `error:%08lX:<library>:<function>:<reason>`,
/// truncated to `len - 1` bytes; if it exactly fills the buffer, minimal
/// form `err:%lx:%lx:0:%lx`.
fn format_error(e: c_ulong, func: &[u8], len: usize) -> Vec<u8> {
    if len == 0 {
        return Vec::new();
    }
    let lib = lib_name(e).map_or_else(
        || format!("lib({})", get_lib(e)).into_bytes(),
        |s| s.to_bytes().to_vec(),
    );
    let reason = if e & ERR_SYSTEM_FLAG != 0 {
        strerror(get_reason(e)).map(String::into_bytes)
    } else {
        reason_text(e).map(|s| s.to_bytes().to_vec())
    }
    .unwrap_or_else(|| {
        // OpenSSL prints the reason without its flags (`ERR_RFLAGS_MASK`
        // at bit 18, e.g. `ERR_RFLAG_COMMON`) for a system-less code.
        let r = if e & ERR_SYSTEM_FLAG != 0 {
            get_reason(e)
        } else {
            get_reason(e) & ((1 << 18) - 1)
        };
        format!("reason({r})").into_bytes()
    });
    let mut out = format!("error:{e:08X}:").into_bytes();
    out.extend_from_slice(&lib);
    out.push(b':');
    out.extend_from_slice(func);
    out.push(b':');
    out.extend_from_slice(&reason);
    if out.len() >= len - 1 {
        out = format!("err:{e:x}:{:x}:{:x}:{:x}", get_lib(e), 0, get_reason(e)).into_bytes();
    }
    out.truncate(len - 1);
    out
}

/// Writes `s` and its terminator into `buf` (at most `len` bytes).
///
/// # Safety
///
/// `buf` must be valid for writes of `len` bytes.
unsafe fn write_cstr(buf: *mut c_char, len: usize, s: &[u8]) {
    let n = s.len().min(len.saturating_sub(1));
    if len == 0 {
        return;
    }
    let mut v = s.get(..n).unwrap_or_default().to_vec();
    v.push(0);
    // SAFETY: `v.len() ≤ len`, `buf` valid for `len` bytes (contract).
    unsafe {
        ffi::write(buf.cast(), &v);
    }
}

/// `ERR_error_string_n`: text of a code into `buf` (`len` bytes, terminator
/// included).
///
/// # Safety
///
/// `buf` must be valid for writes of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ERR_error_string_n(e: c_ulong, buf: *mut c_char, len: usize) {
    ffi::guard((), || {
        if buf.is_null() {
            return;
        }
        let s = format_error(e, b"", len);
        // SAFETY: `buf` valid for `len` bytes (contract).
        unsafe { write_cstr(buf, len, &s) };
    });
}

thread_local! {
    /// Buffer of `ERR_error_string(e, NULL)` (static in OpenSSL, thread-local
    /// here).
    static STRING_BUF: RefCell<[c_char; 256]> = const { RefCell::new([0; 256]) };
}

/// `ERR_error_string`: like `ERR_error_string_n` with 256 bytes; null `buf`:
/// internal (thread-local) buffer, valid until the next call.
///
/// # Safety
///
/// `buf`, if non-null, must be valid for writes of 256 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ERR_error_string(e: c_ulong, buf: *mut c_char) -> *mut c_char {
    ffi::guard(core::ptr::null_mut(), || {
        let s = format_error(e, b"", 256);
        if buf.is_null() {
            STRING_BUF
                .try_with(|cell| match cell.try_borrow_mut() {
                    Ok(mut b) => {
                        let p = b.as_mut_ptr();
                        // SAFETY: internal buffer of 256 bytes.
                        unsafe { write_cstr(p, 256, &s) };
                        p
                    }
                    Err(_) => core::ptr::null_mut(),
                })
                .unwrap_or(core::ptr::null_mut())
        } else {
            // SAFETY: `buf` valid for 256 bytes (contract).
            unsafe { write_cstr(buf, 256, &s) };
            buf
        }
    })
}

/// `ERR_lib_error_string`: library name (null if unknown).
#[unsafe(no_mangle)]
pub extern "C" fn ERR_lib_error_string(e: c_ulong) -> *const c_char {
    ffi::guard(core::ptr::null(), || {
        lib_name(e).map_or(core::ptr::null(), CStr::as_ptr)
    })
}

/// `ERR_reason_error_string`: reason text (null if unknown or system error).
#[unsafe(no_mangle)]
pub extern "C" fn ERR_reason_error_string(e: c_ulong) -> *const c_char {
    ffi::guard(core::ptr::null(), || {
        reason_text(e).map_or(core::ptr::null(), CStr::as_ptr)
    })
}

/// `ERR_func_error_string`: always null since OpenSSL 3.0.
#[unsafe(no_mangle)]
pub extern "C" fn ERR_func_error_string(_e: c_ulong) -> *const c_char {
    crate::ffi::guard(core::ptr::null(), core::ptr::null)
}

/// `ERR_print_errors_cb` callback: `(line, length, u)`; stops if the result
/// is `≤ 0`.
pub type PrintCb = unsafe extern "C" fn(*const c_char, usize, *mut c_void) -> c_int;

unsafe extern "C" {
    /// `pthread_self` (thread id printed by OpenSSL).
    fn pthread_self() -> c_ulong;
    /// libc `fwrite`.
    fn fwrite(ptr: *const c_void, size: usize, n: usize, stream: *mut c_void) -> usize;
}

/// Thread id in OpenSSL's format (bytes of `pthread_t` in uppercase hex,
/// memory order).
fn thread_hex() -> String {
    // SAFETY: `pthread_self` has no precondition.
    let tid = unsafe { pthread_self() };
    tid.to_ne_bytes()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect()
}

/// `ERR_print_errors_cb` line:
/// `<thread>:error:<code>:<library>:<function>:<reason>:<file>:<line>:<text>\n`.
fn print_line(tid: &str, v: &Values) -> Vec<u8> {
    // SAFETY: pointers into the thread state or `""`, valid until the next
    // change to the stack (none in between).
    let func = unsafe { ffi::cstr(v.func) }.unwrap_or_default();
    // SAFETY: (a)–(b) `v.file`: null (refused) or a NUL-terminated C string (C
    // contract), read at most up to the `ffi` bound; (c) read only during the
    // call.
    let file = unsafe { ffi::cstr(v.file) }.unwrap_or_default();
    // SAFETY: (a)–(b) `v.data`: null (refused) or a NUL-terminated C string (C
    // contract), read at most up to the `ffi` bound; (c) read only during the
    // call.
    let data = unsafe { ffi::cstr(v.data) }.unwrap_or_default();
    let data = if v.flags & ERR_TXT_STRING == 0 {
        &[][..]
    } else {
        data
    };
    let mut out = format!("{tid}:").into_bytes();
    let room = ERR_PRINT_BUF_SIZE - out.len();
    out.extend(format_error(v.code, func, room));
    out.push(b':');
    out.extend_from_slice(file);
    out.extend(format!(":{}:", v.line).into_bytes());
    out.extend_from_slice(data);
    out.push(b'\n');
    out.truncate(ERR_PRINT_BUF_SIZE - 1);
    out
}

/// `ERR_print_errors_cb`: removes each error and passes its line to the
/// callback.
///
/// # Safety
///
/// `cb` must be a valid function; `u` is passed to it unchanged.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ERR_print_errors_cb(cb: Option<PrintCb>, u: *mut c_void) {
    ffi::guard((), || {
        let Some(cb) = cb else { return };
        let tid = thread_hex();
        while let Some(Some(line)) = with(|s| {
            s.values(Mode::Pop, true).map(|v| {
                let mut l = print_line(&tid, &v);
                l.push(0);
                l
            })
        }) {
            // SAFETY: `line` is a C string (terminator added); `cb` valid (contract).
            let r = unsafe { cb(line.as_ptr().cast(), line.len() - 1, u) };
            if r <= 0 {
                break;
            }
        }
    });
}

/// Write callback to a `FILE *` for `ERR_print_errors_fp`.
unsafe extern "C" fn print_fp(s: *const c_char, len: usize, fp: *mut c_void) -> c_int {
    // SAFETY: `s` points to `len` bytes (an `ERR_print_errors_cb` line); `fp`
    // is the valid `FILE *` passed to `ERR_print_errors_fp`.
    let n = unsafe { fwrite(s.cast(), 1, len, fp) };
    c_int::from(n == len)
}

/// `ERR_print_errors_fp`: removes and writes each error to `fp`.
///
/// # Safety
///
/// `fp` must be a `FILE *` open for writing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ERR_print_errors_fp(fp: *mut c_void) {
    crate::ffi::guard((), || {
        if fp.is_null() {
            return;
        }
        // SAFETY: `fp` valid (contract), conforming callback.
        unsafe { ERR_print_errors_cb(Some(print_fp), fp) };
    })
}

#[cfg(test)]
// Tests: sequences of C API calls under one contract (valid local buffers),
// documented per block rather than per call.
#[allow(
    clippy::multiple_unsafe_ops_per_block,
    clippy::undocumented_unsafe_blocks
)]
mod tests {
    use super::*;

    /// Text of `ERR_error_string_n` in a `len`-byte buffer.
    fn es(e: c_ulong, len: usize) -> String {
        let mut b = vec![0 as c_char; len.max(1)];
        // SAFETY: buffer of `len` bytes.
        unsafe { ERR_error_string_n(e, b.as_mut_ptr(), len) };
        // SAFETY: NUL-terminated (or empty) string.
        let s = unsafe { ffi::cstr(b.as_ptr()) }.unwrap_or_default();
        String::from_utf8_lossy(s).into_owned()
    }

    #[test]
    fn tables_are_sorted() {
        for t in [strings::LIBS, strings::COMMON, strings::REASONS] {
            assert!(t.windows(2).all(|w| matches!(w, [a, b] if a.0 < b.0)));
        }
    }

    #[test]
    fn error_strings_match_openssl() {
        // Values observed on OpenSSL 4.0.3.
        assert_eq!(
            es(0x0308_010C, 256),
            "error:0308010C:digital envelope routines::unsupported"
        );
        assert_eq!(
            es(0x0300_009C, 256),
            "error:0300009C:digital envelope routines::unsupported algorithm"
        );
        assert_eq!(es(0, 256), "error:00000000:lib(0)::reason(0)");
        assert_eq!(es(0x3180_0005, 256), "error:31800005:lib(99)::reason(5)");
        assert_eq!(
            es(0x0300_270F, 256),
            "error:0300270F:digital envelope routines::reason(9999)"
        );
        assert_eq!(
            es(0x8000_0002, 256),
            "error:80000002:system library::No such file or directory"
        );
        assert_eq!(es(0x0308_010C, 8), "err:308");
        assert_eq!(es(0x0308_010C, 0), "");
    }

    #[test]
    fn ring_keeps_fifteen_errors() {
        clear();
        for i in 0..20 {
            raise!(lib::EVP, 100 + i, c"t");
        }
        let mut n = 0;
        let first = ERR_peek_error();
        while ERR_get_error() != 0 {
            n += 1;
        }
        assert_eq!((n, first), (15, 0x0300_0069));
    }

    #[test]
    fn marks_follow_openssl() {
        clear();
        assert_eq!(ERR_set_mark(), 0);
        raise!(lib::EVP, 101, c"t");
        assert_eq!(ERR_set_mark(), 1);
        raise!(lib::EVP, 103, c"t");
        raise!(lib::EVP, 106, c"t");
        assert_eq!(ERR_count_to_mark(), 2);
        assert_eq!(ERR_pop_to_mark(), 1);
        assert_eq!(ERR_peek_last_error(), 0x0300_0065);
        assert_eq!(ERR_pop(), 1);
        assert_eq!(ERR_clear_last_mark(), 0);
        assert_eq!(ERR_peek_error(), 0);
    }

    #[test]
    fn data_and_pointers() {
        clear();
        raise!(lib::EVP, 100, c"f", "x");
        opentls_err_add_data_begin();
        // SAFETY: valid C strings.
        unsafe {
            opentls_err_add_data(c"ab".as_ptr());
            opentls_err_add_data(core::ptr::null());
        }
        assert_eq!(last_data().as_deref(), Some("xab<NULL>"));
        let (mut data, mut flags) = (core::ptr::null(), 0);
        // SAFETY: valid outputs.
        let e = unsafe { ERR_peek_error_data(&mut data, &mut flags) };
        assert_eq!((e, flags), (0x0300_0064, 3));
        clear();
    }

    #[test]
    fn prohibited_is_explicit() {
        clear();
        let e = crypto_core::policy::check_name("MD5").err();
        assert!(e.is_some());
        if let Some(e) = e {
            prohibited(c"EVP_MD_fetch", "MD5", &e);
        }
        assert_eq!(peek_code(), Some(0x0308_010C));
        let d = last_data().unwrap_or_default();
        assert!(d.starts_with("MD5 is prohibited by the OpenTLS security policy"));
        clear();
    }
}
