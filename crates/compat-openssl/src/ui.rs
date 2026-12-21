//! User interface for passwords (`UI_METHOD`, `UI`, `UI_STRING`;
//! `crypto/ui/ui_lib.c`, `ui_openssl.c`, `ui_null.c`, `ui_util.c`) and
//! `EVP_read_pw_string`.
//!
//! Apache `mod_ssl`, nginx and libcurl install their own methods (or wrap a
//! `pem_password_cb` with `UI_UTIL_wrap_read_pem_callback`) to answer the
//! passphrase prompts of `OSSL_STORE`. The `UI` objects are created by
//! OpenTLS only (`OSSL_STORE`, `EVP_read_pw_string`); applications reach
//! them through the callbacks of their method.
//!
//! - `UI_OpenSSL()`: terminal (`/dev/tty`, otherwise standard input and
//!   error), echo disabled while the passphrase is typed.
//! - `UI_null()`: no callback: every prompt is cancelled.
//! - Default method (`UI_set_default_method`): `UI_OpenSSL()` unless
//!   changed.
//!
//! Every result is kept in wiped memory (`SecretBytes`) and wiped again
//! once copied out.

use core::ffi::{CStr, c_char, c_int, c_void};
use core::sync::atomic::{AtomicI32, AtomicPtr, AtomicUsize, Ordering};

use crypto_core::secret::SecretBytes;

use crate::bio::CFile;
use crate::err::{lib, raise, reason};
use crate::ffi;
use crate::pem::PemPasswordCb;

/// `ERR_LIB_UI`.
const LIB_UI: c_int = 40;
/// `UI_R_RESULT_TOO_LARGE`.
const R_RESULT_TOO_LARGE: c_int = 100;
/// `UI_R_RESULT_TOO_SMALL`.
const R_RESULT_TOO_SMALL: c_int = 101;
/// `UI_R_NO_RESULT_BUFFER`.
const R_NO_RESULT_BUFFER: c_int = 105;
/// `UI_R_PROCESSING_ERROR`.
const R_PROCESSING_ERROR: c_int = 107;
/// `ERR_R_INTERRUPTED_OR_CANCELLED`.
const R_INTERRUPTED_OR_CANCELLED: c_int = 265 | (0x2 << 18);
/// `ERR_R_UI_LIB`.
const R_UI_LIB: c_int = 40 | (0x2 << 18);

/// `UIT_PROMPT`.
const UIT_PROMPT: c_int = 1;
/// `UIT_VERIFY`.
const UIT_VERIFY: c_int = 2;
/// `UI_INPUT_FLAG_ECHO`.
const INPUT_FLAG_ECHO: c_int = 0x01;
/// `UI_INPUT_FLAG_DEFAULT_PWD`.
const INPUT_FLAG_DEFAULT_PWD: c_int = 0x02;
/// `PEM_BUFSIZE`: largest passphrase asked by `OSSL_STORE`.
pub(crate) const PASS_MAX: usize = 1024;
/// `BUFSIZ` (glibc): bound of `EVP_read_pw_string`.
const BUFSIZ: usize = 8192;

/// `int (*)(UI *)` (opener, flusher, closer).
pub type SessionFn = unsafe extern "C" fn(*mut Ui) -> c_int;
/// `int (*)(UI *, UI_STRING *)` (writer, reader).
pub type StringFn = unsafe extern "C" fn(*mut Ui, *mut UiString) -> c_int;

/// `UI_METHOD`: callbacks stored as addresses (0: none) in atomics, since
/// a method handed out (even `UI_OpenSSL()`) may be modified while in use.
pub struct UiMethod {
    /// Name.
    name: &'static CStr,
    /// Created by `UI_create_method` / `UI_UTIL_wrap_read_pem_callback`
    /// (freed by `UI_destroy_method`).
    owned: bool,
    /// `ui_open_session`.
    opener: AtomicUsize,
    /// `ui_write_string`.
    writer: AtomicUsize,
    /// `ui_flush`.
    flusher: AtomicUsize,
    /// `ui_read_string`.
    reader: AtomicUsize,
    /// `ui_close_session`.
    closer: AtomicUsize,
    /// `pem_password_cb` wrapped by `UI_UTIL_wrap_read_pem_callback`.
    pem_cb: AtomicUsize,
    /// Its `rwflag`.
    rwflag: AtomicI32,
}

impl UiMethod {
    /// Method with the given callbacks (addresses, 0: none).
    const fn with(name: &'static CStr, owned: bool, cbs: [usize; 5]) -> Self {
        let [o, w, f, r, c] = cbs;
        Self {
            name,
            owned,
            opener: AtomicUsize::new(o),
            writer: AtomicUsize::new(w),
            flusher: AtomicUsize::new(f),
            reader: AtomicUsize::new(r),
            closer: AtomicUsize::new(c),
            pem_cb: AtomicUsize::new(0),
            rwflag: AtomicI32::new(0),
        }
    }
}

/// Session callback stored in `slot`.
fn session(slot: &AtomicUsize) -> Option<SessionFn> {
    let v = slot.load(Ordering::Acquire);
    if v == 0 {
        return None;
    }
    // SAFETY: non-zero values are stored from `SessionFn` pointers only
    // (setters, static methods).
    Some(unsafe { core::mem::transmute::<usize, SessionFn>(v) })
}

/// String callback stored in `slot`.
fn string_fn(slot: &AtomicUsize) -> Option<StringFn> {
    let v = slot.load(Ordering::Acquire);
    if v == 0 {
        return None;
    }
    // SAFETY: non-zero values are stored from `StringFn` pointers only.
    Some(unsafe { core::mem::transmute::<usize, StringFn>(v) })
}

/// `UI_OpenSSL()`.
static OPENSSL_UI: UiMethod = UiMethod {
    name: c"OpenSSL default user interface",
    owned: false,
    opener: AtomicUsize::new(0),
    writer: AtomicUsize::new(0),
    flusher: AtomicUsize::new(0),
    reader: AtomicUsize::new(0),
    closer: AtomicUsize::new(0),
    pem_cb: AtomicUsize::new(0),
    rwflag: AtomicI32::new(0),
};

/// `UI_null()`.
static NULL_UI: UiMethod = UiMethod::with(c"OpenSSL NULL UI", false, [0; 5]);

/// Default method (null: `UI_OpenSSL()`).
static DEFAULT: AtomicPtr<UiMethod> = AtomicPtr::new(core::ptr::null_mut());

/// `UI_OpenSSL()` with its callbacks installed (statics cannot hold
/// function addresses as integers).
fn openssl_ui() -> &'static UiMethod {
    let m = &OPENSSL_UI;
    if m.reader.load(Ordering::Acquire) == 0 && m.opener.load(Ordering::Acquire) == 0 {
        m.opener
            .store(tty_open as SessionFn as usize, Ordering::Release);
        m.writer
            .store(tty_write as StringFn as usize, Ordering::Release);
        m.flusher
            .store(tty_flush as SessionFn as usize, Ordering::Release);
        m.reader
            .store(tty_read as StringFn as usize, Ordering::Release);
        m.closer
            .store(tty_close as SessionFn as usize, Ordering::Release);
    }
    m
}

/// Default method in force.
pub(crate) fn default_method() -> *const UiMethod {
    let d = DEFAULT.load(Ordering::Acquire);
    if d.is_null() { openssl_ui() } else { d }
}

/// `UI_STRING`: one prompt and its result.
pub struct UiString {
    /// `UIT_*`.
    kind: c_int,
    /// `UI_INPUT_FLAG_*`.
    flags: c_int,
    /// Prompt (NUL-terminated).
    prompt: std::ffi::CString,
    /// Result (wiped), at most `max` bytes.
    result: SecretBytes,
    /// Result set.
    has_result: bool,
    /// Minimum length.
    min: usize,
    /// Maximum length.
    max: usize,
    /// String to compare with (`UIT_VERIFY`), index of the first prompt.
    verify_of: Option<usize>,
}

/// Terminal state of `UI_OpenSSL()`.
struct Tty {
    /// Input (`/dev/tty` or `stdin`).
    input: *mut CFile,
    /// Output (`/dev/tty` or `stderr`).
    output: *mut CFile,
    /// The input was opened here (closed on `close`).
    own_in: bool,
    /// The output was opened here.
    own_out: bool,
    /// Saved terminal attributes (`struct termios`), if a terminal.
    saved: Option<[u8; TERMIOS_SIZE]>,
}

/// Room for a `struct termios` (60 bytes with glibc on Linux).
const TERMIOS_SIZE: usize = 128;
/// Offset of `c_lflag` in `struct termios` (Linux).
const LFLAG_OFFSET: usize = 12;
/// `ECHO`.
const ECHO: u32 = 0o10;

/// `UI`.
pub struct Ui {
    /// Method.
    method: *const UiMethod,
    /// `UI_add_user_data`.
    user_data: *mut c_void,
    /// Strings to process.
    strings: Vec<*mut UiString>,
    /// Terminal of `UI_OpenSSL()`, while a session is open.
    tty: Option<Tty>,
}

unsafe extern "C" {
    fn fopen(path: *const c_char, mode: *const c_char) -> *mut CFile;
    fn fclose(f: *mut CFile) -> c_int;
    fn fputs(s: *const c_char, f: *mut CFile) -> c_int;
    fn fflush(f: *mut CFile) -> c_int;
    fn fgets(s: *mut c_char, n: c_int, f: *mut CFile) -> *mut c_char;
    fn fileno(f: *mut CFile) -> c_int;
    fn tcgetattr(fd: c_int, t: *mut u8) -> c_int;
    fn tcsetattr(fd: c_int, action: c_int, t: *const u8) -> c_int;
    static mut stdin: *mut CFile;
    static mut stderr: *mut CFile;
}

/// Method behind `m` (`None` if null).
///
/// # Safety
///
/// `m`: null or a live method (static or created here).
unsafe fn meth<'a>(m: *const UiMethod) -> Option<&'a UiMethod> {
    // SAFETY: (a)–(c) contract; only atomics are modified through it.
    unsafe { m.as_ref() }
}

/// String behind `s`.
///
/// # Safety
///
/// `s`: null or a live string of a `UI` being processed, not borrowed
/// elsewhere.
unsafe fn uis<'a>(s: *mut UiString) -> Option<&'a mut UiString> {
    // SAFETY: (a)–(c) contract.
    unsafe { s.as_mut() }
}

/// `UI` behind `u`.
///
/// # Safety
///
/// `u`: null or a live `UI`, not borrowed elsewhere.
unsafe fn ui<'a>(u: *mut Ui) -> Option<&'a mut Ui> {
    // SAFETY: (a)–(c) contract.
    unsafe { u.as_mut() }
}

// ---------------------------------------------------------------------------
// Processing (UI_process)
// ---------------------------------------------------------------------------

/// Failure of a prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UiError {
    /// Cancelled (`UI_process` returned -2).
    Cancelled,
    /// Error (`UI_process` returned -1).
    Failed,
}

/// Runs `strings` through the method `m` (`UI_process`): 0, -1 or -2.
fn process(
    m: *const UiMethod,
    user_data: *mut c_void,
    strings: Vec<UiString>,
) -> (c_int, Vec<UiString>) {
    let ptrs: Vec<*mut UiString> = strings.into_iter().map(ffi::into_raw).collect();
    let u = ffi::into_raw(Ui {
        method: m,
        user_data,
        strings: ptrs.clone(),
        tty: None,
    });
    // SAFETY: method given by the caller (static, default or application).
    let meth = unsafe { meth(m) };
    let mut ok: c_int = 0;
    let mut state: Option<&str> = None;
    'run: {
        let Some(meth) = meth else {
            ok = -2;
            break 'run;
        };
        if let Some(open) = session(&meth.opener) {
            // SAFETY: application or OpenTLS callback, live `UI`; no borrow
            // held.
            if unsafe { open(u) } <= 0 {
                state = Some("opening session");
                ok = -1;
                break 'run;
            }
        }
        if let Some(w) = string_fn(&meth.writer) {
            for &s in &ptrs {
                // SAFETY: callback, live `UI` and string.
                if unsafe { w(u, s) } <= 0 {
                    state = Some("writing strings");
                    ok = -1;
                    break 'run;
                }
            }
        }
        if let Some(f) = session(&meth.flusher) {
            // SAFETY: callback, live `UI`.
            match unsafe { f(u) } {
                -1 => {
                    ok = -2;
                    break 'run;
                }
                0 => {
                    state = Some("flushing");
                    ok = -1;
                    break 'run;
                }
                _ => {}
            }
        }
        for &s in &ptrs {
            let Some(r) = string_fn(&meth.reader) else {
                ok = -2;
                break 'run;
            };
            // SAFETY: callback, live `UI` and string.
            match unsafe { r(u, s) } {
                -1 => {
                    ok = -2;
                    break 'run;
                }
                0 => {
                    state = Some("reading strings");
                    ok = -1;
                    break 'run;
                }
                _ => {}
            }
        }
    }
    if let Some(close) = meth.and_then(|m| session(&m.closer)) {
        // SAFETY: callback, live `UI`.
        if unsafe { close(u) } <= 0 {
            state.get_or_insert("closing session");
            ok = -1;
        }
    }
    if ok == -1 {
        raise!(
            LIB_UI,
            R_PROCESSING_ERROR,
            c"UI_process",
            &format!("while {}", state.unwrap_or("processing"))
        );
    }
    // SAFETY: `u` comes from `ffi::into_raw`, no longer used by callbacks.
    let mut owned = unsafe { ffi::take(u) };
    if let Some(t) = owned.as_mut().and_then(|x| x.tty.take()) {
        tty_release(t);
    }
    let out = ptrs
        .into_iter()
        // SAFETY: each string comes from `ffi::into_raw` above.
        .filter_map(|p| unsafe { ffi::take(p) })
        .collect();
    (ok, out)
}

/// Default prompt (`UI_construct_prompt`): `Enter <desc> for <object>:`.
fn construct_prompt(desc: &str, object: Option<&str>) -> String {
    match object {
        Some(o) => format!("Enter {desc} for {o}:"),
        None => format!("Enter {desc}:"),
    }
}

/// New prompt string.
fn prompt_string(kind: c_int, flags: c_int, prompt: &str, min: usize, max: usize) -> UiString {
    UiString {
        kind,
        flags,
        prompt: std::ffi::CString::new(prompt.replace('\0', "")).unwrap_or_default(),
        result: SecretBytes::zeroed(0),
        has_result: false,
        min,
        max,
        verify_of: None,
    }
}

/// Passphrase through method `m` (null: the default method), as
/// `do_ui_passphrase` (`OSSL_STORE`, decoders): prompt `Enter pass phrase
/// for <info>:`. Errors are recorded (`ERR_R_INTERRUPTED_OR_CANCELLED`,
/// `ERR_R_UI_LIB`).
pub(crate) fn passphrase(
    m: *const UiMethod,
    user_data: *mut c_void,
    info: Option<&str>,
) -> Result<SecretBytes, UiError> {
    let (m, data) = if m.is_null() {
        (default_method(), core::ptr::null_mut())
    } else {
        (m, user_data)
    };
    let prompt = construct_prompt("pass phrase", info);
    let s = prompt_string(UIT_PROMPT, INPUT_FLAG_DEFAULT_PWD, &prompt, 0, PASS_MAX);
    let (ok, strings) = process(m, data, vec![s]);
    match ok {
        -2 => {
            raise!(lib::CRYPTO, R_INTERRUPTED_OR_CANCELLED, c"do_ui_passphrase");
            Err(UiError::Cancelled)
        }
        0 => Ok(strings
            .into_iter()
            .next()
            .map_or_else(|| SecretBytes::zeroed(0), |s| s.result)),
        _ => {
            raise!(lib::CRYPTO, R_UI_LIB, c"do_ui_passphrase");
            Err(UiError::Failed)
        }
    }
}

// ---------------------------------------------------------------------------
// UI_METHOD
// ---------------------------------------------------------------------------

/// `UI_create_method`.
///
/// # Safety
///
/// `name`: null or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UI_create_method(name: *const c_char) -> *mut UiMethod {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: bounded C string or null (contract).
        let Some(n) = (unsafe { ffi::cstr(name) }) else {
            return core::ptr::null_mut();
        };
        let Ok(owned) = std::ffi::CString::new(n) else {
            return core::ptr::null_mut();
        };
        // Reclaimed by `UI_destroy_method`.
        let name: &'static CStr = Box::leak(owned.into_boxed_c_str());
        ffi::into_raw(UiMethod::with(name, true, [0; 5]))
    })
}

/// `UI_destroy_method` (static methods: nothing).
///
/// # Safety
///
/// `m`: null or from `UI_create_method` / `UI_UTIL_wrap_read_pem_callback`,
/// no longer in use.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UI_destroy_method(m: *mut UiMethod) {
    ffi::guard((), || {
        // SAFETY: contract.
        if !unsafe { meth(m) }.is_some_and(|x| x.owned) {
            return;
        }
        // SAFETY: created by this module (`owned`), ownership handed over.
        if let Some(x) = unsafe { ffi::take(m) } {
            let p: *const CStr = x.name;
            // SAFETY: leaked from a `Box<CStr>` at creation; method gone.
            drop(unsafe { Box::from_raw(p.cast_mut()) });
        }
    });
}

/// Declares a `UI_method_set_*` / `UI_method_get_*` pair.
macro_rules! accessors {
    ($($set:ident / $get:ident: $field:ident => $t:ty, $load:ident;)+) => {$(
        #[doc = concat!("`", stringify!($set), "`: 0, or -1 for a null method.")]
        ///
        /// # Safety
        ///
        /// `m`: null or a live method; `f` follows the OpenSSL prototype.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $set(m: *mut UiMethod, f: Option<$t>) -> c_int {
            ffi::guard(-1, || {
                // SAFETY: contract.
                match unsafe { meth(m) } {
                    Some(x) => {
                        x.$field.store(f.map_or(0, |f| f as usize), Ordering::Release);
                        0
                    }
                    None => -1,
                }
            })
        }

        #[doc = concat!("`", stringify!($get), "`.")]
        ///
        /// # Safety
        ///
        /// `m`: null or a live method.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $get(m: *const UiMethod) -> Option<$t> {
            ffi::guard(None, || {
                if core::ptr::eq(m, &OPENSSL_UI) {
                    openssl_ui();
                }
                // SAFETY: contract.
                unsafe { meth(m) }.and_then(|x| $load(&x.$field))
            })
        }
    )+};
}

accessors! {
    UI_method_set_opener / UI_method_get_opener: opener => SessionFn, session;
    UI_method_set_writer / UI_method_get_writer: writer => StringFn, string_fn;
    UI_method_set_reader / UI_method_get_reader: reader => StringFn, string_fn;
    UI_method_set_closer / UI_method_get_closer: closer => SessionFn, session;
}

/// `UI_OpenSSL`.
#[unsafe(no_mangle)]
pub extern "C" fn UI_OpenSSL() -> *mut UiMethod {
    ffi::guard(core::ptr::null_mut(), || {
        core::ptr::from_ref(openssl_ui()).cast_mut()
    })
}

/// `UI_null`.
#[unsafe(no_mangle)]
pub extern "C" fn UI_null() -> *const UiMethod {
    ffi::guard(core::ptr::null(), || &NULL_UI)
}

/// `UI_get_default_method`.
#[unsafe(no_mangle)]
pub extern "C" fn UI_get_default_method() -> *const UiMethod {
    ffi::guard(core::ptr::null(), default_method)
}

/// `UI_set_default_method` (null: back to `UI_OpenSSL()`).
///
/// # Safety
///
/// `m`: null or a method alive as long as it is the default.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UI_set_default_method(m: *const UiMethod) {
    ffi::guard((), || DEFAULT.store(m.cast_mut(), Ordering::Release));
}

// ---------------------------------------------------------------------------
// UI and UI_STRING accessors
// ---------------------------------------------------------------------------

/// `UI_get0_user_data`.
///
/// # Safety
///
/// `u`: null or a live `UI`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UI_get0_user_data(u: *mut Ui) -> *mut c_void {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: contract, short borrow.
        unsafe { ui(u) }.map_or(core::ptr::null_mut(), |x| x.user_data)
    })
}

/// `UI_get0_output_string` (the prompt).
///
/// # Safety
///
/// `s`: null or a live `UI_STRING`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UI_get0_output_string(s: *mut UiString) -> *const c_char {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: contract, short borrow.
        unsafe { uis(s) }.map_or(core::ptr::null(), |x| x.prompt.as_ptr())
    })
}

/// `UI_get_string_type` (`UIT_NONE` for null).
///
/// # Safety
///
/// `s`: null or a live `UI_STRING`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UI_get_string_type(s: *mut UiString) -> c_int {
    // SAFETY: contract, short borrow.
    ffi::guard(0, || unsafe { uis(s) }.map_or(0, |x| x.kind))
}

/// `UI_get_input_flags`.
///
/// # Safety
///
/// `s`: null or a live `UI_STRING`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UI_get_input_flags(s: *mut UiString) -> c_int {
    // SAFETY: contract, short borrow.
    ffi::guard(0, || unsafe { uis(s) }.map_or(0, |x| x.flags))
}

/// `UI_get_result_maxsize` (-1 outside prompts).
///
/// # Safety
///
/// `s`: null or a live `UI_STRING`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UI_get_result_maxsize(s: *mut UiString) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: contract, short borrow.
        match unsafe { uis(s) } {
            Some(x) if x.kind == UIT_PROMPT || x.kind == UIT_VERIFY => {
                c_int::try_from(x.max).unwrap_or(c_int::MAX)
            }
            _ => -1,
        }
    })
}

/// Stores `result` (`UI_set_result_ex`): 0, or -1 if its length is out
/// of bounds.
fn set_result(s: &mut UiString, result: &[u8]) -> c_int {
    if s.kind != UIT_PROMPT && s.kind != UIT_VERIFY {
        return 0;
    }
    if result.len() < s.min || result.len() > s.max {
        let r = if result.len() < s.min {
            R_RESULT_TOO_SMALL
        } else {
            R_RESULT_TOO_LARGE
        };
        raise!(
            LIB_UI,
            r,
            c"UI_set_result_ex",
            &format!("You must type in {} to {} characters", s.min, s.max)
        );
        return -1;
    }
    s.result = SecretBytes::from_slice(result);
    s.has_result = true;
    0
}

/// `UI_set_result`: 0 on success, -1 on error.
///
/// # Safety
///
/// `s`: null or a live `UI_STRING`; `result`: null or a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UI_set_result(
    _u: *mut Ui,
    s: *mut UiString,
    result: *const c_char,
) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: bounded C string or null (contract).
        let r = unsafe { ffi::cstr_bounded(result, BUFSIZ) };
        // SAFETY: contract, short borrow.
        match (unsafe { uis(s) }, r) {
            (Some(x), Some(r)) => set_result(x, r),
            (None, _) => {
                raise!(LIB_UI, R_NO_RESULT_BUFFER, c"UI_set_result_ex");
                -1
            }
            (Some(_), None) => {
                raise!(LIB_UI, reason::PASSED_NULL_PARAMETER, c"UI_set_result_ex");
                -1
            }
        }
    })
}

// ---------------------------------------------------------------------------
// UI_UTIL_wrap_read_pem_callback
// ---------------------------------------------------------------------------

/// Opener / writer / closer of the wrapper: nothing to do.
unsafe extern "C" fn wrap_session(_u: *mut Ui) -> c_int {
    1
}

/// Writer of the wrapper: nothing to display.
unsafe extern "C" fn wrap_write(_u: *mut Ui, _s: *mut UiString) -> c_int {
    1
}

/// Reader of the wrapper: calls the `pem_password_cb` for a prompt.
unsafe extern "C" fn wrap_read(u: *mut Ui, s: *mut UiString) -> c_int {
    ffi::guard(0, || {
        // SAFETY: live `UI` (callback contract), short borrow.
        let Some((m, data)) = (unsafe { ui(u) }).map(|x| (x.method, x.user_data)) else {
            return 0;
        };
        // SAFETY: method of the live `UI`.
        let Some(m) = (unsafe { meth(m) }) else {
            return 0;
        };
        // SAFETY: live string (callback contract), short borrow.
        let Some((kind, max)) = (unsafe { uis(s) }).map(|x| (x.kind, x.max)) else {
            return 0;
        };
        if kind != UIT_PROMPT {
            return 1;
        }
        let cb_addr = m.pem_cb.load(Ordering::Acquire);
        if cb_addr == 0 {
            return 0;
        }
        // SAFETY: stored from a non-null `pem_password_cb` by
        // `UI_UTIL_wrap_read_pem_callback`.
        let cb: PemPasswordCb = Some(unsafe {
            core::mem::transmute::<
                usize,
                unsafe extern "C" fn(*mut c_char, c_int, c_int, *mut c_void) -> c_int,
            >(cb_addr)
        });
        let size = max.min(PASS_MAX);
        let mut buf = SecretBytes::zeroed(size + 1);
        let Some(f) = cb else {
            return 0;
        };
        // SAFETY: application callback, buffer of `size` writable bytes.
        let n = unsafe {
            f(
                buf.expose_secret_mut().as_mut_ptr().cast(),
                c_int::try_from(size).unwrap_or(0),
                m.rwflag.load(Ordering::Acquire),
                data,
            )
        };
        let Ok(n) = usize::try_from(n) else {
            return n;
        };
        let got = buf.expose_secret().get(..n.min(size)).unwrap_or_default();
        // SAFETY: live string, short borrow.
        unsafe { uis(s) }.map_or(0, |x| c_int::from(set_result(x, got) >= 0))
    })
}

/// `UI_UTIL_wrap_read_pem_callback`: method answering prompts with `cb`
/// (freed by `UI_destroy_method`).
///
/// # Safety
///
/// `cb`: null or a `pem_password_cb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UI_UTIL_wrap_read_pem_callback(
    cb: PemPasswordCb,
    rwflag: c_int,
) -> *mut UiMethod {
    ffi::guard(core::ptr::null_mut(), || {
        let m = UiMethod::with(
            c"PEM password callback wrapper",
            false,
            [
                wrap_session as SessionFn as usize,
                wrap_write as StringFn as usize,
                0,
                wrap_read as StringFn as usize,
                wrap_session as SessionFn as usize,
            ],
        );
        m.pem_cb
            .store(cb.map_or(0, |f| f as usize), Ordering::Release);
        m.rwflag.store(rwflag, Ordering::Release);
        // The name is static: mark as owned without a leaked name.
        let p = ffi::into_raw(m);
        // SAFETY: just allocated, exclusive.
        if let Some(x) = unsafe { p.as_mut() } {
            x.owned = true;
            let name: &'static CStr = Box::leak(
                std::ffi::CString::from(c"PEM password callback wrapper").into_boxed_c_str(),
            );
            x.name = name;
        }
        p
    })
}

// ---------------------------------------------------------------------------
// UI_OpenSSL: terminal
// ---------------------------------------------------------------------------

/// Restores the terminal and closes what was opened.
fn tty_release(t: Tty) {
    if let Some(saved) = t.saved {
        // SAFETY: open input stream.
        let fd = unsafe { fileno(t.input) };
        // SAFETY: attributes read by `tcgetattr`.
        unsafe { tcsetattr(fd, 0, saved.as_ptr()) };
    }
    if t.own_in {
        // SAFETY: stream opened by `tty_open`.
        unsafe { fclose(t.input) };
    }
    if t.own_out {
        // SAFETY: stream opened by `tty_open`.
        unsafe { fclose(t.output) };
    }
}

/// `open_console`.
unsafe extern "C" fn tty_open(u: *mut Ui) -> c_int {
    ffi::guard(0, || {
        // SAFETY: NUL-terminated literals.
        let input = unsafe { fopen(c"/dev/tty".as_ptr(), c"r".as_ptr()) };
        // SAFETY: as above.
        let output = unsafe { fopen(c"/dev/tty".as_ptr(), c"w".as_ptr()) };
        let (input, own_in) = if input.is_null() {
            // SAFETY: libc standard stream, read once.
            (unsafe { stdin }, false)
        } else {
            (input, true)
        };
        let (output, own_out) = if output.is_null() {
            // SAFETY: libc standard stream, read once.
            (unsafe { stderr }, false)
        } else {
            (output, true)
        };
        if input.is_null() || output.is_null() {
            return 0;
        }
        let mut t = [0u8; TERMIOS_SIZE];
        // SAFETY: open stream.
        let fd = unsafe { fileno(input) };
        // SAFETY: `t` larger than `struct termios`.
        let saved = (unsafe { tcgetattr(fd, t.as_mut_ptr()) } == 0).then_some(t);
        // SAFETY: live `UI` (callback contract), short borrow.
        match unsafe { ui(u) } {
            Some(x) => {
                x.tty = Some(Tty {
                    input,
                    output,
                    own_in,
                    own_out,
                    saved,
                });
                1
            }
            None => {
                tty_release(Tty {
                    input,
                    output,
                    own_in,
                    own_out,
                    saved: None,
                });
                0
            }
        }
    })
}

/// Output stream of an open session.
fn tty_out(u: *mut Ui) -> Option<*mut CFile> {
    // SAFETY: live `UI` (callers' callback contract), short borrow.
    unsafe { ui(u) }.and_then(|x| x.tty.as_ref().map(|t| t.output))
}

/// `write_string`: prompts are displayed by `read_string`, just before
/// their answer is read (as `ui_openssl.c`: the verifying prompt comes
/// after the first answer); OpenTLS creates no other kind of string.
unsafe extern "C" fn tty_write(u: *mut Ui, _s: *mut UiString) -> c_int {
    ffi::guard(0, || c_int::from(tty_out(u).is_some()))
}

/// Displays `prefix` then the prompt of `s` on the session's output.
fn show_prompt(u: *mut Ui, s: *mut UiString, prefix: &CStr) -> bool {
    let Some(out) = tty_out(u) else {
        return false;
    };
    // SAFETY: live string, short borrow.
    let Some(p) = (unsafe { uis(s) }).map(|x| x.prompt.as_ptr()) else {
        return false;
    };
    // SAFETY: open stream, NUL-terminated literal.
    unsafe { fputs(prefix.as_ptr(), out) };
    // SAFETY: open stream, NUL-terminated prompt owned by the string.
    unsafe { fputs(p, out) };
    // SAFETY: open stream.
    unsafe { fflush(out) };
    true
}

/// `flush`: nothing pending.
unsafe extern "C" fn tty_flush(_u: *mut Ui) -> c_int {
    1
}

/// Reads one line (echo off unless `echo`), without its line feed.
fn read_line(u: *mut Ui, echo: bool) -> Option<SecretBytes> {
    // SAFETY: live `UI` (callers' contract), short borrow.
    let (input, output, saved) =
        unsafe { ui(u) }.and_then(|x| x.tty.as_ref().map(|t| (t.input, t.output, t.saved)))?;
    let hide = !echo && saved.is_some();
    if let (true, Some(mut t)) = (hide, saved) {
        if let Some(word) = t.get_mut(LFLAG_OFFSET..LFLAG_OFFSET + 4) {
            let mut f = [0u8; 4];
            f.copy_from_slice(word);
            let v = u32::from_ne_bytes(f) & !ECHO;
            word.copy_from_slice(&v.to_ne_bytes());
        }
        // SAFETY: open stream.
        let fd = unsafe { fileno(input) };
        // SAFETY: attributes from `tcgetattr`.
        unsafe { tcsetattr(fd, 0, t.as_ptr()) };
    }
    let mut buf = SecretBytes::zeroed(BUFSIZ);
    let size = c_int::try_from(BUFSIZ).unwrap_or(0);
    // SAFETY: open stream, buffer of `BUFSIZ` writable bytes.
    let got = unsafe { fgets(buf.expose_secret_mut().as_mut_ptr().cast(), size, input) };
    if let (true, Some(s)) = (hide, saved) {
        // SAFETY: open stream.
        let fd = unsafe { fileno(input) };
        // SAFETY: saved attributes.
        unsafe { tcsetattr(fd, 0, s.as_ptr()) };
    }
    if !echo {
        // Line feed after a hidden answer, terminal or not (as
        // `read_string_inner`).
        // SAFETY: open stream, literal.
        unsafe { fputs(c"\n".as_ptr(), output) };
        // SAFETY: open stream.
        unsafe { fflush(output) };
    }
    if got.is_null() {
        return None;
    }
    let line = buf.expose_secret();
    let end = line.iter().position(|&c| c == 0).unwrap_or(line.len());
    let text = line.get(..end).unwrap_or_default();
    let text = text.strip_suffix(b"\n").unwrap_or(text);
    Some(SecretBytes::from_slice(text))
}

/// `read_string`: reads a prompt (and checks a verification).
unsafe extern "C" fn tty_read(u: *mut Ui, s: *mut UiString) -> c_int {
    ffi::guard(0, || {
        // SAFETY: live string, short borrow.
        let Some((kind, flags, verify_of)) =
            (unsafe { uis(s) }).map(|x| (x.kind, x.flags, x.verify_of))
        else {
            return 0;
        };
        if kind != UIT_PROMPT && kind != UIT_VERIFY {
            return 1;
        }
        let prefix = if kind == UIT_VERIFY {
            c"Verifying - "
        } else {
            c""
        };
        if !show_prompt(u, s, prefix) {
            return 0;
        }
        let Some(line) = read_line(u, flags & INPUT_FLAG_ECHO != 0) else {
            return 0;
        };
        if let Some(i) = verify_of {
            // SAFETY: live `UI`, short borrow.
            let first = unsafe { ui(u) }
                .and_then(|x| x.strings.get(i).copied())
                // SAFETY: string of the same live `UI`.
                .and_then(|p| unsafe { uis(p) }.map(|x| x.result.duplicate()));
            let same =
                first.is_some_and(|f| crypto_core::ct::eq(f.expose_secret(), line.expose_secret()));
            if !same {
                if let Some(out) = tty_out(u) {
                    // SAFETY: open stream, literal.
                    unsafe { fputs(c"Verify failure\n".as_ptr(), out) };
                    // SAFETY: open stream.
                    unsafe { fflush(out) };
                }
                return 0;
            }
        }
        // SAFETY: live string, short borrow.
        unsafe { uis(s) }.map_or(0, |x| c_int::from(set_result(x, line.expose_secret()) >= 0))
    })
}

/// `close_console`.
unsafe extern "C" fn tty_close(u: *mut Ui) -> c_int {
    ffi::guard(0, || {
        // SAFETY: live `UI`, short borrow.
        if let Some(t) = unsafe { ui(u) }.and_then(|x| x.tty.take()) {
            tty_release(t);
        }
        1
    })
}

// ---------------------------------------------------------------------------
// EVP_read_pw_string
// ---------------------------------------------------------------------------

/// Prompts `prompt` through the default method (`EVP_read_pw_string_min`):
/// a result of `min` to `max` bytes; `verify`: asked a second time and
/// compared. `Err` carries the `UI_process` code (-1 error, -2 cancelled).
pub(crate) fn read_pw(
    prompt: &str,
    min: usize,
    max: usize,
    verify: bool,
) -> Result<SecretBytes, c_int> {
    let mut strings = vec![prompt_string(UIT_PROMPT, 0, prompt, min, max)];
    if verify {
        let mut v = prompt_string(UIT_VERIFY, 0, prompt, min, max);
        v.verify_of = Some(0);
        strings.push(v);
    }
    let (ok, strings) = process(default_method(), core::ptr::null_mut(), strings);
    if ok != 0 {
        return Err(ok);
    }
    Ok(strings
        .into_iter()
        .next()
        .map_or_else(|| SecretBytes::zeroed(0), |s| s.result))
}

/// `EVP_read_pw_string_min` / `EVP_read_pw_string`: 0 on success, -1 on
/// error, -2 if cancelled; the result (at most `length - 1` bytes, so that
/// the terminating NUL always fits) is copied into `buf`.
///
/// # Safety
///
/// `buf`: writable over `length` bytes; `prompt`: null or a C string.
unsafe fn read_pw_into(
    buf: *mut c_char,
    min: c_int,
    length: c_int,
    prompt: *const c_char,
    verify: c_int,
) -> c_int {
    // SAFETY: bounded C string or null (contract).
    let Some(p) = (unsafe { ffi::cstr(prompt) }) else {
        raise!(
            LIB_UI,
            reason::PASSED_NULL_PARAMETER,
            c"general_allocate_prompt"
        );
        return -1;
    };
    let Ok(len) = usize::try_from(length) else {
        return -1;
    };
    if buf.is_null() || len == 0 {
        raise!(LIB_UI, R_NO_RESULT_BUFFER, c"general_allocate_string");
        return -1;
    }
    let min = usize::try_from(min).unwrap_or(0);
    let max = (len - 1).min(BUFSIZ - 1);
    let text = String::from_utf8_lossy(p).into_owned();
    let r = match read_pw(&text, min, max, verify != 0) {
        Ok(r) => r,
        Err(code) => return code,
    };
    let mut out = SecretBytes::zeroed(r.len() + 1);
    if let Some(d) = out.expose_secret_mut().get_mut(..r.len()) {
        d.copy_from_slice(r.expose_secret());
    }
    // SAFETY: `buf` writable over `length > r.len()` bytes (contract).
    unsafe { ffi::write(buf.cast(), out.expose_secret()) };
    0
}

/// `EVP_read_pw_string`: prompts with the default method (`verify`: asks
/// twice); 0 on success, -1 on error, -2 if cancelled. The result (at most
/// `length - 1` bytes, NUL-terminated) is copied into `buf`.
///
/// # Safety
///
/// `buf`: writable over `length` bytes; `prompt`: null or a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_read_pw_string(
    buf: *mut c_char,
    length: c_int,
    prompt: *const c_char,
    verify: c_int,
) -> c_int {
    // SAFETY: contract forwarded.
    ffi::guard(-1, || unsafe {
        read_pw_into(buf, 0, length, prompt, verify)
    })
}

/// `EVP_read_pw_string_min`: as `EVP_read_pw_string`, with a minimum
/// length `min` (a shorter answer fails: `UI routines::result too small`).
///
/// # Safety
///
/// `buf`: writable over `len` bytes; `prompt`: null or a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_read_pw_string_min(
    buf: *mut c_char,
    min: c_int,
    len: c_int,
    prompt: *const c_char,
    verify: c_int,
) -> c_int {
    // SAFETY: contract forwarded.
    ffi::guard(-1, || unsafe {
        read_pw_into(buf, min, len, prompt, verify)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_construction() {
        assert_eq!(
            construct_prompt("pass phrase", Some("key.pem")),
            "Enter pass phrase for key.pem:"
        );
        assert_eq!(construct_prompt("pass phrase", None), "Enter pass phrase:");
    }

    #[test]
    fn result_bounds() {
        let mut s = prompt_string(UIT_PROMPT, 0, "p", 2, 4);
        assert_eq!(set_result(&mut s, b"a"), -1);
        assert_eq!(set_result(&mut s, b"abcde"), -1);
        assert_eq!(set_result(&mut s, b"abc"), 0);
        assert_eq!(s.result.expose_secret(), b"abc");
        crate::err::clear();
    }

    #[test]
    fn null_method_cancels() {
        let r = passphrase(&NULL_UI, core::ptr::null_mut(), Some("x"));
        assert_eq!(r.err(), Some(UiError::Cancelled));
        crate::err::clear();
    }
}
