//! Application BIO methods (`BIO_meth_new`, `BIO_meth_set_*`), BIO
//! plumbing (`BIO_set_data`, `BIO_set_init`, shutdown flag, `BIO_push`,
//! `BIO_set_callback_ex`) and the generic dispatch used by every
//! `BIO_read` / `BIO_write` / `BIO_puts` / `BIO_gets` / `BIO_ctrl` /
//! `BIO_free` call (`crypto/bio/bio_lib.c`, `bio_meth.c`).
//!
//! libcurl, libldap and Apache `mod_ssl` give `SSL_set_bio` a BIO of their
//! own method: libssl reads and writes through this dispatch, so the
//! application callbacks see the same calls as with OpenSSL (retry flags
//! set by the callback with `BIO_set_flags`, `BIO_CTRL_FLUSH`,
//! `BIO_CTRL_PENDING`, `BIO_CTRL_EOF`).
//!
//! ## Aliasing
//!
//! An application callback receives the `BIO *` and calls back into this
//! library (`BIO_get_data`, `BIO_set_flags`, `BIO_next`…). The dispatch
//! therefore never holds a Rust reference to the BIO across a C callback:
//! it reads what it needs through short borrows, calls the callback with
//! the raw pointer, then borrows again to update the counters.

use core::ffi::{CStr, c_char, c_int, c_long, c_void};
use core::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

use super::{
    Bio, BioMethod, CTRL_EOF, FLAGS_AUTO_EOF, Kind, R_INVALID_ARGUMENT, R_UNINITIALIZED,
    R_UNSUPPORTED_METHOD, bio_mut,
};
use crate::err::{lib, raise, reason};
use crate::ffi;

/// `BIO_CB_FREE`.
const CB_FREE: c_int = 0x01;
/// `BIO_CB_READ`.
const CB_READ: c_int = 0x02;
/// `BIO_CB_WRITE`.
const CB_WRITE: c_int = 0x03;
/// `BIO_CB_PUTS`.
const CB_PUTS: c_int = 0x04;
/// `BIO_CB_GETS`.
const CB_GETS: c_int = 0x05;
/// `BIO_CB_CTRL`.
const CB_CTRL: c_int = 0x06;
/// `BIO_CB_RETURN`.
const CB_RETURN: c_int = 0x80;
/// `BIO_CTRL_PUSH`.
const CTRL_PUSH: c_int = 6;
/// `BIO_TYPE_START`.
const BIO_TYPE_START: c_int = 128;
/// `BIO_TYPE_MASK`.
const BIO_TYPE_MASK: c_int = 0xFF;
/// `ERR_R_INIT_FAIL`.
const R_INIT_FAIL: c_int = 0x105 | (0x1 << 18) | (0x2 << 18);
/// Longest chain walked by `BIO_push` / `BIO_free_all` (guards against a
/// cycle built by the application).
const MAX_CHAIN: usize = 1024;

/// `bwrite` of an application method.
pub type WriteFn = unsafe extern "C" fn(*mut Bio, *const c_char, c_int) -> c_int;
/// `bread` of an application method.
pub type ReadFn = unsafe extern "C" fn(*mut Bio, *mut c_char, c_int) -> c_int;
/// `bputs`.
pub type PutsFn = unsafe extern "C" fn(*mut Bio, *const c_char) -> c_int;
/// `bgets`.
pub type GetsFn = unsafe extern "C" fn(*mut Bio, *mut c_char, c_int) -> c_int;
/// `ctrl`.
pub type CtrlFn = unsafe extern "C" fn(*mut Bio, c_int, c_long, *mut c_void) -> c_long;
/// `create` / `destroy`.
pub type LifeFn = unsafe extern "C" fn(*mut Bio) -> c_int;
/// `BIO_callback_fn_ex`.
pub type CallbackEx = unsafe extern "C" fn(
    *mut Bio,
    c_int,
    *const c_char,
    usize,
    c_int,
    c_long,
    c_int,
    *mut usize,
) -> c_long;

/// Callbacks of an application method, stored as function addresses (0:
/// absent) in atomics: a method may be modified through the `BIO_METHOD *`
/// handed out while BIOs hold a shared reference to it.
pub(super) struct Callbacks {
    /// `bwrite`.
    write: AtomicUsize,
    /// `bread`.
    read: AtomicUsize,
    /// `bputs`.
    puts: AtomicUsize,
    /// `bgets`.
    gets: AtomicUsize,
    /// `ctrl`.
    ctrl: AtomicUsize,
    /// `create`.
    create: AtomicUsize,
    /// `destroy`.
    destroy: AtomicUsize,
}

impl Callbacks {
    /// No callback (OpenTLS methods).
    pub(super) const fn new() -> Self {
        Self {
            write: AtomicUsize::new(0),
            read: AtomicUsize::new(0),
            puts: AtomicUsize::new(0),
            gets: AtomicUsize::new(0),
            ctrl: AtomicUsize::new(0),
            create: AtomicUsize::new(0),
            destroy: AtomicUsize::new(0),
        }
    }
}

/// Declares the typed getter of a callback slot: the address stored is
/// that of a function of the same type (only [`set_slot`] writes it, from
/// a typed `BIO_meth_set_*` argument).
macro_rules! getter {
    ($($name:ident: $field:ident => $t:ty;)+) => {$(
        /// Callback of the slot, if set.
        fn $name(c: &Callbacks) -> Option<$t> {
            let v = c.$field.load(Ordering::Acquire);
            if v == 0 {
                return None;
            }
            // SAFETY: a non-zero value was stored by the setter of this
            // slot from a non-null function pointer of type `$t` (same size
            // as `usize`).
            Some(unsafe { core::mem::transmute::<usize, $t>(v) })
        }
    )+};
}

getter! {
    get_write: write => WriteFn;
    get_read: read => ReadFn;
    get_puts: puts => PutsFn;
    get_gets: gets => GetsFn;
    get_ctrl: ctrl => CtrlFn;
    get_create: create => LifeFn;
    get_destroy: destroy => LifeFn;
}

/// Stores a function address in a slot (0 for `None`).
fn set_slot(slot: &AtomicUsize, addr: usize) -> c_int {
    slot.store(addr, Ordering::Release);
    1
}

/// Application callback of a BIO, if any.
fn callback(c: usize) -> Option<CallbackEx> {
    if c == 0 {
        return None;
    }
    // SAFETY: only `BIO_set_callback_ex` stores this value, from a non-null
    // `BIO_callback_fn_ex`.
    Some(unsafe { core::mem::transmute::<usize, CallbackEx>(c) })
}

/// Short view of the state needed before a dispatch.
struct View {
    /// Application method (`Kind::Custom`).
    custom: bool,
    /// Method.
    method: &'static BioMethod,
    /// Callback, if any.
    cb: Option<CallbackEx>,
    /// Initialized.
    init: bool,
}

/// Reads the dispatch state of `b` (`None` if null).
///
/// # Safety
///
/// `b`: null or a live BIO, not borrowed elsewhere during the call.
unsafe fn view(b: *mut Bio) -> Option<View> {
    // SAFETY: (a)–(c) contract above; the borrow ends with this function.
    let r = unsafe { bio_mut(b) }?;
    Some(View {
        custom: r.method.kind == Kind::Custom,
        method: r.method,
        cb: callback(r.callback_ex),
        init: r.init,
    })
}

/// Calls the application callback.
///
/// # Safety
///
/// `b`: live BIO, not borrowed by the caller; arguments as the callback
/// expects for `oper`.
#[allow(clippy::too_many_arguments)]
unsafe fn call(
    cb: CallbackEx,
    b: *mut Bio,
    oper: c_int,
    argp: *const c_char,
    len: usize,
    argi: c_int,
    argl: c_long,
    ret: c_long,
    processed: *mut usize,
) -> c_long {
    let ret = c_int::try_from(ret).unwrap_or(if ret < 0 { -1 } else { c_int::MAX });
    // SAFETY: application callback (`BIO_set_callback_ex` contract), called
    // with the arguments OpenSSL gives it; no Rust borrow of `b` is held.
    unsafe { cb(b, oper, argp, len, argi, argl, ret, processed) }
}

/// Narrows a callback result to `int`.
fn narrow(v: c_long) -> c_int {
    c_int::try_from(v).unwrap_or(if v < 0 { -1 } else { c_int::MAX })
}

/// Serves bytes read ahead (`Bio::unread`) first; `None` if there is none.
///
/// # Safety
///
/// `b` live, not borrowed; `out` writable over `len` bytes.
unsafe fn serve_unread(b: *mut Bio, out: *mut u8, len: usize) -> Option<(c_int, usize)> {
    // SAFETY: (a)–(c) live BIO (contract), short borrow.
    let r = unsafe { bio_mut(b) }?;
    if r.unread.is_empty() || len == 0 || out.is_null() {
        return None;
    }
    let n = len.min(r.unread.len());
    // SAFETY: `out` writable over `len ≥ n` bytes (contract); `unread`
    // belongs to the BIO.
    unsafe { ffi::write(out, r.unread.get(..n).unwrap_or_default()) };
    let rest = r.unread.split_off(n);
    super::wipe(&mut r.unread);
    r.unread = rest;
    r.num_read += n as u64;
    Some((1, n))
}

/// `bio_read_intern`: `(code, bytes read)`.
///
/// # Safety
///
/// `b`: null or a live BIO, not borrowed by the caller; `out`: null or
/// writable over `len` bytes.
pub(super) unsafe fn read_any(b: *mut Bio, out: *mut u8, len: usize) -> (c_int, usize) {
    // SAFETY: (a)–(c) contract forwarded.
    let Some(v) = (unsafe { view(b) }) else {
        raise!(lib::BIO, reason::PASSED_NULL_PARAMETER, c"bio_read_intern");
        return (-1, 0);
    };
    let readf = get_read(&v.method.cbs);
    if v.custom && readf.is_none() {
        raise!(lib::BIO, R_UNSUPPORTED_METHOD, c"bio_read_intern");
        return (-2, 0);
    }
    if let Some(cb) = v.cb {
        // SAFETY: callback with the `BIO_CB_READ` arguments; no borrow held.
        let r = unsafe {
            call(
                cb,
                b,
                CB_READ,
                out.cast(),
                len,
                0,
                0,
                1,
                core::ptr::null_mut(),
            )
        };
        if r <= 0 {
            return (narrow(r), 0);
        }
    }
    let (mut ret, mut n) = if !v.init {
        raise!(lib::BIO, R_UNINITIALIZED, c"bio_read_intern");
        return (-1, 0);
    } else if let Some(x) = {
        // SAFETY: contract forwarded.
        unsafe { serve_unread(b, out, len) }
    } {
        x
    } else if let (true, Some(f)) = (v.custom, readf) {
        // SAFETY: contract forwarded.
        unsafe { custom_read(b, f, out, len) }
    } else {
        // SAFETY: (a)–(c) live OpenTLS BIO, exclusive for this call (no
        // callback runs in the OpenTLS methods; a filter only reaches the
        // next BIO, a distinct object).
        match unsafe { bio_mut(b) } {
            // SAFETY: `out` writable over `len` bytes (contract).
            Some(r) => unsafe { r.read_intern(out, len) },
            None => (-1, 0),
        }
    };
    if let Some(cb) = v.cb {
        let mut processed = n;
        // SAFETY: callback, `BIO_CB_READ | BIO_CB_RETURN` arguments.
        let r = unsafe {
            call(
                cb,
                b,
                CB_READ | CB_RETURN,
                out.cast(),
                len,
                0,
                0,
                c_long::from(ret),
                &raw mut processed,
            )
        };
        ret = narrow(r);
        n = processed;
    }
    if ret > 0 && n > len {
        raise!(lib::BIO, reason::INTERNAL_ERROR, c"bio_read_intern");
        return (-1, 0);
    }
    (ret, n)
}

/// `bread_conv` + end-of-data handling of `bio_read_intern` for an
/// application `bread`.
///
/// # Safety
///
/// As [`read_any`].
unsafe fn custom_read(b: *mut Bio, f: ReadFn, out: *mut u8, len: usize) -> (c_int, usize) {
    if len == 0 {
        return (1, 0);
    }
    let n = c_int::try_from(len).unwrap_or(c_int::MAX);
    // SAFETY: application `bread`, `out` writable over `n ≤ len` bytes; no
    // borrow held.
    let ret = unsafe { f(b, out.cast(), n) };
    set_auto_eof(b, false);
    if ret < 0 {
        return (ret, 0);
    }
    if ret == 0 {
        // SAFETY: contract forwarded.
        if unsafe { ctrl_any(b, CTRL_EOF, 0, core::ptr::null_mut()) } == 0 {
            set_auto_eof(b, true);
        }
        // SAFETY: contract forwarded.
        if unsafe { eof_any(b) } == 0 {
            return (-1, 0);
        }
        return (0, 0);
    }
    let got = usize::try_from(ret).unwrap_or(0);
    // SAFETY: (a)–(c) live BIO, short borrow (callback returned).
    if let Some(r) = unsafe { bio_mut(b) } {
        r.num_read += got as u64;
    }
    (1, got)
}

/// Sets or clears `BIO_FLAGS_AUTO_EOF`.
fn set_auto_eof(b: *mut Bio, on: bool) {
    // SAFETY: (a)–(c) live BIO (callers' contract), short borrow.
    if let Some(r) = unsafe { bio_mut(b) } {
        if on {
            r.flags |= FLAGS_AUTO_EOF;
        } else {
            r.flags &= !FLAGS_AUTO_EOF;
        }
    }
}

/// `BIO_eof`.
///
/// # Safety
///
/// `b`: null or a live BIO, not borrowed by the caller.
pub(super) unsafe fn eof_any(b: *mut Bio) -> c_int {
    // SAFETY: (a)–(c) contract, short borrow.
    match unsafe { bio_mut(b) } {
        None => 1,
        Some(r) if r.flags & FLAGS_AUTO_EOF != 0 => 1,
        // SAFETY: contract forwarded.
        Some(_) => narrow(unsafe { ctrl_any(b, CTRL_EOF, 0, core::ptr::null_mut()) }),
    }
}

/// `bio_write_intern`: `(code, bytes written)`.
///
/// # Safety
///
/// `b`: null or a live BIO, not borrowed by the caller; `src`: `len`
/// bytes of the caller (or `None`).
pub(super) unsafe fn write_any(b: *mut Bio, src: Option<&[u8]>, len: usize) -> (c_int, usize) {
    // SAFETY: (a)–(c) contract forwarded.
    let Some(v) = (unsafe { view(b) }) else {
        raise!(lib::BIO, reason::PASSED_NULL_PARAMETER, c"bio_write_intern");
        return (-1, 0);
    };
    let writef = get_write(&v.method.cbs);
    if v.custom && writef.is_none() {
        raise!(lib::BIO, R_UNSUPPORTED_METHOD, c"bio_write_intern");
        return (-2, 0);
    }
    let argp: *const c_char = src.map_or(core::ptr::null(), |s| s.as_ptr().cast());
    if let Some(cb) = v.cb {
        // SAFETY: callback, `BIO_CB_WRITE` arguments; no borrow held.
        let r = unsafe { call(cb, b, CB_WRITE, argp, len, 0, 0, 1, core::ptr::null_mut()) };
        if r <= 0 {
            return (narrow(r), 0);
        }
    }
    if !v.init {
        raise!(lib::BIO, R_UNINITIALIZED, c"bio_write_intern");
        return (-1, 0);
    }
    let (mut ret, mut n) = if let (true, Some(f)) = (v.custom, writef) {
        let want = c_int::try_from(len).unwrap_or(c_int::MAX);
        // SAFETY: application `bwrite`, `argp` readable over `want ≤ len`
        // bytes; no borrow held.
        let r = unsafe { f(b, argp, want) };
        if r > 0 {
            let w = usize::try_from(r).unwrap_or(0);
            // SAFETY: (a)–(c) live BIO, short borrow.
            if let Some(x) = unsafe { bio_mut(b) } {
                x.num_write += w as u64;
            }
            (1, w)
        } else {
            (r, 0)
        }
    } else {
        // SAFETY: (a)–(c) live OpenTLS BIO, exclusive for this call.
        match unsafe { bio_mut(b) } {
            Some(r) => r.write_intern(src, len),
            None => (-1, 0),
        }
    };
    if let Some(cb) = v.cb {
        let mut processed = n;
        // SAFETY: callback, `BIO_CB_WRITE | BIO_CB_RETURN` arguments.
        let r = unsafe {
            call(
                cb,
                b,
                CB_WRITE | CB_RETURN,
                argp,
                len,
                0,
                0,
                c_long::from(ret),
                &raw mut processed,
            )
        };
        ret = narrow(r);
        n = processed;
    }
    (ret, n)
}

/// `BIO_puts`.
///
/// # Safety
///
/// `b`: null or a live BIO, not borrowed by the caller; `buf`: null or a
/// C string.
pub(super) unsafe fn puts_any(b: *mut Bio, buf: *const c_char) -> c_int {
    const FUNC: &CStr = c"BIO_puts";
    // SAFETY: (a)–(c) contract forwarded.
    let Some(v) = (unsafe { view(b) }) else {
        raise!(lib::BIO, reason::PASSED_NULL_PARAMETER, FUNC);
        return -1;
    };
    let putsf = get_puts(&v.method.cbs);
    if v.custom && putsf.is_none() {
        raise!(lib::BIO, R_UNSUPPORTED_METHOD, FUNC);
        return -2;
    }
    if let Some(cb) = v.cb {
        // SAFETY: callback, `BIO_CB_PUTS` arguments.
        let r = unsafe { call(cb, b, CB_PUTS, buf, 0, 0, 0, 1, core::ptr::null_mut()) };
        if r <= 0 {
            return narrow(r);
        }
    }
    if !v.init {
        raise!(lib::BIO, R_UNINITIALIZED, FUNC);
        return -1;
    }
    let mut ret = if let (true, Some(f)) = (v.custom, putsf) {
        // SAFETY: application `bputs`; no borrow held.
        unsafe { f(b, buf) }
    } else {
        // SAFETY: valid C string (contract), read within the bound.
        let Some(s) = (unsafe { ffi::cstr_bounded(buf, super::MAX_STRING) }) else {
            raise!(lib::BIO, reason::PASSED_NULL_PARAMETER, FUNC);
            return -1;
        };
        let n = c_int::try_from(s.len()).unwrap_or(c_int::MAX);
        // SAFETY: (a)–(c) live OpenTLS BIO, exclusive for this call.
        match unsafe { bio_mut(b) } {
            Some(r) => r.method_write(Some(s), n),
            None => -1,
        }
    };
    let mut written = 0usize;
    if ret > 0 {
        written = usize::try_from(ret).unwrap_or(0);
        // SAFETY: (a)–(c) live BIO, short borrow.
        if let Some(r) = unsafe { bio_mut(b) } {
            r.num_write += written as u64;
        }
        ret = 1;
    }
    if let Some(cb) = v.cb {
        // SAFETY: callback, `BIO_CB_PUTS | BIO_CB_RETURN` arguments.
        let r = unsafe {
            call(
                cb,
                b,
                CB_PUTS | CB_RETURN,
                buf,
                0,
                0,
                0,
                c_long::from(ret),
                &raw mut written,
            )
        };
        ret = narrow(r);
    }
    if ret > 0 {
        c_int::try_from(written).unwrap_or(-1)
    } else {
        ret
    }
}

/// `BIO_gets`.
///
/// # Safety
///
/// `b`: null or a live BIO, not borrowed by the caller; `buf`: writable
/// over `size` bytes.
pub(super) unsafe fn gets_any(b: *mut Bio, buf: *mut c_char, size: c_int) -> c_int {
    const FUNC: &CStr = c"BIO_gets";
    // SAFETY: (a)–(c) contract forwarded.
    let Some(v) = (unsafe { view(b) }) else {
        raise!(lib::BIO, reason::PASSED_NULL_PARAMETER, FUNC);
        return -1;
    };
    let getsf = get_gets(&v.method.cbs);
    if v.custom && getsf.is_none() {
        raise!(lib::BIO, R_UNSUPPORTED_METHOD, FUNC);
        return -2;
    }
    if size < 0 {
        raise!(lib::BIO, R_INVALID_ARGUMENT, FUNC);
        return -1;
    }
    let len = usize::try_from(size).unwrap_or(0);
    if let Some(cb) = v.cb {
        // SAFETY: callback, `BIO_CB_GETS` arguments.
        let r = unsafe { call(cb, b, CB_GETS, buf, len, 0, 0, 1, core::ptr::null_mut()) };
        if r <= 0 {
            return narrow(r);
        }
    }
    if !v.init {
        raise!(lib::BIO, R_UNINITIALIZED, FUNC);
        return -1;
    }
    let mut ret = if let (true, Some(f)) = (v.custom, getsf) {
        // SAFETY: application `bgets`, `buf` writable over `size` bytes; no
        // borrow held.
        unsafe { f(b, buf, size) }
    } else {
        if buf.is_null() {
            raise!(lib::BIO, reason::PASSED_NULL_PARAMETER, FUNC);
            return -1;
        }
        // SAFETY: (a)–(c) live OpenTLS BIO, exclusive for this call.
        match unsafe { bio_mut(b) } {
            // SAFETY: `buf` writable over `size` bytes (contract).
            Some(r) => unsafe { r.method_gets(buf, size) },
            None => -1,
        }
    };
    let mut got = 0usize;
    if ret > 0 {
        got = usize::try_from(ret).unwrap_or(0);
        ret = 1;
    }
    if let Some(cb) = v.cb {
        // SAFETY: callback, `BIO_CB_GETS | BIO_CB_RETURN` arguments.
        let r = unsafe {
            call(
                cb,
                b,
                CB_GETS | CB_RETURN,
                buf,
                len,
                0,
                0,
                c_long::from(ret),
                &raw mut got,
            )
        };
        ret = narrow(r);
    }
    if ret > 0 {
        if got > len {
            -1
        } else {
            c_int::try_from(got).unwrap_or(-1)
        }
    } else {
        ret
    }
}

/// `BIO_ctrl`.
///
/// # Safety
///
/// `b`: null or a live BIO, not borrowed by the caller; `parg` as `cmd`
/// requires.
pub(super) unsafe fn ctrl_any(b: *mut Bio, cmd: c_int, larg: c_long, parg: *mut c_void) -> c_long {
    // SAFETY: (a)–(c) contract forwarded.
    let Some(v) = (unsafe { view(b) }) else {
        return -1;
    };
    let ctrlf = get_ctrl(&v.method.cbs);
    if v.custom && ctrlf.is_none() {
        raise!(lib::BIO, R_UNSUPPORTED_METHOD, c"BIO_ctrl");
        return -2;
    }
    if let Some(cb) = v.cb {
        // SAFETY: callback, `BIO_CB_CTRL` arguments.
        let r = unsafe {
            call(
                cb,
                b,
                CB_CTRL,
                parg.cast_const().cast(),
                0,
                cmd,
                larg,
                1,
                core::ptr::null_mut(),
            )
        };
        if r <= 0 {
            return r;
        }
    }
    let mut ret = if let (true, Some(f)) = (v.custom, ctrlf) {
        // SAFETY: application `ctrl`; no borrow held.
        unsafe { f(b, cmd, larg, parg) }
    } else {
        // SAFETY: (a)–(c) live OpenTLS BIO, exclusive for this call (a
        // filter only reaches the next BIO, a distinct object).
        unsafe { bio_mut(b) }.map_or(-1, |r| r.ctrl(cmd, larg, parg))
    };
    if let Some(cb) = v.cb {
        // SAFETY: callback, `BIO_CB_CTRL | BIO_CB_RETURN` arguments.
        ret = unsafe {
            call(
                cb,
                b,
                CB_CTRL | CB_RETURN,
                parg.cast_const().cast(),
                0,
                cmd,
                larg,
                ret,
                core::ptr::null_mut(),
            )
        };
    }
    ret
}

/// `BIO_free`: 1 if the BIO existed.
///
/// # Safety
///
/// `b`: null or a live BIO, not borrowed by the caller, not used after its
/// last reference is released.
pub(super) unsafe fn free_any(b: *mut Bio) -> c_int {
    // SAFETY: live BIO or null (contract).
    let Some(r) = (unsafe { b.as_ref() }) else {
        return 0;
    };
    if r.refs.fetch_sub(1, Ordering::AcqRel) != 1 {
        return 1;
    }
    let (cb, custom, destroy) = (
        callback(r.callback_ex),
        r.method.kind == Kind::Custom,
        get_destroy(&r.method.cbs),
    );
    if let Some(cb) = cb {
        // SAFETY: callback, `BIO_CB_FREE` arguments; no borrow held.
        let ret = unsafe {
            call(
                cb,
                b,
                CB_FREE,
                core::ptr::null(),
                0,
                0,
                0,
                1,
                core::ptr::null_mut(),
            )
        };
        if ret <= 0 {
            return 0;
        }
    }
    if let (true, Some(d)) = (custom, destroy) {
        // SAFETY: application `destroy`, on the BIO about to be freed.
        unsafe { d(b) };
    }
    // SAFETY: last reference: `b` comes from `ffi::into_raw`.
    unsafe { ffi::free(b) };
    1
}

/// `BIO_free_all`: frees the chain from `b`, stopping after a BIO still
/// referenced elsewhere.
///
/// # Safety
///
/// As [`free_any`] for every BIO of the chain.
pub(super) unsafe fn free_all(mut b: *mut Bio) {
    for _ in 0..MAX_CHAIN {
        // SAFETY: live BIO or null (contract), short borrow.
        let Some(r) = (unsafe { b.as_ref() }) else {
            return;
        };
        let refs = r.refs.load(Ordering::Acquire);
        let next = r.next;
        // SAFETY: contract forwarded.
        unsafe { free_any(b) };
        if refs > 1 {
            return;
        }
        b = next;
    }
}

/// New BIO of an application method: `create` is called; `NULL` if it
/// fails (`ERR_R_INIT_FAIL`).
pub(super) fn new_custom(m: &'static BioMethod) -> *mut Bio {
    let b = ffi::into_raw(Bio::new(m));
    let Some(create) = get_create(&m.cbs) else {
        // Without `create`, OpenSSL 4.0 marks the BIO initialised.
        // SAFETY: (a)–(c) BIO just allocated, not handed out.
        if let Some(r) = unsafe { bio_mut(b) } {
            r.init = true;
        }
        return b;
    };
    {
        // SAFETY: application `create` on the new BIO; no borrow held.
        if unsafe { create(b) } == 0 {
            raise!(lib::BIO, R_INIT_FAIL, c"BIO_new_ex");
            // SAFETY: `b` comes from `ffi::into_raw`, not handed out.
            unsafe { ffi::free(b) };
            return core::ptr::null_mut();
        }
    }
    b
}

// ---------------------------------------------------------------------------
// BIO_METHOD
// ---------------------------------------------------------------------------

/// `BIO_meth_new`: application method of type `type_` (name copied).
///
/// # Safety
///
/// `name`: null or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_meth_new(type_: c_int, name: *const c_char) -> *mut BioMethod {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: bounded C string or null (contract).
        let Some(n) = (unsafe { ffi::cstr(name) }) else {
            raise!(lib::BIO, reason::PASSED_NULL_PARAMETER, c"BIO_meth_new");
            return core::ptr::null_mut();
        };
        let Ok(owned) = std::ffi::CString::new(n) else {
            return core::ptr::null_mut();
        };
        // The name lives as long as the method: reclaimed by `BIO_meth_free`.
        let name: &'static CStr = Box::leak(owned.into_boxed_c_str());
        ffi::into_raw(BioMethod {
            type_,
            name,
            kind: Kind::Custom,
            cbs: Callbacks::new(),
        })
    })
}

/// Last index handed out by [`BIO_get_new_index`] (`BIO_TYPE_START`: the
/// lower values are those of OpenSSL's own methods).
static LAST_INDEX: AtomicI32 = AtomicI32::new(BIO_TYPE_START);

/// `BIO_get_new_index`: type index not used by any other method of the
/// process (129 to 255), or -1 once they are all taken.
#[unsafe(no_mangle)]
pub extern "C" fn BIO_get_new_index() -> c_int {
    ffi::guard(-1, || {
        LAST_INDEX
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |i| {
                (i < BIO_TYPE_MASK).then_some(i + 1)
            })
            .map_or(-1, |i| i + 1)
    })
}

/// `BIO_meth_free` (OpenTLS methods: nothing).
///
/// # Safety
///
/// `m`: null or from `BIO_meth_new`, no longer used by a live BIO.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_meth_free(m: *mut BioMethod) {
    ffi::guard((), || {
        if m.is_null() || super::method(m).is_some() {
            return;
        }
        // SAFETY: `m` comes from `BIO_meth_new` (contract), ownership handed
        // over.
        let Some(meth) = (unsafe { ffi::take(m) }) else {
            return;
        };
        if meth.kind == Kind::Custom {
            let p: *const CStr = meth.name;
            // SAFETY: the name of an application method was leaked from a
            // `Box<CStr>` by `BIO_meth_new`; the method is gone.
            drop(unsafe { Box::from_raw(p.cast_mut()) });
        }
    })
}

/// Application method behind `m` (`None` for null or an OpenTLS method).
///
/// # Safety
///
/// `m`: null or a live method.
unsafe fn custom(m: *mut BioMethod) -> Option<&'static BioMethod> {
    if m.is_null() || super::method(m).is_some() {
        return None;
    }
    // SAFETY: (a)–(c) live method from `BIO_meth_new` (contract); only
    // atomics are modified through it.
    unsafe { m.as_ref() }
}

/// Declares a `BIO_meth_set_*` setter.
macro_rules! setter {
    ($($(#[$d:meta])* $name:ident: $field:ident => $t:ty;)+) => {$(
        $(#[$d])*
        ///
        /// # Safety
        ///
        /// `m`: null or from `BIO_meth_new`; the function must follow the
        /// OpenSSL prototype.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(m: *mut BioMethod, f: Option<$t>) -> c_int {
            ffi::guard(0, || {
                // SAFETY: contract forwarded.
                match unsafe { custom(m) } {
                    Some(meth) => set_slot(&meth.cbs.$field, f.map_or(0, |f| f as usize)),
                    None => 0,
                }
            })
        }
    )+};
}

setter! {
    /// `BIO_meth_set_write`.
    BIO_meth_set_write: write => WriteFn;
    /// `BIO_meth_set_read`.
    BIO_meth_set_read: read => ReadFn;
    /// `BIO_meth_set_puts`.
    BIO_meth_set_puts: puts => PutsFn;
    /// `BIO_meth_set_gets`.
    BIO_meth_set_gets: gets => GetsFn;
    /// `BIO_meth_set_ctrl`.
    BIO_meth_set_ctrl: ctrl => CtrlFn;
    /// `BIO_meth_set_create`.
    BIO_meth_set_create: create => LifeFn;
    /// `BIO_meth_set_destroy`.
    BIO_meth_set_destroy: destroy => LifeFn;
}

// ---------------------------------------------------------------------------
// BIO fields
// ---------------------------------------------------------------------------

/// Runs `f` on the BIO (`None` if null).
///
/// # Safety
///
/// `b`: null or a live BIO, not borrowed elsewhere during the call.
unsafe fn with<R>(b: *mut Bio, f: impl FnOnce(&mut Bio) -> R) -> Option<R> {
    // SAFETY: (a)–(c) contract, short borrow.
    unsafe { bio_mut(b) }.map(f)
}

/// `BIO_set_data`.
///
/// # Safety
///
/// `a`: null or a live BIO.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_set_data(a: *mut Bio, ptr: *mut c_void) {
    // SAFETY: contract forwarded.
    ffi::guard((), || unsafe { with(a, |b| b.data = ptr) }.unwrap_or(()));
}

/// `BIO_get_data`.
///
/// # Safety
///
/// `a`: null or a live BIO.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_get_data(a: *mut Bio) -> *mut c_void {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: contract forwarded.
        unsafe { with(a, |b| b.data) }.unwrap_or(core::ptr::null_mut())
    })
}

/// `BIO_set_init`.
///
/// # Safety
///
/// `a`: null or a live BIO.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_set_init(a: *mut Bio, init: c_int) {
    ffi::guard((), || {
        // SAFETY: contract forwarded.
        unsafe { with(a, |b| b.init = init != 0) }.unwrap_or(())
    });
}

/// `BIO_set_shutdown`.
///
/// # Safety
///
/// `a`: null or a live BIO.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_set_shutdown(a: *mut Bio, shut: c_int) {
    ffi::guard((), || {
        // SAFETY: contract forwarded.
        unsafe { with(a, |b| b.shutdown = shut) }.unwrap_or(())
    });
}

/// `BIO_get_shutdown`.
///
/// # Safety
///
/// `a`: null or a live BIO.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_get_shutdown(a: *mut Bio) -> c_int {
    // SAFETY: contract forwarded.
    ffi::guard(0, || unsafe { with(a, |b| b.shutdown) }.unwrap_or(0))
}

/// `BIO_set_callback_ex` (null: removes it).
///
/// # Safety
///
/// `b`: null or a live BIO; `cb` follows the `BIO_callback_fn_ex`
/// prototype.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_set_callback_ex(b: *mut Bio, cb: Option<CallbackEx>) {
    ffi::guard((), || {
        let addr = cb.map_or(0, |f| f as usize);
        // SAFETY: contract forwarded.
        unsafe { with(b, |x| x.callback_ex = addr) }.unwrap_or(());
    });
}

/// `BIO_set_callback_arg`.
///
/// # Safety
///
/// `b`: null or a live BIO.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_set_callback_arg(b: *mut Bio, arg: *mut c_char) {
    // SAFETY: contract forwarded.
    ffi::guard((), || unsafe { with(b, |x| x.cb_arg = arg) }.unwrap_or(()));
}

/// `BIO_get_callback_arg`.
///
/// # Safety
///
/// `b`: null or a live BIO.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_get_callback_arg(b: *const Bio) -> *mut c_char {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: contract forwarded (the BIO is only read).
        unsafe { with(b.cast_mut(), |x| x.cb_arg) }.unwrap_or(core::ptr::null_mut())
    })
}

/// `BIO_push`: appends `append` at the end of the chain of `b`; returns
/// `b` (`append` if `b` is null).
///
/// # Safety
///
/// `b`, `append`: null or live BIOs; the chain takes over the reference
/// to `append`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_push(b: *mut Bio, append: *mut Bio) -> *mut Bio {
    ffi::guard(core::ptr::null_mut(), || {
        if b.is_null() {
            return append;
        }
        let mut last = b;
        for _ in 0..MAX_CHAIN {
            // SAFETY: contract forwarded.
            let next = unsafe { with(last, |x| x.next) }.unwrap_or(core::ptr::null_mut());
            if next.is_null() {
                break;
            }
            last = next;
        }
        // SAFETY: contract forwarded.
        unsafe { with(last, |x| x.next = append) };
        // SAFETY: contract forwarded; `BIO_CTRL_PUSH` informs the top BIO.
        unsafe { ctrl_any(b, CTRL_PUSH, 0, last.cast()) };
        b
    })
}
