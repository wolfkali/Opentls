//! Generic `OPENSSL_STACK` stacks (`STACK_OF(X509)`…): the `sk_TYPE_*`
//! macros of the OpenSSL 4.0 headers call these functions.
//!
//! A stack only holds pointers of the caller; it frees them only in
//! `OPENSSL_sk_pop_free`, through the given function (passed through the
//! type "thunk" installed by the macros, as in OpenSSL).

use core::ffi::{c_int, c_void};

use crate::ffi;

/// `OPENSSL_sk_freefunc`.
type FreeFn = Option<unsafe extern "C" fn(*mut c_void)>;
/// `OPENSSL_sk_freefunc_thunk`.
type FreeThunk = Option<unsafe extern "C" fn(FreeFn, *mut c_void)>;
/// `OPENSSL_sk_compfunc` (elements passed by address).
type CmpFn = Option<unsafe extern "C" fn(*const c_void, *const c_void) -> c_int>;
/// Comparison thunk.
type CmpThunk = Option<unsafe extern "C" fn(CmpFn, *const c_void, *const c_void) -> c_int>;

/// `OPENSSL_STACK`.
pub struct Stack {
    /// Elements.
    data: Vec<*mut c_void>,
    /// Comparison.
    cmp: CmpFn,
    /// Comparison thunk.
    cmp_thunk: CmpThunk,
    /// Free thunk.
    free_thunk: FreeThunk,
    /// Sorted?
    sorted: bool,
}

impl Stack {
    /// Empty stack.
    const fn new(cmp: CmpFn) -> Self {
        Self {
            data: Vec::new(),
            cmp,
            cmp_thunk: None,
            free_thunk: None,
            sorted: false,
        }
    }

    /// Elements (batch 7b).
    pub(crate) fn items(&self) -> &[*mut c_void] {
        &self.data
    }

    /// Adds an element (batch 7b).
    pub(crate) fn push_ptr(&mut self, p: *mut c_void) {
        self.data.push(p);
        self.sorted = false;
    }

    /// Compares two elements with the stack's function.
    ///
    /// # Safety
    ///
    /// Valid comparison functions (macro contract).
    unsafe fn compare(&self, a: &*mut c_void, b: &*mut c_void) -> c_int {
        let (pa, pb): (*const c_void, *const c_void) =
            (core::ptr::from_ref(a).cast(), core::ptr::from_ref(b).cast());
        match (self.cmp_thunk, self.cmp) {
            // SAFETY: caller's functions (contract).
            (Some(t), c) => unsafe { t(c, pa, pb) },
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `c`.
            (None, Some(c)) => unsafe { c(pa, pb) },
            (None, None) => 0,
        }
    }
}

/// Stack from a C pointer (batch 7b).
///
/// # Safety
///
/// `p`: null or valid stack during `'a`.
pub(crate) unsafe fn stack<'a>(p: *const Stack) -> Option<&'a Stack> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { p.as_ref() }
}

/// Mutable stack.
///
/// # Safety
///
/// `p`: null or valid stack, exclusive during `'a`.
pub(crate) unsafe fn stack_mut<'a>(p: *mut Stack) -> Option<&'a mut Stack> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    unsafe { p.as_mut() }
}

/// New stack (batch 7b).
pub(crate) fn new_stack() -> *mut Stack {
    ffi::into_raw(Stack::new(None))
}

/// `OPENSSL_sk_new_null`.
#[unsafe(no_mangle)]
pub extern "C" fn OPENSSL_sk_new_null() -> *mut Stack {
    ffi::guard(core::ptr::null_mut(), new_stack)
}

/// `OPENSSL_sk_new`.
#[unsafe(no_mangle)]
pub extern "C" fn OPENSSL_sk_new(cmp: CmpFn) -> *mut Stack {
    ffi::guard(core::ptr::null_mut(), || ffi::into_raw(Stack::new(cmp)))
}

/// `OPENSSL_sk_new_reserve`.
#[unsafe(no_mangle)]
pub extern "C" fn OPENSSL_sk_new_reserve(cmp: CmpFn, n: c_int) -> *mut Stack {
    ffi::guard(core::ptr::null_mut(), || {
        let mut s = Stack::new(cmp);
        s.data.reserve(usize::try_from(n).unwrap_or(0).min(1 << 20));
        ffi::into_raw(s)
    })
}

/// `OPENSSL_sk_set_thunks`.
///
/// # Safety
///
/// `st`: null or valid stack.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_sk_set_thunks(st: *mut Stack, f: FreeThunk) -> *mut Stack {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `st`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(s) = unsafe { stack_mut(st) } {
            s.free_thunk = f;
        }
        st
    })
}

/// `OPENSSL_sk_set_cmp_thunks`.
///
/// # Safety
///
/// `st`: null or valid stack.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_sk_set_cmp_thunks(st: *mut Stack, c: CmpThunk) -> *mut Stack {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `st`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(s) = unsafe { stack_mut(st) } {
            s.cmp_thunk = c;
        }
        st
    })
}

/// `OPENSSL_sk_reserve`.
///
/// # Safety
///
/// `st`: null or valid stack.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_sk_reserve(st: *mut Stack, n: c_int) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `st`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(s) = (unsafe { stack_mut(st) }) else {
            return 0;
        };
        // Negative: nothing to reserve, success (as OpenSSL).
        let Ok(n) = usize::try_from(n) else { return 1 };
        s.data.reserve(n.saturating_sub(s.data.len()).min(1 << 20));
        1
    })
}

/// `OPENSSL_sk_free`: the stack only.
///
/// # Safety
///
/// `st`: null or valid stack, no longer used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_sk_free(st: *mut Stack) {
    // SAFETY: (a)–(b) `st`: null or allocated by the matching constructor and
    // not yet freed (C contract); (c) ownership handed over, not used
    // afterwards.
    ffi::guard((), || unsafe { ffi::free(st) });
}

/// `OPENSSL_sk_pop_free`: frees each non-null element with `func`
/// (through the type thunk), then the stack.
///
/// # Safety
///
/// `st`: null or valid stack; `func`: function freeing the
/// elements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_sk_pop_free(st: *mut Stack, func: FreeFn) {
    ffi::guard((), || {
        // SAFETY: (a) `st`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(s) = (unsafe { stack_mut(st) }) else {
            return;
        };
        for &p in s.data.iter().filter(|p| !p.is_null()) {
            match (s.free_thunk, func) {
                // SAFETY: caller's functions (contract).
                (Some(t), f) => unsafe { t(f, p) },
                // SAFETY: (a)–(c) the pointer arguments come unchanged from
                // this function's caller: its `# Safety` contract (pointers
                // null or valid for their lengths, exclusive access for the
                // call) covers that of `f`.
                (None, Some(f)) => unsafe { f(p) },
                (None, None) => {}
            }
        }
        // SAFETY: stack created by `ffi::into_raw`.
        unsafe { ffi::free(st) };
    });
}

/// `OPENSSL_sk_num` (-1 for a null stack).
///
/// # Safety
///
/// `st`: null or valid stack.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_sk_num(st: *const Stack) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `st`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { stack(st) }.map_or(-1, |s| c_int::try_from(s.data.len()).unwrap_or(c_int::MAX))
    })
}

/// `OPENSSL_sk_value` (null out of bounds).
///
/// # Safety
///
/// `st`: null or valid stack.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_sk_value(st: *const Stack, i: c_int) -> *mut c_void {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `st`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { stack(st) }
            .and_then(|s| usize::try_from(i).ok().and_then(|i| s.data.get(i).copied()))
            .unwrap_or(core::ptr::null_mut())
    })
}

/// `OPENSSL_sk_set`: replaces element `i`, returns the new value.
///
/// # Safety
///
/// `st`: null or valid stack.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_sk_set(
    st: *mut Stack,
    i: c_int,
    data: *const c_void,
) -> *mut c_void {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `st`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(s) = (unsafe { stack_mut(st) }) else {
            return core::ptr::null_mut();
        };
        match usize::try_from(i).ok().and_then(|i| s.data.get_mut(i)) {
            Some(slot) => {
                *slot = data.cast_mut();
                s.sorted = false;
                data.cast_mut()
            }
            None => core::ptr::null_mut(),
        }
    })
}

/// `OPENSSL_sk_insert`: position capped at the end; new number of
/// elements.
///
/// # Safety
///
/// `st`: null or valid stack.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_sk_insert(
    st: *mut Stack,
    data: *const c_void,
    loc: c_int,
) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `st`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(s) = (unsafe { stack_mut(st) }) else {
            return 0;
        };
        let n = s.data.len();
        let at = usize::try_from(loc).map_or(n, |l| l.min(n));
        s.data.insert(at, data.cast_mut());
        s.sorted = false;
        c_int::try_from(s.data.len()).unwrap_or(c_int::MAX)
    })
}

/// `OPENSSL_sk_push`.
///
/// # Safety
///
/// `st`: null or valid stack.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_sk_push(st: *mut Stack, data: *const c_void) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `OPENSSL_sk_insert`.
        unsafe { OPENSSL_sk_insert(st, data, -1) }
    })
}

/// `OPENSSL_sk_unshift`.
///
/// # Safety
///
/// `st`: null or valid stack.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_sk_unshift(st: *mut Stack, data: *const c_void) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `OPENSSL_sk_insert`.
        unsafe { OPENSSL_sk_insert(st, data, 0) }
    })
}

/// `OPENSSL_sk_delete`: removes and returns element `loc`.
///
/// # Safety
///
/// `st`: null or valid stack.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_sk_delete(st: *mut Stack, loc: c_int) -> *mut c_void {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `st`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(s) = (unsafe { stack_mut(st) }) else {
            return core::ptr::null_mut();
        };
        match usize::try_from(loc) {
            Ok(i) if i < s.data.len() => s.data.remove(i),
            _ => core::ptr::null_mut(),
        }
    })
}

/// `OPENSSL_sk_delete_ptr`.
///
/// # Safety
///
/// `st`: null or valid stack.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_sk_delete_ptr(st: *mut Stack, p: *const c_void) -> *mut c_void {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `st`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(s) = (unsafe { stack_mut(st) }) else {
            return core::ptr::null_mut();
        };
        match s.data.iter().position(|&x| core::ptr::eq(x, p)) {
            Some(i) => s.data.remove(i),
            None => core::ptr::null_mut(),
        }
    })
}

/// `OPENSSL_sk_pop` (last element).
///
/// # Safety
///
/// `st`: null or valid stack.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_sk_pop(st: *mut Stack) -> *mut c_void {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `st`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        unsafe { stack_mut(st) }
            .and_then(|s| s.data.pop())
            .unwrap_or(core::ptr::null_mut())
    })
}

/// `OPENSSL_sk_shift` (first element).
///
/// # Safety
///
/// `st`: null or valid stack.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_sk_shift(st: *mut Stack) -> *mut c_void {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `OPENSSL_sk_delete`.
        unsafe { OPENSSL_sk_delete(st, 0) }
    })
}

/// `OPENSSL_sk_zero`.
///
/// # Safety
///
/// `st`: null or valid stack.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_sk_zero(st: *mut Stack) {
    crate::ffi::guard((), || {
        // SAFETY: (a) `st`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(s) = unsafe { stack_mut(st) } {
            s.data.clear();
        }
    })
}

/// `OPENSSL_sk_dup` (shallow copy).
///
/// # Safety
///
/// `st`: null or valid stack.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_sk_dup(st: *const Stack) -> *mut Stack {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `st`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(s) = (unsafe { stack(st) }) else {
            return new_stack();
        };
        ffi::into_raw(Stack {
            data: s.data.clone(),
            cmp: s.cmp,
            cmp_thunk: s.cmp_thunk,
            free_thunk: s.free_thunk,
            sorted: s.sorted,
        })
    })
}

/// `OPENSSL_sk_find`: index of the first equal element (stack comparison,
/// or pointer equality without a comparison), -1 otherwise.
///
/// # Safety
///
/// `st`: null or valid stack.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_sk_find(st: *const Stack, data: *const c_void) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a) `st`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(s) = (unsafe { stack(st) }) else {
            return -1;
        };
        let d = data.cast_mut();
        let pos = if s.cmp.is_none() {
            s.data.iter().position(|&x| x == d)
        } else {
            // SAFETY: caller's comparison (contract).
            s.data.iter().position(|x| unsafe { s.compare(x, &d) } == 0)
        };
        pos.map_or(-1, |i| c_int::try_from(i).unwrap_or(-1))
    })
}

/// `OPENSSL_sk_sort` (stable, using the stack comparison).
///
/// # Safety
///
/// `st`: null or valid stack.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_sk_sort(st: *mut Stack) {
    ffi::guard((), || {
        // SAFETY: (a) `st`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(s) = (unsafe { stack_mut(st) }) else {
            return;
        };
        if s.cmp.is_none() {
            return;
        }
        let mut v = core::mem::take(&mut s.data);
        // SAFETY: caller's comparison (contract).
        v.sort_by(|a, b| unsafe { s.compare(a, b) }.cmp(&0));
        s.data = v;
        s.sorted = true;
    });
}

/// `OPENSSL_sk_is_sorted`.
///
/// # Safety
///
/// `st`: null or valid stack.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_sk_is_sorted(st: *const Stack) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `st`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { stack(st) }.map_or(1, |s| c_int::from(s.sorted))
    })
}
