//! Application data attached to objects (`CRYPTO_EX_DATA`,
//! `CRYPTO_get_ex_new_index`, `SSL_set_ex_data`…), as OpenSSL's
//! `crypto/ex_data.c`:
//!
//! - one registry per class (`CRYPTO_EX_INDEX_*`); index 0 is reserved
//!   (legacy "app_data", always usable); further indices are handed out in
//!   order;
//! - when an object is created, each index's `new_func` callback is
//!   called; when it is freed, `free_func` (with the stored value);
//! - values live in a `STACK_OF(void)` of
//!   `struct crypto_ex_data_st { OSSL_LIB_CTX *ctx; STACK_OF(void) *sk; }`,
//!   a public OpenSSL structure reproduced as is.
//!
//! Lock-free registry (CLAUDE.md §0.1: no global lock): a per-class atomic
//! counter reserves the slot, its fields are written, then the slot is
//! published (`Release` / `Acquire`). Bounded capacity (`MAX_INDEX`
//! indices per class).

use crate::ffi;
use crate::stack::{
    OPENSSL_sk_free, OPENSSL_sk_num, OPENSSL_sk_push, OPENSSL_sk_set, OPENSSL_sk_value, Stack,
};
use core::ffi::{c_int, c_long, c_void};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicPtr, AtomicUsize, Ordering};

/// Number of classes (`CRYPTO_EX_INDEX__COUNT`).
const CLASSES: usize = 18;
/// Indices per class.
pub(crate) const MAX_INDEX: usize = 64;

/// `CRYPTO_EX_INDEX_SSL`.
pub(crate) const CLASS_SSL: c_int = 0;
/// `CRYPTO_EX_INDEX_SSL_CTX`.
pub(crate) const CLASS_SSL_CTX: c_int = 1;
/// `CRYPTO_EX_INDEX_SSL_SESSION`.
pub(crate) const CLASS_SSL_SESSION: c_int = 2;
/// `CRYPTO_EX_INDEX_X509`.
pub(crate) const CLASS_X509: c_int = 3;
/// `CRYPTO_EX_INDEX_X509_STORE_CTX`.
pub(crate) const CLASS_X509_STORE_CTX: c_int = 5;

/// `CRYPTO_EX_new` / `CRYPTO_EX_free`.
pub type ExNewFree =
    Option<unsafe extern "C" fn(*mut c_void, *mut c_void, *mut ExData, c_int, c_long, *mut c_void)>;
/// `CRYPTO_EX_dup`.
pub type ExDup = Option<
    unsafe extern "C" fn(
        *mut ExData,
        *const ExData,
        *mut *mut c_void,
        c_int,
        c_long,
        *mut c_void,
    ) -> c_int,
>;

/// `struct crypto_ex_data_st` (public in `openssl/crypto.h`).
#[repr(C)]
pub struct ExData {
    /// `OSSL_LIB_CTX *` (always null: default context).
    ctx: *mut c_void,
    /// Values, by index (null until one is set).
    sk: *mut Stack,
}

impl Default for ExData {
    fn default() -> Self {
        Self {
            ctx: core::ptr::null_mut(),
            sk: core::ptr::null_mut(),
        }
    }
}

/// Registry slot.
struct Slot {
    /// Published (fields written).
    ready: AtomicBool,
    /// Freed (`CRYPTO_free_ex_index`): callbacks disabled.
    freed: AtomicBool,
    /// `argl`.
    argl: AtomicI64,
    /// `argp`.
    argp: AtomicPtr<c_void>,
    /// `new_func` (address, 0: none).
    new_func: AtomicUsize,
    /// `free_func` (address, 0: none).
    free_func: AtomicUsize,
}

impl Slot {
    /// Empty slot.
    const fn new() -> Self {
        Self {
            ready: AtomicBool::new(false),
            freed: AtomicBool::new(false),
            argl: AtomicI64::new(0),
            argp: AtomicPtr::new(core::ptr::null_mut()),
            new_func: AtomicUsize::new(0),
            free_func: AtomicUsize::new(0),
        }
    }
}

/// Registry of one class.
struct Class {
    /// Next index (0 reserved).
    next: AtomicUsize,
    /// Emplacements.
    slots: [Slot; MAX_INDEX],
}

impl Class {
    /// Empty class.
    const fn new() -> Self {
        Self {
            next: AtomicUsize::new(1),
            slots: [const { Slot::new() }; MAX_INDEX],
        }
    }
}

/// Registries of all classes.
static REGISTRY: [Class; CLASSES] = [const { Class::new() }; CLASSES];

/// Registry of a valid class.
fn class(c: c_int) -> Option<&'static Class> {
    REGISTRY.get(usize::try_from(c).ok()?)
}

/// `CRYPTO_get_ex_new_index`: new index (-1 on failure).
#[unsafe(no_mangle)]
pub extern "C" fn CRYPTO_get_ex_new_index(
    class_index: c_int,
    argl: c_long,
    argp: *mut c_void,
    new_func: ExNewFree,
    _dup_func: ExDup,
    free_func: ExNewFree,
) -> c_int {
    ffi::guard(-1, || {
        let Some(c) = class(class_index) else {
            return -1;
        };
        let i = c.next.fetch_add(1, Ordering::Relaxed);
        let Some(slot) = c.slots.get(i) else {
            c.next.fetch_sub(1, Ordering::Relaxed);
            return -1;
        };
        // `long` is 64 bits on the targeted platforms (LP64).
        #[allow(clippy::useless_conversion)]
        slot.argl.store(i64::from(argl), Ordering::Relaxed);
        slot.argp.store(argp, Ordering::Relaxed);
        slot.new_func
            .store(new_func.map_or(0, |f| f as usize), Ordering::Relaxed);
        slot.free_func
            .store(free_func.map_or(0, |f| f as usize), Ordering::Relaxed);
        slot.ready.store(true, Ordering::Release);
        c_int::try_from(i).unwrap_or(-1)
    })
}

/// `CRYPTO_free_ex_index`: disables an index's callbacks (it is not
/// reassigned, as in OpenSSL).
#[unsafe(no_mangle)]
pub extern "C" fn CRYPTO_free_ex_index(class_index: c_int, idx: c_int) -> c_int {
    crate::ffi::guard(0, || {
        let slot = class(class_index).and_then(|c| c.slots.get(usize::try_from(idx).ok()?));
        match slot {
            Some(s) if s.ready.load(Ordering::Acquire) => {
                s.freed.store(true, Ordering::Release);
                1
            }
            _ => 0,
        }
    })
}

/// `CRYPTO_set_ex_data`.
///
/// # Safety
///
/// `ad`: null or a valid structure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CRYPTO_set_ex_data(
    ad: *mut ExData,
    idx: c_int,
    val: *mut c_void,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ad`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(ad) = (unsafe { ad.as_mut() }) else {
            return 0;
        };
        if idx < 0 {
            return 0;
        }
        if ad.sk.is_null() {
            ad.sk = crate::stack::new_stack();
        }
        // SAFETY: stack owned by the structure.
        while unsafe { OPENSSL_sk_num(ad.sk) } <= idx {
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `OPENSSL_sk_push`.
            if unsafe { OPENSSL_sk_push(ad.sk, core::ptr::null()) } <= 0 {
                return 0;
            }
        }
        // SAFETY: likewise; index present.
        unsafe { OPENSSL_sk_set(ad.sk, idx, val) };
        1
    })
}

/// `CRYPTO_get_ex_data` (null if no value).
///
/// # Safety
///
/// `ad`: null or a valid structure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CRYPTO_get_ex_data(ad: *const ExData, idx: c_int) -> *mut c_void {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `ad`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(ad) = (unsafe { ad.as_ref() }) else {
            return core::ptr::null_mut();
        };
        if ad.sk.is_null() || idx < 0 {
            return core::ptr::null_mut();
        }
        // SAFETY: stack owned by the structure (index out of bounds: null).
        unsafe { OPENSSL_sk_value(ad.sk, idx) }
    })
}

/// Calls `new_func` of every index of `class_index` for a new object
/// (`CRYPTO_new_ex_data`).
///
/// # Safety
///
/// `parent`: the object; `ad`: its structure, valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CRYPTO_new_ex_data(
    class_index: c_int,
    parent: *mut c_void,
    ad: *mut ExData,
) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `each`.
        unsafe {
            each(
                class_index,
                parent,
                ad,
                |s| s.new_func.load(Ordering::Relaxed),
                false,
            )
        };
        1
    })
}

/// Calls `free_func` of every index then frees the stack
/// (`CRYPTO_free_ex_data`).
///
/// # Safety
///
/// `parent`: the object; `ad`: its structure, valid, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CRYPTO_free_ex_data(
    class_index: c_int,
    parent: *mut c_void,
    ad: *mut ExData,
) {
    crate::ffi::guard((), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `each`.
        unsafe {
            each(
                class_index,
                parent,
                ad,
                |s| s.free_func.load(Ordering::Relaxed),
                true,
            )
        };
        // SAFETY: (a) `ad`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(a) = unsafe { ad.as_mut() } {
            // SAFETY: owned stack (application values, not freed).
            unsafe { OPENSSL_sk_free(a.sk) };
            a.sk = core::ptr::null_mut();
        }
    })
}

/// For each published index of the class, calls the callback chosen by
/// `pick` with the current value (or null).
///
/// # Safety
///
/// See [`CRYPTO_new_ex_data`].
unsafe fn each(
    class_index: c_int,
    parent: *mut c_void,
    ad: *mut ExData,
    pick: impl Fn(&Slot) -> usize,
    with_value: bool,
) {
    let Some(c) = class(class_index) else {
        return;
    };
    let n = c.next.load(Ordering::Relaxed).min(MAX_INDEX);
    for (i, slot) in c.slots.iter().enumerate().take(n).skip(1) {
        if !slot.ready.load(Ordering::Acquire) || slot.freed.load(Ordering::Acquire) {
            continue;
        }
        let f = pick(slot);
        if f == 0 {
            continue;
        }
        let Ok(idx) = c_int::try_from(i) else {
            continue;
        };
        let value = if with_value {
            // SAFETY: valid structure (contract).
            unsafe { CRYPTO_get_ex_data(ad, idx) }
        } else {
            core::ptr::null_mut()
        };
        // SAFETY: address of a `CRYPTO_EX_new` / `CRYPTO_EX_free` function
        // registered by the application (same signature).
        let func: unsafe extern "C" fn(
            *mut c_void,
            *mut c_void,
            *mut ExData,
            c_int,
            c_long,
            *mut c_void,
        ) = unsafe { core::mem::transmute::<usize, _>(f) };
        let argl = c_long::try_from(slot.argl.load(Ordering::Relaxed)).unwrap_or(0);
        // SAFETY: application callback, called as OpenSSL does.
        unsafe {
            func(
                parent,
                value,
                ad,
                idx,
                argl,
                slot.argp.load(Ordering::Relaxed),
            )
        };
    }
}

/// Application data of a `compat-openssl` object: the structure and its class.
pub(crate) struct Attached {
    /// Class (`CRYPTO_EX_INDEX_*`).
    class: c_int,
    /// Public structure (boxed: stable address handed to callbacks).
    pub(crate) data: Box<ExData>,
}

impl Attached {
    /// New data; `new_func` is called for `parent`.
    #[cfg(test)]
    pub(crate) fn new(class: c_int, parent: *mut c_void) -> Self {
        let mut a = Self::empty(class);
        a.created(parent);
        a
    }

    /// Empty data, before the object has its final address.
    pub(crate) fn empty(class: c_int) -> Self {
        Self {
            class,
            data: Box::new(ExData::default()),
        }
    }

    /// Calls the `new_func`s for object `parent`, once placed.
    pub(crate) fn created(&mut self, parent: *mut c_void) {
        // SAFETY: owned structure; object created.
        unsafe { CRYPTO_new_ex_data(self.class, parent, &raw mut *self.data) };
    }

    /// Frees (`free_func` callbacks); call once, with the object.
    pub(crate) fn release(&mut self, parent: *mut c_void) {
        // SAFETY: owned structure, not used afterwards.
        unsafe { CRYPTO_free_ex_data(self.class, parent, &raw mut *self.data) };
    }

    /// `*_set_ex_data`.
    pub(crate) fn set(&mut self, idx: c_int, v: *mut c_void) -> c_int {
        // SAFETY: owned structure.
        unsafe { CRYPTO_set_ex_data(&raw mut *self.data, idx, v) }
    }

    /// `*_get_ex_data`.
    pub(crate) fn get(&self, idx: c_int) -> *mut c_void {
        // SAFETY: owned structure.
        unsafe { CRYPTO_get_ex_data(&raw const *self.data, idx) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indices_and_values() {
        let a = CRYPTO_get_ex_new_index(13, 1, core::ptr::null_mut(), None, None, None);
        let b = CRYPTO_get_ex_new_index(13, 2, core::ptr::null_mut(), None, None, None);
        assert!(a >= 1 && b == a + 1);
        assert_eq!(
            CRYPTO_get_ex_new_index(99, 0, core::ptr::null_mut(), None, None, None),
            -1
        );
        let mut x = Attached::new(13, core::ptr::null_mut());
        assert!(x.get(b).is_null());
        let mut v = 5u8;
        assert_eq!(x.set(b, (&raw mut v).cast()), 1);
        assert_eq!(x.get(b), (&raw mut v).cast());
        assert!(x.get(a).is_null());
        assert_eq!(x.set(0, (&raw mut v).cast()), 1);
        x.release(core::ptr::null_mut());
    }
}
