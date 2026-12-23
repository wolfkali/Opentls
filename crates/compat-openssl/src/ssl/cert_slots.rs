//! Certificate / private key setters with OpenSSL 4.0's per-key-type slots
//! (`CERT_PKEY` array of `ssl_set_cert` / `ssl_set_pkey` /
//! `ssl_set_cert_and_key`).
//!
//! OpenSSL keeps one certificate / key pair per key type (RSA, RSA-PSS, EC
//! of any curve, Ed25519, Ed448, each ML-DSA parameter set…) and a
//! *current* slot, the last one set. `Settings::cert` / `Settings::key`
//! hold the current slot; the other slots are parked in `Parked` and come
//! back when a certificate or key of their type is set again. Behaviour
//! reproduced (checked by `tests/diff/libssl_key_mismatch.c`):
//!
//! - a key whose certificate is already in its slot must match it
//!   (`X509_check_private_key`: `X509_R_KEY_VALUES_MISMATCH`), otherwise it
//!   is refused and nothing changes;
//! - a certificate whose slot holds a non-matching key drops that key
//!   (silently, the error queue is cleared as OpenSSL does);
//! - `use_cert_and_key` refuses a non-matching pair
//!   (`SSL_R_PRIVATE_KEY_MISMATCH`) and, without `override`, an occupied slot
//!   (`SSL_R_NOT_REPLACING_CERTIFICATE`).
//!
//! The comparisons are those of the core (`EVP_PKEY_eq` through
//! `X509_check_private_key`); the chain stays shared by all the slots (the
//! handshake serves the current slot only).

use super::ctx::Settings;
use super::{raise_ssl, reason};
use crate::pkey::{EVP_PKEY_free, EVP_PKEY_get_id, EVP_PKEY_up_ref, EvpPkey};
use crate::x509::{X509, X509_free, X509_get0_pubkey, X509_up_ref};
use core::ffi::{CStr, c_int};

/// `SSL_R_X509_LIB`.
const X509_LIB: c_int = 268;

/// One parked slot (one reference on each non-null object).
#[derive(Clone, Copy)]
struct Slot {
    /// Key type (`EVP_PKEY_get_id`).
    id: c_int,
    /// Certificate (null: none).
    cert: *mut X509,
    /// Private key (null: none).
    key: *mut EvpPkey,
}

/// Slots other than the current one.
#[derive(Default)]
pub(crate) struct Parked(Vec<Slot>);

impl Clone for Parked {
    fn clone(&self) -> Self {
        for s in &self.0 {
            // SAFETY: (a)–(c) references held by `self` (null accepted).
            unsafe { X509_up_ref(s.cert) };
            // SAFETY: (a)–(c) as above.
            unsafe { EVP_PKEY_up_ref(s.key) };
        }
        Self(self.0.clone())
    }
}

impl Drop for Parked {
    fn drop(&mut self) {
        for s in self.0.drain(..) {
            // SAFETY: (a)–(c) reference held by the slot (null accepted),
            // not used afterwards.
            unsafe { X509_free(s.cert) };
            // SAFETY: (a)–(c) as above.
            unsafe { EVP_PKEY_free(s.key) };
        }
    }
}

/// Key type of a key.
fn key_id(k: *const EvpPkey) -> c_int {
    // SAFETY: (a)–(c) valid key of the caller, read only.
    unsafe { EVP_PKEY_get_id(k) }
}

/// Key type of a certificate's public key (`None`: no usable key).
fn cert_id(x: *const X509) -> Option<c_int> {
    // SAFETY: (a)–(c) valid certificate of the caller; borrowed key.
    let k = unsafe { X509_get0_pubkey(x) };
    (!k.is_null()).then(|| key_id(k))
}

/// Type of the current slot (`None`: empty).
fn current_id(s: &Settings) -> Option<c_int> {
    if s.cert.is_null() {
        (!s.key.is_null()).then(|| key_id(s.key))
    } else {
        cert_id(s.cert)
    }
}

/// Parked slot of type `id`.
fn parked(s: &Settings, id: c_int) -> Option<Slot> {
    s.slots.0.iter().copied().find(|p| p.id == id)
}

/// Certificate and key of the slot of type `id` (borrowed).
fn slot_of(s: &Settings, id: c_int) -> (*mut X509, *mut EvpPkey) {
    if current_id(s) == Some(id) {
        (s.cert, s.key)
    } else {
        parked(s, id).map_or((core::ptr::null_mut(), core::ptr::null_mut()), |p| {
            (p.cert, p.key)
        })
    }
}

/// Makes the slot of type `id` current (references move, none taken).
fn switch_to(s: &mut Settings, id: c_int) {
    let cur = current_id(s);
    if cur == Some(id) {
        return;
    }
    let old = Slot {
        id: cur.unwrap_or(0),
        cert: core::mem::replace(&mut s.cert, core::ptr::null_mut()),
        key: core::mem::replace(&mut s.key, core::ptr::null_mut()),
    };
    if let Some(i) = s.slots.0.iter().position(|p| p.id == id) {
        let t = s.slots.0.swap_remove(i);
        s.cert = t.cert;
        s.key = t.key;
    }
    // A slot without a known type (certificate without a usable key) is
    // kept so that its references are released with the settings.
    if !old.cert.is_null() || !old.key.is_null() {
        s.slots.0.push(Slot {
            id: cur.unwrap_or(c_int::MIN),
            ..old
        });
    }
}

/// `SSL_CTX_use_certificate` / `SSL_use_certificate` (`ssl_set_cert`).
///
/// # Safety
///
/// `x`: valid certificate.
pub(crate) unsafe fn use_certificate(s: &mut Settings, x: *mut X509, func: &CStr) -> c_int {
    let Some(id) = cert_id(x) else {
        raise_ssl(X509_LIB, func, None);
        return 0;
    };
    switch_to(s, id);
    if !s.key.is_null() {
        crate::err::ERR_clear_error();
        // SAFETY: (a)–(c) valid certificate (contract) and key held by the
        // settings, read only.
        if unsafe { crate::x509::X509_check_private_key(x, s.key) } != 1 {
            // SAFETY: (a)–(c) reference held by the settings, dropped.
            unsafe { EVP_PKEY_free(s.key) };
            s.key = core::ptr::null_mut();
        }
        crate::err::ERR_clear_error();
    }
    // SAFETY: valid certificate (contract).
    unsafe { s.set_cert(x) };
    1
}

/// `SSL_CTX_use_PrivateKey` / `SSL_use_PrivateKey` (`ssl_set_pkey`).
///
/// # Safety
///
/// `k`: valid key.
pub(crate) unsafe fn use_private_key(s: &mut Settings, k: *mut EvpPkey) -> c_int {
    let id = key_id(k);
    let (cert, _) = slot_of(s, id);
    // SAFETY: (a)–(c) certificate held by the settings and valid key
    // (contract), read only; the mismatch error stays queued, as OpenSSL.
    if !cert.is_null() && unsafe { crate::x509::X509_check_private_key(cert, k) } != 1 {
        return 0;
    }
    switch_to(s, id);
    // SAFETY: valid key (contract).
    unsafe { s.set_key(k) };
    1
}

/// `SSL_CTX_use_cert_and_key` / `SSL_use_cert_and_key`
/// (`ssl_set_cert_and_key`): `chain` replaces the chain (`None`: emptied).
///
/// # Safety
///
/// `x`, `k`: valid objects; `chain`: valid certificates.
pub(crate) unsafe fn use_cert_and_key(
    s: &mut Settings,
    x: *mut X509,
    k: *mut EvpPkey,
    chain: Option<&[*mut X509]>,
    override_: bool,
) -> c_int {
    let func = c"ssl_set_cert_and_key";
    // SAFETY: (a)–(c) valid objects (contract), read only.
    if let Err(r) = unsafe { check_pair(x, k) } {
        raise_ssl(r, func, None);
        return 0;
    }
    let Some(id) = cert_id(x) else {
        raise_ssl(X509_LIB, func, None);
        return 0;
    };
    let (cert, key) = slot_of(s, id);
    let chain_set = current_id(s) == Some(id) && !s.chain.is_empty();
    if !override_ && (!cert.is_null() || !key.is_null() || chain_set) {
        raise_ssl(reason::NOT_REPLACING_CERTIFICATE, func, None);
        return 0;
    }
    switch_to(s, id);
    // SAFETY: (a)–(c) valid objects (contract).
    unsafe { s.set_cert(x) };
    // SAFETY: (a)–(c) valid key (contract).
    unsafe { s.set_key(k) };
    let list = chain.map(<[*mut X509]>::to_vec).unwrap_or_default();
    for &c in &list {
        // SAFETY: (a)–(c) valid certificates (contract).
        unsafe { X509_up_ref(c) };
    }
    for old in core::mem::replace(&mut s.chain, list) {
        // SAFETY: (a)–(c) reference held by the settings.
        unsafe { X509_free(old) };
    }
    1
}

/// `x` and `k` form a pair (`EVP_PKEY_eq` of the certificate key, as
/// OpenSSL: keys of different types also queue `EVP_R_DIFFERENT_KEY_TYPES`).
///
/// # Safety
///
/// `x`, `k`: valid objects.
pub(crate) unsafe fn check_pair(x: *mut X509, k: *mut EvpPkey) -> Result<(), c_int> {
    // SAFETY: (a)–(c) valid certificate (contract); borrowed key.
    let public = unsafe { X509_get0_pubkey(x) };
    // SAFETY: (a)–(c) null or valid keys, read only.
    let matching = unsafe { crate::pkey::EVP_PKEY_eq(public, k) } == 1;
    if matching {
        Ok(())
    } else {
        Err(reason::PRIVATE_KEY_MISMATCH)
    }
}

/// `SSL_CTX_use_cert_and_key`: certificate, key and (if `chain` is not
/// null) chain of the context; with `override_` = 0, refused if the slot of
/// the key type is already occupied.
///
/// # Safety
///
/// `c`: null or a valid context; `x`, `k`: null or valid objects;
/// `chain`: null or a `STACK_OF(X509)`.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_use_cert_and_key")]
pub unsafe extern "C" fn SSL_CTX_use_cert_and_key(
    c: *mut super::ctx::SslCtx,
    x: *mut X509,
    k: *mut EvpPkey,
    chain: *mut crate::stack::Stack,
    override_: c_int,
) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(s) = (unsafe { super::ctx::ctx_settings(c) }) else {
            return 0;
        };
        if x.is_null() || k.is_null() {
            raise_ssl(
                crate::err::reason::PASSED_NULL_PARAMETER,
                c"ssl_set_cert_and_key",
                None,
            );
            return 0;
        }
        // SAFETY: (a)–(c) null or a valid stack (contract), read only.
        let list: Option<Vec<*mut X509>> = unsafe { crate::stack::stack(chain) }
            .map(|st| st.items().iter().map(|p| p.cast::<X509>()).collect());
        // SAFETY: (a)–(c) valid objects (checked above and contract).
        unsafe { use_cert_and_key(s, x, k, list.as_deref(), override_ != 0) }
    })
}

/// `SSL_CTX_get0_privatekey`: key of the current slot (borrowed).
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_get0_privatekey")]
pub unsafe extern "C" fn SSL_CTX_get0_privatekey(c: *const super::ctx::SslCtx) -> *mut EvpPkey {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { super::ctx::ctx_ref(c) }.map_or(core::ptr::null_mut(), |c| c.s.key)
    })
}
