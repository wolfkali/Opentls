//! `RSA` accessors used by OpenSSH: prime factors and CRT parameters
//! (`RSA_set0_factors`, `RSA_get0_factors`, `RSA_set0_crt_params`,
//! `RSA_get0_crt_params`), `RSA_blinding_on`, `RSAPublicKey_dup`.
//!
//! Containers only: the consistency of the components is checked by
//! `crypto-core` when the object enters an `EVP_PKEY`.

use core::ffi::{CStr, c_int, c_void};

use super::{Rsa, rsa};
use crate::bn::{Bignum, OwnedBn};
use crate::err::{lib, raise, reason};
use crate::ffi;

/// Takes ownership of the non-null `new` values into the CRT slots starting
/// at `first`; every slot must end up set (otherwise 0, nothing taken).
///
/// # Safety
///
/// `r`: null or a valid, exclusive `RSA`; `new`: null or `BIGNUM`s handed
/// over on success.
unsafe fn set0<const N: usize>(r: *mut Rsa, first: usize, new: [*mut Bignum; N]) -> c_int {
    // SAFETY: (a) null (gives `None`) or a live object (C contract); (b)
    // valid; (c) exclusive for the call.
    let Some(slots) =
        (unsafe { ffi::handle_mut(r) }).and_then(|x| x.crt.get_mut(first..first.checked_add(N)?))
    else {
        return 0;
    };
    if slots
        .iter()
        .zip(&new)
        .any(|(s, n)| s.is_none() && n.is_null())
    {
        return 0;
    }
    for (slot, n) in slots.iter_mut().zip(new) {
        if let Some(b) = OwnedBn::adopt(n) {
            *slot = Some(b);
        }
    }
    1
}

/// Component `i` of the CRT slots (owned by the object; null if absent).
fn get0(x: &Rsa, i: usize) -> *const Bignum {
    x.crt
        .get(i)
        .and_then(Option::as_ref)
        .map_or(core::ptr::null(), |b| b.as_ptr().cast_const())
}

/// `RSA_set0_factors`: takes ownership of `p` and `q` (each may be null
/// only if already set).
///
/// # Safety
///
/// `r`: valid `RSA`; `p`, `q`: null or `BIGNUM`s handed over.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn RSA_set0_factors(r: *mut Rsa, p: *mut Bignum, q: *mut Bignum) -> c_int {
    // SAFETY: contract forwarded.
    ffi::guard(0, || unsafe { set0(r, 0, [p, q]) })
}

/// `RSA_set0_crt_params`: takes ownership of `dP`, `dQ`, `qInv` (each may
/// be null only if already set).
///
/// # Safety
///
/// `r`: valid `RSA`; other arguments: null or `BIGNUM`s handed over.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn RSA_set0_crt_params(
    r: *mut Rsa,
    dmp1: *mut Bignum,
    dmq1: *mut Bignum,
    iqmp: *mut Bignum,
) -> c_int {
    // SAFETY: contract forwarded.
    ffi::guard(0, || unsafe { set0(r, 2, [dmp1, dmq1, iqmp]) })
}

/// `RSA_get0_factors`: `p`, `q` (owned by the object; outputs optional).
///
/// # Safety
///
/// `r`: valid `RSA`; `p`, `q`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn RSA_get0_factors(
    r: *const Rsa,
    p: *mut *const Bignum,
    q: *mut *const Bignum,
) {
    ffi::guard((), || {
        // SAFETY: contract forwarded.
        let Some(x) = (unsafe { rsa(r) }) else {
            return;
        };
        for (i, out) in [p, q].into_iter().enumerate() {
            // SAFETY: outputs null or writable (contract).
            unsafe { ffi::set(out, get0(x, i)) };
        }
    });
}

/// `RSA_get0_crt_params`: `dP`, `dQ`, `qInv` (owned by the object; outputs
/// optional).
///
/// # Safety
///
/// `r`: valid `RSA`; other arguments: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn RSA_get0_crt_params(
    r: *const Rsa,
    dmp1: *mut *const Bignum,
    dmq1: *mut *const Bignum,
    iqmp: *mut *const Bignum,
) {
    ffi::guard((), || {
        // SAFETY: contract forwarded.
        let Some(x) = (unsafe { rsa(r) }) else {
            return;
        };
        for (i, out) in [dmp1, dmq1, iqmp].into_iter().enumerate() {
            // SAFETY: outputs null or writable (contract).
            unsafe { ffi::set(out, get0(x, 2 + i)) };
        }
    });
}

/// `RSA_blinding_on`: 1 for any `RSA`. Nothing to switch: every private
/// operation of `crypto-core` is blinded, and there is no
/// `RSA_blinding_off`.
///
/// # Safety
///
/// `r`: null (0) or a valid `RSA`; `ctx`: ignored.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn RSA_blinding_on(r: *mut Rsa, _ctx: *mut c_void) -> c_int {
    // SAFETY: contract forwarded.
    ffi::guard(0, || c_int::from(unsafe { rsa(r) }.is_some()))
}

/// `RSAPublicKey_dup`: new object with copies of `n` and `e` only.
///
/// # Safety
///
/// `r`: null or a valid `RSA`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn RSAPublicKey_dup(r: *const Rsa) -> *mut Rsa {
    const FUNC: &CStr = c"RSAPublicKey_dup";
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: contract forwarded.
        let Some(x) = (unsafe { rsa(r) }) else {
            return core::ptr::null_mut();
        };
        let (Some(n), Some(e)) = (&x.n, &x.e) else {
            raise!(lib::ASN1, reason::PASSED_NULL_PARAMETER, FUNC);
            return core::ptr::null_mut();
        };
        ffi::into_raw(Rsa::from_parts(&n.value().0, &e.value().0, None, None))
    })
}
