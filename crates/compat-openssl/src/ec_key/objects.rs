//! `EC_GROUP`, `EC_POINT` and `EC_KEY` accessors used by OpenSSH:
//! `EC_GROUP_cmp`, `EC_GROUP_get_order`, `EC_GROUP_get_cofactor`,
//! `EC_GROUP_set_asn1_flag`, `EC_POINT_is_at_infinity`,
//! `EC_KEY_new`, `EC_KEY_dup`, `EC_KEY_set_group`, `o2i_ECPublicKey`.
//!
//! A group is always a named curve of the base (P-256, P-384):
//! `EC_GROUP_set_asn1_flag(…, 0)` (explicit parameters) is refused with an
//! error, the group staying a named curve (CLAUDE.md §0.2).
//!
//! An `EC_KEY` from `EC_KEY_new` has no group: setting a scalar or a point
//! fails until `EC_KEY_set_group`. A key whose group was replaced by another
//! curve after its point was set never becomes an `EVP_PKEY`.

use core::ffi::{CStr, c_int, c_long, c_uchar, c_void};
use core::sync::atomic::AtomicU32;

use crypto_core::ec::EcPoint;

use super::{
    EC_R_BUFFER_TOO_SMALL, EC_R_INVALID_ENCODING, EC_R_POINT_IS_NOT_ON_CURVE, ERR_R_EC_LIB,
    EcGroup, EcKey, EcPointObj, eckey, group, point_in,
};
use crate::bn::{Bignum, OwnedBn};
use crate::err::{lib, raise, reason};
use crate::ffi;

/// `EC_GROUP_cmp`: 0 same curve, 1 different, -1 on error.
///
/// # Safety
///
/// `a`, `b`: null or valid groups.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EC_GROUP_cmp(
    a: *const EcGroup,
    b: *const EcGroup,
    _ctx: *mut c_void,
) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: contract forwarded.
        match (unsafe { group(a) }, unsafe { group(b) }) {
            (Some(x), Some(y)) => c_int::from(x.curve != y.curve),
            _ => {
                raise!(lib::EC, reason::PASSED_NULL_PARAMETER, c"EC_GROUP_cmp");
                -1
            }
        }
    })
}

/// Stores a public constant of a group into a `BIGNUM`.
///
/// # Safety
///
/// `g`: null or a valid group; `out`: null or a valid, exclusive `BIGNUM`.
unsafe fn constant(
    g: *const EcGroup,
    out: *mut Bignum,
    value: impl FnOnce(&EcGroup) -> Vec<u8>,
) -> c_int {
    // SAFETY: contract forwarded.
    let Some(v) = (unsafe { group(g) }).map(value) else {
        return 0;
    };
    // SAFETY: contract forwarded.
    c_int::from(unsafe { crate::bn::set_be(out, &v) })
}

/// `EC_GROUP_get_order`.
///
/// # Safety
///
/// `g`: valid group; `order`: valid `BIGNUM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EC_GROUP_get_order(
    g: *const EcGroup,
    order: *mut Bignum,
    _ctx: *mut c_void,
) -> c_int {
    // SAFETY: contract forwarded.
    ffi::guard(0, || unsafe {
        constant(g, order, |g| crypto_core::ec::order(g.curve))
    })
}

/// `EC_GROUP_get_cofactor`: 1 for the curves of the base.
///
/// # Safety
///
/// `g`: valid group; `cofactor`: valid `BIGNUM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EC_GROUP_get_cofactor(
    g: *const EcGroup,
    cofactor: *mut Bignum,
    _ctx: *mut c_void,
) -> c_int {
    // SAFETY: contract forwarded.
    ffi::guard(0, || unsafe { constant(g, cofactor, |_| vec![1]) })
}

/// `EC_GROUP_set_asn1_flag`: `OPENSSL_EC_NAMED_CURVE` (1) is the only form;
/// explicit parameters (0) are refused, the group is unchanged.
#[unsafe(no_mangle)]
pub extern "C" fn EC_GROUP_set_asn1_flag(_g: *mut EcGroup, flag: c_int) {
    ffi::guard((), || {
        if flag & 1 == 0 {
            let e = crypto_core::Error::Prohibited {
                algorithm: "explicit EC parameters",
                reason: "explicit curve parameters are refused (CLAUDE.md §0.2); \
                         the group stays a named curve",
            };
            crate::err::prohibited(c"EC_GROUP_set_asn1_flag", "explicit EC parameters", &e);
        }
    });
}

/// `EC_POINT_is_at_infinity`: 1 for infinity; 0 otherwise or on error.
///
/// # Safety
///
/// `g`: valid group; `p`: valid point.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EC_POINT_is_at_infinity(g: *const EcGroup, p: *const EcPointObj) -> c_int {
    ffi::guard(0, || {
        // SAFETY: contract forwarded.
        unsafe { point_in(g, p, c"EC_POINT_is_at_infinity") }
            .map_or(0, |p| c_int::from(p.is_infinity()))
    })
}

/// `EC_KEY_new`: key without group, scalar or point.
#[unsafe(no_mangle)]
pub extern "C" fn EC_KEY_new() -> *mut EcKey {
    ffi::guard(core::ptr::null_mut(), || {
        ffi::into_raw(EcKey {
            refs: AtomicU32::new(1),
            group: None,
            d: None,
            q: None,
        })
    })
}

/// `EC_KEY_dup`: independent copy (one reference); the scalar copy is wiped
/// on free, like the original.
///
/// # Safety
///
/// `src`: null or a valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EC_KEY_dup(src: *const EcKey) -> *mut EcKey {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: contract forwarded.
        let Some(k) = (unsafe { eckey(src) }) else {
            raise!(lib::EC, reason::PASSED_NULL_PARAMETER, c"EC_KEY_dup");
            return core::ptr::null_mut();
        };
        let d = k.d.as_ref().map(|b| {
            let (mut v, neg) = b.value();
            let copy = OwnedBn::from_signed_be(&v, neg);
            crate::bn::wipe_vec(&mut v);
            copy
        });
        ffi::into_raw(EcKey {
            refs: AtomicU32::new(1),
            group: k.curve().map(|curve| Box::new(EcGroup { curve })),
            d,
            q: k.q
                .as_ref()
                .map(|q| Box::new(EcPointObj { p: q.p.clone() })),
        })
    })
}

/// `EC_KEY_set_group`: copy of `g`; the scalar and the point are kept, as
/// OpenSSL (see the module documentation).
///
/// # Safety
///
/// `k`: valid key; `g`: null or a valid group (possibly the key's own).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EC_KEY_set_group(k: *mut EcKey, g: *const EcGroup) -> c_int {
    ffi::guard(0, || {
        // SAFETY: contract forwarded; copied before `k` is written (`g` may
        // belong to `k`).
        let curve = unsafe { group(g) }.map(|g| g.curve);
        // SAFETY: (a) null (gives `None`) or a live key (C contract); (b)
        // valid; (c) exclusive for the call.
        let Some(key) = (unsafe { ffi::handle_mut(k) }) else {
            return 0;
        };
        match (&key.group, curve) {
            // Same curve: the group already handed out stays valid.
            (Some(own), Some(c)) if own.curve == c => 1,
            _ => {
                key.group = curve.map(|curve| Box::new(EcGroup { curve }));
                c_int::from(curve.is_some())
            }
        }
    })
}

/// `o2i_ECPublicKey`: SEC 1 point (**validated**) into the existing key
/// `*a`, whose group must be set; `*inp` advanced. `NULL` on error, the key
/// being unchanged (OpenSSL leaves the invalid point in it).
///
/// # Safety
///
/// `a`: null or pointer to a valid key; `inp`: null or pointer to `len`
/// readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn o2i_ECPublicKey(
    a: *mut *mut EcKey,
    inp: *mut *const c_uchar,
    len: c_long,
) -> *mut EcKey {
    const FUNC: &CStr = c"o2i_ECPublicKey";
    ffi::guard(core::ptr::null_mut(), || {
        let null = || {
            raise!(lib::EC, reason::PASSED_NULL_PARAMETER, FUNC);
            core::ptr::null_mut()
        };
        if a.is_null() {
            return null();
        }
        // SAFETY: `a` non-null, readable (contract).
        let k = unsafe { a.read_unaligned() };
        // SAFETY: (a) null (gives `None`) or a live key (C contract); (b)
        // valid; (c) exclusive for the call.
        let Some(key) = (unsafe { ffi::handle_mut(k) }) else {
            return null();
        };
        let Some(curve) = key.curve() else {
            return null();
        };
        // SAFETY: `inp` null or readable over `len` bytes (contract).
        let Some(data) = (unsafe { crate::x509::d2i_input(inp, len) }) else {
            return null();
        };
        if data.is_empty() {
            raise!(lib::EC, EC_R_BUFFER_TOO_SMALL, FUNC);
            raise!(lib::EC, ERR_R_EC_LIB, FUNC);
            return core::ptr::null_mut();
        }
        let Ok(p) = EcPoint::from_sec1(curve, data) else {
            let r = match data.first() {
                Some(4) if data.len() == 1 + 2 * curve.field_len() => EC_R_POINT_IS_NOT_ON_CURVE,
                _ => EC_R_INVALID_ENCODING,
            };
            raise!(lib::EC, r, c"EC_POINT_oct2point");
            raise!(lib::EC, ERR_R_EC_LIB, FUNC);
            return core::ptr::null_mut();
        };
        key.q = Some(Box::new(EcPointObj { p }));
        // SAFETY: `inp` non-null, `*inp` readable over `len` bytes (read
        // above): the new position is at most one past the end.
        unsafe {
            ffi::set(inp, data.as_ptr().wrapping_add(data.len()));
        }
        k
    })
}
