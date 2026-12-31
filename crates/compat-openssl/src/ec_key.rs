//! Low-level elliptic-curve objects: `EC_GROUP`, `EC_POINT`, `EC_KEY`,
//! `ECDSA_SIG` (libssh, libfido2, mod_ssl; decisions.md §1.28), and the
//! accessors used by OpenSSH ([`objects`]).
//!
//! Curves of the base only (P-256, P-384): any other curve gives `NULL`
//! (removed curves with the policy text). Every point is validated on
//! entry (`EC_POINT_oct2point`, `EC_POINT_set_affine_coordinates_GFp`):
//! an `EC_POINT` is always on its curve or the point at infinity.
//! `EC_POINT_mul` is `crypto_core::ec::mul_add`: constant-time scalar
//! multiplications whatever the scalar. Explicit curve parameters
//! (`d2i_ECPKParameters` of a `specifiedCurve`) are refused (CLAUDE.md
//! §0.2). DER of `ECDSA_SIG` and `ECPKParameters`: `formats-store`.
//!
//! `EC_KEY_set_private_key` stores any value, as OpenSSL (decisions.md
//! §1.29); the scalar is checked (`1 ≤ d < n`, constant time) when the key
//! is used: an `EC_KEY` whose scalar is out of range gives an `EVP_PKEY`
//! without a usable private key, so signing, ECDH and the private-key
//! checks fail (OpenSSL signs with such a scalar).
//!
//! Deviation from OpenSSL: `EC_POINT_set_affine_coordinates_GFp` refuses
//! coordinates `≥ p` (OpenSSL reduces them first).

use core::ffi::{CStr, c_char, c_int, c_long, c_uchar, c_void};
use core::sync::atomic::{AtomicU32, Ordering};

use crypto_core::ec::{EcCurve, EcPoint, PointForm, Scalar};

use crate::bn::{Bignum, OwnedBn};
use crate::err::{lib, raise, reason};
use crate::ffi;

pub mod objects;

/// `NID_X9_62_prime256v1`.
pub(crate) const NID_P256: c_int = 415;
/// `NID_secp384r1`.
pub(crate) const NID_P384: c_int = 715;

/// `EC_R_BUFFER_TOO_SMALL`.
const EC_R_BUFFER_TOO_SMALL: c_int = 100;
/// `EC_R_INCOMPATIBLE_OBJECTS`.
const EC_R_INCOMPATIBLE_OBJECTS: c_int = 101;
/// `EC_R_INVALID_ENCODING`.
const EC_R_INVALID_ENCODING: c_int = 102;
/// `EC_R_INVALID_FORM`.
const EC_R_INVALID_FORM: c_int = 104;
/// `EC_R_POINT_AT_INFINITY`.
const EC_R_POINT_AT_INFINITY: c_int = 106;
/// `EC_R_POINT_IS_NOT_ON_CURVE`.
const EC_R_POINT_IS_NOT_ON_CURVE: c_int = 107;
/// `EC_R_UNKNOWN_GROUP`.
const EC_R_UNKNOWN_GROUP: c_int = 129;
/// `ERR_R_EC_LIB`.
const ERR_R_EC_LIB: c_int = 16 | (2 << 18);

/// Curve of a NID; `None` with the OpenSSL or policy error.
pub(crate) fn curve_of_nid(nid: c_int, func: &CStr) -> Option<EcCurve> {
    let removed = match nid {
        NID_P256 => return Some(EcCurve::P256),
        NID_P384 => return Some(EcCurve::P384),
        713 => "P-224",
        714 => "secp256k1",
        716 => "P-521",
        1172 => "SM2",
        n if (921..=934).contains(&n) => "brainpool",
        _ => "",
    };
    match crypto_core::policy::check_name(removed) {
        Err(e) if !removed.is_empty() => crate::err::prohibited(func, removed, &e),
        _ => {
            crate::err::ERR_set_mark();
            let sn = crate::obj::OBJ_nid2sn(nid);
            crate::err::ERR_pop_to_mark();
            // SAFETY: null or a static C string of the object table.
            let name = unsafe { ffi::cstr_utf8(sn) }.unwrap_or("(null)");
            raise!(lib::EC, EC_R_UNKNOWN_GROUP, func, &format!("name={name}"));
        }
    }
    None
}

/// NID of a curve.
pub(crate) const fn nid_of(c: EcCurve) -> c_int {
    match c {
        EcCurve::P256 => NID_P256,
        EcCurve::P384 => NID_P384,
    }
}

// ---------------------------------------------------------------------------
// EC_GROUP
// ---------------------------------------------------------------------------

/// `EC_GROUP`: a named curve of the base.
pub struct EcGroup {
    /// Curve.
    curve: EcCurve,
}

/// Group from a C pointer.
///
/// # Safety
///
/// `p`: null or a valid `EC_GROUP`.
unsafe fn group<'a>(p: *const EcGroup) -> Option<&'a EcGroup> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { ffi::handle(p) }
}

/// `EC_GROUP_new_by_curve_name`.
#[unsafe(no_mangle)]
pub extern "C" fn EC_GROUP_new_by_curve_name(nid: c_int) -> *mut EcGroup {
    ffi::guard(core::ptr::null_mut(), || {
        curve_of_nid(nid, c"EC_GROUP_new_by_curve_name_ex").map_or(core::ptr::null_mut(), |curve| {
            ffi::into_raw(EcGroup { curve })
        })
    })
}

/// `EC_GROUP_new_by_curve_name_ex` (library context and properties
/// ignored).
#[unsafe(no_mangle)]
pub extern "C" fn EC_GROUP_new_by_curve_name_ex(
    _libctx: *mut c_void,
    _propq: *const c_char,
    nid: c_int,
) -> *mut EcGroup {
    ffi::guard(core::ptr::null_mut(), || EC_GROUP_new_by_curve_name(nid))
}

/// `EC_GROUP_free`.
///
/// # Safety
///
/// `g`: null or a group from `EC_GROUP_new_by_curve_name*`, not owned by an
/// `EC_KEY`, not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EC_GROUP_free(g: *mut EcGroup) {
    // SAFETY: (a)–(b) `g`: null or allocated by the matching constructor and
    // not yet freed (C contract); (c) ownership handed over.
    ffi::guard((), || unsafe { ffi::free(g) });
}

/// `EC_GROUP_get_curve_name`: NID of the curve (0 for null).
///
/// # Safety
///
/// `g`: null or a valid group.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EC_GROUP_get_curve_name(g: *const EcGroup) -> c_int {
    // SAFETY: contract forwarded.
    ffi::guard(0, || unsafe { group(g) }.map_or(0, |g| nid_of(g.curve)))
}

/// `OSSL_EC_curve_nid2name`: name of a curve of the base (`prime256v1`,
/// `secp384r1`); `NULL` otherwise (curves outside the base are not
/// provided).
#[unsafe(no_mangle)]
pub extern "C" fn OSSL_EC_curve_nid2name(nid: c_int) -> *const c_char {
    ffi::guard(core::ptr::null(), || match nid {
        NID_P256 => c"prime256v1".as_ptr(),
        NID_P384 => c"secp384r1".as_ptr(),
        _ => core::ptr::null(),
    })
}

/// `d2i_ECPKParameters`: named curve of the base only (explicit and
/// implicit parameters refused); `*inp` advanced on success.
///
/// # Safety
///
/// `a`: null or writable (`*a` null or a group handed over); `inp`: null or
/// pointer to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn d2i_ECPKParameters(
    a: *mut *mut EcGroup,
    inp: *mut *const c_uchar,
    len: c_long,
) -> *mut EcGroup {
    const FUNC: &CStr = c"d2i_ECPKParameters";
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: `inp` null or readable over `len` bytes (contract).
        let Some(der) = (unsafe { crate::x509::d2i_input(inp, len) }) else {
            return core::ptr::null_mut();
        };
        use formats_store::params::DomainParams;
        let (curve, used) = match DomainParams::ec_from_der_prefix(der) {
            Ok((DomainParams::Ec(c), n)) => (c, n),
            Ok(_) => {
                raise!(lib::EC, reason::EC_INVALID_CURVE, FUNC);
                return core::ptr::null_mut();
            }
            Err(formats_store::Error::Crypto(e @ crypto_core::Error::Prohibited { .. })) => {
                crate::err::prohibited(FUNC, "curve outside the base", &e);
                return core::ptr::null_mut();
            }
            Err(formats_store::Error::UnsupportedParameters) => {
                let e = crypto_core::Error::Prohibited {
                    algorithm: "explicit EC parameters",
                    reason: "explicit or implicit curve parameters are refused \
                             (CLAUDE.md §0.2); use a named curve (P-256, P-384)",
                };
                crate::err::prohibited(FUNC, "explicit EC parameters", &e);
                return core::ptr::null_mut();
            }
            Err(_) => {
                raise!(lib::EC, ERR_R_EC_LIB, FUNC);
                return core::ptr::null_mut();
            }
        };
        let g = ffi::into_raw(EcGroup { curve });
        // SAFETY: `a` null or writable, `inp` non-null (read above).
        unsafe { crate::x509::d2i_output(a, inp, g, used, free_group) };
        g
    })
}

/// Frees a group (`d2i_output` callback).
///
/// # Safety
///
/// `g`: null or owned group.
unsafe fn free_group(g: *mut EcGroup) {
    // SAFETY: (a)–(c) owned group handed over.
    unsafe { ffi::free(g) };
}

// ---------------------------------------------------------------------------
// EC_POINT
// ---------------------------------------------------------------------------

/// `EC_POINT`: a validated point (or infinity) of a curve of the base.
pub struct EcPointObj {
    /// Point.
    p: EcPoint,
}

/// Point and group of a call, with the curve check.
///
/// # Safety
///
/// `g`: null or a valid group; `p`: null or a valid point.
unsafe fn point_in<'a>(
    g: *const EcGroup,
    p: *const EcPointObj,
    func: &CStr,
) -> Option<&'a EcPoint> {
    // SAFETY: (a) null (gives `None`) or live objects handed out by this
    // library (C contract); (b) valid; (c) shared borrows during the call.
    let (Some(g), Some(p)) = (unsafe { group(g) }, unsafe { ffi::handle(p) }) else {
        raise!(lib::EC, reason::PASSED_NULL_PARAMETER, func);
        return None;
    };
    if p.p.curve() != g.curve {
        raise!(lib::EC, EC_R_INCOMPATIBLE_OBJECTS, func);
        return None;
    }
    Some(&p.p)
}

/// Writes `v` into the point `p` after the curve check.
///
/// # Safety
///
/// `g`: null or a valid group; `p`: null or a valid, exclusive point.
unsafe fn point_set(g: *const EcGroup, p: *mut EcPointObj, v: EcPoint, func: &CStr) -> c_int {
    // SAFETY: (a) null (gives `None`) or live objects handed out by this
    // library (C contract); (b) valid; (c) `p` exclusive for the call.
    let (Some(g), Some(p)) = (unsafe { group(g) }, unsafe { ffi::handle_mut(p) }) else {
        raise!(lib::EC, reason::PASSED_NULL_PARAMETER, func);
        return 0;
    };
    if p.p.curve() != g.curve || v.curve() != g.curve {
        raise!(lib::EC, EC_R_INCOMPATIBLE_OBJECTS, func);
        return 0;
    }
    p.p = v;
    1
}

/// `EC_POINT_new`: point at infinity of the group.
///
/// # Safety
///
/// `g`: null or a valid group.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EC_POINT_new(g: *const EcGroup) -> *mut EcPointObj {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: contract forwarded.
        match unsafe { group(g) } {
            Some(g) => ffi::into_raw(EcPointObj {
                p: EcPoint::infinity(g.curve),
            }),
            None => {
                raise!(lib::EC, reason::PASSED_NULL_PARAMETER, c"EC_POINT_new");
                core::ptr::null_mut()
            }
        }
    })
}

/// `EC_POINT_free` (coordinates wiped).
///
/// # Safety
///
/// `p`: null or a point from `EC_POINT_new`, not owned by an `EC_KEY`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EC_POINT_free(p: *mut EcPointObj) {
    // SAFETY: (a)–(b) null or allocated by the matching constructor and not
    // yet freed (C contract); (c) ownership handed over.
    ffi::guard((), || unsafe { ffi::free(p) });
}

/// `EC_POINT_is_on_curve`: 1 (points are validated on entry; infinity
/// included), -1 on error.
///
/// # Safety
///
/// `g`: valid group; `p`: valid point.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EC_POINT_is_on_curve(
    g: *const EcGroup,
    p: *const EcPointObj,
    _ctx: *mut c_void,
) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: contract forwarded.
        if unsafe { point_in(g, p, c"EC_POINT_is_on_curve") }.is_some() {
            1
        } else {
            -1
        }
    })
}

/// `EC_POINT_point2oct`: SEC 1 encoding (`form` 2, 4 or 6); `buf` null:
/// required size. Infinity: the byte `00`.
///
/// # Safety
///
/// `g`: valid group; `p`: valid point; `buf`: null or `len` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EC_POINT_point2oct(
    g: *const EcGroup,
    p: *const EcPointObj,
    form: c_int,
    buf: *mut c_uchar,
    len: usize,
    _ctx: *mut c_void,
) -> usize {
    const FUNC: &CStr = c"ossl_ec_GFp_simple_point2oct";
    ffi::guard(0, || {
        // SAFETY: contract forwarded.
        let Some(pt) = (unsafe { point_in(g, p, c"EC_POINT_point2oct") }) else {
            return 0;
        };
        let form = match form {
            2 => PointForm::Compressed,
            4 => PointForm::Uncompressed,
            6 => PointForm::Hybrid,
            _ => {
                raise!(lib::EC, EC_R_INVALID_FORM, FUNC);
                return 0;
            }
        };
        let enc = pt.to_sec1(form);
        if buf.is_null() {
            return enc.len();
        }
        if len < enc.len() {
            raise!(lib::EC, EC_R_BUFFER_TOO_SMALL, FUNC);
            return 0;
        }
        // SAFETY: `buf`: `len ≥ enc.len()` writable bytes (contract).
        if unsafe { ffi::write(buf, &enc) } {
            enc.len()
        } else {
            0
        }
    })
}

/// `EC_POINT_oct2point`: decodes and **validates** a SEC 1 point (on the
/// curve; the byte `00` is infinity).
///
/// # Safety
///
/// `g`: valid group; `p`: valid point; `buf`: `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EC_POINT_oct2point(
    g: *const EcGroup,
    p: *mut EcPointObj,
    buf: *const c_uchar,
    len: usize,
    _ctx: *mut c_void,
) -> c_int {
    const FUNC: &CStr = c"ossl_ec_GFp_simple_oct2point";
    ffi::guard(0, || {
        // SAFETY: contract forwarded.
        let Some(curve) = (unsafe { group(g) }).map(|g| g.curve) else {
            raise!(lib::EC, reason::PASSED_NULL_PARAMETER, FUNC);
            return 0;
        };
        // SAFETY: `len` readable bytes (contract).
        let data = unsafe { ffi::bytes(buf, len) }.unwrap_or(&[]);
        if data.is_empty() {
            raise!(lib::EC, EC_R_BUFFER_TOO_SMALL, FUNC);
            return 0;
        }
        let v = match EcPoint::from_sec1(curve, data) {
            Ok(v) => v,
            Err(_) => {
                let flen = curve.field_len();
                let shaped = match data.first() {
                    Some(2 | 3) => data.len() == 1 + flen,
                    Some(4 | 6 | 7) => data.len() == 1 + 2 * flen,
                    _ => false,
                };
                let r = if shaped {
                    EC_R_POINT_IS_NOT_ON_CURVE
                } else {
                    EC_R_INVALID_ENCODING
                };
                raise!(lib::EC, r, FUNC);
                return 0;
            }
        };
        // SAFETY: contract forwarded.
        unsafe { point_set(g, p, v, FUNC) }
    })
}

/// `EC_POINT_get_affine_coordinates_GFp` (alias of
/// `EC_POINT_get_affine_coordinates`): `x`, `y` optional.
///
/// # Safety
///
/// `g`: valid group; `p`: valid point; `x`, `y`: null or valid `BIGNUM`s.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EC_POINT_get_affine_coordinates_GFp(
    g: *const EcGroup,
    p: *const EcPointObj,
    x: *mut Bignum,
    y: *mut Bignum,
    _ctx: *mut c_void,
) -> c_int {
    const FUNC: &CStr = c"EC_POINT_get_affine_coordinates";
    ffi::guard(0, || {
        // SAFETY: contract forwarded.
        let Some(pt) = (unsafe { point_in(g, p, FUNC) }) else {
            return 0;
        };
        let Some((px, py)) = pt.affine() else {
            raise!(lib::EC, EC_R_POINT_AT_INFINITY, FUNC);
            return 0;
        };
        // SAFETY: `x`, `y` null or valid, exclusive `BIGNUM`s distinct from
        // the point (contract).
        unsafe {
            crate::bn::set_be(x, px);
        }
        // SAFETY: as above.
        unsafe {
            crate::bn::set_be(y, py);
        }
        1
    })
}

/// `EC_POINT_set_affine_coordinates`: point `(x, y)`, validated (reduced
/// coordinates, on the curve).
///
/// # Safety
///
/// `g`: valid group; `p`: valid point; `x`, `y`: valid `BIGNUM`s.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EC_POINT_set_affine_coordinates(
    g: *const EcGroup,
    p: *mut EcPointObj,
    x: *const Bignum,
    y: *const Bignum,
    ctx: *mut c_void,
) -> c_int {
    // SAFETY: contract forwarded (same function under its older name).
    ffi::guard(0, || unsafe {
        EC_POINT_set_affine_coordinates_GFp(g, p, x, y, ctx)
    })
}

/// `EC_POINT_set_affine_coordinates_GFp`: point `(x, y)`, validated
/// (reduced coordinates, on the curve).
///
/// # Safety
///
/// `g`: valid group; `p`: valid point; `x`, `y`: valid `BIGNUM`s.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EC_POINT_set_affine_coordinates_GFp(
    g: *const EcGroup,
    p: *mut EcPointObj,
    x: *const Bignum,
    y: *const Bignum,
    _ctx: *mut c_void,
) -> c_int {
    const FUNC: &CStr = c"EC_POINT_set_affine_coordinates";
    ffi::guard(0, || {
        // SAFETY: contract forwarded.
        let (Some(curve), Some((xv, xn)), Some((yv, yn))) = (
            unsafe { group(g) }.map(|g| g.curve),
            unsafe { crate::bn::value(x) },
            unsafe { crate::bn::value(y) },
        ) else {
            raise!(lib::EC, reason::PASSED_NULL_PARAMETER, FUNC);
            return 0;
        };
        let v = if xn || yn {
            Err(crypto_core::Error::InvalidInput)
        } else {
            EcPoint::from_affine(curve, &xv, &yv)
        };
        match v {
            // SAFETY: contract forwarded.
            Ok(v) => unsafe { point_set(g, p, v, FUNC) },
            Err(_) => {
                raise!(lib::EC, EC_R_POINT_IS_NOT_ON_CURVE, FUNC);
                0
            }
        }
    })
}

/// Scalar of a `BIGNUM` (`None` if null).
fn scalar(v: &Option<(Vec<u8>, bool)>) -> Option<Scalar<'_>> {
    v.as_ref().map(|(m, n)| Scalar {
        magnitude: m,
        negative: *n,
    })
}

/// `EC_POINT_mul`: `r = n·G + m·q` (terms optional), constant-time scalar
/// multiplications (`crypto_core::ec::mul_add`).
///
/// # Safety
///
/// `g`: valid group; `r`: valid point; `n`, `m`: null or valid `BIGNUM`s;
/// `q`: null or valid point.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EC_POINT_mul(
    g: *const EcGroup,
    r: *mut EcPointObj,
    n: *const Bignum,
    q: *const EcPointObj,
    m: *const Bignum,
    _ctx: *mut c_void,
) -> c_int {
    const FUNC: &CStr = c"EC_POINT_mul";
    ffi::guard(0, || {
        // SAFETY: contract forwarded.
        let Some(curve) = (unsafe { group(g) }).map(|g| g.curve) else {
            raise!(lib::EC, reason::PASSED_NULL_PARAMETER, FUNC);
            return 0;
        };
        // SAFETY: `n`, `m` null or valid `BIGNUM`s (contract); copies.
        let (nv, mv) = (unsafe { crate::bn::value(n) }, unsafe {
            crate::bn::value(m)
        });
        let qp = if q.is_null() || mv.is_none() {
            None
        } else {
            // SAFETY: contract forwarded.
            match unsafe { point_in(g, q, FUNC) } {
                Some(p) => Some(p.clone()),
                None => return 0,
            }
        };
        let res = crypto_core::ec::mul_add(curve, scalar(&nv), qp.as_ref().zip(scalar(&mv)));
        let mut nv = nv;
        let mut mv = mv;
        for v in [&mut nv, &mut mv].into_iter().flatten() {
            crate::bn::wipe_vec(&mut v.0);
        }
        match res {
            // SAFETY: contract forwarded; inputs no longer borrowed.
            Ok(v) => unsafe { point_set(g, r, v, FUNC) },
            Err(_) => {
                raise!(lib::EC, ERR_R_EC_LIB, FUNC);
                0
            }
        }
    })
}

// ---------------------------------------------------------------------------
// EC_KEY
// ---------------------------------------------------------------------------

/// `EC_KEY` (reference-counted): group, optional private scalar and
/// public point. The scalar is wiped on free.
pub struct EcKey {
    /// References.
    refs: AtomicU32,
    /// Group (handed out by `EC_KEY_get0_group`); absent after
    /// `EC_KEY_new`.
    group: Option<Box<EcGroup>>,
    /// Private scalar.
    d: Option<OwnedBn>,
    /// Public point.
    q: Option<Box<EcPointObj>>,
}

impl EcKey {
    /// Key of `curve` with optional parts (crate use: `EVP_PKEY`
    /// conversion).
    pub(crate) fn from_parts(curve: EcCurve, d: Option<&[u8]>, q: Option<EcPoint>) -> Self {
        Self {
            refs: AtomicU32::new(1),
            group: Some(Box::new(EcGroup { curve })),
            d: d.map(OwnedBn::from_be),
            q: q.map(|p| Box::new(EcPointObj { p })),
        }
    }

    /// Curve, if a group is set.
    fn curve(&self) -> Option<EcCurve> {
        self.group.as_ref().map(|g| g.curve)
    }

    /// Curve, private scalar (big-endian magnitude; `None` if absent or
    /// negative: a negative value is never a valid scalar) and public point.
    /// `None` without a group, or if the point is on another curve (the
    /// group was replaced after the point was set).
    pub(crate) fn parts(&self) -> Option<EcParts> {
        let curve = self.curve()?;
        if self.q.as_ref().is_some_and(|q| q.p.curve() != curve) {
            return None;
        }
        let d = self.d.as_ref().map(|b| {
            let (mut v, neg) = b.value();
            // A negative scalar is kept by `EC_KEY_set_private_key` (as
            // OpenSSL) but never handed out as key material: the zero
            // scalar takes its place and is refused at use.
            let s = crypto_core::secret::SecretBytes::from_slice(if neg { &[] } else { &v });
            crate::bn::wipe_vec(&mut v);
            s
        });
        Some((curve, d, self.q.as_ref().map(|p| p.p.clone())))
    }
}

/// Curve, private scalar and public point of an `EC_KEY`.
pub(crate) type EcParts = (
    EcCurve,
    Option<crypto_core::secret::SecretBytes>,
    Option<EcPoint>,
);

/// Gives back a reference to an `EC_KEY`; frees it on the last one.
///
/// # Safety
///
/// `k`: null or a valid key of which the caller hands over a reference.
pub(crate) unsafe fn eckey_release(k: *mut EcKey) {
    // SAFETY: (a) null (gives `None`) or a live object (C contract); (b)
    // valid; (c) shared borrow, atomic counter.
    let Some(r) = (unsafe { ffi::handle(k) }) else {
        return;
    };
    if r.refs.fetch_sub(1, Ordering::AcqRel) == 1 {
        // SAFETY: last reference: no other access remains.
        unsafe { ffi::free(k) };
    }
}

/// Takes one more reference to an `EC_KEY`.
///
/// # Safety
///
/// `k`: null or a valid key.
pub(crate) unsafe fn eckey_up_ref(k: *mut EcKey) {
    // SAFETY: contract forwarded; atomic counter.
    if let Some(r) = unsafe { eckey(k) } {
        r.refs.fetch_add(1, Ordering::Relaxed);
    }
}

/// Key from a C pointer.
///
/// # Safety
///
/// `k`: null or a valid key.
pub(crate) unsafe fn eckey<'a>(k: *const EcKey) -> Option<&'a EcKey> {
    // SAFETY: (a) null (gives `None`) or a live object handed out by this
    // library (C contract); (b) valid; (c) shared borrow.
    unsafe { ffi::handle(k) }
}

/// `EC_KEY_new_by_curve_name`.
#[unsafe(no_mangle)]
pub extern "C" fn EC_KEY_new_by_curve_name(nid: c_int) -> *mut EcKey {
    ffi::guard(core::ptr::null_mut(), || {
        curve_of_nid(nid, c"EC_GROUP_new_by_curve_name_ex").map_or(core::ptr::null_mut(), |c| {
            ffi::into_raw(EcKey::from_parts(c, None, None))
        })
    })
}

/// `EC_KEY_free`: gives back a reference (scalar wiped on the last one).
///
/// # Safety
///
/// `k`: null or a valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EC_KEY_free(k: *mut EcKey) {
    // SAFETY: contract forwarded.
    ffi::guard((), || unsafe { eckey_release(k) });
}

/// `EC_KEY_get0_group` (owned by the key).
///
/// # Safety
///
/// `k`: null or a valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EC_KEY_get0_group(k: *const EcKey) -> *const EcGroup {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: contract forwarded.
        unsafe { eckey(k) }
            .and_then(|k| k.group.as_deref())
            .map_or(core::ptr::null(), core::ptr::from_ref)
    })
}

/// `EC_KEY_get0_private_key` (owned by the key; `NULL` if absent).
///
/// # Safety
///
/// `k`: null or a valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EC_KEY_get0_private_key(k: *const EcKey) -> *const Bignum {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: contract forwarded.
        unsafe { eckey(k) }
            .and_then(|k| k.d.as_ref())
            .map_or(core::ptr::null(), |d| d.as_ptr().cast_const())
    })
}

/// `EC_KEY_get0_public_key` (owned by the key; `NULL` if absent).
///
/// # Safety
///
/// `k`: null or a valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EC_KEY_get0_public_key(k: *const EcKey) -> *const EcPointObj {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: contract forwarded.
        unsafe { eckey(k) }
            .and_then(|k| k.q.as_deref())
            .map_or(core::ptr::null(), core::ptr::from_ref)
    })
}

/// `EC_KEY_set_private_key`: copy of `priv` (any value, as OpenSSL 4.0:
/// the range `1 ≤ d < n` is checked when the key is used, see the module
/// documentation); `priv` null clears the scalar and returns 0, like
/// OpenSSL.
///
/// # Safety
///
/// `k`: valid key; `priv_`: null or a valid `BIGNUM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EC_KEY_set_private_key(k: *mut EcKey, priv_: *const Bignum) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) null (gives `None`) or a live key (C contract); (b)
        // valid; (c) exclusive for the call.
        let Some(key) = (unsafe { ffi::handle_mut(k) }) else {
            return 0;
        };
        // As OpenSSL: no scalar without a group.
        if key.group.is_none() {
            return 0;
        }
        // SAFETY: `priv_` null or valid (contract).
        let Some((mut d, neg)) = (unsafe { crate::bn::value(priv_) }) else {
            key.d = None;
            return 0;
        };
        key.d = Some(OwnedBn::from_signed_be(&d, neg));
        crate::bn::wipe_vec(&mut d);
        1
    })
}

/// `EC_KEY_set_public_key`: copy of `pub_` (same curve).
///
/// # Safety
///
/// `k`: valid key; `pub_`: null or a valid point.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EC_KEY_set_public_key(k: *mut EcKey, pub_: *const EcPointObj) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) null (gives `None`) or a live point (C contract); (b)
        // valid; (c) shared borrow, copied before `k` is written.
        let Some(p) = (unsafe { ffi::handle(pub_) }).map(|p| p.p.clone()) else {
            return 0;
        };
        // SAFETY: (a) null (gives `None`) or a live key (C contract); (b)
        // valid; (c) exclusive for the call.
        let Some(key) = (unsafe { ffi::handle_mut(k) }) else {
            return 0;
        };
        let Some(curve) = key.curve() else {
            raise!(lib::EC, reason::PASSED_NULL_PARAMETER, c"EC_POINT_new");
            return 0;
        };
        if p.curve() != curve {
            raise!(lib::EC, EC_R_INCOMPATIBLE_OBJECTS, c"EC_POINT_copy");
            return 0;
        }
        key.q = Some(Box::new(EcPointObj { p }));
        1
    })
}

// ---------------------------------------------------------------------------
// ECDSA_SIG
// ---------------------------------------------------------------------------

/// `ECDSA_SIG`: the pair `(r, s)` (both absent after `ECDSA_SIG_new`, as in
/// OpenSSL 4.0).
#[derive(Default)]
pub struct EcdsaSig {
    /// `r`.
    r: Option<OwnedBn>,
    /// `s`.
    s: Option<OwnedBn>,
}

/// `ECDSA_SIG_new`.
#[unsafe(no_mangle)]
pub extern "C" fn ECDSA_SIG_new() -> *mut EcdsaSig {
    ffi::guard(core::ptr::null_mut(), || ffi::into_raw(EcdsaSig::default()))
}

/// `ECDSA_SIG_free` (`r` and `s` freed).
///
/// # Safety
///
/// `sig`: null or a valid signature, not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ECDSA_SIG_free(sig: *mut EcdsaSig) {
    // SAFETY: (a)–(b) null or allocated by this library and not yet freed
    // (C contract); (c) ownership handed over.
    ffi::guard((), || unsafe { ffi::free(sig) });
}

/// `ECDSA_SIG_get0`: `r`, `s` (owned by the signature; outputs optional).
///
/// # Safety
///
/// `sig`: valid signature; `pr`, `ps`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ECDSA_SIG_get0(
    sig: *const EcdsaSig,
    pr: *mut *const Bignum,
    ps: *mut *const Bignum,
) {
    ffi::guard((), || {
        // SAFETY: (a) null (gives `None`) or a live signature (C contract);
        // (b) valid; (c) shared borrow.
        let Some(s) = (unsafe { ffi::handle(sig) }) else {
            return;
        };
        let get = |b: &Option<OwnedBn>| {
            b.as_ref()
                .map_or(core::ptr::null(), |b| b.as_ptr().cast_const())
        };
        // SAFETY: `pr` / `ps` null or writable (contract).
        unsafe { ffi::set(pr, get(&s.r)) };
        // SAFETY: as above.
        unsafe { ffi::set(ps, get(&s.s)) };
    });
}

/// `ECDSA_SIG_get0_r` (owned by the signature; null if unset).
///
/// # Safety
///
/// `sig`: null or valid signature.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ECDSA_SIG_get0_r(sig: *const EcdsaSig) -> *const Bignum {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: (a) null (gives `None`) or a live signature (C contract);
        // (b) valid; (c) shared borrow.
        unsafe { ffi::handle(sig) }
            .and_then(|s| s.r.as_ref())
            .map_or(core::ptr::null(), |b| b.as_ptr().cast_const())
    })
}

/// `ECDSA_SIG_get0_s` (owned by the signature; null if unset).
///
/// # Safety
///
/// `sig`: null or valid signature.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ECDSA_SIG_get0_s(sig: *const EcdsaSig) -> *const Bignum {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: (a) null (gives `None`) or a live signature (C contract);
        // (b) valid; (c) shared borrow.
        unsafe { ffi::handle(sig) }
            .and_then(|s| s.s.as_ref())
            .map_or(core::ptr::null(), |b| b.as_ptr().cast_const())
    })
}

/// `ECDSA_SIG_set0`: takes ownership of `r` and `s` (both required).
///
/// # Safety
///
/// `sig`: valid signature; `r`, `s`: `BIGNUM`s handed over (not freed by
/// the caller afterwards).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ECDSA_SIG_set0(
    sig: *mut EcdsaSig,
    r: *mut Bignum,
    s: *mut Bignum,
) -> c_int {
    ffi::guard(0, || {
        if r.is_null() || s.is_null() {
            return 0;
        }
        // SAFETY: (a) null (gives `None`) or a live signature (C contract);
        // (b) valid; (c) exclusive for the call.
        let Some(g) = (unsafe { ffi::handle_mut(sig) }) else {
            return 0;
        };
        g.r = OwnedBn::adopt(r);
        g.s = OwnedBn::adopt(s);
        1
    })
}

/// `i2d_ECDSA_SIG` (`Ecdsa-Sig-Value`, DER by `formats-store`).
///
/// # Safety
///
/// `sig`: valid signature; `pp`: null or writable (`i2d` convention).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn i2d_ECDSA_SIG(sig: *const EcdsaSig, pp: *mut *mut c_uchar) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a) null (gives `None`) or a live signature (C contract);
        // (b) valid; (c) shared borrow.
        let Some(g) = (unsafe { ffi::handle(sig) }) else {
            return -1;
        };
        let (Some(r), Some(s)) = (g.r.as_ref(), g.s.as_ref()) else {
            raise!(lib::ASN1, reason::PASSED_NULL_PARAMETER, c"i2d_ECDSA_SIG");
            return -1;
        };
        let (rv, sv) = (r.value().0, s.value().0);
        match formats_store::signature::ecdsa_signature_to_der(&rv, &sv) {
            // SAFETY: `pp` follows the `i2d` contract.
            Ok(der) => unsafe { crate::pem::emit_der(&der, pp) },
            Err(_) => -1,
        }
    })
}

/// `d2i_ECDSA_SIG` (strict DER; data may follow the signature).
///
/// # Safety
///
/// `a`: null or writable (`*a` null or a signature handed over); `pp`:
/// null or pointer to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn d2i_ECDSA_SIG(
    a: *mut *mut EcdsaSig,
    pp: *mut *const c_uchar,
    len: c_long,
) -> *mut EcdsaSig {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: `pp` null or readable over `len` bytes (contract).
        let Some(der) = (unsafe { crate::x509::d2i_input(pp, len) }) else {
            return core::ptr::null_mut();
        };
        let Ok((r, s, used)) = formats_store::signature::ecdsa_signature_from_der_prefix(der)
        else {
            crate::x509::asn1_error(c"ECDSA_SIG");
            return core::ptr::null_mut();
        };
        let obj = ffi::into_raw(EcdsaSig {
            r: Some(OwnedBn::from_be(r)),
            s: Some(OwnedBn::from_be(s)),
        });
        // SAFETY: `a` null or writable, `pp` non-null (read above).
        unsafe { crate::x509::d2i_output(a, pp, obj, used, free_sig) };
        obj
    })
}

/// Frees a signature (`d2i_output` callback).
///
/// # Safety
///
/// `s`: null or owned signature.
unsafe fn free_sig(s: *mut EcdsaSig) {
    // SAFETY: (a)–(c) owned signature handed over.
    unsafe { ffi::free(s) };
}

#[cfg(test)]
#[allow(
    clippy::multiple_unsafe_ops_per_block,
    clippy::undocumented_unsafe_blocks,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;

    /// P-256 known answer: 2·G (SEC 2 / NIST test vector).
    const P256_2G_X: &str = "7CF27B188D034F7E8A52380304B51AC3C08969E277F21B35A60B48FC47669978";
    const P256_2G_Y: &str = "07775510DB8ED040293D9AC69F7430DBBA7DADE63CE982299E04B79D227873D1";

    unsafe fn hex(p: *const Bignum) -> String {
        let s = unsafe { crate::bn::BN_bn2hex(p) };
        let out = unsafe { CStr::from_ptr(s) }.to_string_lossy().into_owned();
        unsafe { crate::mem::CRYPTO_free(s.cast(), core::ptr::null(), 0) };
        out
    }

    #[test]
    fn point_mul_known_answer() {
        unsafe {
            let g = EC_GROUP_new_by_curve_name(NID_P256);
            let r = EC_POINT_new(g);
            let two = crate::bn::BN_new();
            crate::bn::BN_set_word(two, 2);
            assert_eq!(
                EC_POINT_mul(
                    g,
                    r,
                    two,
                    core::ptr::null(),
                    core::ptr::null(),
                    core::ptr::null_mut()
                ),
                1
            );
            let (x, y) = (crate::bn::BN_new(), crate::bn::BN_new());
            assert_eq!(
                EC_POINT_get_affine_coordinates_GFp(g, r, x, y, core::ptr::null_mut()),
                1
            );
            assert_eq!(hex(x), P256_2G_X);
            assert_eq!(hex(y), P256_2G_Y);
            // 1·(2G) computed as m·Q.
            let one = crate::bn::BN_value_one();
            let r2 = EC_POINT_new(g);
            assert_eq!(
                EC_POINT_mul(g, r2, core::ptr::null(), r, one, core::ptr::null_mut()),
                1
            );
            let mut b1 = [0u8; 65];
            let mut b2 = [0u8; 65];
            assert_eq!(
                EC_POINT_point2oct(g, r, 4, b1.as_mut_ptr(), 65, core::ptr::null_mut()),
                65
            );
            assert_eq!(
                EC_POINT_point2oct(g, r2, 4, b2.as_mut_ptr(), 65, core::ptr::null_mut()),
                65
            );
            assert_eq!(b1, b2);
            // Compressed round trip.
            let mut c = [0u8; 33];
            assert_eq!(
                EC_POINT_point2oct(g, r, 2, c.as_mut_ptr(), 33, core::ptr::null_mut()),
                33
            );
            assert_eq!(
                EC_POINT_oct2point(g, r2, c.as_ptr(), 33, core::ptr::null_mut()),
                1
            );
            assert_eq!(
                EC_POINT_point2oct(g, r2, 4, b2.as_mut_ptr(), 65, core::ptr::null_mut()),
                65
            );
            assert_eq!(b1, b2);
            // Off-curve point refused.
            b2[64] ^= 1;
            assert_eq!(
                EC_POINT_oct2point(g, r2, b2.as_ptr(), 65, core::ptr::null_mut()),
                0
            );
            crate::err::clear();
            for p in [x, y, two] {
                crate::bn::BN_free(p);
            }
            EC_POINT_free(r);
            EC_POINT_free(r2);
            EC_GROUP_free(g);
        }
    }

    #[test]
    fn key_and_signature_objects() {
        unsafe {
            let k = EC_KEY_new_by_curve_name(NID_P384);
            assert!(EC_KEY_get0_private_key(k).is_null());
            let z = crate::bn::BN_new();
            // Zero is stored, as OpenSSL (checked when the key is used).
            assert_eq!(EC_KEY_set_private_key(k, z), 1);
            assert_eq!(hex(EC_KEY_get0_private_key(k)), "0");
            crate::bn::BN_set_word(z, 5);
            assert_eq!(EC_KEY_set_private_key(k, z), 1);
            assert_eq!(hex(EC_KEY_get0_private_key(k)), "05");
            assert_eq!(EC_GROUP_get_curve_name(EC_KEY_get0_group(k)), NID_P384);
            crate::bn::BN_free(z);
            EC_KEY_free(k);
            assert!(EC_GROUP_new_by_curve_name(716).is_null());
            crate::err::clear();

            let sig = ECDSA_SIG_new();
            let (r, s) = (crate::bn::BN_new(), crate::bn::BN_new());
            crate::bn::BN_set_word(r, 0x80);
            crate::bn::BN_set_word(s, 1);
            assert_eq!(ECDSA_SIG_set0(sig, r, s), 1);
            let mut der: *mut c_uchar = core::ptr::null_mut();
            let n = i2d_ECDSA_SIG(sig, &mut der);
            assert_eq!(n, 9);
            let v = core::slice::from_raw_parts(der, 9).to_vec();
            assert_eq!(v, [0x30, 7, 2, 2, 0, 0x80, 2, 1, 1]);
            let mut p = der.cast_const();
            let back = d2i_ECDSA_SIG(core::ptr::null_mut(), &mut p, 9);
            assert!(!back.is_null());
            assert_eq!(p, der.cast_const().add(9));
            let (mut pr, mut ps) = (core::ptr::null(), core::ptr::null());
            ECDSA_SIG_get0(back, &mut pr, &mut ps);
            assert_eq!(hex(pr), "80");
            assert_eq!(hex(ps), "01");
            crate::mem::CRYPTO_free(der.cast(), core::ptr::null(), 0);
            ECDSA_SIG_free(sig);
            ECDSA_SIG_free(back);
        }
    }
}
