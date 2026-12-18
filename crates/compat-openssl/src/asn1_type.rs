//! Generic ASN.1 values of the C ABI (lot 8c): `ASN1_TYPE` (value of any
//! type), `X509_ALGOR` (`AlgorithmIdentifier`) and `X509_ATTRIBUTE` (request
//! attribute, read-only).
//!
//! `ASN1_TYPE` is a public OpenSSL structure (`type` then a union of
//! pointers and a boolean): its layout is reproduced (`#[repr(C)]`) because
//! callers read `t->value.asn1_string` directly. As in OpenSSL, `SEQUENCE`,
//! `SET` and non-universal tags (`V_ASN1_OTHER`) keep their whole DER
//! element in the string.
//!
//! `X509_ALGOR` and `X509_ATTRIBUTE` are opaque. Request attributes are only
//! parsed structurally (`SEQUENCE { type, SET OF value }`, decisions.md
//! §1.13): no PKCS#9 semantics (§1.12).

use core::ffi::{CStr, c_int, c_long, c_uchar, c_void};

use formats_store::der::{Reader, Tlv};

use crate::asn1::{self, AsnString};
use crate::digest::EvpMd;
use crate::err::{lib, raise};
use crate::ffi;
use crate::obj::{self, AsnObject};

/// `V_ASN1_OTHER` (non-universal tag).
const V_ASN1_OTHER: c_int = -3;
/// `V_ASN1_BOOLEAN`.
const V_ASN1_BOOLEAN: c_int = 1;
/// `V_ASN1_NULL`.
const V_ASN1_NULL: c_int = 5;
/// `V_ASN1_OBJECT`.
const V_ASN1_OBJECT: c_int = 6;
/// `V_ASN1_SEQUENCE`.
const V_ASN1_SEQUENCE: c_int = 16;
/// `V_ASN1_SET`.
const V_ASN1_SET: c_int = 17;
/// `X509_R_WRONG_TYPE`.
const X509_R_WRONG_TYPE: c_int = 122;

/// Value of an `ASN1_TYPE` (OpenSSL union: pointer or boolean).
#[repr(C)]
#[derive(Clone, Copy)]
union AsnValue {
    /// `ASN1_STRING *`, `ASN1_OBJECT *` (or null).
    ptr: *mut c_void,
    /// `ASN1_BOOLEAN`.
    boolean: c_int,
}

/// `ASN1_TYPE` (OpenSSL's public layout).
#[repr(C)]
pub struct AsnType {
    /// `V_ASN1_*`.
    kind: c_int,
    /// Owned value (string or object) or boolean.
    value: AsnValue,
}

impl AsnType {
    /// Empty value (`ASN1_TYPE_new`).
    const fn empty() -> Self {
        Self::with_ptr(asn1::V_ASN1_UNDEF, core::ptr::null_mut())
    }

    /// Value of type `kind` holding pointer `ptr` (ownership transferred).
    const fn with_ptr(kind: c_int, ptr: *mut c_void) -> Self {
        Self {
            kind,
            value: AsnValue { ptr },
        }
    }

    /// Boolean (union fully initialized: null pointer, then the boolean on
    /// top).
    const fn with_bool(b: c_int) -> Self {
        let mut value = AsnValue {
            ptr: core::ptr::null_mut(),
        };
        value.boolean = b;
        Self {
            kind: V_ASN1_BOOLEAN,
            value,
        }
    }

    /// Union pointer.
    const fn ptr(&self) -> *mut c_void {
        // SAFETY: the union is always fully initialized (pointer written
        // first) and any bit pattern is a valid raw pointer; it is only
        // dereferenced according to `kind`.
        unsafe { self.value.ptr }
    }

    /// Boolean of the union.
    const fn boolean(&self) -> c_int {
        // SAFETY: union fully initialized; any bit pattern is a `c_int`.
        unsafe { self.value.boolean }
    }

    /// String held (types other than boolean, `NULL` and object).
    fn string(&self) -> Option<&AsnString> {
        if matches!(self.kind, V_ASN1_BOOLEAN | V_ASN1_NULL | V_ASN1_OBJECT) {
            return None;
        }
        // SAFETY: for these types, the pointer is null or a string owned
        // by the value, alive as long as the value is.
        unsafe { asn1::string(self.ptr().cast::<AsnString>()) }
    }

    /// `ASN1_TYPE_get`: type, or 0 for an empty value.
    fn get(&self) -> c_int {
        if matches!(self.kind, V_ASN1_BOOLEAN | V_ASN1_NULL) || !self.ptr().is_null() {
            self.kind
        } else {
            0
        }
    }

    /// Frees the held value.
    fn release(&mut self) {
        let p = self.ptr();
        match self.kind {
            V_ASN1_BOOLEAN | V_ASN1_NULL => {}
            // SAFETY: object owned by the value (table object: no effect).
            V_ASN1_OBJECT => unsafe { obj::ASN1_OBJECT_free(p.cast()) },
            // SAFETY: string owned by the value (or null).
            _ => unsafe { asn1::ASN1_STRING_free(p.cast()) },
        }
        self.value = AsnValue {
            ptr: core::ptr::null_mut(),
        };
    }

    /// `ASN1_TYPE_set`: the old value is freed, `value` is taken over.
    fn set(&mut self, kind: c_int, value: *mut c_void) {
        self.release();
        if kind == V_ASN1_BOOLEAN {
            *self = Self::with_bool(if value.is_null() { 0 } else { 0xFF });
        } else {
            *self = Self::with_ptr(kind, value);
        }
    }

    /// Value from a DER element; `None` if malformed.
    pub(crate) fn from_tlv(t: &Tlv<'_>) -> Option<Self> {
        let tag = t.tag.0;
        let string = |s: AsnString| ffi::into_raw(s).cast::<c_void>();
        Some(match tag {
            0x01 => match t.value {
                [b] => Self::with_bool(c_int::from(*b)),
                _ => return None,
            },
            0x05 if t.value.is_empty() => Self::with_ptr(V_ASN1_NULL, core::ptr::null_mut()),
            0x06 if !t.value.is_empty() => {
                Self::with_ptr(V_ASN1_OBJECT, obj::object_for(t.value).cast())
            }
            0x02 if !t.value.is_empty() => {
                Self::with_ptr(asn1::V_ASN1_INTEGER, string(AsnString::integer(t.value)))
            }
            0x0A if !t.value.is_empty() => Self::with_ptr(
                asn1::V_ASN1_ENUMERATED,
                string(AsnString::enumerated(t.value)),
            ),
            0x03 => Self::with_ptr(
                asn1::V_ASN1_BIT_STRING,
                string(AsnString::bit_string(t.value)?),
            ),
            0x30 => Self::with_ptr(
                V_ASN1_SEQUENCE,
                string(AsnString::new(V_ASN1_SEQUENCE, t.raw)),
            ),
            0x31 => Self::with_ptr(V_ASN1_SET, string(AsnString::new(V_ASN1_SET, t.raw))),
            0x01..=0x1E if !matches!(tag, 0x02 | 0x05 | 0x06 | 0x0A) => {
                let k = c_int::from(tag);
                Self::with_ptr(k, string(AsnString::new(k, t.value)))
            }
            0x02 | 0x05 | 0x06 | 0x0A => return None,
            _ => Self::with_ptr(V_ASN1_OTHER, string(AsnString::new(V_ASN1_OTHER, t.raw))),
        })
    }

    /// DER element (`None`: empty value or non-encodable type).
    pub(crate) fn der(&self) -> Option<Vec<u8>> {
        match self.kind {
            V_ASN1_BOOLEAN => asn1::tlv(0x01, &[self.boolean().to_le_bytes()[0]]),
            V_ASN1_NULL => Some(vec![0x05, 0x00]),
            V_ASN1_OBJECT => {
                // SAFETY: object owned by the value (or null).
                let der = unsafe { obj::der_of(self.ptr().cast()) }?;
                (!der.is_empty()).then(|| asn1::tlv(0x06, &der)).flatten()
            }
            k => {
                let s = self.string()?;
                match k {
                    asn1::V_ASN1_INTEGER | asn1::V_ASN1_ENUMERATED => {
                        asn1::tlv(u8::try_from(k).ok()?, &s.integer_content()?)
                    }
                    asn1::V_ASN1_BIT_STRING => s.bit_string_der(),
                    V_ASN1_SEQUENCE | V_ASN1_SET | V_ASN1_OTHER => Some(s.bytes().to_vec()),
                    1..=0x1E => asn1::tlv(u8::try_from(k).ok()?, s.bytes()),
                    _ => None,
                }
            }
        }
    }
}

impl Clone for AsnType {
    fn clone(&self) -> Self {
        match self.kind {
            V_ASN1_BOOLEAN => Self::with_bool(self.boolean()),
            V_ASN1_NULL => Self::with_ptr(V_ASN1_NULL, core::ptr::null_mut()),
            V_ASN1_OBJECT => {
                // SAFETY: object owned by the value (or null).
                let o = unsafe { obj::OBJ_dup(self.ptr().cast()) };
                Self::with_ptr(V_ASN1_OBJECT, o.cast())
            }
            k => Self::with_ptr(
                k,
                self.string()
                    .map_or(core::ptr::null_mut(), |s| ffi::into_raw(s.clone()).cast()),
            ),
        }
    }
}

impl Drop for AsnType {
    fn drop(&mut self) {
        self.release();
    }
}

/// `ASN1_TYPE *` → `&AsnType`.
///
/// # Safety
///
/// `p`: null or a value valid for `'a`.
unsafe fn any<'a>(p: *const AsnType) -> Option<&'a AsnType> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { p.as_ref() }
}

/// `ASN1_TYPE_new`.
#[unsafe(no_mangle)]
pub extern "C" fn ASN1_TYPE_new() -> *mut AsnType {
    ffi::guard(core::ptr::null_mut(), || ffi::into_raw(AsnType::empty()))
}

/// `ASN1_TYPE_free`.
///
/// # Safety
///
/// `a`: null or an owned value, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_TYPE_free(a: *mut AsnType) {
    // SAFETY: (a)–(b) `a`: null or allocated by the matching constructor and
    // not yet freed (C contract); (c) ownership handed over, not used
    // afterwards.
    ffi::guard((), || unsafe { ffi::free(a) });
}

/// `ASN1_TYPE_get`.
///
/// # Safety
///
/// `a`: null or a valid value.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_TYPE_get(a: *const AsnType) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { any(a) }.map_or(0, AsnType::get)
    })
}

/// `ASN1_TYPE_set`: `value` (string or object of this library) is taken
/// over; boolean: true if `value` is non-null.
///
/// # Safety
///
/// `a`: valid, exclusive value; `value`: depending on `type_`, null or an
/// object taken over.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_TYPE_set(a: *mut AsnType, type_: c_int, value: *mut c_void) {
    ffi::guard((), || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(t) = unsafe { ffi::handle_mut(a) } {
            t.set(type_, value);
        }
    });
}

/// `ASN1_TYPE_set1`: like `ASN1_TYPE_set`, on a copy of `value`.
///
/// # Safety
///
/// `a`: valid, exclusive value; `value`: null, a valid string or object
/// depending on `type_`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_TYPE_set1(
    a: *mut AsnType,
    type_: c_int,
    value: *const c_void,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(t) = (unsafe { ffi::handle_mut(a) }) else {
            return 0;
        };
        let copy: *mut c_void = if value.is_null() || type_ == V_ASN1_BOOLEAN {
            value.cast_mut()
        } else if type_ == V_ASN1_OBJECT {
            // SAFETY: valid object (contract).
            let o = unsafe { obj::OBJ_dup(value.cast()) };
            if o.is_null() {
                return 0;
            }
            o.cast()
        } else {
            // SAFETY: valid string (contract).
            let s = unsafe { asn1::ASN1_STRING_dup(value.cast()) };
            if s.is_null() {
                return 0;
            }
            s.cast()
        };
        t.set(type_, copy);
        1
    })
}

/// `ASN1_TYPE_cmp`: 0 if equal; -1 if one is missing or the types differ.
fn cmp_types(a: Option<&AsnType>, b: Option<&AsnType>) -> c_int {
    let (Some(a), Some(b)) = (a, b) else {
        return -1;
    };
    if a.kind != b.kind {
        return -1;
    }
    match a.kind {
        // SAFETY: objects owned by the values (or null).
        V_ASN1_OBJECT => unsafe { obj::OBJ_cmp(a.ptr().cast(), b.ptr().cast()) },
        V_ASN1_BOOLEAN => a.boolean().wrapping_sub(b.boolean()),
        V_ASN1_NULL => 0,
        _ => {
            let (x, y) = (a.ptr().cast::<AsnString>(), b.ptr().cast::<AsnString>());
            // SAFETY: strings owned by the values (or null).
            unsafe { asn1::ASN1_STRING_cmp(x, y) }
        }
    }
}

/// `ASN1_TYPE_cmp`.
///
/// # Safety
///
/// `a`, `b`: null or valid values.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_TYPE_cmp(a: *const AsnType, b: *const AsnType) -> c_int {
    // SAFETY: (a) `a`, `b`: null (gives `None`) or a live object handed out by
    // this library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    ffi::guard(-1, || cmp_types(unsafe { any(a) }, unsafe { any(b) }))
}

// ---------------------------------------------------------------------------
// X509_ALGOR
// ---------------------------------------------------------------------------

/// `X509_ALGOR`: object (owned, or null) and optional parameter.
pub struct X509Algor {
    /// Algorithm.
    obj: *mut AsnObject,
    /// Parameter (`None`: absent).
    param: Option<AsnType>,
}

impl X509Algor {
    /// Empty algorithm (`X509_ALGOR_new`).
    pub(crate) const fn empty() -> Self {
        Self {
            obj: core::ptr::null_mut(),
            param: None,
        }
    }

    /// Reads a DER `AlgorithmIdentifier` (whole element, nothing after).
    pub(crate) fn from_der(der: &[u8]) -> Option<Self> {
        let mut r = Reader::new(der);
        let mut s = r.sequence().ok()?;
        if !r.is_empty() {
            return None;
        }
        let o = s.read(formats_store::der::Tag(0x06)).ok()?;
        if o.value.is_empty() {
            return None;
        }
        let param = if s.is_empty() {
            None
        } else {
            Some(AsnType::from_tlv(&s.read_tlv().ok()?)?)
        };
        if !s.is_empty() {
            return None;
        }
        Some(Self {
            obj: obj::object_for(o.value),
            param,
        })
    }

    /// Algorithm not set.
    pub(crate) const fn is_empty(&self) -> bool {
        self.obj.is_null()
    }

    /// DER encoding (`None`: algorithm not set).
    pub(crate) fn der(&self) -> Option<Vec<u8>> {
        // SAFETY: owned object (or null).
        let oid = unsafe { obj::der_of(self.obj) }.filter(|d| !d.is_empty())?;
        let mut c = asn1::tlv(0x06, &oid)?;
        if let Some(p) = &self.param {
            c.extend_from_slice(&p.der()?);
        }
        asn1::tlv(0x30, &c)
    }

    /// DER encoding, empty if the algorithm is not set.
    pub(crate) fn der_or_empty(&self) -> Vec<u8> {
        self.der().unwrap_or_default()
    }

    /// `X509_ALGOR_set0`.
    fn set0(&mut self, aobj: *mut AsnObject, ptype: c_int, pval: *mut c_void) {
        if ptype != asn1::V_ASN1_UNDEF && self.param.is_none() {
            self.param = Some(AsnType::empty());
        }
        // SAFETY: old owned object (table object: no effect).
        unsafe { obj::ASN1_OBJECT_free(self.obj) };
        self.obj = aobj;
        if ptype == 0 {
            return;
        }
        if ptype == asn1::V_ASN1_UNDEF {
            self.param = None;
        } else if let Some(p) = &mut self.param {
            p.set(ptype, pval);
        }
    }
}

impl Clone for X509Algor {
    fn clone(&self) -> Self {
        Self {
            // SAFETY: owned object (or null).
            obj: unsafe { obj::OBJ_dup(self.obj) },
            param: self.param.clone(),
        }
    }
}

impl Drop for X509Algor {
    fn drop(&mut self) {
        // SAFETY: owned object (table object: no effect).
        unsafe { obj::ASN1_OBJECT_free(self.obj) };
    }
}

/// `X509_ALGOR *` → `&X509Algor`.
///
/// # Safety
///
/// `p`: null or an algorithm valid for `'a`.
pub(crate) unsafe fn algor<'a>(p: *const X509Algor) -> Option<&'a X509Algor> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { p.as_ref() }
}

/// `X509_ALGOR_new`.
#[unsafe(no_mangle)]
pub extern "C" fn X509_ALGOR_new() -> *mut X509Algor {
    ffi::guard(core::ptr::null_mut(), || ffi::into_raw(X509Algor::empty()))
}

/// `X509_ALGOR_free`.
///
/// # Safety
///
/// `a`: null or an owned algorithm, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_ALGOR_free(a: *mut X509Algor) {
    // SAFETY: (a)–(b) `a`: null or allocated by the matching constructor and
    // not yet freed (C contract); (c) ownership handed over, not used
    // afterwards.
    ffi::guard((), || unsafe { ffi::free(a) });
}

/// `X509_ALGOR_dup`.
///
/// # Safety
///
/// `a`: null or a valid algorithm.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_ALGOR_dup(a: *const X509Algor) -> *mut X509Algor {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { algor(a) }.map_or(core::ptr::null_mut(), |x| ffi::into_raw(x.clone()))
    })
}

/// `X509_ALGOR_get0`: object, parameter type (`V_ASN1_UNDEF` if absent)
/// and value; `ppval` is written only if `pptype` is.
///
/// # Safety
///
/// `paobj`, `pptype`, `ppval`: null or writable; `algor`: valid algorithm
/// (the returned pointers live as long as it does).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_ALGOR_get0(
    paobj: *mut *const AsnObject,
    pptype: *mut c_int,
    ppval: *mut *const c_void,
    a: *const X509Algor,
) {
    ffi::guard((), || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(x) = (unsafe { algor(a) }) else {
            return;
        };
        // SAFETY: writable or null (contract).
        unsafe { ffi::set(paobj, x.obj.cast_const()) };
        if pptype.is_null() {
            return;
        }
        match &x.param {
            // SAFETY: writable (contract).
            None => unsafe { ffi::set(pptype, asn1::V_ASN1_UNDEF) },
            Some(p) => {
                // SAFETY: writable or null (contract).
                unsafe { ffi::set(pptype, p.kind) };
                // SAFETY: (a) `ppval`: nullness tested by `ffi::set`, unaligned
                // write; (b) writable for one value (C contract); (c) exclusive
                // during the call.
                unsafe { ffi::set(ppval, p.ptr().cast_const()) };
            }
        }
    });
}

/// `X509_ALGOR_set0`: `aobj` and `pval` are taken over; `ptype` 0 keeps the
/// parameter, `V_ASN1_UNDEF` removes it.
///
/// # Safety
///
/// `alg`: valid, exclusive algorithm; `aobj`: object taken over; `pval`:
/// depending on `ptype` (see `ASN1_TYPE_set`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_ALGOR_set0(
    alg: *mut X509Algor,
    aobj: *mut AsnObject,
    ptype: c_int,
    pval: *mut c_void,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `alg`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(x) = (unsafe { ffi::handle_mut(alg) }) else {
            return 0;
        };
        x.set0(aobj, ptype, pval);
        1
    })
}

/// `X509_ALGOR_set_md`: digest identifier, without parameter (every digest
/// of the core set has `EVP_MD_FLAG_DIGALGID_ABSENT`). A refused digest is
/// refused.
///
/// # Safety
///
/// `alg`: valid, exclusive algorithm; `md`: valid `EVP_MD`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_ALGOR_set_md(alg: *mut X509Algor, md: *const EvpMd) -> c_int {
    ffi::guard(0, || {
        if !matches!(
            crate::digest::optional(md, c"X509_ALGOR_set_md"),
            Ok(Some(_))
        ) {
            return 0;
        }
        // SAFETY: (a) `alg`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(x) = (unsafe { ffi::handle_mut(alg) }) else {
            return 0;
        };
        let o = obj::OBJ_nid2obj(crate::digest::EVP_MD_get_type(md));
        if o.is_null() {
            return 0;
        }
        x.set0(o, asn1::V_ASN1_UNDEF, core::ptr::null_mut());
        1
    })
}

/// `X509_ALGOR_cmp`: objects, then parameters.
///
/// # Safety
///
/// `a`, `b`: valid algorithms.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_ALGOR_cmp(a: *const X509Algor, b: *const X509Algor) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a) `a`, `b`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let (Some(x), Some(y)) = (unsafe { algor(a) }, unsafe { algor(b) }) else {
            return -1;
        };
        // SAFETY: owned objects (or null).
        let rv = unsafe { obj::OBJ_cmp(x.obj, y.obj) };
        if rv != 0 {
            return rv;
        }
        if x.param.is_none() && y.param.is_none() {
            return 0;
        }
        cmp_types(x.param.as_ref(), y.param.as_ref())
    })
}

/// `X509_ALGOR_copy`: `dest` becomes a copy of `src`.
///
/// # Safety
///
/// `dest`: valid, exclusive algorithm; `src`: valid algorithm.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_ALGOR_copy(dest: *mut X509Algor, src: *const X509Algor) -> c_int {
    ffi::guard(0, || {
        if core::ptr::eq(dest.cast_const(), src) {
            return 1;
        }
        // SAFETY: contract forwarded (distinct objects).
        let (Some(d), Some(s)) = (unsafe { ffi::handle_mut(dest) }, unsafe { algor(src) }) else {
            return 0;
        };
        *d = s.clone();
        1
    })
}

/// `i2d_X509_ALGOR`.
///
/// # Safety
///
/// `a`: null or a valid algorithm; `pp`: `i2d` conventions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn i2d_X509_ALGOR(a: *const X509Algor, pp: *mut *mut c_uchar) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(x) = (unsafe { algor(a) }) else {
            return -1;
        };
        match x.der() {
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `emit_der`.
            Some(der) => unsafe { crate::pem::emit_der(&der, pp) },
            None => {
                raise!(
                    lib::ASN1,
                    asn1::r::ILLEGAL_ZERO_CONTENT,
                    c"ASN1_item_ex_i2d"
                );
                -1
            }
        }
    })
}

/// Error of a failed `d2i`: announced length beyond the data (`too long`),
/// otherwise a generic decoding error.
fn d2i_error(data: &[u8], ty: &CStr) {
    if Reader::new(data).read_tlv().is_err() && declared_too_long(data) {
        raise!(lib::ASN1, asn1::r::TOO_LONG, c"asn1_check_tlen");
        raise!(
            lib::ASN1,
            asn1::r::NESTED_ASN1_ERROR,
            c"asn1_item_embed_d2i",
            &format!("Type={}", ty.to_string_lossy())
        );
    } else {
        crate::x509::asn1_error(ty);
    }
}

/// Does the DER header announce more bytes than remain?
fn declared_too_long(data: &[u8]) -> bool {
    let Some(&first) = data.get(1) else {
        return false;
    };
    let rest = data.len().saturating_sub(2);
    if first & 0x80 == 0 {
        return usize::from(first) > rest;
    }
    let n = usize::from(first & 0x7F);
    let Some(bytes) = data.get(2..2 + n) else {
        return false;
    };
    let len = bytes.iter().fold(0usize, |a, &b| {
        a.saturating_mul(256).saturating_add(usize::from(b))
    });
    len > rest.saturating_sub(n)
}

/// Frees an algorithm (`d2i_output` callback).
///
/// # Safety
///
/// `o`: null or an owned algorithm.
unsafe fn free_algor(o: *mut X509Algor) {
    // SAFETY: (a)–(b) `o`: null or allocated by the matching constructor and
    // not yet freed (C contract); (c) ownership handed over, not used
    // afterwards.
    unsafe { ffi::free(o) };
}

/// `d2i_X509_ALGOR`.
///
/// # Safety
///
/// `a`: null or writable (`*a` null or an algorithm taken over); `pp`:
/// buffer readable over `length` bytes, advanced.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn d2i_X509_ALGOR(
    a: *mut *mut X509Algor,
    pp: *mut *const c_uchar,
    length: c_long,
) -> *mut X509Algor {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `pp`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(data) = (unsafe { crate::x509::d2i_input(pp, length) }) else {
            return core::ptr::null_mut();
        };
        let parsed = Reader::new(data)
            .read_tlv()
            .ok()
            .and_then(|t| X509Algor::from_der(t.raw).map(|x| (x, t.raw.len())));
        let Some((x, used)) = parsed else {
            d2i_error(data, c"X509_ALGOR");
            return core::ptr::null_mut();
        };
        let p = ffi::into_raw(x);
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `d2i_output`.
        unsafe { crate::x509::d2i_output(a, pp, p, used, free_algor) };
        p
    })
}

// ---------------------------------------------------------------------------
// X509_ATTRIBUTE
// ---------------------------------------------------------------------------

/// `X509_ATTRIBUTE`: type and values (boxed: `X509_ATTRIBUTE_get0_type`
/// returns pointers that survive reading the other values).
pub struct X509Attr {
    /// Type (owned object).
    obj: *mut AsnObject,
    /// DER content of the OID.
    oid: Vec<u8>,
    /// Values, in DER order.
    #[allow(clippy::vec_box)]
    values: Vec<Box<AsnType>>,
}

impl X509Attr {
    /// Reads a DER `Attribute` (`SEQUENCE { type, SET OF value }`).
    pub(crate) fn from_der(der: &[u8]) -> Option<Self> {
        let mut r = Reader::new(der);
        let mut s = r.sequence().ok()?;
        if !r.is_empty() {
            return None;
        }
        let o = s.read(formats_store::der::Tag(0x06)).ok()?;
        if o.value.is_empty() {
            return None;
        }
        let mut set = s.set().ok()?;
        if !s.is_empty() {
            return None;
        }
        let mut values = Vec::new();
        while !set.is_empty() {
            values.push(Box::new(AsnType::from_tlv(&set.read_tlv().ok()?)?));
        }
        Some(Self {
            obj: obj::object_for(o.value),
            oid: o.value.to_vec(),
            values,
        })
    }

    /// DER content of the OID.
    pub(crate) fn oid(&self) -> &[u8] {
        &self.oid
    }

    /// DER encoding (sorted `SET OF`).
    pub(crate) fn der(&self) -> Option<Vec<u8>> {
        let mut vals: Vec<Vec<u8>> = self.values.iter().map(|v| v.der()).collect::<Option<_>>()?;
        vals.sort_unstable();
        let mut c = asn1::tlv(0x06, &self.oid)?;
        c.extend_from_slice(&asn1::tlv(0x31, &vals.concat())?);
        asn1::tlv(0x30, &c)
    }
}

impl Clone for X509Attr {
    fn clone(&self) -> Self {
        Self {
            obj: obj::object_for(&self.oid),
            oid: self.oid.clone(),
            values: self.values.clone(),
        }
    }
}

impl Drop for X509Attr {
    fn drop(&mut self) {
        // SAFETY: owned object (table object: no effect).
        unsafe { obj::ASN1_OBJECT_free(self.obj) };
    }
}

/// `X509_ATTRIBUTE *` → `&X509Attr`.
///
/// # Safety
///
/// `p`: null or an attribute valid for `'a`.
unsafe fn attr<'a>(p: *const X509Attr) -> Option<&'a X509Attr> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { p.as_ref() }
}

/// `X509_ATTRIBUTE_free`.
///
/// # Safety
///
/// `a`: null or an owned attribute (returned by `X509_REQ_delete_attr` or
/// `X509_ATTRIBUTE_dup`), not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_ATTRIBUTE_free(a: *mut X509Attr) {
    // SAFETY: (a)–(b) `a`: null or allocated by the matching constructor and
    // not yet freed (C contract); (c) ownership handed over, not used
    // afterwards.
    ffi::guard((), || unsafe { ffi::free(a) });
}

/// `X509_ATTRIBUTE_dup`.
///
/// # Safety
///
/// `a`: null or a valid attribute.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_ATTRIBUTE_dup(a: *const X509Attr) -> *mut X509Attr {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { attr(a) }.map_or(core::ptr::null_mut(), |x| ffi::into_raw(x.clone()))
    })
}

/// `X509_ATTRIBUTE_count`.
///
/// # Safety
///
/// `a`: null or a valid attribute.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_ATTRIBUTE_count(a: *const X509Attr) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { attr(a) }.map_or(0, |x| c_int::try_from(x.values.len()).unwrap_or(c_int::MAX))
    })
}

/// `X509_ATTRIBUTE_get0_object`.
///
/// # Safety
///
/// `a`: null or a valid attribute.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_ATTRIBUTE_get0_object(a: *mut X509Attr) -> *mut AsnObject {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { attr(a) }.map_or(core::ptr::null_mut(), |x| x.obj)
    })
}

/// Value `idx` of an attribute (null out of bounds, without error).
///
/// # Safety
///
/// `a`: null or a valid attribute.
unsafe fn value_at(a: *const X509Attr, idx: c_int) -> *mut AsnType {
    // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { attr(a) }
        .and_then(|x| x.values.get(usize::try_from(idx).ok()?))
        .map_or(core::ptr::null_mut(), |v| {
            core::ptr::from_ref::<AsnType>(v).cast_mut()
        })
}

/// `X509_ATTRIBUTE_get0_type`.
///
/// # Safety
///
/// `a`: null or a valid attribute.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_ATTRIBUTE_get0_type(a: *mut X509Attr, idx: c_int) -> *mut AsnType {
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `value_at`.
    ffi::guard(core::ptr::null_mut(), || unsafe { value_at(a, idx) })
}

/// `X509_ATTRIBUTE_get0_data`: value `idx` if it has type `atrtype`
/// (`wrong type` otherwise, and for booleans and `NULL`).
///
/// # Safety
///
/// `a`: null or a valid attribute.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_ATTRIBUTE_get0_data(
    a: *mut X509Attr,
    idx: c_int,
    atrtype: c_int,
    _data: *mut c_void,
) -> *mut c_void {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `value_at`.
        let v = unsafe { value_at(a, idx) };
        // SAFETY: attribute value (or null).
        let Some(t) = (unsafe { any(v) }) else {
            return core::ptr::null_mut();
        };
        if matches!(atrtype, V_ASN1_BOOLEAN | V_ASN1_NULL) || atrtype != t.get() {
            raise!(lib::X509, X509_R_WRONG_TYPE, c"X509_ATTRIBUTE_get0_data");
            return core::ptr::null_mut();
        }
        t.ptr()
    })
}

/// `i2d_X509_ATTRIBUTE`.
///
/// # Safety
///
/// `a`: null or a valid attribute; `pp`: `i2d` conventions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn i2d_X509_ATTRIBUTE(a: *const X509Attr, pp: *mut *mut c_uchar) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        match unsafe { attr(a) }.and_then(X509Attr::der) {
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `emit_der`.
            Some(der) => unsafe { crate::pem::emit_der(&der, pp) },
            None => -1,
        }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// Every supported DER element re-encodes identically.
    #[test]
    fn values_roundtrip() {
        let cases: &[&[u8]] = &[
            &[0x01, 0x01, 0xFF],
            &[0x05, 0x00],
            &[0x06, 0x03, 0x2A, 0x03, 0x04],
            &[0x02, 0x01, 0x00],
            &[0x02, 0x02, 0x00, 0x80],
            &[0x02, 0x01, 0x80],
            &[0x0A, 0x01, 0x05],
            &[0x03, 0x02, 0x07, 0x80],
            &[0x03, 0x01, 0x00],
            &[0x0C, 0x03, b'a', b'b', b'c'],
            &[0x30, 0x03, 0x02, 0x01, 0x01],
            &[0x31, 0x00],
            &[0xA0, 0x02, 0x05, 0x00],
        ];
        for der in cases {
            let t = Reader::new(der).read_tlv().unwrap();
            let v = AsnType::from_tlv(&t).unwrap();
            assert_eq!(v.der().unwrap(), der.to_vec(), "{der:02x?}");
            assert_eq!(v.clone().der().unwrap(), der.to_vec());
        }
    }

    /// Malformed elements are rejected.
    #[test]
    fn malformed_values_refused() {
        for der in [
            &[0x01, 0x00][..],
            &[0x05, 0x01, 0x00],
            &[0x03, 0x01, 0x01],
            &[0x03, 0x02, 0x08, 0x00],
        ] {
            let t = Reader::new(der).read_tlv().unwrap();
            assert!(AsnType::from_tlv(&t).is_none(), "{der:02x?}");
        }
    }

    /// BIT STRING without known unused bits: trailing zeros stripped.
    #[test]
    fn bit_string_trailing_zeros() {
        let s = AsnString::new(asn1::V_ASN1_BIT_STRING, &[0x01, 0x80, 0x00]);
        assert_eq!(
            s.bit_string_der().unwrap(),
            vec![0x03, 0x03, 0x07, 0x01, 0x80]
        );
        let z = AsnString::new(asn1::V_ASN1_BIT_STRING, &[0x00]);
        assert_eq!(z.bit_string_der().unwrap(), vec![0x03, 0x01, 0x00]);
    }
}
