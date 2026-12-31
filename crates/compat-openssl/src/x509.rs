//! Certificates: `X509`, `X509_NAME`, `X509_EXTENSION` — reading,
//! accessors, construction of names and extensions (batch 8a),
//! checks (`X509_verify`, `X509_check_host`…), printing. ASN.1
//! strings: `crate::asn1`; modification and signing of certificates:
//! `crate::x509_set`; extensions described by text: `crate::x509v3`.
//!
//! Translation to `pki-x509`: strict DER parsing, names, extensions,
//! signature, printing (`X509_print_ex`, `X509_NAME_print_ex`) and
//! peer identity (`pki_x509::hostname`, RFC 9525).
//!
//! ## Objects
//!
//! An `X509` is reference-counted. As in OpenSSL, its fields
//! (version, serial number, names, dates, key, extensions, signature)
//! are the reference: the encoding is recomputed on every read. Its
//! sub-objects live with it (the `get0` / `get_subject_name` pointers
//! remain valid as long as the certificate is and the field is not
//! replaced). The extension flags and the fingerprint used by `X509_cmp`
//! are computed on the first read and then kept, like
//! `ossl_x509v3_cache_extensions`.
//!
//! An `X509_NAME` keeps its attributes in insertion order (printing)
//! and its DER encoding (attributes of each RDN sorted).
//!
//! ## Intended deviations
//!
//! - `X509_check_host` / `X509_check_email` never consult the subject
//!   (`commonName`, `emailAddress`): RFC 9525 §6.3; partial wildcards
//!   (`f*.example.com`) and multi-label wildcards refused (as with
//!   `X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS`).
//! - Proscribed signature algorithms (SHA-1, MD5…): `X509_verify`
//!   refuses with the policy text.

use core::ffi::{CStr, c_char, c_int, c_long, c_uchar, c_uint, c_void};
use core::sync::atomic::{AtomicU32, Ordering};

use formats_store::der::{Reader, Tag};
use formats_store::key::PublicKey;
use pki_x509::name::Name;
use pki_x509::{Certificate, display, hostname};

use crate::asn1::{self, AsnString, malloc_copy};
use crate::asn1_type::X509Algor;
use crate::bio::{Bio, bio_mut};
use crate::err::{self, lib, raise, reason};
use crate::ffi;
use crate::obj::{self, AsnObject};
use crate::pkey::{EvpPkey, from_store_public, pkey_ref};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// `X509_V_OK`.
const X509_V_OK: c_int = 0;
/// `X509_V_ERR_SUBJECT_ISSUER_MISMATCH`.
const X509_V_ERR_SUBJECT_ISSUER_MISMATCH: c_int = 29;
/// `X509_V_ERR_AKID_SKID_MISMATCH`.
const X509_V_ERR_AKID_SKID_MISMATCH: c_int = 30;
/// `X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH`.
const X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH: c_int = 31;
/// `X509_V_ERR_KEYUSAGE_NO_CERTSIGN`.
const X509_V_ERR_KEYUSAGE_NO_CERTSIGN: c_int = 32;
/// `X509_V_ERR_NO_ISSUER_PUBLIC_KEY`.
const X509_V_ERR_NO_ISSUER_PUBLIC_KEY: c_int = 24;
/// `X509_V_ERR_UNSUPPORTED_SIGNATURE_ALGORITHM`.
const X509_V_ERR_UNSUPPORTED_SIGNATURE_ALGORITHM: c_int = 76;
/// `X509_V_ERR_SIGNATURE_ALGORITHM_INCONSISTENCY`.
const X509_V_ERR_SIGNATURE_ALGORITHM_INCONSISTENCY: c_int = 78;

/// `EXFLAG_*`.
mod exflag {
    /// `EXFLAG_BCONS`.
    pub(super) const BCONS: u32 = 0x1;
    /// `EXFLAG_KUSAGE`.
    pub(super) const KUSAGE: u32 = 0x2;
    /// `EXFLAG_XKUSAGE`.
    pub(super) const XKUSAGE: u32 = 0x4;
    /// `EXFLAG_NSCERT`.
    pub(super) const NSCERT: u32 = 0x8;
    /// `EXFLAG_CA`.
    pub(super) const CA: u32 = 0x10;
    /// `EXFLAG_SI`.
    pub(super) const SI: u32 = 0x20;
    /// `EXFLAG_V1`.
    pub(super) const V1: u32 = 0x40;
    /// `EXFLAG_INVALID`.
    pub(super) const INVALID: u32 = 0x80;
    /// `EXFLAG_SET`.
    pub(super) const SET: u32 = 0x100;
    /// `EXFLAG_CRITICAL`.
    pub(super) const CRITICAL: u32 = 0x200;
    /// `EXFLAG_FRESHEST`.
    pub(super) const FRESHEST: u32 = 0x1000;
    /// `EXFLAG_SS`.
    pub(super) const SS: u32 = 0x2000;
    /// `EXFLAG_AKID_CRITICAL`.
    pub(super) const AKID_CRITICAL: u32 = 0x20000;
    /// `EXFLAG_SKID_CRITICAL`.
    pub(super) const SKID_CRITICAL: u32 = 0x40000;
    /// `EXFLAG_SAN_CRITICAL`.
    pub(super) const SAN_CRITICAL: u32 = 0x80000;
    /// `EXFLAG_NO_FINGERPRINT`.
    pub(super) const NO_FINGERPRINT: u32 = 0x100000;
}

/// Useful OpenSSL NIDs.
mod nid {
    use core::ffi::c_int;
    /// `NID_SUBJECT_KEY_ID`.
    pub(super) const SUBJECT_KEY_ID: c_int = 82;
    /// `NID_SUBJECT_ALT_NAME`.
    pub(super) const SUBJECT_ALT_NAME: c_int = 85;
    /// `NID_AUTHORITY_KEY_ID`.
    pub(super) const AUTHORITY_KEY_ID: c_int = 90;
    /// `NID_FRESHEST_CRL`.
    pub(super) const FRESHEST_CRL: c_int = 857;
    /// `NID_netscape_cert_type`.
    pub(super) const NETSCAPE_CERT_TYPE: c_int = 71;
}

/// Useful `ASN1_R_*`, `PEM_R_*`, `X509_R_*`.
const ASN1_R_WRONG_TAG: c_int = 168;
/// `ASN1_R_NESTED_ASN1_ERROR`.
const ASN1_R_NESTED_ASN1_ERROR: c_int = 266 | (0x2 << 18);
/// `ASN1_R_TOO_LONG`.
const ASN1_R_TOO_LONG: c_int = 155;
/// `ASN1_R_WRONG_PUBLIC_KEY_TYPE`.
const ASN1_R_WRONG_PUBLIC_KEY_TYPE: c_int = 200;
/// `PEM_R_NO_START_LINE`.
const PEM_R_NO_START_LINE: c_int = 108;
/// `X509_R_KEY_TYPE_MISMATCH`.
const X509_R_KEY_TYPE_MISMATCH: c_int = 115;
/// `X509_R_KEY_VALUES_MISMATCH`.
const X509_R_KEY_VALUES_MISMATCH: c_int = 116;
/// `X509_R_UNABLE_TO_GET_CERTS_PUBLIC_KEY`.
const X509_R_UNABLE_TO_GET_CERTS_PUBLIC_KEY: c_int = 108;
/// `ERR_LIB_X509`.
const LIB_X509: c_int = 11;
/// `EVP_R_DECODE_ERROR`.
const EVP_R_DECODE_ERROR: c_int = 114;

// ---------------------------------------------------------------------------
// X509_NAME
// ---------------------------------------------------------------------------

/// `X509_NAME_ENTRY`.
pub struct NameEntry {
    /// Attribute type (table object, or owned dynamic one).
    obj: *mut AsnObject,
    /// DER content of the OID.
    oid: Vec<u8>,
    /// Valeur.
    value: AsnString,
    /// RDN index (`X509_NAME_ENTRY_set`).
    set: c_int,
}

impl NameEntry {
    /// Entry of type `oid` (DER content) and value `value`.
    fn new(oid: &[u8], value: AsnString, set: c_int) -> Self {
        Self {
            obj: obj::object_for(oid),
            oid: oid.to_vec(),
            value,
            set,
        }
    }

    /// DER `AttributeTypeAndValue`; `None` if the value has no encodable
    /// universal type.
    fn atv(&self) -> Option<Vec<u8>> {
        let tag = u8::try_from(self.value.kind()).ok().filter(|t| *t < 0x1F)?;
        let mut c = asn1::tlv(0x06, &self.oid)?;
        c.extend_from_slice(&asn1::tlv(tag, self.value.bytes())?);
        asn1::tlv(0x30, &c)
    }
}

impl Clone for NameEntry {
    fn clone(&self) -> Self {
        Self::new(&self.oid, self.value.clone(), self.set)
    }
}

impl Drop for NameEntry {
    fn drop(&mut self) {
        // SAFETY: object obtained by `obj::object_for` (table or owned).
        unsafe { obj::ASN1_OBJECT_free(self.obj) };
    }
}

/// `X509_NAME`: attributes (boxed: the pointers returned by
/// `X509_NAME_get_entry` survive additions) and encoding, recomputed on
/// every modification.
#[derive(Clone)]
pub struct X509Name {
    /// Complete DER encoding (attributes of each RDN sorted).
    der: Vec<u8>,
    /// Same name, attributes in entry order: printing
    /// (`X509_NAME_oneline`, `X509_NAME_print_ex`), like OpenSSL.
    view: Vec<u8>,
    /// Attributes, in encoding order. Boxed: the caller keeps pointers
    /// to the entries during additions.
    #[allow(clippy::vec_box)]
    entries: Vec<Box<NameEntry>>,
}

impl X509Name {
    /// New `X509_NAME *` from a DER `Name` (null if it does not parse).
    pub(crate) fn from_der_raw(der: &[u8]) -> *mut Self {
        Name::parse(der).map_or(core::ptr::null_mut(), |n| ffi::into_raw(Self::new(&n)))
    }

    /// Builds from a parsed name.
    fn new(n: &Name<'_>) -> Self {
        let mut entries = Vec::new();
        for (i, rdn) in n.rdns.iter().enumerate() {
            for a in &rdn.attrs {
                entries.push(Box::new(NameEntry::new(
                    a.oid.as_bytes(),
                    AsnString::from_tlv(&a.value),
                    c_int::try_from(i).unwrap_or(c_int::MAX),
                )));
            }
        }
        Self {
            der: n.raw.to_vec(),
            view: n.raw.to_vec(),
            entries,
        }
    }

    /// Builds from a parsed name (requests, batch 8b).
    pub(crate) fn from_name(n: &Name<'_>) -> Self {
        Self::new(n)
    }

    /// Empty name (`X509_NAME_new`).
    pub(crate) fn empty() -> Self {
        Self {
            der: vec![0x30, 0x00],
            view: vec![0x30, 0x00],
            entries: Vec::new(),
        }
    }

    /// Parsed name, attributes in entry order (printing).
    fn parsed(&self) -> Option<Name<'_>> {
        Name::parse(&self.view).ok()
    }

    /// Parsed name in its DER form (comparison, hash).
    pub(crate) fn parsed_der(&self) -> Option<Name<'_>> {
        Name::parse(&self.der).ok()
    }

    /// DER encoding.
    pub(crate) fn der(&self) -> &[u8] {
        &self.der
    }

    /// Recomputes the encoding: one RDN per consecutive `set` value,
    /// attributes of each RDN sorted (DER SET OF, like `x509_name_encode`).
    fn reencode(&mut self) {
        let mut rdns: Vec<Vec<Vec<u8>>> = Vec::new();
        let mut last = None;
        for e in &self.entries {
            let atv = e.atv().unwrap_or_default();
            match rdns.last_mut() {
                Some(r) if last == Some(e.set) => r.push(atv),
                _ => rdns.push(vec![atv]),
            }
            last = Some(e.set);
        }
        let (mut seq, mut view) = (Vec::new(), Vec::new());
        for mut r in rdns {
            view.extend_from_slice(&asn1::tlv(0x31, &r.concat()).unwrap_or_default());
            r.sort_unstable();
            seq.extend_from_slice(&asn1::tlv(0x31, &r.concat()).unwrap_or_default());
        }
        self.der = asn1::tlv(0x30, &seq).unwrap_or_else(|| vec![0x30, 0x00]);
        self.view = asn1::tlv(0x30, &view).unwrap_or_else(|| vec![0x30, 0x00]);
    }
}

/// `X509_NAME *` → `&X509Name`.
///
/// # Safety
///
/// `p`: null or valid name during `'a`.
unsafe fn name<'a>(p: *const X509Name) -> Option<&'a X509Name> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { p.as_ref() }
}

/// `X509_NAME_entry_count`.
///
/// # Safety
///
/// `n`: null or valid `X509_NAME`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_NAME_entry_count(n: *const X509Name) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `name`.
        unsafe { name(n) }.map_or(0, |n| c_int::try_from(n.entries.len()).unwrap_or(0))
    })
}

/// `X509_NAME_get_entry` (null out of bounds).
///
/// # Safety
///
/// `n`: null or valid `X509_NAME`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_NAME_get_entry(n: *const X509Name, loc: c_int) -> *mut NameEntry {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `name`.
        let Some(n) = (unsafe { name(n) }) else {
            return core::ptr::null_mut();
        };
        usize::try_from(loc)
            .ok()
            .and_then(|i| n.entries.get(i))
            .map_or(core::ptr::null_mut(), |e| {
                core::ptr::from_ref::<NameEntry>(e).cast_mut()
            })
    })
}

/// `X509_NAME_ENTRY_get_object`.
///
/// # Safety
///
/// `ne`: null or valid entry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_NAME_ENTRY_get_object(ne: *const NameEntry) -> *mut AsnObject {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `ne`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ne.as_ref() }.map_or(core::ptr::null_mut(), |e| e.obj)
    })
}

/// `X509_NAME_ENTRY_get_data`.
///
/// # Safety
///
/// `ne`: null or valid entry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_NAME_ENTRY_get_data(ne: *const NameEntry) -> *mut AsnString {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `ne`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ne.as_ref() }.map_or(core::ptr::null_mut(), |e| {
            core::ptr::from_ref(&e.value).cast_mut()
        })
    })
}

/// `X509_NAME_ENTRY_set`: RDN index.
///
/// # Safety
///
/// `ne`: valid entry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_NAME_ENTRY_set(ne: *const NameEntry) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `ne`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ne.as_ref() }.map_or(0, |e| e.set)
    })
}

/// `X509_NAME_get_index_by_NID`: next index after `lastpos`, -1 if there
/// are no more, -2 for a NID without an OID.
///
/// # Safety
///
/// `n`: null or valid `X509_NAME`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_NAME_get_index_by_NID(
    n: *const X509Name,
    nid: c_int,
    lastpos: c_int,
) -> c_int {
    ffi::guard(-2, || {
        let o = obj::OBJ_nid2obj(nid);
        if o.is_null() {
            return -2;
        }
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `name`.
        let Some(n) = (unsafe { name(n) }) else {
            return -1;
        };
        let start = usize::try_from(lastpos.saturating_add(1)).unwrap_or(0);
        n.entries
            .iter()
            .enumerate()
            .skip(start)
            // SAFETY: valid objects (table or owned).
            .find(|(_, e)| unsafe { obj::OBJ_cmp(e.obj, o) } == 0)
            .map_or(-1, |(i, _)| c_int::try_from(i).unwrap_or(-1))
    })
}

/// `X509_NAME_get_text_by_NID`: raw value of the first attribute, truncated
/// to `len - 1` bytes; length or -1.
///
/// # Safety
///
/// `n`: null or valid `X509_NAME`; `buf`: null or `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_NAME_get_text_by_NID(
    n: *const X509Name,
    nid: c_int,
    buf: *mut c_char,
    len: c_int,
) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `X509_NAME_get_index_by_NID`.
        let i = unsafe { X509_NAME_get_index_by_NID(n, nid, -1) };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `X509_NAME_get_entry`.
        let e = unsafe { X509_NAME_get_entry(n, i) };
        // SAFETY: valid or null entry.
        let Some(e) = (unsafe { e.as_ref() }) else {
            return -1;
        };
        let data = e.value.bytes();
        if buf.is_null() {
            return c_int::try_from(data.len()).unwrap_or(-1);
        }
        let Ok(cap) = usize::try_from(len) else {
            return -1;
        };
        if cap == 0 {
            return 0;
        }
        let n = data.len().min(cap - 1);
        let mut out = data.get(..n).unwrap_or_default().to_vec();
        out.push(0);
        // SAFETY: `n + 1 ≤ len` bytes (contract).
        unsafe { ffi::write(buf.cast(), &out) };
        c_int::try_from(n).unwrap_or(-1)
    })
}

/// `X509_NAME_oneline`: `/C=FR/O=…`; `buf` null: allocated (`OPENSSL_free`).
///
/// # Safety
///
/// `a`: null or valid `X509_NAME`; `buf`: null or `size` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_NAME_oneline(
    a: *const X509Name,
    buf: *mut c_char,
    size: c_int,
) -> *mut c_char {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `name`.
        let parts = match unsafe { name(a) } {
            None => vec![b"NO X509_NAME".to_vec()],
            Some(n) => n
                .parsed()
                .map_or_else(Vec::new, |p| display::name_oneline_parts(&p)),
        };
        if buf.is_null() {
            return malloc_copy(&parts.concat()).cast();
        }
        let Ok(cap) = usize::try_from(size) else {
            return core::ptr::null_mut();
        };
        if cap == 0 {
            return core::ptr::null_mut();
        }
        // Whole attributes only, within `size - 1` bytes.
        let mut out = Vec::new();
        for p in &parts {
            if out.len() + p.len() > cap - 1 {
                break;
            }
            out.extend_from_slice(p);
        }
        out.push(0);
        // SAFETY: `n + 1 ≤ size` bytes (contract).
        unsafe { ffi::write(buf.cast(), &out) };
        buf
    })
}

/// `X509_NAME_print_ex`: number of bytes written, -1 on failure.
///
/// # Safety
///
/// `out`: live BIO; `nm`: valid `X509_NAME`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_NAME_print_ex(
    out: *mut Bio,
    nm: *const X509Name,
    indent: c_int,
    flags: c_ulong_t,
) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `name`.
        let Some(p) = (unsafe { name(nm) }).and_then(X509Name::parsed) else {
            return -1;
        };
        let fl = u32::try_from(flags & 0xFFFF_FFFF).unwrap_or(0);
        let Ok(text) = display::name_print_ex(&p, usize::try_from(indent).unwrap_or(0), fl) else {
            return -1;
        };
        // SAFETY: (a) `out`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let written = unsafe { bio_mut(out) }.is_some_and(|b| b.write_all(&text));
        match (written, flags) {
            (false, _) => -1,
            // `XN_FLAG_COMPAT`: `X509_NAME_print`, which returns 1.
            (true, 0) => 1,
            (true, _) => c_int::try_from(text.len()).unwrap_or(-1),
        }
    })
}

/// C `unsigned long`.
#[allow(non_camel_case_types)]
type c_ulong_t = core::ffi::c_ulong;

/// `X509_NAME_cmp`: difference of the canonical forms (length, then
/// bytes), like OpenSSL.
///
/// # Safety
///
/// `a`, `b`: null or valid `X509_NAME`s.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_NAME_cmp(a: *const X509Name, b: *const X509Name) -> c_int {
    ffi::guard(-2, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `name`, `name`.
        let (x, y) = (unsafe { name(a) }, unsafe { name(b) });
        let (x, y) = match (x, y) {
            (None, None) => return 0,
            (None, _) => return -1,
            (_, None) => return 1,
            (Some(x), Some(y)) => (x, y),
        };
        let canon = |n: &X509Name| {
            n.parsed_der()
                .and_then(|p| display::name_canonical(&p).ok())
        };
        let (Some(cx), Some(cy)) = (canon(x), canon(y)) else {
            return -2;
        };
        if cx.len() != cy.len() {
            return if cx.len() < cy.len() { -1 } else { 1 };
        }
        match cx.cmp(&cy) {
            core::cmp::Ordering::Less => -1,
            core::cmp::Ordering::Equal => 0,
            core::cmp::Ordering::Greater => 1,
        }
    })
}

/// `X509_NAME_hash_ex` (`CApath` identifier, truncated SHA-1, §1.11).
///
/// # Safety
///
/// `x`: valid `X509_NAME`; `ok`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_NAME_hash_ex(
    x: *const X509Name,
    _libctx: *mut c_void,
    _propq: *const c_char,
    ok: *mut c_int,
) -> core::ffi::c_ulong {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `name`.
        let h = unsafe { name(x) }
            .and_then(X509Name::parsed_der)
            .and_then(|p| display::name_hash(&p).ok());
        // SAFETY: null or writable (contract).
        unsafe { ffi::set(ok, c_int::from(h.is_some())) };
        core::ffi::c_ulong::from(h.unwrap_or(0))
    })
}

/// `X509_NAME_dup`.
///
/// # Safety
///
/// `x`: null or valid `X509_NAME`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_NAME_dup(x: *const X509Name) -> *mut X509Name {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `name`.
        unsafe { name(x) }.map_or(core::ptr::null_mut(), |n| ffi::into_raw(n.clone()))
    })
}

/// `X509_NAME_free` (names obtained by `X509_NAME_dup` / `d2i_X509_NAME`
/// only; those of a certificate belong to it).
///
/// # Safety
///
/// `x`: null or name owned by the caller.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_NAME_free(x: *mut X509Name) {
    // SAFETY: (a)–(b) `x`: null or allocated by the matching constructor and
    // not yet freed (C contract); (c) ownership handed over, not used
    // afterwards.
    ffi::guard((), || unsafe { ffi::free(x) });
}

/// `i2d_X509_NAME`.
///
/// # Safety
///
/// `a`: null or valid `X509_NAME`; `pp`: `i2d` conventions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn i2d_X509_NAME(a: *const X509Name, pp: *mut *mut c_uchar) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `name`.
        match unsafe { name(a) } {
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `emit_der`.
            Some(n) => unsafe { crate::pem::emit_der(&n.der, pp) },
            None => -1,
        }
    })
}

/// `d2i_X509_NAME`.
///
/// # Safety
///
/// `a`: null or writable (`*a` null or owned name, freed); `pp`:
/// buffer readable over `length` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn d2i_X509_NAME(
    a: *mut *mut X509Name,
    pp: *mut *const c_uchar,
    length: c_long,
) -> *mut X509Name {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `pp`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(data) = (unsafe { d2i_input(pp, length) }) else {
            return core::ptr::null_mut();
        };
        let mut r = Reader::new(data);
        let Ok(t) = r.read_tlv() else {
            asn1_error(c"X509_NAME");
            return core::ptr::null_mut();
        };
        let Ok(n) = Name::parse(t.raw) else {
            asn1_error(c"X509_NAME");
            return core::ptr::null_mut();
        };
        let obj = ffi::into_raw(X509Name::new(&n));
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `d2i_output`.
        unsafe { d2i_output(a, pp, obj, t.raw.len(), free_name) };
        obj
    })
}

// ---------------------------------------------------------------------------
// X509_NAME: construction (batch 8a)
// ---------------------------------------------------------------------------

/// `MBSTRING_FLAG`.
const MBSTRING_FLAG: c_int = 0x1000;
/// `MBSTRING_UTF8`.
const MBSTRING_UTF8: c_int = MBSTRING_FLAG;
/// `MBSTRING_ASC`.
const MBSTRING_ASC: c_int = MBSTRING_FLAG | 1;
/// `MBSTRING_BMP`.
const MBSTRING_BMP: c_int = MBSTRING_FLAG | 2;
/// `MBSTRING_UNIV`.
const MBSTRING_UNIV: c_int = MBSTRING_FLAG | 4;
/// `V_ASN1_APP_CHOOSE`.
const V_ASN1_APP_CHOOSE: c_int = -2;
/// `V_ASN1_UNDEF`.
const V_ASN1_UNDEF: c_int = -1;
/// `X509_R_INVALID_FIELD_NAME`.
const X509_R_INVALID_FIELD_NAME: c_int = 119;
/// `X509_R_UNKNOWN_NID`.
const X509_R_UNKNOWN_NID: c_int = 109;

/// `X509_NAME *` → `&mut X509Name`.
///
/// # Safety
///
/// `p`: null or valid, exclusive name during `'a`.
unsafe fn name_mut<'a>(p: *mut X509Name) -> Option<&'a mut X509Name> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    unsafe { ffi::handle_mut(p) }
}

/// `X509_NAME_new`.
#[unsafe(no_mangle)]
pub extern "C" fn X509_NAME_new() -> *mut X509Name {
    ffi::guard(core::ptr::null_mut(), || ffi::into_raw(X509Name::empty()))
}

/// Characters of a text according to its `MBSTRING_*` format, with the
/// errors of `ASN1_mbstring_ncopy`.
fn decode_mbstring(input: &[u8], inform: c_int) -> Option<String> {
    let func = c"ASN1_mbstring_ncopy";
    match inform {
        MBSTRING_ASC => Some(input.iter().map(|&b| char::from(b)).collect()),
        MBSTRING_UTF8 => {
            let s = core::str::from_utf8(input).ok();
            if s.is_none() {
                raise!(lib::ASN1, asn1::r::INVALID_UTF8STRING, func);
            }
            s.map(str::to_owned)
        }
        MBSTRING_BMP => {
            if !input.len().is_multiple_of(2) {
                raise!(lib::ASN1, asn1::r::INVALID_BMPSTRING_LENGTH, func);
                return None;
            }
            let s: Option<String> = input
                .chunks(2)
                .map(|c| {
                    let v = u32::from(c.first().copied().unwrap_or(0)) << 8
                        | u32::from(c.get(1).copied().unwrap_or(0));
                    char::from_u32(v)
                })
                .collect();
            if s.is_none() {
                raise!(lib::ASN1, asn1::r::ILLEGAL_CHARACTERS, func);
            }
            s
        }
        MBSTRING_UNIV => {
            if !input.len().is_multiple_of(4) {
                raise!(lib::ASN1, asn1::r::INVALID_UNIVERSALSTRING_LENGTH, func);
                return None;
            }
            let s: Option<String> = input
                .chunks(4)
                .map(|c| {
                    let b = <[u8; 4]>::try_from(c).ok()?;
                    char::from_u32(u32::from_be_bytes(b))
                })
                .collect();
            if s.is_none() {
                raise!(lib::ASN1, asn1::r::ILLEGAL_CHARACTERS, func);
            }
            s
        }
        _ => {
            raise!(lib::ASN1, asn1::r::UNKNOWN_FORMAT, func);
            None
        }
    }
}

/// `ASN1_STRING_set_by_NID` (global `utf8only` mask): value of an
/// attribute of type `oid` given in format `inform`.
fn string_by_oid(oid: &[u8], input: &[u8], inform: c_int) -> Option<AsnString> {
    let func = c"ASN1_mbstring_ncopy";
    let text = decode_mbstring(input, inform)?;
    let o = formats_store::oid::ObjectIdentifier::from_content(oid).ok()?;
    let (min, max) = pki_x509::name::attribute_limits(o);
    let nchar = text.chars().count();
    if usize::try_from(min).is_ok_and(|m| m > 0 && nchar < m) {
        raise!(
            lib::ASN1,
            asn1::r::STRING_TOO_SHORT,
            func,
            &format!("minsize={min}")
        );
        return None;
    }
    if usize::try_from(max).is_ok_and(|m| m > 0 && nchar > m) {
        raise!(
            lib::ASN1,
            asn1::r::STRING_TOO_LONG,
            func,
            &format!("maxsize={max}")
        );
        return None;
    }
    let der = match pki_x509::name::encode_attribute_value(o, &text, Default::default()) {
        Ok(d) => d,
        Err(_) => {
            raise!(lib::ASN1, asn1::r::ILLEGAL_CHARACTERS, func);
            return None;
        }
    };
    let t = Reader::new(&der).read_tlv().ok()?;
    Some(AsnString::from_tlv(&t))
}

/// `ASN1_PRINTABLE_type`: `PrintableString`, `IA5String` or
/// `T61String` depending on the characters.
fn printable_type(v: &[u8]) -> c_int {
    let printable = |c: u8| c.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&c);
    if v.iter().any(|&c| c & 0x80 != 0) {
        20
    } else if v.iter().all(|&c| printable(c)) {
        19
    } else {
        22
    }
}

/// `X509_NAME_ENTRY_set_data` on a Rust entry.
///
/// # Safety
///
/// `bytes`: null (if `len` is 0) or readable over `len` bytes (C string
/// if `len < 0`).
unsafe fn entry_set_data(
    e: &mut NameEntry,
    kind: c_int,
    bytes: *const c_uchar,
    len: c_int,
) -> bool {
    if bytes.is_null() && len != 0 {
        return false;
    }
    let input = if len < 0 {
        // SAFETY: C string (contract), bounded.
        unsafe { ffi::cstr_bounded(bytes.cast(), 1 << 20) }
    } else {
        // SAFETY: readable over `len` bytes (contract).
        unsafe { ffi::bytes_int(bytes, len) }
    };
    let Some(input) = input else { return false };
    if kind > 0 && kind & MBSTRING_FLAG != 0 {
        let Some(v) = string_by_oid(&e.oid, input, kind) else {
            return false;
        };
        e.value = v;
        return true;
    }
    let k = match kind {
        V_ASN1_UNDEF => e.value.kind(),
        V_ASN1_APP_CHOOSE => printable_type(input),
        k => k,
    };
    e.value = AsnString::new(k, input);
    true
}

/// `X509_NAME_ENTRY_create_by_OBJ` on an OID (DER content).
///
/// # Safety
///
/// See [`entry_set_data`].
unsafe fn entry_create(
    oid: &[u8],
    kind: c_int,
    bytes: *const c_uchar,
    len: c_int,
) -> Option<NameEntry> {
    let mut e = NameEntry::new(oid, AsnString::new(V_ASN1_UNDEF, &[]), 0);
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `entry_set_data`.
    unsafe { entry_set_data(&mut e, kind, bytes, len) }.then_some(e)
}

/// Output of an `X509_NAME_ENTRY_create_by_*`: `*ne` reused if it is
/// provided, otherwise a new entry.
///
/// # Safety
///
/// `ne`: null or writable (`*ne` null or valid entry).
unsafe fn entry_output(ne: *mut *mut NameEntry, e: Option<NameEntry>) -> *mut NameEntry {
    let Some(e) = e else {
        return core::ptr::null_mut();
    };
    if !ne.is_null() {
        // SAFETY: writable (contract).
        let cur = unsafe { ne.read() };
        // SAFETY: valid entry from the caller (contract).
        if let Some(old) = unsafe { ffi::handle_mut(cur) } {
            *old = e;
            return cur;
        }
        let p = ffi::into_raw(e);
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `ne.write`.
        unsafe { ne.write(p) };
        return p;
    }
    ffi::into_raw(e)
}

/// `X509_NAME_ENTRY_create_by_OBJ`.
///
/// # Safety
///
/// `ne`: null or writable; `obj`: valid object; `bytes`: see
/// [`X509_NAME_ENTRY_set_data`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_NAME_ENTRY_create_by_OBJ(
    ne: *mut *mut NameEntry,
    o: *const AsnObject,
    kind: c_int,
    bytes: *const c_uchar,
    len: c_int,
) -> *mut NameEntry {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `der_of`.
        let Some(oid) = (unsafe { obj::der_of(o) }) else {
            raise!(
                lib::X509,
                reason::PASSED_NULL_PARAMETER,
                c"X509_NAME_ENTRY_set_object"
            );
            return core::ptr::null_mut();
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `entry_create`.
        let e = unsafe { entry_create(&oid, kind, bytes, len) };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `entry_output`.
        unsafe { entry_output(ne, e) }
    })
}

/// `X509_NAME_ENTRY_create_by_NID`.
///
/// # Safety
///
/// See [`X509_NAME_ENTRY_create_by_OBJ`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_NAME_ENTRY_create_by_NID(
    ne: *mut *mut NameEntry,
    nid: c_int,
    kind: c_int,
    bytes: *const c_uchar,
    len: c_int,
) -> *mut NameEntry {
    ffi::guard(core::ptr::null_mut(), || {
        let o = obj::OBJ_nid2obj(nid);
        if o.is_null() {
            raise!(
                lib::X509,
                X509_R_UNKNOWN_NID,
                c"X509_NAME_ENTRY_create_by_NID"
            );
            return core::ptr::null_mut();
        }
        // SAFETY: table object; contract forwarded.
        unsafe { X509_NAME_ENTRY_create_by_OBJ(ne, o, kind, bytes, len) }
    })
}

/// `X509_NAME_ENTRY_create_by_txt` (short name, long name or dotted form).
///
/// # Safety
///
/// `field`: C string; see [`X509_NAME_ENTRY_create_by_OBJ`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_NAME_ENTRY_create_by_txt(
    ne: *mut *mut NameEntry,
    field: *const c_char,
    kind: c_int,
    bytes: *const c_uchar,
    len: c_int,
) -> *mut NameEntry {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: C string (contract).
        let o = unsafe { obj::OBJ_txt2obj(field, 0) };
        if o.is_null() {
            // SAFETY: (a)–(b) `field`: null (refused) or a NUL-terminated C
            // string (C contract), read at most up to the `ffi` bound; (c) read
            // only during the call.
            let f = unsafe { ffi::cstr(field) }.map(String::from_utf8_lossy);
            raise!(
                lib::X509,
                X509_R_INVALID_FIELD_NAME,
                c"X509_NAME_ENTRY_create_by_txt",
                &format!("name={}", f.unwrap_or_default())
            );
            return core::ptr::null_mut();
        }
        // SAFETY: object obtained above; contract forwarded.
        let r = unsafe { X509_NAME_ENTRY_create_by_OBJ(ne, o, kind, bytes, len) };
        // SAFETY: object obtained above, freed once.
        unsafe { obj::ASN1_OBJECT_free(o) };
        r
    })
}

/// `X509_NAME_ENTRY_set_data`.
///
/// # Safety
///
/// `ne`: valid, exclusive entry; `bytes`: null (if `len` is 0) or
/// readable over `len` bytes (C string if `len < 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_NAME_ENTRY_set_data(
    ne: *mut NameEntry,
    kind: c_int,
    bytes: *const c_uchar,
    len: c_int,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ne`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(e) = (unsafe { ffi::handle_mut(ne) }) else {
            return 0;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `entry_set_data`.
        c_int::from(unsafe { entry_set_data(e, kind, bytes, len) })
    })
}

/// `X509_NAME_ENTRY_set_object`.
///
/// # Safety
///
/// `ne`: valid, exclusive entry; `o`: valid object.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_NAME_ENTRY_set_object(
    ne: *mut NameEntry,
    o: *const AsnObject,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `handle_mut`, `der_of`.
        let (Some(e), Some(oid)) = (unsafe { ffi::handle_mut(ne) }, unsafe { obj::der_of(o) })
        else {
            raise!(
                lib::X509,
                reason::PASSED_NULL_PARAMETER,
                c"X509_NAME_ENTRY_set_object"
            );
            return 0;
        };
        *e = NameEntry::new(&oid, e.value.clone(), e.set);
        1
    })
}

/// `X509_NAME_ENTRY_dup`.
///
/// # Safety
///
/// `ne`: null or valid entry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_NAME_ENTRY_dup(ne: *const NameEntry) -> *mut NameEntry {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `ne`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ne.as_ref() }.map_or(core::ptr::null_mut(), |e| ffi::into_raw(e.clone()))
    })
}

/// `X509_NAME_ENTRY_free` (entries owned by the caller only).
///
/// # Safety
///
/// `ne`: null or owned entry, no longer used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_NAME_ENTRY_free(ne: *mut NameEntry) {
    // SAFETY: (a)–(b) `ne`: null or allocated by the matching constructor and
    // not yet freed (C contract); (c) ownership handed over, not used
    // afterwards.
    ffi::guard((), || unsafe { ffi::free(ne) });
}

/// `X509_NAME_add_entry` (copy of `ne`): `loc` out of bounds: at the end;
/// `set` -1: previous RDN, 0: new RDN, 1: RDN of the replaced
/// entry (OpenSSL's `X509_NAME_add_entry`).
///
/// # Safety
///
/// `n`: valid, exclusive name; `ne`: valid entry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_NAME_add_entry(
    n: *mut X509Name,
    ne: *const NameEntry,
    loc: c_int,
    set: c_int,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `name_mut`, `ne.as_ref`.
        let (Some(name), Some(e)) = (unsafe { name_mut(n) }, unsafe { ne.as_ref() }) else {
            return 0;
        };
        let count = name.entries.len();
        let loc = usize::try_from(loc).map_or(count, |l| l.min(count));
        let set_at = |i: usize| name.entries.get(i).map_or(0, |x| x.set);
        let mut inc = set == 0;
        let new_set = if set == -1 {
            if loc == 0 {
                inc = true;
                0
            } else {
                set_at(loc - 1)
            }
        } else if loc >= count {
            if loc == 0 { 0 } else { set_at(loc - 1) + 1 }
        } else {
            set_at(loc)
        };
        let mut copy = e.clone();
        copy.set = new_set;
        name.entries.insert(loc, Box::new(copy));
        if inc {
            for x in name.entries.iter_mut().skip(loc + 1) {
                x.set += 1;
            }
        }
        name.reencode();
        1
    })
}

/// Declares `X509_NAME_add_entry_by_{OBJ,NID,txt}`.
macro_rules! add_entry_by {
    ($($name:ident($key:ident: $t:ty) => $create:ident;)+) => {$(
        #[doc = concat!("`", stringify!($name), "`.")]
        ///
        /// # Safety
        ///
        /// `n`: valid, exclusive name; other arguments: see the
        /// corresponding entry creation.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(
            n: *mut X509Name,
            $key: $t,
            kind: c_int,
            bytes: *const c_uchar,
            len: c_int,
            loc: c_int,
            set: c_int,
        ) -> c_int {
            ffi::guard(0, || {
                // SAFETY: (a)–(c) the pointer arguments come unchanged from
                // this function's caller: its `# Safety` contract (pointers
                // null or valid for their lengths, exclusive access for the
                // call) covers that of `$create`.
                let e = unsafe { $create(core::ptr::null_mut(), $key, kind, bytes, len) };
                if e.is_null() {
                    return 0;
                }
                // SAFETY: entry created above; contract forwarded.
                let r = unsafe { X509_NAME_add_entry(n, e, loc, set) };
                // SAFETY: entry created above, freed once.
                unsafe { X509_NAME_ENTRY_free(e) };
                r
            })
        }
    )+};
}

add_entry_by! {
    X509_NAME_add_entry_by_OBJ(o: *const AsnObject) => X509_NAME_ENTRY_create_by_OBJ;
    X509_NAME_add_entry_by_NID(nid: c_int) => X509_NAME_ENTRY_create_by_NID;
    X509_NAME_add_entry_by_txt(field: *const c_char) => X509_NAME_ENTRY_create_by_txt;
}

/// `X509_NAME_delete_entry`: removed entry (to be freed by the caller),
/// RDN indexes stitched back like OpenSSL.
///
/// # Safety
///
/// `n`: valid, exclusive name.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_NAME_delete_entry(n: *mut X509Name, loc: c_int) -> *mut NameEntry {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `n`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(name) = (unsafe { name_mut(n) }) else {
            return core::ptr::null_mut();
        };
        let Some(i) = usize::try_from(loc)
            .ok()
            .filter(|&i| i < name.entries.len())
        else {
            return core::ptr::null_mut();
        };
        let ret = name.entries.remove(i);
        let count = name.entries.len();
        if i < count {
            let prev = if i == 0 {
                ret.set - 1
            } else {
                name.entries.get(i - 1).map_or(0, |x| x.set)
            };
            let next = name.entries.get(i).map_or(0, |x| x.set);
            if prev + 1 < next {
                for x in name.entries.iter_mut().skip(i) {
                    x.set -= 1;
                }
            }
        }
        name.reencode();
        Box::into_raw(ret)
    })
}

// ---------------------------------------------------------------------------
// X509_EXTENSION
// ---------------------------------------------------------------------------

/// `X509_EXTENSION`.
pub struct X509Ext {
    /// Type.
    obj: *mut AsnObject,
    /// DER content of the OID.
    oid: Vec<u8>,
    /// Critique.
    critical: bool,
    /// Not critical, read with an explicit `FALSE` (OpenSSL's
    /// `ASN1_BOOLEAN` 0 as opposed to the absent -1): re-encoded as read so
    /// that `i2d_X509` gives back the bytes of `d2i_X509` and the signature
    /// still covers them.
    explicit_false: bool,
    /// Valeur (`OCTET STRING`).
    value: AsnString,
    /// NID (0 if unknown).
    nid: c_int,
}

impl X509Ext {
    /// Extension of type `oid` (DER content).
    pub(crate) fn new(oid: &[u8], critical: bool, value: &[u8]) -> Self {
        Self {
            obj: obj::object_for(oid),
            oid: oid.to_vec(),
            critical,
            explicit_false: false,
            value: AsnString::new(asn1::V_ASN1_OCTET_STRING, value),
            nid: obj::nid_of_der(oid),
        }
    }

    /// Extension read from DER, encoding of `critical` included.
    pub(crate) fn from_parsed(e: &pki_x509::extension::Extension<'_>) -> Self {
        let mut x = Self::new(e.oid.as_bytes(), e.critical, e.value);
        x.explicit_false = e.explicit_false && !e.critical;
        x
    }

    /// DER encoding (`Extension`).
    pub(crate) fn der(&self) -> Option<Vec<u8>> {
        let mut c = asn1::tlv(0x06, &self.oid)?;
        if self.critical {
            c.extend_from_slice(&[0x01, 0x01, 0xFF]);
        } else if self.explicit_false {
            c.extend_from_slice(&[0x01, 0x01, 0x00]);
        }
        c.extend_from_slice(&asn1::tlv(0x04, self.value.bytes())?);
        asn1::tlv(0x30, &c)
    }

    /// Valeur.
    pub(crate) fn value(&self) -> &[u8] {
        self.value.bytes()
    }

    /// NID.
    pub(crate) const fn nid(&self) -> c_int {
        self.nid
    }

    /// DER content of the OID.
    pub(crate) fn oid(&self) -> &[u8] {
        &self.oid
    }

    /// Critique.
    pub(crate) const fn critical(&self) -> bool {
        self.critical
    }

    /// Empty extension discarded (`ossl_ignored_x509_extension`): SKID or
    /// AKID with value `04 00` / `30 00` (`= none`).
    pub(crate) fn is_empty_keyid(&self) -> bool {
        matches!(self.value(), [0x04 | 0x30, 0x00])
            && matches!(self.nid, nid::SUBJECT_KEY_ID | nid::AUTHORITY_KEY_ID)
    }
}

impl Clone for X509Ext {
    fn clone(&self) -> Self {
        let mut x = Self::new(&self.oid, self.critical, self.value.bytes());
        x.explicit_false = self.explicit_false;
        x
    }
}

impl Drop for X509Ext {
    fn drop(&mut self) {
        // SAFETY: object obtained by `obj::object_for`.
        unsafe { obj::ASN1_OBJECT_free(self.obj) };
    }
}

/// `X509_EXTENSION_get_object`.
///
/// # Safety
///
/// `ex`: null or valid extension.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_EXTENSION_get_object(ex: *const X509Ext) -> *mut AsnObject {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `ex`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ex.as_ref() }.map_or(core::ptr::null_mut(), |e| e.obj)
    })
}

/// `X509_EXTENSION_get_critical`.
///
/// # Safety
///
/// `ex`: null or valid extension.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_EXTENSION_get_critical(ex: *const X509Ext) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `ex`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ex.as_ref() }.map_or(0, |e| c_int::from(e.critical))
    })
}

/// `X509_EXTENSION_get_data`.
///
/// # Safety
///
/// `ex`: null or valid extension.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_EXTENSION_get_data(ex: *const X509Ext) -> *mut AsnString {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `ex`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ex.as_ref() }.map_or(core::ptr::null_mut(), |e| {
            core::ptr::from_ref(&e.value).cast_mut()
        })
    })
}

/// `X509_EXTENSION_set_critical`.
///
/// # Safety
///
/// `ex`: valid, exclusive extension.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_EXTENSION_set_critical(ex: *mut X509Ext, crit: c_int) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `ex`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        unsafe { ffi::handle_mut(ex) }.map_or(0, |e| {
            // OpenSSL: 0xFF or -1 (absent), never an explicit `FALSE`.
            e.critical = crit != 0;
            e.explicit_false = false;
            1
        })
    })
}

/// `X509_EXTENSION_set_data` (copy of the value).
///
/// # Safety
///
/// `ex`: valid, exclusive extension; `data`: valid string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_EXTENSION_set_data(
    ex: *mut X509Ext,
    data: *const AsnString,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `handle_mut`, `string`.
        let (Some(e), Some(d)) = (unsafe { ffi::handle_mut(ex) }, unsafe {
            asn1::string(data)
        }) else {
            return 0;
        };
        e.value = AsnString::new(asn1::V_ASN1_OCTET_STRING, d.bytes());
        1
    })
}

/// `X509_EXTENSION_set_object`.
///
/// # Safety
///
/// `ex`: valid, exclusive extension; `o`: valid object.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_EXTENSION_set_object(ex: *mut X509Ext, o: *const AsnObject) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `handle_mut`, `der_of`.
        let (Some(e), Some(oid)) = (unsafe { ffi::handle_mut(ex) }, unsafe { obj::der_of(o) })
        else {
            return 0;
        };
        let explicit_false = e.explicit_false;
        *e = X509Ext::new(&oid, e.critical, e.value.bytes());
        e.explicit_false = explicit_false;
        1
    })
}

/// Output of an `X509_EXTENSION_create_by_*` (`*ex` reused if it is
/// provided).
///
/// # Safety
///
/// `ex`: null or writable (`*ex` null or valid extension).
unsafe fn ext_output(ex: *mut *mut X509Ext, e: X509Ext) -> *mut X509Ext {
    if ex.is_null() {
        return ffi::into_raw(e);
    }
    // SAFETY: writable (contract).
    let cur = unsafe { ex.read() };
    // SAFETY: valid extension from the caller (contract).
    if let Some(old) = unsafe { ffi::handle_mut(cur) } {
        *old = e;
        return cur;
    }
    let p = ffi::into_raw(e);
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `ex.write`.
    unsafe { ex.write(p) };
    p
}

/// `X509_EXTENSION_create_by_OBJ`.
///
/// # Safety
///
/// `ex`: null or writable; `o`: valid object; `data`: valid
/// string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_EXTENSION_create_by_OBJ(
    ex: *mut *mut X509Ext,
    o: *const AsnObject,
    crit: c_int,
    data: *const AsnString,
) -> *mut X509Ext {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `der_of`, `string`.
        let (Some(oid), Some(d)) = (unsafe { obj::der_of(o) }, unsafe { asn1::string(data) })
        else {
            return core::ptr::null_mut();
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `ext_output`.
        unsafe { ext_output(ex, X509Ext::new(&oid, crit != 0, d.bytes())) }
    })
}

/// `X509_EXTENSION_create_by_NID`.
///
/// # Safety
///
/// See [`X509_EXTENSION_create_by_OBJ`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_EXTENSION_create_by_NID(
    ex: *mut *mut X509Ext,
    nid: c_int,
    crit: c_int,
    data: *const AsnString,
) -> *mut X509Ext {
    ffi::guard(core::ptr::null_mut(), || {
        let o = obj::OBJ_nid2obj(nid);
        if o.is_null() {
            raise!(
                lib::X509,
                X509_R_UNKNOWN_NID,
                c"X509_EXTENSION_create_by_NID"
            );
            return core::ptr::null_mut();
        }
        // SAFETY: table object; contract forwarded.
        unsafe { X509_EXTENSION_create_by_OBJ(ex, o, crit, data) }
    })
}

/// `X509_EXTENSION_new` (empty).
#[unsafe(no_mangle)]
pub extern "C" fn X509_EXTENSION_new() -> *mut X509Ext {
    ffi::guard(core::ptr::null_mut(), || {
        ffi::into_raw(X509Ext::new(&[], false, &[]))
    })
}

/// `X509_EXTENSION_dup`.
///
/// # Safety
///
/// `ex`: null or valid extension.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_EXTENSION_dup(ex: *const X509Ext) -> *mut X509Ext {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `ex`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ex.as_ref() }.map_or(core::ptr::null_mut(), |e| ffi::into_raw(e.clone()))
    })
}

/// `X509_EXTENSION_free` (extensions owned by the caller only).
///
/// # Safety
///
/// `ex`: null or owned extension, no longer used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_EXTENSION_free(ex: *mut X509Ext) {
    // SAFETY: (a)–(b) `ex`: null or allocated by the matching constructor and
    // not yet freed (C contract); (c) ownership handed over, not used
    // afterwards.
    ffi::guard((), || unsafe { ffi::free(ex) });
}

// ---------------------------------------------------------------------------
// X509
// ---------------------------------------------------------------------------

/// `X509`: reference-counted certificate.
///
/// As in OpenSSL, the fields are the reference: the encoding is
/// recomputed on every read (`i2d_X509`, printing, verification), so
/// that a serial number or a date modified in place
/// (`X509_get_serialNumber`, `X509_getm_notBefore`) is taken into account.
/// The sub-objects (names, serial number, dates, extensions, public
/// key) live with the certificate. The extension flags are
/// computed on the first read and then kept (`ossl_x509v3_cache_extensions`).
pub struct X509 {
    /// References.
    refs: AtomicU32,
    /// Version (0: v1).
    pub(crate) version: c_long,
    /// v1 read with an explicit `[0] { INTEGER 0 }` (not DER, tolerated):
    /// re-encoded as read so that `i2d_X509` gives back the bytes of
    /// `d2i_X509`; cleared by `X509_set_version` (OpenSSL then frees the
    /// field).
    pub(crate) explicit_v1: bool,
    /// Subject.
    pub(crate) subject: X509Name,
    /// Issuer.
    pub(crate) issuer: X509Name,
    /// Serial number.
    pub(crate) serial: AsnString,
    /// `notBefore`.
    pub(crate) not_before: AsnString,
    /// `notAfter`.
    pub(crate) not_after: AsnString,
    /// `SubjectPublicKeyInfo` (DER; empty: not set yet).
    pub(crate) spki: Vec<u8>,
    /// `issuerUniqueID` / `subjectUniqueID` (raw DER elements).
    uids: Vec<u8>,
    /// Extensions (boxed: `X509_get_ext` returns pointers that
    /// must survive additions).
    #[allow(clippy::vec_box)]
    pub(crate) exts: Vec<Box<X509Ext>>,
    /// Public key (null if absent or not supported).
    pub(crate) pubkey: *mut EvpPkey,
    /// Signature algorithm (empty: unsigned); the same one is used for the
    /// TBS (`X509_get0_tbs_sigalg`).
    pub(crate) sig_alg: X509Algor,
    /// Signature (BIT STRING).
    pub(crate) signature: AsnString,
    /// `EXFLAG_*`, `keyUsage`, extended key usages and SHA-1 fingerprint
    /// (identifier, §1.11), computed on the first read.
    flags: std::sync::OnceLock<Cache>,
    /// Built or modified since reading (OpenSSL's `enc.modified`:
    /// `X509_cmp` then no longer compares the encodings).
    pub(crate) modified: bool,
    /// Application data (`X509_set_ex_data`).
    pub(crate) ex: crate::ex_data::Attached,
    /// `STACK_OF(X509_EXTENSION)` view of `exts` (`X509_get0_extensions`),
    /// created on first use (null until then), elements not owned.
    pub(crate) ext_stack: core::sync::atomic::AtomicPtr<crate::stack::Stack>,
    /// `X509_PUBKEY` of `spki` (`X509_get_X509_PUBKEY`), built on first
    /// use; reset when the key is replaced.
    pub(crate) xpub: std::sync::OnceLock<Box<crate::x509_more::X509Pubkey>>,
}

/// Values computed on the first read of the flags.
#[derive(Clone, Copy)]
struct Cache {
    /// `EXFLAG_*`, `keyUsage`, extended key usages.
    flags: (u32, u32, u32),
    /// SHA-1 fingerprint of the encoding at that time (absent:
    /// `EXFLAG_NO_FINGERPRINT`).
    sha1: Option<[u8; 20]>,
}

impl Drop for X509 {
    fn drop(&mut self) {
        // SAFETY: reference taken at construction (or null).
        unsafe { crate::pkey::EVP_PKEY_free(self.pubkey) };
        let me: *mut Self = self;
        self.ex.release(me.cast());
        // SAFETY: stack created by `X509_get0_extensions` (or null), owned
        // by the certificate; its elements belong to `exts`.
        unsafe { crate::stack::OPENSSL_sk_free(*self.ext_stack.get_mut()) };
    }
}

/// `keyUsage` in OpenSSL's format (`X509v3_KU_*`).
fn openssl_ku(bits: u16) -> u32 {
    let mut v = 0u32;
    for i in 0..8 {
        if bits & (1 << i) != 0 {
            v |= 0x80 >> i;
        }
    }
    if bits & (1 << 8) != 0 {
        v |= 0x8000;
    }
    v
}

/// `XKU_*` bit of an extended key usage NID.
const fn xku_bit(n: c_int) -> u32 {
    match n {
        129 => 0x1,
        130 => 0x2,
        132 => 0x4,
        131 => 0x8,
        137 | 139 => 0x10,
        180 => 0x20,
        133 => 0x40,
        297 => 0x80,
        910 => 0x100,
        _ => 0,
    }
}

/// Dummy signature algorithm (Ed25519) and empty public key: only used
/// to read the flags of a certificate that is not complete yet.
const PLACEHOLDER_ALG: [u8; 7] = [0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70];
/// See [`PLACEHOLDER_ALG`].
const PLACEHOLDER_SPKI: [u8; 12] = [
    0x30, 0x0A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x01, 0x00,
];

impl X509 {
    /// Empty certificate (`X509_new`).
    pub(crate) fn empty() -> Self {
        Self {
            refs: AtomicU32::new(1),
            version: 0,
            explicit_v1: false,
            subject: X509Name::empty(),
            issuer: X509Name::empty(),
            serial: AsnString::new(asn1::V_ASN1_INTEGER, &[]),
            not_before: AsnString::empty_time(),
            not_after: AsnString::empty_time(),
            spki: Vec::new(),
            uids: Vec::new(),
            exts: Vec::new(),
            pubkey: core::ptr::null_mut(),
            sig_alg: X509Algor::empty(),
            signature: AsnString::signature(&[]),
            flags: std::sync::OnceLock::new(),
            modified: true,
            ex: crate::ex_data::Attached::empty(crate::ex_data::CLASS_X509),
            ext_stack: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
            xpub: std::sync::OnceLock::new(),
        }
    }

    /// Builds a certificate from its DER (strict parsing).
    fn build(x: &pki_x509::X509) -> Option<Self> {
        let c = x.cert().ok()?;
        // Raw elements: algorithm and signature of the envelope,
        // unique identifiers of the TBS.
        let mut r = Reader::new(c.der);
        let mut outer = r.sequence().ok()?;
        let tbs_t = outer.read_tlv().ok()?;
        let alg_t = outer.read_tlv().ok()?;
        let sig_t = outer.read_tlv().ok()?;
        let mut uids = Vec::new();
        let mut t = Reader::new(tbs_t.raw).sequence().ok()?;
        while let Ok(e) = t.read_tlv() {
            if matches!(e.tag.0, 0x81 | 0x82) {
                uids.extend_from_slice(e.raw);
            }
        }
        let exts = c
            .extensions
            .iter()
            .map(|e| Box::new(X509Ext::from_parsed(e)))
            .collect::<Vec<_>>();
        // Unsupported key: no key (`X509_get_pubkey` will report
        // it), and no error when reading the certificate.
        err::ERR_set_mark();
        let pubkey = PublicKey::from_der(c.spki)
            .ok()
            .and_then(|k| from_store_public(k, c"X509_PUBKEY_get0"))
            .unwrap_or(core::ptr::null_mut());
        err::ERR_pop_to_mark();
        Some(Self {
            refs: AtomicU32::new(1),
            version: c_long::try_from(c.version).unwrap_or(0),
            explicit_v1: c.explicit_v1,
            subject: X509Name::new(&c.subject),
            issuer: X509Name::new(&c.issuer),
            serial: AsnString::integer(c.serial),
            not_before: AsnString::time_element(c.not_before_der),
            not_after: AsnString::time_element(c.not_after_der),
            spki: c.spki.to_vec(),
            uids,
            exts,
            pubkey,
            sig_alg: X509Algor::from_der(alg_t.raw)?,
            signature: AsnString::bit_string(sig_t.value)?,
            flags: std::sync::OnceLock::new(),
            modified: false,
            ex: crate::ex_data::Attached::empty(crate::ex_data::CLASS_X509),
            ext_stack: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
            xpub: std::sync::OnceLock::new(),
        })
    }

    /// `TBSCertificate` of the current fields with algorithm `alg`;
    /// `placeholders` completes an unfinished certificate (flags only).
    pub(crate) fn tbs(&self, alg: &[u8], placeholders: bool) -> Option<Vec<u8>> {
        let mut body = Vec::new();
        if self.version != 0 || self.explicit_v1 {
            let content = asn1::long_content(self.version)?;
            body.extend_from_slice(&asn1::tlv(0xA0, &asn1::tlv(0x02, &content)?)?);
        }
        let serial = match self.serial.integer_content() {
            Some(s) => s,
            None if placeholders => vec![0],
            None => return None,
        };
        body.extend_from_slice(&asn1::tlv(0x02, &serial)?);
        match (alg.is_empty(), placeholders) {
            (false, _) => body.extend_from_slice(alg),
            (true, true) => body.extend_from_slice(&PLACEHOLDER_ALG),
            (true, false) => return None,
        }
        body.extend_from_slice(&self.issuer.der);
        let time = |t: &AsnString| {
            t.time_der().or_else(|| {
                placeholders
                    .then(|| asn1::tlv(0x17, b"700101000000Z"))
                    .flatten()
            })
        };
        let validity = [time(&self.not_before)?, time(&self.not_after)?].concat();
        body.extend_from_slice(&asn1::tlv(0x30, &validity)?);
        body.extend_from_slice(&self.subject.der);
        match (self.spki.is_empty(), placeholders) {
            (false, _) => body.extend_from_slice(&self.spki),
            (true, true) => body.extend_from_slice(&PLACEHOLDER_SPKI),
            (true, false) => return None,
        }
        body.extend_from_slice(&self.uids);
        if !self.exts.is_empty() {
            let list: Option<Vec<Vec<u8>>> = self.exts.iter().map(|e| e.der()).collect();
            let seq = asn1::tlv(0x30, &list?.concat())?;
            body.extend_from_slice(&asn1::tlv(0xA3, &seq)?);
        }
        asn1::tlv(0x30, &body)
    }

    /// Current DER encoding (`i2d_X509`); `None` for an unfinished
    /// certificate (OpenSSL's `illegal zero content`).
    pub(crate) fn encode(&self) -> Option<Vec<u8>> {
        let alg = self.sig_alg.der()?;
        let tbs = self.tbs(&alg, false)?;
        asn1::tlv(0x30, &[tbs, alg, self.signature.bit_string_der()?].concat())
    }

    /// `pki-x509` certificate of the current encoding (strict parsing).
    pub(crate) fn pki(&self) -> Option<pki_x509::X509> {
        pki_x509::X509::from_der(self.encode()?).ok()
    }

    /// NID of the signature algorithm (0: unsigned).
    pub(crate) fn sig_nid(&self) -> c_int {
        let alg = self.sig_alg.der_or_empty();
        let mut r = Reader::new(&alg);
        let Ok(mut s) = r.sequence() else { return 0 };
        s.read(Tag(0x06)).map_or(0, |o| obj::nid_of_der(o.value))
    }

    /// Extension flags (computed once).
    pub(crate) fn flags(&self) -> (u32, u32, u32) {
        self.cache().flags
    }

    /// SHA-1 fingerprint kept on the first read of the flags.
    fn cached_sha1(&self) -> Option<[u8; 20]> {
        self.cache().sha1
    }

    /// Values computed on the first read.
    fn cache(&self) -> Cache {
        *self.flags.get_or_init(|| {
            let own_alg = self.sig_alg.der_or_empty();
            let view = self
                .tbs(&own_alg, true)
                .and_then(|tbs| {
                    let alg = if own_alg.is_empty() {
                        PLACEHOLDER_ALG.to_vec()
                    } else {
                        own_alg.clone()
                    };
                    asn1::tlv(0x30, &[tbs, alg, vec![0x03, 0x01, 0x00]].concat())
                })
                .and_then(|d| pki_x509::X509::from_der(d).ok());
            let sha1 = self
                .pki()
                .and_then(|p| p.cert().ok().map(|c| c.fingerprint_sha1()));
            let Some(c) = view.as_ref().and_then(|v| v.cert().ok()) else {
                return Cache {
                    flags: (exflag::SET | exflag::INVALID, u32::MAX, u32::MAX),
                    sha1,
                };
            };
            let (mut f, ku, xku) = flags_of(&c, &self.exts);
            if self.sig_alg.is_empty() {
                f &= !exflag::SS;
            }
            if sha1.is_none() {
                f |= exflag::NO_FINGERPRINT;
            }
            Cache {
                flags: (f, ku, xku),
                sha1,
            }
        })
    }

    /// `EXFLAG_*`.
    pub(crate) fn ex_flags(&self) -> u32 {
        self.flags().0
    }

    /// New reference (batch 7b).
    pub(crate) fn up_ref(&self) {
        self.refs.fetch_add(1, Ordering::AcqRel);
    }
}

/// New certificate (one reference) from a `pki-x509` certificate
/// (batch 7b); null if it is not readable.
pub(crate) fn from_pki(x: &pki_x509::X509) -> *mut X509 {
    X509::build(x).map_or(core::ptr::null_mut(), ffi::into_raw)
}

/// `EXFLAG_*`, `keyUsage` and extended key usages (`ossl_x509v3_cache_extensions`).
fn flags_of(c: &Certificate<'_>, exts: &[Box<X509Ext>]) -> (u32, u32, u32) {
    let mut f = exflag::SET;
    if c.version == 0 {
        f |= exflag::V1;
    }
    let crit = |n: c_int| exts.iter().any(|e| e.nid == n && e.critical);
    match c.basic_constraints() {
        Ok(Some(bc)) => {
            f |= exflag::BCONS;
            if bc.ca {
                f |= exflag::CA;
            }
        }
        Ok(None) => {}
        Err(_) => f |= exflag::INVALID,
    }
    let ku = match c.key_usage() {
        Ok(Some(k)) => {
            f |= exflag::KUSAGE;
            openssl_ku(k.0)
        }
        Ok(None) => u32::MAX,
        Err(_) => {
            f |= exflag::INVALID;
            u32::MAX
        }
    };
    let xku = match c.ext_key_usage() {
        Ok(Some(list)) => {
            f |= exflag::XKUSAGE;
            list.iter()
                .fold(0, |acc, o| acc | xku_bit(obj::nid_of_der(o.as_bytes())))
        }
        Ok(None) => u32::MAX,
        Err(_) => {
            f |= exflag::INVALID;
            u32::MAX
        }
    };
    if exts.iter().any(|e| e.nid == nid::NETSCAPE_CERT_TYPE) {
        f |= exflag::NSCERT;
    }
    if crit(nid::AUTHORITY_KEY_ID) {
        f |= exflag::AKID_CRITICAL;
    }
    if crit(nid::SUBJECT_KEY_ID) {
        f |= exflag::SKID_CRITICAL;
    }
    if crit(nid::SUBJECT_ALT_NAME) {
        f |= exflag::SAN_CRITICAL;
    }
    if exts.iter().any(|e| e.nid == nid::FRESHEST_CRL) {
        f |= exflag::FRESHEST;
    }
    if c.unsupported_critical_extensions().next().is_some() {
        f |= exflag::CRITICAL;
    }
    if c.subject_alt_names().is_err()
        || c.subject_key_id().is_err()
        || c.authority_key_id().is_err()
    {
        f |= exflag::INVALID;
    }
    if c.is_self_issued() {
        f |= exflag::SI;
        // "Apparently self-signed": AKID consistent with the SKID, and
        // keyCertSign allowed.
        let akid_ok = match (c.authority_key_id(), c.subject_key_id()) {
            (Ok(Some(a)), Ok(Some(s))) => a.key_id.is_none_or(|k| k == s),
            _ => true,
        };
        let ku_ok = ku == u32::MAX || ku & 0x04 != 0;
        if akid_ok && ku_ok {
            f |= exflag::SS;
        }
    }
    (f, ku, xku)
}

/// `X509 *` → `&X509`.
///
/// # Safety
///
/// `p`: null or valid certificate during `'a`.
pub(crate) unsafe fn x509<'a>(p: *const X509) -> Option<&'a X509> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { p.as_ref() }
}

/// ASN.1 error for an unreadable DER (OpenSSL's first error).
pub(crate) fn asn1_error(ty: &CStr) {
    raise!(lib::ASN1, ASN1_R_WRONG_TAG, c"asn1_check_tlen");
    raise!(
        lib::ASN1,
        ASN1_R_NESTED_ASN1_ERROR,
        c"asn1_item_embed_d2i",
        &format!("Type={}", ty.to_string_lossy())
    );
}

/// Input of a `d2i`: `*pp` over `length` bytes.
///
/// # Safety
///
/// `pp`: null or pointer to a buffer readable over `length` bytes.
pub(crate) unsafe fn d2i_input<'a>(pp: *mut *const c_uchar, length: c_long) -> Option<&'a [u8]> {
    if pp.is_null() {
        return None;
    }
    // SAFETY: `pp` non-null, readable (contract).
    let p = unsafe { pp.read() };
    // SAFETY: `p` readable over `length` bytes (contract); 0: nothing read.
    unsafe { ffi::bytes(p, usize::try_from(length).unwrap_or(0)) }
}

/// Frees an owned name (`d2i_output` callback).
///
/// # Safety
///
/// `o`: null or owned name, no longer used afterwards.
unsafe fn free_name(o: *mut X509Name) {
    // SAFETY: (a)–(b) `o`: null or allocated by the matching constructor and
    // not yet freed (C contract); (c) ownership handed over, not used
    // afterwards.
    unsafe { ffi::free(o) };
}

/// Gives back a certificate reference (`d2i_output` callback).
///
/// # Safety
///
/// `o`: null or certificate of which the caller hands over a reference.
unsafe fn free_x509(o: *mut X509) {
    // SAFETY: (a)–(b) `o`: null or allocated by the matching constructor and
    // not yet freed (C contract); (c) ownership handed over, not used
    // afterwards.
    unsafe { X509_free(o) };
}

/// Output of a `d2i`: `*a` replaced (old one freed by `free`), `*pp`
/// advanced by `used`.
///
/// # Safety
///
/// `a`: null or writable; `pp`: non-null, writable.
pub(crate) unsafe fn d2i_output<T>(
    a: *mut *mut T,
    pp: *mut *const c_uchar,
    obj: *mut T,
    used: usize,
    free: unsafe fn(*mut T),
) {
    if !a.is_null() {
        // SAFETY: `a` writable (contract).
        let old = unsafe { a.read() };
        if !old.is_null() && old != obj {
            // SAFETY: old object handed over by the caller (OpenSSL contract).
            unsafe { free(old) };
        }
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `a.write`.
        unsafe { a.write(obj) };
    }
    // SAFETY: `pp` non-null (checked by `d2i_input`), writable.
    let p = unsafe { pp.read() };
    // SAFETY: likewise; advances within the buffer read.
    unsafe { pp.write(p.wrapping_add(used)) };
}

/// New certificate (one reference) from a DER, or error recorded.
fn from_der(der: &[u8]) -> *mut X509 {
    match pki_x509::X509::from_der(der.to_vec())
        .ok()
        .and_then(|x| X509::build(&x))
    {
        Some(x) => ffi::into_raw(x),
        None => {
            asn1_error(c"X509");
            core::ptr::null_mut()
        }
    }
}

/// `d2i_X509`.
///
/// # Safety
///
/// `a`: null or writable (`*a` null or certificate handed over); `pp`:
/// buffer readable over `length` bytes, advanced.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn d2i_X509(
    a: *mut *mut X509,
    pp: *mut *const c_uchar,
    length: c_long,
) -> *mut X509 {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `pp`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(data) = (unsafe { d2i_input(pp, length) }) else {
            return core::ptr::null_mut();
        };
        let Ok(t) = Reader::new(data).read_tlv() else {
            raise!(lib::ASN1, ASN1_R_TOO_LONG, c"ASN1_get_object");
            return core::ptr::null_mut();
        };
        let x = from_der(t.raw);
        if !x.is_null() {
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `d2i_output`.
            unsafe { d2i_output(a, pp, x, t.raw.len(), free_x509) };
        }
        x
    })
}

/// `i2d_X509`.
///
/// # Safety
///
/// `a`: null or valid certificate; `pp`: `i2d` conventions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn i2d_X509(a: *const X509, pp: *mut *mut c_uchar) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        match unsafe { x509(a) } {
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `emit_der`.
            Some(x) => match x.encode() {
                // SAFETY: (a)–(c) the pointer arguments come unchanged from
                // this function's caller: its `# Safety` contract (pointers
                // null or valid for their lengths, exclusive access for the
                // call) covers that of `emit_der`.
                Some(der) => unsafe { crate::pem::emit_der(&der, pp) },
                None => {
                    raise!(
                        lib::ASN1,
                        asn1::r::ILLEGAL_ZERO_CONTENT,
                        c"ASN1_item_ex_i2d"
                    );
                    -1
                }
            },
            None => -1,
        }
    })
}

/// `X509_free`.
///
/// # Safety
///
/// `a`: null or valid certificate of which the caller hands over a reference.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_free(a: *mut X509) {
    ffi::guard((), || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(x) = (unsafe { x509(a) }) else {
            return;
        };
        if x.refs.fetch_sub(1, Ordering::AcqRel) == 1 {
            // SAFETY: last reference.
            unsafe { ffi::free(a) };
        }
    });
}

/// `X509_up_ref`.
///
/// # Safety
///
/// `a`: valid certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_up_ref(a: *mut X509) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { x509(a) }.map_or(0, |x| {
            x.refs.fetch_add(1, Ordering::AcqRel);
            1
        })
    })
}

/// `X509_dup`: independent copy.
///
/// # Safety
///
/// `a`: null or valid certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_dup(a: *const X509) -> *mut X509 {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { x509(a) }
            .and_then(X509::encode)
            .map_or(core::ptr::null_mut(), |d| from_der(&d))
    })
}

/// PEM certificate: first `CERTIFICATE` block (or `X509 CERTIFICATE`,
/// `TRUSTED CERTIFICATE` if `aux`), the other blocks being skipped.
///
/// # Safety
///
/// `bp`: live BIO; `x`: null or writable.
unsafe fn pem_read(bp: *mut Bio, x: *mut *mut X509, aux: bool) -> *mut X509 {
    // SAFETY: (a) `bp`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    let Some(bio) = (unsafe { bio_mut(bp) }) else {
        return core::ptr::null_mut();
    };
    let got = bio.with_input(|input| {
        let mut rest = input;
        while let Ok((block, after)) = formats_store::pem::parse(rest) {
            let end = input.len() - after.len();
            rest = after;
            let l = block.label().as_str();
            let wanted = l == "CERTIFICATE"
                || l == "X509 CERTIFICATE"
                || (aux && l == "TRUSTED CERTIFICATE");
            if !wanted {
                continue;
            }
            let Ok(der) = block.decode_public() else {
                raise!(lib::PEM, 100, c"PEM_read_bio_ex");
                return (end, None);
            };
            // `TRUSTED CERTIFICATE`: certificate followed by the trust
            // settings, ignored.
            let der = Reader::new(&der)
                .read_tlv()
                .map(|t| t.raw.to_vec())
                .unwrap_or(der);
            let c = from_der(&der);
            return (end, (!c.is_null()).then_some(c));
        }
        let expect = if aux {
            "TRUSTED CERTIFICATE"
        } else {
            "CERTIFICATE"
        };
        raise!(
            lib::PEM,
            PEM_R_NO_START_LINE,
            c"get_name",
            &format!("Expecting: {expect}")
        );
        (input.len(), None)
    });
    let Some(Some(c)) = got else {
        return core::ptr::null_mut();
    };
    if !x.is_null() {
        // SAFETY: `x` writable (contract).
        let old = unsafe { x.read() };
        // SAFETY: old certificate handed over.
        unsafe { X509_free(old) };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `x.write`.
        unsafe { x.write(c) };
    }
    c
}

/// `PEM_read_bio_X509` (password useless: ignored).
///
/// # Safety
///
/// `bp`: live BIO; `x`: null or writable (`*x` null or handed over).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_read_bio_X509(
    bp: *mut Bio,
    x: *mut *mut X509,
    _cb: *mut c_void,
    _u: *mut c_void,
) -> *mut X509 {
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `pem_read`.
    ffi::guard(core::ptr::null_mut(), || unsafe { pem_read(bp, x, false) })
}

/// `PEM_read_bio_X509_AUX` (`TRUSTED CERTIFICATE` accepted, trust
/// settings ignored).
///
/// # Safety
///
/// See [`PEM_read_bio_X509`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_read_bio_X509_AUX(
    bp: *mut Bio,
    x: *mut *mut X509,
    _cb: *mut c_void,
    _u: *mut c_void,
) -> *mut X509 {
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `pem_read`.
    ffi::guard(core::ptr::null_mut(), || unsafe { pem_read(bp, x, true) })
}

/// `PEM_read_X509`: as [`PEM_read_bio_X509`], from a stream (left just
/// after the block read).
///
/// # Safety
///
/// `fp`: null or an open `FILE *`; `x`: as [`PEM_read_bio_X509`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_read_X509(
    fp: *mut crate::bio::CFile,
    x: *mut *mut X509,
    _cb: *mut c_void,
    _u: *mut c_void,
) -> *mut X509 {
    ffi::guard(core::ptr::null_mut(), || {
        if fp.is_null() {
            raise!(lib::PEM, reason::PASSED_NULL_PARAMETER, c"PEM_read_X509");
            return core::ptr::null_mut();
        }
        // SAFETY: open stream (contract), not closed by the BIO.
        let b = unsafe { crate::bio::BIO_new_fp(fp, 0) };
        // SAFETY: BIO just created; `x` as in the contract.
        let r = unsafe { pem_read(b, x, false) };
        // SAFETY: BIO created above.
        unsafe { crate::bio::BIO_free(b) };
        r
    })
}

/// `PEM_write_bio_X509`.
///
/// # Safety
///
/// `bp`: live BIO; `x`: valid certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_write_bio_X509(bp: *mut Bio, x: *const X509) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(c) = (unsafe { x509(x) }) else {
            return 0;
        };
        let Some(Ok(pem)) = c.pki().map(|p| p.to_pem()) else {
            raise!(
                lib::ASN1,
                asn1::r::ILLEGAL_ZERO_CONTENT,
                c"ASN1_item_ex_i2d"
            );
            return 0;
        };
        // SAFETY: (a) `bp`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        unsafe { bio_mut(bp) }.map_or(0, |b| c_int::from(b.write_all(pem.as_bytes())))
    })
}

/// `d2i_X509_bio`: one DER element read from the BIO.
///
/// # Safety
///
/// `bp`: live BIO; `x`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn d2i_X509_bio(bp: *mut Bio, x: *mut *mut X509) -> *mut X509 {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `bp`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(bio) = (unsafe { bio_mut(bp) }) else {
            return core::ptr::null_mut();
        };
        let got = bio.with_input(|input| match Reader::new(input).read_tlv() {
            Ok(t) => (t.raw.len(), Some(from_der(t.raw))),
            Err(_) => {
                raise!(lib::ASN1, 142, c"asn1_d2i_read_bio");
                (input.len(), None)
            }
        });
        let Some(Some(c)) = got.filter(|c| c.is_some_and(|p| !p.is_null())) else {
            return core::ptr::null_mut();
        };
        if !x.is_null() {
            // SAFETY: `x` writable (contract).
            let old = unsafe { x.read() };
            // SAFETY: old certificate handed over (contract).
            unsafe { free_x509(old) };
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `x.write`.
            unsafe { x.write(c) };
        }
        c
    })
}

/// `i2d_X509_bio`.
///
/// # Safety
///
/// `bp`: live BIO; `x`: valid certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn i2d_X509_bio(bp: *mut Bio, x: *const X509) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `x509`, `bio_mut`.
        let (Some(c), Some(b)) = (unsafe { x509(x) }, unsafe { bio_mut(bp) }) else {
            return 0;
        };
        let Some(der) = c.encode() else {
            raise!(
                lib::ASN1,
                asn1::r::ILLEGAL_ZERO_CONTENT,
                c"ASN1_item_ex_i2d"
            );
            return 0;
        };
        c_int::from(b.write_all(&der))
    })
}

/// Declares a simple accessor.
macro_rules! getter {
    ($($(#[$d:meta])* $name:ident -> $t:ty, $fail:expr, |$x:ident| $e:expr;)+) => {$(
        $(#[$d])*
        ///
        /// # Safety
        ///
        /// `x`: null or valid certificate.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(x: *const X509) -> $t {
            crate::ffi::guard($fail, || {
                // SAFETY: (a) `x`: null (gives `None`) or a live object handed
                // out by this library (C contract), aligned by its `Box`; (b)
                // valid for the whole object; (c) shared borrow, no write to it
                // during the call.
                unsafe { x509(x) }.map_or($fail, |$x| $e)
            })
        }
    )+};
}

getter! {
    /// `X509_get_version` (0: v1).
    X509_get_version -> c_long, 0, |x| x.version;
    /// `X509_get0_serialNumber`.
    X509_get0_serialNumber -> *const AsnString, core::ptr::null(), |x| &x.serial;
    /// `X509_get_serialNumber` (not modifiable here).
    X509_get_serialNumber -> *mut AsnString, core::ptr::null_mut(), |x| core::ptr::from_ref(&x.serial).cast_mut();
    /// `X509_get_subject_name`.
    X509_get_subject_name -> *mut X509Name, core::ptr::null_mut(), |x| core::ptr::from_ref(&x.subject).cast_mut();
    /// `X509_get_issuer_name`.
    X509_get_issuer_name -> *mut X509Name, core::ptr::null_mut(), |x| core::ptr::from_ref(&x.issuer).cast_mut();
    /// `X509_get0_notBefore`.
    X509_get0_notBefore -> *const AsnString, core::ptr::null(), |x| &x.not_before;
    /// `X509_get0_notAfter`.
    X509_get0_notAfter -> *const AsnString, core::ptr::null(), |x| &x.not_after;
    /// `X509_get_signature_nid`.
    X509_get_signature_nid -> c_int, 0, |x| x.sig_nid();
    /// `X509_get0_tbs_sigalg` (same object as the envelope's algorithm:
    /// they are always equal here).
    X509_get0_tbs_sigalg -> *const X509Algor, core::ptr::null(), |x| &x.sig_alg;
    /// `X509_get_ext_count`.
    X509_get_ext_count -> c_int, 0, |x| c_int::try_from(x.exts.len()).unwrap_or(0);
    /// `X509_get_extension_flags`.
    X509_get_extension_flags -> u32, 0, |x| x.flags().0;
    /// `X509_get_key_usage`.
    X509_get_key_usage -> u32, 0, |x| x.flags().1;
    /// `X509_get_extended_key_usage`.
    X509_get_extended_key_usage -> u32, 0, |x| x.flags().2;
}

/// `X509_get0_signature`: signature and algorithm (sub-objects of the
/// certificate); `psig` and `palg` optional.
///
/// # Safety
///
/// `psig`, `palg`: null or writable; `x`: valid certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_get0_signature(
    psig: *mut *const AsnString,
    palg: *mut *const X509Algor,
    x: *const X509,
) {
    ffi::guard((), || {
        // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        if let Some(c) = unsafe { x509(x) } {
            // SAFETY: writable or null (contract).
            unsafe { ffi::set(psig, core::ptr::from_ref(&c.signature)) };
            // SAFETY: (a) `palg`: nullness tested by `ffi::set`, unaligned
            // write; (b) writable for one value (C contract); (c) exclusive
            // during the call.
            unsafe { ffi::set(palg, core::ptr::from_ref(&c.sig_alg)) };
        }
    });
}

/// `X509_get0_pubkey` (internal reference); `decode error` for a
/// certificate without a key.
///
/// # Safety
///
/// `x`: null or valid certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_get0_pubkey(x: *const X509) -> *mut EvpPkey {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(c) = (unsafe { x509(x) }) else {
            return core::ptr::null_mut();
        };
        if c.spki.is_empty() {
            raise!(lib::EVP, EVP_R_DECODE_ERROR, c"x509_pubkey_decode");
        }
        c.pubkey
    })
}

/// `X509_get_pubkey`: new reference to the public key.
///
/// # Safety
///
/// `x`: null or valid certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_get_pubkey(x: *mut X509) -> *mut EvpPkey {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(c) = (unsafe { x509(x) }) else {
            return core::ptr::null_mut();
        };
        if c.pubkey.is_null() {
            raise!(LIB_X509, 129, c"X509_PUBKEY_get0");
            return core::ptr::null_mut();
        }
        // SAFETY: valid key, held by the certificate.
        unsafe { crate::pkey::EVP_PKEY_up_ref(c.pubkey) };
        c.pubkey
    })
}

/// `X509_get_ext`.
///
/// # Safety
///
/// `x`: null or valid certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_get_ext(x: *const X509, loc: c_int) -> *mut X509Ext {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(c) = (unsafe { x509(x) }) else {
            return core::ptr::null_mut();
        };
        usize::try_from(loc)
            .ok()
            .and_then(|i| c.exts.get(i))
            .map_or(core::ptr::null_mut(), |e| {
                core::ptr::from_ref::<X509Ext>(e).cast_mut()
            })
    })
}

/// `X509_get_ext_by_NID`: next index after `lastpos`, -1 otherwise, -2
/// for an unknown NID.
///
/// # Safety
///
/// `x`: null or valid certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_get_ext_by_NID(x: *const X509, nid: c_int, lastpos: c_int) -> c_int {
    ffi::guard(-2, || {
        if obj::OBJ_nid2obj(nid).is_null() {
            return -2;
        }
        // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(c) = (unsafe { x509(x) }) else {
            return -1;
        };
        let start = usize::try_from(lastpos.saturating_add(1)).unwrap_or(0);
        c.exts
            .iter()
            .enumerate()
            .skip(start)
            .find(|(_, e)| e.nid == nid)
            .map_or(-1, |(i, _)| c_int::try_from(i).unwrap_or(-1))
    })
}

/// `X509_check_ca`: 1 (CA), 3 (v1 root), 4 (keyCertSign without
/// basicConstraints), 0 otherwise.
///
/// # Safety
///
/// `x`: valid certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_check_ca(x: *mut X509) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(c) = (unsafe { x509(x) }) else {
            return 0;
        };
        let (f, ku, _) = c.flags();
        if f & exflag::KUSAGE != 0 && ku & 0x04 == 0 {
            return 0;
        }
        if f & exflag::BCONS != 0 {
            c_int::from(f & exflag::CA != 0)
        } else if f & (exflag::V1 | exflag::SS) == exflag::V1 | exflag::SS {
            3
        } else if f & exflag::KUSAGE != 0 {
            4
        } else {
            0
        }
    })
}

/// `formats-store` public key from a caller's key.
///
/// # Safety
///
/// `pkey`: null or valid key.
pub(crate) unsafe fn store_key(pkey: *const EvpPkey) -> Option<PublicKey> {
    // SAFETY: (a) `pkey`: null (gives `None`) or a live object handed out by
    // this library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { pkey_ref(pkey) }.and_then(EvpPkey::store_public)
}

/// `X509_verify`: signature of the certificate by `pkey`; 1, 0 or -1.
///
/// # Safety
///
/// `a`: valid certificate; `r`: valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_verify(a: *mut X509, r: *mut EvpPkey) -> c_int {
    const FUNC: &CStr = c"X509_verify";
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `x509`, `store_key`.
        let (Some(x), Some(k)) = (unsafe { x509(a) }, unsafe { store_key(r) }) else {
            return -1;
        };
        let Some(enc) = x.pki() else { return -1 };
        let Ok(c) = enc.cert() else { return -1 };
        // SAFETY: valid key (contract).
        if !unsafe { key_matches_sig(r, x.sig_nid()) } {
            raise!(
                lib::ASN1,
                ASN1_R_WRONG_PUBLIC_KEY_TYPE,
                c"ASN1_item_verify_ctx"
            );
            return -1;
        }
        match c.verify_signature(&k) {
            Ok(()) => 1,
            Err(pki_x509::Error::Format(formats_store::Error::Crypto(
                e @ crypto_core::Error::Prohibited { algorithm, .. },
            ))) => {
                err::prohibited(FUNC, algorithm, &e);
                0
            }
            Err(_) => {
                // SAFETY: valid key (contract).
                unsafe { crate::pkey::raise_item_verify_failure(r) };
                0
            }
        }
    })
}

/// `X509_check_private_key`: does the key match the certificate?
///
/// # Safety
///
/// `x`: valid certificate; `k`: valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_check_private_key(x: *const X509, k: *const EvpPkey) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(c) = (unsafe { x509(x) }) else {
            return 0;
        };
        // SAFETY: certificate's key (or null); `k` valid (contract).
        unsafe { check_key_pair(c.pubkey, k, c"X509_check_private_key") }
    })
}

/// `ossl_x509_check_private_key`: do `public` and `k` form a pair?
///
/// # Safety
///
/// `public`: null or valid key; `k`: valid key.
pub(crate) unsafe fn check_key_pair(
    public: *const EvpPkey,
    k: *const EvpPkey,
    func: &CStr,
) -> c_int {
    if public.is_null() {
        raise!(LIB_X509, X509_R_UNABLE_TO_GET_CERTS_PUBLIC_KEY, func);
        return 0;
    }
    // SAFETY: valid keys (contract).
    match unsafe { crate::pkey::EVP_PKEY_eq(public, k) } {
        1 => 1,
        0 => {
            raise!(LIB_X509, X509_R_KEY_VALUES_MISMATCH, func);
            0
        }
        _ => {
            raise!(LIB_X509, X509_R_KEY_TYPE_MISMATCH, func);
            0
        }
    }
}

/// `X509_check_issued`: `X509_V_OK` if `issuer` could have issued `subject`.
///
/// # Safety
///
/// `issuer`, `subject`: valid certificates.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_check_issued(issuer: *mut X509, subject: *mut X509) -> c_int {
    ffi::guard(X509_V_ERR_SUBJECT_ISSUER_MISMATCH, || {
        // SAFETY: (a) `issuer`, `subject`: null (gives `None`) or a live object
        // handed out by this library (C contract), aligned by its `Box`; (b)
        // valid for the whole object; (c) shared borrow, no write to it during
        // the call.
        let (Some(i), Some(s)) = (unsafe { x509(issuer) }, unsafe { x509(subject) }) else {
            return X509_V_ERR_SUBJECT_ISSUER_MISMATCH;
        };
        // SAFETY: valid internal names.
        if unsafe { X509_NAME_cmp(&i.subject, &s.issuer) } != 0 {
            return X509_V_ERR_SUBJECT_ISSUER_MISMATCH;
        }
        let (Some(ie), Some(se)) = (i.pki(), s.pki()) else {
            return X509_V_ERR_SUBJECT_ISSUER_MISMATCH;
        };
        let (Ok(ic), Ok(sc)) = (ie.cert(), se.cert()) else {
            return X509_V_ERR_SUBJECT_ISSUER_MISMATCH;
        };
        if let Ok(Some(akid)) = sc.authority_key_id() {
            if let (Some(k), Ok(Some(skid))) = (akid.key_id, ic.subject_key_id())
                && k != skid
            {
                return X509_V_ERR_AKID_SKID_MISMATCH;
            }
            if let Some(serial) = akid.serial
                && serial != ic.serial
            {
                return X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH;
            }
        }
        // Issuer's key type and subject's signature algorithm
        // (`check_sig_alg_match`).
        if i.pubkey.is_null() {
            return X509_V_ERR_NO_ISSUER_PUBLIC_KEY;
        }
        let mut pk_nid = 0;
        // SAFETY: local pointers.
        if unsafe { obj::OBJ_find_sigid_algs(s.sig_nid(), core::ptr::null_mut(), &mut pk_nid) } != 1
        {
            return X509_V_ERR_UNSUPPORTED_SIGNATURE_ALGORITHM;
        }
        // SAFETY: valid key.
        if !unsafe { key_matches_sig(i.pubkey, s.sig_nid()) } {
            return X509_V_ERR_SIGNATURE_ALGORITHM_INCONSISTENCY;
        }
        let (fl, ku, _) = i.flags();
        if fl & exflag::KUSAGE != 0 && ku & 0x04 == 0 {
            return X509_V_ERR_KEYUSAGE_NO_CERTSIGN;
        }
        X509_V_OK
    })
}

/// Does the key `k` suit the signature algorithm `sig_nid`
/// (`check_sig_alg_match`)? RSA also suits RSA-PSS.
///
/// # Safety
///
/// `k`: valid key.
pub(crate) unsafe fn key_matches_sig(k: *const EvpPkey, sig_nid: c_int) -> bool {
    let mut pk_nid = 0;
    // SAFETY: local pointers.
    if unsafe { obj::OBJ_find_sigid_algs(sig_nid, core::ptr::null_mut(), &mut pk_nid) } != 1 {
        return false;
    }
    // SAFETY: valid key (contract); valid C name.
    let is_a = |n: &CStr| unsafe { crate::pkey::EVP_PKEY_is_a(k, n.as_ptr()) } == 1;
    let sn = obj::OBJ_nid2sn(pk_nid);
    // SAFETY: table name (static) or null.
    let same = !sn.is_null() && is_a(unsafe { CStr::from_ptr(sn) });
    same || (is_a(c"RSA") && pk_nid == 912)
}

/// `X509_self_signed`: self-issued (and signature verified if
/// `verify_signature`).
///
/// # Safety
///
/// `cert`: valid certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_self_signed(cert: *mut X509, verify_signature: c_int) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a) `cert`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(c) = (unsafe { x509(cert) }) else {
            return -1;
        };
        if c.ex_flags() & exflag::SS == 0 {
            return 0;
        }
        if verify_signature == 0 {
            return 1;
        }
        // SAFETY: valid certificate and key.
        unsafe { X509_verify(cert, c.pubkey) }
    })
}

/// `X509_cmp`: SHA-1 fingerprints (identifiers, §1.11) then encodings.
///
/// # Safety
///
/// `a`, `b`: valid certificates.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_cmp(a: *const X509, b: *const X509) -> c_int {
    ffi::guard(-2, || {
        if core::ptr::eq(a, b) {
            return 0;
        }
        // SAFETY: (a) `a`, `b`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let (x, y) = (unsafe { x509(a) }, unsafe { x509(b) });
        let (x, y) = match (x, y) {
            (None, None) => return 0,
            (None, _) => return -1,
            (_, None) => return 1,
            (Some(x), Some(y)) => (x, y),
        };
        // Fingerprints kept on the first read, like OpenSSL.
        if let (Some(hx), Some(hy)) = (x.cached_sha1(), y.cached_sha1()) {
            match hx.cmp(&hy) {
                core::cmp::Ordering::Less => return -1,
                core::cmp::Ordering::Greater => return 1,
                core::cmp::Ordering::Equal => {}
            }
        }
        if x.modified || y.modified {
            return 0;
        }
        let (Some(dx), Some(dy)) = (x.encode(), y.encode()) else {
            return 0;
        };
        if dx.len() != dy.len() {
            return if dx.len() < dy.len() { -1 } else { 1 };
        }
        match dx.cmp(&dy) {
            core::cmp::Ordering::Less => -1,
            core::cmp::Ordering::Equal => 0,
            core::cmp::Ordering::Greater => 1,
        }
    })
}

/// `X509_issuer_name_cmp`.
///
/// # Safety
///
/// `a`, `b`: valid certificates.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_issuer_name_cmp(a: *const X509, b: *const X509) -> c_int {
    crate::ffi::guard(-2, || {
        // SAFETY: (a) `a`, `b`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let (Some(x), Some(y)) = (unsafe { x509(a) }, unsafe { x509(b) }) else {
            return -2;
        };
        // SAFETY: valid internal names.
        unsafe { X509_NAME_cmp(&x.issuer, &y.issuer) }
    })
}

/// `X509_subject_name_cmp`.
///
/// # Safety
///
/// `a`, `b`: valid certificates.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_subject_name_cmp(a: *const X509, b: *const X509) -> c_int {
    crate::ffi::guard(-2, || {
        // SAFETY: (a) `a`, `b`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let (Some(x), Some(y)) = (unsafe { x509(a) }, unsafe { x509(b) }) else {
            return -2;
        };
        // SAFETY: valid internal names.
        unsafe { X509_NAME_cmp(&x.subject, &y.subject) }
    })
}

/// Digest of `data` with the caller's `EVP_MD` object into `out`.
///
/// # Safety
///
/// `md`: valid `EVP_MD`; `out`: `EVP_MAX_MD_SIZE` bytes; `len`: null
/// or writable.
pub(crate) unsafe fn digest_into(
    data: &[u8],
    md: *const crate::digest::EvpMd,
    out: *mut c_uchar,
    len: *mut c_uint,
) -> c_int {
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `EVP_Digest`.
    unsafe {
        crate::digest::EVP_Digest(
            data.as_ptr().cast(),
            data.len(),
            out,
            len,
            md,
            core::ptr::null_mut(),
        )
    }
}

/// `X509_digest`: digest of the whole certificate.
///
/// # Safety
///
/// `data`: valid certificate; see `digest_into`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_digest(
    data: *const X509,
    type_: *const crate::digest::EvpMd,
    md: *mut c_uchar,
    len: *mut c_uint,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `data`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { x509(data) }
            .and_then(X509::encode)
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `digest_into`.
            .map_or(0, |d| unsafe { digest_into(&d, type_, md, len) })
    })
}

/// `X509_pubkey_digest`: digest of the public key (content of the SPKI
/// BIT STRING).
///
/// # Safety
///
/// See [`X509_digest`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_pubkey_digest(
    data: *const X509,
    type_: *const crate::digest::EvpMd,
    md: *mut c_uchar,
    len: *mut c_uint,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `data`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(enc) = (unsafe { x509(data) }).and_then(X509::pki) else {
            return 0;
        };
        let Ok(c) = enc.cert() else { return 0 };
        let Ok(spki) = formats_store::spki::SubjectPublicKeyInfo::parse(c.spki) else {
            return 0;
        };
        let Ok(bits) = spki.key_bytes() else { return 0 };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `digest_into`.
        unsafe { digest_into(bits, type_, md, len) }
    })
}

/// Reference name of an `X509_check_*`: `chklen` 0 → `strlen`; inner
/// NUL refused; trailing NUL tolerated.
///
/// # Safety
///
/// `chk`: null or readable over `chklen` bytes (C string if 0).
unsafe fn check_input<'a>(chk: *const c_char, chklen: usize) -> Option<&'a [u8]> {
    if chk.is_null() {
        return None;
    }
    let s = if chklen == 0 {
        // SAFETY: C string (contract), bounded.
        unsafe { ffi::cstr(chk) }?
    } else {
        // SAFETY: readable over `chklen` bytes (contract).
        let s = unsafe { ffi::bytes(chk.cast(), chklen) }?;
        let body = if s.len() > 1 {
            s.get(..s.len() - 1)?
        } else {
            s
        };
        if body.contains(&0) {
            return None;
        }
        if s.len() > 1 && s.last() == Some(&0) {
            body
        } else {
            s
        }
    };
    Some(s)
}

/// `X509_check_host`: 1 (match), 0, -2 (invalid name). The subject
/// is never consulted (RFC 9525).
///
/// # Safety
///
/// `x`: valid certificate; `chk`: see `check_input`; `peername`: null
/// or writable (`OPENSSL_free`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_check_host(
    x: *const X509,
    chk: *const c_char,
    chklen: usize,
    flags: c_uint,
    peername: *mut *mut c_char,
) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a) `chk`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(name) = (unsafe { check_input(chk, chklen) }) else {
            return -2;
        };
        // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(enc) = (unsafe { x509(x) }).and_then(X509::pki) else {
            return -1;
        };
        let Ok(c) = enc.cert() else { return -1 };
        match hostname::check_dns(&c, name, flags) {
            Some(m) => {
                if !peername.is_null() {
                    // SAFETY: writable (contract).
                    unsafe { peername.write(malloc_copy(m.as_bytes()).cast()) };
                }
                1
            }
            None => 0,
        }
    })
}

/// `X509_check_email`.
///
/// # Safety
///
/// See [`X509_check_host`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_check_email(
    x: *const X509,
    chk: *const c_char,
    chklen: usize,
    _flags: c_uint,
) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a) `chk`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(email) = (unsafe { check_input(chk, chklen) }) else {
            return -2;
        };
        // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(enc) = (unsafe { x509(x) }).and_then(X509::pki) else {
            return -1;
        };
        let Ok(c) = enc.cert() else { return -1 };
        c_int::from(hostname::check_email(&c, email))
    })
}

/// `X509_check_ip` (4 or 16 bytes).
///
/// # Safety
///
/// `x`: valid certificate; `chk`: null or `chklen` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_check_ip(
    x: *const X509,
    chk: *const c_uchar,
    chklen: usize,
    _flags: c_uint,
) -> c_int {
    ffi::guard(-1, || {
        if chk.is_null() {
            return -2;
        }
        // SAFETY: readable over `chklen` bytes (contract).
        let Some(ip) = (unsafe { ffi::bytes(chk, chklen) }) else {
            return -2;
        };
        // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(enc) = (unsafe { x509(x) }).and_then(X509::pki) else {
            return -1;
        };
        let Ok(c) = enc.cert() else { return -1 };
        c_int::from(hostname::check_ip(&c, ip))
    })
}

/// `X509_check_ip_asc`: textual address (IPv4 or IPv6).
///
/// # Safety
///
/// `x`: valid certificate; `ipasc`: null or valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_check_ip_asc(
    x: *const X509,
    ipasc: *const c_char,
    _flags: c_uint,
) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: bounded C string (contract).
        let Some(ip) = (unsafe { ffi::cstr(ipasc) }).and_then(hostname::parse_ip) else {
            return -2;
        };
        // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(enc) = (unsafe { x509(x) }).and_then(X509::pki) else {
            return -1;
        };
        let Ok(c) = enc.cert() else { return -1 };
        c_int::from(hostname::check_ip(&c, &ip))
    })
}

/// `X509_print_ex` (`openssl x509 -text`; `cflag`: 0 only).
///
/// # Safety
///
/// `bp`: live BIO; `x`: valid certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_print_ex(
    bp: *mut Bio,
    x: *const X509,
    nmflag: c_ulong_t,
    _cflag: c_ulong_t,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(enc) = (unsafe { x509(x) }).and_then(X509::pki) else {
            return 0;
        };
        let Ok(c) = enc.cert() else { return 0 };
        let fl = u32::try_from(nmflag & 0xFFFF_FFFF).unwrap_or(0);
        let Ok(text) = display::x509_text(&c, fl) else {
            return 0;
        };
        // SAFETY: (a) `bp`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        unsafe { bio_mut(bp) }.map_or(0, |b| c_int::from(b.write_all(&text)))
    })
}

/// `X509_print` (legacy name flags).
///
/// # Safety
///
/// See [`X509_print_ex`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_print(bp: *mut Bio, x: *const X509) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `X509_print_ex`.
        unsafe { X509_print_ex(bp, x, 0, 0) }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_usage_bits() {
        // RFC 5280 bit 0 (digitalSignature) is OpenSSL's KU_DIGITAL_SIGNATURE
        // 0x80; bit 8 (decipherOnly) is 0x8000.
        assert_eq!(openssl_ku(0), 0);
        assert_eq!(openssl_ku(1), 0x80);
        assert_eq!(openssl_ku(1 << 5), 0x04);
        assert_eq!(openssl_ku(1 << 8), 0x8000);
        assert_eq!(openssl_ku(0x1FF), 0x80FF);
    }

    #[test]
    fn extended_key_usage_bits() {
        assert_eq!(xku_bit(129), 0x1); // serverAuth
        assert_eq!(xku_bit(130), 0x2); // clientAuth
        assert_eq!(xku_bit(137), xku_bit(139));
    }

    /// Fuzzing regression (compat-d2i-x509): an extension read with an
    /// explicit `critical FALSE` (tolerated, not DER) was re-encoded without
    /// it, so `i2d_X509` did not give back the bytes of `d2i_X509` (and the
    /// signature no longer covered the re-encoded TBS).
    #[test]
    fn explicit_false_critical_round_trip() {
        // Ed25519 key, basicConstraints with `critical` = explicit FALSE
        // (`01 01 00`), dummy signature.
        const CERT: [u8; 164] = [
            0x30, 0x81, 0xA1, 0x30, 0x81, 0x8E, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01,
            0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02, 0x30, 0x0C,
            0x31, 0x0A, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x01, 0x61, 0x30, 0x1E,
            0x17, 0x0D, 0x32, 0x35, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
            0x5A, 0x17, 0x0D, 0x33, 0x35, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30,
            0x30, 0x5A, 0x30, 0x0C, 0x31, 0x0A, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C,
            0x01, 0x61, 0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0xA3, 0x10, 0x30, 0x0E, 0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D,
            0x13, 0x01, 0x01, 0x00, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86,
            0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02, 0x03, 0x02, 0x00, 0x01,
        ];
        let mut p = CERT.as_ptr();
        // SAFETY: (a) `p` points into `CERT`, non-null; (b) readable over
        // the length passed; (c) `CERT` outlives the call, read only.
        let x = unsafe { d2i_X509(core::ptr::null_mut(), &raw mut p, 164) };
        assert!(!x.is_null());
        // SAFETY: (a) `x` is the live certificate returned above; (b) whole
        // object; (c) no other user. `der()` only reads it.
        let ext = unsafe { &*x }.exts.first().and_then(|e| e.der());
        assert_eq!(
            ext.as_deref(),
            Some(&CERT[0x86..0x94]),
            "explicit FALSE kept in the extension"
        );
        let mut out = core::ptr::null_mut();
        // SAFETY: (a) `x` live, `out` a valid out-pointer; (b)/(c) as above.
        let n = unsafe { i2d_X509(x, &raw mut out) };
        assert_eq!(n, 164);
        // SAFETY: (a) `out` allocated by `i2d_X509` with `n` bytes; (b)
        // valid over `n`; (c) owned here until freed below.
        let der = unsafe { core::slice::from_raw_parts(out, 164) }.to_vec();
        // SAFETY: `out` comes from `i2d_X509` and is freed once.
        unsafe { crate::mem::CRYPTO_free(out.cast(), core::ptr::null(), 0) };
        // SAFETY: `x` comes from `d2i_X509` and is freed once.
        unsafe { X509_free(x) };
        assert_eq!(der, CERT);
        // Resetting `critical` to 0 gives the DER form (OpenSSL: -1).
        let mut e = X509Ext::from_parsed(&pki_x509::extension::Extension {
            oid: formats_store::oid::ObjectIdentifier::from_content(&[0x55, 0x1D, 0x13]).unwrap(),
            critical: false,
            explicit_false: true,
            value: &[0x30, 0x00],
        });
        // SAFETY: (a) `e` is a live local; (b) whole object; (c) exclusive.
        assert_eq!(unsafe { X509_EXTENSION_set_critical(&raw mut e, 0) }, 1);
        assert_eq!(
            e.der().as_deref(),
            Some(
                &[
                    0x30, 0x09, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x04, 0x02, 0x30, 0x00
                ][..]
            )
        );
    }

    /// Same as above for an explicit v1 version (`[0] { INTEGER 0 }`,
    /// tolerated, not DER), dropped on re-encoding until fixed.
    #[test]
    fn explicit_v1_round_trip() {
        const CERT: [u8; 145] = [
            0x30, 0x81, 0x8E, 0x30, 0x7C, 0xA0, 0x03, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01, 0x30,
            0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02, 0x30, 0x0C, 0x31,
            0x0A, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x01, 0x61, 0x30, 0x1E, 0x17,
            0x0D, 0x32, 0x35, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5A,
            0x17, 0x0D, 0x33, 0x35, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
            0x5A, 0x30, 0x0C, 0x31, 0x0A, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x01,
            0x61, 0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03,
            0x02, 0x03, 0x02, 0x00, 0x01,
        ];
        let der = |x: *mut X509| {
            let mut out = core::ptr::null_mut();
            // SAFETY: (a) `x` live, `out` a valid out-pointer; (b) whole
            // object; (c) no other user.
            let n = unsafe { i2d_X509(x, &raw mut out) };
            let n = usize::try_from(n).unwrap();
            // SAFETY: (a) `out` allocated by `i2d_X509` with `n` bytes; (b)
            // valid over `n`; (c) owned here until freed below.
            let v = unsafe { core::slice::from_raw_parts(out, n) }.to_vec();
            // SAFETY: `out` comes from `i2d_X509` and is freed once.
            unsafe { crate::mem::CRYPTO_free(out.cast(), core::ptr::null(), 0) };
            v
        };
        let mut p = CERT.as_ptr();
        // SAFETY: (a) `p` points into `CERT`, non-null; (b) readable over
        // the length passed; (c) `CERT` outlives the call, read only.
        let x = unsafe { d2i_X509(core::ptr::null_mut(), &raw mut p, 145) };
        assert!(!x.is_null());
        assert_eq!(der(x), CERT);
        // `X509_set_version(x, 0)` gives the DER form (field absent).
        // SAFETY: (a) `x` live; (b) whole object; (c) exclusive.
        assert_eq!(unsafe { crate::x509_set::X509_set_version(x, 0) }, 1);
        let v = der(x);
        assert_eq!(v.len(), CERT.len() - 5);
        assert_eq!(v.get(5..8), Some(&[0x02, 0x01, 0x01][..]));
        // SAFETY: `x` comes from `d2i_X509` and is freed once.
        unsafe { X509_free(x) };
    }

    #[test]
    fn string_type_choice() {
        assert_eq!(printable_type(b"Exemple 1"), 19); // PrintableString
        assert_eq!(printable_type(b"a@b"), 22); // IA5String
        assert_eq!(printable_type("é".as_bytes()), 20); // T61String
    }
}
