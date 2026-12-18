//! PKCS#10 certificate requests (batch 8b): `X509_REQ` — construction
//! (`X509_REQ_new`, subject, key, requested extensions), signing
//! (`X509_REQ_sign`, `X509_REQ_sign_ctx`), verification, DER / PEM,
//! printing (`X509_REQ_print_ex`), `X509_to_X509_REQ`.
//!
//! Same model as certificates (`crate::x509`): the fields are the
//! reference and the encoding is recomputed on every read. Strict reading
//! through `pki_x509::csr` (version 1 only, strict DER).
//!
//! Attributes: only the extension request (`extensionRequest`, and its
//! Microsoft variant for reading) is interpreted; the other attributes
//! (PKCS#9, removed, §1.12) are kept as they are and printed as
//! "uninterpreted". An extension request is never copied automatically
//! into a certificate (§1.13).
//!
//! Batch 8c: reading and deleting attributes (`X509_REQ_get_attr*`,
//! `X509_REQ_delete_attr`); writing them (`X509_REQ_add1_attr*`) is
//! refused (§1.13). Raw signature (`X509_REQ_get0_signature`…),
//! `X509_REQ_digest`, `X509_REQ_to_X509` (MD5 like OpenSSL, hence refused).

use core::ffi::{CStr, c_char, c_int, c_long, c_uchar, c_void};

use formats_store::der::Reader;
use formats_store::key::PublicKey;
use formats_store::signature::SignatureAlgorithm;
use formats_store::spki::AlgorithmIdentifier;
use pki_x509::display;

use crate::asn1::{self, AsnString};
use crate::asn1_type::{X509Algor, X509Attr};
use crate::bio::{Bio, bio_mut};
use crate::digest::EvpMdCtx;
use crate::err::{self, lib, raise, reason};
use crate::ffi;
use crate::obj;
use crate::pkey::{EvpPkey, from_store_public, pkey_ref};
use crate::stack::{self, Stack};
use crate::x509::{X509, X509Ext, X509Name, x509};

/// DER content of the `extensionRequest` OID (PKCS#9).
const EXT_REQ: [u8; 9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x0E];
/// DER content of the `msExtReq` OID (read only).
const MS_EXT_REQ: [u8; 10] = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0E];
/// `X509_REQ_VERSION_1`.
const X509_REQ_VERSION_1: c_long = 0;
/// `PEM_R_NO_START_LINE`.
const PEM_R_NO_START_LINE: c_int = 108;
/// `ASN1_R_WRONG_PUBLIC_KEY_TYPE`.
const ASN1_R_WRONG_PUBLIC_KEY_TYPE: c_int = 200;
/// `EVP_R_DECODE_ERROR`.
const EVP_R_DECODE_ERROR: c_int = 114;
/// `X509_R_UNSUPPORTED_VERSION`.
const X509_R_UNSUPPORTED_VERSION: c_int = 145;

/// `X509_REQ`.
#[derive(Clone)]
pub struct X509Req {
    /// Version (`INTEGER`; empty after `X509_REQ_new`).
    version: AsnString,
    /// Subject.
    pub(crate) subject: X509Name,
    /// `SubjectPublicKeyInfo` (DER; empty: not set yet).
    pub(crate) spki: Vec<u8>,
    /// Public key (null if absent or not supported).
    pubkey: *mut EvpPkey,
    /// Attributes, in order (boxed: `X509_REQ_get_attr` returns
    /// pointers that survive additions).
    #[allow(clippy::vec_box)]
    attrs: Vec<Box<X509Attr>>,
    /// Signature algorithm (empty: unsigned).
    sig_alg: X509Algor,
    /// Signature (BIT STRING).
    signature: AsnString,
}

impl Drop for X509Req {
    fn drop(&mut self) {
        // SAFETY: reference held by the request (or null).
        unsafe { crate::pkey::EVP_PKEY_free(self.pubkey) };
    }
}

impl X509Req {
    /// Empty request (`X509_REQ_new`).
    fn empty() -> Self {
        Self {
            version: AsnString::new(asn1::V_ASN1_INTEGER, &[]),
            subject: X509Name::empty(),
            spki: Vec::new(),
            pubkey: core::ptr::null_mut(),
            attrs: Vec::new(),
            sig_alg: X509Algor::empty(),
            signature: AsnString::signature(&[]),
        }
    }

    /// Reads a DER request (strict `pki-x509` parsing).
    fn from_der(der: &[u8]) -> Option<Self> {
        let r = pki_x509::CertificationRequest::parse(der).ok()?;
        let mut outer = Reader::new(der).sequence().ok()?;
        let info_t = outer.read_tlv().ok()?;
        let alg_t = outer.read_tlv().ok()?;
        let sig_t = outer.read_tlv().ok()?;
        let mut info = Reader::new(info_t.raw).sequence().ok()?;
        let version = info.read_tlv().ok()?;
        info.read_tlv().ok()?;
        info.read_tlv().ok()?;
        let mut attrs = Vec::new();
        if let Ok(a) = info.read_tlv() {
            let mut list = Reader::new(a.value);
            while let Ok(t) = list.read_tlv() {
                attrs.push(Box::new(X509Attr::from_der(t.raw)?));
            }
        }
        err::ERR_set_mark();
        let pubkey = r
            .public_key()
            .ok()
            .and_then(|k| from_store_public(k, c"X509_PUBKEY_get0"))
            .unwrap_or(core::ptr::null_mut());
        err::ERR_pop_to_mark();
        let n = pki_x509::name::Name::parse(r.subject.raw).ok()?;
        Some(Self {
            version: AsnString::integer(version.value),
            subject: X509Name::from_name(&n),
            spki: r.spki.to_vec(),
            pubkey,
            attrs,
            sig_alg: X509Algor::from_der(alg_t.raw)?,
            signature: AsnString::bit_string(sig_t.value)?,
        })
    }

    /// `CertificationRequestInfo` of the current fields.
    fn info(&self) -> Option<Vec<u8>> {
        // Version never set (`X509_REQ_new`): empty INTEGER, written as 0
        // like OpenSSL.
        let version = self.version.integer_content().unwrap_or_else(|| vec![0]);
        let mut body = asn1::tlv(0x02, &version)?;
        body.extend_from_slice(self.subject.der());
        if self.spki.is_empty() {
            return None;
        }
        body.extend_from_slice(&self.spki);
        // SET OF: sorted elements (DER).
        let mut attrs: Vec<Vec<u8>> = self.attrs.iter().map(|a| a.der()).collect::<Option<_>>()?;
        attrs.sort_unstable();
        body.extend_from_slice(&asn1::tlv(0xA0, &attrs.concat())?);
        asn1::tlv(0x30, &body)
    }

    /// Current DER encoding; `None` for an unfinished request.
    fn encode(&self) -> Option<Vec<u8>> {
        let alg = self.sig_alg.der()?;
        let info = self.info()?;
        asn1::tlv(
            0x30,
            &[info, alg, self.signature.bit_string_der()?].concat(),
        )
    }

    /// Index and extensions of the extension request attribute of type
    /// `oid` (DER content); `Err` if the attribute is malformed.
    fn requested(&self, oid: &[u8]) -> Result<Option<(usize, Vec<X509Ext>)>, ()> {
        for (i, a) in self.attrs.iter().enumerate() {
            if a.oid() != oid {
                continue;
            }
            let der = a.der().ok_or(())?;
            let mut s = Reader::new(&der).sequence().map_err(|_| ())?;
            s.read_tlv().map_err(|_| ())?;
            let mut set = s.set().map_err(|_| ())?;
            let mut list = set.sequence().map_err(|_| ())?;
            let mut out = Vec::new();
            while !list.is_empty() {
                let e = pki_x509::extension::Extension::read(&mut list).map_err(|_| ())?;
                out.push(X509Ext::from_parsed(&e));
            }
            return Ok(Some((i, out)));
        }
        Ok(None)
    }

    /// Requested extensions (`X509_REQ_get_extensions`).
    fn extensions(&self) -> Result<Vec<X509Ext>, ()> {
        for oid in [&EXT_REQ[..], &MS_EXT_REQ[..]] {
            if let Some((_, e)) = self.requested(oid)?
                && !e.is_empty()
            {
                return Ok(e);
            }
        }
        Ok(Vec::new())
    }
}

/// `X509_REQ *` → `&X509Req`.
///
/// # Safety
///
/// `p`: null or valid request during `'a`.
pub(crate) unsafe fn req<'a>(p: *const X509Req) -> Option<&'a X509Req> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { p.as_ref() }
}

/// `X509_REQ *` → `&mut X509Req`.
///
/// # Safety
///
/// `p`: null or valid request, exclusive during `'a`.
unsafe fn req_mut<'a>(p: *mut X509Req) -> Option<&'a mut X509Req> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    unsafe { ffi::handle_mut(p) }
}

/// `X509_REQ_new`.
#[unsafe(no_mangle)]
pub extern "C" fn X509_REQ_new() -> *mut X509Req {
    ffi::guard(core::ptr::null_mut(), || ffi::into_raw(X509Req::empty()))
}

/// `X509_REQ_free`.
///
/// # Safety
///
/// `r`: null or owned request, no longer used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_free(r: *mut X509Req) {
    // SAFETY: (a)–(b) `r`: null or allocated by the matching constructor and
    // not yet freed (C contract); (c) ownership handed over, not used
    // afterwards.
    ffi::guard((), || unsafe { ffi::free(r) });
}

/// `X509_REQ_dup`.
///
/// # Safety
///
/// `r`: null or valid request.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_dup(r: *const X509Req) -> *mut X509Req {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `req`, `EVP_PKEY_up_ref`.
        unsafe { req(r) }.map_or(core::ptr::null_mut(), |q| {
            let c = q.clone();
            if !c.pubkey.is_null() {
                // SAFETY: key held by the original; the copy takes a
                // reference to it (given back by its `Drop`).
                unsafe { crate::pkey::EVP_PKEY_up_ref(c.pubkey) };
            }
            ffi::into_raw(c)
        })
    })
}

/// `X509_REQ_get_version` (-1 for a fresh request, like OpenSSL).
///
/// # Safety
///
/// `r`: valid request.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_get_version(r: *const X509Req) -> c_long {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `req`, `ASN1_INTEGER_get`.
        unsafe { req(r) }.map_or(0, |q| {
            // SAFETY: valid internal integer.
            unsafe { asn1::ASN1_INTEGER_get(&q.version) }
        })
    })
}

/// `X509_REQ_set_version`: `X509_REQ_VERSION_1` (0) only.
///
/// # Safety
///
/// `r`: null or valid, exclusive request.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_set_version(r: *mut X509Req, version: c_long) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `r`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(q) = (unsafe { req_mut(r) }).filter(|_| version == X509_REQ_VERSION_1) else {
            raise!(
                lib::X509,
                reason::PASSED_INVALID_ARGUMENT,
                c"X509_REQ_set_version"
            );
            return 0;
        };
        // SAFETY: internal integer, exclusive.
        unsafe { asn1::ASN1_INTEGER_set(&raw mut q.version, version) }
    })
}

/// `X509_REQ_get_subject_name`.
///
/// # Safety
///
/// `r`: null or valid request.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_get_subject_name(r: *const X509Req) -> *const X509Name {
    crate::ffi::guard(core::ptr::null(), || {
        // SAFETY: (a) `r`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { req(r) }.map_or(core::ptr::null(), |q| &raw const q.subject)
    })
}

/// `X509_REQ_set_subject_name` (copy).
///
/// # Safety
///
/// `r`: null or valid, exclusive request; `name`: null or valid name.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_set_subject_name(
    r: *mut X509Req,
    name: *const X509Name,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `r`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(q) = (unsafe { req_mut(r) }) else {
            return 0;
        };
        if core::ptr::eq(&q.subject, name) {
            return 1;
        }
        // SAFETY: (a) `name`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { name.as_ref() }.map_or(0, |n| {
            q.subject = n.clone();
            1
        })
    })
}

/// `X509_REQ_set_pubkey` (public copy of `pkey`).
///
/// # Safety
///
/// `r`: null or valid, exclusive request; `pkey`: null or valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_set_pubkey(r: *mut X509Req, pkey: *mut EvpPkey) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `req_mut`, `pkey_ref`.
        let (Some(q), Some(k)) = (unsafe { req_mut(r) }, unsafe { pkey_ref(pkey) }) else {
            return 0;
        };
        let Some(public) = k.store_public() else {
            return 0;
        };
        let Ok(spki) = public.to_der() else {
            return 0;
        };
        let Some(p) = from_store_public(public, c"X509_PUBKEY_set") else {
            return 0;
        };
        // SAFETY: old reference held by the request (or null).
        unsafe { crate::pkey::EVP_PKEY_free(q.pubkey) };
        q.pubkey = p;
        q.spki = spki;
        1
    })
}

/// `X509_REQ_get0_pubkey` (internal reference; `decode error` without a key).
///
/// # Safety
///
/// `r`: null or valid request.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_get0_pubkey(r: *const X509Req) -> *mut EvpPkey {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `r`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(q) = (unsafe { req(r) }) else {
            return core::ptr::null_mut();
        };
        if q.spki.is_empty() {
            raise!(lib::EVP, EVP_R_DECODE_ERROR, c"x509_pubkey_decode");
        }
        q.pubkey
    })
}

/// `X509_REQ_get_pubkey`: new reference.
///
/// # Safety
///
/// `r`: null or valid request.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_get_pubkey(r: *mut X509Req) -> *mut EvpPkey {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `X509_REQ_get0_pubkey`.
        let k = unsafe { X509_REQ_get0_pubkey(r) };
        if !k.is_null() {
            // SAFETY: key held by the request.
            unsafe { crate::pkey::EVP_PKEY_up_ref(k) };
        }
        k
    })
}

/// `X509_REQ_get_signature_nid`.
///
/// # Safety
///
/// `r`: valid request.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_get_signature_nid(r: *const X509Req) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `r`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { req(r) }.map_or(0, |q| sig_nid(&q.sig_alg.der_or_empty()))
    })
}

/// NID of a DER `AlgorithmIdentifier` (0: absent).
fn sig_nid(alg: &[u8]) -> c_int {
    let Ok(mut s) = Reader::new(alg).sequence() else {
        return 0;
    };
    s.read(formats_store::der::Tag(0x06))
        .map_or(0, |o| obj::nid_of_der(o.value))
}

/// `X509_REQ_get_extensions`: new stack (empty without a request).
///
/// # Safety
///
/// `r`: null or valid request.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_get_extensions(r: *const X509Req) -> *mut Stack {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `r`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(Ok(exts)) = (unsafe { req(r) }).map(X509Req::extensions) else {
            return core::ptr::null_mut();
        };
        let s = stack::new_stack();
        // SAFETY: fresh, exclusive stack.
        if let Some(st) = unsafe { ffi::handle_mut(s) } {
            for e in exts {
                st.push_ptr(ffi::into_raw(e).cast());
            }
        }
        s
    })
}

/// Extensions from a caller's stack.
///
/// # Safety
///
/// `exts`: null or stack of valid `X509_EXTENSION`s.
unsafe fn stack_exts<'a>(exts: *const Stack) -> Vec<&'a X509Ext> {
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `stack`, `p.cast`.
    unsafe { stack::stack(exts) }.map_or_else(Vec::new, |s| {
        s.items()
            .iter()
            // SAFETY: valid `X509_EXTENSION` elements (contract).
            .filter_map(|&p| unsafe { p.cast::<X509Ext>().as_ref() })
            .collect()
    })
}

/// `X509_REQ_add_extensions`: completes (or creates) the extension
/// request; an extension of the same type is replaced.
///
/// # Safety
///
/// `r`: valid, exclusive request; `exts`: null or valid stack.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_add_extensions(r: *mut X509Req, exts: *const Stack) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `stack_exts`.
        let new = unsafe { stack_exts(exts) };
        if new.is_empty() {
            return 1;
        }
        // SAFETY: (a) `r`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(q) = (unsafe { req_mut(r) }) else {
            return 0;
        };
        let Ok(existing) = q.requested(&EXT_REQ) else {
            return 0;
        };
        let list: Vec<X509Ext> = match &existing {
            Some((_, old)) => {
                let mut l: Vec<X509Ext> = old.clone();
                for e in &new {
                    l.retain(|x| x.oid() != e.oid());
                    if !e.is_empty_keyid() {
                        l.push((*e).clone());
                    }
                }
                l
            }
            None => new.iter().map(|e| (*e).clone()).collect(),
        };
        let ders: Option<Vec<Vec<u8>>> = list.iter().map(X509Ext::der).collect();
        let attr = ders
            .and_then(|d| asn1::tlv(0x30, &d.concat()))
            .and_then(|seq| asn1::tlv(0x31, &seq))
            .and_then(|set| {
                let mut c = asn1::tlv(0x06, &EXT_REQ)?;
                c.extend_from_slice(&set);
                asn1::tlv(0x30, &c)
            });
        let Some(attr) = attr.and_then(|a| X509Attr::from_der(&a)) else {
            return 0;
        };
        let attr = Box::new(attr);
        if let Some((i, _)) = existing {
            q.attrs.remove(i);
        }
        q.attrs.push(attr);
        1
    })
}

/// Empty SKID / AKID (`= none`) in the request: refused at signing.
fn bad_keyid(q: &X509Req) -> bool {
    let bad = q
        .requested(&EXT_REQ)
        .ok()
        .flatten()
        .and_then(|(_, l)| l.into_iter().find(X509Ext::is_empty_keyid));
    if let Some(e) = bad {
        let sn = obj::OBJ_nid2sn(e.nid());
        // SAFETY: table name (static) or null.
        let sn = (!sn.is_null()).then(|| unsafe { CStr::from_ptr(sn) });
        raise!(
            lib::X509,
            146,
            c"ossl_ignored_x509_extension",
            &format!(
                "Invalid empty X.509 {} extension",
                sn.map(|s| s.to_string_lossy()).unwrap_or_default()
            )
        );
        return true;
    }
    false
}

/// `X509_REQ_sign_ctx`.
///
/// # Safety
///
/// `r`: null or valid, exclusive request; `ctx`: valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_sign_ctx(r: *mut X509Req, ctx: *mut EvpMdCtx) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `r`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(q) = (unsafe { req_mut(r) }) else {
            raise!(
                lib::X509,
                reason::PASSED_NULL_PARAMETER,
                c"X509_REQ_sign_ctx"
            );
            return 0;
        };
        if bad_keyid(q) {
            return 0;
        }
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(m) = (unsafe { ffi::handle_mut(ctx) }) else {
            raise!(
                lib::ASN1,
                asn1::r::CONTEXT_NOT_INITIALISED,
                c"ASN1_item_sign_ctx"
            );
            return 0;
        };
        let Some((key, alg)) = crate::pkey::item_signer(m) else {
            return 0;
        };
        let Some((alg_der, sig)) = crate::x509_set::sign_tbs(|_| q.info(), &key, &alg) else {
            return 0;
        };
        let Some(alg) = X509Algor::from_der(&alg_der) else {
            raise!(lib::ASN1, reason::INTERNAL_ERROR, c"ASN1_item_sign_ctx");
            return 0;
        };
        q.sig_alg = alg;
        q.signature = AsnString::signature(&sig);
        c_int::try_from(sig.len()).unwrap_or(0)
    })
}

/// `X509_REQ_sign`.
///
/// # Safety
///
/// `r`: null or valid, exclusive request; `pkey`: null or valid key;
/// `md`: null or valid `EVP_MD`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_sign(
    r: *mut X509Req,
    pkey: *mut EvpPkey,
    md: *const crate::digest::EvpMd,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `r`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(q) = (unsafe { req_mut(r) }) else {
            raise!(lib::X509, reason::PASSED_NULL_PARAMETER, c"X509_REQ_sign");
            return 0;
        };
        if bad_keyid(q) {
            return 0;
        }
        let sign = |m: *mut EvpMdCtx| {
            // SAFETY: `m`: context created by `with_sign_ctx`; `r`:
            // valid request (contract).
            unsafe { X509_REQ_sign_ctx(r, m) }
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `with_sign_ctx`.
        unsafe { crate::x509_set::with_sign_ctx(pkey, md, sign) }
    })
}

/// `X509_REQ_verify`: 1, 0 (wrong signature) or -1 (unsuitable key).
///
/// # Safety
///
/// `r`: valid request; `pkey`: valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_verify(r: *mut X509Req, pkey: *mut EvpPkey) -> c_int {
    const FUNC: &CStr = c"X509_REQ_verify";
    ffi::guard(-1, || {
        // SAFETY: (a) `r`, `pkey`: null (gives `None`) or a live object handed
        // out by this library (C contract), aligned by its `Box`; (b) valid for
        // the whole object; (c) shared borrow, no write to it during the call.
        let (Some(q), Some(k)) = (unsafe { req(r) }, unsafe { pkey_ref(pkey) }) else {
            return -1;
        };
        // SAFETY: valid request (contract).
        if unsafe { X509_REQ_get_version(r) } != X509_REQ_VERSION_1 {
            raise!(lib::X509, X509_R_UNSUPPORTED_VERSION, c"X509_REQ_verify_ex");
            return -1;
        }
        let Some(public) = k.store_public() else {
            return -1;
        };
        // SAFETY: valid key (contract).
        if !unsafe { crate::x509::key_matches_sig(pkey, sig_nid(&q.sig_alg.der_or_empty())) } {
            raise!(
                lib::ASN1,
                ASN1_R_WRONG_PUBLIC_KEY_TYPE,
                c"ASN1_item_verify_ctx"
            );
            return -1;
        }
        verify(q, &public, pkey, FUNC)
    })
}

/// Verifies the signature of `q` with `public` (C key `pkey`, for the
/// errors).
fn verify(q: &X509Req, public: &PublicKey, pkey: *mut EvpPkey, func: &CStr) -> c_int {
    let prohibited = |e: formats_store::Error| match e {
        formats_store::Error::Crypto(e @ crypto_core::Error::Prohibited { algorithm, .. }) => {
            err::prohibited(func, algorithm, &e);
            true
        }
        _ => false,
    };
    let Some(info) = q.info() else { return -1 };
    let alg_der = q.sig_alg.der_or_empty();
    let Ok(alg_id) = AlgorithmIdentifier::read(&mut Reader::new(&alg_der)) else {
        return -1;
    };
    let alg = match SignatureAlgorithm::from_algorithm(&alg_id) {
        Ok(a) => a,
        Err(e) => {
            if !prohibited(e) {
                raise!(lib::ASN1, 199, c"ASN1_item_verify_ctx");
            }
            return 0;
        }
    };
    let sig_der = q.signature.bit_string_der().unwrap_or_default();
    let sig = Reader::new(&sig_der)
        .bit_string()
        .ok()
        .and_then(|b| b.as_octets().map(<[u8]>::to_vec))
        .unwrap_or_default();
    match public.verify(&alg, &info, &sig) {
        Ok(()) => 1,
        Err(e) => {
            if !prohibited(e) {
                // SAFETY: valid key (`X509_REQ_verify` contract).
                unsafe { crate::pkey::raise_item_verify_failure(pkey) };
            }
            0
        }
    }
}

/// `X509_REQ_check_private_key`.
///
/// # Safety
///
/// `r`: valid request; `pkey`: valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_check_private_key(
    r: *const X509Req,
    pkey: *mut EvpPkey,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `r`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let public = unsafe { req(r) }.map_or(core::ptr::null_mut(), |q| q.pubkey);
        // SAFETY: request's key (or null); `pkey` valid (contract).
        unsafe { crate::x509::check_key_pair(public, pkey, c"X509_REQ_check_private_key") }
    })
}

/// New request from a DER, or error recorded.
fn from_der(der: &[u8]) -> *mut X509Req {
    match X509Req::from_der(der) {
        Some(q) => ffi::into_raw(q),
        None => {
            crate::x509::asn1_error(c"X509_REQ");
            core::ptr::null_mut()
        }
    }
}

/// Frees a request (`d2i_output` callback).
///
/// # Safety
///
/// `o`: null or owned request.
unsafe fn free_req(o: *mut X509Req) {
    // SAFETY: (a)–(b) `o`: null or allocated by the matching constructor and
    // not yet freed (C contract); (c) ownership handed over, not used
    // afterwards.
    unsafe { ffi::free(o) };
}

/// `d2i_X509_REQ`.
///
/// # Safety
///
/// `a`: null or writable (`*a` null or request handed over); `pp`: buffer
/// readable over `length` bytes, advanced.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn d2i_X509_REQ(
    a: *mut *mut X509Req,
    pp: *mut *const c_uchar,
    length: c_long,
) -> *mut X509Req {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `pp`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(data) = (unsafe { crate::x509::d2i_input(pp, length) }) else {
            return core::ptr::null_mut();
        };
        let Ok(t) = Reader::new(data).read_tlv() else {
            crate::x509::asn1_error(c"X509_REQ");
            return core::ptr::null_mut();
        };
        let q = from_der(t.raw);
        if !q.is_null() {
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `d2i_output`.
            unsafe { crate::x509::d2i_output(a, pp, q, t.raw.len(), free_req) };
        }
        q
    })
}

/// Encoding, or `illegal zero content` for an unfinished request.
fn encoded(q: &X509Req) -> Option<Vec<u8>> {
    let d = q.encode();
    if d.is_none() {
        raise!(
            lib::ASN1,
            asn1::r::ILLEGAL_ZERO_CONTENT,
            c"ASN1_item_ex_i2d"
        );
    }
    d
}

/// `i2d_X509_REQ`.
///
/// # Safety
///
/// `a`: null or valid request; `pp`: `i2d` conventions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn i2d_X509_REQ(a: *const X509Req, pp: *mut *mut c_uchar) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        match unsafe { req(a) }.and_then(encoded) {
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `emit_der`.
            Some(der) => unsafe { crate::pem::emit_der(&der, pp) },
            None => -1,
        }
    })
}

/// `d2i_X509_REQ_bio`.
///
/// # Safety
///
/// `bp`: live BIO; `r`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn d2i_X509_REQ_bio(bp: *mut Bio, r: *mut *mut X509Req) -> *mut X509Req {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `bp`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(bio) = (unsafe { bio_mut(bp) }) else {
            return core::ptr::null_mut();
        };
        let got = bio.with_input(|input| match Reader::new(input).read_tlv() {
            Ok(t) => (t.raw.len(), from_der(t.raw)),
            Err(_) => {
                raise!(lib::ASN1, 142, c"asn1_d2i_read_bio");
                (input.len(), core::ptr::null_mut())
            }
        });
        let Some(q) = got.filter(|p| !p.is_null()) else {
            return core::ptr::null_mut();
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `replace_out`.
        unsafe { replace_out(r, q) };
        q
    })
}

/// `*out` replaced by `q` (old request freed).
///
/// # Safety
///
/// `out`: null or writable (`*out` null or request handed over).
unsafe fn replace_out(out: *mut *mut X509Req, q: *mut X509Req) {
    if out.is_null() {
        return;
    }
    // SAFETY: writable (contract).
    let old = unsafe { out.read() };
    if old != q {
        // SAFETY: old request handed over (contract).
        unsafe { free_req(old) };
    }
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `out.write`.
    unsafe { out.write(q) };
}

/// `i2d_X509_REQ_bio`.
///
/// # Safety
///
/// `bp`: live BIO; `r`: valid request.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn i2d_X509_REQ_bio(bp: *mut Bio, r: *const X509Req) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `req`, `bio_mut`.
        let (Some(q), Some(b)) = (unsafe { req(r) }, unsafe { bio_mut(bp) }) else {
            return 0;
        };
        encoded(q).map_or(0, |der| c_int::from(b.write_all(&der)))
    })
}

/// `PEM_read_bio_X509_REQ`: first `CERTIFICATE REQUEST` or
/// `NEW CERTIFICATE REQUEST`.
///
/// # Safety
///
/// `bp`: live BIO; `r`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_read_bio_X509_REQ(
    bp: *mut Bio,
    r: *mut *mut X509Req,
    _cb: *mut c_void,
    _u: *mut c_void,
) -> *mut X509Req {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `bp`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(bio) = (unsafe { bio_mut(bp) }) else {
            return core::ptr::null_mut();
        };
        let got = bio.with_input(|input| {
            let mut rest = input;
            while let Ok((block, after)) = formats_store::pem::parse(rest) {
                let end = input.len() - after.len();
                rest = after;
                let l = block.label().as_str();
                if l != "CERTIFICATE REQUEST" && l != "NEW CERTIFICATE REQUEST" {
                    continue;
                }
                let Ok(der) = block.decode_public() else {
                    raise!(lib::PEM, 100, c"PEM_read_bio_ex");
                    return (end, core::ptr::null_mut());
                };
                return (end, from_der(&der));
            }
            raise!(
                lib::PEM,
                PEM_R_NO_START_LINE,
                c"get_name",
                "Expecting: CERTIFICATE REQUEST"
            );
            (input.len(), core::ptr::null_mut())
        });
        let Some(q) = got.filter(|p| !p.is_null()) else {
            return core::ptr::null_mut();
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `replace_out`.
        unsafe { replace_out(r, q) };
        q
    })
}

/// Writes `r` as PEM under the label `label`.
///
/// # Safety
///
/// `bp`: live BIO; `r`: valid request.
unsafe fn pem_write(bp: *mut Bio, r: *const X509Req, label: &str) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `r`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(der) = (unsafe { req(r) }).and_then(encoded) else {
            return 0;
        };
        let Ok(pem) = formats_store::pem::encode_public(label, &der) else {
            return 0;
        };
        // SAFETY: (a) `bp`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        unsafe { bio_mut(bp) }.map_or(0, |b| c_int::from(b.write_all(pem.as_bytes())))
    })
}

/// `PEM_write_bio_X509_REQ`.
///
/// # Safety
///
/// `bp`: live BIO; `r`: valid request.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_write_bio_X509_REQ(bp: *mut Bio, r: *const X509Req) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `pem_write`.
        unsafe { pem_write(bp, r, "CERTIFICATE REQUEST") }
    })
}

/// `PEM_write_bio_X509_REQ_NEW`.
///
/// # Safety
///
/// See [`PEM_write_bio_X509_REQ`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_write_bio_X509_REQ_NEW(bp: *mut Bio, r: *const X509Req) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `pem_write`.
        unsafe { pem_write(bp, r, "NEW CERTIFICATE REQUEST") }
    })
}

/// `X509_REQ_print_ex` (`req -text`).
///
/// # Safety
///
/// `bp`: live BIO; `r`: valid request.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_print_ex(
    bp: *mut Bio,
    r: *const X509Req,
    nmflag: core::ffi::c_ulong,
    _cflag: core::ffi::c_ulong,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `r`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(der) = (unsafe { req(r) }).and_then(X509Req::encode) else {
            return 0;
        };
        let Ok(parsed) = pki_x509::CertificationRequest::parse(&der) else {
            return 0;
        };
        let fl = u32::try_from(nmflag & 0xFFFF_FFFF).unwrap_or(0);
        let Ok(text) = display::req_text(&parsed, fl) else {
            return 0;
        };
        // SAFETY: (a) `bp`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        unsafe { bio_mut(bp) }.map_or(0, |b| c_int::from(b.write_all(&text)))
    })
}

/// `X509_REQ_print`.
///
/// # Safety
///
/// See [`X509_REQ_print_ex`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_print(bp: *mut Bio, r: *const X509Req) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `X509_REQ_print_ex`.
        unsafe { X509_REQ_print_ex(bp, r, 0, 0) }
    })
}

/// `X509_to_X509_REQ`: subject and key of the certificate, signed by `pkey`
/// if it is provided.
///
/// # Safety
///
/// `x`: valid certificate; `pkey`: null or valid key; `md`: null or
/// valid `EVP_MD`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_to_X509_REQ(
    x: *const X509,
    pkey: *mut EvpPkey,
    md: *const crate::digest::EvpMd,
) -> *mut X509Req {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(c) = (unsafe { x509(x) }) else {
            return core::ptr::null_mut();
        };
        let mut q = X509Req::empty();
        q.version = AsnString::integer(&[0]);
        q.subject = c.subject.clone();
        let r = ffi::into_raw(q);
        // SAFETY: request created above; certificate's key.
        let ok = unsafe { X509_REQ_set_pubkey(r, c.pubkey) } == 1
            // SAFETY: likewise; contract forwarded.
            && (pkey.is_null() || unsafe { X509_REQ_sign(r, pkey, md) } > 0);
        if !ok {
            // SAFETY: request created above, freed once.
            unsafe { X509_REQ_free(r) };
            return core::ptr::null_mut();
        }
        r
    })
}

/// Subject and SPKI of a request (`X509V3_CTX` context).
///
/// # Safety
///
/// `p`: null or valid request.
pub(crate) unsafe fn subject_of(p: *const c_void) -> Option<(Vec<u8>, Vec<u8>)> {
    // SAFETY: (a) `p.cast()`: null (gives `None`) or a live object handed out
    // by this library (C contract), aligned by its `Box`; (b) valid for the
    // whole object; (c) shared borrow, no write to it during the call.
    unsafe { req(p.cast()) }.map(|q| (q.subject.der().to_vec(), q.spki.clone()))
}

// ---------------------------------------------------------------------------
// Batch 8c: attributes, raw signature, digest, X509_REQ_to_X509
// ---------------------------------------------------------------------------

/// `NID_ext_req`.
const NID_EXT_REQ: c_int = 172;
/// `NID_ms_ext_req`.
const NID_MS_EXT_REQ: c_int = 171;
/// NIDs of the recognised extension requests (`X509_REQ_get_extension_nids`),
/// terminated by `NID_undef`.
static EXT_NIDS: [c_int; 3] = [NID_EXT_REQ, NID_MS_EXT_REQ, 0];
/// Refusal to write attributes (decisions.md §1.13).
const ATTR_REFUSAL: &str = "writing certification request attributes is not provided by OpenTLS \
     (decisions.md \u{a7}1.13); only the extension request (extensionRequest) is written, \
     by X509_REQ_add_extensions";

/// `X509_REQ_new_ex` (context and properties have no effect).
#[unsafe(no_mangle)]
pub extern "C" fn X509_REQ_new_ex(_libctx: *mut c_void, _propq: *const c_char) -> *mut X509Req {
    crate::ffi::guard(core::ptr::null_mut(), || X509_REQ_new())
}

/// `X509_REQ_verify_ex` (context and properties have no effect).
///
/// # Safety
///
/// See [`X509_REQ_verify`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_verify_ex(
    r: *mut X509Req,
    pkey: *mut EvpPkey,
    _libctx: *mut c_void,
    _propq: *const c_char,
) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `X509_REQ_verify`.
        unsafe { X509_REQ_verify(r, pkey) }
    })
}

/// `X509_REQ_get_attr_count` (-1 without a request, like `sk_num(NULL)`).
///
/// # Safety
///
/// `r`: null or valid request.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_get_attr_count(r: *const X509Req) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `r`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { req(r) }.map_or(-1, |q| c_int::try_from(q.attrs.len()).unwrap_or(c_int::MAX))
    })
}

/// First attribute of type `oid` after `lastpos` (-1 if there is none).
fn attr_by_oid(q: &X509Req, oid: &[u8], lastpos: c_int) -> c_int {
    let start = usize::try_from(lastpos.saturating_add(1)).unwrap_or(0);
    q.attrs
        .iter()
        .enumerate()
        .skip(start)
        .find(|(_, a)| a.oid() == oid)
        .and_then(|(i, _)| c_int::try_from(i).ok())
        .unwrap_or(-1)
}

/// `X509_REQ_get_attr_by_NID`: index, -1 if there is none, -2 for an
/// unknown NID.
///
/// # Safety
///
/// `r`: valid request.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_get_attr_by_NID(
    r: *const X509Req,
    nid: c_int,
    lastpos: c_int,
) -> c_int {
    ffi::guard(-2, || {
        let o = obj::OBJ_nid2obj(nid);
        // SAFETY: table object (or null).
        let Some(oid) = (unsafe { obj::der_of(o) }) else {
            return -2;
        };
        // SAFETY: (a) `r`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { req(r) }.map_or(-1, |q| attr_by_oid(q, &oid, lastpos))
    })
}

/// `X509_REQ_get_attr_by_OBJ`.
///
/// # Safety
///
/// `r`: valid request; `o`: valid object.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_get_attr_by_OBJ(
    r: *const X509Req,
    o: *const obj::AsnObject,
    lastpos: c_int,
) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `req`, `der_of`.
        match (unsafe { req(r) }, unsafe { obj::der_of(o) }) {
            (Some(q), Some(oid)) => attr_by_oid(q, &oid, lastpos),
            _ => -1,
        }
    })
}

/// Valid attribute index, or `passed invalid argument`.
fn attr_index(q: &X509Req, loc: c_int, func: &CStr) -> Option<usize> {
    let i = usize::try_from(loc).ok().filter(|&i| i < q.attrs.len());
    if i.is_none() {
        raise!(lib::X509, reason::PASSED_INVALID_ARGUMENT, func);
    }
    i
}

/// `X509_REQ_get_attr` (sub-object of the request).
///
/// # Safety
///
/// `r`: valid request.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_get_attr(r: *const X509Req, loc: c_int) -> *mut X509Attr {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `r`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(q) = (unsafe { req(r) }) else {
            raise!(
                lib::X509,
                reason::PASSED_INVALID_ARGUMENT,
                c"X509at_get_attr"
            );
            return core::ptr::null_mut();
        };
        attr_index(q, loc, c"X509at_get_attr")
            .and_then(|i| q.attrs.get(i))
            .map_or(core::ptr::null_mut(), |a| {
                core::ptr::from_ref::<X509Attr>(a).cast_mut()
            })
    })
}

/// `X509_REQ_delete_attr`: the removed attribute is returned to the caller
/// (`X509_ATTRIBUTE_free`).
///
/// # Safety
///
/// `r`: valid, exclusive request.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_delete_attr(r: *mut X509Req, loc: c_int) -> *mut X509Attr {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `r`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(q) = (unsafe { req_mut(r) }) else {
            raise!(
                lib::X509,
                reason::PASSED_INVALID_ARGUMENT,
                c"X509at_delete_attr"
            );
            return core::ptr::null_mut();
        };
        match attr_index(q, loc, c"X509at_delete_attr") {
            Some(i) => Box::into_raw(q.attrs.remove(i)),
            None => core::ptr::null_mut(),
        }
    })
}

/// Refusal to add an attribute.
fn refuse_attr(func: &CStr) -> c_int {
    raise!(lib::X509, reason::UNSUPPORTED, func, ATTR_REFUSAL);
    0
}

/// `X509_REQ_add1_attr`: refused (decisions.md §1.13).
#[unsafe(no_mangle)]
pub extern "C" fn X509_REQ_add1_attr(_r: *mut X509Req, _attr: *mut X509Attr) -> c_int {
    ffi::guard(0, || refuse_attr(c"X509_REQ_add1_attr"))
}

/// `X509_REQ_add1_attr_by_OBJ`: refused (decisions.md §1.13).
#[unsafe(no_mangle)]
pub extern "C" fn X509_REQ_add1_attr_by_OBJ(
    _r: *mut X509Req,
    _obj: *const obj::AsnObject,
    _type: c_int,
    _bytes: *const c_uchar,
    _len: c_int,
) -> c_int {
    ffi::guard(0, || refuse_attr(c"X509_REQ_add1_attr_by_OBJ"))
}

/// `X509_REQ_add1_attr_by_NID`: refused (decisions.md §1.13).
#[unsafe(no_mangle)]
pub extern "C" fn X509_REQ_add1_attr_by_NID(
    _r: *mut X509Req,
    _nid: c_int,
    _type: c_int,
    _bytes: *const c_uchar,
    _len: c_int,
) -> c_int {
    ffi::guard(0, || refuse_attr(c"X509_REQ_add1_attr_by_NID"))
}

/// `X509_REQ_add1_attr_by_txt`: refused (decisions.md §1.13).
#[unsafe(no_mangle)]
pub extern "C" fn X509_REQ_add1_attr_by_txt(
    _r: *mut X509Req,
    _attrname: *const c_char,
    _type: c_int,
    _bytes: *const c_uchar,
    _len: c_int,
) -> c_int {
    ffi::guard(0, || refuse_attr(c"X509_REQ_add1_attr_by_txt"))
}

/// `X509_REQ_extension_nid`: NID of a recognised extension request?
#[unsafe(no_mangle)]
pub extern "C" fn X509_REQ_extension_nid(nid: c_int) -> c_int {
    crate::ffi::guard(0, || {
        c_int::from(EXT_NIDS.iter().any(|&n| n != 0 && n == nid))
    })
}

/// `X509_REQ_get_extension_nids`: `NID_ext_req`, `NID_ms_ext_req`,
/// `NID_undef` (read-only array).
#[unsafe(no_mangle)]
pub extern "C" fn X509_REQ_get_extension_nids() -> *mut c_int {
    crate::ffi::guard(core::ptr::null_mut(), || EXT_NIDS.as_ptr().cast_mut())
}

/// `X509_REQ_set_extension_nids`: no effect (no modifiable global
/// state, CLAUDE.md §0.1); the list stays OpenSSL's.
#[unsafe(no_mangle)]
pub extern "C" fn X509_REQ_set_extension_nids(_nids: *mut c_int) {
    crate::ffi::guard((), || {})
}

/// `X509_REQ_add_extensions_nid`: `NID_ext_req` only (like
/// `X509_REQ_add_extensions`); any other attribute is refused (§1.13).
///
/// # Safety
///
/// See [`X509_REQ_add_extensions`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_add_extensions_nid(
    r: *mut X509Req,
    exts: *const Stack,
    nid: c_int,
) -> c_int {
    ffi::guard(0, || {
        if nid != NID_EXT_REQ {
            return refuse_attr(c"X509_REQ_add_extensions_nid");
        }
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `X509_REQ_add_extensions`.
        unsafe { X509_REQ_add_extensions(r, exts) }
    })
}

/// `X509_REQ_digest`: digest of the request's DER encoding.
///
/// # Safety
///
/// `data`: valid request; `md`, `out`, `len`: see `X509_digest`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_digest(
    data: *const X509Req,
    md: *const crate::digest::EvpMd,
    out: *mut c_uchar,
    len: *mut core::ffi::c_uint,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `data`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { req(data) }
            .and_then(encoded)
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `digest_into`.
            .map_or(0, |d| unsafe { crate::x509::digest_into(&d, md, out, len) })
    })
}

/// `X509_REQ_get0_signature`: signature and algorithm (sub-objects of the
/// request); `psig` and `palg` optional.
///
/// # Safety
///
/// `r`: valid request; `psig`, `palg`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_get0_signature(
    r: *const X509Req,
    psig: *mut *const AsnString,
    palg: *mut *const X509Algor,
) {
    ffi::guard((), || {
        // SAFETY: (a) `r`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        if let Some(q) = unsafe { req(r) } {
            // SAFETY: writable or null (contract).
            unsafe { ffi::set(psig, core::ptr::from_ref(&q.signature)) };
            // SAFETY: (a) `palg`: nullness tested by `ffi::set`, unaligned
            // write; (b) writable for one value (C contract); (c) exclusive
            // during the call.
            unsafe { ffi::set(palg, core::ptr::from_ref(&q.sig_alg)) };
        }
    });
}

/// `X509_REQ_set0_signature`: `psig` (BIT STRING) is handed over.
///
/// # Safety
///
/// `r`: valid, exclusive request; `psig`: null or string handed over.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_set0_signature(r: *mut X509Req, psig: *mut AsnString) {
    ffi::guard((), || {
        // SAFETY: string handed over by the caller (contract).
        let sig = unsafe { ffi::take(psig) };
        // SAFETY: (a) `r`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(q) = unsafe { req_mut(r) } {
            q.signature = sig.unwrap_or_else(|| AsnString::signature(&[]));
        }
    });
}

/// `X509_REQ_set1_signature_algo`: copy of `palg`.
///
/// # Safety
///
/// `r`: valid, exclusive request; `palg`: null or valid algorithm.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_set1_signature_algo(
    r: *mut X509Req,
    palg: *const X509Algor,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `req_mut`, `algor`.
        match (unsafe { req_mut(r) }, unsafe {
            crate::asn1_type::algor(palg)
        }) {
            (Some(q), Some(a)) => {
                q.sig_alg = a.clone();
                1
            }
            _ => 0,
        }
    })
}

/// `X509_REQ_to_X509`: self-issued certificate whose subject and key are
/// those of the request, valid for `days` days, signed by `pkey` with MD5
/// as OpenSSL does — hence refused by the policy for RSA and ECDSA (MD5
/// proscribed, CLAUDE.md §0.2), and refused by OpenSSL itself for EdDSA
/// and post-quantum signatures (no explicit digest).
///
/// # Safety
///
/// `r`: valid request; `pkey`: null or valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REQ_to_X509(
    r: *const X509Req,
    days: c_int,
    pkey: *mut EvpPkey,
) -> *mut X509 {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `r`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(q) = (unsafe { req(r) }) else {
            return core::ptr::null_mut();
        };
        let x = crate::x509_set::X509_new();
        // SAFETY: fresh, exclusive certificate; valid sub-objects of `q`.
        let ok = unsafe { build_from_req(x, q, days) }
            // SAFETY: likewise; `pkey` null or valid (contract).
            && unsafe { sign_md5(x, pkey) };
        if !ok {
            // SAFETY: certificate created above, returned once.
            unsafe { crate::x509::X509_free(x) };
            return core::ptr::null_mut();
        }
        x
    })
}

/// MD5 signature of `X509_REQ_to_X509`: explicit policy refusal for the
/// keys that take a digest (RSA, RSA-PSS, ECDSA); for the others (and an
/// absent key), `X509_sign` returns the same errors as OpenSSL
/// ("Explicit digest not allowed"…).
///
/// # Safety
///
/// `x`: valid, exclusive certificate; `pkey`: null or valid key.
unsafe fn sign_md5(x: *mut X509, pkey: *mut EvpPkey) -> bool {
    /// `EVP_PKEY_RSA`, `EVP_PKEY_RSA_PSS`, `EVP_PKEY_EC`.
    const DIGEST_KEYS: [c_int; 3] = [6, 912, 408];
    // SAFETY: valid key (contract).
    if !pkey.is_null() && DIGEST_KEYS.contains(&unsafe { crate::pkey::EVP_PKEY_get_id(pkey) }) {
        crate::digest::refused(c"X509_REQ_to_X509", "MD5");
        return false;
    }
    // SAFETY: contract forwarded; digest refused (no error recorded).
    unsafe { crate::x509_set::X509_sign(x, pkey, crate::digest::refused_object()) > 0 }
}

/// Fields of the `X509_REQ_to_X509` certificate (version 3 if the request
/// has attributes, like OpenSSL).
///
/// # Safety
///
/// `x`: valid, exclusive certificate.
unsafe fn build_from_req(x: *mut X509, q: &X509Req, days: c_int) -> bool {
    use crate::x509_set as s;
    let validity = c_long::from(days).saturating_mul(60 * 60 * 24);
    let subject = core::ptr::from_ref(&q.subject);
    // SAFETY: `x` valid (contract).
    let not_before = unsafe { s::X509_getm_notBefore(x) };
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of
    // `X509_getm_notAfter`.
    let not_after = unsafe { s::X509_getm_notAfter(x) };
    // SAFETY: `x` valid (contract); valid request subject.
    (q.attrs.is_empty() || unsafe { s::X509_set_version(x, 2) } == 1)
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `X509_set_subject_name`.
        && unsafe { s::X509_set_subject_name(x, subject) } == 1
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `X509_set_issuer_name`.
        && unsafe { s::X509_set_issuer_name(x, subject) } == 1
        // SAFETY: dates of certificate `x`.
        && !unsafe { asn1::X509_gmtime_adj(not_before, 0) }.is_null()
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `X509_gmtime_adj`.
        && !unsafe { asn1::X509_gmtime_adj(not_after, validity) }.is_null()
        // Request's key (null: refused).
        && !q.pubkey.is_null()
        // SAFETY: request's key, valid.
        && unsafe { s::X509_set_pubkey(x, q.pubkey) } == 1
}
