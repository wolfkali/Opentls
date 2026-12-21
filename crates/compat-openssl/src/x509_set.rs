//! Construction and signing of certificates (batch 8a): `X509_new`,
//! `X509_set_*`, modifiable dates and serial number, extensions
//! (`X509_add_ext`, `X509_delete_ext`…), `X509_sign`, `X509_sign_ctx`.
//!
//! Like OpenSSL, signing (`ASN1_item_sign_ctx`) moves the version to
//! v3 as soon as there are extensions, refuses an empty SKID / AKID
//! (`= none`), writes the same `AlgorithmIdentifier` into the TBS and the
//! envelope, and returns the signature size. The algorithm comes from the
//! `EVP_DigestSignInit` context (PKCS#1 v1.5 or PSS, ECDSA, EdDSA,
//! ML-DSA, SLH-DSA); a proscribed digest (SHA-1…) is already refused there
//! by the policy.
//!
//! Intended deviation: `X509_set_pubkey` keeps a **public** copy of the key
//! (never the caller's private key), so that `X509_get0_pubkey`
//! does not return the same pointer.

use core::ffi::{c_int, c_long};

use crate::asn1::{self, AsnString};
use crate::digest::EvpMdCtx;
use crate::err::{self, lib, raise, reason};
use crate::ffi;
use crate::obj::{self, AsnObject};
use crate::pkey::{EvpPkey, from_store_public, pkey_ref};
use crate::x509::{X509, X509Ext, X509Name};

/// `X509_R_INVALID_EXTENSION`.
const X509_R_INVALID_EXTENSION: c_int = 146;
/// `RSA_R_MISSING_PRIVATE_KEY`.
const RSA_R_MISSING_PRIVATE_KEY: c_int = 179;

/// `X509 *` → `&mut X509`.
///
/// # Safety
///
/// `p`: null or valid certificate, not read elsewhere during `'a`.
unsafe fn cert_mut<'a>(p: *mut X509) -> Option<&'a mut X509> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    unsafe { ffi::handle_mut(p) }
}

/// `X509_new`.
#[unsafe(no_mangle)]
pub extern "C" fn X509_new() -> *mut X509 {
    ffi::guard(core::ptr::null_mut(), || ffi::into_raw(X509::empty()))
}

/// `X509_set_version` (0: v1, 2: v3; value kept as is).
///
/// # Safety
///
/// `x`: null or valid, exclusive certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_set_version(x: *mut X509, version: c_long) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        unsafe { cert_mut(x) }.map_or(0, |c| {
            c.version = version;
            c.explicit_v1 = false;
            c.modified = true;
            1
        })
    })
}

/// `X509_set_serialNumber` (copy).
///
/// # Safety
///
/// `x`: null or valid, exclusive certificate; `serial`: valid integer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_set_serialNumber(x: *mut X509, serial: *const AsnString) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { cert_mut(x) }) else {
            return 0;
        };
        if core::ptr::eq(&c.serial, serial) {
            return 1;
        }
        // SAFETY: (a) `serial`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { asn1::string(serial) }.map_or(0, |s| {
            c.serial = s.clone();
            c.modified = true;
            1
        })
    })
}

/// Declares `X509_set_subject_name` / `X509_set_issuer_name` (copy).
macro_rules! set_name {
    ($($fname:ident => $field:ident;)+) => {$(
        #[doc = concat!("`", stringify!($fname), "` (copy of the name).")]
        ///
        /// # Safety
        ///
        /// `x`: null or valid, exclusive certificate; `name`: null or valid
        /// name.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $fname(x: *mut X509, name: *const X509Name) -> c_int {
            ffi::guard(0, || {
                // SAFETY: (a) `x`: null (gives `None`) or a live object handed
                // out by this library (C contract), aligned by its `Box`; (b)
                // valid for the whole object; (c) exclusive borrow for the call
                // (the C API forbids concurrent use of one object).
                let Some(c) = (unsafe { cert_mut(x) }) else {
                    return 0;
                };
                if core::ptr::eq(&c.$field, name) {
                    return 1;
                }
                // SAFETY: (a) `name`: null (gives `None`) or a live object
                // handed out by this library (C contract), aligned by its
                // `Box`; (b) valid for the whole object; (c) shared borrow, no
                // write to it during the call.
                unsafe { name.as_ref() }.map_or(0, |n| {
                    c.$field = n.clone();
                    c.modified = true;
                    1
                })
            })
        }
    )+};
}

set_name! {
    X509_set_subject_name => subject;
    X509_set_issuer_name => issuer;
}

/// Declares `X509_getm_notBefore` / `X509_getm_notAfter` and
/// `X509_set1_notBefore` / `X509_set1_notAfter`.
macro_rules! times {
    ($($getm:ident, $set1:ident => $field:ident;)+) => {$(
        #[doc = concat!("`", stringify!($getm), "`: date modifiable in place.")]
        ///
        /// # Safety
        ///
        /// `x`: null or valid certificate.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $getm(x: *mut X509) -> *mut AsnString {
            crate::ffi::guard(core::ptr::null_mut(), || {
                // SAFETY: (a) `x`: null (gives `None`) or a live object handed
                // out by this library (C contract), aligned by its `Box`; (b)
                // valid for the whole object; (c) exclusive borrow for the call
                // (the C API forbids concurrent use of one object).
                unsafe { cert_mut(x) }.map_or(core::ptr::null_mut(), |c| &raw mut c.$field)
            })
        }

        #[doc = concat!("`", stringify!($set1), "` (copy).")]
        ///
        /// # Safety
        ///
        /// `x`: null or valid, exclusive certificate; `tm`: null or valid
        /// date.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $set1(x: *mut X509, tm: *const AsnString) -> c_int {
            ffi::guard(0, || {
                // SAFETY: (a) `x`: null (gives `None`) or a live object handed
                // out by this library (C contract), aligned by its `Box`; (b)
                // valid for the whole object; (c) exclusive borrow for the call
                // (the C API forbids concurrent use of one object).
                let Some(c) = (unsafe { cert_mut(x) }) else {
                    return 0;
                };
                if core::ptr::eq(&c.$field, tm) {
                    return 1;
                }
                // SAFETY: (a) `tm`: null (gives `None`) or a live object handed
                // out by this library (C contract), aligned by its `Box`; (b)
                // valid for the whole object; (c) shared borrow, no write to it
                // during the call.
                unsafe { asn1::string(tm) }.map_or(0, |t| {
                    c.$field = t.clone();
                    c.modified = true;
                    1
                })
            })
        }
    )+};
}

times! {
    X509_getm_notBefore, X509_set1_notBefore => not_before;
    X509_getm_notAfter, X509_set1_notAfter => not_after;
}

/// `X509_set_pubkey`: public key of the certificate (public copy of
/// `pkey`).
///
/// # Safety
///
/// `x`: null or valid, exclusive certificate; `pkey`: null or valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_set_pubkey(x: *mut X509, pkey: *mut EvpPkey) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `cert_mut`, `pkey_ref`.
        let (Some(c), Some(k)) = (unsafe { cert_mut(x) }, unsafe { pkey_ref(pkey) }) else {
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
        // SAFETY: old reference held by the certificate (or null).
        unsafe { crate::pkey::EVP_PKEY_free(c.pubkey) };
        c.pubkey = p;
        c.spki = spki;
        c.xpub = std::sync::OnceLock::new();
        c.modified = true;
        1
    })
}

/// `X509_add_ext` (copy): `loc` out of bounds: at the end; an empty SKID or
/// AKID (`= none`) is not added (`X509v3_add_ext`).
///
/// # Safety
///
/// `x`: valid, exclusive certificate; `ex`: valid extension.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_add_ext(x: *mut X509, ex: *const X509Ext, loc: c_int) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `cert_mut`, `ex.as_ref`.
        let (Some(c), Some(e)) = (unsafe { cert_mut(x) }, unsafe { ex.as_ref() }) else {
            raise!(lib::X509, reason::PASSED_NULL_PARAMETER, c"X509v3_add_ext");
            return 0;
        };
        if e.is_empty_keyid() {
            return 1;
        }
        let n = c.exts.len();
        let loc = usize::try_from(loc).map_or(n, |l| l.min(n));
        c.exts.insert(loc, Box::new(e.clone()));
        c.modified = true;
        1
    })
}

/// `X509_delete_ext`: removed extension (to be freed by the caller).
///
/// # Safety
///
/// `x`: valid, exclusive certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_delete_ext(x: *mut X509, loc: c_int) -> *mut X509Ext {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { cert_mut(x) }) else {
            return core::ptr::null_mut();
        };
        usize::try_from(loc)
            .ok()
            .filter(|&i| i < c.exts.len())
            .map_or(core::ptr::null_mut(), |i| {
                c.modified = true;
                Box::into_raw(c.exts.remove(i))
            })
    })
}

/// First index after `lastpos` (negative: from the start) whose
/// extension satisfies `pred`; -1 otherwise.
fn ext_index(c: &X509, lastpos: c_int, pred: impl Fn(&X509Ext) -> bool) -> c_int {
    let start = usize::try_from(lastpos.max(-1) + 1).unwrap_or(0);
    c.exts
        .iter()
        .enumerate()
        .skip(start)
        .find(|(_, e)| pred(e))
        .map_or(-1, |(i, _)| c_int::try_from(i).unwrap_or(-1))
}

/// `X509_get_ext_by_OBJ`.
///
/// # Safety
///
/// `x`: valid certificate; `o`: valid object.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_get_ext_by_OBJ(
    x: *const X509,
    o: *const AsnObject,
    lastpos: c_int,
) -> c_int {
    ffi::guard(-2, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `x509`, `der_of`.
        let (Some(c), Some(oid)) = (unsafe { crate::x509::x509(x) }, unsafe { obj::der_of(o) })
        else {
            return -2;
        };
        ext_index(c, lastpos, |e| e.oid() == oid.as_slice())
    })
}

/// `X509_get_ext_by_critical`.
///
/// # Safety
///
/// `x`: valid certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_get_ext_by_critical(
    x: *const X509,
    crit: c_int,
    lastpos: c_int,
) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { crate::x509::x509(x) }.map_or(-1, |c| {
            ext_index(c, lastpos, |e| e.critical() == (crit != 0))
        })
    })
}

/// Common checks of `X509_sign` / `X509_sign_ctx`: empty SKID / AKID
/// refused, version v3 as soon as there are extensions.
fn prepare(c: &mut X509) -> bool {
    if let Some(e) = c.exts.iter().find(|e| e.is_empty_keyid()) {
        let sn = obj::OBJ_nid2sn(e.nid());
        // SAFETY: table name (static) or null.
        let sn = (!sn.is_null()).then(|| unsafe { core::ffi::CStr::from_ptr(sn) });
        raise!(
            lib::X509,
            X509_R_INVALID_EXTENSION,
            c"ossl_ignored_x509_extension",
            &format!(
                "Invalid empty X.509 {} extension",
                sn.map(|s| s.to_string_lossy()).unwrap_or_default()
            )
        );
        return false;
    }
    if !c.exts.is_empty() {
        c.version = 2;
    }
    c.modified = true;
    true
}

/// Signs the current TBS of `c` with `key` and `alg`: algorithm written into
/// the TBS and the envelope, signature stored; signature size or 0.
pub(crate) fn sign_tbs(
    tbs_of: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
    key: &formats_store::key::PrivateKey,
    alg: &formats_store::signature::SignatureAlgorithm,
) -> Option<(Vec<u8>, Vec<u8>)> {
    let Ok(alg_der) = alg.to_der() else {
        raise!(
            lib::ASN1,
            asn1::r::DIGEST_AND_KEY_TYPE_NOT_SUPPORTED,
            c"ASN1_item_sign_ctx"
        );
        return None;
    };
    let Some(tbs) = tbs_of(&alg_der) else {
        raise!(lib::ASN1, reason::INTERNAL_ERROR, c"ASN1_item_sign_ctx");
        return None;
    };
    match key.sign(alg, &tbs) {
        Ok(sig) => Some((alg_der, sig)),
        Err(formats_store::Error::Crypto(e @ crypto_core::Error::Prohibited { algorithm, .. })) => {
            err::prohibited(c"ASN1_item_sign_ctx", algorithm, &e);
            None
        }
        Err(_) => {
            raise!(lib::ASN1, reason::EVP_LIB, c"ASN1_item_sign_ctx");
            None
        }
    }
}

/// `X509_sign_ctx`: signs with the context prepared by
/// `EVP_DigestSignInit`; signature size, or 0.
///
/// # Safety
///
/// `x`: null or valid, exclusive certificate; `ctx`: valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_sign_ctx(x: *mut X509, ctx: *mut EvpMdCtx) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { cert_mut(x) }) else {
            raise!(lib::X509, reason::PASSED_NULL_PARAMETER, c"X509_sign_ctx");
            return 0;
        };
        if !prepare(c) {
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
        let Some((alg_der, sig)) = sign_tbs(|a| c.tbs(a, false), &key, &alg) else {
            return 0;
        };
        let Some(alg) = crate::asn1_type::X509Algor::from_der(&alg_der) else {
            raise!(lib::ASN1, reason::INTERNAL_ERROR, c"ASN1_item_sign_ctx");
            return 0;
        };
        c.sig_alg = alg;
        c.signature = crate::asn1::AsnString::signature(&sig);
        c_int::try_from(sig.len()).unwrap_or(0)
    })
}

/// Prepares a signing context for `X509_sign` / `X509_REQ_sign`
/// (errors of `ASN1_item_sign_ex` for an absent or public key) then
/// calls `f`.
///
/// # Safety
///
/// `pkey`: null or valid key; `md`: null or valid `EVP_MD`.
pub(crate) unsafe fn with_sign_ctx(
    pkey: *mut EvpPkey,
    md: *const crate::digest::EvpMd,
    f: impl FnOnce(*mut EvpMdCtx) -> c_int,
) -> c_int {
    // SAFETY: (a) `pkey`: null (gives `None`) or a live object handed out by
    // this library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    let Some(k) = (unsafe { pkey_ref(pkey) }) else {
        raise!(lib::EVP, reason::EVP_UNSUPPORTED_ALGORITHM, c"int_ctx_new");
        raise!(lib::ASN1, reason::EVP_LIB, c"ASN1_item_sign_ex");
        raise!(lib::ASN1, reason::EVP_LIB, c"ASN1_item_sign_ex");
        return 0;
    };
    if !k.has_private() {
        if matches!(
            k.family(),
            crate::pkey::Family::Rsa | crate::pkey::Family::RsaPss
        ) {
            raise!(
                lib::RSA,
                RSA_R_MISSING_PRIVATE_KEY,
                c"rsa_ossl_private_encrypt"
            );
            raise!(lib::PROV, reason::RSA_LIB, c"rsa_sign_directly");
        } else {
            raise!(
                lib::PROV,
                reason::PROV_NOT_A_PRIVATE_KEY,
                c"ASN1_item_sign_ctx"
            );
        }
        raise!(lib::ASN1, reason::EVP_LIB, c"ASN1_item_sign_ctx");
        return 0;
    }
    let m = crate::digest::EVP_MD_CTX_new();
    if m.is_null() {
        return 0;
    }
    // SAFETY: fresh context; valid key and digest (contract).
    let ok = unsafe {
        crate::pkey::EVP_DigestSignInit(m, core::ptr::null_mut(), md, core::ptr::null_mut(), pkey)
    };
    let r = if ok == 1 { f(m) } else { 0 };
    // SAFETY: context created above, freed once.
    unsafe { crate::digest::EVP_MD_CTX_free(m) };
    r
}

/// `X509_sign`: signs with `pkey` and `md` (null: the key's default, and
/// mandatory for EdDSA, ML-DSA, SLH-DSA); signature size, or 0.
///
/// # Safety
///
/// `x`: null or valid, exclusive certificate; `pkey`: null or valid key;
/// `md`: null or valid `EVP_MD`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_sign(
    x: *mut X509,
    pkey: *mut EvpPkey,
    md: *const crate::digest::EvpMd,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { cert_mut(x) }) else {
            raise!(lib::X509, reason::PASSED_NULL_PARAMETER, c"X509_sign");
            return 0;
        };
        if !prepare(c) {
            return 0;
        }
        let sign = |m: *mut EvpMdCtx| {
            // SAFETY: `m`: context created by `with_sign_ctx`; `x`:
            // valid certificate (contract).
            unsafe { X509_sign_ctx(x, m) }
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `with_sign_ctx`.
        unsafe { with_sign_ctx(pkey, md, sign) }
    })
}
