//! Certificate accessors added for the v1 target programs (worker 4):
//! `X509_get0_extensions`, `X509_PUBKEY` (`X509_get_X509_PUBKEY`,
//! `i2d_X509_PUBKEY`, `X509_PUBKEY_get0_param`), `X509_NAME_digest`,
//! `X509_NAME_get0_der`, `X509_subject_name_hash`,
//! `X509_get_signature_info`, `X509_check_certificate_times`,
//! `X509_chain_up_ref`, `X509_add_cert`, `X509_get/set_ex_data`,
//! `d2i_X509_AUX`.
//!
//! Deviations: `X509_NAME_digest` goes through `EVP_Digest`, so a refused
//! digest (`EVP_sha1()`, `EVP_md5()`) fails with the policy text, as
//! `X509_digest` does (decisions.md §1.11: a name digest is none of the
//! four allowed SHA-1 cases). `d2i_X509_AUX` reads and skips the trust
//! settings (`X509_CERT_AUX`) after the certificate without keeping them.
//! `X509_get_ex_new_index` `new_func` callbacks are not called when a
//! certificate is created (`free_func` is, when it is freed).

use core::ffi::{c_int, c_long, c_uchar, c_uint, c_ulong, c_void};
use core::sync::atomic::Ordering;

use formats_store::der::Reader;
use formats_store::spki::{AlgorithmIdentifier, SubjectPublicKeyInfo};

use crate::asn1;
use crate::asn1_type::X509Algor;
use crate::err::{lib, raise, reason};
use crate::ffi;
use crate::obj::{self, AsnObject};
use crate::stack::{Stack, new_stack, stack};
use crate::x509::{X509, X509Name, x509};
use crate::x509_vfy::Param;

/// `X509_SIG_INFO_VALID`.
const SIG_INFO_VALID: u32 = 0x1;
/// `X509_SIG_INFO_TLS`.
const SIG_INFO_TLS: u32 = 0x2;
/// `X509_V_ERR_CERT_NOT_YET_VALID`.
const ERR_CERT_NOT_YET_VALID: c_int = 9;
/// `X509_V_ERR_CERT_HAS_EXPIRED`.
const ERR_CERT_HAS_EXPIRED: c_int = 10;
/// `X509_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD`.
const ERR_NOT_BEFORE_FIELD: c_int = 13;
/// `X509_V_ERR_ERROR_IN_CERT_NOT_AFTER_FIELD`.
const ERR_NOT_AFTER_FIELD: c_int = 14;
/// `X509_ADD_FLAG_UP_REF`.
const ADD_UP_REF: c_int = 0x1;
/// `X509_ADD_FLAG_PREPEND`.
const ADD_PREPEND: c_int = 0x2;
/// `X509_ADD_FLAG_NO_DUP`.
const ADD_NO_DUP: c_int = 0x4;
/// `X509_ADD_FLAG_NO_SS`.
const ADD_NO_SS: c_int = 0x8;
/// `ERR_LIB_X509`.
const LIB_X509: c_int = 11;

// ---------------------------------------------------------------------------
// X509_PUBKEY
// ---------------------------------------------------------------------------

/// `X509_PUBKEY`: a certificate's `SubjectPublicKeyInfo`, owned by it.
pub struct X509Pubkey {
    /// DER of the `SubjectPublicKeyInfo`.
    der: Vec<u8>,
    /// Algorithm object.
    alg_obj: *mut AsnObject,
    /// Algorithm and parameters.
    alg: X509Algor,
    /// Key bytes (content of the BIT STRING).
    key: Vec<u8>,
}

impl X509Pubkey {
    /// Builds from a DER `SubjectPublicKeyInfo` (`None` if it does not
    /// parse).
    fn new(der: &[u8]) -> Option<Self> {
        let spki = SubjectPublicKeyInfo::parse(der).ok()?;
        let key = spki.key_bytes().ok()?.to_vec();
        let mut r = Reader::new(der);
        let mut s = r.sequence().ok()?;
        let alg_t = s.read_tlv().ok()?;
        let mut ar = Reader::new(alg_t.raw);
        let a = AlgorithmIdentifier::read(&mut ar).ok()?;
        Some(Self {
            der: der.to_vec(),
            alg_obj: obj::object_for(a.oid.as_bytes()),
            alg: X509Algor::from_der(alg_t.raw)?,
            key,
        })
    }
}

impl Drop for X509Pubkey {
    fn drop(&mut self) {
        // SAFETY: object obtained by `obj::object_for`, freed once.
        unsafe { obj::ASN1_OBJECT_free(self.alg_obj) };
    }
}

/// `X509_get_X509_PUBKEY` (null if the certificate has no key yet).
///
/// # Safety
///
/// `x`: null or valid certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_get_X509_PUBKEY(x: *const X509) -> *mut X509Pubkey {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) `x`: null or a live certificate (C contract).
        let Some(c) = (unsafe { x509(x) }) else {
            return core::ptr::null_mut();
        };
        if c.xpub.get().is_none() {
            let Some(p) = X509Pubkey::new(&c.spki) else {
                return core::ptr::null_mut();
            };
            let _ = c.xpub.set(Box::new(p));
        }
        c.xpub.get().map_or(core::ptr::null_mut(), |b| {
            core::ptr::from_ref::<X509Pubkey>(b).cast_mut()
        })
    })
}

/// `i2d_X509_PUBKEY`.
///
/// # Safety
///
/// `a`: null or valid `X509_PUBKEY`; `pp`: `i2d` conventions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn i2d_X509_PUBKEY(a: *const X509Pubkey, pp: *mut *mut c_uchar) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) `a`: null or a live key of a certificate.
        match unsafe { a.as_ref() } {
            // SAFETY: `pp` follows the `i2d` conventions (C contract).
            Some(k) => unsafe { crate::pem::emit_der(&k.der, pp) },
            None => 0,
        }
    })
}

/// `X509_PUBKEY_get0_param`: algorithm, key bytes and `X509_ALGOR`
/// (pointers into the key, each output optional).
///
/// # Safety
///
/// Outputs: null or writable; `pub_`: valid `X509_PUBKEY`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_PUBKEY_get0_param(
    ppkalg: *mut *mut AsnObject,
    pk: *mut *const c_uchar,
    ppklen: *mut c_int,
    pa: *mut *mut X509Algor,
    pub_: *const X509Pubkey,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `pub_`: null or a live key of a certificate.
        let Some(k) = (unsafe { pub_.as_ref() }) else {
            return 0;
        };
        // SAFETY: outputs null or writable (contract).
        unsafe { ffi::set(ppkalg, k.alg_obj) };
        // SAFETY: outputs null or writable (contract).
        unsafe { ffi::set(pk, k.key.as_ptr()) };
        // SAFETY: outputs null or writable (contract).
        unsafe { ffi::set(ppklen, c_int::try_from(k.key.len()).unwrap_or(c_int::MAX)) };
        // SAFETY: outputs null or writable (contract).
        unsafe { ffi::set(pa, core::ptr::from_ref(&k.alg).cast_mut()) };
        1
    })
}

// ---------------------------------------------------------------------------
// Extensions, names
// ---------------------------------------------------------------------------

/// `X509_get0_extensions`: the certificate's extensions as a
/// `STACK_OF(X509_EXTENSION)` (null if it has none), owned by it.
///
/// # Safety
///
/// `x`: null or valid certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_get0_extensions(x: *const X509) -> *const Stack {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: (a)–(c) `x`: null or a live certificate (C contract).
        let Some(c) = (unsafe { x509(x) }) else {
            return core::ptr::null();
        };
        if c.exts.is_empty() {
            return core::ptr::null();
        }
        let ptrs: Vec<*mut c_void> = c
            .exts
            .iter()
            .map(|e| {
                core::ptr::from_ref::<crate::x509::X509Ext>(e)
                    .cast_mut()
                    .cast()
            })
            .collect();
        let cur = c.ext_stack.load(Ordering::Acquire);
        // SAFETY: stack owned by the certificate (or null).
        if let Some(s) = unsafe { stack(cur) }
            && s.items() == ptrs.as_slice()
        {
            return cur.cast_const();
        }
        // First use, or extensions changed since (certificate being built,
        // used by one thread): new view.
        let st = new_stack();
        // SAFETY: stack just created, exclusively owned here.
        if let Some(s) = unsafe { st.as_mut() } {
            for p in ptrs {
                s.push_ptr(p);
            }
        }
        let old = c.ext_stack.swap(st, Ordering::AcqRel);
        // SAFETY: previous view (elements not owned), no longer published.
        unsafe { crate::stack::OPENSSL_sk_free(old) };
        st.cast_const()
    })
}

/// `X509_NAME_get0_der`: DER encoding of the name (owned by it).
///
/// # Safety
///
/// `nm`: valid name; `pder`, `pderlen`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_NAME_get0_der(
    nm: *const X509Name,
    pder: *mut *const c_uchar,
    pderlen: *mut usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `nm`: null or a live name (C contract).
        let Some(n) = (unsafe { nm.as_ref() }) else {
            return 0;
        };
        // SAFETY: outputs null or writable (contract).
        unsafe { ffi::set(pder, n.der().as_ptr()) };
        // SAFETY: outputs null or writable (contract).
        unsafe { ffi::set(pderlen, n.der().len()) };
        1
    })
}

/// `X509_NAME_digest`: digest of the name's DER encoding.
///
/// # Safety
///
/// `data`: valid name; `type_`: valid `EVP_MD`; `md`: `EVP_MAX_MD_SIZE`
/// bytes; `len`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_NAME_digest(
    data: *const X509Name,
    type_: *const crate::digest::EvpMd,
    md: *mut c_uchar,
    len: *mut c_uint,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `data`: null or a live name (C contract).
        let Some(n) = (unsafe { data.as_ref() }) else {
            return 0;
        };
        // SAFETY: contracts forwarded to `EVP_Digest`.
        unsafe { crate::x509::digest_into(n.der(), type_, md, len) }
    })
}

/// `X509_subject_name_hash` (`CApath` index, §1.11 case 1).
///
/// # Safety
///
/// `x`: valid certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_subject_name_hash(x: *const X509) -> c_ulong {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `x`: null or a live certificate (C contract).
        unsafe { x509(x) }.map_or(0, |c| {
            // SAFETY: the certificate's subject, alive for the call.
            unsafe {
                crate::x509::X509_NAME_hash_ex(
                    &c.subject,
                    core::ptr::null_mut(),
                    core::ptr::null(),
                    core::ptr::null_mut(),
                )
            }
        })
    })
}

// ---------------------------------------------------------------------------
// Signature information, validity
// ---------------------------------------------------------------------------

/// Digest size of a digest NID (`EVP_MD_get_size`), 0 if unknown.
const fn md_size(nid: c_int) -> c_int {
    match nid {
        672 | 1096 => 32,
        673 | 1097 => 48,
        674 | 1098 => 64,
        675 | 1095 => 28,
        _ => 0,
    }
}

/// `X509_SIG_INFO` of a certificate: (mdnid, pknid, secbits, flags), as
/// `x509_sig_info_init`; `None` if the algorithm is unknown.
fn sig_info(c: &X509) -> Option<(c_int, c_int, c_int, u32)> {
    let sig = c.sig_nid();
    let (mut md, mut pk) = (0, 0);
    // SAFETY: local outputs.
    if unsafe { obj::OBJ_find_sigid_algs(sig, &raw mut md, &raw mut pk) } == 0 || pk == 0 {
        return None;
    }
    // RSASSA-PSS: digest and flags from the parameters.
    if sig == 912 {
        let der = c.sig_alg.der()?;
        let mut r = Reader::new(&der);
        let a = AlgorithmIdentifier::read(&mut r).ok()?;
        let p = formats_store::signature::PssParams::from_der(a.params?.raw).ok()?;
        let oid = formats_store::signature::digest_oid(p.digest).ok()?;
        let mdnid = obj::nid_of_der(oid.as_bytes());
        let size = p.digest.output_len();
        let tls = matches!(mdnid, 672..=674) && p.mgf1 == p.digest && p.salt_len == size;
        let secbits = c_int::try_from(size * 4).ok()?;
        let flags = SIG_INFO_VALID | if tls { SIG_INFO_TLS } else { 0 };
        return Some((mdnid, 912, secbits, flags));
    }
    let secbits = match md {
        0 => match pk {
            1087 => 128,
            1088 => 224,
            _ => {
                // SAFETY: key held by the certificate (or null).
                let b = unsafe { crate::pkey::EVP_PKEY_get_security_bits(c.pubkey) };
                if b <= 0 {
                    return None;
                }
                b
            }
        },
        64 => 63,
        4 => 39,
        n => {
            let s = md_size(n);
            if s == 0 {
                return None;
            }
            s * 4
        }
    };
    let tls = matches!(md, 64 | 672 | 673 | 674) || matches!(pk, 1087 | 1088);
    Some((
        md,
        pk,
        secbits,
        SIG_INFO_VALID | if tls { SIG_INFO_TLS } else { 0 },
    ))
}

/// `X509_get_signature_info`: 1 if the signature algorithm is known.
///
/// # Safety
///
/// `x`: valid certificate; outputs: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_get_signature_info(
    x: *const X509,
    mdnid: *mut c_int,
    pknid: *mut c_int,
    secbits: *mut c_int,
    flags: *mut u32,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `x`: null or a live certificate (C contract).
        let Some(c) = (unsafe { x509(x) }) else {
            return 0;
        };
        let Some((m, p, s, f)) = sig_info(c) else {
            return 0;
        };
        // SAFETY: outputs null or writable (contract).
        unsafe { ffi::set(mdnid, m) };
        // SAFETY: outputs null or writable (contract).
        unsafe { ffi::set(pknid, p) };
        // SAFETY: outputs null or writable (contract).
        unsafe { ffi::set(secbits, s) };
        // SAFETY: outputs null or writable (contract).
        unsafe { ffi::set(flags, f) };
        1
    })
}

/// `X509_check_certificate_times`: 1 if the certificate is valid at the
/// parameter's time (`X509_V_FLAG_USE_CHECK_TIME`) or now; otherwise 0
/// and `*error` = the first `X509_V_ERR_*` found.
///
/// # Safety
///
/// `vpm`: null or valid parameters; `x`: valid certificate; `error`: null
/// or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_check_certificate_times(
    vpm: *const Param,
    x: *const X509,
    error: *mut c_int,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `x`: null or a live certificate (C contract).
        let Some(c) = (unsafe { x509(x) }) else {
            return 0;
        };
        // SAFETY: (a)–(c) `vpm`: null or live parameters, read only.
        let fixed = unsafe { vpm.as_ref() }.and_then(Param::check_time);
        let now = fixed.or_else(|| {
            formats_store::der::Time::now()
                .ok()
                .map(formats_store::der::Time::unix)
        });
        let err = match (
            now,
            asn1::unix_of(&c.not_before),
            asn1::unix_of(&c.not_after),
        ) {
            (_, None, _) => ERR_NOT_BEFORE_FIELD,
            (Some(t), Some(nb), _) if nb > t => ERR_CERT_NOT_YET_VALID,
            (_, _, None) => ERR_NOT_AFTER_FIELD,
            (Some(t), _, Some(na)) if na <= t => ERR_CERT_HAS_EXPIRED,
            _ => 0,
        };
        // SAFETY: null or writable (contract).
        unsafe { ffi::set(error, err) };
        c_int::from(err == 0)
    })
}

// ---------------------------------------------------------------------------
// Stacks of certificates
// ---------------------------------------------------------------------------

/// `X509_chain_up_ref`: copy of the stack, one new reference per
/// certificate (null input: empty stack, as `sk_X509_dup`).
///
/// # Safety
///
/// `chain`: null or stack of valid certificates.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_chain_up_ref(chain: *mut Stack) -> *mut Stack {
    ffi::guard(core::ptr::null_mut(), || {
        let st = new_stack();
        // SAFETY: (a)–(c) `chain`: null or a live stack (C contract).
        if let Some(src) = unsafe { stack(chain) } {
            // SAFETY: stack just created, exclusively owned here.
            let Some(dst) = (unsafe { st.as_mut() }) else {
                return core::ptr::null_mut();
            };
            for &p in src.items() {
                // SAFETY: element of a stack of certificates (contract).
                if let Some(c) = unsafe { x509(p.cast()) } {
                    c.up_ref();
                }
                dst.push_ptr(p);
            }
        }
        st
    })
}

/// `X509_add_cert` (`X509_ADD_FLAG_*`).
///
/// # Safety
///
/// `sk`: null or valid stack of certificates; `cert`: null or valid
/// certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_add_cert(sk: *mut Stack, cert: *mut X509, flags: c_int) -> c_int {
    ffi::guard(0, || {
        if sk.is_null() {
            raise!(LIB_X509, reason::PASSED_NULL_PARAMETER, c"X509_add_cert");
            return 0;
        }
        // SAFETY: (a)–(c) `cert`: null or a live certificate (C contract).
        let Some(c) = (unsafe { x509(cert) }) else {
            return 0;
        };
        if flags & ADD_NO_DUP != 0 {
            // SAFETY: (a)–(c) `sk` live (contract).
            let items = unsafe { stack(sk) }.map_or(&[][..], Stack::items);
            // SAFETY: elements and `cert` are live certificates.
            if items
                .iter()
                // SAFETY: elements and `cert` are live certificates.
                .any(|&p| unsafe { crate::x509::X509_cmp(p.cast(), cert) } == 0)
            {
                return 1;
            }
        }
        if flags & ADD_NO_SS != 0 {
            // SAFETY: live certificate.
            let ss = unsafe { crate::x509::X509_self_signed(cert, 0) };
            if ss != 0 {
                return c_int::from(ss > 0);
            }
        }
        let loc = if flags & ADD_PREPEND != 0 { 0 } else { -1 };
        // SAFETY: live stack (contract).
        if unsafe { crate::stack::OPENSSL_sk_insert(sk, cert.cast(), loc) } == 0 {
            return 0;
        }
        if flags & ADD_UP_REF != 0 {
            c.up_ref();
        }
        1
    })
}

// ---------------------------------------------------------------------------
// Application data, AUX
// ---------------------------------------------------------------------------

/// `X509_set_ex_data`.
///
/// # Safety
///
/// `x`: valid certificate, not used concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_set_ex_data(x: *mut X509, idx: c_int, arg: *mut c_void) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `x`: null or a live certificate, exclusive for the
        // call (C contract).
        unsafe { ffi::handle_mut(x) }.map_or(0, |c| c.ex.set(idx, arg))
    })
}

/// `X509_get_ex_data`.
///
/// # Safety
///
/// `x`: valid certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_get_ex_data(x: *const X509, idx: c_int) -> *mut c_void {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) `x`: null or a live certificate (C contract).
        unsafe { x509(x) }.map_or(core::ptr::null_mut(), |c| c.ex.get(idx))
    })
}

/// Gives back a certificate reference (`d2i_output` callback).
///
/// # Safety
///
/// `o`: null or certificate handed over.
unsafe fn free_x509(o: *mut X509) {
    // SAFETY: reference handed over.
    unsafe { crate::x509::X509_free(o) };
}

/// `d2i_X509_AUX`: certificate, then optional trust settings (read and
/// skipped).
///
/// # Safety
///
/// `a`: null or writable; `pp`: buffer readable over `length` bytes,
/// advanced.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn d2i_X509_AUX(
    a: *mut *mut X509,
    pp: *mut *const c_uchar,
    length: c_long,
) -> *mut X509 {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: `pp` readable over `length` bytes (C contract).
        let Some(data) = (unsafe { crate::x509::d2i_input(pp, length) }) else {
            return core::ptr::null_mut();
        };
        let mut r = Reader::new(data);
        let Ok(t) = r.read_tlv() else {
            raise!(lib::ASN1, 155, c"ASN1_get_object");
            return core::ptr::null_mut();
        };
        let mut used = t.raw.len();
        if !r.is_empty() {
            match r.read_tlv() {
                Ok(aux) if aux.tag.0 == 0x30 => used += aux.raw.len(),
                _ => {
                    crate::x509::asn1_error(c"X509_CERT_AUX");
                    return core::ptr::null_mut();
                }
            }
        }
        let mut cp = t.raw.as_ptr();
        let len = c_long::try_from(t.raw.len()).unwrap_or(0);
        // SAFETY: `t.raw` readable over `len` bytes.
        let x = unsafe { crate::x509::d2i_X509(core::ptr::null_mut(), &raw mut cp, len) };
        if !x.is_null() {
            // SAFETY: `a`, `pp` from the caller (contract of `d2i_output`).
            unsafe { crate::x509::d2i_output(a, pp, x, used, free_x509) };
        }
        x
    })
}
