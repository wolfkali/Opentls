//! Certificate revocation lists: `X509_CRL`, `X509_REVOKED` — reading
//! (DER / PEM, strict through `pki_x509::crl`), accessors, extensions,
//! signature verification (`X509_CRL_verify`), lookup by serial number or
//! certificate (`X509_CRL_get0_by_serial`, `X509_CRL_get0_by_cert`).
//! `X509_STORE_add_crl` lives with the store (`crate::x509_vfy`); the
//! `X509_V_FLAG_CRL_CHECK(_ALL)` flags are honoured by `X509_verify_cert`.
//!
//! Read-only: building and signing a CRL (`X509_CRL_new`, `X509_CRL_sign`,
//! `X509_REVOKED_new`…) are not provided. The DER read is kept and
//! re-emitted unchanged by `i2d_X509_CRL`.

use core::ffi::{CStr, c_int, c_long, c_uchar, c_void};
use core::sync::atomic::{AtomicU32, Ordering};

use formats_store::der::{Reader, Tlv};
use pki_x509::display;

use crate::asn1::AsnString;
use crate::asn1_type::X509Algor;
use crate::bio::{Bio, bio_mut};
use crate::err::{self, lib, raise};
use crate::ffi;
use crate::obj;
use crate::pkey::EvpPkey;
use crate::stack::{self, Stack};
use crate::x509::{X509, X509Ext, X509Name, x509};

/// `PEM_R_NO_START_LINE`.
const PEM_R_NO_START_LINE: c_int = 108;
/// `ASN1_R_WRONG_PUBLIC_KEY_TYPE`.
const ASN1_R_WRONG_PUBLIC_KEY_TYPE: c_int = 200;
/// `CRL_REASON_REMOVE_FROM_CRL`.
const CRL_REASON_REMOVE_FROM_CRL: i64 = 8;

/// `X509_REVOKED`: one entry of a CRL (owned by it).
pub struct X509Revoked {
    /// `userCertificate`.
    serial: AsnString,
    /// `revocationDate`.
    date: AsnString,
    /// `crlEntryExtensions` (boxed: `X509_REVOKED_get_ext` returns
    /// pointers).
    #[allow(clippy::vec_box)]
    exts: Vec<Box<X509Ext>>,
    /// `reasonCode` (`None`: absent).
    reason: Option<i64>,
}

/// `X509_CRL`.
pub struct X509Crl {
    /// References.
    refs: AtomicU32,
    /// DER read (re-emitted unchanged).
    der: Vec<u8>,
    /// Version (0: v1, 1: v2).
    version: c_long,
    /// Issuer.
    issuer: X509Name,
    /// `thisUpdate`.
    last_update: AsnString,
    /// `nextUpdate`.
    next_update: Option<AsnString>,
    /// Revoked certificates (boxed: the stack points to them).
    #[allow(clippy::vec_box)]
    revoked: Vec<Box<X509Revoked>>,
    /// `STACK_OF(X509_REVOKED)` over `revoked` (null when the CRL has no
    /// `revokedCertificates` field, as OpenSSL).
    revoked_stack: *mut Stack,
    /// `crlExtensions`.
    #[allow(clippy::vec_box)]
    exts: Vec<Box<X509Ext>>,
    /// Signature algorithm.
    sig_alg: X509Algor,
    /// Signature (BIT STRING).
    signature: AsnString,
}

impl Drop for X509Crl {
    fn drop(&mut self) {
        // SAFETY: (a)–(c) stack owned by the CRL (null accepted); its items
        // are the boxes of `revoked`, freed with them.
        unsafe { stack::OPENSSL_sk_free(self.revoked_stack) };
    }
}

/// Extensions of a parsed list, as `X509_EXTENSION` objects (boxed:
/// pointers are handed out).
#[allow(clippy::vec_box)]
fn exts_of(list: &[pki_x509::extension::Extension<'_>]) -> Vec<Box<X509Ext>> {
    list.iter()
        .map(|e| Box::new(X509Ext::from_parsed(e)))
        .collect()
}

impl X509Crl {
    /// Builds from a DER `CertificateList` (strict reading).
    fn build(der: &[u8]) -> Option<Self> {
        let owned = pki_x509::Crl::from_der(der.to_vec()).ok()?;
        let c = owned.crl().ok()?;
        let mut r = Reader::new(c.der);
        let mut outer = r.sequence().ok()?;
        let tbs_t = outer.read_tlv().ok()?;
        let alg_t = outer.read_tlv().ok()?;
        let sig_t = outer.read_tlv().ok()?;
        let mut t = Reader::new(tbs_t.raw).sequence().ok()?;
        let mut elems: Vec<Tlv<'_>> = Vec::new();
        while let Ok(e) = t.read_tlv() {
            elems.push(e);
        }
        // version? signature issuer thisUpdate nextUpdate? revoked? [0]?
        let mut it = elems.iter().peekable();
        if it.peek().is_some_and(|e| e.tag.0 == 0x02) {
            it.next();
        }
        it.next()?; // signature
        it.next()?; // issuer
        let this_t = it.next()?;
        let next_t = it.next_if(|e| matches!(e.tag.0, 0x17 | 0x18));
        let list_t = it.next_if(|e| e.tag.0 == 0x30);
        let mut revoked = Vec::new();
        if let Some(l) = list_t {
            let mut entries = Reader::new(l.raw).sequence().ok()?;
            let mut i = 0usize;
            while let Ok(e) = entries.read_tlv() {
                let parsed = c.revoked.get(i)?;
                i += 1;
                let mut f = Reader::new(e.raw).sequence().ok()?;
                let _serial = f.read_tlv().ok()?;
                let date_t = f.read_tlv().ok()?;
                revoked.push(Box::new(X509Revoked {
                    serial: AsnString::integer(parsed.serial),
                    date: AsnString::time_element(date_t.raw),
                    exts: exts_of(&parsed.extensions),
                    reason: parsed.reason,
                }));
            }
        }
        let revoked_stack = if list_t.is_some() {
            let st = stack::new_stack();
            for r in &revoked {
                let p: *const X509Revoked = &raw const **r;
                // SAFETY: (a)–(c) fresh stack; the entry is owned by the CRL,
                // which frees the stack before its entries.
                unsafe { stack::OPENSSL_sk_push(st, p.cast::<c_void>()) };
            }
            st
        } else {
            core::ptr::null_mut()
        };
        Some(Self {
            refs: AtomicU32::new(1),
            der: c.der.to_vec(),
            version: c_long::try_from(c.version).unwrap_or(0),
            issuer: X509Name::from_name(&c.issuer),
            last_update: AsnString::time_element(this_t.raw),
            next_update: next_t.map(|n| AsnString::time_element(n.raw)),
            revoked,
            revoked_stack,
            exts: exts_of(&c.extensions),
            sig_alg: X509Algor::from_der(alg_t.raw)?,
            signature: AsnString::bit_string(sig_t.value)?,
        })
    }

    /// NID of the signature algorithm (0: unknown).
    fn sig_nid(&self) -> c_int {
        let alg = self.sig_alg.der_or_empty();
        let mut r = Reader::new(&alg);
        let Ok(mut s) = r.sequence() else { return 0 };
        s.read(formats_store::der::Tag(0x06))
            .map_or(0, |o| obj::nid_of_der(o.value))
    }

    /// New CRL (one reference) from its DER; null if it does not parse
    /// (`X509_STORE_get1_objects`).
    pub(crate) fn from_der_raw(der: &[u8]) -> *mut Self {
        Self::build(der).map_or(core::ptr::null_mut(), ffi::into_raw)
    }

    /// Issuer name.
    pub(crate) const fn issuer(&self) -> &X509Name {
        &self.issuer
    }

    /// `crlExtensions`.
    pub(crate) fn exts(&self) -> &[Box<X509Ext>] {
        &self.exts
    }

    /// The DER read.
    pub(crate) fn der(&self) -> &[u8] {
        &self.der
    }

    /// Entry for `serial` issued by `issuer` (`None`: any issuer):
    /// OpenSSL's `def_crl_lookup` (indirect CRL entries, whose
    /// `certificateIssuer` would name another issuer, are matched on the
    /// CRL issuer).
    fn lookup(&self, serial: &AsnString, issuer: Option<&X509Name>) -> Option<&X509Revoked> {
        let want = serial.integer_content()?;
        if let Some(n) = issuer
            && canon(n)? != canon(&self.issuer)?
        {
            return None;
        }
        self.revoked
            .iter()
            .map(|r| &**r)
            .find(|r| r.serial.integer_content().as_deref() == Some(&want[..]))
    }
}

/// Canonical form of a name (`X509_NAME_cmp`).
fn canon(n: &X509Name) -> Option<Vec<u8>> {
    n.parsed_der()
        .and_then(|p| display::name_canonical(&p).ok())
}

/// Borrows a CRL.
///
/// # Safety
///
/// `p`: null or a live CRL of this library.
pub(crate) unsafe fn crl<'a>(p: *const X509Crl) -> Option<&'a X509Crl> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { p.as_ref() }
}

/// Borrows a CRL entry.
///
/// # Safety
///
/// `p`: null or an entry of a live CRL of this library.
unsafe fn revoked<'a>(p: *const X509Revoked) -> Option<&'a X509Revoked> {
    // SAFETY: (a) `p`: null (gives `None`) or an entry owned by a live CRL
    // (C contract), aligned by its `Box`; (b) valid for the whole object;
    // (c) shared borrow, no write to it during the call.
    unsafe { p.as_ref() }
}

/// New CRL (one reference) from a DER, or ASN.1 error recorded.
fn from_der(der: &[u8]) -> *mut X509Crl {
    match X509Crl::build(der) {
        Some(c) => ffi::into_raw(c),
        None => {
            crate::x509::asn1_error(c"X509_CRL");
            core::ptr::null_mut()
        }
    }
}

/// `free` callback of `d2i_output`.
///
/// # Safety
///
/// `c`: null or CRL handed over.
unsafe fn free_crl(c: *mut X509Crl) {
    // SAFETY: (a)–(b) `c`: null or allocated by the matching constructor and
    // not yet freed (C contract); (c) ownership handed over, not used
    // afterwards.
    unsafe { X509_CRL_free(c) };
}

/// `*out` replaced by `c` (old CRL freed).
///
/// # Safety
///
/// `out`: null or writable (`*out` null or CRL handed over).
unsafe fn replace_out(out: *mut *mut X509Crl, c: *mut X509Crl) {
    if out.is_null() {
        return;
    }
    // SAFETY: (a) non-null (tested), aligned pointer slot; (b) readable for
    // one value (C contract); (c) exclusive during the call.
    let old = unsafe { out.read() };
    if old != c {
        // SAFETY: old CRL handed over (contract).
        unsafe { free_crl(old) };
    }
    // SAFETY: (a)–(c) as for the read above.
    unsafe { out.write(c) };
}

/// `d2i_X509_CRL`.
///
/// # Safety
///
/// `a`: null or writable (`*a` null or CRL handed over); `pp`: buffer
/// readable over `length` bytes, advanced.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn d2i_X509_CRL(
    a: *mut *mut X509Crl,
    pp: *mut *const c_uchar,
    length: c_long,
) -> *mut X509Crl {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) `pp` readable over `length` bytes (C contract),
        // checked by `d2i_input`.
        let Some(data) = (unsafe { crate::x509::d2i_input(pp, length) }) else {
            return core::ptr::null_mut();
        };
        let Ok(t) = Reader::new(data).read_tlv() else {
            crate::x509::asn1_error(c"X509_CRL");
            return core::ptr::null_mut();
        };
        let c = from_der(t.raw);
        if !c.is_null() {
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `d2i_output`.
            unsafe { crate::x509::d2i_output(a, pp, c, t.raw.len(), free_crl) };
        }
        c
    })
}

/// `i2d_X509_CRL`: the DER read.
///
/// # Safety
///
/// `a`: null or valid CRL; `pp`: `i2d` conventions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn i2d_X509_CRL(a: *const X509Crl, pp: *mut *mut c_uchar) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) `a`: null or a live CRL (C contract); `pp` follows
        // the `i2d` conventions (C contract), covered by `emit_der`.
        match unsafe { crl(a) } {
            // SAFETY: (a)–(c) `pp` follows the `i2d` conventions (C
            // contract), covered by `emit_der`.
            Some(c) => unsafe { crate::pem::emit_der(&c.der, pp) },
            None => -1,
        }
    })
}

/// `d2i_X509_CRL_bio`: one DER element read from the BIO.
///
/// # Safety
///
/// `bp`: live BIO; `c`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn d2i_X509_CRL_bio(bp: *mut Bio, c: *mut *mut X509Crl) -> *mut X509Crl {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `bp`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call.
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
        let Some(x) = got.filter(|p| !p.is_null()) else {
            return core::ptr::null_mut();
        };
        // SAFETY: (a)–(c) `c`: null or writable (C contract).
        unsafe { replace_out(c, x) };
        x
    })
}

/// `i2d_X509_CRL_bio`.
///
/// # Safety
///
/// `bp`: live BIO; `c`: valid CRL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn i2d_X509_CRL_bio(bp: *mut Bio, c: *const X509Crl) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `c`: null or a live CRL; `bp`: null or a live BIO,
        // exclusive for the call (C contract).
        let (Some(x), Some(b)) = (unsafe { crl(c) }, unsafe { bio_mut(bp) }) else {
            return 0;
        };
        c_int::from(b.write_all(&x.der))
    })
}

/// `PEM_read_bio_X509_CRL`: first `X509 CRL` block (password unused).
///
/// # Safety
///
/// `bp`: live BIO; `c`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_read_bio_X509_CRL(
    bp: *mut Bio,
    c: *mut *mut X509Crl,
    _cb: *mut c_void,
    _u: *mut c_void,
) -> *mut X509Crl {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `bp`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call.
        let Some(bio) = (unsafe { bio_mut(bp) }) else {
            return core::ptr::null_mut();
        };
        let got = bio.with_input(|input| {
            let mut rest = input;
            while let Ok((block, after)) = formats_store::pem::parse(rest) {
                let end = input.len() - after.len();
                rest = after;
                if block.label().as_str() != "X509 CRL" {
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
                "Expecting: X509 CRL"
            );
            (input.len(), core::ptr::null_mut())
        });
        let Some(x) = got.filter(|p| !p.is_null()) else {
            return core::ptr::null_mut();
        };
        // SAFETY: (a)–(c) `c`: null or writable (C contract).
        unsafe { replace_out(c, x) };
        x
    })
}

/// `PEM_write_bio_X509_CRL`.
///
/// # Safety
///
/// `bp`: live BIO; `c`: valid CRL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_write_bio_X509_CRL(bp: *mut Bio, c: *const X509Crl) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `c`: null or a live CRL (C contract).
        let Some(x) = (unsafe { crl(c) }) else {
            return 0;
        };
        let Ok(pem) = formats_store::pem::encode_public("X509 CRL", &x.der) else {
            return 0;
        };
        // SAFETY: (a)–(c) `bp`: null or a live BIO, exclusive for the call
        // (C contract).
        unsafe { bio_mut(bp) }.map_or(0, |b| c_int::from(b.write_all(pem.as_bytes())))
    })
}

/// `X509_CRL_free`.
///
/// # Safety
///
/// `c`: null or valid CRL of which the caller hands over a reference.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_CRL_free(c: *mut X509Crl) {
    ffi::guard((), || {
        // SAFETY: (a)–(c) `c`: null or a live CRL (C contract).
        let Some(x) = (unsafe { crl(c) }) else {
            return;
        };
        if x.refs.fetch_sub(1, Ordering::AcqRel) == 1 {
            // SAFETY: last reference, allocated by `ffi::into_raw`.
            unsafe { ffi::free(c) };
        }
    });
}

/// `X509_CRL_up_ref`.
///
/// # Safety
///
/// `c`: valid CRL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_CRL_up_ref(c: *mut X509Crl) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `c`: null or a live CRL (C contract).
        unsafe { crl(c) }.map_or(0, |x| {
            x.refs.fetch_add(1, Ordering::AcqRel);
            1
        })
    })
}

/// `X509_CRL_get_version`: 0 (v1) or 1 (v2).
///
/// # Safety
///
/// `c`: valid CRL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_CRL_get_version(c: *const X509Crl) -> c_long {
    // SAFETY: (a)–(c) `c`: null or a live CRL (C contract).
    ffi::guard(0, || unsafe { crl(c) }.map_or(0, |x| x.version))
}

/// `X509_CRL_get0_lastUpdate`.
///
/// # Safety
///
/// `c`: valid CRL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_CRL_get0_lastUpdate(c: *const X509Crl) -> *const AsnString {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: (a)–(c) `c`: null or a live CRL (C contract).
        unsafe { crl(c) }.map_or(core::ptr::null(), |x| core::ptr::from_ref(&x.last_update))
    })
}

/// `X509_CRL_get0_nextUpdate` (null when absent).
///
/// # Safety
///
/// `c`: valid CRL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_CRL_get0_nextUpdate(c: *const X509Crl) -> *const AsnString {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: (a)–(c) `c`: null or a live CRL (C contract).
        unsafe { crl(c) }
            .and_then(|x| x.next_update.as_ref())
            .map_or(core::ptr::null(), core::ptr::from_ref)
    })
}

/// `X509_CRL_get_issuer`.
///
/// # Safety
///
/// `c`: valid CRL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_CRL_get_issuer(c: *const X509Crl) -> *mut X509Name {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) `c`: null or a live CRL (C contract).
        unsafe { crl(c) }.map_or(core::ptr::null_mut(), |x| {
            core::ptr::from_ref(&x.issuer).cast_mut()
        })
    })
}

/// `X509_CRL_get_REVOKED`: entries owned by the CRL (null without a
/// `revokedCertificates` field).
///
/// # Safety
///
/// `c`: valid CRL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_CRL_get_REVOKED(c: *mut X509Crl) -> *mut Stack {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) `c`: null or a live CRL (C contract).
        unsafe { crl(c) }.map_or(core::ptr::null_mut(), |x| x.revoked_stack)
    })
}

/// `X509_CRL_get0_signature`.
///
/// # Safety
///
/// `c`: valid CRL; `psig`, `palg`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_CRL_get0_signature(
    c: *const X509Crl,
    psig: *mut *const AsnString,
    palg: *mut *const X509Algor,
) {
    ffi::guard((), || {
        // SAFETY: (a)–(c) `c`: null or a live CRL (C contract).
        if let Some(x) = unsafe { crl(c) } {
            // SAFETY: (a) nullness tested by `ffi::set`, unaligned write;
            // (b) writable for one value (C contract); (c) exclusive.
            unsafe { ffi::set(psig, core::ptr::from_ref(&x.signature)) };
            // SAFETY: as above.
            unsafe { ffi::set(palg, core::ptr::from_ref(&x.sig_alg)) };
        }
    });
}

/// `X509_CRL_get_signature_nid`.
///
/// # Safety
///
/// `c`: valid CRL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_CRL_get_signature_nid(c: *const X509Crl) -> c_int {
    // SAFETY: (a)–(c) `c`: null or a live CRL (C contract).
    ffi::guard(0, || unsafe { crl(c) }.map_or(0, X509Crl::sig_nid))
}

/// Count of a list, as `int`.
fn count(n: usize) -> c_int {
    c_int::try_from(n).unwrap_or(c_int::MAX)
}

/// Element `loc` of an extension list (null outside).
fn ext_at(exts: &[Box<X509Ext>], loc: c_int) -> *mut X509Ext {
    usize::try_from(loc)
        .ok()
        .and_then(|i| exts.get(i))
        .map_or(core::ptr::null_mut(), |e| {
            core::ptr::from_ref::<X509Ext>(e).cast_mut()
        })
}

/// `X509_CRL_get_ext_count`.
///
/// # Safety
///
/// `c`: valid CRL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_CRL_get_ext_count(c: *const X509Crl) -> c_int {
    // SAFETY: (a)–(c) `c`: null or a live CRL (C contract).
    ffi::guard(0, || unsafe { crl(c) }.map_or(0, |x| count(x.exts.len())))
}

/// `X509_CRL_get_ext`.
///
/// # Safety
///
/// `c`: valid CRL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_CRL_get_ext(c: *const X509Crl, loc: c_int) -> *mut X509Ext {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) `c`: null or a live CRL (C contract).
        unsafe { crl(c) }.map_or(core::ptr::null_mut(), |x| ext_at(&x.exts, loc))
    })
}

/// `X509_CRL_get_ext_by_NID`.
///
/// # Safety
///
/// `c`: valid CRL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_CRL_get_ext_by_NID(
    c: *const X509Crl,
    nid: c_int,
    lastpos: c_int,
) -> c_int {
    ffi::guard(-2, || {
        if obj::OBJ_nid2obj(nid).is_null() {
            return -2;
        }
        // SAFETY: (a)–(c) `c`: null or a live CRL (C contract).
        let Some(x) = (unsafe { crl(c) }) else {
            return -1;
        };
        let start = usize::try_from(lastpos.saturating_add(1)).unwrap_or(0);
        x.exts
            .iter()
            .enumerate()
            .skip(start)
            .find(|(_, e)| e.nid() == nid)
            .map_or(-1, |(i, _)| count(i))
    })
}

/// `X509_REVOKED_get0_serialNumber`.
///
/// # Safety
///
/// `r`: entry of a live CRL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REVOKED_get0_serialNumber(r: *const X509Revoked) -> *const AsnString {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: (a)–(c) `r`: null or an entry of a live CRL (C contract).
        unsafe { revoked(r) }.map_or(core::ptr::null(), |e| core::ptr::from_ref(&e.serial))
    })
}

/// `X509_REVOKED_get0_revocationDate`.
///
/// # Safety
///
/// `r`: entry of a live CRL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REVOKED_get0_revocationDate(
    r: *const X509Revoked,
) -> *const AsnString {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: (a)–(c) `r`: null or an entry of a live CRL (C contract).
        unsafe { revoked(r) }.map_or(core::ptr::null(), |e| core::ptr::from_ref(&e.date))
    })
}

/// `X509_REVOKED_get_ext_count`.
///
/// # Safety
///
/// `r`: entry of a live CRL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REVOKED_get_ext_count(r: *const X509Revoked) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `r`: null or an entry of a live CRL (C contract).
        unsafe { revoked(r) }.map_or(0, |e| count(e.exts.len()))
    })
}

/// `X509_REVOKED_get_ext`.
///
/// # Safety
///
/// `r`: entry of a live CRL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_REVOKED_get_ext(r: *const X509Revoked, loc: c_int) -> *mut X509Ext {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) `r`: null or an entry of a live CRL (C contract).
        unsafe { revoked(r) }.map_or(core::ptr::null_mut(), |e| ext_at(&e.exts, loc))
    })
}

/// Result of a lookup: 0 (absent), 1 (revoked) or 2 (`removeFromCRL`);
/// `*ret` set only when found.
///
/// # Safety
///
/// `ret`: null or writable.
unsafe fn found(ret: *mut *mut X509Revoked, e: Option<&X509Revoked>) -> c_int {
    let Some(e) = e else { return 0 };
    // SAFETY: (a) nullness tested by `ffi::set`, unaligned write; (b)
    // writable for one value (C contract); (c) exclusive during the call.
    unsafe { ffi::set(ret, core::ptr::from_ref(e).cast_mut()) };
    if e.reason == Some(CRL_REASON_REMOVE_FROM_CRL) {
        2
    } else {
        1
    }
}

/// `X509_CRL_get0_by_serial`: 0 (absent), 1 (revoked), 2
/// (`removeFromCRL`).
///
/// # Safety
///
/// `c`: valid CRL; `ret`: null or writable; `serial`: valid integer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_CRL_get0_by_serial(
    c: *mut X509Crl,
    ret: *mut *mut X509Revoked,
    serial: *const AsnString,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `c`: null or a live CRL; `serial`: null or a live
        // integer of this library (C contract), shared borrows.
        let (Some(x), Some(s)) = (unsafe { crl(c) }, unsafe { serial.as_ref() }) else {
            return 0;
        };
        // SAFETY: (a)–(c) `ret`: null or writable (C contract).
        unsafe { found(ret, x.lookup(s, None)) }
    })
}

/// `X509_CRL_get0_by_cert`: entry for the serial number and issuer of `x`.
///
/// # Safety
///
/// `c`: valid CRL; `ret`: null or writable; `x`: valid certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_CRL_get0_by_cert(
    c: *mut X509Crl,
    ret: *mut *mut X509Revoked,
    x: *mut X509,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `c`: null or a live CRL; `x`: null or a live
        // certificate (C contract), shared borrows.
        let (Some(l), Some(cert)) = (unsafe { crl(c) }, unsafe { x509(x) }) else {
            return 0;
        };
        // SAFETY: (a)–(c) `ret`: null or writable (C contract).
        unsafe { found(ret, l.lookup(&cert.serial, Some(&cert.issuer))) }
    })
}

/// `X509_CRL_verify`: signature of the CRL by `pkey`; 1, 0 or -1.
///
/// # Safety
///
/// `c`: valid CRL; `pkey`: valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_CRL_verify(c: *mut X509Crl, pkey: *mut EvpPkey) -> c_int {
    const FUNC: &CStr = c"X509_CRL_verify";
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) `c`: null or a live CRL; `pkey`: null or a live key
        // (C contract), shared borrows.
        let (Some(x), Some(k)) = (unsafe { crl(c) }, unsafe { crate::x509::store_key(pkey) })
        else {
            return -1;
        };
        // SAFETY: (a)–(c) `pkey` live (tested above).
        if !unsafe { crate::x509::key_matches_sig(pkey, x.sig_nid()) } {
            raise!(
                lib::ASN1,
                ASN1_R_WRONG_PUBLIC_KEY_TYPE,
                c"ASN1_item_verify_ctx"
            );
            return -1;
        }
        let Ok(owned) = pki_x509::Crl::from_der(x.der.clone()) else {
            return -1;
        };
        let Ok(list) = owned.crl() else { return -1 };
        match list.verify_signature(&k) {
            Ok(()) => 1,
            Err(pki_x509::Error::Format(formats_store::Error::Crypto(
                e @ crypto_core::Error::Prohibited { algorithm, .. },
            ))) => {
                err::prohibited(FUNC, algorithm, &e);
                0
            }
            Err(_) => {
                // SAFETY: (a)–(c) `pkey` live (tested above).
                unsafe { crate::pkey::raise_item_verify_failure(pkey) };
                0
            }
        }
    })
}
