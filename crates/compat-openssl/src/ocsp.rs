//! OCSP responses, local processing only (CLAUDE.md §0.4: no network
//! transport): `OCSP_RESPONSE` (DER), its basic response
//! (`OCSP_response_get1_basic`), signature and signer verification
//! (`OCSP_basic_verify`, through `pki_x509::ocsp::basic_verify`), status
//! lookup (`OCSP_cert_to_id`, `OCSP_resp_find_status`,
//! `OCSP_single_get0_status`) and freshness (`OCSP_check_validity`).
//!
//! `CertID` digest: `OCSP_cert_to_id(NULL, …)` gives a SHA-1 identifier, as
//! OpenSSL: here a `CertID` only serves to find a certificate in a
//! response received from a responder, which chose the identifier
//! (decisions.md §1.11, case 3: OCSP `CertID` required by the peer; building
//! requests is not provided). An explicit digest must be an accepted one
//! (`EVP_sha256()`…); `EVP_sha1()` gives the same SHA-1 identifier as
//! `NULL` (decisions.md §1.29). Building
//! requests and responses is not provided.

use core::ffi::{CStr, c_char, c_int, c_long, c_uchar, c_ulong};

use formats_store::der::Reader;
use pki_x509::ocsp::{
    BasicResponse, CertId, CertIdHash, CertStatus, OcspResponse, OcspVerifyError, OcspVerifyFlags,
};
use pki_x509::verify::{TrustStore, VerifyParams};

use crate::asn1::{self, AsnString};
use crate::digest::EvpMd;
use crate::err::{lib, raise};
use crate::ffi;
use crate::stack::{Stack, stack};
use crate::x509::{X509, x509};
use crate::x509_vfy::Store;

/// `OCSP_R_*` reasons.
mod r {
    use core::ffi::c_int;
    /// `OCSP_R_CERTIFICATE_VERIFY_ERROR`.
    pub(super) const CERTIFICATE_VERIFY_ERROR: c_int = 101;
    /// `OCSP_R_MISSING_OCSPSIGNING_USAGE`.
    pub(super) const MISSING_OCSPSIGNING_USAGE: c_int = 103;
    /// `OCSP_R_NOT_BASIC_RESPONSE`.
    pub(super) const NOT_BASIC_RESPONSE: c_int = 104;
    /// `OCSP_R_NO_RESPONSE_DATA`.
    pub(super) const NO_RESPONSE_DATA: c_int = 108;
    /// `OCSP_R_RESPONSE_CONTAINS_NO_REVOCATION_DATA`.
    pub(super) const NO_REVOCATION_DATA: c_int = 111;
    /// `OCSP_R_ROOT_CA_NOT_TRUSTED`.
    pub(super) const ROOT_CA_NOT_TRUSTED: c_int = 112;
    /// `OCSP_R_SIGNATURE_FAILURE`.
    pub(super) const SIGNATURE_FAILURE: c_int = 117;
    /// `OCSP_R_SIGNER_CERTIFICATE_NOT_FOUND`.
    pub(super) const SIGNER_NOT_FOUND: c_int = 118;
    /// `OCSP_R_UNKNOWN_MESSAGE_DIGEST`.
    pub(super) const UNKNOWN_MESSAGE_DIGEST: c_int = 119;
    /// `OCSP_R_ERROR_IN_NEXTUPDATE_FIELD`.
    pub(super) const ERROR_IN_NEXTUPDATE_FIELD: c_int = 122;
    /// `OCSP_R_ERROR_IN_THISUPDATE_FIELD`.
    pub(super) const ERROR_IN_THISUPDATE_FIELD: c_int = 123;
    /// `OCSP_R_NEXTUPDATE_BEFORE_THISUPDATE`.
    pub(super) const NEXTUPDATE_BEFORE_THISUPDATE: c_int = 124;
    /// `OCSP_R_STATUS_EXPIRED`.
    pub(super) const STATUS_EXPIRED: c_int = 125;
    /// `OCSP_R_STATUS_NOT_YET_VALID`.
    pub(super) const STATUS_NOT_YET_VALID: c_int = 126;
    /// `OCSP_R_STATUS_TOO_OLD`.
    pub(super) const STATUS_TOO_OLD: c_int = 127;
    /// `OCSP_R_NO_SIGNER_KEY`.
    pub(super) const NO_SIGNER_KEY: c_int = 130;
}

/// `V_ASN1_GENERALIZEDTIME`.
const V_ASN1_GENERALIZEDTIME: c_int = 24;

/// `OCSP_RESPONSE`.
pub struct OcspResp {
    /// DER read (re-emitted unchanged).
    pub(crate) der: Vec<u8>,
    /// `responseStatus`.
    pub(crate) status: c_int,
    /// Has a `responseBytes` of the basic type.
    pub(crate) basic: bool,
    /// Has a `responseBytes` field.
    pub(crate) has_bytes: bool,
}

/// `OCSP_SINGLERESP` (owned by its basic response).
pub struct OcspSingle {
    /// `certID` (`OCSP_SINGLERESP_get0_id` returns a pointer to it).
    cert_id: OcspCertId,
    /// `V_OCSP_CERTSTATUS_*`.
    status: c_int,
    /// `revocationReason` (-1: absent).
    reason: c_int,
    /// `revocationTime`.
    revtime: Option<AsnString>,
    /// `thisUpdate`.
    this_update: AsnString,
    /// `nextUpdate`.
    next_update: Option<AsnString>,
}

/// `OCSP_BASICRESP`.
pub struct OcspBasic {
    /// DER of the whole response (re-read for verification).
    pub(crate) der: Vec<u8>,
    /// `producedAt`.
    produced_at: AsnString,
    /// Responses (boxed: `OCSP_resp_get0` returns pointers).
    #[allow(clippy::vec_box)]
    singles: Vec<Box<OcspSingle>>,
}

/// `OCSP_CERTID`.
pub struct OcspCertId {
    /// Identifier.
    pub(crate) id: CertId,
    /// `issuerNameHash` (`OCSP_id_get0_info`).
    pub(crate) name_hash: AsnString,
    /// `issuerKeyHash`.
    pub(crate) key_hash: AsnString,
    /// `serialNumber`.
    pub(crate) serial: AsnString,
    /// Hash algorithm object.
    pub(crate) md: *mut crate::obj::AsnObject,
}

impl Drop for OcspCertId {
    fn drop(&mut self) {
        // SAFETY: object obtained by `obj::object_for`, freed once.
        unsafe { crate::obj::ASN1_OBJECT_free(self.md) };
    }
}

impl OcspCertId {
    /// C object of an identifier.
    pub(crate) fn new(id: CertId) -> Self {
        Self {
            name_hash: AsnString::new(asn1::V_ASN1_OCTET_STRING, &id.name_hash),
            key_hash: AsnString::new(asn1::V_ASN1_OCTET_STRING, &id.key_hash),
            serial: AsnString::integer(&id.serial),
            md: crate::obj::object_for(&id.hash_oid),
            id,
        }
    }

    /// Does `other` (a response's identifier) name the same certificate
    /// (`OCSP_id_cmp`)?
    fn matches(&self, other: &CertId) -> bool {
        self.id.matches(other)
    }
}

/// `CertID` of `subject` (issuer only when `None`) under `md`.
fn cert_id(
    md: CertIdHash,
    subject: Option<&pki_x509::X509>,
    issuer: &pki_x509::X509,
) -> Option<CertId> {
    let i = issuer.cert().ok()?;
    match subject {
        Some(s) => CertId::new(md, &s.cert().ok()?, &i).ok(),
        None => CertId::for_issuer(md, &i).ok(),
    }
}

/// `GeneralizedTime` value of a decoded time.
fn gtime(t: formats_store::der::Time) -> AsnString {
    formats_store::der::to_vec(&t.generalized_time())
        .map_or_else(|_| AsnString::empty_time(), |d| AsnString::time_element(&d))
}

impl OcspBasic {
    /// Builds from a parsed basic response.
    fn build(der: &[u8], b: &BasicResponse<'_>) -> Self {
        let singles = b
            .responses
            .iter()
            .map(|s| {
                let (status, reason, revtime) = match &s.status {
                    CertStatus::Good => (0, -1, None),
                    CertStatus::Revoked { time, reason } => (
                        1,
                        reason.and_then(|r| c_int::try_from(r).ok()).unwrap_or(-1),
                        Some(gtime(*time)),
                    ),
                    CertStatus::Unknown => (2, -1, None),
                };
                Box::new(OcspSingle {
                    cert_id: OcspCertId::new(s.cert_id.clone()),
                    status,
                    reason,
                    revtime,
                    this_update: gtime(s.this_update),
                    next_update: s.next_update.map(gtime),
                })
            })
            .collect();
        Self {
            der: der.to_vec(),
            produced_at: gtime(b.produced_at),
            singles,
        }
    }

    /// Index of the first response for `id` from `start`.
    fn find(&self, id: &OcspCertId, start: usize) -> Option<usize> {
        self.singles
            .iter()
            .enumerate()
            .skip(start)
            .find(|(_, s)| id.matches(&s.cert_id.id))
            .map(|(i, _)| i)
    }
}

/// Borrows a response.
///
/// # Safety
///
/// `p`: null or a live response of this library.
unsafe fn resp<'a>(p: *const OcspResp) -> Option<&'a OcspResp> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { p.as_ref() }
}

/// Borrows a basic response.
///
/// # Safety
///
/// `p`: null or a live basic response of this library.
pub(crate) unsafe fn basic<'a>(p: *const OcspBasic) -> Option<&'a OcspBasic> {
    // SAFETY: as for `resp`.
    unsafe { p.as_ref() }
}

/// Borrows a single response.
///
/// # Safety
///
/// `p`: null or a response owned by a live basic response.
unsafe fn single<'a>(p: *const OcspSingle) -> Option<&'a OcspSingle> {
    // SAFETY: as for `resp`.
    unsafe { p.as_ref() }
}

/// Borrows a certificate identifier.
///
/// # Safety
///
/// `p`: null or a live identifier of this library.
pub(crate) unsafe fn certid<'a>(p: *const OcspCertId) -> Option<&'a OcspCertId> {
    // SAFETY: as for `resp`.
    unsafe { p.as_ref() }
}

/// New response from a DER, or ASN.1 error recorded.
pub(crate) fn resp_from_der(der: &[u8]) -> *mut OcspResp {
    let parsed = OcspResponse::from_der(der.to_vec());
    let Some(r) = parsed.as_ref().ok().and_then(|o| o.response().ok()) else {
        crate::x509::asn1_error(c"OCSP_RESPONSE");
        return core::ptr::null_mut();
    };
    ffi::into_raw(OcspResp {
        der: der.to_vec(),
        status: c_int::from(r.status),
        basic: r.basic.is_some(),
        has_bytes: r.response_type.is_some(),
    })
}

/// `free` callback of `d2i_output`.
///
/// # Safety
///
/// `p`: null or response handed over.
pub(crate) unsafe fn free_resp(p: *mut OcspResp) {
    // SAFETY: (a)–(c) `p`: null or allocated by `ffi::into_raw` and handed
    // over (C contract).
    unsafe { ffi::free(p) };
}

/// `d2i_OCSP_RESPONSE`.
///
/// # Safety
///
/// `a`: null or writable (`*a` null or response handed over); `pp`: buffer
/// readable over `length` bytes, advanced.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn d2i_OCSP_RESPONSE(
    a: *mut *mut OcspResp,
    pp: *mut *const c_uchar,
    length: c_long,
) -> *mut OcspResp {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) `pp` readable over `length` bytes (C contract),
        // checked by `d2i_input`.
        let Some(data) = (unsafe { crate::x509::d2i_input(pp, length) }) else {
            return core::ptr::null_mut();
        };
        let Ok(t) = Reader::new(data).read_tlv() else {
            crate::x509::asn1_error(c"OCSP_RESPONSE");
            return core::ptr::null_mut();
        };
        let o = resp_from_der(t.raw);
        if !o.is_null() {
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `d2i_output`.
            unsafe { crate::x509::d2i_output(a, pp, o, t.raw.len(), free_resp) };
        }
        o
    })
}

/// `i2d_OCSP_RESPONSE`: the DER read.
///
/// # Safety
///
/// `a`: null or valid response; `pp`: `i2d` conventions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn i2d_OCSP_RESPONSE(a: *const OcspResp, pp: *mut *mut c_uchar) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) `a`: null or a live response (C contract).
        match unsafe { resp(a) } {
            // SAFETY: (a)–(c) `pp` follows the `i2d` conventions (C
            // contract), covered by `emit_der`.
            Some(o) => unsafe { crate::pem::emit_der(&o.der, pp) },
            None => -1,
        }
    })
}

/// `OCSP_RESPONSE_free`.
///
/// # Safety
///
/// `a`: null or response handed over.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_RESPONSE_free(a: *mut OcspResp) {
    // SAFETY: (a)–(c) `a`: null or a response handed over (C contract).
    ffi::guard((), || unsafe { free_resp(a) });
}

/// `OCSP_response_status`.
///
/// # Safety
///
/// `a`: valid response.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_response_status(a: *mut OcspResp) -> c_int {
    // SAFETY: (a)–(c) `a`: null or a live response (C contract).
    ffi::guard(-1, || unsafe { resp(a) }.map_or(-1, |o| o.status))
}

/// `OCSP_response_get1_basic`: new basic response (`OCSP_BASICRESP_free`).
///
/// # Safety
///
/// `a`: valid response.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_response_get1_basic(a: *mut OcspResp) -> *mut OcspBasic {
    const FUNC: &CStr = c"OCSP_response_get1_basic";
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) `a`: null or a live response (C contract).
        let Some(o) = (unsafe { resp(a) }) else {
            return core::ptr::null_mut();
        };
        if !o.has_bytes {
            raise!(lib::OCSP, r::NO_RESPONSE_DATA, FUNC);
            return core::ptr::null_mut();
        }
        if !o.basic {
            raise!(lib::OCSP, r::NOT_BASIC_RESPONSE, FUNC);
            return core::ptr::null_mut();
        }
        let Ok(owned) = OcspResponse::from_der(o.der.clone()) else {
            return core::ptr::null_mut();
        };
        let Ok(parsed) = owned.response() else {
            return core::ptr::null_mut();
        };
        parsed.basic.as_ref().map_or(core::ptr::null_mut(), |b| {
            ffi::into_raw(OcspBasic::build(&o.der, b))
        })
    })
}

/// `OCSP_BASICRESP_free`.
///
/// # Safety
///
/// `b`: null or basic response handed over.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_BASICRESP_free(b: *mut OcspBasic) {
    // SAFETY: (a)–(c) `b`: null or allocated by `ffi::into_raw` and handed
    // over (C contract).
    ffi::guard((), || unsafe { ffi::free(b) });
}

/// `OCSP_resp_get0_produced_at`.
///
/// # Safety
///
/// `b`: valid basic response.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_resp_get0_produced_at(b: *const OcspBasic) -> *const AsnString {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: (a)–(c) `b`: null or a live basic response (C contract).
        unsafe { basic(b) }.map_or(core::ptr::null(), |x| core::ptr::from_ref(&x.produced_at))
    })
}

/// `OCSP_resp_count` (-1 for `NULL`).
///
/// # Safety
///
/// `b`: null or valid basic response.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_resp_count(b: *mut OcspBasic) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) `b`: null or a live basic response (C contract).
        unsafe { basic(b) }.map_or(-1, |x| {
            c_int::try_from(x.singles.len()).unwrap_or(c_int::MAX)
        })
    })
}

/// `OCSP_resp_get0`.
///
/// # Safety
///
/// `b`: valid basic response.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_resp_get0(b: *mut OcspBasic, idx: c_int) -> *mut OcspSingle {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) `b`: null or a live basic response (C contract).
        let Some(x) = (unsafe { basic(b) }) else {
            return core::ptr::null_mut();
        };
        usize::try_from(idx)
            .ok()
            .and_then(|i| x.singles.get(i))
            .map_or(core::ptr::null_mut(), |s| {
                core::ptr::from_ref::<OcspSingle>(s).cast_mut()
            })
    })
}

/// `OCSP_SINGLERESP_get0_id`: identifier of the response (borrowed: valid as
/// long as the basic response).
///
/// # Safety
///
/// `x`: null or a response of a live basic response.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_SINGLERESP_get0_id(x: *const OcspSingle) -> *const OcspCertId {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: (a)–(c) `x`: null or a live response (C contract).
        unsafe { single(x) }.map_or(core::ptr::null(), |s| core::ptr::from_ref(&s.cert_id))
    })
}

/// `OCSP_RESPONSE_print`: text of the response (`openssl ocsp -resp_text`);
/// 0 on failure. `flags` (`X509V3_EXT_*`, display of unknown extensions) has
/// no effect: they are printed as with 0.
///
/// # Safety
///
/// `bp`: live BIO; `o`: null or valid response.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_RESPONSE_print(
    bp: *mut crate::bio::Bio,
    o: *mut OcspResp,
    _flags: core::ffi::c_ulong,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `o`: null or a live response (C contract).
        let Some(r) = (unsafe { resp(o) }) else {
            return 0;
        };
        let text = OcspResponse::from_der(r.der.clone())
            .and_then(|v| pki_x509::display::ocsp_response_text(&v.response()?));
        let Ok(text) = text else {
            return 0;
        };
        // SAFETY: (a)–(c) `bp`: null or a live BIO used by this thread only
        // (C contract).
        c_int::from(unsafe { crate::bio::bio_mut(bp) }.is_some_and(|b| b.write_all(&text)))
    })
}

/// `OCSP_resp_find`: index of the next response for `id` after `last`.
///
/// # Safety
///
/// `b`: null or valid basic response; `id`: valid identifier.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_resp_find(
    b: *mut OcspBasic,
    id: *mut OcspCertId,
    last: c_int,
) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) `b`, `id`: null or live objects (C contract),
        // shared borrows.
        let (Some(x), Some(i)) = (unsafe { basic(b) }, unsafe { certid(id) }) else {
            return -1;
        };
        let start = if last < 0 {
            0
        } else {
            usize::try_from(last).map_or(usize::MAX, |l| l.saturating_add(1))
        };
        x.find(i, start)
            .map_or(-1, |n| c_int::try_from(n).unwrap_or(-1))
    })
}

/// Fills the outputs of `OCSP_single_get0_status` and returns the status.
///
/// # Safety
///
/// Outputs: null or writable.
unsafe fn status_out(
    s: &OcspSingle,
    reason: *mut c_int,
    revtime: *mut *const AsnString,
    thisupd: *mut *const AsnString,
    nextupd: *mut *const AsnString,
) -> c_int {
    let opt = |t: &Option<AsnString>| t.as_ref().map_or(core::ptr::null(), core::ptr::from_ref);
    if s.status == 1 {
        // SAFETY: (a) nullness tested by `ffi::set`, unaligned write; (b)
        // writable for one value (C contract); (c) exclusive.
        unsafe { ffi::set(revtime, opt(&s.revtime)) };
        // SAFETY: as above.
        unsafe { ffi::set(reason, s.reason) };
    }
    // SAFETY: as above.
    unsafe { ffi::set(thisupd, core::ptr::from_ref(&s.this_update)) };
    // SAFETY: as above.
    unsafe { ffi::set(nextupd, opt(&s.next_update)) };
    s.status
}

/// `OCSP_single_get0_status`: `V_OCSP_CERTSTATUS_*` (-1 for `NULL`).
///
/// # Safety
///
/// `s`: null or response of a live basic response; outputs: null or
/// writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_single_get0_status(
    s: *mut OcspSingle,
    reason: *mut c_int,
    revtime: *mut *const AsnString,
    thisupd: *mut *const AsnString,
    nextupd: *mut *const AsnString,
) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) `s`: null or a live response (C contract).
        let Some(x) = (unsafe { single(s) }) else {
            return -1;
        };
        // SAFETY: (a)–(c) outputs null or writable (C contract).
        unsafe { status_out(x, reason, revtime, thisupd, nextupd) }
    })
}

/// `OCSP_resp_find_status`: 1 if a response for `id` exists (outputs set),
/// otherwise 0.
///
/// # Safety
///
/// `b`: valid basic response; `id`: valid identifier; outputs: null or
/// writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_resp_find_status(
    b: *mut OcspBasic,
    id: *mut OcspCertId,
    status: *mut c_int,
    reason: *mut c_int,
    revtime: *mut *const AsnString,
    thisupd: *mut *const AsnString,
    nextupd: *mut *const AsnString,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `b`, `id`: null or live objects (C contract),
        // shared borrows.
        let (Some(x), Some(i)) = (unsafe { basic(b) }, unsafe { certid(id) }) else {
            return 0;
        };
        let Some(s) = x.find(i, 0).and_then(|n| x.singles.get(n)) else {
            return 0;
        };
        // SAFETY: (a)–(c) outputs null or writable (C contract).
        let st = unsafe { status_out(s, reason, revtime, thisupd, nextupd) };
        // SAFETY: as above.
        unsafe { ffi::set(status, st) };
        1
    })
}

/// Unix instant of a valid `GeneralizedTime` (`None`: another type or an
/// invalid value, as `ASN1_GENERALIZEDTIME_check`).
fn gtime_unix(t: &AsnString) -> Option<i64> {
    (t.kind() == V_ASN1_GENERALIZEDTIME)
        .then(|| asn1::unix_of(t))
        .flatten()
}

/// `OCSP_check_validity`: freshness of `thisupd` / `nextupd` against the
/// current time, `nsec` of tolerance, `maxsec` maximum age (-1: none).
///
/// # Safety
///
/// `thisupd`: valid time; `nextupd`: null or valid time.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_check_validity(
    thisupd: *const AsnString,
    nextupd: *const AsnString,
    nsec: c_long,
    maxsec: c_long,
) -> c_int {
    const FUNC: &CStr = c"OCSP_check_validity";
    ffi::guard(0, || {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        // `long` is 32 bits on some targets.
        #[allow(clippy::useless_conversion)]
        let (nsec, maxsec) = (i64::from(nsec), i64::from(maxsec));
        // First failure only, as OpenSSL 4.0.
        let fail = |reason| {
            raise!(lib::OCSP, reason, FUNC);
            0
        };
        // SAFETY: (a)–(c) `thisupd`: null or a live time of this library
        // (C contract), shared borrow.
        let Some(this) = (unsafe { thisupd.as_ref() }).and_then(gtime_unix) else {
            return fail(r::ERROR_IN_THISUPDATE_FIELD);
        };
        if this > now.saturating_add(nsec) {
            return fail(r::STATUS_NOT_YET_VALID);
        }
        if maxsec >= 0 && this <= now.saturating_sub(maxsec) {
            return fail(r::STATUS_TOO_OLD);
        }
        // SAFETY: (a)–(c) `nextupd`: null or a live time (C contract).
        let Some(next_s) = (unsafe { nextupd.as_ref() }) else {
            return 1;
        };
        let Some(next) = gtime_unix(next_s) else {
            return fail(r::ERROR_IN_NEXTUPDATE_FIELD);
        };
        if next <= now.saturating_sub(nsec) {
            return fail(r::STATUS_EXPIRED);
        }
        if next < this {
            return fail(r::NEXTUPDATE_BEFORE_THISUPDATE);
        }
        1
    })
}

/// `OCSP_cert_to_id`: identifier of `subject` (issuer only when `NULL`)
/// issued by `issuer`; `dgst` `NULL` or `EVP_sha1()`: SHA-1 identifier
/// (module documentation).
///
/// # Safety
///
/// `dgst`: null or valid digest; `subject`: null or valid certificate;
/// `issuer`: valid certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_cert_to_id(
    dgst: *const EvpMd,
    subject: *const X509,
    issuer: *const X509,
) -> *mut OcspCertId {
    ffi::guard(core::ptr::null_mut(), || {
        // `EVP_sha1()` explicitly: the same SHA-1 identifier as `NULL`
        // (§1.11 case 3, decisions.md §1.29).
        let md = if crate::digest::is_sha1(dgst) {
            None
        } else {
            let Ok(md) = crate::digest::optional(dgst, c"OCSP_cert_to_id") else {
                return core::ptr::null_mut();
            };
            md
        };
        // SAFETY: (a)–(c) `issuer`, `subject`: null or live certificates
        // (C contract), shared borrows.
        let Some(iss) = (unsafe { x509(issuer) }).and_then(X509::pki) else {
            return core::ptr::null_mut();
        };
        let subj = if subject.is_null() {
            None
        } else {
            // SAFETY: as above.
            match unsafe { x509(subject) }.and_then(X509::pki) {
                Some(s) => Some(s),
                None => return core::ptr::null_mut(),
            }
        };
        // SHA-1: identifier chosen by the responder (§1.11, case 3).
        let hash = md.map_or(CertIdHash::Sha1, CertIdHash::Digest);
        let Some(id) = cert_id(hash, subj.as_ref(), &iss) else {
            return core::ptr::null_mut();
        };
        ffi::into_raw(OcspCertId::new(id))
    })
}

/// `OCSP_CERTID_free`.
///
/// # Safety
///
/// `id`: null or identifier handed over.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_CERTID_free(id: *mut OcspCertId) {
    // SAFETY: (a)–(c) `id`: null or allocated by `ffi::into_raw` and handed
    // over (C contract).
    ffi::guard((), || unsafe { ffi::free(id) });
}

/// `OCSP_id_cmp`: 0 when both name the same certificate.
///
/// # Safety
///
/// `a`, `b`: valid identifiers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_id_cmp(a: *const OcspCertId, b: *const OcspCertId) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) `a`, `b`: null or live identifiers (C contract).
        match (unsafe { certid(a) }, unsafe { certid(b) }) {
            (Some(x), Some(y)) => c_int::from(!x.id.matches(&y.id)),
            _ => -1,
        }
    })
}

/// `OCSP_id_issuer_cmp`: 0 when both have the same issuer.
///
/// # Safety
///
/// `a`, `b`: valid identifiers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_id_issuer_cmp(a: *const OcspCertId, b: *const OcspCertId) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) `a`, `b`: null or live identifiers (C contract).
        match (unsafe { certid(a) }, unsafe { certid(b) }) {
            (Some(x), Some(y)) => c_int::from(!x.id.issuer_eq(&y.id)),
            _ => -1,
        }
    })
}

/// `OCSP_basic_verify` flags of `flags` (`OCSP_*`).
const fn verify_flags(flags: c_ulong) -> OcspVerifyFlags {
    OcspVerifyFlags {
        nointern: flags & 0x2 != 0,
        nosigs: flags & 0x4 != 0,
        nochain: flags & 0x8 != 0,
        noverify: flags & 0x10 != 0,
        noexplicit: flags & 0x20 != 0,
        nochecks: flags & 0x100 != 0,
        trust_other: flags & 0x200 != 0,
        partial_chain: flags & 0x1000 != 0,
    }
}

/// `OCSP_basic_verify`: responder signature and authorization; 1, 0 or
/// -1, OpenSSL's reasons. The signer chain is verified against `st`
/// (`ocsphelper` purpose), with `certs` and the response's certificates
/// as untrusted.
///
/// # Safety
///
/// `bs`: valid basic response; `certs`: null or stack of certificates;
/// `st`: null or valid store.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OCSP_basic_verify(
    bs: *mut OcspBasic,
    certs: *mut Stack,
    st: *mut Store,
    flags: c_ulong,
) -> c_int {
    const FUNC: &CStr = c"OCSP_basic_verify";
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) `bs`: null or a live basic response (C contract).
        let Some(b) = (unsafe { basic(bs) }) else {
            return -1;
        };
        let mut extra = Vec::new();
        // SAFETY: (a)–(c) `certs`: null or a live stack of certificates
        // (C contract), shared borrow.
        if let Some(s) = unsafe { stack(certs) } {
            for &p in s.items() {
                // SAFETY: (a)–(c) items of a certificate stack (C contract).
                if let Some(x) = unsafe { x509(p.cast::<X509>()) }.and_then(X509::pki) {
                    extra.push(x);
                }
            }
        }
        let Ok(owned) = OcspResponse::from_der(b.der.clone()) else {
            return -1;
        };
        let Ok(parsed) = owned.response() else {
            return -1;
        };
        let Some(bp) = parsed.basic.as_ref() else {
            return -1;
        };
        let check = |trust: &TrustStore, params: &VerifyParams| {
            pki_x509::ocsp::basic_verify(bp, &extra, trust, params, verify_flags(flags))
        };
        // SAFETY: (a)–(c) `st`: null or a live store (C contract).
        let result = unsafe { crate::x509_vfy::with_trust(st, check) }.unwrap_or_else(|| {
            check(
                &TrustStore::new(),
                &VerifyParams {
                    parallelism: pki_x509::verify::Parallelism::Sequential,
                    ..VerifyParams::default()
                },
            )
        });
        match result {
            Ok(()) => 1,
            Err(OcspVerifyError::SignerNotFound) => {
                raise!(lib::OCSP, r::SIGNER_NOT_FOUND, FUNC);
                0
            }
            Err(OcspVerifyError::NoSignerKey) => {
                raise!(lib::OCSP, r::NO_SIGNER_KEY, FUNC);
                -1
            }
            Err(OcspVerifyError::SignatureFailure) => {
                raise!(lib::OCSP, r::SIGNATURE_FAILURE, FUNC);
                0
            }
            Err(OcspVerifyError::CertificateVerify(e)) => {
                raise!(
                    lib::OCSP,
                    r::CERTIFICATE_VERIFY_ERROR,
                    FUNC,
                    &format!("Verify error: {}", e.as_str())
                );
                0
            }
            Err(OcspVerifyError::NoRevocationData) => {
                raise!(lib::OCSP, r::NO_REVOCATION_DATA, FUNC);
                -1
            }
            Err(OcspVerifyError::UnknownDigest) => {
                raise!(lib::OCSP, r::UNKNOWN_MESSAGE_DIGEST, FUNC);
                -1
            }
            Err(OcspVerifyError::NotAuthorized) => {
                raise!(lib::OCSP, r::MISSING_OCSPSIGNING_USAGE, FUNC);
                raise!(lib::OCSP, r::ROOT_CA_NOT_TRUSTED, FUNC);
                0
            }
        }
    })
}

/// Text of `v` in `table`, `"(UNKNOWN)"` otherwise (`do_table2string`).
fn table_str(v: c_long, table: &[(c_long, &'static CStr)]) -> *const c_char {
    table
        .iter()
        .find(|(k, _)| *k == v)
        .map_or(c"(UNKNOWN)", |(_, s)| *s)
        .as_ptr()
}

/// `OCSP_response_status_str`.
#[unsafe(no_mangle)]
pub extern "C" fn OCSP_response_status_str(s: c_long) -> *const c_char {
    ffi::guard(core::ptr::null(), || {
        table_str(
            s,
            &[
                (0, c"successful"),
                (1, c"malformedrequest"),
                (2, c"internalerror"),
                (3, c"trylater"),
                (5, c"sigrequired"),
                (6, c"unauthorized"),
            ],
        )
    })
}

/// `OCSP_cert_status_str`.
#[unsafe(no_mangle)]
pub extern "C" fn OCSP_cert_status_str(s: c_long) -> *const c_char {
    ffi::guard(core::ptr::null(), || {
        table_str(s, &[(0, c"good"), (1, c"revoked"), (2, c"unknown")])
    })
}

/// `OCSP_crl_reason_str`.
#[unsafe(no_mangle)]
pub extern "C" fn OCSP_crl_reason_str(s: c_long) -> *const c_char {
    ffi::guard(core::ptr::null(), || {
        table_str(
            s,
            &[
                (0, c"unspecified"),
                (1, c"keyCompromise"),
                (2, c"cACompromise"),
                (3, c"affiliationChanged"),
                (4, c"superseded"),
                (5, c"cessationOfOperation"),
                (6, c"certificateHold"),
                (8, c"removeFromCRL"),
                (9, c"privilegeWithdrawn"),
                (10, c"aACompromise"),
            ],
        )
    })
}
