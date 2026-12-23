//! PKI and validation (`opentls-api.md` §6.4, `docs/specs/opentls-ffi.md`
//! §6.3): certificate chains and their verification
//! (`otls_certificate_chain`, `otls_verified_chain`), certificate requests
//! (`otls_csr_builder`, `otls_certificate_request`), CRLs and OCSP
//! responses (`otls_crl`, `otls_ocsp_response`) and the revocation check.

use crate::buffer::OtlsBuffer;
use crate::error::Failure;
use crate::ffi::{self, Out, out_buffer, out_handle, out_value, unix_seconds};
use crate::keys::{OtlsKeyPair, san_parts};
use crate::pki::{OtlsCertificate, OtlsTrustStore};
use core::ffi::{c_char, c_int};
use opentls::{
    CertificateChain, CertificateRequest, Crl, CsrBuilder, OcspResponse, Purpose, RevocationReason,
    RevocationSource, RevocationStatus, VerifiedChain,
};
use std::net::IpAddr;

/// `OTLS_PURPOSE_SERVER`.
const PURPOSE_SERVER: c_int = 1;
/// `OTLS_PURPOSE_CLIENT`.
const PURPOSE_CLIENT: c_int = 2;
/// `OTLS_PURPOSE_ANY`.
const PURPOSE_ANY: c_int = 3;
/// `OTLS_REVOCATION_GOOD`.
const REVOCATION_GOOD: c_int = 0;
/// `OTLS_REVOCATION_REVOKED`.
const REVOCATION_REVOKED: c_int = 1;
/// `OTLS_REVOCATION_UNKNOWN`.
const REVOCATION_UNKNOWN: c_int = 2;

/// Opaque `otls_certificate_chain`: end entity first (never empty).
#[derive(Debug, Clone)]
pub struct OtlsCertificateChain {
    /// Chain of the native API.
    pub(crate) inner: CertificateChain,
}

/// Opaque `otls_verified_chain`: a path that passed verification, end
/// entity first, trust anchor last.
#[derive(Debug, Clone)]
pub struct OtlsVerifiedChain {
    /// Verified path of the native API.
    pub(crate) inner: VerifiedChain,
}

/// Opaque `otls_csr_builder`.
#[derive(Debug, Clone, Default)]
pub struct OtlsCsrBuilder {
    /// Builder of the native API.
    inner: CsrBuilder,
}

/// Opaque `otls_certificate_request` (PKCS#10).
#[derive(Debug, Clone)]
pub struct OtlsCertificateRequest {
    /// Request of the native API.
    inner: CertificateRequest,
}

/// Opaque `otls_crl`.
#[derive(Debug, Clone)]
pub struct OtlsCrl {
    /// CRL of the native API.
    inner: Crl,
}

/// Opaque `otls_ocsp_response`.
#[derive(Debug, Clone)]
pub struct OtlsOcspResponse {
    /// OCSP response of the native API.
    inner: OcspResponse,
}

/// Copy of the certificate at `index` of `list`.
fn cert_at(list: &[opentls::Certificate], index: usize) -> Result<OtlsCertificate, Failure> {
    list.get(index)
        .cloned()
        .map(|inner| OtlsCertificate { inner })
        .ok_or_else(|| Failure::invalid("index", "no certificate at this index"))
}

/// Chain from the `CERTIFICATE` blocks of `pem`, end entity first.
///
/// # Safety
///
/// `pem` readable over `len` bytes; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_chain_from_pem(
    pem: *const u8,
    len: usize,
    out: *mut *mut OtlsCertificateChain,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `pem` readable over `len` bytes (contract).
        let pem = unsafe { ffi::bytes(pem, len, "pem") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsCertificateChain {
                    inner: CertificateChain::from_pem(pem)?,
                })
            })
        }
    })
}

/// `*out` = number of certificates of `chain`.
///
/// # Safety
///
/// `chain` NULL or live; `out` writable for one `size_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_chain_len(
    chain: *const OtlsCertificateChain,
    out: *mut usize,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `chain` NULL (refused) or live, read only (contract).
        let chain = unsafe { ffi::handle(chain, "chain") }?;
        // SAFETY: `out` writable for one `size_t` (contract).
        unsafe { out_value(out, || Ok(chain.inner.certificates().len())) }
    })
}

/// Copy of the certificate at `index` (0: end entity).
///
/// # Safety
///
/// `chain` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_chain_get(
    chain: *const OtlsCertificateChain,
    index: usize,
    out: *mut *mut OtlsCertificate,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `chain` NULL (refused) or live, read only (contract).
        let chain = unsafe { ffi::handle(chain, "chain") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out_handle(out, || cert_at(chain.inner.certificates(), index)) }
    })
}

/// PEM encoding of the whole chain.
///
/// # Safety
///
/// `chain` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_chain_to_pem(
    chain: *const OtlsCertificateChain,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `chain` NULL (refused) or live, read only (contract).
        let chain = unsafe { ffi::handle(chain, "chain") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out_buffer(out, || Ok(chain.inner.to_pem()?.into_bytes())) }
    })
}

/// Verifies `chain` against `store` for `purpose` (`OTLS_PURPOSE_SERVER`
/// with `server_name`, `OTLS_PURPOSE_CLIENT`, `OTLS_PURPOSE_ANY` with
/// `server_name` NULL), at `*time` (seconds since the Unix epoch) or now if
/// `time` is NULL. A refusal is `OTLS_ERR_CERTIFICATE` with its reason in
/// `otls_last_error_certificate()`.
///
/// # Safety
///
/// `chain` / `store` NULL or live; `server_name` NULL or a C string;
/// `time` NULL or readable for one `int64_t`; `out` writable for one
/// pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_chain_verify(
    chain: *const OtlsCertificateChain,
    store: *const OtlsTrustStore,
    purpose: c_int,
    server_name: *const c_char,
    time: *const i64,
    out: *mut *mut OtlsVerifiedChain,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `chain` NULL (refused) or live, read only (contract).
        let chain = unsafe { ffi::handle(chain, "chain") }?;
        // SAFETY: `store` NULL (refused) or live, read only (contract).
        let store = unsafe { ffi::handle(store, "store") }?;
        let purpose = match purpose {
            PURPOSE_SERVER => {
                // SAFETY: `server_name` NULL (refused) or a C string, bounded.
                Purpose::server(unsafe { ffi::cstr(server_name, "server_name") }?)
            }
            PURPOSE_CLIENT | PURPOSE_ANY if !server_name.is_null() => {
                return Err(Failure::invalid(
                    "server_name",
                    "only OTLS_PURPOSE_SERVER takes a server name",
                ));
            }
            PURPOSE_CLIENT => Purpose::Client,
            PURPOSE_ANY => Purpose::Any,
            _ => return Err(Failure::invalid("purpose", "unknown OTLS_PURPOSE_* value")),
        };
        // SAFETY: `time` NULL or readable for one `int64_t` (contract).
        let time = unsafe { ffi::opt_time(time) }?;
        let inner = chain.inner.verify(&store.inner, &purpose, time)?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set_handle(OtlsVerifiedChain { inner }) };
        Ok(())
    })
}

/// Frees `chain`; nothing if NULL.
///
/// # Safety
///
/// `chain` NULL or a chain of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_chain_free(chain: *mut OtlsCertificateChain) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(chain) }
    });
}

/// `*out` = number of certificates of the verified path (anchor included).
///
/// # Safety
///
/// `chain` NULL or live; `out` writable for one `size_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_verified_chain_len(
    chain: *const OtlsVerifiedChain,
    out: *mut usize,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `chain` NULL (refused) or live, read only (contract).
        let chain = unsafe { ffi::handle(chain, "chain") }?;
        // SAFETY: `out` writable for one `size_t` (contract).
        unsafe { out_value(out, || Ok(chain.inner.certificates().len())) }
    })
}

/// Copy of the certificate at `index` of the verified path (0: end
/// entity, last: trust anchor).
///
/// # Safety
///
/// `chain` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_verified_chain_get(
    chain: *const OtlsVerifiedChain,
    index: usize,
    out: *mut *mut OtlsCertificate,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `chain` NULL (refused) or live, read only (contract).
        let chain = unsafe { ffi::handle(chain, "chain") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out_handle(out, || cert_at(chain.inner.certificates(), index)) }
    })
}

/// Frees `chain`; nothing if NULL.
///
/// # Safety
///
/// `chain` NULL or a verified chain of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_verified_chain_free(chain: *mut OtlsVerifiedChain) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(chain) }
    });
}

/// New, empty certificate request builder.
///
/// # Safety
///
/// `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_csr_builder_new(out: *mut *mut OtlsCsrBuilder) -> c_int {
    ffi::call(|| {
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out_handle(out, || Ok(OtlsCsrBuilder::default())) }
    })
}

/// Applies `f(builder, text)` with `text` read from the C string `value`.
///
/// # Safety
///
/// `b` NULL or live, exclusive; `value` NULL or a C string.
unsafe fn csr_set(
    b: *mut OtlsCsrBuilder,
    value: *const c_char,
    f: impl FnOnce(CsrBuilder, &str) -> Result<CsrBuilder, Failure>,
) -> Result<(), Failure> {
    // SAFETY: `b` NULL (refused) or live, exclusive (contract).
    let b = unsafe { ffi::handle_mut(b, "builder") }?;
    // SAFETY: `value` NULL (refused) or a C string, bounded (contract).
    let v = unsafe { ffi::cstr(value, "value") }?;
    b.inner = f(b.inner.clone(), v)?;
    Ok(())
}

/// Declares a C setter of the CSR builder taking one C string.
macro_rules! csr_setter {
    ($(#[$doc:meta])* $name:ident, $b:ident, $v:ident => $e:expr) => {
        $(#[$doc])*
        ///
        /// # Safety
        ///
        /// `b` NULL or live, not used concurrently; `value` a NUL-terminated
        /// string.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(b: *mut OtlsCsrBuilder, value: *const c_char) -> c_int {
            ffi::call(|| {
                // SAFETY: contract passed on.
                unsafe { csr_set(b, value, |$b, $v| Ok($e)) }
            })
        }
    };
}

csr_setter!(
    /// Subject common name (informative: names go in the SAN entries).
    otls_csr_builder_set_common_name, b, v => b.subject_common_name(v)
);
csr_setter!(
    /// Subject organization.
    otls_csr_builder_set_organization, b, v => b.organization(v)
);
csr_setter!(
    /// Subject country (two letters).
    otls_csr_builder_set_country, b, v => b.country(v)
);
csr_setter!(
    /// Adds a DNS name to the requested `subjectAltName`.
    otls_csr_builder_add_dns_name, b, v => b.dns_name(v)
);
csr_setter!(
    /// Adds an email address to the requested `subjectAltName`.
    otls_csr_builder_add_email, b, v => b.email(v)
);

/// Adds an IP address (IPv4 or IPv6 text form) to the requested
/// `subjectAltName`; an invalid address is `OTLS_ERR_INVALID_INPUT`.
///
/// # Safety
///
/// `b` NULL or live, not used concurrently; `value` a NUL-terminated
/// string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_csr_builder_add_ip_address(
    b: *mut OtlsCsrBuilder,
    value: *const c_char,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        unsafe {
            csr_set(b, value, |b, v| {
                let ip: IpAddr = v
                    .parse()
                    .map_err(|_| Failure::invalid("value", "not an IP address"))?;
                Ok(b.ip_address(ip))
            })
        }
    })
}

/// Builds and signs a request with `key`; the builder stays usable.
///
/// # Safety
///
/// `b` / `key` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_csr_builder_build(
    b: *const OtlsCsrBuilder,
    key: *const OtlsKeyPair,
    out: *mut *mut OtlsCertificateRequest,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `b` NULL (refused) or live, read only (contract).
        let b = unsafe { ffi::handle(b, "builder") }?;
        // SAFETY: `key` NULL (refused) or live, read only (contract).
        let key = unsafe { ffi::handle(key, "key") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsCertificateRequest {
                    inner: b.inner.build(&key.inner)?,
                })
            })
        }
    })
}

/// Frees `b`; nothing if NULL.
///
/// # Safety
///
/// `b` NULL or a builder of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_csr_builder_free(b: *mut OtlsCsrBuilder) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(b) }
    });
}

/// Request from PEM (`CERTIFICATE REQUEST`); the signature is not checked
/// here (`otls_certificate_request_verify_signature`).
///
/// # Safety
///
/// `pem` readable over `len` bytes; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_request_from_pem(
    pem: *const u8,
    len: usize,
    out: *mut *mut OtlsCertificateRequest,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `pem` readable over `len` bytes (contract).
        let pem = unsafe { ffi::bytes(pem, len, "pem") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsCertificateRequest {
                    inner: CertificateRequest::from_pem(pem)?,
                })
            })
        }
    })
}

/// Request from DER.
///
/// # Safety
///
/// `der` readable over `len` bytes; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_request_from_der(
    der: *const u8,
    len: usize,
    out: *mut *mut OtlsCertificateRequest,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `der` readable over `len` bytes (contract).
        let der = unsafe { ffi::bytes(der, len, "der") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsCertificateRequest {
                    inner: CertificateRequest::from_der(der)?,
                })
            })
        }
    })
}

/// Writes `f(request)` into a new buffer.
///
/// # Safety
///
/// `req` NULL or live; `out` writable for one pointer.
unsafe fn req_buffer(
    req: *const OtlsCertificateRequest,
    out: *mut *mut OtlsBuffer,
    f: impl FnOnce(&CertificateRequest) -> opentls::Result<Vec<u8>>,
) -> Result<(), Failure> {
    // SAFETY: `req` NULL (refused) or live, read only (contract).
    let req = unsafe { ffi::handle(req, "request") }?;
    // SAFETY: `out` writable for one pointer (contract).
    unsafe { out_buffer(out, || Ok(f(&req.inner)?)) }
}

/// PEM encoding of `req`.
///
/// # Safety
///
/// `req` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_request_to_pem(
    req: *const OtlsCertificateRequest,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        unsafe { req_buffer(req, out, |r| r.to_pem().map(String::into_bytes)) }
    })
}

/// DER encoding of `req`.
///
/// # Safety
///
/// `req` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_request_to_der(
    req: *const OtlsCertificateRequest,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        unsafe { req_buffer(req, out, |r| Ok(r.to_der())) }
    })
}

/// Requested subject, one line (unauthenticated until the signature is
/// verified).
///
/// # Safety
///
/// `req` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_request_subject(
    req: *const OtlsCertificateRequest,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        unsafe { req_buffer(req, out, |r| Ok(r.subject().into_bytes())) }
    })
}

/// `*out` = number of requested `subjectAltName` entries.
///
/// # Safety
///
/// `req` NULL or live; `out` writable for one `size_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_request_subject_alt_name_count(
    req: *const OtlsCertificateRequest,
    out: *mut usize,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `req` NULL (refused) or live, read only (contract).
        let req = unsafe { ffi::handle(req, "request") }?;
        // SAFETY: `out` writable for one `size_t` (contract).
        unsafe { out_value(out, || Ok(req.inner.subject_alt_names()?.len())) }
    })
}

/// Requested subject alternative name at `index` (`OTLS_SAN_*` and text).
///
/// # Safety
///
/// `req` NULL or live; `type_` writable for one `int`; `value` writable for
/// one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_request_subject_alt_name(
    req: *const OtlsCertificateRequest,
    index: usize,
    type_: *mut c_int,
    value: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        let ty = Out::new(type_, "type")?;
        // SAFETY: `req` NULL (refused) or live, read only (contract).
        let req = unsafe { ffi::handle(req, "request") }?;
        let names = req.inner.subject_alt_names()?;
        let san = names
            .get(index)
            .ok_or_else(|| Failure::invalid("index", "no subjectAltName at this index"))?;
        let (t, text) = san_parts(san);
        // SAFETY: `value` writable for one pointer (contract).
        unsafe { out_buffer(value, || Ok(text.into_bytes())) }?;
        // SAFETY: `type_` writable for one `int` (contract).
        unsafe { ty.set(t) };
        Ok(())
    })
}

/// Checks the request's self-signature (proof of possession);
/// `OTLS_ERR_BAD_SIGNATURE` if it does not verify.
///
/// # Safety
///
/// `req` NULL or live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_request_verify_signature(
    req: *const OtlsCertificateRequest,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `req` NULL (refused) or live, read only (contract).
        let req = unsafe { ffi::handle(req, "request") }?;
        Ok(req.inner.verify_signature()?)
    })
}

/// Frees `req`; nothing if NULL.
///
/// # Safety
///
/// `req` NULL or a request of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_request_free(req: *mut OtlsCertificateRequest) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(req) }
    });
}

/// CRL from DER (signature checked only by `otls_revocation_check`).
///
/// # Safety
///
/// `der` readable over `len` bytes; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_crl_from_der(
    der: *const u8,
    len: usize,
    out: *mut *mut OtlsCrl,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `der` readable over `len` bytes (contract).
        let der = unsafe { ffi::bytes(der, len, "der") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsCrl {
                    inner: Crl::from_der(der)?,
                })
            })
        }
    })
}

/// CRL from PEM (`X509 CRL`).
///
/// # Safety
///
/// `pem` readable over `len` bytes; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_crl_from_pem(
    pem: *const u8,
    len: usize,
    out: *mut *mut OtlsCrl,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `pem` readable over `len` bytes (contract).
        let pem = unsafe { ffi::bytes(pem, len, "pem") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsCrl {
                    inner: Crl::from_pem(pem)?,
                })
            })
        }
    })
}

/// Issuer name of `crl`, one line.
///
/// # Safety
///
/// `crl` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_crl_issuer(crl: *const OtlsCrl, out: *mut *mut OtlsBuffer) -> c_int {
    ffi::call(|| {
        // SAFETY: `crl` NULL (refused) or live, read only (contract).
        let crl = unsafe { ffi::handle(crl, "crl") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out_buffer(out, || Ok(crl.inner.issuer().into_bytes())) }
    })
}

/// `*out` = `thisUpdate`, seconds since the Unix epoch.
///
/// # Safety
///
/// `crl` NULL or live; `out` writable for one `int64_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_crl_this_update(crl: *const OtlsCrl, out: *mut i64) -> c_int {
    ffi::call(|| {
        // SAFETY: `crl` NULL (refused) or live, read only (contract).
        let crl = unsafe { ffi::handle(crl, "crl") }?;
        // SAFETY: `out` writable for one `int64_t` (contract).
        unsafe { out_value(out, || Ok(unix_seconds(crl.inner.this_update()))) }
    })
}

/// `*out` = `nextUpdate` (seconds since the Unix epoch) and `*present` = 1,
/// or `*present` = 0 when the CRL has none (such a CRL is never accepted as
/// current by `otls_revocation_check`).
///
/// # Safety
///
/// `crl` NULL or live; `out` writable for one `int64_t`; `present` writable
/// for one `int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_crl_next_update(
    crl: *const OtlsCrl,
    out: *mut i64,
    present: *mut c_int,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        let present = Out::new(present, "present")?;
        // SAFETY: `crl` NULL (refused) or live, read only (contract).
        let crl = unsafe { ffi::handle(crl, "crl") }?;
        let next = crl.inner.next_update();
        // SAFETY: `out` writable for one `int64_t` (contract).
        unsafe { out.set(next.map_or(0, unix_seconds)) };
        // SAFETY: `present` writable for one `int` (contract).
        unsafe { present.set(ffi::c_bool(next.is_some())) };
        Ok(())
    })
}

/// DER encoding of `crl`.
///
/// # Safety
///
/// `crl` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_crl_to_der(crl: *const OtlsCrl, out: *mut *mut OtlsBuffer) -> c_int {
    ffi::call(|| {
        // SAFETY: `crl` NULL (refused) or live, read only (contract).
        let crl = unsafe { ffi::handle(crl, "crl") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out_buffer(out, || Ok(crl.inner.der().to_vec())) }
    })
}

/// Frees `crl`; nothing if NULL.
///
/// # Safety
///
/// `crl` NULL or a CRL of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_crl_free(crl: *mut OtlsCrl) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(crl) }
    });
}

/// OCSP response from DER (checked only by `otls_revocation_check`).
///
/// # Safety
///
/// `der` readable over `len` bytes; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_ocsp_response_from_der(
    der: *const u8,
    len: usize,
    out: *mut *mut OtlsOcspResponse,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `der` readable over `len` bytes (contract).
        let der = unsafe { ffi::bytes(der, len, "der") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsOcspResponse {
                    inner: OcspResponse::from_der(der)?,
                })
            })
        }
    })
}

/// Frees `resp`; nothing if NULL.
///
/// # Safety
///
/// `resp` NULL or a response of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_ocsp_response_free(resp: *mut OtlsOcspResponse) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(resp) }
    });
}

/// RFC 5280 `CRLReason` code of a reason (0 unspecified, 1 keyCompromise …
/// 10 aACompromise).
const fn reason_code(r: RevocationReason) -> c_int {
    match r {
        RevocationReason::KeyCompromise => 1,
        RevocationReason::CaCompromise => 2,
        RevocationReason::AffiliationChanged => 3,
        RevocationReason::Superseded => 4,
        RevocationReason::CessationOfOperation => 5,
        RevocationReason::CertificateHold => 6,
        RevocationReason::RemoveFromCrl => 8,
        RevocationReason::PrivilegeWithdrawn => 9,
        RevocationReason::AaCompromise => 10,
        _ => 0,
    }
}

/// Revocation status of `cert`, issued by `issuer`, according to exactly
/// one of `crl` / `ocsp` (the other NULL), at `*time` or now if `time` is
/// NULL. `*status` = `OTLS_REVOCATION_GOOD`, `_REVOKED` or `_UNKNOWN`; only
/// GOOD lets the certificate be used. For REVOKED, `*reason` (optional) =
/// RFC 5280 reason code or -1 if none, `*revocation_time` (optional) =
/// seconds since the Unix epoch. Data that is badly signed, stale, not from
/// the issuer or not about the certificate is an error
/// (`OTLS_ERR_CERTIFICATE`, `OTLS_CERT_BAD_STATUS_RESPONSE`), never GOOD;
/// an `issuer` that did not issue `cert` is `OTLS_ERR_INVALID_INPUT`.
///
/// # Safety
///
/// `cert` / `issuer` NULL or live; `crl` / `ocsp` NULL or live; `time` NULL
/// or readable for one `int64_t`; `status` writable for one `int`; `reason`
/// and `revocation_time` NULL or writable for one value.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_revocation_check(
    cert: *const OtlsCertificate,
    issuer: *const OtlsCertificate,
    crl: *const OtlsCrl,
    ocsp: *const OtlsOcspResponse,
    time: *const i64,
    status: *mut c_int,
    reason: *mut c_int,
    revocation_time: *mut i64,
) -> c_int {
    ffi::call(|| {
        let status = Out::new(status, "status")?;
        // SAFETY: `cert` NULL (refused) or live, read only (contract).
        let cert = unsafe { ffi::handle(cert, "cert") }?;
        // SAFETY: `issuer` NULL (refused) or live, read only (contract).
        let issuer = unsafe { ffi::handle(issuer, "issuer") }?;
        let source = match (crl.is_null(), ocsp.is_null()) {
            (false, true) => {
                // SAFETY: `crl` non-null and live, read only (contract).
                RevocationSource::Crl(&unsafe { ffi::handle(crl, "crl") }?.inner)
            }
            (true, false) => {
                // SAFETY: `ocsp` non-null and live, read only (contract).
                RevocationSource::Ocsp(&unsafe { ffi::handle(ocsp, "ocsp") }?.inner)
            }
            _ => {
                return Err(Failure::invalid(
                    "crl / ocsp",
                    "exactly one revocation source is required",
                ));
            }
        };
        // SAFETY: `time` NULL or readable for one `int64_t` (contract).
        let time = unsafe { ffi::opt_time(time) }?;
        let (code, why, when) =
            match RevocationStatus::check(&cert.inner, &issuer.inner, source, time)? {
                RevocationStatus::Good => (REVOCATION_GOOD, -1, 0),
                RevocationStatus::Revoked { reason, time } => (
                    REVOCATION_REVOKED,
                    reason.map_or(-1, reason_code),
                    unix_seconds(time),
                ),
                _ => (REVOCATION_UNKNOWN, -1, 0),
            };
        if let Ok(slot) = Out::new(reason, "reason") {
            // SAFETY: `reason` non-null, writable for one `int` (contract).
            unsafe { slot.set(why) };
        }
        if let Ok(slot) = Out::new(revocation_time, "revocation_time") {
            // SAFETY: `revocation_time` non-null, writable for one `int64_t`.
            unsafe { slot.set(when) };
        }
        // SAFETY: `status` writable for one `int` (contract).
        unsafe { status.set(code) };
        Ok(())
    })
}
