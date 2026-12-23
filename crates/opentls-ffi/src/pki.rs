//! Certificates (`otls_certificate`), trust stores (`otls_trust_store`,
//! `opentls::TrustStore`) and identities (`otls_identity`): thin
//! translations to `opentls` (`docs/specs/opentls-ffi.md` §6).

use crate::buffer::OtlsBuffer;
use crate::error::Failure;
use crate::ffi::unix_seconds;
use crate::ffi::{self, Out};
use core::ffi::{c_char, c_int};

/// Opaque `otls_certificate`: an X.509 certificate (immutable).
#[derive(Debug, Clone)]
pub struct OtlsCertificate {
    /// Certificate of the native API.
    pub(crate) inner: opentls::Certificate,
}

/// Opaque `otls_trust_store`: a set of trust anchors.
#[derive(Debug, Clone)]
pub struct OtlsTrustStore {
    /// Anchors of the native API.
    pub(crate) inner: opentls::TrustStore,
}

/// Opaque `otls_identity`: certificate chain and private key (immutable;
/// the key is wiped when the last copy is dropped).
#[derive(Debug, Clone)]
pub struct OtlsIdentity {
    /// Identity of the native API.
    pub(crate) inner: opentls::Identity,
}

/// Parses one PEM certificate (the first `CERTIFICATE` block of `pem`).
///
/// # Safety
///
/// `pem` readable over `len` bytes; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_from_pem(
    pem: *const u8,
    len: usize,
    out: *mut *mut OtlsCertificate,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: (a)–(c) `pem` readable over `len` bytes during the call
        // (contract), checked by `bytes`.
        let pem = unsafe { ffi::bytes(pem, len, "pem") }?;
        let inner = opentls::Certificate::from_pem(pem)?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set_handle(OtlsCertificate { inner }) };
        Ok(())
    })
}

/// Parses one DER certificate (strict DER, the whole input).
///
/// # Safety
///
/// `der` readable over `len` bytes; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_from_der(
    der: *const u8,
    len: usize,
    out: *mut *mut OtlsCertificate,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `der` readable over `len` bytes (contract), checked by
        // `bytes`.
        let der = unsafe { ffi::bytes(der, len, "der") }?;
        let inner = opentls::Certificate::from_der(der)?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set_handle(OtlsCertificate { inner }) };
        Ok(())
    })
}

/// Reads a certificate handle and writes `f(cert)` into a new buffer.
///
/// # Safety
///
/// `cert` NULL or live; `out` writable for one pointer.
unsafe fn cert_buffer(
    cert: *const OtlsCertificate,
    out: *mut *mut OtlsBuffer,
    f: impl FnOnce(&opentls::Certificate) -> Result<Vec<u8>, Failure>,
) -> Result<(), Failure> {
    let out = Out::new(out, "out")?;
    // SAFETY: `cert` NULL (refused) or a live certificate (contract).
    let cert = unsafe { ffi::handle(cert, "cert") }?;
    let data = f(&cert.inner)?;
    // SAFETY: `out` writable for one pointer (contract).
    unsafe { out.set_handle(OtlsBuffer::from_vec(data)) };
    Ok(())
}

/// PEM encoding of `cert` (text buffer).
///
/// # Safety
///
/// `cert` NULL or a live certificate; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_to_pem(
    cert: *const OtlsCertificate,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        unsafe { cert_buffer(cert, out, |c| Ok(c.to_pem()?.into_bytes())) }
    })
}

/// DER encoding of `cert`.
///
/// # Safety
///
/// `cert` NULL or a live certificate; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_to_der(
    cert: *const OtlsCertificate,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        unsafe { cert_buffer(cert, out, |c| Ok(c.der().to_vec())) }
    })
}

/// Subject distinguished name, one line (`CN = …, O = …`).
///
/// # Safety
///
/// `cert` NULL or a live certificate; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_subject(
    cert: *const OtlsCertificate,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        unsafe { cert_buffer(cert, out, |c| Ok(c.subject().into_bytes())) }
    })
}

/// Issuer distinguished name, one line.
///
/// # Safety
///
/// `cert` NULL or a live certificate; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_issuer(
    cert: *const OtlsCertificate,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        unsafe { cert_buffer(cert, out, |c| Ok(c.issuer().into_bytes())) }
    })
}

/// Serial number in uppercase hexadecimal.
///
/// # Safety
///
/// `cert` NULL or a live certificate; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_serial_hex(
    cert: *const OtlsCertificate,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        unsafe { cert_buffer(cert, out, |c| Ok(c.serial_hex().into_bytes())) }
    })
}

/// Start of validity, seconds since the Unix epoch.
///
/// # Safety
///
/// `cert` NULL or a live certificate; `out` writable for one `int64_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_not_before(
    cert: *const OtlsCertificate,
    out: *mut i64,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `cert` NULL (refused) or a live certificate (contract).
        let cert = unsafe { ffi::handle(cert, "cert") }?;
        // SAFETY: `out` writable for one `int64_t` (contract).
        unsafe { out.set(unix_seconds(cert.inner.not_before())) };
        Ok(())
    })
}

/// End of validity, seconds since the Unix epoch.
///
/// # Safety
///
/// `cert` NULL or a live certificate; `out` writable for one `int64_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_not_after(
    cert: *const OtlsCertificate,
    out: *mut i64,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `cert` NULL (refused) or a live certificate (contract).
        let cert = unsafe { ffi::handle(cert, "cert") }?;
        // SAFETY: `out` writable for one `int64_t` (contract).
        unsafe { out.set(unix_seconds(cert.inner.not_after())) };
        Ok(())
    })
}

/// Frees `cert`; nothing if NULL.
///
/// # Safety
///
/// `cert` NULL or a certificate of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_free(cert: *mut OtlsCertificate) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(cert) }
    });
}

/// New empty trust store.
///
/// # Safety
///
/// `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_trust_store_new(out: *mut *mut OtlsTrustStore) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        let inner = opentls::TrustStore::new();
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set_handle(OtlsTrustStore { inner }) };
        Ok(())
    })
}

/// Adds every `CERTIFICATE` block of `pem` (all or nothing). `added`
/// (optional, may be NULL) receives the number of new anchors.
///
/// # Safety
///
/// `store` NULL or live, not used concurrently; `pem` readable over `len`
/// bytes; `added` NULL or writable for one `size_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_trust_store_add_pem(
    store: *mut OtlsTrustStore,
    pem: *const u8,
    len: usize,
    added: *mut usize,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `store` NULL (refused) or live, exclusive (contract).
        let store = unsafe { ffi::handle_mut(store, "store") }?;
        // SAFETY: `pem` readable over `len` bytes (contract).
        let pem = unsafe { ffi::bytes(pem, len, "pem") }?;
        let n = store.inner.add_pem(pem)?;
        if let Ok(slot) = Out::new(added, "added") {
            // SAFETY: `added` non-null, writable for one `size_t` (contract).
            unsafe { slot.set(n) };
        }
        Ok(())
    })
}

/// Adds `cert` as an anchor (a duplicate is ignored).
///
/// # Safety
///
/// `store` NULL or live, not used concurrently; `cert` NULL or live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_trust_store_add_certificate(
    store: *mut OtlsTrustStore,
    cert: *const OtlsCertificate,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `store` NULL (refused) or live, exclusive (contract).
        let store = unsafe { ffi::handle_mut(store, "store") }?;
        // SAFETY: `cert` NULL (refused) or live, read only (contract).
        let cert = unsafe { ffi::handle(cert, "cert") }?;
        store.inner.add(&cert.inner)?;
        Ok(())
    })
}

/// New trust store from a PEM bundle file (for example
/// `/etc/pki/tls/certs/ca-bundle.crt`).
///
/// # Safety
///
/// `path` a NUL-terminated string; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_trust_store_from_pem_file(
    path: *const c_char,
    out: *mut *mut OtlsTrustStore,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `path` NULL (refused) or a C string (contract), bounded.
        let path = unsafe { ffi::cstr(path, "path") }?;
        let inner = opentls::TrustStore::from_pem_file(path)?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set_handle(OtlsTrustStore { inner }) };
        Ok(())
    })
}

/// Number of anchors.
///
/// # Safety
///
/// `store` NULL or live; `out` writable for one `size_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_trust_store_len(
    store: *const OtlsTrustStore,
    out: *mut usize,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `store` NULL (refused) or live, read only (contract).
        let store = unsafe { ffi::handle(store, "store") }?;
        // SAFETY: `out` writable for one `size_t` (contract).
        unsafe { out.set(store.inner.len()) };
        Ok(())
    })
}

/// Trust store of the distribution bundle
/// (`/etc/pki/tls/certs/ca-bundle.crt` or `/etc/ssl/certs/ca-certificates.crt`);
/// an error if none is found.
///
/// # Safety
///
/// `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_trust_store_system(out: *mut *mut OtlsTrustStore) -> c_int {
    ffi::call(|| {
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            ffi::out_handle(out, || {
                Ok(OtlsTrustStore {
                    inner: opentls::TrustStore::system()?,
                })
            })
        }
    })
}

/// Frees `store`; nothing if NULL.
///
/// # Safety
///
/// `store` NULL or a trust store of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_trust_store_free(store: *mut OtlsTrustStore) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(store) }
    });
}

/// Identity from a PEM chain (end entity first) and an unencrypted PEM
/// private key; the key must match the end-entity certificate.
///
/// # Safety
///
/// `chain` / `key` readable over their lengths; `out` writable for one
/// pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_identity_from_pem(
    chain: *const u8,
    chain_len: usize,
    key: *const u8,
    key_len: usize,
    out: *mut *mut OtlsIdentity,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `chain` readable over `chain_len` bytes (contract).
        let chain = unsafe { ffi::bytes(chain, chain_len, "chain") }?;
        // SAFETY: `key` readable over `key_len` bytes (contract).
        let key = unsafe { ffi::bytes(key, key_len, "key") }?;
        let inner = opentls::Identity::from_pem(chain, key)?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set_handle(OtlsIdentity { inner }) };
        Ok(())
    })
}

/// Identity from a PEM chain and a private key encrypted under `password`
/// (PBES2 PKCS#8, `ENCRYPTED PRIVATE KEY`). A wrong password gives
/// `OTLS_ERR_DECRYPTION`.
///
/// # Safety
///
/// `chain` / `key` / `password` readable over their lengths; `out`
/// writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_identity_from_pem_with_password(
    chain: *const u8,
    chain_len: usize,
    key: *const u8,
    key_len: usize,
    password: *const u8,
    password_len: usize,
    out: *mut *mut OtlsIdentity,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `chain` readable over `chain_len` bytes (contract).
        let chain = unsafe { ffi::bytes(chain, chain_len, "chain") }?;
        // SAFETY: `key` readable over `key_len` bytes (contract).
        let key = unsafe { ffi::bytes(key, key_len, "key") }?;
        // SAFETY: `password` readable over `password_len` bytes (contract).
        let password = unsafe { ffi::bytes(password, password_len, "password") }?;
        let inner = opentls::Identity::from_pem_with_password(chain, key, password)?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set_handle(OtlsIdentity { inner }) };
        Ok(())
    })
}

/// Frees `identity` (the private key is wiped when no configuration holds
/// it any more); nothing if NULL.
///
/// # Safety
///
/// `identity` NULL or an identity of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_identity_free(identity: *mut OtlsIdentity) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(identity) }
    });
}

#[cfg(test)]
mod tests {
    use crate::ffi::unix_seconds;
    use std::time::UNIX_EPOCH;

    #[test]
    fn unix_seconds_saturates() {
        assert_eq!(unix_seconds(UNIX_EPOCH), 0);
        let before = UNIX_EPOCH - std::time::Duration::from_secs(5);
        assert_eq!(unix_seconds(before), -5);
    }
}

/// Opaque `otls_shared_trust_store`: trust anchors that can be replaced
/// while configurations use them (new handshakes see the new set).
#[derive(Debug, Clone)]
pub struct OtlsSharedTrustStore {
    /// Shared store of the native API.
    pub(crate) inner: opentls::SharedTrustStore,
}

/// New shared store holding a copy of `store`.
///
/// # Safety
///
/// `store` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_shared_trust_store_new(
    store: *const OtlsTrustStore,
    out: *mut *mut OtlsSharedTrustStore,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `store` NULL (refused) or live, read only (contract).
        let store = unsafe { ffi::handle(store, "store") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            ffi::out_handle(out, || {
                Ok(OtlsSharedTrustStore {
                    inner: opentls::SharedTrustStore::new(store.inner.clone()),
                })
            })
        }
    })
}

/// Replaces the anchors of `shared` by a copy of `store`, for every
/// configuration using it (safe while other threads handshake).
///
/// # Safety
///
/// `shared` / `store` NULL or live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_shared_trust_store_replace(
    shared: *const OtlsSharedTrustStore,
    store: *const OtlsTrustStore,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `shared` NULL (refused) or live, read only (contract).
        let shared = unsafe { ffi::handle(shared, "shared") }?;
        // SAFETY: `store` NULL (refused) or live, read only (contract).
        let store = unsafe { ffi::handle(store, "store") }?;
        shared.inner.replace(store.inner.clone());
        Ok(())
    })
}

/// Frees this handle (configurations using the store keep it); nothing if
/// NULL.
///
/// # Safety
///
/// `shared` NULL or a shared store of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_shared_trust_store_free(shared: *mut OtlsSharedTrustStore) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(shared) }
    });
}
