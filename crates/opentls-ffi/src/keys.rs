//! Key pairs and public keys (`otls_key_pair`, `otls_public_key`),
//! signatures, and the key-related functions of certificates and
//! identities (`docs/specs/opentls-ffi.md` §6.1, `opentls-api.md` §6.1 and
//! §6.2). Requests name a security profile, never an algorithm; private
//! keys leave the library only encrypted under a password.

use crate::buffer::OtlsBuffer;
use crate::chain::OtlsCertificateChain;
use crate::config::{opt_profile_code, profile};
use crate::error::Failure;
use crate::ffi::{self, out_buffer, out_handle, out_value};
use crate::pki::{OtlsCertificate, OtlsIdentity};
use core::ffi::c_int;
use opentls::{KeyPair, PublicKey, Signature, Signer, SubjectAltName, Verifier};

/// `OTLS_SAN_DNS`.
const SAN_DNS: c_int = 1;
/// `OTLS_SAN_IP`.
const SAN_IP: c_int = 2;
/// `OTLS_SAN_EMAIL`.
const SAN_EMAIL: c_int = 3;
/// `OTLS_SAN_URI`.
const SAN_URI: c_int = 4;
/// SAN type unknown to this version of the header.
const SAN_OTHER: c_int = 255;

/// Opaque `otls_key_pair`: a private key and its public key (wiped when
/// freed).
#[derive(Debug, Clone)]
pub struct OtlsKeyPair {
    /// Key pair of the native API.
    pub(crate) inner: KeyPair,
}

/// Opaque `otls_public_key` (immutable).
#[derive(Debug, Clone)]
pub struct OtlsPublicKey {
    /// Public key of the native API.
    pub(crate) inner: PublicKey,
}

/// Generates a key pair for `profile` (`OTLS_PROFILE_*`).
///
/// # Safety
///
/// `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_key_pair_generate(
    profile_: c_int,
    out: *mut *mut OtlsKeyPair,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsKeyPair {
                    inner: KeyPair::generate(profile(profile_)?)?,
                })
            })
        }
    })
}

/// Key pair from PEM (`PRIVATE KEY`, or `ENCRYPTED PRIVATE KEY` with
/// `password`). `password` NULL means no password.
///
/// # Safety
///
/// `pem` readable over `len` bytes; `password` NULL or readable over
/// `password_len` bytes; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_key_pair_from_pem(
    pem: *const u8,
    len: usize,
    password: *const u8,
    password_len: usize,
    out: *mut *mut OtlsKeyPair,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `pem` readable over `len` bytes (contract).
        let pem = unsafe { ffi::bytes(pem, len, "pem") }?;
        // SAFETY: `password` NULL or readable over `password_len` bytes.
        let pw = unsafe { ffi::opt_bytes(password, password_len, "password") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsKeyPair {
                    inner: KeyPair::from_pem(pem, pw)?,
                })
            })
        }
    })
}

/// Key pair from unencrypted PKCS#8 DER.
///
/// # Safety
///
/// `der` readable over `len` bytes; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_key_pair_from_pkcs8_der(
    der: *const u8,
    len: usize,
    out: *mut *mut OtlsKeyPair,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `der` readable over `len` bytes (contract).
        let der = unsafe { ffi::bytes(der, len, "der") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsKeyPair {
                    inner: KeyPair::from_pkcs8_der(der)?,
                })
            })
        }
    })
}

/// Key pair from PBES2-encrypted PKCS#8 DER; wrong password:
/// `OTLS_ERR_DECRYPTION`.
///
/// # Safety
///
/// `der` / `password` readable over their lengths; `out` writable for one
/// pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_key_pair_from_encrypted_pkcs8_der(
    der: *const u8,
    len: usize,
    password: *const u8,
    password_len: usize,
    out: *mut *mut OtlsKeyPair,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `der` readable over `len` bytes (contract).
        let der = unsafe { ffi::bytes(der, len, "der") }?;
        // SAFETY: `password` readable over `password_len` bytes (contract).
        let pw = unsafe { ffi::bytes(password, password_len, "password") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsKeyPair {
                    inner: KeyPair::from_encrypted_pkcs8_der(der, pw)?,
                })
            })
        }
    })
}

/// Reads a key pair handle and a password, then writes `f(key, password)`
/// into a new buffer.
///
/// # Safety
///
/// `key` NULL or live; `password` readable over `password_len` bytes;
/// `out` writable for one pointer.
unsafe fn key_export(
    key: *const OtlsKeyPair,
    password: *const u8,
    password_len: usize,
    out: *mut *mut OtlsBuffer,
    f: impl FnOnce(&KeyPair, &[u8]) -> opentls::Result<Vec<u8>>,
) -> Result<(), Failure> {
    // SAFETY: `key` NULL (refused) or live, read only (contract).
    let key = unsafe { ffi::handle(key, "key") }?;
    // SAFETY: `password` readable over `password_len` bytes (contract).
    let pw = unsafe { ffi::bytes(password, password_len, "password") }?;
    // SAFETY: `out` writable for one pointer (contract).
    unsafe { out_buffer(out, || Ok(f(&key.inner, pw)?)) }
}

/// The only private key export: `ENCRYPTED PRIVATE KEY` PEM (PBES2).
///
/// # Safety
///
/// `key` NULL or live; `password` readable over `password_len` bytes;
/// `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_key_pair_to_encrypted_pkcs8_pem(
    key: *const OtlsKeyPair,
    password: *const u8,
    password_len: usize,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        unsafe {
            key_export(key, password, password_len, out, |k, pw| {
                k.to_encrypted_pkcs8_pem(pw).map(String::into_bytes)
            })
        }
    })
}

/// Encrypted PKCS#8 DER (PBES2).
///
/// # Safety
///
/// `key` NULL or live; `password` readable over `password_len` bytes;
/// `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_key_pair_to_encrypted_pkcs8_der(
    key: *const OtlsKeyPair,
    password: *const u8,
    password_len: usize,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        unsafe {
            key_export(key, password, password_len, out, |k, pw| {
                k.to_encrypted_pkcs8_der(pw)
            })
        }
    })
}

/// Public key of `key`.
///
/// # Safety
///
/// `key` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_key_pair_public_key(
    key: *const OtlsKeyPair,
    out: *mut *mut OtlsPublicKey,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `key` NULL (refused) or live, read only (contract).
        let key = unsafe { ffi::handle(key, "key") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsPublicKey {
                    inner: key.inner.public_key(),
                })
            })
        }
    })
}

/// `*out` = `OTLS_PROFILE_*` the key belongs to, `OTLS_PROFILE_UNKNOWN`
/// (-1) for a key of no profile (imported key of another algorithm).
///
/// # Safety
///
/// `key` NULL or live; `out` writable for one `int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_key_pair_profile(key: *const OtlsKeyPair, out: *mut c_int) -> c_int {
    ffi::call(|| {
        // SAFETY: `key` NULL (refused) or live, read only (contract).
        let key = unsafe { ffi::handle(key, "key") }?;
        // SAFETY: `out` writable for one `int` (contract).
        unsafe { out_value(out, || Ok(opt_profile_code(key.inner.profile()))) }
    })
}

/// Signs `data`; `*out` receives the signature envelope bytes.
///
/// # Safety
///
/// `key` NULL or live; `data` readable over `len` bytes; `out` writable for
/// one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_key_pair_sign(
    key: *const OtlsKeyPair,
    data: *const u8,
    len: usize,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `key` NULL (refused) or live, read only (contract).
        let key = unsafe { ffi::handle(key, "key") }?;
        // SAFETY: `data` readable over `len` bytes (contract).
        let data = unsafe { ffi::bytes(data, len, "data") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out_buffer(out, || Ok(key.inner.sign(data)?.to_bytes())) }
    })
}

/// Frees `key` (wiped); nothing if NULL.
///
/// # Safety
///
/// `key` NULL or a key pair of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_key_pair_free(key: *mut OtlsKeyPair) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(key) }
    });
}

/// Public key from PEM (`PUBLIC KEY`).
///
/// # Safety
///
/// `pem` readable over `len` bytes; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_public_key_from_pem(
    pem: *const u8,
    len: usize,
    out: *mut *mut OtlsPublicKey,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `pem` readable over `len` bytes (contract).
        let pem = unsafe { ffi::bytes(pem, len, "pem") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsPublicKey {
                    inner: PublicKey::from_pem(pem)?,
                })
            })
        }
    })
}

/// Public key from DER SubjectPublicKeyInfo.
///
/// # Safety
///
/// `der` readable over `len` bytes; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_public_key_from_der(
    der: *const u8,
    len: usize,
    out: *mut *mut OtlsPublicKey,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `der` readable over `len` bytes (contract).
        let der = unsafe { ffi::bytes(der, len, "der") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsPublicKey {
                    inner: PublicKey::from_der(der)?,
                })
            })
        }
    })
}

/// PEM encoding of `key`.
///
/// # Safety
///
/// `key` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_public_key_to_pem(
    key: *const OtlsPublicKey,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `key` NULL (refused) or live, read only (contract).
        let key = unsafe { ffi::handle(key, "key") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out_buffer(out, || Ok(key.inner.to_pem()?.into_bytes())) }
    })
}

/// DER SubjectPublicKeyInfo of `key`.
///
/// # Safety
///
/// `key` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_public_key_to_der(
    key: *const OtlsPublicKey,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `key` NULL (refused) or live, read only (contract).
        let key = unsafe { ffi::handle(key, "key") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out_buffer(out, || Ok(key.inner.to_der())) }
    })
}

/// `*out` = `OTLS_PROFILE_*` of `key`, -1 if none.
///
/// # Safety
///
/// `key` NULL or live; `out` writable for one `int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_public_key_profile(
    key: *const OtlsPublicKey,
    out: *mut c_int,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `key` NULL (refused) or live, read only (contract).
        let key = unsafe { ffi::handle(key, "key") }?;
        // SAFETY: `out` writable for one `int` (contract).
        unsafe { out_value(out, || Ok(opt_profile_code(key.inner.profile()))) }
    })
}

/// Verifies `signature` (envelope bytes) over `data`. `OTLS_OK` only for a
/// valid signature; a signature that does not verify (wrong key or data,
/// other algorithm) is `OTLS_ERR_BAD_SIGNATURE`; malformed envelope bytes
/// are `OTLS_ERR_INVALID_INPUT`.
///
/// # Safety
///
/// `key` NULL or live; `data` / `signature` readable over their lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_public_key_verify(
    key: *const OtlsPublicKey,
    data: *const u8,
    len: usize,
    signature: *const u8,
    signature_len: usize,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `key` NULL (refused) or live, read only (contract).
        let key = unsafe { ffi::handle(key, "key") }?;
        // SAFETY: contract passed on.
        let (data, sig) = unsafe { data_and_signature(data, len, signature, signature_len) }?;
        Ok(key.inner.verify(data, &sig)?)
    })
}

/// Reads data and signature envelope bytes.
///
/// # Safety
///
/// `data` / `signature` readable over their lengths.
unsafe fn data_and_signature<'a>(
    data: *const u8,
    len: usize,
    signature: *const u8,
    signature_len: usize,
) -> Result<(&'a [u8], Signature), Failure> {
    // SAFETY: `data` readable over `len` bytes (contract).
    let data = unsafe { ffi::bytes(data, len, "data") }?;
    // SAFETY: `signature` readable over `signature_len` bytes (contract).
    let sig = unsafe { ffi::bytes(signature, signature_len, "signature") }?;
    Ok((data, Signature::from_bytes(sig)?))
}

/// Frees `key`; nothing if NULL.
///
/// # Safety
///
/// `key` NULL or a public key of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_public_key_free(key: *mut OtlsPublicKey) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(key) }
    });
}

/// Subject public key of `cert`.
///
/// # Safety
///
/// `cert` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_public_key(
    cert: *const OtlsCertificate,
    out: *mut *mut OtlsPublicKey,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `cert` NULL (refused) or live, read only (contract).
        let cert = unsafe { ffi::handle(cert, "cert") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsPublicKey {
                    inner: cert.inner.public_key()?,
                })
            })
        }
    })
}

/// Verifies `signature` over `data` with the subject key of `cert` (the
/// certificate itself is not validated: see
/// `otls_certificate_chain_verify`).
///
/// # Safety
///
/// `cert` NULL or live; `data` / `signature` readable over their lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_verify(
    cert: *const OtlsCertificate,
    data: *const u8,
    len: usize,
    signature: *const u8,
    signature_len: usize,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `cert` NULL (refused) or live, read only (contract).
        let cert = unsafe { ffi::handle(cert, "cert") }?;
        // SAFETY: contract passed on.
        let (data, sig) = unsafe { data_and_signature(data, len, signature, signature_len) }?;
        Ok(cert.inner.verify(data, &sig)?)
    })
}

/// `OTLS_SAN_*` type and text value of a subject alternative name.
pub(crate) fn san_parts(san: &SubjectAltName) -> (c_int, String) {
    match san {
        SubjectAltName::Dns(n) => (SAN_DNS, n.clone()),
        SubjectAltName::Ip(ip) => (SAN_IP, ip.to_string()),
        SubjectAltName::Email(e) => (SAN_EMAIL, e.clone()),
        SubjectAltName::Uri(u) => (SAN_URI, u.clone()),
        _ => (SAN_OTHER, String::new()),
    }
}

/// `*out` = number of `subjectAltName` entries of `cert` (0 without the
/// extension).
///
/// # Safety
///
/// `cert` NULL or live; `out` writable for one `size_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_subject_alt_name_count(
    cert: *const OtlsCertificate,
    out: *mut usize,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `cert` NULL (refused) or live, read only (contract).
        let cert = unsafe { ffi::handle(cert, "cert") }?;
        // SAFETY: `out` writable for one `size_t` (contract).
        unsafe { out_value(out, || Ok(cert.inner.subject_alt_names()?.len())) }
    })
}

/// Subject alternative name at `index`: `*type` = `OTLS_SAN_*`, `*value` =
/// its text (DNS name, IP address in text form, email, URI).
///
/// # Safety
///
/// `cert` NULL or live; `type_` writable for one `int`; `value` writable
/// for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_certificate_subject_alt_name(
    cert: *const OtlsCertificate,
    index: usize,
    type_: *mut c_int,
    value: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        let ty = ffi::Out::new(type_, "type")?;
        // SAFETY: `cert` NULL (refused) or live, read only (contract).
        let cert = unsafe { ffi::handle(cert, "cert") }?;
        let names = cert.inner.subject_alt_names()?;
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

/// Identity from a PKCS#12 file (PBES2 / AES only; wrong password:
/// `OTLS_ERR_DECRYPTION`).
///
/// # Safety
///
/// `der` / `password` readable over their lengths; `out` writable for one
/// pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_identity_from_pkcs12(
    der: *const u8,
    len: usize,
    password: *const u8,
    password_len: usize,
    out: *mut *mut OtlsIdentity,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `der` readable over `len` bytes (contract).
        let der = unsafe { ffi::bytes(der, len, "der") }?;
        // SAFETY: `password` readable over `password_len` bytes (contract).
        let pw = unsafe { ffi::bytes(password, password_len, "password") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsIdentity {
                    inner: opentls::Identity::from_pkcs12(der, pw)?,
                })
            })
        }
    })
}

/// Identity from a certificate chain (end entity first) and its key pair
/// (copied); the key must match the end-entity certificate.
///
/// # Safety
///
/// `chain` / `key` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_identity_from_key_pair(
    chain: *const OtlsCertificateChain,
    key: *const OtlsKeyPair,
    out: *mut *mut OtlsIdentity,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `chain` NULL (refused) or live, read only (contract).
        let chain = unsafe { ffi::handle(chain, "chain") }?;
        // SAFETY: `key` NULL (refused) or live, read only (contract).
        let key = unsafe { ffi::handle(key, "key") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsIdentity {
                    inner: opentls::Identity::from_key_pair(
                        chain.inner.certificates(),
                        &key.inner,
                    )?,
                })
            })
        }
    })
}

/// Reads an identity handle and a password, then writes `f(id, password)`
/// into a new buffer.
///
/// # Safety
///
/// `id` NULL or live; `password` readable over `password_len` bytes; `out`
/// writable for one pointer.
unsafe fn identity_export(
    id: *const OtlsIdentity,
    password: *const u8,
    password_len: usize,
    out: *mut *mut OtlsBuffer,
    f: impl FnOnce(&opentls::Identity, &[u8]) -> opentls::Result<Vec<u8>>,
) -> Result<(), Failure> {
    // SAFETY: `id` NULL (refused) or live, read only (contract).
    let id = unsafe { ffi::handle(id, "identity") }?;
    // SAFETY: `password` readable over `password_len` bytes (contract).
    let pw = unsafe { ffi::bytes(password, password_len, "password") }?;
    // SAFETY: `out` writable for one pointer (contract).
    unsafe { out_buffer(out, || Ok(f(&id.inner, pw)?)) }
}

/// Private key of `identity` as `ENCRYPTED PRIVATE KEY` PEM (PBES2).
///
/// # Safety
///
/// `identity` NULL or live; `password` readable over `password_len` bytes;
/// `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_identity_to_encrypted_pkcs8_pem(
    identity: *const OtlsIdentity,
    password: *const u8,
    password_len: usize,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        unsafe {
            identity_export(identity, password, password_len, out, |id, pw| {
                id.to_encrypted_pkcs8_pem(pw).map(String::into_bytes)
            })
        }
    })
}

/// Chain and key as a PKCS#12 file (PBES2 / AES-256, HMAC-SHA-256).
///
/// # Safety
///
/// `identity` NULL or live; `password` readable over `password_len` bytes;
/// `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_identity_to_pkcs12(
    identity: *const OtlsIdentity,
    password: *const u8,
    password_len: usize,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        unsafe {
            identity_export(identity, password, password_len, out, |id, pw| {
                id.to_pkcs12(pw)
            })
        }
    })
}

/// Signs `data` with the identity's key (signature envelope bytes).
///
/// # Safety
///
/// `identity` NULL or live; `data` readable over `len` bytes; `out`
/// writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_identity_sign(
    identity: *const OtlsIdentity,
    data: *const u8,
    len: usize,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `identity` NULL (refused) or live, read only (contract).
        let id = unsafe { ffi::handle(identity, "identity") }?;
        // SAFETY: `data` readable over `len` bytes (contract).
        let data = unsafe { ffi::bytes(data, len, "data") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out_buffer(out, || Ok(id.inner.sign(data)?.to_bytes())) }
    })
}
