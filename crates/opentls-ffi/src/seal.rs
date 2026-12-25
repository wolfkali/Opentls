//! Encryption at rest and passwords (`opentls-api.md` §6.2,
//! `docs/specs/opentls-ffi.md` §6.2): sealing keys (`otls_sealing_key`),
//! envelopes, password hashes and password-derived keys. Sealed data,
//! signatures and password hashes travel as OpenTLS envelope bytes
//! (`docs/specs/envelope.md`); no nonce, tag or key size appears in the
//! API.

use crate::buffer::OtlsBuffer;
use crate::config::profile;
use crate::error::Failure;
use crate::ffi::{self, out_buffer, out_handle, out_value};
use core::ffi::c_int;
use opentls::{Envelope, EnvelopeKind, PasswordHash, PasswordKdf, SealingKey};

/// `OTLS_ENVELOPE_*` value of an envelope kind (255 if unknown to this
/// version of the header).
const fn kind_code(k: EnvelopeKind) -> c_int {
    match k {
        EnvelopeKind::Sealed => 1,
        EnvelopeKind::Signature => 2,
        EnvelopeKind::PasswordHash => 3,
        EnvelopeKind::ProtectedKey => 4,
        EnvelopeKind::ProtectedKemKey => 5,
        _ => 255,
    }
}

/// Opaque `otls_sealing_key`: a 256-bit sealing key (wiped when freed).
#[derive(Debug)]
pub struct OtlsSealingKey {
    /// Key of the native API.
    inner: SealingKey,
}

/// New random sealing key.
///
/// # Safety
///
/// `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_sealing_key_generate(out: *mut *mut OtlsSealingKey) -> c_int {
    ffi::call(|| {
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsSealingKey {
                    inner: SealingKey::generate()?,
                })
            })
        }
    })
}

/// Public identifier of `key` (8 bytes, recorded in the envelopes it
/// seals).
///
/// # Safety
///
/// `key` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_sealing_key_id(
    key: *const OtlsSealingKey,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `key` NULL (refused) or live, read only (contract).
        let key = unsafe { ffi::handle(key, "key") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out_buffer(out, || Ok(key.inner.id().to_vec())) }
    })
}

/// Seals `plaintext` bound to `aad` (may be empty); `*out` receives the
/// envelope bytes (random nonce and key identifier included).
///
/// # Safety
///
/// `key` NULL or live; `plaintext` / `aad` readable over their lengths;
/// `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_sealing_key_seal(
    key: *const OtlsSealingKey,
    plaintext: *const u8,
    len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `key` NULL (refused) or live, read only (contract).
        let key = unsafe { ffi::handle(key, "key") }?;
        // SAFETY: `plaintext` readable over `len` bytes (contract).
        let pt = unsafe { ffi::bytes(plaintext, len, "plaintext") }?;
        // SAFETY: `aad` readable over `aad_len` bytes (contract).
        let aad = unsafe { ffi::bytes(aad, aad_len, "aad") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out_buffer(out, || Ok(key.inner.seal(pt, aad)?.to_bytes())) }
    })
}

/// Opens a sealed envelope with `aad`; `*out` receives the plaintext (a
/// secret buffer: wiped by `otls_buffer_free`). Wrong key, wrong AAD or
/// altered envelope: `OTLS_ERR_DECRYPTION`; not a sealed envelope:
/// `OTLS_ERR_INVALID_INPUT`.
///
/// # Safety
///
/// `key` NULL or live; `envelope` / `aad` readable over their lengths;
/// `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_sealing_key_open(
    key: *const OtlsSealingKey,
    envelope: *const u8,
    len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `key` NULL (refused) or live, read only (contract).
        let key = unsafe { ffi::handle(key, "key") }?;
        // SAFETY: `envelope` readable over `len` bytes (contract).
        let env = unsafe { ffi::bytes(envelope, len, "envelope") }?;
        // SAFETY: `aad` readable over `aad_len` bytes (contract).
        let aad = unsafe { ffi::bytes(aad, aad_len, "aad") }?;
        // SAFETY: `out` writable for one pointer (contract): checked
        // before decrypting, so that a NULL `out` costs no work and no
        // plaintext is produced for nothing (opentls-ffi.md §3.2).
        unsafe {
            out_handle(out, || {
                let env = Envelope::from_bytes(env)?;
                let secret = key.inner.open(&env, aad)?;
                Ok(OtlsBuffer::new(secret.expose_secret()))
            })
        }
    })
}

/// Exports `key` protected by `password` (Argon2id, envelope kind
/// "protected key"); there is no plaintext export.
///
/// # Safety
///
/// `key` NULL or live; `password` readable over `password_len` bytes;
/// `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_sealing_key_to_protected(
    key: *const OtlsSealingKey,
    password: *const u8,
    password_len: usize,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `key` NULL (refused) or live, read only (contract).
        let key = unsafe { ffi::handle(key, "key") }?;
        // SAFETY: `password` readable over `password_len` bytes (contract).
        let pw = unsafe { ffi::bytes(password, password_len, "password") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out_buffer(out, || Ok(key.inner.to_protected(pw)?)) }
    })
}

/// Imports a key exported by `otls_sealing_key_to_protected`; wrong
/// password: `OTLS_ERR_DECRYPTION`. The Argon2id cost comes from the
/// envelope (up to 1 GiB and 16 passes for an untrusted one): only import
/// envelopes you stored yourself.
///
/// # Safety
///
/// `bytes` / `password` readable over their lengths; `out` writable for
/// one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_sealing_key_from_protected(
    bytes: *const u8,
    len: usize,
    password: *const u8,
    password_len: usize,
    out: *mut *mut OtlsSealingKey,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `bytes` readable over `len` bytes (contract).
        let b = unsafe { ffi::bytes(bytes, len, "bytes") }?;
        // SAFETY: `password` readable over `password_len` bytes (contract).
        let pw = unsafe { ffi::bytes(password, password_len, "password") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsSealingKey {
                    inner: SealingKey::from_protected(b, pw)?,
                })
            })
        }
    })
}

/// Sealing key derived from `password` and `salt` (16 bytes or more) with
/// the Argon2id parameters of `profile` (`OTLS_PROFILE_*`).
///
/// # Safety
///
/// `password` / `salt` readable over their lengths; `out` writable for one
/// pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_password_kdf_derive(
    profile_: c_int,
    password: *const u8,
    password_len: usize,
    salt: *const u8,
    salt_len: usize,
    out: *mut *mut OtlsSealingKey,
) -> c_int {
    ffi::call(|| {
        let p = profile(profile_)?;
        // SAFETY: `password` readable over `password_len` bytes (contract).
        let pw = unsafe { ffi::bytes(password, password_len, "password") }?;
        // SAFETY: `salt` readable over `salt_len` bytes (contract).
        let salt = unsafe { ffi::bytes(salt, salt_len, "salt") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsSealingKey {
                    inner: PasswordKdf::new(p).derive(pw, salt)?,
                })
            })
        }
    })
}

/// Frees `key` (wiped); nothing if NULL.
///
/// # Safety
///
/// `key` NULL or a sealing key of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_sealing_key_free(key: *mut OtlsSealingKey) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(key) }
    });
}

/// `*out` = `OTLS_ENVELOPE_*` kind of the envelope `bytes`; unknown
/// version, kind or algorithm: `OTLS_ERR_INVALID_INPUT`.
///
/// # Safety
///
/// `bytes` readable over `len` bytes; `out` writable for one `int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_envelope_kind(
    bytes: *const u8,
    len: usize,
    out: *mut c_int,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `bytes` readable over `len` bytes (contract).
        let b = unsafe { ffi::bytes(bytes, len, "bytes") }?;
        // SAFETY: `out` writable for one `int` (contract).
        unsafe { out_value(out, || Ok(kind_code(Envelope::from_bytes(b)?.kind()))) }
    })
}

/// Hashes `password` (Argon2id, random salt); `*out` receives the hash
/// envelope bytes to store.
///
/// # Safety
///
/// `password` readable over `password_len` bytes; `out` writable for one
/// pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_password_hash(
    password: *const u8,
    password_len: usize,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `password` readable over `password_len` bytes (contract).
        let pw = unsafe { ffi::bytes(password, password_len, "password") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out_buffer(out, || Ok(PasswordHash::new(pw)?.to_bytes())) }
    })
}

/// Checks `password` against a stored hash (constant-time comparison):
/// `OTLS_OK` if it matches, `OTLS_ERR_DECRYPTION` if not, other errors for
/// a malformed hash. The Argon2id cost comes from the hash (up to 1 GiB and
/// 16 passes for an untrusted one): only verify hashes you stored yourself.
///
/// # Safety
///
/// `hash` / `password` readable over their lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_password_verify(
    hash: *const u8,
    hash_len: usize,
    password: *const u8,
    password_len: usize,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `hash` readable over `hash_len` bytes (contract).
        let h = unsafe { ffi::bytes(hash, hash_len, "hash") }?;
        // SAFETY: `password` readable over `password_len` bytes (contract).
        let pw = unsafe { ffi::bytes(password, password_len, "password") }?;
        PasswordHash::from_bytes(h)?
            .verify(pw)
            .map_err(Failure::from)
    })
}
