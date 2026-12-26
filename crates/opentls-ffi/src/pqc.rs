//! Additions of decisions.md §1.35 to blocks 1 and 2
//! (`docs/specs/opentls-ffi.md` §6.4): key encapsulation
//! (`otls_decapsulation_key`, `otls_encapsulation_key`: ML-KEM, HQC,
//! Classic McEliece), FN-DSA raw keys, and signatures made elsewhere
//! wrapped for verification (`otls_signature_from_raw`: hash-based
//! signatures, which OpenTLS verifies but never makes). Composite ML-DSA
//! keys are PKCS#8 / X.509 keys of `otls_key_pair` / `otls_public_key`;
//! §1.36 adds their explicit generation (`otls_key_pair_generate_composite`,
//! `OTLS_COMPOSITE_*`).

use crate::buffer::OtlsBuffer;
use crate::config::profile;
use crate::error::Failure;
use crate::ffi::{self, out_buffer, out_handle, out_value};
use crate::keys::{OtlsKeyPair, OtlsPublicKey};
use core::ffi::c_int;
use opentls::{
    CompositeAlgorithm, DecapsulationKey, EncapsulationKey, KemAlgorithm, KeyPair, PublicKey,
    Signature,
};

/// `OTLS_KEM_*` values, in `KemAlgorithm::ALL` order from 1 (also the low
/// byte of the protected-key envelope code, `envelope.md` §3).
const KEM_CODES: [(c_int, KemAlgorithm); 16] = [
    (1, KemAlgorithm::MlKem512),
    (2, KemAlgorithm::MlKem768),
    (3, KemAlgorithm::MlKem1024),
    (4, KemAlgorithm::Hqc1),
    (5, KemAlgorithm::Hqc3),
    (6, KemAlgorithm::Hqc5),
    (7, KemAlgorithm::McEliece348864),
    (8, KemAlgorithm::McEliece348864f),
    (9, KemAlgorithm::McEliece460896),
    (10, KemAlgorithm::McEliece460896f),
    (11, KemAlgorithm::McEliece6688128),
    (12, KemAlgorithm::McEliece6688128f),
    (13, KemAlgorithm::McEliece6960119),
    (14, KemAlgorithm::McEliece6960119f),
    (15, KemAlgorithm::McEliece8192128),
    (16, KemAlgorithm::McEliece8192128f),
];

/// `OTLS_KEM_*` value to the native type; unknown values refused.
fn kem(v: c_int) -> Result<KemAlgorithm, Failure> {
    KEM_CODES
        .iter()
        .find(|(c, _)| *c == v)
        .map(|(_, a)| *a)
        .ok_or_else(|| Failure::invalid("algorithm", "unknown OTLS_KEM_* value"))
}

/// `OTLS_KEM_*` value of a native algorithm (255 if unknown to this version
/// of the header).
fn kem_code(a: KemAlgorithm) -> c_int {
    KEM_CODES
        .iter()
        .find(|(_, k)| *k == a)
        .map_or(255, |(c, _)| *c)
}

/// Opaque `otls_decapsulation_key`: a KEM private key (wiped when freed).
#[derive(Debug, Clone)]
pub struct OtlsDecapsulationKey {
    /// Key of the native API.
    inner: DecapsulationKey,
}

/// Opaque `otls_encapsulation_key` (immutable).
#[derive(Debug, Clone)]
pub struct OtlsEncapsulationKey {
    /// Key of the native API.
    inner: EncapsulationKey,
}

/// Name of an `OTLS_KEM_*` value (`"ML-KEM-768"`, `"HQC-1"`,
/// `"mceliece348864"`…).
///
/// # Safety
///
/// `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_kem_algorithm_name(
    algorithm: c_int,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out_buffer(out, || Ok(kem(algorithm)?.name().as_bytes().to_vec())) }
    })
}

/// New ML-KEM key for `profile` (`OTLS_PROFILE_*`).
///
/// # Safety
///
/// `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_decapsulation_key_generate(
    profile_: c_int,
    out: *mut *mut OtlsDecapsulationKey,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsDecapsulationKey {
                    inner: DecapsulationKey::generate(profile(profile_)?)?,
                })
            })
        }
    })
}

/// New key of `algorithm` (`OTLS_KEM_*`).
///
/// # Safety
///
/// `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_decapsulation_key_generate_with(
    algorithm: c_int,
    out: *mut *mut OtlsDecapsulationKey,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsDecapsulationKey {
                    inner: DecapsulationKey::generate_with(kem(algorithm)?)?,
                })
            })
        }
    })
}

/// Key of `algorithm` from its raw encoding.
///
/// # Safety
///
/// `bytes` readable over `len` bytes; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_decapsulation_key_from_bytes(
    algorithm: c_int,
    bytes: *const u8,
    len: usize,
    out: *mut *mut OtlsDecapsulationKey,
) -> c_int {
    ffi::call(|| {
        let algorithm = kem(algorithm)?;
        // SAFETY: `bytes` readable over `len` bytes (contract).
        let b = unsafe { ffi::bytes(bytes, len, "bytes") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsDecapsulationKey {
                    inner: DecapsulationKey::from_bytes(algorithm, b)?,
                })
            })
        }
    })
}

/// ML-KEM key from PEM (PKCS#8; `password` NULL for an unencrypted key).
///
/// # Safety
///
/// `pem` readable over `len` bytes; `password` NULL or readable over
/// `password_len` bytes; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_decapsulation_key_from_pem(
    pem: *const u8,
    len: usize,
    password: *const u8,
    password_len: usize,
    out: *mut *mut OtlsDecapsulationKey,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `pem` readable over `len` bytes (contract).
        let pem = unsafe { ffi::bytes(pem, len, "pem") }?;
        // SAFETY: `password` NULL or readable over `password_len` bytes.
        let pw = unsafe { ffi::opt_bytes(password, password_len, "password") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsDecapsulationKey {
                    inner: DecapsulationKey::from_pem(pem, pw)?,
                })
            })
        }
    })
}

/// The key protected by `password` (Argon2id envelope): the only export.
///
/// # Safety
///
/// `key` NULL or live; `password` readable over `password_len` bytes;
/// `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_decapsulation_key_to_protected(
    key: *const OtlsDecapsulationKey,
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

/// Key from `otls_decapsulation_key_to_protected`'s output; wrong password
/// or changed bytes: `OTLS_ERR_DECRYPTION`.
///
/// # Safety
///
/// `bytes` / `password` readable over their lengths; `out` writable for
/// one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_decapsulation_key_from_protected(
    bytes: *const u8,
    len: usize,
    password: *const u8,
    password_len: usize,
    out: *mut *mut OtlsDecapsulationKey,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `bytes` readable over `len` bytes (contract).
        let b = unsafe { ffi::bytes(bytes, len, "bytes") }?;
        // SAFETY: `password` readable over `password_len` bytes (contract).
        let pw = unsafe { ffi::bytes(password, password_len, "password") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsDecapsulationKey {
                    inner: DecapsulationKey::from_protected(b, pw)?,
                })
            })
        }
    })
}

/// `*out` = `OTLS_KEM_*` of the key.
///
/// # Safety
///
/// `key` NULL or live; `out` writable for one `int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_decapsulation_key_algorithm(
    key: *const OtlsDecapsulationKey,
    out: *mut c_int,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `key` NULL (refused) or live, read only (contract).
        let key = unsafe { ffi::handle(key, "key") }?;
        // SAFETY: `out` writable for one `int` (contract).
        unsafe { out_value(out, || Ok(kem_code(key.inner.algorithm()))) }
    })
}

/// The public key of `key`.
///
/// # Safety
///
/// `key` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_decapsulation_key_encapsulation_key(
    key: *const OtlsDecapsulationKey,
    out: *mut *mut OtlsEncapsulationKey,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `key` NULL (refused) or live, read only (contract).
        let key = unsafe { ffi::handle(key, "key") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsEncapsulationKey {
                    inner: key.inner.encapsulation_key(),
                })
            })
        }
    })
}

/// Shared secret of `ciphertext` (32 bytes, wiped by `otls_buffer_free`).
///
/// # Safety
///
/// `key` NULL or live; `ciphertext` readable over `len` bytes; `out`
/// writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_decapsulation_key_decapsulate(
    key: *const OtlsDecapsulationKey,
    ciphertext: *const u8,
    len: usize,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `key` NULL (refused) or live, read only (contract).
        let key = unsafe { ffi::handle(key, "key") }?;
        // SAFETY: `ciphertext` readable over `len` bytes (contract).
        let ct = unsafe { ffi::bytes(ciphertext, len, "ciphertext") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                let secret = key.inner.decapsulate(ct)?;
                Ok(OtlsBuffer::new(secret.expose_secret()))
            })
        }
    })
}

/// Frees `key` (wiped); nothing if NULL.
///
/// # Safety
///
/// `key` NULL or a decapsulation key of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_decapsulation_key_free(key: *mut OtlsDecapsulationKey) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(key) }
    });
}

/// Public key of `algorithm` from its raw encoding.
///
/// # Safety
///
/// `bytes` readable over `len` bytes; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_encapsulation_key_from_bytes(
    algorithm: c_int,
    bytes: *const u8,
    len: usize,
    out: *mut *mut OtlsEncapsulationKey,
) -> c_int {
    ffi::call(|| {
        let algorithm = kem(algorithm)?;
        // SAFETY: `bytes` readable over `len` bytes (contract).
        let b = unsafe { ffi::bytes(bytes, len, "bytes") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsEncapsulationKey {
                    inner: EncapsulationKey::from_bytes(algorithm, b)?,
                })
            })
        }
    })
}

/// Raw encoding of the public key.
///
/// # Safety
///
/// `key` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_encapsulation_key_to_bytes(
    key: *const OtlsEncapsulationKey,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `key` NULL (refused) or live, read only (contract).
        let key = unsafe { ffi::handle(key, "key") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out_buffer(out, || Ok(key.inner.to_bytes())) }
    })
}

/// `*out` = `OTLS_KEM_*` of the key.
///
/// # Safety
///
/// `key` NULL or live; `out` writable for one `int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_encapsulation_key_algorithm(
    key: *const OtlsEncapsulationKey,
    out: *mut c_int,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `key` NULL (refused) or live, read only (contract).
        let key = unsafe { ffi::handle(key, "key") }?;
        // SAFETY: `out` writable for one `int` (contract).
        unsafe { out_value(out, || Ok(kem_code(key.inner.algorithm()))) }
    })
}

/// Encapsulates a fresh shared secret: `*ciphertext` to send, `*secret`
/// (32 bytes, wiped by `otls_buffer_free`). Both outputs are checked
/// before any work; on failure neither is written.
///
/// # Safety
///
/// `key` NULL or live; `ciphertext` and `secret` writable for one pointer
/// each.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_encapsulation_key_encapsulate(
    key: *const OtlsEncapsulationKey,
    ciphertext: *mut *mut OtlsBuffer,
    secret: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `key` NULL (refused) or live, read only (contract).
        let key = unsafe { ffi::handle(key, "key") }?;
        let ct_out = ffi::Out::new(ciphertext, "ciphertext")?;
        let ss_out = ffi::Out::new(secret, "secret")?;
        let (ct, ss) = key.inner.encapsulate()?;
        let ss = OtlsBuffer::new(ss.expose_secret());
        // SAFETY: `ciphertext` writable for one pointer (contract).
        unsafe { ct_out.set_handle(OtlsBuffer::from_vec(ct)) };
        // SAFETY: `secret` writable for one pointer (contract).
        unsafe { ss_out.set_handle(ss) };
        Ok(())
    })
}

/// Frees `key`; nothing if NULL.
///
/// # Safety
///
/// `key` NULL or an encapsulation key of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_encapsulation_key_free(key: *mut OtlsEncapsulationKey) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(key) }
    });
}

/// Key pair from a raw private key encoding of an algorithm without
/// standard container (FN-DSA-512 / 1024, Falcon round 3 encoding). It
/// signs; it cannot be exported (`OTLS_ERR_INVALID_INPUT`).
///
/// # Safety
///
/// `bytes` readable over `len` bytes; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_key_pair_from_raw_private_key(
    bytes: *const u8,
    len: usize,
    out: *mut *mut OtlsKeyPair,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `bytes` readable over `len` bytes (contract).
        let b = unsafe { ffi::bytes(bytes, len, "bytes") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsKeyPair {
                    inner: KeyPair::from_raw_private_key(b)?,
                })
            })
        }
    })
}

/// FN-DSA public key from its raw encoding.
///
/// # Safety
///
/// `bytes` readable over `len` bytes; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_public_key_from_raw(
    bytes: *const u8,
    len: usize,
    out: *mut *mut OtlsPublicKey,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `bytes` readable over `len` bytes (contract).
        let b = unsafe { ffi::bytes(bytes, len, "bytes") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsPublicKey {
                    inner: PublicKey::from_raw(b)?,
                })
            })
        }
    })
}

/// Raw encoding of a key without SubjectPublicKeyInfo (FN-DSA); `*out` =
/// NULL for the other keys (use `otls_public_key_to_der`).
///
/// # Safety
///
/// `key` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_public_key_to_raw(
    key: *const OtlsPublicKey,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `key` NULL (refused) or live, read only (contract).
        let key = unsafe { ffi::handle(key, "key") }?;
        let slot = ffi::Out::new(out, "out")?;
        match key.inner.to_raw() {
            // SAFETY: `out` writable for one pointer (contract).
            Some(raw) => unsafe { slot.set_handle(OtlsBuffer::from_vec(raw)) },
            // SAFETY: `out` writable for one pointer (contract).
            None => unsafe { slot.set(core::ptr::null_mut()) },
        }
        Ok(())
    })
}

/// Wraps a signature value made outside OpenTLS (algorithm's own encoding:
/// RFC 8554 / RFC 8391 for HSS, XMSS, XMSS^MT keys) into a signature
/// envelope for `key`, to pass to `otls_public_key_verify`. Nothing is
/// verified here.
///
/// # Safety
///
/// `key` NULL or live; `value` readable over `len` bytes; `out` writable
/// for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_signature_from_raw(
    key: *const OtlsPublicKey,
    value: *const u8,
    len: usize,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `key` NULL (refused) or live, read only (contract).
        let key = unsafe { ffi::handle(key, "key") }?;
        // SAFETY: `value` readable over `len` bytes (contract).
        let v = unsafe { ffi::bytes(value, len, "value") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out_buffer(out, || Ok(Signature::from_raw(&key.inner, v)?.to_bytes())) }
    })
}

/// Signature value inside a signature envelope (for a verifier outside
/// OpenTLS).
///
/// # Safety
///
/// `signature` readable over `len` bytes; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_signature_raw_value(
    signature: *const u8,
    len: usize,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `signature` readable over `len` bytes (contract).
        let s = unsafe { ffi::bytes(signature, len, "signature") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out_buffer(out, || Ok(Signature::from_bytes(s)?.raw_value().to_vec())) }
    })
}

/// `OTLS_COMPOSITE_*` values, in `CompositeAlgorithm::ALL` (RFC 10073)
/// order from 1 (decisions.md §1.36).
const COMPOSITE_CODES: [(c_int, CompositeAlgorithm); 15] = [
    (1, CompositeAlgorithm::MlDsa44Rsa2048Pss),
    (2, CompositeAlgorithm::MlDsa44Rsa2048Pkcs15),
    (3, CompositeAlgorithm::MlDsa44Ed25519),
    (4, CompositeAlgorithm::MlDsa44EcdsaP256),
    (5, CompositeAlgorithm::MlDsa65Rsa3072Pss),
    (6, CompositeAlgorithm::MlDsa65Rsa3072Pkcs15),
    (7, CompositeAlgorithm::MlDsa65Rsa4096Pss),
    (8, CompositeAlgorithm::MlDsa65Rsa4096Pkcs15),
    (9, CompositeAlgorithm::MlDsa65EcdsaP256),
    (10, CompositeAlgorithm::MlDsa65EcdsaP384),
    (11, CompositeAlgorithm::MlDsa65Ed25519),
    (12, CompositeAlgorithm::MlDsa87EcdsaP384),
    (13, CompositeAlgorithm::MlDsa87Ed448),
    (14, CompositeAlgorithm::MlDsa87Rsa3072Pss),
    (15, CompositeAlgorithm::MlDsa87Rsa4096Pss),
];

/// `OTLS_COMPOSITE_UNKNOWN`: not a composite key (or a variant unknown to
/// this version of the header: 255).
const COMPOSITE_NONE: c_int = 0;

/// `OTLS_COMPOSITE_*` value to the native type; unknown values refused.
fn composite(v: c_int) -> Result<CompositeAlgorithm, Failure> {
    COMPOSITE_CODES
        .iter()
        .find(|(c, _)| *c == v)
        .map(|(_, a)| *a)
        .ok_or_else(|| Failure::invalid("algorithm", "unknown OTLS_COMPOSITE_* value"))
}

/// `OTLS_COMPOSITE_*` value of an optional native algorithm.
fn composite_code(a: Option<CompositeAlgorithm>) -> c_int {
    a.map_or(COMPOSITE_NONE, |a| {
        COMPOSITE_CODES
            .iter()
            .find(|(_, k)| *k == a)
            .map_or(255, |(c, _)| *c)
    })
}

/// Name of an `OTLS_COMPOSITE_*` value (`"MLDSA65-ECDSA-P256-SHA512"`…).
///
/// # Safety
///
/// `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_composite_algorithm_name(
    algorithm: c_int,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out_buffer(out, || Ok(composite(algorithm)?.name().as_bytes().to_vec())) }
    })
}

/// New composite ML-DSA key pair of `algorithm` (`OTLS_COMPOSITE_*`),
/// outside every security profile (decisions.md §1.36).
///
/// # Safety
///
/// `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_key_pair_generate_composite(
    algorithm: c_int,
    out: *mut *mut OtlsKeyPair,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsKeyPair {
                    inner: KeyPair::generate_composite(composite(algorithm)?)?,
                })
            })
        }
    })
}

/// `OTLS_COMPOSITE_*` of a key pair, `OTLS_COMPOSITE_UNKNOWN` if it is not
/// a composite key.
///
/// # Safety
///
/// `key` a live `otls_key_pair`; `out` writable for one `int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_key_pair_composite_algorithm(
    key: *const OtlsKeyPair,
    out: *mut c_int,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `key` a live handle (contract).
        let k = unsafe { ffi::handle(key, "key") }?;
        // SAFETY: `out` writable for one `int` (contract).
        unsafe { out_value(out, || Ok(composite_code(k.inner.composite_algorithm()))) }
    })
}

/// `OTLS_COMPOSITE_*` of a public key, `OTLS_COMPOSITE_UNKNOWN` if it is
/// not a composite key.
///
/// # Safety
///
/// `key` a live `otls_public_key`; `out` writable for one `int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_public_key_composite_algorithm(
    key: *const OtlsPublicKey,
    out: *mut c_int,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `key` a live handle (contract).
        let k = unsafe { ffi::handle(key, "key") }?;
        // SAFETY: `out` writable for one `int` (contract).
        unsafe { out_value(out, || Ok(composite_code(k.inner.composite_algorithm()))) }
    })
}

#[cfg(test)]
// Tests: calls with valid local buffers, one contract per block.
#[allow(
    clippy::multiple_unsafe_ops_per_block,
    clippy::undocumented_unsafe_blocks,
    clippy::unwrap_used
)]
mod tests {
    use super::*;
    use crate::buffer::{otls_buffer_data, otls_buffer_free, otls_buffer_len};
    use core::ptr::null_mut;

    /// Bytes of a buffer, then frees it.
    unsafe fn take(b: *mut OtlsBuffer) -> Vec<u8> {
        unsafe {
            let v = core::slice::from_raw_parts(otls_buffer_data(b), otls_buffer_len(b)).to_vec();
            otls_buffer_free(b);
            v
        }
    }

    #[test]
    fn codes_follow_the_native_list() {
        assert_eq!(KEM_CODES.len(), KemAlgorithm::ALL.len());
        for (i, (c, a)) in KEM_CODES.iter().enumerate() {
            assert_eq!(usize::try_from(*c).unwrap(), i + 1);
            assert_eq!(KemAlgorithm::ALL[i], *a);
            assert_eq!(kem(*c).unwrap(), *a);
            assert_eq!(kem_code(*a), *c);
        }
        assert!(kem(0).is_err());
        assert!(kem(17).is_err());
    }

    #[test]
    fn kem_round_trip_through_the_abi() {
        unsafe {
            let mut dk = null_mut();
            assert_eq!(otls_decapsulation_key_generate_with(4, &mut dk), 0);
            let mut ek = null_mut();
            assert_eq!(otls_decapsulation_key_encapsulation_key(dk, &mut ek), 0);
            let (mut ct, mut ss) = (null_mut(), null_mut());
            assert_eq!(otls_encapsulation_key_encapsulate(ek, &mut ct, &mut ss), 0);
            let ct = take(ct);
            let ss = take(ss);
            let mut back = null_mut();
            assert_eq!(
                otls_decapsulation_key_decapsulate(dk, ct.as_ptr(), ct.len(), &mut back),
                0
            );
            assert_eq!(take(back), ss);
            // NULL second output: nothing written, nothing leaked.
            let mut ct2 = null_mut();
            assert_ne!(
                otls_encapsulation_key_encapsulate(ek, &mut ct2, null_mut()),
                0
            );
            assert!(ct2.is_null());
            let mut alg = 0;
            assert_eq!(otls_encapsulation_key_algorithm(ek, &mut alg), 0);
            assert_eq!(alg, 4);
            otls_encapsulation_key_free(ek);
            otls_decapsulation_key_free(dk);
            let mut bad = null_mut();
            assert_ne!(otls_decapsulation_key_generate_with(99, &mut bad), 0);
            assert!(bad.is_null());
        }
    }
}
