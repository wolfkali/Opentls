//! Active-set key derivation functions (`docs/specs/socle-actif.md` §4):
//! HKDF (and its TLS 1.3 forms), the TLS 1.2 PRF (`P_SHA256` / `P_SHA384`,
//! `tls-proto` hardened profile only, §1.18), PBKDF2-HMAC (SHA-2 and SHA-3;
//! SHA-1 refused, §1.11) and Argon2.
//!
//! scrypt and OpenSSL's specialized KDFs (KBKDF, SSKDF, X9.63, X9.42,
//! SSHKDF, KRB5KDF, SRTP, HMAC-DRBG-KDF, PKCS12KDF, SNMPKDF, PVKKDF) are
//! retired (`docs/specs/decisions.md` §1.12).
//!
//! Implementation choice (§1.7): algorithms from the standards (RFC/NIST
//! SP); parameter bounds and quirks **ported from OpenSSL** because they are
//! observable (see each module); secret temporaries in wiping guards.
//!
//! Tests: `tests/kdf_oracles.rs` and `tests/mac_kdf.rs` (against
//! `openssl kdf`, rejections included).

mod argon2;
mod hkdf;
mod pbkdf2;
mod tls;

pub use argon2::{Argon2Params, Argon2Variant, MAX_MEMORY_KIB as ARGON2_MAX_MEMORY_KIB, argon2};
pub use hkdf::{HkdfPrk, hkdf, hkdf_expand, hkdf_extract};
pub use pbkdf2::pbkdf2_hmac;
pub use tls::{tls12_prf, tls13_expand_label, tls13_expand_label_with, tls13_extract};
