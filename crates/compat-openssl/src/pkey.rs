//! Asymmetric keys: `EVP_PKEY`, `EVP_PKEY_CTX`, generation, raw import
//! and import through `OSSL_PARAM`, `EVP_PKEY_derive`, `EVP_DigestSign*` /
//! `EVP_DigestVerify*`.
//!
//! Types provided:
//! - 4a: X25519, X448 (key agreement), Ed25519, Ed448 (pure signature,
//!   context allowed for Ed448);
//! - 4b: EC P-256 / P-384 (ECDSA, ECDH);
//! - 4c: RSA ≥ 2048 bits (PKCS#1 v1.5, PSS, OAEP);
//! - 4d: ML-KEM, ML-DSA, SLH-DSA, TLS hybrid KEMs
//!   (`EVP_PKEY_encapsulate` / `decapsulate`);
//! - 6a: RSA-PSS (`id-RSASSA-PSS`), restricted or not (digest, MGF1,
//!   minimum salt imposed on signing).
//!
//! DSA, DH, SM2, Ed25519ctx, Ed25519ph, Ed448ph, the removed curves,
//! RSAES-PKCS1-v1_5, RSA < 2048 bits and RSA-PSS restrictions to SHA-1
//! are proscribed (decisions.md §1.9, §1.11, §1.12).
//!
//! ## Ownership
//!
//! An `EVP_PKEY` is immutable after creation and reference-counted
//! (`EVP_PKEY_up_ref` / `EVP_PKEY_free`). The contexts that use it
//! take a reference (`PkeyRef`) and give it back when freed.
//! `crypto-core` private keys wipe their secrets on `Drop`.

use core::cell::UnsafeCell;
use core::ffi::{CStr, c_char, c_int, c_uchar, c_void};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crypto_core::curve448::{Ed448PrivateKey, Ed448PublicKey, Ed448Variant, X448PrivateKey};
use crypto_core::curve25519::{
    Ed25519PrivateKey, Ed25519PublicKey, Ed25519Variant, X25519PrivateKey,
};
use crypto_core::digest::{DigestAlgorithm, Hasher};
use crypto_core::ec::{EcCurve, EcPrivateKey, EcPublicKey, EcdsaNonce};
use crypto_core::pqc::hbs::{HSS_MAX_SIGNATURE_LEN, HssPublicKey, XmssMtPublicKey, XmssPublicKey};
use crypto_core::pqc::{
    CompositeMlDsaParams, CompositeMlDsaPrivateKey, CompositeMlDsaPublicKey, FnDsaParams,
    FnDsaPrivateKey, FnDsaPublicKey, HqcDecapsKey, HqcEncapsKey, HqcParams, HybridDecapsKey,
    HybridEncapsKey, HybridKemParams, McElieceDecapsKey, McElieceEncapsKey, McElieceParams,
    MlDsaParams, MlDsaPrivateKey, MlDsaPublicKey, MlKemDecapsKey, MlKemEncapsKey, MlKemParams,
    SlhDsaParams, SlhDsaPrivateKey, SlhDsaPublicKey,
};
use crypto_core::rsa::{PssSaltLen, RsaCrtComponents, RsaPrivateKey, RsaPublicKey};
use crypto_core::secret::SecretBytes;

use crate::err::{self, lib, raise, reason};
use crate::ffi;
use crate::params::{self, OsslParam};

pub mod checks;
pub mod lowlevel;
#[cfg(test)]
mod s136_tests;

/// `EVP_PKEY_X25519`.
const NID_X25519: c_int = 1034;
/// `EVP_PKEY_X448`.
const NID_X448: c_int = 1035;
/// `EVP_PKEY_ED25519`.
const NID_ED25519: c_int = 1087;
/// `EVP_PKEY_ED448`.
const NID_ED448: c_int = 1088;
/// `EVP_PKEY_EC`.
const NID_EC: c_int = 408;
/// `EVP_PKEY_RSA`.
const NID_RSA: c_int = 6;
/// `NID_rsassaPss`.
const NID_RSA_PSS: c_int = 912;
/// `RSA_PKCS1_PADDING`.
const RSA_PKCS1_PADDING: c_int = 1;
/// `RSA_NO_PADDING`.
const RSA_NO_PADDING: c_int = 3;
/// `RSA_PKCS1_OAEP_PADDING`.
const RSA_PKCS1_OAEP_PADDING: c_int = 4;
/// `RSA_X931_PADDING`.
const RSA_X931_PADDING: c_int = 5;
/// `RSA_PKCS1_PSS_PADDING`.
const RSA_PKCS1_PSS_PADDING: c_int = 6;

/// Key type.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    /// X25519 (RFC 7748).
    X25519,
    /// X448 (RFC 7748).
    X448,
    /// Ed25519 pur (RFC 8032).
    Ed25519,
    /// Ed448 (RFC 8032).
    Ed448,
    /// Named elliptic curve (P-256, P-384): ECDSA, ECDH. The curve is
    /// carried by the key or by the context (`group`).
    Ec,
    /// RSA (≥ 2048 bits): PKCS#1 v1.5 / PSS signature, OAEP encryption.
    Rsa,
    /// RSA-PSS (`id-RSASSA-PSS`, RFC 4055): PSS signature only,
    /// possibly restricted to a digest and a minimum salt.
    RsaPss,
    /// ML-KEM (FIPS 203).
    MlKem(MlKemParams),
    /// ML-DSA (FIPS 204).
    MlDsa(MlDsaParams),
    /// SLH-DSA (FIPS 205).
    SlhDsa(SlhDsaParams),
    /// TLS hybrid KEM (`X25519MLKEM768`…).
    Hybrid(HybridKemParams),
    /// HQC KEM (specification v5.1; OpenTLS name, OpenSSL 4.0 has none).
    Hqc(HqcParams),
    /// Classic McEliece KEM (round-4 specification; OpenTLS name).
    McEliece(McElieceParams),
    /// FN-DSA (Falcon round 3, raw keys only; OpenTLS name).
    FnDsa(FnDsaParams),
    /// Composite ML-DSA (RFC 10073; OpenTLS names, OpenSSL 4.0 has none).
    Composite(CompositeMlDsaParams),
    /// LMS / HSS (RFC 8554), verification only, as OpenSSL's `LMS` type:
    /// the parameter set comes from the public key.
    Lms,
    /// XMSS (RFC 8391), verification only (OpenTLS name).
    Xmss,
    /// XMSS^MT (RFC 8391), verification only (OpenTLS name).
    XmssMt,
    /// HMAC key (`EVP_PKEY_new_mac_key`): `EVP_DigestSign*` only.
    Hmac,
    /// HKDF through `EVP_PKEY_derive` (`EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF)`):
    /// context only, no key.
    Hkdf,
}

/// Post-quantum types: `(type, name, description, OID)` (OpenSSL 4.0.3
/// values; the hybrids have no OID).
const PQ: &[(Kind, &CStr, &CStr, &str)] = &[
    (
        Kind::MlKem(MlKemParams::MlKem512),
        c"ML-KEM-512",
        c"OpenSSL ML-KEM-512 implementation",
        "2.16.840.1.101.3.4.4.1",
    ),
    (
        Kind::MlKem(MlKemParams::MlKem768),
        c"ML-KEM-768",
        c"OpenSSL ML-KEM-768 implementation",
        "2.16.840.1.101.3.4.4.2",
    ),
    (
        Kind::MlKem(MlKemParams::MlKem1024),
        c"ML-KEM-1024",
        c"OpenSSL ML-KEM-1024 implementation",
        "2.16.840.1.101.3.4.4.3",
    ),
    (
        Kind::MlDsa(MlDsaParams::MlDsa44),
        c"ML-DSA-44",
        c"OpenSSL ML-DSA-44 implementation",
        "2.16.840.1.101.3.4.3.17",
    ),
    (
        Kind::MlDsa(MlDsaParams::MlDsa65),
        c"ML-DSA-65",
        c"OpenSSL ML-DSA-65 implementation",
        "2.16.840.1.101.3.4.3.18",
    ),
    (
        Kind::MlDsa(MlDsaParams::MlDsa87),
        c"ML-DSA-87",
        c"OpenSSL ML-DSA-87 implementation",
        "2.16.840.1.101.3.4.3.19",
    ),
    (
        Kind::SlhDsa(SlhDsaParams::Sha2_128s),
        c"SLH-DSA-SHA2-128s",
        c"OpenSSL SLH-DSA-SHA2-128s implementation",
        "2.16.840.1.101.3.4.3.20",
    ),
    (
        Kind::SlhDsa(SlhDsaParams::Sha2_128f),
        c"SLH-DSA-SHA2-128f",
        c"OpenSSL SLH-DSA-SHA2-128f implementation",
        "2.16.840.1.101.3.4.3.21",
    ),
    (
        Kind::SlhDsa(SlhDsaParams::Sha2_192s),
        c"SLH-DSA-SHA2-192s",
        c"OpenSSL SLH-DSA-SHA2-192s implementation",
        "2.16.840.1.101.3.4.3.22",
    ),
    (
        Kind::SlhDsa(SlhDsaParams::Sha2_192f),
        c"SLH-DSA-SHA2-192f",
        c"OpenSSL SLH-DSA-SHA2-192f implementation",
        "2.16.840.1.101.3.4.3.23",
    ),
    (
        Kind::SlhDsa(SlhDsaParams::Sha2_256s),
        c"SLH-DSA-SHA2-256s",
        c"OpenSSL SLH-DSA-SHA2-256s implementation",
        "2.16.840.1.101.3.4.3.24",
    ),
    (
        Kind::SlhDsa(SlhDsaParams::Sha2_256f),
        c"SLH-DSA-SHA2-256f",
        c"OpenSSL SLH-DSA-SHA2-256f implementation",
        "2.16.840.1.101.3.4.3.25",
    ),
    (
        Kind::SlhDsa(SlhDsaParams::Shake128s),
        c"SLH-DSA-SHAKE-128s",
        c"OpenSSL SLH-DSA-SHAKE-128s implementation",
        "2.16.840.1.101.3.4.3.26",
    ),
    (
        Kind::SlhDsa(SlhDsaParams::Shake128f),
        c"SLH-DSA-SHAKE-128f",
        c"OpenSSL SLH-DSA-SHAKE-128f implementation",
        "2.16.840.1.101.3.4.3.27",
    ),
    (
        Kind::SlhDsa(SlhDsaParams::Shake192s),
        c"SLH-DSA-SHAKE-192s",
        c"OpenSSL SLH-DSA-SHAKE-192s implementation",
        "2.16.840.1.101.3.4.3.28",
    ),
    (
        Kind::SlhDsa(SlhDsaParams::Shake192f),
        c"SLH-DSA-SHAKE-192f",
        c"OpenSSL SLH-DSA-SHAKE-192f implementation",
        "2.16.840.1.101.3.4.3.29",
    ),
    (
        Kind::SlhDsa(SlhDsaParams::Shake256s),
        c"SLH-DSA-SHAKE-256s",
        c"OpenSSL SLH-DSA-SHAKE-256s implementation",
        "2.16.840.1.101.3.4.3.30",
    ),
    (
        Kind::SlhDsa(SlhDsaParams::Shake256f),
        c"SLH-DSA-SHAKE-256f",
        c"OpenSSL SLH-DSA-SHAKE-256f implementation",
        "2.16.840.1.101.3.4.3.31",
    ),
    (
        Kind::Hybrid(HybridKemParams::X25519MlKem768),
        c"X25519MLKEM768",
        c"X25519+ML-KEM-768 TLS hybrid implementation",
        "",
    ),
    (
        Kind::Hybrid(HybridKemParams::SecP256r1MlKem768),
        c"SecP256r1MLKEM768",
        c"P-256+ML-KEM-768 TLS hybrid implementation",
        "",
    ),
    (
        Kind::Hybrid(HybridKemParams::SecP384r1MlKem1024),
        c"SecP384r1MLKEM1024",
        c"P-384+ML-KEM-1024 TLS hybrid implementation",
        "",
    ),
    (
        Kind::Hybrid(HybridKemParams::X448MlKem1024),
        c"X448MLKEM1024",
        c"X448+ML-KEM-1024 TLS hybrid implementation",
        "",
    ),
    (
        Kind::Hqc(HqcParams::Hqc1),
        c"HQC-1",
        c"OpenTLS HQC-1 implementation",
        "",
    ),
    (
        Kind::Hqc(HqcParams::Hqc3),
        c"HQC-3",
        c"OpenTLS HQC-3 implementation",
        "",
    ),
    (
        Kind::Hqc(HqcParams::Hqc5),
        c"HQC-5",
        c"OpenTLS HQC-5 implementation",
        "",
    ),
    (
        Kind::McEliece(McElieceParams::McEliece348864),
        c"mceliece348864",
        c"OpenTLS Classic McEliece mceliece348864 implementation",
        "",
    ),
    (
        Kind::McEliece(McElieceParams::McEliece348864f),
        c"mceliece348864f",
        c"OpenTLS Classic McEliece mceliece348864f implementation",
        "",
    ),
    (
        Kind::McEliece(McElieceParams::McEliece460896),
        c"mceliece460896",
        c"OpenTLS Classic McEliece mceliece460896 implementation",
        "",
    ),
    (
        Kind::McEliece(McElieceParams::McEliece460896f),
        c"mceliece460896f",
        c"OpenTLS Classic McEliece mceliece460896f implementation",
        "",
    ),
    (
        Kind::McEliece(McElieceParams::McEliece6688128),
        c"mceliece6688128",
        c"OpenTLS Classic McEliece mceliece6688128 implementation",
        "",
    ),
    (
        Kind::McEliece(McElieceParams::McEliece6688128f),
        c"mceliece6688128f",
        c"OpenTLS Classic McEliece mceliece6688128f implementation",
        "",
    ),
    (
        Kind::McEliece(McElieceParams::McEliece6960119),
        c"mceliece6960119",
        c"OpenTLS Classic McEliece mceliece6960119 implementation",
        "",
    ),
    (
        Kind::McEliece(McElieceParams::McEliece6960119f),
        c"mceliece6960119f",
        c"OpenTLS Classic McEliece mceliece6960119f implementation",
        "",
    ),
    (
        Kind::McEliece(McElieceParams::McEliece8192128),
        c"mceliece8192128",
        c"OpenTLS Classic McEliece mceliece8192128 implementation",
        "",
    ),
    (
        Kind::McEliece(McElieceParams::McEliece8192128f),
        c"mceliece8192128f",
        c"OpenTLS Classic McEliece mceliece8192128f implementation",
        "",
    ),
    (
        Kind::FnDsa(FnDsaParams::FnDsa512),
        c"FN-DSA-512",
        c"OpenTLS FN-DSA-512 implementation",
        "",
    ),
    (
        Kind::FnDsa(FnDsaParams::FnDsa1024),
        c"FN-DSA-1024",
        c"OpenTLS FN-DSA-1024 implementation",
        "",
    ),
    (
        Kind::Composite(CompositeMlDsaParams::MlDsa44Rsa2048Pss),
        c"MLDSA44-RSA2048-PSS-SHA256",
        c"OpenTLS MLDSA44-RSA2048-PSS-SHA256 implementation",
        CompositeMlDsaParams::MlDsa44Rsa2048Pss.oid(),
    ),
    (
        Kind::Composite(CompositeMlDsaParams::MlDsa44Rsa2048Pkcs15),
        c"MLDSA44-RSA2048-PKCS15-SHA256",
        c"OpenTLS MLDSA44-RSA2048-PKCS15-SHA256 implementation",
        CompositeMlDsaParams::MlDsa44Rsa2048Pkcs15.oid(),
    ),
    (
        Kind::Composite(CompositeMlDsaParams::MlDsa44Ed25519),
        c"MLDSA44-Ed25519-SHA512",
        c"OpenTLS MLDSA44-Ed25519-SHA512 implementation",
        CompositeMlDsaParams::MlDsa44Ed25519.oid(),
    ),
    (
        Kind::Composite(CompositeMlDsaParams::MlDsa44EcdsaP256),
        c"MLDSA44-ECDSA-P256-SHA256",
        c"OpenTLS MLDSA44-ECDSA-P256-SHA256 implementation",
        CompositeMlDsaParams::MlDsa44EcdsaP256.oid(),
    ),
    (
        Kind::Composite(CompositeMlDsaParams::MlDsa65Rsa3072Pss),
        c"MLDSA65-RSA3072-PSS-SHA512",
        c"OpenTLS MLDSA65-RSA3072-PSS-SHA512 implementation",
        CompositeMlDsaParams::MlDsa65Rsa3072Pss.oid(),
    ),
    (
        Kind::Composite(CompositeMlDsaParams::MlDsa65Rsa3072Pkcs15),
        c"MLDSA65-RSA3072-PKCS15-SHA512",
        c"OpenTLS MLDSA65-RSA3072-PKCS15-SHA512 implementation",
        CompositeMlDsaParams::MlDsa65Rsa3072Pkcs15.oid(),
    ),
    (
        Kind::Composite(CompositeMlDsaParams::MlDsa65Rsa4096Pss),
        c"MLDSA65-RSA4096-PSS-SHA512",
        c"OpenTLS MLDSA65-RSA4096-PSS-SHA512 implementation",
        CompositeMlDsaParams::MlDsa65Rsa4096Pss.oid(),
    ),
    (
        Kind::Composite(CompositeMlDsaParams::MlDsa65Rsa4096Pkcs15),
        c"MLDSA65-RSA4096-PKCS15-SHA512",
        c"OpenTLS MLDSA65-RSA4096-PKCS15-SHA512 implementation",
        CompositeMlDsaParams::MlDsa65Rsa4096Pkcs15.oid(),
    ),
    (
        Kind::Composite(CompositeMlDsaParams::MlDsa65EcdsaP256),
        c"MLDSA65-ECDSA-P256-SHA512",
        c"OpenTLS MLDSA65-ECDSA-P256-SHA512 implementation",
        CompositeMlDsaParams::MlDsa65EcdsaP256.oid(),
    ),
    (
        Kind::Composite(CompositeMlDsaParams::MlDsa65EcdsaP384),
        c"MLDSA65-ECDSA-P384-SHA512",
        c"OpenTLS MLDSA65-ECDSA-P384-SHA512 implementation",
        CompositeMlDsaParams::MlDsa65EcdsaP384.oid(),
    ),
    (
        Kind::Composite(CompositeMlDsaParams::MlDsa65Ed25519),
        c"MLDSA65-Ed25519-SHA512",
        c"OpenTLS MLDSA65-Ed25519-SHA512 implementation",
        CompositeMlDsaParams::MlDsa65Ed25519.oid(),
    ),
    (
        Kind::Composite(CompositeMlDsaParams::MlDsa87EcdsaP384),
        c"MLDSA87-ECDSA-P384-SHA512",
        c"OpenTLS MLDSA87-ECDSA-P384-SHA512 implementation",
        CompositeMlDsaParams::MlDsa87EcdsaP384.oid(),
    ),
    (
        Kind::Composite(CompositeMlDsaParams::MlDsa87Ed448),
        c"MLDSA87-Ed448-SHAKE256",
        c"OpenTLS MLDSA87-Ed448-SHAKE256 implementation",
        CompositeMlDsaParams::MlDsa87Ed448.oid(),
    ),
    (
        Kind::Composite(CompositeMlDsaParams::MlDsa87Rsa3072Pss),
        c"MLDSA87-RSA3072-PSS-SHA512",
        c"OpenTLS MLDSA87-RSA3072-PSS-SHA512 implementation",
        CompositeMlDsaParams::MlDsa87Rsa3072Pss.oid(),
    ),
    (
        Kind::Composite(CompositeMlDsaParams::MlDsa87Rsa4096Pss),
        c"MLDSA87-RSA4096-PSS-SHA512",
        c"OpenTLS MLDSA87-RSA4096-PSS-SHA512 implementation",
        CompositeMlDsaParams::MlDsa87Rsa4096Pss.oid(),
    ),
    (
        Kind::Lms,
        c"LMS",
        c"OpenSSL LMS implementation",
        "1.2.840.113549.1.9.16.3.17",
    ),
    (
        Kind::Xmss,
        c"XMSS",
        c"OpenTLS XMSS implementation",
        "1.3.6.1.5.5.7.6.34",
    ),
    (
        Kind::XmssMt,
        c"XMSSMT",
        c"OpenTLS XMSS^MT implementation",
        "1.3.6.1.5.5.7.6.35",
    ),
];

/// Other names of the OpenTLS-specific types (compared without hyphens,
/// case-insensitively, like the names of [`PQ`]): the HQC names of the
/// round-4 submission (`HQC-128`…, liboqs / oqs-provider `hqc128`),
/// liboqs's `Classic-McEliece-…`, Falcon (`Falcon-512`, oqs-provider
/// `falcon512`), the RFC 10073 names with `id-` (handled by the lookup) and
/// oqs-provider's composite names (`mldsa65_p256`…), the RFC 8708 / RFC 9802
/// identifiers of the hash-based types.
const ALIASES: &[(&str, Kind)] = &[
    ("HQC-128", Kind::Hqc(HqcParams::Hqc1)),
    ("HQC-192", Kind::Hqc(HqcParams::Hqc3)),
    ("HQC-256", Kind::Hqc(HqcParams::Hqc5)),
    (
        "Classic-McEliece-348864",
        Kind::McEliece(McElieceParams::McEliece348864),
    ),
    (
        "Classic-McEliece-348864f",
        Kind::McEliece(McElieceParams::McEliece348864f),
    ),
    (
        "Classic-McEliece-460896",
        Kind::McEliece(McElieceParams::McEliece460896),
    ),
    (
        "Classic-McEliece-460896f",
        Kind::McEliece(McElieceParams::McEliece460896f),
    ),
    (
        "Classic-McEliece-6688128",
        Kind::McEliece(McElieceParams::McEliece6688128),
    ),
    (
        "Classic-McEliece-6688128f",
        Kind::McEliece(McElieceParams::McEliece6688128f),
    ),
    (
        "Classic-McEliece-6960119",
        Kind::McEliece(McElieceParams::McEliece6960119),
    ),
    (
        "Classic-McEliece-6960119f",
        Kind::McEliece(McElieceParams::McEliece6960119f),
    ),
    (
        "Classic-McEliece-8192128",
        Kind::McEliece(McElieceParams::McEliece8192128),
    ),
    (
        "Classic-McEliece-8192128f",
        Kind::McEliece(McElieceParams::McEliece8192128f),
    ),
    ("Falcon-512", Kind::FnDsa(FnDsaParams::FnDsa512)),
    ("Falcon-1024", Kind::FnDsa(FnDsaParams::FnDsa1024)),
    (
        "mldsa44_pss2048",
        Kind::Composite(CompositeMlDsaParams::MlDsa44Rsa2048Pss),
    ),
    (
        "mldsa44_rsa2048",
        Kind::Composite(CompositeMlDsaParams::MlDsa44Rsa2048Pkcs15),
    ),
    (
        "mldsa44_ed25519",
        Kind::Composite(CompositeMlDsaParams::MlDsa44Ed25519),
    ),
    (
        "mldsa44_p256",
        Kind::Composite(CompositeMlDsaParams::MlDsa44EcdsaP256),
    ),
    (
        "mldsa65_pss3072",
        Kind::Composite(CompositeMlDsaParams::MlDsa65Rsa3072Pss),
    ),
    (
        "mldsa65_rsa3072",
        Kind::Composite(CompositeMlDsaParams::MlDsa65Rsa3072Pkcs15),
    ),
    (
        "mldsa65_pss4096",
        Kind::Composite(CompositeMlDsaParams::MlDsa65Rsa4096Pss),
    ),
    (
        "mldsa65_rsa4096",
        Kind::Composite(CompositeMlDsaParams::MlDsa65Rsa4096Pkcs15),
    ),
    (
        "mldsa65_p256",
        Kind::Composite(CompositeMlDsaParams::MlDsa65EcdsaP256),
    ),
    (
        "mldsa65_p384",
        Kind::Composite(CompositeMlDsaParams::MlDsa65EcdsaP384),
    ),
    (
        "mldsa65_ed25519",
        Kind::Composite(CompositeMlDsaParams::MlDsa65Ed25519),
    ),
    (
        "mldsa87_p384",
        Kind::Composite(CompositeMlDsaParams::MlDsa87EcdsaP384),
    ),
    (
        "mldsa87_ed448",
        Kind::Composite(CompositeMlDsaParams::MlDsa87Ed448),
    ),
    (
        "mldsa87_pss3072",
        Kind::Composite(CompositeMlDsaParams::MlDsa87Rsa3072Pss),
    ),
    (
        "mldsa87_pss4096",
        Kind::Composite(CompositeMlDsaParams::MlDsa87Rsa4096Pss),
    ),
    ("HSS", Kind::Lms),
    ("alg-hss-lms-hashsig", Kind::Lms),
    ("alg-xmss-hashsig", Kind::Xmss),
    ("XMSS-MT", Kind::XmssMt),
    ("alg-xmssmt-hashsig", Kind::XmssMt),
];

/// Entry of the post-quantum table for a type.
fn pq_info(k: Kind) -> Option<&'static (Kind, &'static CStr, &'static CStr, &'static str)> {
    PQ.iter().find(|e| e.0 == k)
}

impl Kind {
    /// All types.
    const ALL: [Self; 7] = [
        Self::X25519,
        Self::X448,
        Self::Ed25519,
        Self::Ed448,
        Self::Ec,
        Self::Rsa,
        Self::RsaPss,
    ];

    /// Type of the post-quantum table ([`PQ`])?
    const fn is_pq(self) -> bool {
        matches!(
            self,
            Self::MlKem(_)
                | Self::MlDsa(_)
                | Self::SlhDsa(_)
                | Self::Hybrid(_)
                | Self::Hqc(_)
                | Self::McEliece(_)
                | Self::FnDsa(_)
                | Self::Composite(_)
                | Self::Lms
                | Self::Xmss
                | Self::XmssMt
        )
    }

    /// Verification-only hash-based type (stateful private keys refused,
    /// decisions.md §1.35)?
    const fn is_hash_based(self) -> bool {
        matches!(self, Self::Lms | Self::Xmss | Self::XmssMt)
    }

    /// Variable-length raw keys (composite, hash-based)?
    const fn raw_variable(self) -> bool {
        matches!(self, Self::Composite(_)) || self.is_hash_based()
    }

    /// RSA or RSA-PSS (same arithmetic)?
    const fn is_rsa(self) -> bool {
        matches!(self, Self::Rsa | Self::RsaPss)
    }

    /// NID (`EVP_PKEY_get_id`; -1 for the post-quantum types, like
    /// OpenSSL).
    const fn nid(self) -> c_int {
        match self {
            k if k.is_pq() => -1,
            Self::X25519 => NID_X25519,
            Self::X448 => NID_X448,
            Self::Ed25519 => NID_ED25519,
            Self::Ed448 => NID_ED448,
            Self::Ec => NID_EC,
            Self::Rsa => NID_RSA,
            Self::RsaPss => NID_RSA_PSS,
            Self::Hmac => lowlevel::NID_HMAC,
            Self::Hkdf => lowlevel::NID_HKDF,
            _ => -1,
        }
    }

    /// Name (`EVP_PKEY_get0_type_name`).
    fn name(self) -> &'static CStr {
        match self {
            k if k.is_pq() => pq_info(self).map_or(c"", |e| e.1),
            Self::X25519 => c"X25519",
            Self::X448 => c"X448",
            Self::Ed25519 => c"ED25519",
            Self::Ed448 => c"ED448",
            Self::Ec => c"EC",
            Self::Rsa => c"RSA",
            Self::RsaPss => c"RSA-PSS",
            Self::Hmac => c"HMAC",
            Self::Hkdf => c"HKDF",
            _ => c"",
        }
    }

    /// Description (`EVP_PKEY_get0_description`, OpenSSL's text: observable
    /// contract).
    fn description(self) -> &'static CStr {
        match self {
            k if k.is_pq() => pq_info(self).map_or(c"", |e| e.2),
            Self::X25519 => c"OpenSSL X25519 implementation",
            Self::X448 => c"OpenSSL X448 implementation",
            Self::Ed25519 => c"OpenSSL ED25519 implementation",
            Self::Ed448 => c"OpenSSL ED448 implementation",
            Self::Ec => c"OpenSSL EC implementation",
            Self::Rsa => c"OpenSSL RSA implementation",
            Self::RsaPss => c"OpenSSL RSA-PSS implementation",
            Self::Hmac => c"OpenSSL HMAC via EVP_PKEY implementation",
            Self::Hkdf => c"OpenSSL HKDF via EVP_PKEY implementation",
            _ => c"",
        }
    }

    /// OID.
    fn oid(self) -> &'static str {
        match self {
            k if k.is_pq() => pq_info(self).map_or("", |e| e.3),
            Self::X25519 => "1.3.101.110",
            Self::X448 => "1.3.101.111",
            Self::Ed25519 => "1.3.101.112",
            Self::Ed448 => "1.3.101.113",
            Self::Ec => "1.2.840.10045.2.1",
            Self::Rsa => "1.2.840.113549.1.1.1",
            Self::RsaPss => "1.2.840.113549.1.1.10",
            Self::Hmac => "1.3.6.1.5.5.8.1.2",
            Self::Hkdf => "1.2.840.113549.1.9.16.3.28",
            _ => "",
        }
    }

    /// Size of the raw keys (private, public); `None`: no raw key
    /// (EC).
    fn raw_len(self) -> Option<(usize, usize)> {
        match self {
            Self::X25519 | Self::Ed25519 => Some((32, 32)),
            Self::X448 => Some((56, 56)),
            Self::Ed448 => Some((57, 57)),
            Self::Ec | Self::Rsa | Self::RsaPss | Self::Hmac | Self::Hkdf => None,
            Self::MlKem(p) => Some((p.dk_len(), p.ek_len())),
            Self::MlDsa(p) => Some((p.sk_len(), p.pk_len())),
            Self::SlhDsa(p) => Some((4 * p.n(), 2 * p.n())),
            // OpenSSL 4.0.3 does not export the raw keys of the EC variants.
            Self::Hybrid(HybridKemParams::X25519MlKem768 | HybridKemParams::X448MlKem1024) => {
                Self::hybrid_raw(self)
            }
            Self::Hybrid(_) => None,
            Self::Hqc(p) => Some((p.dk_len(), p.ek_len())),
            Self::McEliece(p) => Some((p.sk_len(), p.pk_len())),
            Self::FnDsa(p) => Some((p.sk_len(), p.pk_len())),
            // Variable lengths (`raw_variable`): checked by the parsers.
            Self::Composite(_) | Self::Lms | Self::Xmss | Self::XmssMt => Some((0, 0)),
        }
    }

    /// Raw sizes of a Montgomery hybrid.
    fn hybrid_raw(self) -> Option<(usize, usize)> {
        match self {
            Self::Hybrid(p) => Some((p.dk_len(), p.ek_len())),
            _ => None,
        }
    }

    /// Signature type?
    const fn is_signature(self) -> bool {
        matches!(
            self,
            Self::Ed25519
                | Self::Ed448
                | Self::Ec
                | Self::Rsa
                | Self::RsaPss
                | Self::MlDsa(_)
                | Self::SlhDsa(_)
                | Self::FnDsa(_)
                | Self::Composite(_)
                | Self::Lms
                | Self::Xmss
                | Self::XmssMt
        )
    }

    /// Key encapsulation (KEM)?
    const fn is_kem(self) -> bool {
        matches!(
            self,
            Self::MlKem(_) | Self::Hybrid(_) | Self::Hqc(_) | Self::McEliece(_)
        )
    }

    /// Type of a name (case-insensitive, OID included).
    fn from_name(n: &str) -> Option<Self> {
        if n.eq_ignore_ascii_case("id-ecPublicKey") {
            return Some(Self::Ec);
        }
        if n.eq_ignore_ascii_case("rsaEncryption") {
            return Some(Self::Rsa);
        }
        if n.eq_ignore_ascii_case("RSASSA-PSS") || n.eq_ignore_ascii_case("rsassaPss") {
            return Some(Self::RsaPss);
        }
        // Post-quantum types: name, name without hyphens (`MLKEM768`),
        // lowercase `id-…`, OID.
        let squash = |x: &str| x.replace('-', "").to_ascii_lowercase();
        let want = squash(n.strip_prefix("id-").unwrap_or(n));
        if let Some(e) = PQ.iter().find(|e| {
            let name = e.1.to_string_lossy();
            name.eq_ignore_ascii_case(n) || squash(&name) == want || (!e.3.is_empty() && e.3 == n)
        }) {
            return Some(e.0);
        }
        if let Some(a) = ALIASES.iter().find(|a| squash(a.0) == want) {
            return Some(a.1);
        }
        Self::ALL
            .into_iter()
            .find(|k| k.name().to_bytes().eq_ignore_ascii_case(n.as_bytes()) || k.oid() == n)
    }

    /// Type of a NID.
    fn from_nid(id: c_int) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.nid() == id)
    }

    /// Key agreement possible?
    const fn can_derive(self) -> bool {
        matches!(self, Self::X25519 | Self::X448 | Self::Ec)
    }
}

/// Curve of a group name (`group`, `EVP_PKEY_CTX_set_group_name`), with
/// the explicit refusal of the removed curves.
fn curve_by_name(n: &str, func: &CStr) -> Option<EcCurve> {
    match n.to_ascii_lowercase().as_str() {
        "p-256" | "prime256v1" => Some(EcCurve::P256),
        "p-384" | "secp384r1" => Some(EcCurve::P384),
        _ => {
            match crypto_core::policy::check_name(n) {
                Err(e) => err::prohibited(func, n, &e),
                Ok(()) => raise!(lib::EC, reason::EC_INVALID_CURVE, func, n),
            }
            None
        }
    }
}

/// OpenSSL name of a curve (`group` parameter).
const fn curve_name(c: EcCurve) -> &'static CStr {
    match c {
        EcCurve::P256 => c"prime256v1",
        EcCurve::P384 => c"secp384r1",
    }
}

/// Key material.
enum Key {
    /// `EVP_PKEY_new()`: without a type.
    Empty,
    /// EC domain parameters only (`PEM_read_bio_Parameters`): named curve
    /// of the base, no key.
    EcParams(EcCurve),
    /// X25519.
    X25519 {
        /// Private key.
        sk: Option<X25519PrivateKey>,
        /// Public key.
        pk: [u8; 32],
    },
    /// X448.
    X448 {
        /// Private key.
        sk: Option<X448PrivateKey>,
        /// Public key.
        pk: [u8; 56],
    },
    /// Ed25519.
    Ed25519 {
        /// Private key.
        sk: Option<Ed25519PrivateKey>,
        /// Public key.
        pk: Ed25519PublicKey,
    },
    /// Ed448.
    Ed448 {
        /// Private key.
        sk: Option<Ed448PrivateKey>,
        /// Public key.
        pk: Ed448PublicKey,
    },
    /// Named elliptic curve.
    Ec {
        /// Private key.
        sk: Option<EcPrivateKey>,
        /// Public key (validated point).
        pk: EcPublicKey,
    },
    /// RSA, or RSA-PSS (`pss`).
    Rsa {
        /// Private key (boxed: large).
        sk: Option<Box<RsaPrivateKey>>,
        /// Public key.
        pk: RsaPublicKey,
        /// `RSA-PSS` type and its restrictions.
        pss: Pss,
    },
    /// ML-KEM.
    MlKem {
        /// Decapsulation key.
        sk: Option<Box<MlKemDecapsKey>>,
        /// Encapsulation key.
        pk: Box<MlKemEncapsKey>,
    },
    /// ML-DSA.
    MlDsa {
        /// Private key.
        sk: Option<Box<MlDsaPrivateKey>>,
        /// Public key.
        pk: MlDsaPublicKey,
    },
    /// SLH-DSA.
    SlhDsa {
        /// Private key.
        sk: Option<Box<SlhDsaPrivateKey>>,
        /// Public key.
        pk: SlhDsaPublicKey,
    },
    /// Hybrid KEM.
    Hybrid {
        /// Decapsulation key.
        sk: Option<Box<HybridDecapsKey>>,
        /// Encapsulation key (boxed: about 2 KiB).
        pk: Box<HybridEncapsKey>,
    },
    /// HMAC secret (`EVP_PKEY_new_mac_key`).
    Hmac(SecretBytes),
    /// HQC.
    Hqc {
        /// Decapsulation key.
        sk: Option<Box<HqcDecapsKey>>,
        /// Encapsulation key.
        pk: Box<HqcEncapsKey>,
    },
    /// Classic McEliece (public keys of 261 KB to 1.3 MB).
    McEliece {
        /// Decapsulation key.
        sk: Option<Box<McElieceDecapsKey>>,
        /// Encapsulation key.
        pk: Box<McElieceEncapsKey>,
    },
    /// FN-DSA.
    FnDsa {
        /// Private key.
        sk: Option<Box<FnDsaPrivateKey>>,
        /// Public key.
        pk: Box<FnDsaPublicKey>,
    },
    /// Composite ML-DSA.
    Composite {
        /// Private key.
        sk: Option<Box<CompositeMlDsaPrivateKey>>,
        /// Public key.
        pk: Box<CompositeMlDsaPublicKey>,
    },
    /// LMS / HSS public key (no private key: verification only).
    Hss(Box<HssPublicKey>),
    /// XMSS public key (verification only).
    Xmss(Box<XmssPublicKey>),
    /// XMSS^MT public key (verification only).
    XmssMt(Box<XmssMtPublicKey>),
}

/// Restrictions of an RSA-PSS key (the key's `RSASSA-PSS-params`,
/// RFC 4055 §3.1): imposed digest, imposed MGF1, minimum salt.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct PssRestrict {
    /// Message digest.
    digest: DigestAlgorithm,
    /// MGF1 digest (`None`: unspecified, the message digest).
    mgf1: Option<DigestAlgorithm>,
    /// Minimum salt length (20 by default, RFC 4055).
    salt: usize,
}

impl PssRestrict {
    /// Effective MGF1 digest.
    fn mgf1(self) -> DigestAlgorithm {
        self.mgf1.unwrap_or(self.digest)
    }

    /// `formats-store` parameters (MGF1 always explicit, like OpenSSL's
    /// encoding).
    fn params(self) -> formats_store::signature::PssParams {
        formats_store::signature::PssParams {
            digest: self.digest,
            mgf1: self.mgf1(),
            salt_len: self.salt,
        }
    }
}

/// Kind of an RSA key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Pss {
    /// RSA (`rsaEncryption`).
    No,
    /// Unrestricted RSA-PSS.
    Any,
    /// Restricted RSA-PSS.
    Restricted(PssRestrict),
}

impl Key {
    /// Restrictions RSA-PSS.
    const fn pss_restrict(&self) -> Option<PssRestrict> {
        match self {
            Self::Rsa {
                pss: Pss::Restricted(r),
                ..
            } => Some(*r),
            _ => None,
        }
    }

    /// Type.
    fn kind(&self) -> Option<Kind> {
        match self {
            Self::Empty => None,
            Self::EcParams(_) => Some(Kind::Ec),
            Self::X25519 { .. } => Some(Kind::X25519),
            Self::X448 { .. } => Some(Kind::X448),
            Self::Ed25519 { .. } => Some(Kind::Ed25519),
            Self::Ed448 { .. } => Some(Kind::Ed448),
            Self::Ec { .. } => Some(Kind::Ec),
            Self::Rsa { pss: Pss::No, .. } => Some(Kind::Rsa),
            Self::Rsa { .. } => Some(Kind::RsaPss),
            Self::MlKem { pk, .. } => Some(Kind::MlKem(pk.params())),
            Self::MlDsa { pk, .. } => Some(Kind::MlDsa(pk.params())),
            Self::SlhDsa { pk, .. } => Some(Kind::SlhDsa(pk.params())),
            Self::Hybrid { pk, .. } => Some(Kind::Hybrid(pk.params())),
            Self::Hmac(_) => Some(Kind::Hmac),
            Self::Hqc { pk, .. } => Some(Kind::Hqc(pk.params())),
            Self::McEliece { pk, .. } => Some(Kind::McEliece(pk.params())),
            Self::FnDsa { pk, .. } => Some(Kind::FnDsa(pk.params())),
            Self::Composite { pk, .. } => Some(Kind::Composite(pk.params())),
            Self::Hss(_) => Some(Kind::Lms),
            Self::Xmss(_) => Some(Kind::Xmss),
            Self::XmssMt(_) => Some(Kind::XmssMt),
        }
    }

    /// Seed (`seed`: ML-KEM d ‖ z, ML-DSA ξ).
    fn seed(&self) -> Option<SecretBytes> {
        match self {
            Self::MlKem { sk: Some(k), .. } => {
                k.seed().map(|s| SecretBytes::from_slice(s.expose_secret()))
            }
            Self::MlDsa { sk: Some(k), .. } => {
                k.seed().map(|s| SecretBytes::from_slice(s.expose_secret()))
            }
            _ => None,
        }
    }

    /// Curve (EC keys).
    fn curve(&self) -> Option<EcCurve> {
        match self {
            Self::Ec { pk, .. } => Some(pk.curve()),
            Self::EcParams(c) => Some(*c),
            _ => None,
        }
    }

    /// `(bits, security bits, maximum output size)`.
    fn sizes(&self) -> Option<(c_int, c_int, c_int)> {
        Some(match self {
            Self::Empty | Self::Hmac(_) => return None,
            Self::X25519 { .. } => (253, 128, 32),
            Self::X448 { .. } => (448, 224, 56),
            Self::Ed25519 { .. } => (256, 128, 64),
            Self::Ed448 { .. } => (456, 224, 114),
            Self::Ec { pk, .. } => match pk.curve() {
                EcCurve::P256 => (256, 128, 72),
                EcCurve::P384 => (384, 192, 104),
            },
            Self::EcParams(c) => match c {
                EcCurve::P256 => (256, 128, 72),
                EcCurve::P384 => (384, 192, 104),
            },
            Self::Rsa { pk, .. } => (
                c_int::try_from(pk.bits()).unwrap_or(0),
                c_int::from(pk.security_bits()),
                c_int::try_from(pk.size()).unwrap_or(0),
            ),
            Self::MlKem { pk, .. } => match pk.params() {
                MlKemParams::MlKem512 => (512, 128, 768),
                MlKemParams::MlKem768 => (768, 192, 1088),
                MlKemParams::MlKem1024 => (1024, 256, 1568),
            },
            Self::MlDsa { pk, .. } => {
                let p = pk.params();
                let sec = match p {
                    MlDsaParams::MlDsa44 => 128,
                    MlDsaParams::MlDsa65 => 192,
                    MlDsaParams::MlDsa87 => 256,
                };
                (
                    c_int::try_from(p.pk_len() * 8).unwrap_or(0),
                    sec,
                    c_int::try_from(p.sig_len()).unwrap_or(0),
                )
            }
            Self::SlhDsa { pk, .. } => {
                let p = pk.params();
                (
                    c_int::try_from(p.n() * 16).unwrap_or(0),
                    c_int::try_from(p.n() * 8).unwrap_or(0),
                    c_int::try_from(p.sig_len()).unwrap_or(0),
                )
            }
            Self::Hybrid { pk, .. } => {
                let p = pk.params();
                let (bits, sec) = match p {
                    HybridKemParams::X25519MlKem768 | HybridKemParams::SecP256r1MlKem768 => {
                        (768, 192)
                    }
                    _ => (1024, 256),
                };
                (bits, sec, c_int::try_from(p.ct_len()).unwrap_or(0))
            }
            Self::Hqc { pk, .. } => {
                let p = pk.params();
                let sec = match p {
                    HqcParams::Hqc1 => 128,
                    HqcParams::Hqc3 => 192,
                    HqcParams::Hqc5 => 256,
                };
                (bits_of(p.ek_len()), sec, len_int(p.ct_len()))
            }
            Self::McEliece { pk, .. } => {
                let p = pk.params();
                let sec = match p {
                    McElieceParams::McEliece348864 | McElieceParams::McEliece348864f => 128,
                    McElieceParams::McEliece460896 | McElieceParams::McEliece460896f => 192,
                    _ => 256,
                };
                (bits_of(p.pk_len()), sec, len_int(p.ct_len()))
            }
            Self::FnDsa { pk, .. } => {
                let p = pk.params();
                let sec = match p {
                    FnDsaParams::FnDsa512 => 128,
                    FnDsaParams::FnDsa1024 => 256,
                };
                (bits_of(p.pk_len()), sec, len_int(p.sig_len()))
            }
            Self::Composite { pk, .. } => {
                let p = pk.params();
                let sec = match p.mldsa() {
                    MlDsaParams::MlDsa44 => 128,
                    MlDsaParams::MlDsa65 => 192,
                    MlDsaParams::MlDsa87 => 256,
                };
                (
                    bits_of(pk.as_bytes().len()),
                    sec,
                    len_int(p.max_signature_len()),
                )
            }
            Self::Hss(pk) => {
                // `L ‖ type ‖ otstype ‖ I ‖ T[1]`: m = length − 28.
                let m = pk.as_bytes().len().saturating_sub(28);
                let top = pk.top();
                let one = 4
                    + top.lmots_params().signature_len()
                    + 4
                    + top.lms_params().m() * top.lms_params().height() as usize;
                let max = if pk.levels() == 1 {
                    4 + one
                } else {
                    HSS_MAX_SIGNATURE_LEN
                };
                (bits_of(m), bits_of(m), len_int(max))
            }
            Self::Xmss(pk) => {
                // `oid ‖ root ‖ SEED`: n = (length − 4) / 2.
                let n = pk.as_bytes().len().saturating_sub(4) / 2;
                (bits_of(n), bits_of(n), len_int(pk.params().signature_len()))
            }
            Self::XmssMt(pk) => {
                let n = pk.as_bytes().len().saturating_sub(4) / 2;
                (bits_of(n), bits_of(n), len_int(pk.params().signature_len()))
            }
        })
    }

    /// Raw public key (`EVP_PKEY_get_raw_public_key`: not for EC or
    /// RSA).
    fn raw_public(&self) -> Option<Vec<u8>> {
        self.kind()?.raw_len()?;
        self.public()
    }

    /// Raw private key (not for EC or RSA).
    fn raw_private(&self) -> Option<SecretBytes> {
        self.kind()?.raw_len()?;
        self.private()
    }

    /// RSA key from its big-endian components.
    fn from_rsa(parts: &RsaParts<'_>) -> Result<Self, crypto_core::Error> {
        let (Some(n), Some(e)) = (parts.n, parts.e) else {
            return Err(crypto_core::Error::InvalidInput);
        };
        let pk = RsaPublicKey::new(n, e)?;
        let sk = match (parts.d, parts.p, parts.q) {
            (Some(d), Some(p), Some(q)) => match (parts.dp, parts.dq, parts.qinv) {
                (Some(dp), Some(dq), Some(qinv)) => {
                    let crt = RsaCrtComponents { p, q, dp, dq, qinv };
                    let k = RsaPrivateKey::new(n, e, d, Some(crt))?;
                    k.check()?;
                    Some(k)
                }
                _ => Some(RsaPrivateKey::from_factors(n, e, d, p, q)?),
            },
            (Some(d), _, _) => Some(RsaPrivateKey::new(n, e, d, None)?),
            _ => None,
        };
        Ok(Self::Rsa {
            sk: sk.map(Box::new),
            pk,
            pss: Pss::No,
        })
    }

    /// EC key from its components: big-endian scalar and / or
    /// uncompressed SEC 1 point (consistent if both are given).
    fn from_ec(curve: EcCurve, d: Option<&[u8]>, point: Option<&[u8]>) -> Result<Self, ()> {
        let pk = match point {
            Some(p) => Some(EcPublicKey::from_sec1(curve, p).map_err(|_| ())?),
            None => None,
        };
        match (d, pk) {
            (Some(d), pk) => {
                let sk = match &pk {
                    Some(pk) => EcPrivateKey::from_parts(curve, d, pk),
                    None => EcPrivateKey::from_bytes(curve, d),
                }
                .map_err(|_| ())?;
                let pk = sk.public_key().clone();
                Ok(Self::Ec { sk: Some(sk), pk })
            }
            (None, Some(pk)) => Ok(Self::Ec { sk: None, pk }),
            (None, None) => Err(()),
        }
    }

    /// Raw public key.
    fn public(&self) -> Option<Vec<u8>> {
        match self {
            Self::Empty | Self::EcParams(_) | Self::Hmac(_) => None,
            Self::X25519 { pk, .. } => Some(pk.to_vec()),
            Self::X448 { pk, .. } => Some(pk.to_vec()),
            Self::Ed25519 { pk, .. } => Some(pk.to_bytes().to_vec()),
            Self::Ed448 { pk, .. } => Some(pk.to_bytes().to_vec()),
            Self::Ec { pk, .. } => Some(pk.to_sec1(false)),
            Self::Rsa { pk, .. } => {
                let mut v = pk.n();
                v.extend_from_slice(&pk.e());
                Some(v)
            }
            Self::MlKem { pk, .. } => Some(pk.as_bytes().to_vec()),
            Self::MlDsa { pk, .. } => Some(pk.as_bytes().to_vec()),
            Self::SlhDsa { pk, .. } => Some(pk.as_bytes().to_vec()),
            Self::Hybrid { pk, .. } => Some(pk.as_bytes().to_vec()),
            Self::Hqc { pk, .. } => Some(pk.as_bytes().to_vec()),
            Self::McEliece { pk, .. } => Some(pk.as_bytes().to_vec()),
            Self::FnDsa { pk, .. } => Some(pk.as_bytes().to_vec()),
            Self::Composite { pk, .. } => Some(pk.as_bytes().to_vec()),
            Self::Hss(pk) => Some(pk.as_bytes().to_vec()),
            Self::Xmss(pk) => Some(pk.as_bytes().to_vec()),
            Self::XmssMt(pk) => Some(pk.as_bytes().to_vec()),
        }
    }

    /// Raw private key (wiped when freed).
    fn private(&self) -> Option<SecretBytes> {
        match self {
            Self::X25519 { sk: Some(k), .. } => {
                Some(SecretBytes::from_slice(k.to_bytes().expose_secret()))
            }
            Self::X448 { sk: Some(k), .. } => {
                Some(SecretBytes::from_slice(k.to_bytes().expose_secret()))
            }
            Self::Ed25519 { sk: Some(k), .. } => {
                Some(SecretBytes::from_slice(k.seed().expose_secret()))
            }
            Self::Ed448 { sk: Some(k), .. } => {
                Some(SecretBytes::from_slice(k.seed().expose_secret()))
            }
            Self::Ec { sk: Some(k), .. } => Some(k.d()),
            Self::Rsa { sk: Some(k), .. } => Some(k.d()),
            Self::MlKem { sk: Some(k), .. } => Some(k.to_bytes()),
            Self::MlDsa { sk: Some(k), .. } => Some(k.to_bytes()),
            Self::SlhDsa { sk: Some(k), .. } => Some(k.to_bytes()),
            Self::Hybrid { sk: Some(k), .. } => Some(k.to_bytes()),
            Self::Hqc { sk: Some(k), .. } => Some(k.to_bytes()),
            Self::McEliece { sk: Some(k), .. } => Some(k.to_bytes()),
            Self::FnDsa { sk: Some(k), .. } => Some(k.to_bytes()),
            Self::Composite { sk: Some(k), .. } => k.to_bytes().ok(),
            _ => None,
        }
    }

    /// Key from a raw private key (exact length).
    fn from_private(kind: Kind, raw: &[u8]) -> Option<Self> {
        Some(match kind {
            Kind::X25519 => {
                let sk = X25519PrivateKey::from_bytes(raw.try_into().ok()?);
                let pk = sk.public_key();
                Self::X25519 { sk: Some(sk), pk }
            }
            Kind::X448 => {
                let sk = X448PrivateKey::from_bytes(raw.try_into().ok()?);
                let pk = sk.public_key();
                Self::X448 { sk: Some(sk), pk }
            }
            Kind::Ed25519 => {
                let sk = Ed25519PrivateKey::from_seed(raw.try_into().ok()?);
                let pk = sk.public_key();
                Self::Ed25519 { sk: Some(sk), pk }
            }
            Kind::Ed448 => {
                let sk = Ed448PrivateKey::from_seed(raw.try_into().ok()?);
                let pk = sk.public_key();
                Self::Ed448 { sk: Some(sk), pk }
            }
            Kind::Ec | Kind::Rsa | Kind::RsaPss | Kind::Hkdf => return None,
            Kind::Hmac => Self::Hmac(SecretBytes::from_slice(raw)),
            Kind::MlKem(p) => {
                let sk = MlKemDecapsKey::from_bytes(p, raw).ok()?;
                let pk = Box::new(sk.encaps_key());
                Self::MlKem {
                    sk: Some(Box::new(sk)),
                    pk,
                }
            }
            Kind::MlDsa(p) => {
                let sk = MlDsaPrivateKey::from_bytes(p, raw).ok()?;
                let pk = sk.public_key().clone();
                Self::MlDsa {
                    sk: Some(Box::new(sk)),
                    pk,
                }
            }
            Kind::SlhDsa(p) => {
                let sk = SlhDsaPrivateKey::from_bytes(p, raw).ok()?;
                let pk = sk.public_key().clone();
                Self::SlhDsa {
                    sk: Some(Box::new(sk)),
                    pk,
                }
            }
            Kind::Hybrid(p) => {
                let sk = HybridDecapsKey::from_bytes(p, raw).ok()?;
                let pk = Box::new(sk.encaps_key().ok()?);
                Self::Hybrid {
                    sk: Some(Box::new(sk)),
                    pk,
                }
            }
            Kind::Hqc(p) => Self::hqc(HqcDecapsKey::from_bytes(p, raw).ok()?),
            Kind::McEliece(p) => Self::mceliece(McElieceDecapsKey::from_bytes(p, raw).ok()?)?,
            Kind::FnDsa(p) => Self::fn_dsa(FnDsaPrivateKey::from_bytes(p, raw).ok()?),
            Kind::Composite(p) => {
                Self::composite(CompositeMlDsaPrivateKey::from_bytes(p, raw).ok()?)
            }
            // Stateful private keys are refused (decisions.md §1.35).
            Kind::Lms | Kind::Xmss | Kind::XmssMt => return None,
        })
    }

    /// HQC key pair.
    fn hqc(sk: HqcDecapsKey) -> Self {
        let pk = Box::new(sk.encaps_key());
        Self::Hqc {
            sk: Some(Box::new(sk)),
            pk,
        }
    }

    /// Classic McEliece key pair.
    fn mceliece(sk: McElieceDecapsKey) -> Option<Self> {
        let pk = Box::new(sk.encaps_key().ok()?);
        Some(Self::McEliece {
            sk: Some(Box::new(sk)),
            pk,
        })
    }

    /// FN-DSA key pair.
    fn fn_dsa(sk: FnDsaPrivateKey) -> Self {
        let pk = Box::new(sk.public_key().clone());
        Self::FnDsa {
            sk: Some(Box::new(sk)),
            pk,
        }
    }

    /// Composite ML-DSA key pair.
    fn composite(sk: CompositeMlDsaPrivateKey) -> Self {
        let pk = Box::new(sk.public_key().clone());
        Self::Composite {
            sk: Some(Box::new(sk)),
            pk,
        }
    }

    /// Key from a seed (`seed`: ML-KEM 64 bytes, ML-DSA 32).
    fn from_seed(kind: Kind, seed: &[u8]) -> Option<Self> {
        Some(match kind {
            Kind::MlKem(p) => {
                let sk = MlKemDecapsKey::from_seed(p, seed.try_into().ok()?);
                let pk = Box::new(sk.encaps_key());
                Self::MlKem {
                    sk: Some(Box::new(sk)),
                    pk,
                }
            }
            Kind::MlDsa(p) => {
                let sk = MlDsaPrivateKey::from_seed(p, seed.try_into().ok()?);
                let pk = sk.public_key().clone();
                Self::MlDsa {
                    sk: Some(Box::new(sk)),
                    pk,
                }
            }
            Kind::SlhDsa(p) => {
                let sk = SlhDsaPrivateKey::from_seed(p, seed).ok()?;
                let pk = sk.public_key().clone();
                Self::SlhDsa {
                    sk: Some(Box::new(sk)),
                    pk,
                }
            }
            _ => return None,
        })
    }

    /// Public-only key (exact length).
    fn from_public(kind: Kind, raw: &[u8]) -> Option<Self> {
        Some(match kind {
            Kind::X25519 => Self::X25519 {
                sk: None,
                pk: raw.try_into().ok()?,
            },
            Kind::X448 => Self::X448 {
                sk: None,
                pk: raw.try_into().ok()?,
            },
            Kind::Ed25519 => Self::Ed25519 {
                sk: None,
                pk: Ed25519PublicKey::from_bytes(raw.try_into().ok()?),
            },
            Kind::Ed448 => Self::Ed448 {
                sk: None,
                pk: Ed448PublicKey::from_bytes(raw.try_into().ok()?),
            },
            Kind::Ec | Kind::Rsa | Kind::RsaPss | Kind::Hmac | Kind::Hkdf => return None,
            Kind::MlKem(p) => Self::MlKem {
                sk: None,
                pk: Box::new(MlKemEncapsKey::from_bytes(p, raw).ok()?),
            },
            Kind::MlDsa(p) => Self::MlDsa {
                sk: None,
                pk: MlDsaPublicKey::from_bytes(p, raw).ok()?,
            },
            Kind::SlhDsa(p) => Self::SlhDsa {
                sk: None,
                pk: SlhDsaPublicKey::from_bytes(p, raw).ok()?,
            },
            Kind::Hybrid(p) => Self::Hybrid {
                sk: None,
                pk: Box::new(HybridEncapsKey::from_bytes(p, raw).ok()?),
            },
            Kind::Hqc(p) => Self::Hqc {
                sk: None,
                pk: Box::new(HqcEncapsKey::from_bytes(p, raw).ok()?),
            },
            Kind::McEliece(p) => Self::McEliece {
                sk: None,
                pk: Box::new(McElieceEncapsKey::from_bytes(p, raw).ok()?),
            },
            Kind::FnDsa(p) => Self::FnDsa {
                sk: None,
                pk: Box::new(FnDsaPublicKey::from_bytes(p, raw).ok()?),
            },
            Kind::Composite(p) => Self::Composite {
                sk: None,
                pk: Box::new(CompositeMlDsaPublicKey::from_bytes(p, raw).ok()?),
            },
            Kind::Lms => Self::Hss(Box::new(HssPublicKey::from_bytes(raw).ok()?)),
            Kind::Xmss => Self::Xmss(Box::new(XmssPublicKey::from_bytes(raw).ok()?)),
            Kind::XmssMt => Self::XmssMt(Box::new(XmssMtPublicKey::from_bytes(raw).ok()?)),
        })
    }

    /// Fresh key (`group`: curve, for EC; `rsa`: size and exponent).
    fn generate(kind: Kind, group: Option<EcCurve>, rsa: (usize, &[u8])) -> Option<Self> {
        Some(match kind {
            Kind::X25519 => {
                let sk = X25519PrivateKey::generate().ok()?;
                let pk = sk.public_key();
                Self::X25519 { sk: Some(sk), pk }
            }
            Kind::X448 => {
                let sk = X448PrivateKey::generate().ok()?;
                let pk = sk.public_key();
                Self::X448 { sk: Some(sk), pk }
            }
            Kind::Ed25519 => {
                let sk = Ed25519PrivateKey::generate().ok()?;
                let pk = sk.public_key();
                Self::Ed25519 { sk: Some(sk), pk }
            }
            Kind::Ed448 => {
                let sk = Ed448PrivateKey::generate().ok()?;
                let pk = sk.public_key();
                Self::Ed448 { sk: Some(sk), pk }
            }
            Kind::Ec => {
                let sk = EcPrivateKey::generate(group?).ok()?;
                let pk = sk.public_key().clone();
                Self::Ec { sk: Some(sk), pk }
            }
            Kind::Rsa | Kind::RsaPss => {
                let sk = RsaPrivateKey::generate(rsa.0, rsa.1).ok()?;
                let pk = sk.public_key().clone();
                Self::Rsa {
                    sk: Some(Box::new(sk)),
                    pk,
                    pss: if kind == Kind::RsaPss {
                        Pss::Any
                    } else {
                        Pss::No
                    },
                }
            }
            Kind::MlKem(p) => {
                let sk = MlKemDecapsKey::generate(p).ok()?;
                let pk = Box::new(sk.encaps_key());
                Self::MlKem {
                    sk: Some(Box::new(sk)),
                    pk,
                }
            }
            Kind::MlDsa(p) => {
                let sk = MlDsaPrivateKey::generate(p).ok()?;
                let pk = sk.public_key().clone();
                Self::MlDsa {
                    sk: Some(Box::new(sk)),
                    pk,
                }
            }
            Kind::SlhDsa(p) => {
                let sk = SlhDsaPrivateKey::generate(p).ok()?;
                let pk = sk.public_key().clone();
                Self::SlhDsa {
                    sk: Some(Box::new(sk)),
                    pk,
                }
            }
            Kind::Hybrid(p) => {
                let sk = HybridDecapsKey::generate(p).ok()?;
                let pk = Box::new(sk.encaps_key().ok()?);
                Self::Hybrid {
                    sk: Some(Box::new(sk)),
                    pk,
                }
            }
            Kind::Hqc(p) => Self::hqc(HqcDecapsKey::generate(p).ok()?),
            Kind::McEliece(p) => Self::mceliece(McElieceDecapsKey::generate(p).ok()?)?,
            Kind::FnDsa(p) => Self::fn_dsa(FnDsaPrivateKey::generate(p).ok()?),
            Kind::Composite(p) => Self::composite(CompositeMlDsaPrivateKey::generate(p).ok()?),
            // Verification only: no stateful key generation (§1.35).
            Kind::Hmac | Kind::Hkdf | Kind::Lms | Kind::Xmss | Kind::XmssMt => return None,
        })
    }
}

/// Size in bits of `n` bytes, as a C `int`.
fn bits_of(n: usize) -> c_int {
    c_int::try_from(n.saturating_mul(8)).unwrap_or(c_int::MAX)
}

/// Length as a C `int`.
fn len_int(n: usize) -> c_int {
    c_int::try_from(n).unwrap_or(c_int::MAX)
}

/// RSA components (big-endian) of an import.
#[derive(Default)]
struct RsaParts<'a> {
    /// Module.
    n: Option<&'a [u8]>,
    /// Public exponent.
    e: Option<&'a [u8]>,
    /// Private exponent.
    d: Option<&'a [u8]>,
    /// First factor.
    p: Option<&'a [u8]>,
    /// Second factor.
    q: Option<&'a [u8]>,
    /// `d mod (p − 1)`.
    dp: Option<&'a [u8]>,
    /// `d mod (q − 1)`.
    dq: Option<&'a [u8]>,
    /// `q⁻¹ mod p`.
    qinv: Option<&'a [u8]>,
}

/// Part of an `EVP_PKEY` that `EVP_PKEY_assign` and
/// `EVP_PKEY_copy_parameters` replace in place, even when the key is
/// shared (more than one reference), as OpenSSL (decisions.md §1.29).
///
/// Threading contract (the OpenSSL one): a key must not be used, by this
/// thread or another, while one of those functions modifies it. Taking or
/// giving back a reference (`EVP_PKEY_up_ref` / `EVP_PKEY_free`) stays
/// allowed concurrently: the counter lies outside this cell. Inside the
/// library, references obtained through `Deref` never outlive the call
/// that took them.
pub(crate) struct InPlace<T>(UnsafeCell<T>);

impl<T> InPlace<T> {
    /// New cell.
    const fn new(v: T) -> Self {
        Self(UnsafeCell::new(v))
    }

    /// Replaces the value; gives back the old one.
    ///
    /// # Safety
    ///
    /// No reference obtained through `Deref` on this cell is alive, in this
    /// thread or another (C API rule: a key is not used while it is
    /// modified).
    unsafe fn replace(&self, v: T) -> T {
        // SAFETY: (a) the pointer comes from a live `UnsafeCell`, non-null
        // and aligned; (b) valid for a whole `T`; (c) exclusive: no other
        // reference to the content is alive (caller contract).
        core::mem::replace(unsafe { &mut *self.0.get() }, v)
    }
}

impl<T> core::ops::Deref for InPlace<T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: (a) non-null, aligned pointer of a live `UnsafeCell`; (b)
        // valid `T`; (c) the value is only written by `replace`, whose
        // contract excludes any live reference (C API rule).
        unsafe { &*self.0.get() }
    }
}

// SAFETY: the cell owns its `T` (moved with it).
unsafe impl<T: Send> Send for InPlace<T> {}
// SAFETY: shared access is read-only, except `replace`, whose contract
// excludes any concurrent access (C API rule).
unsafe impl<T: Send + Sync> Sync for InPlace<T> {}

/// Key (`EVP_PKEY`), reference-counted.
pub struct EvpPkey {
    /// References.
    refs: AtomicU32,
    /// Material (immutable, except through `EVP_PKEY_assign` /
    /// `EVP_PKEY_copy_parameters`, shared key or not).
    key: InPlace<Key>,
    /// Low-level `RSA` / `EC_KEY` views (`EVP_PKEY_get0_RSA`…).
    legacy: InPlace<lowlevel::Legacy>,
    /// Identity of the current material: unique in the process, renewed
    /// whenever `key` is replaced. Lets a cache derived from the material
    /// (the TLS certified key, `ssl/cert_cache.rs`) tell a key from one
    /// freed and reallocated at the same address, or modified in place.
    stamp: AtomicU64,
}

/// Next material identity ([`EvpPkey::stamp`]); a counter, not a lock.
static NEXT_STAMP: AtomicU64 = AtomicU64::new(1);

/// Fresh material identity.
fn new_stamp() -> u64 {
    NEXT_STAMP.fetch_add(1, Ordering::Relaxed)
}

/// Allocates a key (one reference).
fn new_pkey(key: Key) -> *mut EvpPkey {
    ffi::into_raw(EvpPkey {
        refs: AtomicU32::new(1),
        key: InPlace::new(key),
        legacy: InPlace::new(lowlevel::Legacy::default()),
        stamp: AtomicU64::new(new_stamp()),
    })
}

impl EvpPkey {
    /// Identity of the current material (see [`EvpPkey::stamp`]).
    pub(crate) fn stamp(&self) -> u64 {
        self.stamp.load(Ordering::Acquire)
    }

    /// Gives the material a new identity (after an in-place replacement).
    fn restamp(&self) {
        self.stamp.store(new_stamp(), Ordering::Release);
    }
}

/// Key from a C pointer.
///
/// # Safety
///
/// `p`: null or valid (not freed) key during `'a`.
unsafe fn pkey<'a>(p: *const EvpPkey) -> Option<&'a EvpPkey> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { ffi::handle(p) }
}

/// Owned reference to a key (given back on `Drop`).
pub(crate) struct PkeyRef(NonNull<EvpPkey>);

impl PkeyRef {
    /// Takes a reference to `p`.
    ///
    /// # Safety
    ///
    /// `p`: null or valid key.
    unsafe fn take(p: *mut EvpPkey) -> Option<Self> {
        let nn = NonNull::new(p)?;
        // SAFETY: valid key (contract); the counter is atomic.
        unsafe { nn.as_ref() }.refs.fetch_add(1, Ordering::Relaxed);
        Some(Self(nn))
    }

    /// Key.
    fn get(&self) -> &EvpPkey {
        // SAFETY: (a) non-null; (b) key valid while the reference is
        // held; (c) immutable material, atomic counter.
        unsafe { self.0.as_ref() }
    }

    /// C pointer.
    fn as_ptr(&self) -> *mut EvpPkey {
        self.0.as_ptr()
    }
}

impl Clone for PkeyRef {
    fn clone(&self) -> Self {
        self.get().refs.fetch_add(1, Ordering::Relaxed);
        Self(self.0)
    }
}

impl Drop for PkeyRef {
    fn drop(&mut self) {
        // SAFETY: reference held (`PkeyRef` invariant).
        unsafe { release(self.0.as_ptr()) };
    }
}

/// Gives back a reference; frees the key on the last one.
///
/// # Safety
///
/// `p`: null or valid key of which the caller hands over a reference.
unsafe fn release(p: *mut EvpPkey) {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    let Some(k) = (unsafe { pkey(p) }) else {
        return;
    };
    if k.refs.fetch_sub(1, Ordering::AcqRel) == 1 {
        // SAFETY: last reference: no other access remains.
        unsafe { ffi::free(p) };
    }
}

// ---------------------------------------------------------------------------
// EVP_PKEY objects
// ---------------------------------------------------------------------------

/// `EVP_PKEY_new`: empty key.
#[unsafe(no_mangle)]
pub extern "C" fn EVP_PKEY_new() -> *mut EvpPkey {
    ffi::guard(core::ptr::null_mut(), || new_pkey(Key::Empty))
}

/// `EVP_PKEY_free`: gives back a reference.
///
/// # Safety
///
/// `pkey`: null or valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_free(pkey: *mut EvpPkey) {
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `release`.
    ffi::guard((), || unsafe { release(pkey) });
}

/// `EVP_PKEY_up_ref`.
///
/// # Safety
///
/// `pkey`: null or valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_up_ref(pkey: *mut EvpPkey) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `pkey`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        match unsafe { self::pkey(pkey) } {
            Some(k) => {
                k.refs.fetch_add(1, Ordering::Relaxed);
                1
            }
            None => 0,
        }
    })
}

/// Declares an integer key accessor.
macro_rules! pkey_getter {
    ($($(#[$d:meta])* $name:ident => |$k:ident| $e:expr, $empty:expr;)+) => {$(
        $(#[$d])*
        ///
        /// # Safety
        ///
        /// `pkey`: null or valid key.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(pkey: *const EvpPkey) -> c_int {
            ffi::guard(0, || {
                // SAFETY: (a) `pkey`: null (gives `None`) or a live object
                // handed out by this library (C contract), aligned by its
                // `Box`; (b) valid for the whole object; (c) shared borrow, no
                // write to it during the call.
                match unsafe { self::pkey(pkey) }.and_then(|p| p.key.sizes().zip(p.key.kind())) {
                    Some($k) => $e,
                    None => $empty,
                }
            })
        }
    )+};
}

/// `EVP_PKEY_get_id` (HMAC keys: `EVP_PKEY_HMAC`, with no size).
///
/// # Safety
///
/// `pkey`: null or valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_get_id(pkey: *const EvpPkey) -> c_int {
    ffi::guard(0, || {
        // SAFETY: contract forwarded.
        match unsafe { self::pkey(pkey) }.map(|p| (&*p.key, p.key.sizes())) {
            Some((Key::Hmac(_), _)) => lowlevel::NID_HMAC,
            Some((k, Some(_))) => k.kind().map_or(0, Kind::nid),
            _ => 0,
        }
    })
}

pkey_getter! {
    /// `EVP_PKEY_get_base_id`.
    EVP_PKEY_get_base_id => |k| k.1.nid().max(0), 0;
    /// `EVP_PKEY_get_bits` (empty key: `unknown bits`).
    EVP_PKEY_get_bits => |k| k.0.0, {
        raise!(lib::EVP, reason::EVP_UNKNOWN_BITS, c"EVP_PKEY_get_bits");
        0
    };
    /// `EVP_PKEY_get_security_bits`.
    EVP_PKEY_get_security_bits => |k| k.0.1, {
        raise!(lib::EVP, reason::EVP_UNKNOWN_SECURITY_BITS, c"EVP_PKEY_get_security_bits");
        0
    };
    /// `EVP_PKEY_get_size`: maximum size of a signature or of a
    /// shared secret.
    EVP_PKEY_get_size => |k| k.0.2, {
        raise!(lib::EVP, reason::EVP_UNKNOWN_MAX_SIZE, c"EVP_PKEY_get_size");
        0
    };
}

/// `EVP_PKEY_get0_type_name`.
///
/// # Safety
///
/// `pkey`: null or valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_get0_type_name(pkey: *const EvpPkey) -> *const c_char {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: (a) `pkey`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { self::pkey(pkey) }
            .and_then(|p| p.key.kind())
            .map_or(core::ptr::null(), |k| k.name().as_ptr())
    })
}

/// `EVP_PKEY_get0_description`.
///
/// # Safety
///
/// `pkey`: null or valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_get0_description(pkey: *const EvpPkey) -> *const c_char {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: (a) `pkey`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { self::pkey(pkey) }
            .and_then(|p| p.key.kind())
            .map_or(core::ptr::null(), |k| k.description().as_ptr())
    })
}

/// `EVP_PKEY_is_a`.
///
/// # Safety
///
/// `pkey`: null or valid key; `name`: null or valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_is_a(pkey: *const EvpPkey, name: *const c_char) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `pkey`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let k = unsafe { self::pkey(pkey) }.and_then(|p| p.key.kind());
        // SAFETY: valid or null C string (contract).
        let n = unsafe { ffi::cstr_utf8(name) };
        match (k, n) {
            (Some(k), Some(n)) => c_int::from(Kind::from_name(n) == Some(k)),
            _ => 0,
        }
    })
}

/// `EVP_PKEY_eq`: 1 equal, 0 different, -1 different types.
///
/// # Safety
///
/// `a`, `b`: null or valid keys.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_eq(a: *const EvpPkey, b: *const EvpPkey) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a) `a`, `b`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let (Some(a), Some(b)) = (unsafe { pkey(a) }, unsafe { pkey(b) }) else {
            return 0;
        };
        if a.key.kind() != b.key.kind() || a.key.kind().is_none() {
            raise!(lib::EVP, reason::EVP_DIFFERENT_KEY_TYPES, c"EVP_PKEY_eq");
            return -1;
        }
        if a.key.curve() != b.key.curve() {
            return 0;
        }
        c_int::from(a.key.public() == b.key.public())
    })
}

/// Error for a malformed raw key (`key setup failed`).
fn key_setup_failed() {
    raise!(lib::EVP, reason::EVP_KEY_SETUP_FAILED, c"new_raw_key_int");
}

/// Type of a key requested by name, with the explicit error for a type
/// that is proscribed or not provided yet.
fn kind_by_name(func: &CStr, n: &str) -> Option<Kind> {
    if let Some(k) = Kind::from_name(n) {
        return Some(k);
    }
    explain(func, n);
    None
}

/// Error for a refused key type (proscribed or unknown).
fn explain(func: &CStr, n: &str) {
    if let Err(e) = crypto_core::policy::check_name(n) {
        err::prohibited(func, n, &e);
    } else {
        err::fetch_unknown(func, n);
    }
}

/// Creates a raw key (private or public).
fn new_raw(kind: Option<Kind>, raw: Option<&[u8]>, private: bool) -> *mut EvpPkey {
    let (Some(kind), Some(raw)) = (kind, raw) else {
        return core::ptr::null_mut();
    };
    let Some((priv_len, pub_len)) = kind.raw_len() else {
        key_setup_failed();
        return core::ptr::null_mut();
    };
    let want = if private { priv_len } else { pub_len };
    if kind == Kind::Ed448 && !private && raw.len() > want {
        // OpenSSL (ED448): copy into the key buffer refused.
        raise!(
            lib::CRYPTO,
            reason::CRYPTO_TOO_SMALL_BUFFER,
            c"get_string_internal"
        );
    }
    if private && matches!(kind, Kind::MlDsa(_)) && raw.len() != want {
        raise!(
            lib::PROV,
            reason::PROV_INVALID_KEY_LENGTH,
            c"ml_dsa_key_fromdata",
            &format!(
                "Invalid {} private key length",
                kind.name().to_string_lossy()
            )
        );
    }
    let key = if raw.len() == want || kind.raw_variable() {
        if private {
            Key::from_private(kind, raw)
        } else {
            Key::from_public(kind, raw)
        }
    } else {
        None
    };
    match key {
        Some(k) => new_pkey(k),
        None => {
            key_setup_failed();
            core::ptr::null_mut()
        }
    }
}

/// Type of a NID, with the OpenSSL or policy error.
fn kind_by_nid(id: c_int, func: &CStr) -> Option<Kind> {
    if let Some(k) = Kind::from_nid(id) {
        return Some(k);
    }
    match id {
        lowlevel::NID_HKDF => return Some(Kind::Hkdf),
        lowlevel::NID_HMAC => return Some(Kind::Hmac),
        _ => {}
    }
    let name = match id {
        116 => "DSA",
        28 => "DH",
        920 => "DHX",
        1172 => "SM2",
        912 => "RSA-PSS",
        _ => {
            raise!(lib::OBJ, reason::OBJ_UNKNOWN_NID, c"OBJ_nid2obj");
            raise!(lib::EVP, reason::EVP_UNSUPPORTED_ALGORITHM, func);
            return None;
        }
    };
    explain(func, name);
    None
}

/// Declares the raw key constructors.
macro_rules! raw_ctors {
    ($($name:ident, $name_ex:ident => $private:expr;)+) => {$(
        #[doc = concat!("`", stringify!($name), "`.")]
        ///
        /// # Safety
        ///
        /// `key`: `len` readable bytes.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(
            id: c_int,
            _engine: *mut c_void,
            key: *const c_uchar,
            len: usize,
        ) -> *mut EvpPkey {
            ffi::guard(core::ptr::null_mut(), || {
                let kind = kind_by_nid(id, c"new_raw_key_int");
                // SAFETY: `len` readable bytes (contract).
                new_raw(kind, unsafe { ffi::bytes(key, len) }, $private)
            })
        }

        #[doc = concat!("`", stringify!($name_ex), "`.")]
        ///
        /// # Safety
        ///
        /// `keytype`: valid C string; `key`: `len` readable bytes.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name_ex(
            _libctx: *mut c_void,
            keytype: *const c_char,
            _propq: *const c_char,
            key: *const c_uchar,
            len: usize,
        ) -> *mut EvpPkey {
            ffi::guard(core::ptr::null_mut(), || {
                // SAFETY: valid or null C string (contract).
                let kind = unsafe { ffi::cstr_utf8(keytype) }
                    .and_then(|n| kind_by_name(c"new_raw_key_int", n));
                // SAFETY: `len` readable bytes (contract).
                new_raw(kind, unsafe { ffi::bytes(key, len) }, $private)
            })
        }
    )+};
}

raw_ctors! {
    EVP_PKEY_new_raw_private_key, EVP_PKEY_new_raw_private_key_ex => true;
    EVP_PKEY_new_raw_public_key, EVP_PKEY_new_raw_public_key_ex => false;
}

/// Copies `v` into `out` (`*len` bytes available); `out` null: size.
///
/// # Safety
///
/// `out`: null or `*len` writable bytes; `len`: writable.
unsafe fn give(v: &[u8], out: *mut c_uchar, len: *mut usize) -> c_int {
    if len.is_null() {
        return 0;
    }
    // SAFETY: `len` non-null, readable (contract).
    let cap = unsafe { len.read_unaligned() };
    // SAFETY: likewise, writable.
    unsafe { ffi::set(len, v.len()) };
    if out.is_null() {
        return 1;
    }
    if cap < v.len() {
        raise!(
            lib::CRYPTO,
            reason::CRYPTO_TOO_SMALL_BUFFER,
            c"get_string_internal"
        );
        return 0;
    }
    // SAFETY: `cap ≥ v.len()` writable bytes (contract).
    c_int::from(unsafe { ffi::write(out, v) })
}

/// `EVP_PKEY_get_raw_public_key`.
///
/// # Safety
///
/// `pkey`: valid key; `pub_`: null or `*len` bytes; `len`:
/// writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_get_raw_public_key(
    pkey: *const EvpPkey,
    pub_: *mut c_uchar,
    len: *mut usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `pkey`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        match unsafe { self::pkey(pkey) }.and_then(|p| p.key.raw_public()) {
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `give`.
            Some(v) => unsafe { give(&v, pub_, len) },
            None => 0,
        }
    })
}

/// `EVP_PKEY_get_raw_private_key`: 0 without an error for a public key.
///
/// # Safety
///
/// See [`EVP_PKEY_get_raw_public_key`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_get_raw_private_key(
    pkey: *const EvpPkey,
    priv_: *mut c_uchar,
    len: *mut usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `pkey`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        match unsafe { self::pkey(pkey) }.and_then(|p| p.key.raw_private()) {
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `give`.
            Some(v) => unsafe { give(v.expose_secret(), priv_, len) },
            None => 0,
        }
    })
}

/// `EVP_PKEY_get_octet_string_param`: `pub`, `priv`.
///
/// # Safety
///
/// `pkey`: valid key; `name`: valid C string; `buf`: null or
/// `max` bytes; `out_len`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_get_octet_string_param(
    pkey: *const EvpPkey,
    name: *const c_char,
    buf: *mut c_uchar,
    max: usize,
    out_len: *mut usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `pkey`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(k) = (unsafe { self::pkey(pkey) }) else {
            return 0;
        };
        // SAFETY: valid C string (contract).
        let v = match unsafe { ffi::cstr(name) } {
            Some(b"pub")
                if !matches!(
                    k.key.kind(),
                    Some(Kind::Rsa | Kind::RsaPss | Kind::Hybrid(_))
                ) =>
            {
                k.key.public().map(SecretBytes::from_vec)
            }
            Some(b"encoded-pub-key")
                if !matches!(
                    k.key.kind(),
                    Some(
                        Kind::Rsa
                            | Kind::RsaPss
                            | Kind::MlDsa(_)
                            | Kind::SlhDsa(_)
                            | Kind::FnDsa(_)
                            | Kind::Composite(_)
                    )
                ) =>
            {
                k.key.public().map(SecretBytes::from_vec)
            }
            Some(b"priv") => k.key.raw_private(),
            Some(b"seed") => k.key.seed(),
            _ => None,
        };
        let Some(v) = v else { return 0 };
        let mut cap = max;
        // SAFETY: `cap` local; `buf`: `max` bytes (contract).
        let r = unsafe { give(v.expose_secret(), buf, &mut cap) };
        // SAFETY: `out_len` null or writable (contract).
        unsafe { ffi::set(out_len, cap) };
        r
    })
}

/// `EVP_PKEY_get_int_param`: `bits`, `security-bits`, `max-size`.
///
/// # Safety
///
/// `pkey`: valid key; `name`: valid C string; `out`: writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_get_int_param(
    pkey: *const EvpPkey,
    name: *const c_char,
    out: *mut c_int,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `pkey`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let k = unsafe { self::pkey(pkey) };
        let Some((bits, sec, size)) = k.and_then(|p| p.key.sizes()) else {
            return 0;
        };
        // SAFETY: valid C string (contract).
        let v = match unsafe { ffi::cstr(name) } {
            Some(b"saltlen") => match k.and_then(|p| p.key.pss_restrict()) {
                Some(r) => c_int::try_from(r.salt).unwrap_or(c_int::MAX),
                None => return 0,
            },
            Some(b"bits") => bits,
            Some(b"security-bits") => sec,
            Some(b"max-size") => size,
            _ => return 0,
        };
        if out.is_null() {
            return 0;
        }
        // SAFETY: `out` non-null, writable (contract).
        unsafe { ffi::set(out, v) };
        1
    })
}

// ---------------------------------------------------------------------------
// EVP_PKEY_CTX contexts
// ---------------------------------------------------------------------------

/// Initialised operation.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    /// None.
    None,
    /// `EVP_PKEY_keygen_init`.
    Keygen,
    /// `EVP_PKEY_fromdata_init`.
    Fromdata,
    /// `EVP_PKEY_derive_init`.
    Derive,
    /// Signature (`EVP_DigestSignInit`).
    Sign,
    /// Verification (`EVP_DigestVerifyInit`).
    Verify,
    /// `EVP_PKEY_sign_init` (digest already computed).
    SignRaw,
    /// `EVP_PKEY_verify_init`.
    VerifyRaw,
    /// `EVP_PKEY_encrypt_init`.
    Encrypt,
    /// `EVP_PKEY_decrypt_init`.
    Decrypt,
    /// `EVP_PKEY_encapsulate_init`.
    Encaps,
    /// `EVP_PKEY_decapsulate_init`.
    Decaps,
    /// `EVP_PKEY_paramgen_init`.
    Paramgen,
}

/// Context (`EVP_PKEY_CTX`).
#[derive(Clone)]
pub struct EvpPkeyCtx {
    /// Key type.
    kind: Kind,
    /// Key (context created from a key).
    pkey: Option<PkeyRef>,
    /// Peer key (key agreement).
    peer: Option<PkeyRef>,
    /// Operation.
    op: Op,
    /// Curve (EC: key or `group`).
    group: Option<EcCurve>,
    /// Digest expected by `EVP_PKEY_sign` / `verify`
    /// (`EVP_PKEY_CTX_set_signature_md`).
    md: Option<DigestAlgorithm>,
    /// RSA: key size to generate.
    rsa_bits: usize,
    /// RSA: public exponent to generate (big-endian).
    rsa_e: Vec<u8>,
    /// RSA: padding (`RSA_*_PADDING`).
    padding: c_int,
    /// RSA-PSS: salt length (`None`: OpenSSL default).
    saltlen: Option<c_int>,
    /// RSA: MGF1 digest (default: that of the message / of OAEP).
    mgf1: Option<DigestAlgorithm>,
    /// RSA-OAEP: digest (OpenSSL default: SHA-1, refused).
    oaep_md: Option<DigestAlgorithm>,
    /// RSA-OAEP: label.
    oaep_label: Vec<u8>,
    /// Post-quantum generation seed (`seed` parameter).
    seed: Option<SeedBuf>,
    /// RSA-PSS: restrictions of the key to generate.
    pss_gen: PssGen,
    /// HKDF parameters (`EVP_PKEY_CTX_set_hkdf_*`).
    hkdf: lowlevel::HkdfParams,
}

/// Restrictions requested for an RSA-PSS key to generate
/// (`EVP_PKEY_CTX_set_rsa_pss_keygen_*`).
#[derive(Clone, Copy, Default)]
struct PssGen {
    /// Digest.
    digest: Option<DigestAlgorithm>,
    /// MGF1 digest.
    mgf1: Option<DigestAlgorithm>,
    /// Sel minimal.
    salt: Option<usize>,
    /// A requested restriction was refused: so is the generation
    /// (otherwise the key would be generated without the intended restriction).
    refused: bool,
}

impl PssGen {
    /// Kind of the key: unrestricted if nothing is requested; otherwise
    /// the digest must be given (the RFC 4055 default, SHA-1, is
    /// refused, §1.11).
    fn pss(self, func: &CStr) -> Option<Pss> {
        if self.refused {
            raise!(
                lib::EVP,
                reason::UNSUPPORTED,
                func,
                "an RSA-PSS key restriction was refused earlier on this context; no key is generated"
            );
            return None;
        }
        if self.digest.is_none() && self.mgf1.is_none() && self.salt.is_none() {
            return Some(Pss::Any);
        }
        let Some(digest) = self.digest else {
            let e = crypto_core::policy::check_name("SHA1")
                .err()
                .unwrap_or(crypto_core::Error::InvalidParameter);
            err::prohibited(
                func,
                "RSA-PSS restriction without a digest (RFC 4055 default)",
                &e,
            );
            return None;
        };
        Some(Pss::Restricted(PssRestrict {
            digest,
            mgf1: self.mgf1,
            salt: self.salt.unwrap_or(20),
        }))
    }
}

/// Copyable secret seed (copy wiped, like the original).
struct SeedBuf(SecretBytes);

impl Clone for SeedBuf {
    fn clone(&self) -> Self {
        Self(self.0.duplicate())
    }
}

impl EvpPkeyCtx {
    /// Context of a type.
    fn new(kind: Kind, pkey: Option<PkeyRef>) -> Self {
        let group = pkey.as_ref().and_then(|k| k.get().key.curve());
        Self {
            kind,
            pkey,
            peer: None,
            op: Op::None,
            group,
            md: None,
            rsa_bits: 2048,
            rsa_e: vec![1, 0, 1],
            padding: RSA_PKCS1_PADDING,
            saltlen: None,
            mgf1: None,
            oaep_md: None,
            oaep_label: Vec::new(),
            seed: None,
            pss_gen: PssGen::default(),
            hkdf: lowlevel::HkdfParams::default(),
        }
        .with_pss_defaults()
    }

    /// RSA-PSS: PSS padding and, for a restricted key, imposed digest,
    /// MGF1 and salt (OpenSSL's `rsa_signverify_init`).
    fn with_pss_defaults(mut self) -> Self {
        if self.kind == Kind::RsaPss {
            self.padding = RSA_PKCS1_PSS_PADDING;
            if let Some(r) = self.pss_restrict() {
                self.md = Some(r.digest);
                self.mgf1 = Some(r.mgf1());
                self.saltlen = c_int::try_from(r.salt).ok();
            }
        }
        self
    }

    /// RSA-PSS restrictions of the context's key.
    fn pss_restrict(&self) -> Option<PssRestrict> {
        self.pkey.as_ref().and_then(|k| k.get().key.pss_restrict())
    }
}

/// Digest imposed by a restricted RSA-PSS key: `digest not
/// allowed` (refusal) if `md` differs from it.
fn pss_digest_allowed(r: Option<PssRestrict>, md: DigestAlgorithm, mgf1: bool) -> bool {
    let Some(r) = r else { return true };
    let want = if mgf1 { r.mgf1() } else { r.digest };
    if want == md {
        return true;
    }
    raise!(
        lib::PROV,
        reason::PROV_DIGEST_NOT_ALLOWED,
        c"rsa_check_padding"
    );
    false
}

/// Context from a C pointer.
///
/// # Safety
///
/// `p`: null or valid context, with no other access during `'a`.
unsafe fn ctx_mut<'a>(p: *mut EvpPkeyCtx) -> Option<&'a mut EvpPkeyCtx> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    unsafe { ffi::handle_mut(p) }
}

/// Context of a key (reference taken).
///
/// # Safety
///
/// `pkey`: null or valid key.
unsafe fn ctx_for(pkey: *mut EvpPkey) -> Option<EvpPkeyCtx> {
    // SAFETY: (a)–(b) `pkey`: null or allocated by the matching constructor and
    // not yet freed (C contract); (c) ownership handed over, not used
    // afterwards.
    let r = unsafe { PkeyRef::take(pkey) }?;
    let kind = r.get().key.kind()?;
    Some(EvpPkeyCtx::new(kind, Some(r)))
}

/// `EVP_PKEY_CTX_new`.
///
/// # Safety
///
/// `pkey`: null or valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_CTX_new(pkey: *mut EvpPkey, _e: *mut c_void) -> *mut EvpPkeyCtx {
    ffi::guard(core::ptr::null_mut(), || {
        if pkey.is_null() {
            raise!(lib::EVP, reason::EVP_UNSUPPORTED_ALGORITHM, c"int_ctx_new");
            return core::ptr::null_mut();
        }
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `ctx_for`.
        unsafe { ctx_for(pkey) }.map_or(core::ptr::null_mut(), ffi::into_raw)
    })
}

/// `EVP_PKEY_CTX_new_from_pkey`.
///
/// # Safety
///
/// `pkey`: null or valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_CTX_new_from_pkey(
    _libctx: *mut c_void,
    pkey: *mut EvpPkey,
    _propq: *const c_char,
) -> *mut EvpPkeyCtx {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `EVP_PKEY_CTX_new`.
        unsafe { EVP_PKEY_CTX_new(pkey, core::ptr::null_mut()) }
    })
}

/// `EVP_PKEY_CTX_new_id`.
#[unsafe(no_mangle)]
pub extern "C" fn EVP_PKEY_CTX_new_id(id: c_int, _e: *mut c_void) -> *mut EvpPkeyCtx {
    ffi::guard(core::ptr::null_mut(), || {
        kind_by_nid(id, c"int_ctx_new").map_or(core::ptr::null_mut(), |k| {
            ffi::into_raw(EvpPkeyCtx::new(k, None))
        })
    })
}

/// `EVP_PKEY_CTX_new_from_name`.
///
/// # Safety
///
/// `name`: null or valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_CTX_new_from_name(
    _libctx: *mut c_void,
    name: *const c_char,
    _propq: *const c_char,
) -> *mut EvpPkeyCtx {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: valid or null C string (contract).
        let Some(n) = (unsafe { ffi::cstr_utf8(name) }) else {
            return core::ptr::null_mut();
        };
        kind_by_name(c"inner_evp_generic_fetch", n).map_or(core::ptr::null_mut(), |k| {
            ffi::into_raw(EvpPkeyCtx::new(k, None))
        })
    })
}

/// `EVP_PKEY_CTX_free`.
///
/// # Safety
///
/// `ctx`: null or valid context, not freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_CTX_free(ctx: *mut EvpPkeyCtx) {
    // SAFETY: (a)–(b) `ctx`: null or allocated by the matching constructor and
    // not yet freed (C contract); (c) ownership handed over, not used
    // afterwards.
    ffi::guard((), || unsafe { ffi::free(ctx) });
}

/// `EVP_PKEY_CTX_dup`.
///
/// # Safety
///
/// `ctx`: null or valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_CTX_dup(ctx: *const EvpPkeyCtx) -> *mut EvpPkeyCtx {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ffi::handle(ctx) }.map_or(core::ptr::null_mut(), |c| ffi::into_raw(c.clone()))
    })
}

/// `EVP_PKEY_CTX_get0_pkey`.
///
/// # Safety
///
/// `ctx`: null or valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_CTX_get0_pkey(ctx: *mut EvpPkeyCtx) -> *mut EvpPkey {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `ctx.cast_const()`: null (gives `None`) or a live object
        // handed out by this library (C contract), aligned by its `Box`; (b)
        // valid for the whole object; (c) shared borrow, no write to it during
        // the call.
        unsafe { ffi::handle(ctx.cast_const()) }
            .and_then(|c| c.pkey.as_ref())
            .map_or(core::ptr::null_mut(), PkeyRef::as_ptr)
    })
}

/// `EVP_PKEY_CTX_get0_peerkey`.
///
/// # Safety
///
/// `ctx`: null or valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_CTX_get0_peerkey(ctx: *mut EvpPkeyCtx) -> *mut EvpPkey {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `ctx.cast_const()`: null (gives `None`) or a live object
        // handed out by this library (C contract), aligned by its `Box`; (b)
        // valid for the whole object; (c) shared borrow, no write to it during
        // the call.
        unsafe { ffi::handle(ctx.cast_const()) }
            .and_then(|c| c.peer.as_ref())
            .map_or(core::ptr::null_mut(), PkeyRef::as_ptr)
    })
}

/// Declares the simple `*_init` functions.
macro_rules! init_fns {
    ($($name:ident => $op:expr;)+) => {$(
        #[doc = concat!("`", stringify!($name), "`.")]
        ///
        /// # Safety
        ///
        /// `ctx`: null or valid context.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(ctx: *mut EvpPkeyCtx) -> c_int {
            ffi::guard(0, || {
                // SAFETY: (a) `ctx`: null (gives `None`) or a live object
                // handed out by this library (C contract), aligned by its
                // `Box`; (b) valid for the whole object; (c) exclusive borrow
                // for the call (the C API forbids concurrent use of one
                // object).
                match unsafe { ctx_mut(ctx) } {
                    Some(c) => {
                        if $op == Op::Derive
                            && c.kind != Kind::Hkdf
                            && (!c.kind.can_derive() || c.pkey.is_none())
                        {
                            raise!(
                                lib::EVP,
                                reason::EVP_OPERATION_NOT_SUPPORTED_FOR_KEYTYPE,
                                c"EVP_PKEY_derive_init_ex"
                            );
                            return -2;
                        }
                        c.op = $op;
                        c.peer = None;
                        1
                    }
                    None => 0,
                }
            })
        }
    )+};
}

init_fns! {
    EVP_PKEY_keygen_init => Op::Keygen;
    EVP_PKEY_fromdata_init => Op::Fromdata;
    EVP_PKEY_derive_init => Op::Derive;
}

/// `EVP_PKEY_derive_init_ex` (parameters ignored: none for X25519/X448).
///
/// # Safety
///
/// `ctx`: null or valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_derive_init_ex(
    ctx: *mut EvpPkeyCtx,
    _params: *const OsslParam,
) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `EVP_PKEY_derive_init`.
        unsafe { EVP_PKEY_derive_init(ctx) }
    })
}

/// "Operation not initialised" error (-1, like OpenSSL).
fn not_initialized(func: &CStr) -> c_int {
    raise!(lib::EVP, reason::EVP_OPERATION_NOT_INITIALIZED, func);
    -1
}

/// Returns a fresh key in `*ppkey` (which must be null).
///
/// # Safety
///
/// `ppkey`: writable.
unsafe fn hand_out(ppkey: *mut *mut EvpPkey, key: Key, func: &CStr) -> c_int {
    if ppkey.is_null() {
        raise!(lib::EVP, reason::PASSED_NULL_PARAMETER, func);
        return -1;
    }
    // SAFETY: `ppkey` non-null, readable (contract).
    if !unsafe { ppkey.read_unaligned() }.is_null() {
        raise!(
            lib::EVP,
            reason::PASSED_INVALID_ARGUMENT,
            func,
            "OpenTLS keys are immutable: pass a pointer to NULL to receive a new EVP_PKEY"
        );
        return 0;
    }
    // SAFETY: `ppkey` writable (contract).
    unsafe { ffi::set(ppkey, new_pkey(key)) };
    1
}

/// `EVP_PKEY_keygen` / `EVP_PKEY_generate`.
///
/// # Safety
///
/// `ctx`: valid context; `ppkey`: writable, `*ppkey` null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_generate(
    ctx: *mut EvpPkeyCtx,
    ppkey: *mut *mut EvpPkey,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ctx_mut(ctx) }) else {
            return -1;
        };
        if c.op != Op::Keygen {
            return not_initialized(c"EVP_PKEY_generate");
        }
        if c.kind == Kind::Ec && c.group.is_none() {
            raise!(
                lib::EVP,
                reason::EVP_PROVIDER_KEYMGMT_FAILURE,
                c"evp_keymgmt_gen",
                "EC key generation:OpenSSL EC implementation"
            );
            return 0;
        }
        let pss = if c.kind == Kind::RsaPss {
            let Some(p) = c.pss_gen.pss(c"rsa_pss_gen") else {
                return 0;
            };
            Some(p)
        } else {
            None
        };
        let key = match c.seed.as_ref() {
            Some(sd) => Key::from_seed(c.kind, sd.0.expose_secret()),
            None => Key::generate(c.kind, c.group, (c.rsa_bits, &c.rsa_e)),
        };
        let key = match (key, pss) {
            (Some(Key::Rsa { sk, pk, .. }), Some(pss)) => Some(Key::Rsa { sk, pk, pss }),
            (k, _) => k,
        };
        let Some(key) = key else {
            raise!(lib::EVP, reason::EVP_GENERATE_ERROR, c"EVP_PKEY_generate");
            return 0;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `hand_out`.
        unsafe { hand_out(ppkey, key, c"EVP_PKEY_generate") }
    })
}

/// `EVP_PKEY_keygen`.
///
/// # Safety
///
/// See [`EVP_PKEY_generate`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_keygen(ctx: *mut EvpPkeyCtx, ppkey: *mut *mut EvpPkey) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `EVP_PKEY_generate`.
        unsafe { EVP_PKEY_generate(ctx, ppkey) }
    })
}

/// `EVP_PKEY_fromdata`: parameters `priv` (the public key is derived
/// from it and must match if `pub` is also given) or `pub`.
///
/// # Safety
///
/// `ctx`: valid context; `ppkey`: writable, `*ppkey` null;
/// `params`: terminated array.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_fromdata(
    ctx: *mut EvpPkeyCtx,
    ppkey: *mut *mut EvpPkey,
    _selection: c_int,
    params: *const OsslParam,
) -> c_int {
    const FUNC: &CStr = c"EVP_PKEY_fromdata";
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ctx_mut(ctx) }) else {
            return -1;
        };
        if c.op != Op::Fromdata {
            raise!(
                lib::EVP,
                reason::EVP_OPERATION_NOT_SUPPORTED_FOR_KEYTYPE,
                FUNC
            );
            return -2;
        }
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `parse`.
        let Some(list) = (unsafe { params::parse(params) }) else {
            return 0;
        };
        let get = |k: &[u8]| {
            list.iter()
                .find(|p| p.key == k)
                .and_then(|p| p.octets().flatten())
        };
        if c.kind == Kind::Ec {
            let group = list
                .iter()
                .find(|p| p.key == b"group")
                .and_then(params::Param::utf8)
                .map_or(c.group, |n| curve_by_name(n, FUNC));
            let Some(curve) = group else {
                key_setup_failed();
                return 0;
            };
            let d = list
                .iter()
                .find(|p| p.key == b"priv")
                .and_then(params::Param::uint_be);
            let Ok(key) = Key::from_ec(
                curve,
                d.as_ref().map(SecretBytes::expose_secret),
                get(b"pub"),
            ) else {
                raise!(
                    lib::EC,
                    reason::EC_POINT_IS_NOT_ON_CURVE,
                    c"EC_POINT_set_affine_coordinates"
                );
                return 0;
            };
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `hand_out`.
            return unsafe { hand_out(ppkey, key, FUNC) };
        }
        // `seed` on import: ML-KEM and ML-DSA only (like OpenSSL;
        // SLH-DSA takes it at generation).
        if matches!(c.kind, Kind::MlKem(_) | Kind::MlDsa(_))
            && let Some(seed) = get(b"seed")
        {
            {
                let Some(key) = Key::from_seed(c.kind, seed) else {
                    key_setup_failed();
                    return 0;
                };
                // SAFETY: (a)–(c) the pointer arguments come unchanged from
                // this function's caller: its `# Safety` contract (pointers
                // null or valid for their lengths, exclusive access for the
                // call) covers that of `hand_out`.
                return unsafe { hand_out(ppkey, key, FUNC) };
            }
        }
        if c.kind.is_rsa() {
            let big = |k: &[u8]| {
                list.iter()
                    .find(|p| p.key == k)
                    .and_then(params::Param::uint_be)
            };
            let names: [&[u8]; 8] = [
                b"n",
                b"e",
                b"d",
                b"rsa-factor1",
                b"rsa-factor2",
                b"rsa-exponent1",
                b"rsa-exponent2",
                b"rsa-coefficient1",
            ];
            let vals: Vec<Option<SecretBytes>> = names.iter().map(|n| big(n)).collect();
            let v = |i: usize| {
                vals.get(i)
                    .and_then(Option::as_ref)
                    .map(SecretBytes::expose_secret)
            };
            let parts = RsaParts {
                n: v(0),
                e: v(1),
                d: v(2),
                p: v(3),
                q: v(4),
                dp: v(5),
                dq: v(6),
                qinv: v(7),
            };
            let mut wanted = PssGen::default();
            if c.kind == Kind::RsaPss {
                for p in &list {
                    match p.key {
                        b"digest" | b"mgf1-digest" => {
                            let Some(a) = p.utf8().and_then(|n| pss_digest_by_name(n, FUNC)) else {
                                return 0;
                            };
                            if p.key == b"digest" {
                                wanted.digest = Some(a);
                            } else {
                                wanted.mgf1 = Some(a);
                            }
                        }
                        b"saltlen" => wanted.salt = p.as_usize(),
                        _ => {}
                    }
                }
            }
            let pss = if c.kind == Kind::RsaPss {
                let Some(p) = wanted.pss(FUNC) else { return 0 };
                p
            } else {
                Pss::No
            };
            match Key::from_rsa(&parts) {
                Ok(Key::Rsa { sk, pk, .. }) => {
                    let key = Key::Rsa { sk, pk, pss };
                    // SAFETY: (a)–(c) the pointer arguments come unchanged from
                    // this function's caller: its `# Safety` contract (pointers
                    // null or valid for their lengths, exclusive access for the
                    // call) covers that of `hand_out`.
                    return unsafe { hand_out(ppkey, key, FUNC) };
                }
                // SAFETY: (a)–(c) the pointer arguments come unchanged from
                // this function's caller: its `# Safety` contract (pointers
                // null or valid for their lengths, exclusive access for the
                // call) covers that of `hand_out`.
                Ok(key) => return unsafe { hand_out(ppkey, key, FUNC) },
                Err(e @ crypto_core::Error::Prohibited { .. }) => {
                    err::prohibited(FUNC, "RSA < 2048 bits", &e);
                    return 0;
                }
                Err(_) => {
                    key_setup_failed();
                    return 0;
                }
            }
        }
        let public = get(b"pub").or_else(|| {
            // OpenSSL's LMS example imports `encoded-pub-key` (XDR).
            if c.kind.is_hash_based() {
                get(b"encoded-pub-key")
            } else {
                None
            }
        });
        let key = match (get(b"priv"), public) {
            (Some(sk), pk) => Key::from_private(c.kind, sk)
                .filter(|k| pk.is_none_or(|pk| k.public().as_deref() == Some(pk))),
            (None, Some(pk)) => Key::from_public(c.kind, pk),
            (None, None) => None,
        };
        let Some(key) = key else {
            key_setup_failed();
            return 0;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `hand_out`.
        unsafe { hand_out(ppkey, key, FUNC) }
    })
}

/// `EVP_PKEY_derive_set_peer_ex` (`validate` ignored: invalid points
/// are refused at derivation).
///
/// # Safety
///
/// `ctx`: valid context; `peer`: null or valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_derive_set_peer_ex(
    ctx: *mut EvpPkeyCtx,
    peer: *mut EvpPkey,
    _validate: c_int,
) -> c_int {
    const FUNC: &CStr = c"EVP_PKEY_derive_set_peer_ex";
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ctx_mut(ctx) }) else {
            return -1;
        };
        if c.op != Op::Derive {
            return not_initialized(FUNC);
        }
        // SAFETY: (a)–(b) `peer`: null or allocated by the matching constructor
        // and not yet freed (C contract); (c) ownership handed over, not used
        // afterwards.
        let Some(r) = (unsafe { PkeyRef::take(peer) }) else {
            raise!(lib::EVP, reason::PASSED_NULL_PARAMETER, FUNC);
            return -1;
        };
        if r.get().key.kind() != Some(c.kind) {
            raise!(lib::EVP, reason::INTERNAL_ERROR, FUNC);
            return -1;
        }
        if c.kind == Kind::Ec && r.get().key.curve() != c.group {
            raise!(
                lib::PROV,
                reason::PROV_MISMATCHING_DOMAIN_PARAMETERS,
                c"ecdh_match_params"
            );
            return 0;
        }
        c.peer = Some(r);
        1
    })
}

/// `EVP_PKEY_derive_set_peer`.
///
/// # Safety
///
/// See [`EVP_PKEY_derive_set_peer_ex`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_derive_set_peer(
    ctx: *mut EvpPkeyCtx,
    peer: *mut EvpPkey,
) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `EVP_PKEY_derive_set_peer_ex`.
        unsafe { EVP_PKEY_derive_set_peer_ex(ctx, peer, 1) }
    })
}

/// `EVP_PKEY_derive`: X25519 / X448 secret; `key` null: size.
///
/// # Safety
///
/// `ctx`: valid context; `key`: null or `*keylen` bytes;
/// `keylen`: writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_derive(
    ctx: *mut EvpPkeyCtx,
    key: *mut c_uchar,
    keylen: *mut usize,
) -> c_int {
    const FUNC: &CStr = c"ossl_ecx_compute_key";
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ctx_mut(ctx) }) else {
            return -1;
        };
        if c.op != Op::Derive {
            return not_initialized(c"EVP_PKEY_derive");
        }
        if keylen.is_null() {
            raise!(lib::EVP, reason::PASSED_NULL_PARAMETER, c"EVP_PKEY_derive");
            return 0;
        }
        if c.kind == Kind::Hkdf {
            // SAFETY: `key`: null or `*keylen` writable bytes; `keylen`
            // non-null (contract).
            return unsafe { lowlevel::hkdf_derive(c, key, keylen) };
        }
        let n = match (c.kind.raw_len(), c.group) {
            (Some((l, _)), _) => l,
            (None, Some(curve)) => curve.field_len(),
            (None, None) => 0,
        };
        if key.is_null() {
            // SAFETY: `keylen` non-null, writable (contract).
            unsafe { ffi::set(keylen, n) };
            return 1;
        }
        // SAFETY: `keylen` non-null, readable (contract).
        let cap = unsafe { keylen.read_unaligned() };
        // ECDH (like OpenSSL): secret truncated to the buffer size.
        let n = if c.kind == Kind::Ec { n.min(cap) } else { n };
        if cap < n {
            raise!(lib::PROV, reason::PROV_OUTPUT_BUFFER_TOO_SMALL, FUNC);
            return 0;
        }
        let (Some(own), Some(peer)) = (c.pkey.as_ref(), c.peer.as_ref()) else {
            raise!(lib::EVP, reason::EVP_NO_KEY_SET, c"EVP_PKEY_derive");
            return 0;
        };
        let secret = match (&*own.get().key, &*peer.get().key) {
            (Key::X25519 { sk: Some(sk), .. }, Key::X25519 { pk, .. }) => sk
                .diffie_hellman(pk)
                .ok()
                .map(|s| SecretBytes::from_slice(s.expose_secret())),
            (Key::X448 { sk: Some(sk), .. }, Key::X448 { pk, .. }) => sk
                .diffie_hellman(pk)
                .ok()
                .map(|s| SecretBytes::from_slice(s.expose_secret())),
            (Key::Ec { sk: Some(sk), .. }, Key::Ec { pk, .. }) => sk.ecdh(pk).ok(),
            _ => None,
        };
        let Some(secret) = secret else {
            raise!(lib::PROV, reason::PROV_FAILED_DURING_DERIVATION, FUNC);
            return 0;
        };
        let out = secret.expose_secret().get(..n).unwrap_or(&[]);
        // SAFETY: `keylen` writable; `key`: `n` bytes (checked).
        unsafe { ffi::set(keylen, out.len()) };
        // SAFETY: (a) `key`: nullness tested by `ffi::write`, alignment 1; (b)
        // writable over the length written (C contract); (c) the source is an
        // internal buffer: no overlap.
        c_int::from(unsafe { ffi::write(key, out) })
    })
}

// ---------------------------------------------------------------------------
// Signature: EVP_DigestSign* / EVP_DigestVerify*
// ---------------------------------------------------------------------------

/// Signature state carried by an `EVP_MD_CTX`.
#[derive(Clone)]
pub(crate) struct SigState {
    /// Key context returned to the caller (`*pctx`), owned by the
    /// `EVP_MD_CTX`.
    pctx: Box<EvpPkeyCtx>,
    /// Signing (otherwise verification).
    sign: bool,
    /// EdDSA: one-shot operation already done (not replayable).
    done: bool,
    /// Ed448 context (`context-string`).
    context: Vec<u8>,
    /// ECDSA: message digest.
    md: Option<DigestAlgorithm>,
    /// ECDSA: running digest (`EVP_DigestSignUpdate`).
    hasher: Option<Hasher>,
    /// ECDSA: deterministic nonce (RFC 6979, parameter `nonce-type` = 1).
    deterministic: bool,
    /// HMAC key (`EVP_PKEY_new_mac_key`): running MAC.
    mac: Option<lowlevel::MacState>,
}

/// Digest requested from `EVP_DigestSignInit*`.
#[derive(Clone, Copy)]
enum MdChoice {
    /// `EVP_MD` object (null: algorithm default).
    Object(*const crate::digest::EvpMd),
    /// Name (`_ex`).
    Name(*const c_char),
}

/// Resolves the digest of an ECDSA signature (SHA-256 by default), with
/// the OpenSSL or policy errors.
///
/// # Safety
///
/// `md`: valid or null `EVP_MD` object, valid or null C name.
unsafe fn ecdsa_md(md: MdChoice) -> Option<DigestAlgorithm> {
    let alg = match md {
        MdChoice::Object(p) if p.is_null() => return Some(DigestAlgorithm::Sha256),
        MdChoice::Object(p) => crate::digest::algorithm(p),
        MdChoice::Name(n) => {
            // SAFETY: valid or null C string (contract).
            let Some(name) = (unsafe { ffi::cstr_utf8(n) }) else {
                return Some(DigestAlgorithm::Sha256);
            };
            match DigestAlgorithm::from_name(name) {
                Ok(a) if a.is_xof() => {
                    raise!(
                        lib::PROV,
                        reason::PROV_INVALID_DIGEST,
                        c"ecdsa_setup_md",
                        &format!("{name} has invalid md size 0")
                    );
                    return None;
                }
                Ok(a) => Some(a),
                Err(e @ crypto_core::Error::Prohibited { .. }) => {
                    err::prohibited(c"do_sigver_init", name, &e);
                    return None;
                }
                Err(_) => {
                    err::fetch_unknown(c"inner_evp_generic_fetch", name);
                    return None;
                }
            }
        }
    };
    if alg.is_none() {
        raise!(lib::EVP, reason::EVP_INVALID_DIGEST, c"do_sigver_init");
    }
    alg
}

/// Prepares `EVP_DigestSignInit*` / `EVP_DigestVerifyInit*`.
///
/// # Safety
///
/// `mctx`: valid context; `pctx`: null or writable; `md`: see
/// [`ecdsa_md`]; `pkey`: null or valid key; `params`: terminated array
/// or null.
unsafe fn sigver_init(
    mctx: *mut crate::digest::EvpMdCtx,
    pctx: *mut *mut EvpPkeyCtx,
    md: MdChoice,
    pkey: *mut EvpPkey,
    params: *const OsslParam,
    sign: bool,
) -> c_int {
    // SAFETY: (a) `mctx`: null (gives `None`) or a live object handed out by
    // this library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    let Some(m) = (unsafe { ffi::handle_mut(mctx) }) else {
        return 0;
    };
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `ctx_for`.
    let Some(mut c) = (unsafe { ctx_for(pkey) }) else {
        raise!(lib::EVP, reason::EVP_NO_KEY_SET, c"do_sigver_init");
        return 0;
    };
    let kname = c.kind.name().to_string_lossy();
    if c.kind == Kind::Hmac && sign {
        let md = match md {
            MdChoice::Object(p) if p.is_null() => None,
            // SAFETY: contract forwarded.
            _ => match unsafe { ecdsa_md(md) } {
                Some(a) => Some(a),
                None => return 0,
            },
        };
        let Some(mac) = lowlevel::hmac_state(&c, md) else {
            return 0;
        };
        c.op = Op::Sign;
        let st = SigState {
            pctx: Box::new(c),
            sign,
            done: false,
            context: Vec::new(),
            md,
            hasher: None,
            deterministic: false,
            mac: Some(mac),
        };
        m.reset_for_signature(st);
        if !pctx.is_null() {
            let p = m.signature_mut().map_or(core::ptr::null_mut(), |s| {
                core::ptr::from_mut(s.pctx.as_mut())
            });
            // SAFETY: `pctx` non-null, writable (contract).
            unsafe { ffi::set(pctx, p) };
        }
        return 1;
    }
    if !c.kind.is_signature() {
        let what = if sign {
            "digest_sign_init"
        } else {
            "digest_verify_init"
        };
        raise!(
            lib::EVP,
            reason::EVP_OPERATION_NOT_SUPPORTED_FOR_KEYTYPE,
            c"do_sigver_init",
            &format!("{kname} {what}")
        );
        return 0;
    }
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `parse`.
    let Some(list) = (unsafe { params::parse(params) }) else {
        return 0;
    };
    let mut st = SigState {
        pctx: Box::new(c.clone()),
        sign,
        done: false,
        context: Vec::new(),
        md: None,
        hasher: None,
        deterministic: false,
        mac: None,
    };
    if c.kind == Kind::Ec || c.kind.is_rsa() {
        let explicit = match md {
            MdChoice::Object(p) => !p.is_null(),
            MdChoice::Name(n) => !n.is_null(),
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `ecdsa_md`.
        let Some(mut alg) = (unsafe { ecdsa_md(md) }) else {
            return 0;
        };
        if let Some(r) = c.pss_restrict() {
            if !explicit {
                alg = r.digest;
            } else if !pss_digest_allowed(Some(r), alg, false) {
                return 0;
            }
        }
        for p in &list {
            if p.key == b"nonce-type" {
                st.deterministic = p.as_usize() == Some(1);
            }
        }
        st.md = Some(alg);
        st.hasher = Some(Hasher::new(alg));
    } else if matches!(
        c.kind,
        Kind::MlDsa(_)
            | Kind::SlhDsa(_)
            | Kind::FnDsa(_)
            | Kind::Composite(_)
            | Kind::Lms
            | Kind::Xmss
            | Kind::XmssMt
    ) {
        let (func, fam) = match c.kind {
            Kind::MlDsa(_) => (c"ml_dsa_digest_signverify_init", "ML-DSA"),
            Kind::SlhDsa(_) => (c"slh_dsa_digest_signverify_init", "SLH-DSA"),
            Kind::FnDsa(_) => (c"fn_dsa_digest_signverify_init", "FN-DSA"),
            Kind::Composite(_) => (c"composite_digest_signverify_init", "composite ML-DSA"),
            Kind::Lms => (c"lms_digest_verify_init", "LMS"),
            Kind::Xmss => (c"xmss_digest_verify_init", "XMSS"),
            _ => (c"xmssmt_digest_verify_init", "XMSS^MT"),
        };
        // Stateful hash-based signatures: verification only (decisions.md
        // §1.35), as OpenSSL's LMS.
        if sign && c.kind.is_hash_based() {
            raise!(
                lib::EVP,
                reason::EVP_OPERATION_NOT_SUPPORTED_FOR_KEYTYPE,
                c"do_sigver_init",
                &format!("{fam} digest_sign_init")
            );
            return 0;
        }
        // FN-DSA and the hash-based types take no context string.
        let takes_context = matches!(
            c.kind,
            Kind::MlDsa(_) | Kind::SlhDsa(_) | Kind::Composite(_)
        );
        let has_md = match md {
            MdChoice::Object(p) => !p.is_null(),
            MdChoice::Name(n) => !n.is_null(),
        };
        if has_md {
            raise!(
                lib::PROV,
                reason::PROV_INVALID_DIGEST,
                func,
                &format!("Explicit digest not supported for {fam} operations")
            );
            return 0;
        }
        for p in &list {
            match p.key {
                b"context-string" => {
                    let Some(v) = p.octets() else { return 0 };
                    let v = v.unwrap_or(&[]);
                    if v.len() > 255 || (!takes_context && !v.is_empty()) {
                        raise!(lib::PROV, reason::PASSED_INVALID_ARGUMENT, func);
                        return 0;
                    }
                    st.context = v.to_vec();
                }
                b"deterministic" => st.deterministic = p.as_usize().is_some_and(|v| v != 0),
                _ => {}
            }
        }
        if sign
            && c.pkey
                .as_ref()
                .and_then(|k| k.get().key.private())
                .is_none()
        {
            raise!(lib::PROV, reason::PROV_NOT_A_PRIVATE_KEY, func);
            return 0;
        }
    } else {
        let func = if c.kind == Kind::Ed25519 {
            c"ed25519_digest_signverify_init"
        } else {
            c"ed448_digest_signverify_init"
        };
        let has_md = match md {
            MdChoice::Object(p) => !p.is_null(),
            MdChoice::Name(n) => !n.is_null(),
        };
        if has_md {
            raise!(
                lib::PROV,
                reason::PROV_INVALID_DIGEST,
                func,
                "Explicit digest not allowed with EdDSA operations"
            );
            return 0;
        }
        for p in &list {
            match p.key {
                b"instance" => {
                    let Some(inst) = p.utf8() else { return 0 };
                    let ok = match c.kind {
                        Kind::Ed25519 => inst.eq_ignore_ascii_case("Ed25519"),
                        _ => inst.eq_ignore_ascii_case("Ed448"),
                    };
                    if !ok {
                        match crypto_core::policy::check_name(inst) {
                            Err(e) => err::prohibited(func, inst, &e),
                            Ok(()) => raise!(lib::PROV, reason::PROV_INVALID_EDDSA_INSTANCE, func),
                        }
                        return 0;
                    }
                }
                b"context-string" => {
                    let Some(v) = p.octets() else { return 0 };
                    let v = v.unwrap_or(&[]);
                    if c.kind == Kind::Ed25519 && !v.is_empty() {
                        let e = crypto_core::policy::check_name("Ed25519ctx")
                            .err()
                            .unwrap_or(crypto_core::Error::Unsupported);
                        err::prohibited(func, "Ed25519ctx (Ed25519 with a context string)", &e);
                        return 0;
                    }
                    if v.len() > 255 {
                        raise!(lib::PROV, reason::PASSED_INVALID_ARGUMENT, func);
                        return 0;
                    }
                    st.context = v.to_vec();
                }
                _ => {}
            }
        }
        if sign
            && c.pkey
                .as_ref()
                .and_then(|k| k.get().key.private())
                .is_none()
        {
            raise!(lib::PROV, reason::PROV_NOT_A_PRIVATE_KEY, func);
            return 0;
        }
    }
    c.op = if sign { Op::Sign } else { Op::Verify };
    st.pctx = Box::new(c);
    m.reset_for_signature(st);
    if !pctx.is_null() {
        let p = m.signature_mut().map_or(core::ptr::null_mut(), |s| {
            core::ptr::from_mut(s.pctx.as_mut())
        });
        // SAFETY: `pctx` non-null, writable (contract).
        unsafe { ffi::set(pctx, p) };
    }
    1
}

/// Private key and signature algorithm for a certificate or a request
/// signed by a context prepared by `EVP_DigestSignInit`
/// (`ASN1_item_sign_ctx`, batch 8): PKCS#1 v1.5 or PSS (parameters resolved
/// like OpenSSL's `rsa_ctx_to_pss`: default salt at most the digest
/// size), ECDSA, EdDSA, ML-DSA, SLH-DSA. `None` (error recorded)
/// if the context is not ready or if the key has no private part.
pub(crate) fn item_signer(
    m: &mut crate::digest::EvpMdCtx,
) -> Option<(
    formats_store::key::PrivateKey,
    formats_store::signature::SignatureAlgorithm,
)> {
    use formats_store::signature::{PssParams, SignatureAlgorithm as S};
    let Some(st) = m.signature_mut().filter(|s| s.sign) else {
        raise!(
            lib::ASN1,
            crate::asn1::r::CONTEXT_NOT_INITIALISED,
            c"ASN1_item_sign_ctx"
        );
        return None;
    };
    let c = &st.pctx;
    let Some(k) = c.pkey.as_ref() else {
        raise!(
            lib::ASN1,
            crate::asn1::r::CONTEXT_NOT_INITIALISED,
            c"ASN1_item_sign_ctx"
        );
        return None;
    };
    let key = &*k.get().key;
    let Some(sk) = k.get().store_private() else {
        raise!(
            lib::PROV,
            reason::PROV_NOT_A_PRIVATE_KEY,
            c"ASN1_item_sign_ctx"
        );
        raise!(lib::ASN1, reason::EVP_LIB, c"ASN1_item_sign_ctx");
        return None;
    };
    let alg = match (c.kind, key) {
        (Kind::Rsa | Kind::RsaPss, Key::Rsa { pk, .. }) => {
            let md = st.md.unwrap_or(DigestAlgorithm::Sha256);
            if c.padding == RSA_PKCS1_PSS_PADDING {
                let mdlen = md.output_len();
                let bits_adj = usize::from(pk.bits() & 7 == 1);
                let max = pk.size().checked_sub(mdlen + 2 + bits_adj);
                let salt = match c.saltlen {
                    None | Some(-4) => max.map(|m| m.min(mdlen)),
                    Some(-1) => Some(mdlen),
                    Some(-2 | -3) => max,
                    Some(n) => usize::try_from(n).ok(),
                };
                let Some(salt_len) = salt else {
                    raise!(lib::ASN1, reason::EVP_LIB, c"ASN1_item_sign_ctx");
                    return None;
                };
                S::RsaPss(PssParams {
                    digest: md,
                    mgf1: c.mgf1.unwrap_or(md),
                    salt_len,
                })
            } else {
                S::RsaPkcs1(md)
            }
        }
        (Kind::Ec, _) => S::Ecdsa(st.md.unwrap_or(DigestAlgorithm::Sha256)),
        _ => {
            let Ok(a) = S::default_for(&sk.public_key()) else {
                raise!(
                    lib::ASN1,
                    crate::asn1::r::DIGEST_AND_KEY_TYPE_NOT_SUPPORTED,
                    c"ASN1_item_sign_ctx"
                );
                return None;
            };
            a
        }
    };
    Some((sk, alg))
}

/// Declares `EVP_DigestSignInit` / `EVP_DigestVerifyInit` and their `_ex`.
macro_rules! sigver_inits {
    ($($name:ident, $name_ex:ident => $sign:expr;)+) => {$(
        #[doc = concat!("`", stringify!($name), "` (EdDSA: `type` must be null; ECDSA: SHA-256 by default).")]
        ///
        /// # Safety
        ///
        /// `ctx`: valid `EVP_MD_CTX`; `pctx`: null or writable;
        /// `pkey`: valid key.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(
            ctx: *mut crate::digest::EvpMdCtx,
            pctx: *mut *mut EvpPkeyCtx,
            type_: *const crate::digest::EvpMd,
            _e: *mut c_void,
            pkey: *mut EvpPkey,
        ) -> c_int {
            ffi::guard(0, || {
                // SAFETY: (a)–(c) the pointer arguments come unchanged from
                // this function's caller: its `# Safety` contract (pointers
                // null or valid for their lengths, exclusive access for the
                // call) covers that of `sigver_init`.
                unsafe {
                    sigver_init(ctx, pctx, MdChoice::Object(type_), pkey, core::ptr::null(), $sign)
                }
            })
        }

        #[doc = concat!("`", stringify!($name_ex), "`.")]
        ///
        /// # Safety
        ///
        /// See the function without `_ex`; valid or null C strings;
        /// `params`: terminated array or null.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name_ex(
            ctx: *mut crate::digest::EvpMdCtx,
            pctx: *mut *mut EvpPkeyCtx,
            mdname: *const c_char,
            _libctx: *mut c_void,
            _props: *const c_char,
            pkey: *mut EvpPkey,
            params: *const OsslParam,
        ) -> c_int {
            ffi::guard(0, || {
                // SAFETY: (a)–(c) the pointer arguments come unchanged from
                // this function's caller: its `# Safety` contract (pointers
                // null or valid for their lengths, exclusive access for the
                // call) covers that of `sigver_init`.
                unsafe { sigver_init(ctx, pctx, MdChoice::Name(mdname), pkey, params, $sign) }
            })
        }
    )+};
}

sigver_inits! {
    EVP_DigestSignInit, EVP_DigestSignInit_ex => true;
    EVP_DigestVerifyInit, EVP_DigestVerifyInit_ex => false;
}

/// Signature state of an `EVP_MD_CTX` for the intended operation
/// (`initialization error` otherwise, like OpenSSL).
fn state<'a>(
    m: &'a mut crate::digest::EvpMdCtx,
    sign: bool,
    func: &CStr,
) -> Option<&'a mut SigState> {
    match m.signature_mut() {
        Some(s) if s.sign == sign => Some(s),
        _ => {
            raise!(lib::EVP, reason::EVP_INITIALIZATION_ERROR, func);
            None
        }
    }
}

/// Signs an ECDSA digest (DER `Ecdsa-Sig-Value`).
fn ecdsa_sign(key: &Key, digest: &[u8], det: Option<DigestAlgorithm>) -> Option<Vec<u8>> {
    let Key::Ec { sk: Some(sk), .. } = key else {
        return None;
    };
    let nonce = det.map_or(EcdsaNonce::Random, EcdsaNonce::Deterministic);
    let (r, s) = sk.sign(digest, nonce).ok()?;
    formats_store::signature::ecdsa_signature_to_der(&r, &s).ok()
}

/// Verifies an ECDSA signature (strict DER) over a digest: 1 valid,
/// 0 invalid, -1 non-conforming encoding (like OpenSSL).
fn ecdsa_verify(key: &Key, digest: &[u8], sig: &[u8]) -> c_int {
    let Key::Ec { pk, .. } = key else {
        return 0;
    };
    match formats_store::signature::ecdsa_signature_from_der(sig) {
        Ok((r, s)) => c_int::from(pk.verify(digest, r, s).is_ok()),
        Err(_) => -1,
    }
}

/// Maximum signature size of a state's key.
fn max_sig(st: &SigState) -> usize {
    if let Some(m) = st.mac.as_ref() {
        return m.len();
    }
    st.pctx
        .pkey
        .as_ref()
        .and_then(|k| k.get().key.sizes())
        .map_or(0, |s| usize::try_from(s.2).unwrap_or(0))
}

/// Writes a signature into `(sigret, *siglen)` after a size check.
///
/// # Safety
///
/// `sigret`: `*siglen` bytes; `siglen`: non-null, writable.
unsafe fn emit(sig: &[u8], sigret: *mut c_uchar, siglen: *mut usize) -> c_int {
    // SAFETY: `siglen` non-null, writable (contract).
    unsafe { ffi::set(siglen, sig.len()) };
    // SAFETY: `sigret`: at least `sig.len()` bytes (checked by the caller).
    c_int::from(unsafe { ffi::write(sigret, sig) })
}

/// ECDSA digest of a state: `parts` is first added to the current
/// digest (like OpenSSL, one-shot `EVP_DigestSign` = update then
/// finalisation, without reset), then a copy is finalised.
fn ecdsa_state_digest(st: &mut SigState, parts: Option<&[u8]>) -> Option<Vec<u8>> {
    let md = st.md?;
    let h = st.hasher.as_mut()?;
    if let Some(msg) = parts {
        h.update(msg);
    }
    let mut d = vec![0u8; md.output_len()];
    h.clone().finalize_into(&mut d).ok()?;
    Some(d)
}

/// ECDSA signature of a state.
fn ecdsa_state_sign(st: &mut SigState, parts: Option<&[u8]>) -> Option<Vec<u8>> {
    let d = ecdsa_state_digest(st, parts)?;
    let md = st.md?;
    let key = &*st.pctx.pkey.as_ref()?.get().key;
    if matches!(key, Key::Rsa { .. }) {
        return rsa_sign(&st.pctx, key, Some(md), &d);
    }
    ecdsa_sign(key, &d, st.deterministic.then_some(md))
}

/// Verification of a state (ECDSA: 1, 0 or -1; RSA: 1 or 0, errors
/// raised).
fn ecdsa_state_verify(st: &mut SigState, parts: Option<&[u8]>, sig: &[u8]) -> c_int {
    let Some(d) = ecdsa_state_digest(st, parts) else {
        return 0;
    };
    let Some(k) = st.pctx.pkey.as_ref() else {
        return 0;
    };
    let key = &*k.get().key;
    if matches!(key, Key::Rsa { .. }) {
        return c_int::from(rsa_verify(&st.pctx, key, st.md, &d, sig));
    }
    ecdsa_verify(key, &d, sig)
}

/// PSS salt length (OpenSSL's `RSA_PSS_SALTLEN_*`) depending on direction.
fn pss_saltlen(v: Option<c_int>, sign: bool) -> PssSaltLen {
    match (v, sign) {
        (None | Some(-4), true) => PssSaltLen::AutoDigestMax,
        (None | Some(-2), false) => PssSaltLen::Auto,
        (Some(-4), false) => PssSaltLen::AutoDigestMax,
        (Some(-1), _) => PssSaltLen::Digest,
        (Some(-2 | -3), true) | (Some(-3), false) => PssSaltLen::Max,
        (Some(n), _) => PssSaltLen::Len(usize::try_from(n).unwrap_or(0)),
    }
}

/// RSA signature of a digest (`md`: PKCS#1 DigestInfo or PSS; `None`:
/// PKCS#1 type 1 without DigestInfo).
fn rsa_sign(c: &EvpPkeyCtx, key: &Key, md: Option<DigestAlgorithm>, d: &[u8]) -> Option<Vec<u8>> {
    let Key::Rsa {
        sk: Some(sk), pk, ..
    } = key
    else {
        return None;
    };
    let mut out = vec![0u8; pk.size()];
    let r = match (c.padding, md) {
        (RSA_PKCS1_PSS_PADDING, Some(md)) => sk.sign_pss(
            md,
            c.mgf1.unwrap_or(md),
            d,
            pss_saltlen(c.saltlen, true),
            &mut out,
        ),
        (RSA_PKCS1_PADDING, md) => sk.sign_pkcs1v15(md, d, &mut out),
        _ => Err(crypto_core::Error::InvalidParameter),
    };
    r.ok().map(|()| out)
}

/// RSA verification of a digest; on failure, errors
/// `wrong signature length` or `bad signature` then `RSA lib` (OpenSSL
/// additionally distinguishes the exact cause of an invalid padding).
fn rsa_verify(
    c: &EvpPkeyCtx,
    key: &Key,
    md: Option<DigestAlgorithm>,
    d: &[u8],
    sig: &[u8],
) -> bool {
    let Key::Rsa { pk, .. } = key else {
        return false;
    };
    if sig.len() != pk.size() {
        raise!(
            lib::RSA,
            reason::RSA_WRONG_SIGNATURE_LENGTH,
            c"ossl_rsa_verify"
        );
        raise!(lib::PROV, reason::RSA_LIB, c"rsa_verify_directly");
        return false;
    }
    let ok = match (c.padding, md) {
        (RSA_PKCS1_PSS_PADDING, Some(md)) => pk
            .verify_pss(
                md,
                c.mgf1.unwrap_or(md),
                d,
                pss_saltlen(c.saltlen, false),
                sig,
            )
            .is_ok(),
        (RSA_PKCS1_PADDING, md) => pk.verify_pkcs1v15(md, d, sig).is_ok(),
        _ => false,
    };
    if !ok {
        raise!(lib::RSA, reason::RSA_BAD_SIGNATURE, c"ossl_rsa_verify");
        raise!(lib::PROV, reason::RSA_LIB, c"rsa_verify_directly");
    }
    ok
}

/// RSA error "signature buffer too short".
fn rsa_small(cap: usize, size: usize) {
    raise!(
        lib::PROV,
        reason::PROV_INVALID_SIGNATURE_SIZE,
        c"rsa_sign_directly",
        &format!("is {cap}, should be at least {size}")
    );
}

/// `EVP_DigestSign`: one-shot signature; `sigret` null: size.
///
/// # Safety
///
/// `ctx`: valid context; `sigret`: null or `*siglen` bytes;
/// `siglen`: writable; `tbs`: `tbslen` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_DigestSign(
    ctx: *mut crate::digest::EvpMdCtx,
    sigret: *mut c_uchar,
    siglen: *mut usize,
    tbs: *const c_uchar,
    tbslen: usize,
) -> c_int {
    const FUNC: &CStr = c"EVP_DigestSign";
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(m) = (unsafe { ffi::handle_mut(ctx) }) else {
            return 0;
        };
        let Some(st) = state(m, true, FUNC) else {
            return 0;
        };
        if siglen.is_null() {
            raise!(lib::EVP, reason::PASSED_NULL_PARAMETER, FUNC);
            return 0;
        }
        let size = max_sig(st);
        if sigret.is_null() {
            // SAFETY: `siglen` non-null, writable (contract).
            unsafe { ffi::set(siglen, size) };
            return 1;
        }
        // SAFETY: `tbslen` readable bytes (contract).
        let Some(msg) = (unsafe { ffi::bytes(tbs, tbslen) }) else {
            return 0;
        };
        let kind = st.pctx.kind;
        // SAFETY: `siglen` non-null, readable (contract).
        let cap = unsafe { siglen.read_unaligned() };
        if let Some(mac) = st.mac.as_ref() {
            if cap < size {
                raise!(lib::PROV, reason::PROV_OUTPUT_BUFFER_TOO_SMALL, FUNC);
                return 0;
            }
            let Some(tag) = mac.tag(Some(msg)) else {
                return 0;
            };
            // SAFETY: `sigret`: `cap ≥ size` bytes.
            return unsafe { emit(&tag, sigret, siglen) };
        }
        if kind == Kind::Ec || kind.is_rsa() {
            if cap < size {
                if kind.is_rsa() {
                    rsa_small(cap, size);
                } else {
                    raise!(
                        lib::EVP,
                        reason::EVP_PROVIDER_SIGNATURE_FAILURE,
                        c"EVP_DigestSignFinal",
                        "ECDSA digest_sign_final:"
                    );
                }
                return 0;
            }
            let Some(sig) = ecdsa_state_sign(st, Some(msg)) else {
                raise!(lib::EVP, reason::EVP_FINAL_ERROR, FUNC);
                return 0;
            };
            // SAFETY: `sigret`: `cap ≥ size ≥ sig.len()` bytes.
            return unsafe { emit(&sig, sigret, siglen) };
        }
        if st.done {
            raise!(lib::EVP, reason::EVP_FINAL_ERROR, FUNC);
            return 0;
        }
        if cap < size {
            raise!(lib::PROV, reason::PROV_OUTPUT_BUFFER_TOO_SMALL, FUNC);
            return 0;
        }
        let sig = match st.pctx.pkey.as_ref().map(|k| &*k.get().key) {
            Some(Key::Ed25519 { sk: Some(sk), .. }) => {
                sk.sign(msg, Ed25519Variant::Pure).ok().map(|s| s.to_vec())
            }
            Some(Key::Ed448 { sk: Some(sk), .. }) => sk
                .sign(msg, Ed448Variant::Pure(&st.context))
                .ok()
                .map(|s| s.to_vec()),
            Some(Key::MlDsa { sk: Some(sk), .. }) => {
                sk.sign(msg, &st.context, st.deterministic).ok()
            }
            Some(Key::SlhDsa { sk: Some(sk), .. }) => {
                sk.sign(msg, &st.context, st.deterministic).ok()
            }
            Some(Key::FnDsa { sk: Some(sk), .. }) => sk.sign(msg).ok(),
            Some(Key::Composite { sk: Some(sk), .. }) => sk.sign(msg, &st.context).ok(),
            _ => None,
        };
        let Some(sig) = sig else {
            raise!(lib::EVP, reason::EVP_FINAL_ERROR, FUNC);
            return 0;
        };
        st.done = true;
        // SAFETY: `sigret`: `cap ≥ size` bytes.
        unsafe { emit(&sig, sigret, siglen) }
    })
}

/// `EVP_DigestVerify`: 1 valid, 0 invalid.
///
/// # Safety
///
/// `ctx`: valid context; `sig`: `siglen` bytes; `tbs`: `tbslen`
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_DigestVerify(
    ctx: *mut crate::digest::EvpMdCtx,
    sig: *const c_uchar,
    siglen: usize,
    tbs: *const c_uchar,
    tbslen: usize,
) -> c_int {
    const FUNC: &CStr = c"EVP_DigestVerify";
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(m) = (unsafe { ffi::handle_mut(ctx) }) else {
            return 0;
        };
        let Some(st) = state(m, false, FUNC) else {
            return 0;
        };
        // SAFETY: `siglen` / `tbslen` readable bytes (contract).
        let (Some(s), Some(msg)) = (unsafe { ffi::bytes(sig, siglen) }, unsafe {
            ffi::bytes(tbs, tbslen)
        }) else {
            return 0;
        };
        if st.pctx.kind == Kind::Ec || st.pctx.kind.is_rsa() {
            let rsa = st.pctx.kind.is_rsa();
            let r = ecdsa_state_verify(st, Some(msg), s);
            if r == 0 && !rsa {
                raise!(
                    lib::EVP,
                    reason::EVP_PROVIDER_SIGNATURE_FAILURE,
                    c"EVP_DigestVerifyFinal",
                    "ECDSA digest_verify_final:"
                );
            }
            return r;
        }
        // EdDSA: one-shot verification, not replayable.
        if st.done {
            raise!(lib::EVP, reason::EVP_FINAL_ERROR, FUNC);
            return 0;
        }
        st.done = true;
        let ok = match st.pctx.pkey.as_ref().map(|k| &*k.get().key) {
            Some(Key::Ed25519 { pk, .. }) => <&[u8; 64]>::try_from(s)
                .is_ok_and(|s| pk.verify(msg, s, Ed25519Variant::Pure).is_ok()),
            Some(Key::Ed448 { pk, .. }) => <&[u8; 114]>::try_from(s)
                .is_ok_and(|s| pk.verify(msg, s, Ed448Variant::Pure(&st.context)).is_ok()),
            Some(Key::MlDsa { pk, .. }) => pk.verify(msg, &st.context, s).is_ok(),
            Some(Key::SlhDsa { pk, .. }) => pk.verify(msg, &st.context, s).is_ok(),
            Some(Key::FnDsa { pk, .. }) => pk.verify(msg, s).is_ok(),
            Some(Key::Composite { pk, .. }) => pk.verify(msg, &st.context, s).is_ok(),
            Some(Key::Hss(pk)) => pk.verify(msg, s).is_ok(),
            Some(Key::Xmss(pk)) => pk.verify(msg, s).is_ok(),
            Some(Key::XmssMt(pk)) => pk.verify(msg, s).is_ok(),
            _ => false,
        };
        if !ok {
            raise!(
                lib::EVP,
                reason::EVP_PROVIDER_SIGNATURE_FAILURE,
                FUNC,
                &match st.pctx.kind {
                    // OpenSSL (SLH-DSA) adds the key description.
                    Kind::SlhDsa(_) => format!(
                        "{} digest_verify:{}",
                        st.pctx.kind.name().to_string_lossy(),
                        st.pctx.kind.description().to_string_lossy()
                    ),
                    k => format!("{} digest_verify:", k.name().to_string_lossy()),
                }
            );
        }
        c_int::from(ok)
    })
}

/// `EVP_DigestSignUpdate` / `EVP_DigestVerifyUpdate`: ECDSA only
/// (EdDSA signs in one shot: `update error`).
///
/// # Safety
///
/// `ctx`: valid context; `d`: `n` readable bytes.
unsafe fn sigver_update(
    ctx: *mut crate::digest::EvpMdCtx,
    d: *const c_void,
    n: usize,
    sign: bool,
    func: &CStr,
) -> c_int {
    // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
    // this library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    let Some(m) = (unsafe { ffi::handle_mut(ctx) }) else {
        return 0;
    };
    let Some(st) = state(m, sign, func) else {
        return 0;
    };
    if let Some(mac) = lowlevel::mac_of(st) {
        // SAFETY: `n` readable bytes (contract).
        let Some(data) = (unsafe { ffi::bytes(d.cast::<u8>(), n) }) else {
            return 0;
        };
        mac.update(data);
        return 1;
    }
    let Some(h) = st.hasher.as_mut() else {
        raise!(lib::EVP, reason::EVP_UPDATE_ERROR, func);
        return 0;
    };
    // SAFETY: `n` readable bytes (contract).
    let Some(data) = (unsafe { ffi::bytes(d.cast::<u8>(), n) }) else {
        return 0;
    };
    h.update(data);
    1
}

/// `EVP_DigestSignUpdate`.
///
/// # Safety
///
/// `ctx`: valid context; `d`: `n` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_DigestSignUpdate(
    ctx: *mut crate::digest::EvpMdCtx,
    d: *const c_void,
    n: usize,
) -> c_int {
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `sigver_update`.
    ffi::guard(0, || unsafe {
        sigver_update(ctx, d, n, true, c"EVP_DigestSignUpdate")
    })
}

/// `EVP_DigestVerifyUpdate`.
///
/// # Safety
///
/// `ctx`: valid context; `d`: `n` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_DigestVerifyUpdate(
    ctx: *mut crate::digest::EvpMdCtx,
    d: *const c_void,
    n: usize,
) -> c_int {
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `sigver_update`.
    ffi::guard(0, || unsafe {
        sigver_update(ctx, d, n, false, c"EVP_DigestVerifyUpdate")
    })
}

/// `EVP_DigestSignFinal`: ECDSA over the running digest (replayable,
/// like OpenSSL); `sig` null: size.
///
/// # Safety
///
/// `ctx`: valid context; `sig`: null or `*siglen` bytes; `siglen`:
/// writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_DigestSignFinal(
    ctx: *mut crate::digest::EvpMdCtx,
    sig: *mut c_uchar,
    siglen: *mut usize,
) -> c_int {
    const FUNC: &CStr = c"EVP_DigestSignFinal";
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(m) = (unsafe { ffi::handle_mut(ctx) }) else {
            return 0;
        };
        let Some(st) = state(m, true, FUNC) else {
            return 0;
        };
        if st.hasher.is_none() && st.mac.is_none() {
            raise!(lib::EVP, reason::EVP_FINAL_ERROR, FUNC);
            return 0;
        }
        if siglen.is_null() {
            raise!(lib::EVP, reason::PASSED_NULL_PARAMETER, FUNC);
            return 0;
        }
        let size = max_sig(st);
        if sig.is_null() {
            // SAFETY: `siglen` non-null, writable (contract).
            unsafe { ffi::set(siglen, size) };
            return 1;
        }
        // SAFETY: `siglen` non-null, readable (contract).
        let cap = unsafe { siglen.read_unaligned() };
        if cap < size {
            if st.pctx.kind.is_rsa() {
                rsa_small(cap, size);
            } else {
                raise!(
                    lib::EVP,
                    reason::EVP_PROVIDER_SIGNATURE_FAILURE,
                    FUNC,
                    "ECDSA digest_sign_final:"
                );
            }
            return 0;
        }
        let s = match st.mac.as_ref() {
            Some(mac) => mac.tag(None),
            None => ecdsa_state_sign(st, None),
        };
        let Some(s) = s else {
            raise!(lib::EVP, reason::EVP_FINAL_ERROR, FUNC);
            return 0;
        };
        // SAFETY: `sig`: at least `size ≥ s.len()` bytes (checked).
        unsafe { emit(&s, sig, siglen) }
    })
}

/// `EVP_DigestVerifyFinal`: ECDSA over the running digest.
///
/// # Safety
///
/// `ctx`: valid context; `sig`: `siglen` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_DigestVerifyFinal(
    ctx: *mut crate::digest::EvpMdCtx,
    sig: *const c_uchar,
    siglen: usize,
) -> c_int {
    const FUNC: &CStr = c"EVP_DigestVerifyFinal";
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(m) = (unsafe { ffi::handle_mut(ctx) }) else {
            return 0;
        };
        let Some(st) = state(m, false, FUNC) else {
            return 0;
        };
        if st.hasher.is_none() {
            raise!(lib::EVP, reason::EVP_FINAL_ERROR, FUNC);
            return 0;
        }
        // SAFETY: `siglen` readable bytes (contract).
        let Some(s) = (unsafe { ffi::bytes(sig, siglen) }) else {
            return 0;
        };
        let rsa = st.pctx.kind.is_rsa();
        let r = ecdsa_state_verify(st, None, s);
        if r == 0 && !rsa {
            raise!(
                lib::EVP,
                reason::EVP_PROVIDER_SIGNATURE_FAILURE,
                FUNC,
                "ECDSA digest_verify_final:"
            );
        }
        r
    })
}

// ---------------------------------------------------------------------------
// EVP_PKEY_sign / EVP_PKEY_verify (digest already computed)
// ---------------------------------------------------------------------------

/// Declares `EVP_PKEY_sign_init` / `EVP_PKEY_verify_init`.
macro_rules! raw_sig_inits {
    ($($name:ident => $op:expr;)+) => {$(
        #[doc = concat!("`", stringify!($name), "`.")]
        ///
        /// # Safety
        ///
        /// `ctx`: null or valid context.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(ctx: *mut EvpPkeyCtx) -> c_int {
            ffi::guard(0, || {
                // SAFETY: (a) `ctx`: null (gives `None`) or a live object
                // handed out by this library (C contract), aligned by its
                // `Box`; (b) valid for the whole object; (c) exclusive borrow
                // for the call (the C API forbids concurrent use of one
                // object).
                let Some(c) = (unsafe { ctx_mut(ctx) }) else {
                    return 0;
                };
                if !c.kind.is_signature() || c.pkey.is_none() {
                    raise!(
                        lib::EVP,
                        reason::EVP_OPERATION_NOT_SUPPORTED_FOR_KEYTYPE,
                        c"evp_pkey_signature_init"
                    );
                    return -2;
                }
                c.op = $op;
                1
            })
        }
    )+};
}

raw_sig_inits! {
    EVP_PKEY_sign_init => Op::SignRaw;
    EVP_PKEY_verify_init => Op::VerifyRaw;
}

/// `EVP_PKEY_CTX_set_signature_md`: digest expected by
/// `EVP_PKEY_sign` / `EVP_PKEY_verify` (length checked).
///
/// # Safety
///
/// `ctx`: valid context; `md`: null or valid `EVP_MD`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_CTX_set_signature_md(
    ctx: *mut EvpPkeyCtx,
    md: *const crate::digest::EvpMd,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ctx_mut(ctx) }) else {
            return 0;
        };
        let Ok(alg) = crate::digest::optional(md, c"EVP_PKEY_CTX_set_signature_md") else {
            return 0;
        };
        if let Some(a) = alg
            && !pss_digest_allowed(c.pss_restrict(), a, false)
        {
            return 0;
        }
        c.md = alg;
        1
    })
}

/// Generic error of a provider signature operation.
fn sig_failure(c: &EvpPkeyCtx, func: &CStr, what: &str) {
    let name = if c.kind == Kind::Ec {
        "ECDSA".to_string()
    } else {
        c.kind.name().to_string_lossy().into_owned()
    };
    raise!(
        lib::EVP,
        reason::EVP_PROVIDER_SIGNATURE_FAILURE,
        func,
        &format!("{name} {what}:")
    );
}

/// `EVP_PKEY_sign`: ECDSA over an already computed digest; `sig` null:
/// size. EdDSA cannot be used this way (like OpenSSL).
///
/// # Safety
///
/// `ctx`: valid context; `sig`: null or `*siglen` bytes; `siglen`:
/// writable; `tbs`: `tbslen` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_sign(
    ctx: *mut EvpPkeyCtx,
    sig: *mut c_uchar,
    siglen: *mut usize,
    tbs: *const c_uchar,
    tbslen: usize,
) -> c_int {
    const FUNC: &CStr = c"EVP_PKEY_sign";
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ctx_mut(ctx) }) else {
            return -1;
        };
        if c.op != Op::SignRaw {
            return not_initialized(FUNC);
        }
        if siglen.is_null() {
            raise!(lib::EVP, reason::PASSED_NULL_PARAMETER, FUNC);
            return 0;
        }
        let Some(key) = c.pkey.as_ref().map(|k| &*k.get().key) else {
            return 0;
        };
        if c.kind != Kind::Ec && !c.kind.is_rsa() {
            let f = if c.kind == Kind::Ed25519 {
                c"ed25519_sign"
            } else {
                c"ed448_sign"
            };
            raise!(lib::PROV, reason::PROV_INVALID_EDDSA_INSTANCE, f);
            sig_failure(c, FUNC, "sign");
            return 0;
        }
        let size = key.sizes().map_or(0, |s| usize::try_from(s.2).unwrap_or(0));
        if sig.is_null() {
            // SAFETY: `siglen` non-null, writable (contract).
            unsafe { ffi::set(siglen, size) };
            return 1;
        }
        // SAFETY: `tbslen` readable bytes (contract).
        let Some(d) = (unsafe { ffi::bytes(tbs, tbslen) }) else {
            return 0;
        };
        // SAFETY: `siglen` non-null, readable (contract).
        let cap = unsafe { siglen.read_unaligned() };
        if c.kind.is_rsa() && cap < size {
            rsa_small(cap, size);
            return 0;
        }
        if c.md.is_some_and(|m| m.output_len() != d.len()) || cap < size {
            sig_failure(c, FUNC, "sign");
            return 0;
        }
        let s = if c.kind.is_rsa() {
            rsa_sign(c, key, c.md, d)
        } else {
            ecdsa_sign(key, d, None)
        };
        let Some(s) = s else {
            sig_failure(c, FUNC, "sign");
            return 0;
        };
        // SAFETY: `sig`: `cap ≥ size ≥ s.len()` bytes.
        unsafe { emit(&s, sig, siglen) }
    })
}

/// `EVP_PKEY_verify`: ECDSA over an already computed digest.
///
/// # Safety
///
/// `ctx`: valid context; `sig`: `siglen` bytes; `tbs`: `tbslen`
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_verify(
    ctx: *mut EvpPkeyCtx,
    sig: *const c_uchar,
    siglen: usize,
    tbs: *const c_uchar,
    tbslen: usize,
) -> c_int {
    const FUNC: &CStr = c"EVP_PKEY_verify";
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ctx_mut(ctx) }) else {
            return -1;
        };
        if c.op != Op::VerifyRaw {
            return not_initialized(FUNC);
        }
        // SAFETY: `siglen` / `tbslen` readable bytes (contract).
        let (Some(s), Some(d)) = (unsafe { ffi::bytes(sig, siglen) }, unsafe {
            ffi::bytes(tbs, tbslen)
        }) else {
            return 0;
        };
        if c.kind.is_rsa() {
            return c_int::from(
                c.pkey
                    .as_ref()
                    .is_some_and(|k| rsa_verify(c, &k.get().key, c.md, d, s)),
            );
        }
        let r = if c.kind == Kind::Ec && c.md.is_none_or(|m| m.output_len() == d.len()) {
            c.pkey
                .as_ref()
                .map_or(0, |k| ecdsa_verify(&k.get().key, d, s))
        } else {
            0
        };
        if r == 0 {
            sig_failure(c, FUNC, "verify");
        }
        r
    })
}

// ---------------------------------------------------------------------------
// KEM: ML-KEM and hybrids
// ---------------------------------------------------------------------------

/// Declares `EVP_PKEY_encapsulate_init` / `EVP_PKEY_decapsulate_init`.
macro_rules! kem_inits {
    ($($name:ident => $op:expr;)+) => {$(
        #[doc = concat!("`", stringify!($name), "` (ML-KEM, hybrids; parameters ignored).")]
        ///
        /// # Safety
        ///
        /// `ctx`: null or valid context.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(ctx: *mut EvpPkeyCtx, _params: *const OsslParam) -> c_int {
            ffi::guard(0, || {
                // SAFETY: (a) `ctx`: null (gives `None`) or a live object
                // handed out by this library (C contract), aligned by its
                // `Box`; (b) valid for the whole object; (c) exclusive borrow
                // for the call (the C API forbids concurrent use of one
                // object).
                let Some(c) = (unsafe { ctx_mut(ctx) }) else {
                    return 0;
                };
                if !c.kind.is_kem() || c.pkey.is_none() {
                    raise!(
                        lib::EVP,
                        reason::EVP_OPERATION_NOT_SUPPORTED_FOR_KEYTYPE,
                        c"evp_kem_init"
                    );
                    return -2;
                }
                c.op = $op;
                1
            })
        }
    )+};
}

kem_inits! {
    EVP_PKEY_encapsulate_init => Op::Encaps;
    EVP_PKEY_decapsulate_init => Op::Decaps;
}

/// `(ciphertext size, secret size)` of a KEM key.
fn kem_sizes(key: &Key) -> (usize, usize) {
    match key {
        Key::MlKem { pk, .. } => (pk.params().ct_len(), 32),
        Key::Hybrid { pk, .. } => (pk.params().ct_len(), pk.params().ss_len()),
        Key::Hqc { pk, .. } => (pk.params().ct_len(), pk.params().ss_len()),
        Key::McEliece { pk, .. } => (
            pk.params().ct_len(),
            crypto_core::pqc::mceliece::MCELIECE_SS_LEN,
        ),
        _ => (0, 0),
    }
}

/// `EVP_PKEY_encapsulate`: `wrapped` null: sizes.
///
/// # Safety
///
/// `ctx`: valid context; `wrapped` / `genkey`: null or
/// `*wrappedlen` / `*genkeylen` bytes; writable lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_encapsulate(
    ctx: *mut EvpPkeyCtx,
    wrapped: *mut c_uchar,
    wrappedlen: *mut usize,
    genkey: *mut c_uchar,
    genkeylen: *mut usize,
) -> c_int {
    const FUNC: &CStr = c"ml_kem_encapsulate";
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ctx_mut(ctx) }) else {
            return -1;
        };
        if c.op != Op::Encaps {
            return not_initialized(c"EVP_PKEY_encapsulate");
        }
        let Some(key) = c.pkey.as_ref().map(|k| &*k.get().key) else {
            return 0;
        };
        if wrappedlen.is_null() || genkeylen.is_null() {
            return 0;
        }
        let (ct_len, ss_len) = kem_sizes(key);
        if wrapped.is_null() {
            // SAFETY: non-null, writable lengths (contract).
            unsafe { ffi::set(wrappedlen, ct_len) };
            // SAFETY: (a) `genkeylen`: nullness tested by `ffi::set`, unaligned
            // write; (b) writable for one value (C contract); (c) exclusive
            // during the call.
            unsafe { ffi::set(genkeylen, ss_len) };
            return 1;
        }
        // SAFETY: non-null, readable lengths (contract).
        let wcap = unsafe { wrappedlen.read_unaligned() };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `genkeylen.read_unaligned`.
        let gcap = unsafe { genkeylen.read_unaligned() };
        if wcap < ct_len {
            raise!(
                lib::PROV,
                reason::PROV_OUTPUT_BUFFER_TOO_SMALL,
                FUNC,
                "ciphertext buffer too small"
            );
            return 0;
        }
        if gcap < ss_len || genkey.is_null() {
            raise!(
                lib::PROV,
                reason::PROV_OUTPUT_BUFFER_TOO_SMALL,
                FUNC,
                "shared-secret buffer too small"
            );
            return 0;
        }
        let r = match key {
            Key::MlKem { pk, .. } => pk
                .encapsulate()
                .map(|(ct, ss)| (ct, SecretBytes::from_slice(ss.expose_secret()))),
            Key::Hybrid { pk, .. } => pk.encapsulate(),
            Key::Hqc { pk, .. } => pk
                .encapsulate()
                .map(|(ct, ss)| (ct, SecretBytes::from_slice(ss.expose_secret()))),
            Key::McEliece { pk, .. } => pk
                .encapsulate()
                .map(|(ct, ss)| (ct, SecretBytes::from_slice(ss.expose_secret()))),
            _ => Err(crypto_core::Error::Unsupported),
        };
        let Ok((ct, ss)) = r else {
            return 0;
        };
        // SAFETY: buffers of checked sizes; writable lengths.
        let ok = unsafe { emit(&ct, wrapped, wrappedlen) } == 1
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `emit`.
            && unsafe { emit(ss.expose_secret(), genkey, genkeylen) } == 1;
        c_int::from(ok)
    })
}

/// `EVP_PKEY_decapsulate` (implicit rejection of a tampered ciphertext);
/// `unwrapped` null: size.
///
/// # Safety
///
/// `ctx`: valid context; `unwrapped`: null or `*unwrappedlen` bytes;
/// `unwrappedlen`: writable; `wrapped`: `wrappedlen` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_decapsulate(
    ctx: *mut EvpPkeyCtx,
    unwrapped: *mut c_uchar,
    unwrappedlen: *mut usize,
    wrapped: *const c_uchar,
    wrappedlen: usize,
) -> c_int {
    const FUNC: &CStr = c"ml_kem_decapsulate";
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ctx_mut(ctx) }) else {
            return -1;
        };
        if c.op != Op::Decaps {
            return not_initialized(c"EVP_PKEY_decapsulate");
        }
        let Some(key) = c.pkey.as_ref().map(|k| &*k.get().key) else {
            return 0;
        };
        if unwrappedlen.is_null() {
            return 0;
        }
        let (ct_len, ss_len) = kem_sizes(key);
        if unwrapped.is_null() {
            // SAFETY: `unwrappedlen` non-null, writable (contract).
            unsafe { ffi::set(unwrappedlen, ss_len) };
            return 1;
        }
        // SAFETY: `unwrappedlen` non-null, readable (contract).
        if unsafe { unwrappedlen.read_unaligned() } < ss_len {
            raise!(
                lib::PROV,
                reason::PROV_OUTPUT_BUFFER_TOO_SMALL,
                FUNC,
                "shared-secret buffer too small"
            );
            return 0;
        }
        if wrappedlen != ct_len {
            return 0;
        }
        // SAFETY: `wrappedlen` readable bytes (contract).
        let Some(ct) = (unsafe { ffi::bytes(wrapped, wrappedlen) }) else {
            return 0;
        };
        let ss = match key {
            Key::MlKem { sk: Some(sk), .. } => sk
                .decapsulate(ct)
                .map(|s| SecretBytes::from_slice(s.expose_secret())),
            Key::Hybrid { sk: Some(sk), .. } => sk.decapsulate(ct),
            Key::Hqc { sk: Some(sk), .. } => sk
                .decapsulate(ct)
                .map(|s| SecretBytes::from_slice(s.expose_secret())),
            Key::McEliece { sk: Some(sk), .. } => sk
                .decapsulate(ct)
                .map(|s| SecretBytes::from_slice(s.expose_secret())),
            _ => Err(crypto_core::Error::Unsupported),
        };
        let Ok(ss) = ss else {
            return 0;
        };
        // SAFETY: `unwrapped`: `ss_len` bytes (checked).
        unsafe { emit(ss.expose_secret(), unwrapped, unwrappedlen) }
    })
}

// ---------------------------------------------------------------------------
// RSA: settings, OAEP encryption
// ---------------------------------------------------------------------------

/// RSA context from a C pointer (`-2` and `command not supported` otherwise).
///
/// # Safety
///
/// `ctx`: null or valid context.
unsafe fn rsa_ctx<'a>(ctx: *mut EvpPkeyCtx) -> Result<&'a mut EvpPkeyCtx, c_int> {
    // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
    // this library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    let Some(c) = (unsafe { ctx_mut(ctx) }) else {
        return Err(0);
    };
    if !c.kind.is_rsa() {
        raise!(
            lib::EVP,
            reason::EVP_COMMAND_NOT_SUPPORTED,
            c"EVP_PKEY_CTX_ctrl"
        );
        return Err(-2);
    }
    Ok(c)
}

/// Signature context?
const fn signing_op(op: Op) -> bool {
    matches!(op, Op::Sign | Op::Verify | Op::SignRaw | Op::VerifyRaw)
}

/// Explicit refusal of RSAES-PKCS1-v1_5 and raw RSA.
fn rsa_padding_refused(func: &CStr, what: &str, why: &str) {
    raise!(
        lib::EVP,
        reason::UNSUPPORTED,
        func,
        &format!("{what} is prohibited by the OpenTLS security policy: {why}")
    );
}

/// `EVP_PKEY_CTX_set_rsa_padding`: PKCS#1 v1.5 or PSS signature,
/// OAEP encryption only.
///
/// # Safety
///
/// `ctx`: valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_CTX_set_rsa_padding(ctx: *mut EvpPkeyCtx, pad: c_int) -> c_int {
    const FUNC: &CStr = c"rsa_set_ctx_params";
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `rsa_ctx`.
        let c = match unsafe { rsa_ctx(ctx) } {
            Ok(c) => c,
            Err(r) => return r,
        };
        let sig = signing_op(c.op);
        if c.kind == Kind::RsaPss {
            let text = match pad {
                RSA_PKCS1_PSS_PADDING if sig => {
                    c.padding = pad;
                    return 1;
                }
                RSA_PKCS1_PSS_PADDING => {
                    Some("PSS padding only allowed for sign and verify operations")
                }
                RSA_PKCS1_OAEP_PADDING => Some("OAEP padding not allowed for signing / verifying"),
                RSA_PKCS1_PADDING => Some("PKCS#1 padding not allowed with RSA-PSS"),
                RSA_NO_PADDING => Some("No padding not allowed with RSA-PSS"),
                RSA_X931_PADDING => Some("X.931 padding not allowed with RSA-PSS"),
                _ => None,
            };
            match text {
                Some(t) => raise!(
                    lib::PROV,
                    reason::PROV_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE,
                    FUNC,
                    t
                ),
                None => raise!(
                    lib::PROV,
                    reason::PROV_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE,
                    FUNC
                ),
            }
            return 0;
        }
        match pad {
            RSA_PKCS1_PADDING | RSA_PKCS1_PSS_PADDING if sig => {}
            RSA_PKCS1_OAEP_PADDING if !sig => {}
            RSA_PKCS1_OAEP_PADDING => {
                raise!(
                    lib::PROV,
                    reason::PROV_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE,
                    FUNC,
                    "OAEP padding not allowed for signing / verifying"
                );
                return 0;
            }
            RSA_NO_PADDING if sig => {
                raise!(
                    lib::PROV,
                    reason::PROV_INVALID_PADDING_MODE,
                    c"rsa_check_padding"
                );
                return 0;
            }
            RSA_NO_PADDING => {
                rsa_padding_refused(
                    FUNC,
                    "raw RSA (RSA_NO_PADDING)",
                    "unpadded RSA is malleable and leaks structure; use RSA_PKCS1_OAEP_PADDING",
                );
                return 0;
            }
            RSA_PKCS1_PADDING => {
                rsa_padding_refused(
                    FUNC,
                    "RSAES-PKCS1-v1_5 encryption",
                    "vulnerable to Bleichenbacher padding-oracle attacks; use RSA_PKCS1_OAEP_PADDING",
                );
                return 0;
            }
            RSA_X931_PADDING => {
                raise!(
                    lib::EVP,
                    reason::UNSUPPORTED,
                    FUNC,
                    "X9.31 RSA padding is not provided by OpenTLS (use RSA_PKCS1_PSS_PADDING)"
                );
                return 0;
            }
            RSA_PKCS1_PSS_PADDING => return 0,
            _ => {
                raise!(
                    lib::PROV,
                    reason::PROV_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE,
                    FUNC
                );
                return 0;
            }
        }
        c.padding = pad;
        1
    })
}

/// `EVP_PKEY_CTX_get_rsa_padding`.
///
/// # Safety
///
/// `ctx`: valid context; `pad`: writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_CTX_get_rsa_padding(
    ctx: *mut EvpPkeyCtx,
    pad: *mut c_int,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `rsa_ctx`.
        match unsafe { rsa_ctx(ctx) } {
            Ok(c) => {
                // SAFETY: `pad` null or writable (contract).
                unsafe { ffi::set(pad, c.padding) };
                1
            }
            Err(r) => r,
        }
    })
}

/// `EVP_PKEY_CTX_set_rsa_pss_saltlen` (PSS padding set beforehand).
///
/// # Safety
///
/// `ctx`: valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_CTX_set_rsa_pss_saltlen(
    ctx: *mut EvpPkeyCtx,
    len: c_int,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `rsa_ctx`.
        let c = match unsafe { rsa_ctx(ctx) } {
            Ok(c) => c,
            Err(r) => return r,
        };
        if c.padding != RSA_PKCS1_PSS_PADDING {
            raise!(
                lib::PROV,
                reason::PROV_NOT_SUPPORTED,
                c"rsa_set_ctx_params",
                "PSS saltlen can only be specified if PSS padding has been specified first"
            );
            return 0;
        }
        if len < -4 {
            raise!(
                lib::PROV,
                reason::PROV_INVALID_SALT_LENGTH,
                c"rsa_set_ctx_params"
            );
            return 0;
        }
        if let Some(r) = c.pss_restrict()
            && !pss_saltlen_allowed(r, len, matches!(c.op, Op::Verify | Op::VerifyRaw))
        {
            return 0;
        }
        c.saltlen = Some(len);
        1
    })
}

/// Salt requested for a restricted RSA-PSS key: refusal of a salt
/// below the minimum, or determined automatically at signing.
fn pss_saltlen_allowed(r: PssRestrict, len: c_int, verify: bool) -> bool {
    const FUNC: &CStr = c"rsa_set_ctx_params";
    let min = r.salt;
    let mdlen = r.digest.output_len();
    match len {
        -2 | -4 if !verify => {
            raise!(
                lib::PROV,
                reason::PROV_INVALID_SALT_LENGTH,
                FUNC,
                "Cannot use autodetected salt length"
            );
            false
        }
        -1 if min > mdlen => {
            raise!(
                lib::PROV,
                reason::PROV_PSS_SALTLEN_TOO_SMALL,
                FUNC,
                &format!(
                    "Should be more than {min}, but would be set to match digest size ({mdlen})"
                )
            );
            false
        }
        n if n >= 0 && usize::try_from(n).unwrap_or(0) < min => {
            raise!(
                lib::PROV,
                reason::PROV_PSS_SALTLEN_TOO_SMALL,
                FUNC,
                &format!("Should be more than {min}, but would be set to {n}")
            );
            false
        }
        _ => true,
    }
}

/// Declares the RSA digest settings (null `EVP_MD`: default).
macro_rules! rsa_md_setters {
    ($($(#[$d:meta])* $name:ident => $field:ident;)+) => {$(
        $(#[$d])*
        ///
        /// # Safety
        ///
        /// `ctx`: valid context; `md`: null or valid `EVP_MD`.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(ctx: *mut EvpPkeyCtx, md: *const crate::digest::EvpMd) -> c_int {
            ffi::guard(0, || {
                // SAFETY: (a)–(c) the pointer arguments come unchanged from
                // this function's caller: its `# Safety` contract (pointers
                // null or valid for their lengths, exclusive access for the
                // call) covers that of `rsa_ctx`.
                match unsafe { rsa_ctx(ctx) } {
                    Ok(c) => match crate::digest::optional(md, c"EVP_PKEY_CTX_set_rsa_oaep_md") {
                        Ok(a) => {
                            c.$field = a;
                            1
                        }
                        Err(()) => 0,
                    },
                    Err(r) => r,
                }
            })
        }
    )+};
}

rsa_md_setters! {
    /// `EVP_PKEY_CTX_set_rsa_oaep_md` (the OpenSSL default, SHA-1, is
    /// refused for encryption).
    EVP_PKEY_CTX_set_rsa_oaep_md => oaep_md;
}

/// `EVP_PKEY_CTX_set_rsa_mgf1_md` (restricted RSA-PSS key: MGF1 imposed).
///
/// # Safety
///
/// `ctx`: valid context; `md`: null or valid `EVP_MD`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_CTX_set_rsa_mgf1_md(
    ctx: *mut EvpPkeyCtx,
    md: *const crate::digest::EvpMd,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `rsa_ctx`.
        let c = match unsafe { rsa_ctx(ctx) } {
            Ok(c) => c,
            Err(r) => return r,
        };
        let Ok(alg) = crate::digest::optional(md, c"EVP_PKEY_CTX_set_rsa_mgf1_md") else {
            return 0;
        };
        if let Some(a) = alg
            && !pss_digest_allowed(c.pss_restrict(), a, true)
        {
            return 0;
        }
        c.mgf1 = alg;
        1
    })
}

/// RSA-PSS generation context (`-2` and `command not supported`
/// otherwise).
///
/// # Safety
///
/// `ctx`: null or valid context.
unsafe fn pss_gen_ctx<'a>(ctx: *mut EvpPkeyCtx) -> Result<&'a mut EvpPkeyCtx, c_int> {
    // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
    // this library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    let Some(c) = (unsafe { ctx_mut(ctx) }) else {
        return Err(-1);
    };
    if c.op == Op::None {
        raise!(
            lib::EVP,
            reason::EVP_NO_OPERATION_SET,
            c"EVP_PKEY_CTX_set_params"
        );
        return Err(-1);
    }
    // Other type: -2 without an error (like OpenSSL).
    if c.kind != Kind::RsaPss {
        return Err(-2);
    }
    if c.op != Op::Keygen {
        raise!(
            lib::EVP,
            reason::EVP_COMMAND_NOT_SUPPORTED,
            c"EVP_PKEY_CTX_set_params"
        );
        return Err(-2);
    }
    Ok(c)
}

/// Digest of an RSA-PSS restriction by name (SHA-1 refused).
fn pss_digest_by_name(n: &str, func: &CStr) -> Option<DigestAlgorithm> {
    match DigestAlgorithm::from_name(n) {
        Ok(a) if a.is_xof() => {
            raise!(lib::PROV, reason::PROV_XOF_DIGESTS_NOT_ALLOWED, func);
            None
        }
        Ok(a) => Some(a),
        Err(e @ crypto_core::Error::Prohibited { .. }) => {
            err::prohibited(func, n, &e);
            None
        }
        _ => {
            raise!(
                lib::PROV,
                reason::PROV_INVALID_DIGEST,
                func,
                &format!("{n} could not be fetched")
            );
            None
        }
    }
}

/// Digest of an RSA-PSS restriction by object (`NULL` refused).
fn pss_digest_by_object(md: *const crate::digest::EvpMd, func: &CStr) -> Option<DigestAlgorithm> {
    match crate::digest::algorithm(md) {
        None => {
            raise!(lib::EVP, reason::EVP_INVALID_DIGEST, func);
            None
        }
        Some(a) if a.is_xof() => {
            raise!(lib::PROV, reason::PROV_XOF_DIGESTS_NOT_ALLOWED, func);
            None
        }
        a => a,
    }
}

/// Declares the restriction settings of an RSA-PSS key to generate.
macro_rules! pss_keygen_md {
    ($($(#[$d:meta])* $name:ident, $name_s:ident => $field:ident;)+) => {$(
        $(#[$d])*
        ///
        /// # Safety
        ///
        /// `ctx`: valid context; `md`: valid `EVP_MD`.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(ctx: *mut EvpPkeyCtx, md: *const crate::digest::EvpMd) -> c_int {
            ffi::guard(0, || {
                // SAFETY: (a)–(c) the pointer arguments come unchanged from
                // this function's caller: its `# Safety` contract (pointers
                // null or valid for their lengths, exclusive access for the
                // call) covers that of `pss_gen_ctx`.
                let c = match unsafe { pss_gen_ctx(ctx) } {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                let Some(a) = pss_digest_by_object(md, c"EVP_PKEY_CTX_set_params") else {
                    c.pss_gen.refused = true;
                    return 0;
                };
                c.pss_gen.$field = Some(a);
                1
            })
        }

        #[doc = concat!("`", stringify!($name_s), "`.")]
        ///
        /// # Safety
        ///
        /// `ctx`: valid context; valid or null C strings.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name_s(
            ctx: *mut EvpPkeyCtx,
            mdname: *const c_char,
            _props: *const c_char,
        ) -> c_int {
            ffi::guard(0, || {
                // SAFETY: (a)–(c) the pointer arguments come unchanged from
                // this function's caller: its `# Safety` contract (pointers
                // null or valid for their lengths, exclusive access for the
                // call) covers that of `pss_gen_ctx`.
                let c = match unsafe { pss_gen_ctx(ctx) } {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                // SAFETY: valid or null C string (contract).
                let Some(a) = (unsafe { ffi::cstr_utf8(mdname) })
                    .and_then(|n| pss_digest_by_name(n, c"EVP_PKEY_CTX_set_params"))
                else {
                    c.pss_gen.refused = true;
                    return 0;
                };
                c.pss_gen.$field = Some(a);
                1
            })
        }
    )+};
}

pss_keygen_md! {
    /// `EVP_PKEY_CTX_set_rsa_pss_keygen_md`.
    EVP_PKEY_CTX_set_rsa_pss_keygen_md, EVP_PKEY_CTX_set_rsa_pss_keygen_md_name => digest;
    /// `EVP_PKEY_CTX_set_rsa_pss_keygen_mgf1_md`.
    EVP_PKEY_CTX_set_rsa_pss_keygen_mgf1_md, EVP_PKEY_CTX_set_rsa_pss_keygen_mgf1_md_name => mgf1;
}

/// `EVP_PKEY_CTX_set_rsa_pss_keygen_saltlen`.
///
/// # Safety
///
/// `ctx`: valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_CTX_set_rsa_pss_keygen_saltlen(
    ctx: *mut EvpPkeyCtx,
    saltlen: c_int,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `pss_gen_ctx`.
        let c = match unsafe { pss_gen_ctx(ctx) } {
            Ok(c) => c,
            Err(r) => return r,
        };
        let Ok(n) = usize::try_from(saltlen) else {
            raise!(
                lib::PROV,
                reason::PROV_INVALID_SALT_LENGTH,
                c"rsa_gen_set_params"
            );
            c.pss_gen.refused = true;
            return 0;
        };
        c.pss_gen.salt = Some(n);
        1
    })
}

/// `EVP_PKEY_CTX_set0_rsa_oaep_label`: takes ownership of `label`
/// (allocated by `OPENSSL_malloc`).
///
/// # Safety
///
/// `ctx`: valid context; `label`: null or `len` bytes allocated by
/// `OPENSSL_malloc`, handed over.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_CTX_set0_rsa_oaep_label(
    ctx: *mut EvpPkeyCtx,
    label: *mut c_void,
    len: c_int,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `rsa_ctx`.
        let c = match unsafe { rsa_ctx(ctx) } {
            Ok(c) => c,
            Err(r) => return r,
        };
        let n = usize::try_from(len).unwrap_or(0);
        // SAFETY: `n` readable bytes (contract).
        c.oaep_label = unsafe { ffi::bytes(label.cast::<u8>().cast_const(), n) }
            .unwrap_or(&[])
            .to_vec();
        // SAFETY: buffer handed over, allocated by `OPENSSL_malloc` (contract).
        unsafe { crate::mem::CRYPTO_free(label, core::ptr::null(), 0) };
        1
    })
}

/// Refusal of a too small RSA size (§0.2).
fn short_rsa(func: &CStr) {
    let e = crypto_core::rsa::RsaPublicKey::new(&[0xC3; 128], &[1, 0, 1])
        .err()
        .unwrap_or(crypto_core::Error::InvalidParameter);
    err::prohibited(func, "RSA < 2048 bits", &e);
}

/// `EVP_PKEY_CTX_set_rsa_keygen_bits` (≥ 2048, otherwise explicit refusal).
///
/// # Safety
///
/// `ctx`: valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_CTX_set_rsa_keygen_bits(
    ctx: *mut EvpPkeyCtx,
    bits: c_int,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `rsa_ctx`.
        let c = match unsafe { rsa_ctx(ctx) } {
            Ok(c) => c,
            Err(r) => return r,
        };
        match usize::try_from(bits) {
            Ok(b) if b >= crypto_core::policy::MIN_RSA_BITS => {
                c.rsa_bits = b;
                1
            }
            _ => {
                short_rsa(c"EVP_PKEY_CTX_set_rsa_keygen_bits");
                0
            }
        }
    })
}

/// `EVP_PKEY_CTX_set1_rsa_keygen_pubexp` (copy of `pubexp`).
///
/// # Safety
///
/// `ctx`: valid context; `pubexp`: valid `BIGNUM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_CTX_set1_rsa_keygen_pubexp(
    ctx: *mut EvpPkeyCtx,
    pubexp: *mut crate::bn::Bignum,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `rsa_ctx`.
        let c = match unsafe { rsa_ctx(ctx) } {
            Ok(c) => c,
            Err(r) => return r,
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `magnitude`.
        match unsafe { crate::bn::magnitude(pubexp) } {
            Some(e) => {
                c.rsa_e = e;
                1
            }
            None => 0,
        }
    })
}

/// Declares `EVP_PKEY_encrypt_init` / `EVP_PKEY_decrypt_init`.
macro_rules! crypt_inits {
    ($($name:ident => $op:expr;)+) => {$(
        #[doc = concat!("`", stringify!($name), "` (RSA).")]
        ///
        /// # Safety
        ///
        /// `ctx`: null or valid context.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(ctx: *mut EvpPkeyCtx) -> c_int {
            ffi::guard(0, || {
                // SAFETY: (a) `ctx`: null (gives `None`) or a live object
                // handed out by this library (C contract), aligned by its
                // `Box`; (b) valid for the whole object; (c) exclusive borrow
                // for the call (the C API forbids concurrent use of one
                // object).
                let Some(c) = (unsafe { ctx_mut(ctx) }) else {
                    return 0;
                };
                if c.kind == Kind::RsaPss && c.pkey.is_some() {
                    // `EVP_PKEY_OP_ENCRYPT` / `EVP_PKEY_OP_DECRYPT`.
                    let opnum = if $op == Op::Encrypt { 512 } else { 1024 };
                    raise!(
                        lib::PROV,
                        reason::PROV_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE,
                        c"ossl_rsa_key_op_get_protect",
                        &format!("operation: {opnum}")
                    );
                    return 0;
                }
                if c.kind != Kind::Rsa || c.pkey.is_none() {
                    raise!(
                        lib::EVP,
                        reason::EVP_OPERATION_NOT_SUPPORTED_FOR_KEYTYPE,
                        c"evp_pkey_asym_cipher_init"
                    );
                    return -2;
                }
                c.op = $op;
                c.padding = RSA_PKCS1_PADDING;
                1
            })
        }
    )+};
}

crypt_inits! {
    EVP_PKEY_encrypt_init => Op::Encrypt;
    EVP_PKEY_decrypt_init => Op::Decrypt;
}

/// Effective OAEP digest, or explicit refusal (PKCS#1 v1.5, SHA-1 by
/// default).
fn oaep_params(c: &EvpPkeyCtx, func: &CStr) -> Option<(DigestAlgorithm, DigestAlgorithm)> {
    if c.padding != RSA_PKCS1_OAEP_PADDING {
        rsa_padding_refused(
            func,
            "RSAES-PKCS1-v1_5 (OpenSSL's default RSA encryption padding)",
            "vulnerable to Bleichenbacher padding-oracle attacks; call \
             EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING)",
        );
        return None;
    }
    let Some(md) = c.oaep_md else {
        rsa_padding_refused(
            func,
            "RSA-OAEP with SHA-1 (OpenSSL's default OAEP digest)",
            "SHA-1 is not allowed; call EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256())",
        );
        return None;
    };
    Some((md, c.mgf1.unwrap_or(md)))
}

/// `EVP_PKEY_encrypt`: RSA-OAEP; `out` null: size.
///
/// # Safety
///
/// `ctx`: valid context; `out`: null or `*outlen` bytes; `outlen`:
/// writable; `in_`: `inlen` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_encrypt(
    ctx: *mut EvpPkeyCtx,
    out: *mut c_uchar,
    outlen: *mut usize,
    in_: *const c_uchar,
    inlen: usize,
) -> c_int {
    const FUNC: &CStr = c"rsa_encrypt";
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ctx_mut(ctx) }) else {
            return -1;
        };
        if c.op != Op::Encrypt {
            return not_initialized(c"EVP_PKEY_encrypt");
        }
        let Some(Key::Rsa { pk, .. }) = c.pkey.as_ref().map(|k| &*k.get().key) else {
            return 0;
        };
        if outlen.is_null() {
            return 0;
        }
        let size = pk.size();
        if out.is_null() {
            // SAFETY: `outlen` non-null, writable (contract).
            unsafe { ffi::set(outlen, size) };
            return 1;
        }
        // SAFETY: `outlen` non-null, readable (contract).
        if unsafe { outlen.read_unaligned() } < size {
            raise!(lib::PROV, reason::PROV_OUTPUT_BUFFER_TOO_SMALL, FUNC);
            return 0;
        }
        let Some((md, mgf1)) = oaep_params(c, FUNC) else {
            return 0;
        };
        // SAFETY: `inlen` readable bytes (contract).
        let Some(msg) = (unsafe { ffi::bytes(in_, inlen) }) else {
            return 0;
        };
        let mut ct = vec![0u8; size];
        if pk
            .encrypt_oaep(md, mgf1, &c.oaep_label, msg, &mut ct)
            .is_err()
        {
            raise!(
                lib::RSA,
                reason::RSA_DATA_TOO_LARGE_FOR_KEY_SIZE,
                c"ossl_rsa_padding_add_PKCS1_OAEP_mgf1_ex"
            );
            return 0;
        }
        // SAFETY: `outlen` writable; `out`: `size` bytes (checked).
        unsafe { emit(&ct, out, outlen) }
    })
}

/// `EVP_PKEY_decrypt`: RSA-OAEP; `out` null: size.
///
/// # Safety
///
/// `ctx`: valid context; `out`: null or `*outlen` bytes; `outlen`:
/// writable; `in_`: `inlen` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_decrypt(
    ctx: *mut EvpPkeyCtx,
    out: *mut c_uchar,
    outlen: *mut usize,
    in_: *const c_uchar,
    inlen: usize,
) -> c_int {
    const FUNC: &CStr = c"rsa_decrypt";
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ctx_mut(ctx) }) else {
            return -1;
        };
        if c.op != Op::Decrypt {
            return not_initialized(c"EVP_PKEY_decrypt");
        }
        let Some(Key::Rsa {
            sk: Some(sk), pk, ..
        }) = c.pkey.as_ref().map(|k| &*k.get().key)
        else {
            return 0;
        };
        if outlen.is_null() {
            return 0;
        }
        let size = pk.size();
        if out.is_null() {
            // SAFETY: `outlen` non-null, writable (contract).
            unsafe { ffi::set(outlen, size) };
            return 1;
        }
        let Some((md, mgf1)) = oaep_params(c, FUNC) else {
            return 0;
        };
        // SAFETY: `outlen` non-null, readable (contract).
        let cap = unsafe { outlen.read_unaligned() };
        if cap < size {
            raise!(lib::PROV, reason::PROV_BAD_LENGTH, FUNC);
            return 0;
        }
        if inlen != size {
            raise!(
                lib::RSA,
                reason::RSA_OAEP_DECODING_ERROR,
                c"RSA_padding_check_PKCS1_OAEP_mgf1"
            );
            return 0;
        }
        // SAFETY: `inlen` readable bytes (contract).
        let Some(ct) = (unsafe { ffi::bytes(in_, inlen) }) else {
            return 0;
        };
        let mut pt = SecretBytes::zeroed(size);
        let Ok(n) = sk.decrypt_oaep(md, mgf1, &c.oaep_label, ct, pt.expose_secret_mut()) else {
            raise!(
                lib::RSA,
                reason::RSA_OAEP_DECODING_ERROR,
                c"RSA_padding_check_PKCS1_OAEP_mgf1"
            );
            return 0;
        };
        let msg = pt.expose_secret().get(..n).unwrap_or(&[]);
        // SAFETY: `outlen` writable; `out`: `cap ≥ size ≥ n` bytes.
        unsafe { emit(msg, out, outlen) }
    })
}

// ---------------------------------------------------------------------------
// Context parameters (curve)
// ---------------------------------------------------------------------------

/// Sets the curve of an EC context.
fn set_group(c: &mut EvpPkeyCtx, curve: Option<EcCurve>) -> c_int {
    if c.kind != Kind::Ec {
        raise!(
            lib::EVP,
            reason::EVP_COMMAND_NOT_SUPPORTED,
            c"EVP_PKEY_CTX_ctrl"
        );
        return -2;
    }
    match curve {
        Some(cv) => {
            c.group = Some(cv);
            1
        }
        None => 0,
    }
}

/// `EVP_PKEY_CTX_set_ec_paramgen_curve_nid` (`NID_X9_62_prime256v1`,
/// `NID_secp384r1`).
///
/// # Safety
///
/// `ctx`: valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_CTX_set_ec_paramgen_curve_nid(
    ctx: *mut EvpPkeyCtx,
    nid: c_int,
) -> c_int {
    const FUNC: &CStr = c"EVP_PKEY_CTX_set_ec_paramgen_curve_nid";
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ctx_mut(ctx) }) else {
            return 0;
        };
        let curve = match nid {
            415 => Some(EcCurve::P256),
            715 => Some(EcCurve::P384),
            716 => curve_by_name("P-521", FUNC),
            714 => curve_by_name("secp256k1", FUNC),
            713 => curve_by_name("P-224", FUNC),
            n if (921..=934).contains(&n) => curve_by_name("brainpool", FUNC),
            _ => {
                raise!(lib::EC, reason::EC_INVALID_CURVE, FUNC);
                None
            }
        };
        set_group(c, curve)
    })
}

/// `EVP_PKEY_CTX_set_group_name` (`P-256`, `prime256v1`, `secp384r1`…).
///
/// # Safety
///
/// `ctx`: valid context; `name`: valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_CTX_set_group_name(
    ctx: *mut EvpPkeyCtx,
    name: *const c_char,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ctx_mut(ctx) }) else {
            return 0;
        };
        // SAFETY: valid C string (contract).
        let Some(n) = (unsafe { ffi::cstr_utf8(name) }) else {
            return 0;
        };
        let curve = curve_by_name(n, c"EVP_PKEY_CTX_set_group_name");
        set_group(c, curve)
    })
}

/// `EVP_PKEY_CTX_set_params`: `group` (EC); the other keys are
/// ignored.
///
/// # Safety
///
/// `ctx`: valid context; `params`: terminated array or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_CTX_set_params(
    ctx: *mut EvpPkeyCtx,
    params: *const OsslParam,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ctx_mut(ctx) }) else {
            return 0;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `parse`.
        let Some(list) = (unsafe { params::parse(params) }) else {
            return 0;
        };
        for p in &list {
            if p.key == b"group" {
                let curve = p
                    .utf8()
                    .and_then(|n| curve_by_name(n, c"EVP_PKEY_CTX_set_params"));
                if set_group(c, curve) != 1 {
                    return 0;
                }
            }
            if c.kind == Kind::RsaPss && c.op == Op::Keygen {
                match p.key {
                    b"digest" | b"mgf1-digest" => {
                        let Some(a) = p
                            .utf8()
                            .and_then(|n| pss_digest_by_name(n, c"EVP_PKEY_CTX_set_params"))
                        else {
                            c.pss_gen.refused = true;
                            return 0;
                        };
                        if p.key == b"digest" {
                            c.pss_gen.digest = Some(a);
                        } else {
                            c.pss_gen.mgf1 = Some(a);
                        }
                    }
                    b"saltlen" => c.pss_gen.salt = p.as_usize(),
                    _ => {}
                }
            }
            if p.key == b"seed"
                && matches!(c.kind, Kind::MlKem(_) | Kind::MlDsa(_) | Kind::SlhDsa(_))
            {
                let Some(Some(v)) = p.octets() else { return 0 };
                c.seed = Some(SeedBuf(SecretBytes::from_slice(v)));
            }
        }
        1
    })
}

/// `EVP_PKEY_get_utf8_string_param`: `group` (EC).
///
/// # Safety
///
/// `pkey`: valid key; `name`: valid C string; `str_`: null or
/// `max_buf_sz` bytes; `out_len`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_get_utf8_string_param(
    pkey: *const EvpPkey,
    name: *const c_char,
    str_: *mut c_char,
    max_buf_sz: usize,
    out_len: *mut usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `pkey`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(k) = (unsafe { self::pkey(pkey) }) else {
            return 0;
        };
        let pss = k.key.pss_restrict();
        // SAFETY: valid C string (contract).
        let v = match (unsafe { ffi::cstr(name) }, k.key.curve()) {
            (Some(b"group"), Some(c)) => curve_name(c),
            (Some(b"digest"), _) if pss.is_some() => {
                pss.map_or(c"", |r| crate::digest::fetched_name(r.digest))
            }
            (Some(b"mgf1-digest"), _) if pss.is_some_and(|r| r.mgf1.is_some()) => {
                pss.map_or(c"", |r| crate::digest::fetched_name(r.mgf1()))
            }
            _ => return 0,
        };
        let bytes = v.to_bytes_with_nul();
        // SAFETY: `out_len` null or writable (contract).
        unsafe { ffi::set(out_len, v.to_bytes().len()) };
        if str_.is_null() {
            return 1;
        }
        if max_buf_sz < bytes.len() {
            raise!(
                lib::CRYPTO,
                reason::CRYPTO_TOO_SMALL_BUFFER,
                c"get_string_internal"
            );
            return 0;
        }
        // SAFETY: `max_buf_sz ≥ bytes.len()` writable bytes (contract).
        c_int::from(unsafe { ffi::write(str_.cast::<u8>(), bytes) })
    })
}

/// Default digest of a key: `(name, code, digest)`; code 1:
/// advised, 2: mandatory (`UNDEF`: none), -2: no signature.
fn default_digest(k: &Key) -> (&'static CStr, c_int, Option<DigestAlgorithm>) {
    if let Some(r) = k.pss_restrict() {
        return (crate::digest::fetched_name(r.digest), 2, Some(r.digest));
    }
    match k.kind() {
        Some(Kind::Rsa | Kind::RsaPss | Kind::Ec) => (c"SHA256", 1, Some(DigestAlgorithm::Sha256)),
        Some(
            Kind::Ed25519
            | Kind::Ed448
            | Kind::MlDsa(_)
            | Kind::SlhDsa(_)
            | Kind::FnDsa(_)
            | Kind::Composite(_)
            | Kind::Lms
            | Kind::Xmss
            | Kind::XmssMt,
        ) => (c"UNDEF", 2, None),
        _ => (c"", -2, None),
    }
}

/// `EVP_PKEY_get_default_digest_name` (name truncated to `mdname_sz`).
///
/// # Safety
///
/// `pkey`: valid key; `mdname`: null or `mdname_sz` writable
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_get_default_digest_name(
    pkey: *mut EvpPkey,
    mdname: *mut c_char,
    mdname_sz: usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `pkey`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(k) = (unsafe { self::pkey(pkey) }) else {
            return 0;
        };
        let (name, code, _) = default_digest(&k.key);
        if code < 0 || mdname.is_null() || mdname_sz == 0 {
            return code;
        }
        let bytes = name.to_bytes();
        let n = bytes.len().min(mdname_sz - 1);
        let mut out = bytes.get(..n).unwrap_or_default().to_vec();
        out.push(0);
        // SAFETY: `n + 1 ≤ mdname_sz` writable bytes (contract).
        unsafe { ffi::write(mdname.cast(), &out) };
        code
    })
}

/// `EVP_PKEY_get_default_digest_nid`.
///
/// # Safety
///
/// `pkey`: valid key; `pnid`: writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_get_default_digest_nid(
    pkey: *mut EvpPkey,
    pnid: *mut c_int,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `pkey`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(k) = (unsafe { self::pkey(pkey) }) else {
            return 0;
        };
        match default_digest(&k.key) {
            (_, code, Some(md)) => {
                let nid = crate::digest::EVP_MD_get_type(crate::digest::legacy_ptr(md));
                // SAFETY: `pnid` null or writable (contract).
                unsafe { ffi::set(pnid, nid) };
                code
            }
            (_, 2, None) => 0,
            (_, code, None) => code,
        }
    })
}

/// `EVP_PKEY_get_bn_param`: `priv`, `qx`, `qy` (EC).
///
/// # Safety
///
/// `pkey`: valid key; `name`: valid C string; `bn`: writable,
/// `*bn` null or valid `BIGNUM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_get_bn_param(
    pkey: *const EvpPkey,
    name: *const c_char,
    bn: *mut *mut crate::bn::Bignum,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `pkey`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(k) = (unsafe { self::pkey(pkey) }) else {
            return 0;
        };
        if let Key::Rsa { sk, pk, .. } = &*k.key {
            // SAFETY: valid C string (contract).
            let name = unsafe { ffi::cstr(name) };
            let crt = sk.as_ref().and_then(|s| s.crt_components());
            let pick = |i: usize| {
                crt.as_ref()
                    .and_then(|c| c.get(i))
                    .map(SecretBytes::duplicate)
            };
            let v = match name {
                Some(b"n") => Some(SecretBytes::from_vec(pk.n())),
                Some(b"e") => Some(SecretBytes::from_vec(pk.e())),
                Some(b"d") => sk.as_ref().map(|s| s.d()),
                Some(b"rsa-factor1") => pick(0),
                Some(b"rsa-factor2") => pick(1),
                Some(b"rsa-exponent1") => pick(2),
                Some(b"rsa-exponent2") => pick(3),
                Some(b"rsa-coefficient1") => pick(4),
                _ => None,
            };
            let Some(v) = v else { return 0 };
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `store`.
            return c_int::from(unsafe { crate::bn::store(bn, v.expose_secret()) });
        }
        let Key::Ec { sk, pk } = &*k.key else {
            return 0;
        };
        let n = pk.curve().field_len();
        let point = pk.to_sec1(false);
        // SAFETY: valid C string (contract).
        let v = match unsafe { ffi::cstr(name) } {
            Some(b"priv") => match sk {
                Some(s) => s.d(),
                None => return 0,
            },
            Some(b"qx") => SecretBytes::from_slice(point.get(1..=n).unwrap_or(&[])),
            Some(b"qy") => SecretBytes::from_slice(point.get(1 + n..).unwrap_or(&[])),
            _ => return 0,
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `store`.
        c_int::from(unsafe { crate::bn::store(bn, v.expose_secret()) })
    })
}

/// `EVP_PKEY_Q_keygen` (non-variadic part, called by
/// `c/varargs.c`): X25519, X448, ED25519, ED448; `curve` for EC;
/// `bits` for RSA.
///
/// # Safety
///
/// `type_`: valid C string; `curve`: null or valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn opentls_pkey_q_keygen(
    type_: *const c_char,
    curve: *const c_char,
    bits: usize,
) -> *mut EvpPkey {
    const FUNC: &CStr = c"inner_evp_generic_fetch";
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: valid C string (contract).
        let Some(n) = (unsafe { ffi::cstr_utf8(type_) }) else {
            return core::ptr::null_mut();
        };
        let Some(kind) = kind_by_name(FUNC, n) else {
            return core::ptr::null_mut();
        };
        let group = if kind == Kind::Ec {
            // SAFETY: valid or null C string (contract).
            let Some(cn) = (unsafe { ffi::cstr_utf8(curve) }) else {
                return core::ptr::null_mut();
            };
            let Some(cv) = curve_by_name(cn, c"EVP_PKEY_CTX_set_group_name") else {
                return core::ptr::null_mut();
            };
            Some(cv)
        } else {
            None
        };
        let bits = if kind == Kind::RsaPss { 2048 } else { bits };
        if kind.is_rsa() && bits < crypto_core::policy::MIN_RSA_BITS {
            short_rsa(c"EVP_PKEY_Q_keygen");
            return core::ptr::null_mut();
        }
        Key::generate(kind, group, (bits, &[1, 0, 1])).map_or(core::ptr::null_mut(), new_pkey)
    })
}

// ---------------------------------------------------------------------------
// Batch 5: conversion to the `formats-store` types (PEM, DER)
// ---------------------------------------------------------------------------

/// Family of a key, to reproduce OpenSSL's encoding errors.
#[derive(Clone, Copy)]
pub(crate) enum Family {
    /// `EVP_PKEY_new()` without a type.
    Empty,
    /// X25519, X448, Ed25519, Ed448.
    Ecx,
    /// EC.
    Ec,
    /// RSA.
    Rsa,
    /// RSA-PSS.
    RsaPss,
    /// ML-KEM (parameter set name).
    MlKem(&'static str),
    /// ML-DSA (parameter set name).
    MlDsa(&'static str),
    /// SLH-DSA.
    SlhDsa,
    /// Hybrid KEM: no encoding (no encoder in OpenSSL 4.0); also HQC and
    /// Classic McEliece, which have no standard container.
    Hybrid,
    /// Other PKCS#8 / SubjectPublicKeyInfo types without an OpenSSL 4.0
    /// encoder (composite ML-DSA; LMS, XMSS, XMSS^MT public keys; FN-DSA
    /// with OpenTLS's provisional OIDs, decisions.md §1.36): type name.
    Other(&'static str),
}

impl EvpPkey {
    /// Family.
    pub(crate) fn family(&self) -> Family {
        match &*self.key {
            // Parameters only, HMAC secrets: nothing to encode.
            Key::Empty | Key::EcParams(_) | Key::Hmac(_) => Family::Empty,
            Key::X25519 { .. } | Key::X448 { .. } | Key::Ed25519 { .. } | Key::Ed448 { .. } => {
                Family::Ecx
            }
            Key::Ec { .. } => Family::Ec,
            Key::Rsa { pss: Pss::No, .. } => Family::Rsa,
            Key::Rsa { .. } => Family::RsaPss,
            Key::MlKem { pk, .. } => Family::MlKem(pk.params().name()),
            Key::MlDsa { pk, .. } => Family::MlDsa(pk.params().name()),
            Key::SlhDsa { .. } => Family::SlhDsa,
            Key::Hybrid { .. } | Key::Hqc { .. } | Key::McEliece { .. } => Family::Hybrid,
            Key::FnDsa { pk, .. } => Family::Other(pk.params().name()),
            Key::Composite { pk, .. } => Family::Other(pk.params().name()),
            Key::Hss(_) => Family::Other("LMS"),
            Key::Xmss(_) => Family::Other("XMSS"),
            Key::XmssMt(_) => Family::Other("XMSSMT"),
        }
    }

    /// Private key in the `formats-store` format (copy of the material, in
    /// protected memory); `None` without a private part, for an empty
    /// or hybrid key.
    pub(crate) fn store_private(&self) -> Option<formats_store::key::PrivateKey> {
        use formats_store::key::PrivateKey as P;
        Some(match &*self.key {
            Key::X25519 { sk: Some(k), .. } => P::X25519(Box::new(X25519PrivateKey::from_bytes(
                k.to_bytes().expose_secret(),
            ))),
            Key::X448 { sk: Some(k), .. } => P::X448(Box::new(X448PrivateKey::from_bytes(
                k.to_bytes().expose_secret(),
            ))),
            Key::Ed25519 { sk: Some(k), .. } => P::Ed25519(Box::new(Ed25519PrivateKey::from_seed(
                k.seed().expose_secret(),
            ))),
            Key::Ed448 { sk: Some(k), .. } => P::Ed448(Box::new(Ed448PrivateKey::from_seed(
                k.seed().expose_secret(),
            ))),
            Key::Ec { sk: Some(k), pk } => {
                P::Ec(EcPrivateKey::from_bytes(pk.curve(), k.d().expose_secret()).ok()?)
            }
            Key::Rsa {
                sk: Some(k),
                pk,
                pss,
            } => {
                let (n, e, d) = (pk.n(), pk.e(), k.d());
                let sk = match k.crt_components() {
                    Some([p, q, dp, dq, qinv]) => RsaPrivateKey::new(
                        &n,
                        &e,
                        d.expose_secret(),
                        Some(RsaCrtComponents {
                            p: p.expose_secret(),
                            q: q.expose_secret(),
                            dp: dp.expose_secret(),
                            dq: dq.expose_secret(),
                            qinv: qinv.expose_secret(),
                        }),
                    ),
                    None => RsaPrivateKey::new(&n, &e, d.expose_secret(), None),
                };
                let sk = sk.ok()?;
                match pss {
                    Pss::No => P::Rsa(sk),
                    Pss::Any => P::RsaPss {
                        key: sk,
                        params: None,
                    },
                    Pss::Restricted(r) => P::RsaPss {
                        key: sk,
                        params: Some(r.params().to_der().ok()?),
                    },
                }
            }
            Key::MlKem { sk: Some(k), pk } => P::MlKem(Box::new(match k.seed() {
                Some(s) => MlKemDecapsKey::from_seed(pk.params(), s.expose_secret()),
                None => {
                    MlKemDecapsKey::from_bytes(pk.params(), k.to_bytes().expose_secret()).ok()?
                }
            })),
            Key::MlDsa { sk: Some(k), pk } => P::MlDsa(match k.seed() {
                Some(s) => MlDsaPrivateKey::from_seed(pk.params(), s.expose_secret()),
                None => {
                    MlDsaPrivateKey::from_bytes(pk.params(), k.to_bytes().expose_secret()).ok()?
                }
            }),
            Key::SlhDsa { sk: Some(k), pk } => P::SlhDsa(
                SlhDsaPrivateKey::from_bytes(pk.params(), k.to_bytes().expose_secret()).ok()?,
            ),
            Key::Composite { sk: Some(k), pk } => P::CompositeMlDsa(Box::new(
                CompositeMlDsaPrivateKey::from_bytes(
                    pk.params(),
                    k.to_bytes().ok()?.expose_secret(),
                )
                .ok()?,
            )),
            // Provisional private OID (decisions.md §1.36): the key exists
            // only because the application asked for FN-DSA by name.
            Key::FnDsa { sk: Some(k), pk } => P::FnDsa(Box::new(
                FnDsaPrivateKey::from_bytes(pk.params(), k.to_bytes().expose_secret()).ok()?,
            )),
            _ => return None,
        })
    }

    /// Public key in the `formats-store` format; `None` for an empty
    /// or hybrid key.
    pub(crate) fn store_public(&self) -> Option<formats_store::key::PublicKey> {
        use formats_store::key::PublicKey as P;
        Some(match &*self.key {
            Key::X25519 { pk, .. } => P::X25519(*pk),
            Key::X448 { pk, .. } => P::X448(*pk),
            Key::Ed25519 { pk, .. } => P::Ed25519(*pk),
            Key::Ed448 { pk, .. } => P::Ed448(*pk),
            Key::Ec { pk, .. } => P::Ec(pk.clone()),
            Key::Rsa {
                pk, pss: Pss::No, ..
            } => P::Rsa(pk.clone()),
            Key::Rsa {
                pk, pss: Pss::Any, ..
            } => P::RsaPss {
                key: pk.clone(),
                params: None,
            },
            Key::Rsa {
                pk,
                pss: Pss::Restricted(r),
                ..
            } => P::RsaPss {
                key: pk.clone(),
                params: Some(r.params().to_der().ok()?),
            },
            Key::MlKem { pk, .. } => P::MlKem(pk.clone()),
            Key::MlDsa { pk, .. } => P::MlDsa(pk.clone()),
            Key::SlhDsa { pk, .. } => P::SlhDsa(pk.clone()),
            Key::Composite { pk, .. } => P::CompositeMlDsa(pk.clone()),
            Key::Hss(pk) => P::Hss((**pk).clone()),
            Key::Xmss(pk) => P::Xmss((**pk).clone()),
            Key::XmssMt(pk) => P::XmssMt((**pk).clone()),
            Key::FnDsa { pk, .. } => P::FnDsa((**pk).clone()),
            Key::Empty
            | Key::Hybrid { .. }
            | Key::Hqc { .. }
            | Key::McEliece { .. }
            | Key::EcParams(_)
            | Key::Hmac(_) => return None,
        })
    }

    /// Does it have a private part?
    pub(crate) fn has_private(&self) -> bool {
        self.key.private().is_some()
    }
}

/// Key from a C pointer (batch 5).
///
/// # Safety
///
/// `p`: null or valid (not freed) key during `'a`.
pub(crate) unsafe fn pkey_ref<'a>(p: *const EvpPkey) -> Option<&'a EvpPkey> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { pkey(p) }
}

/// Errors for a wrong signature as seen by `ASN1_item_verify_ctx`
/// (`X509_verify`, `X509_REQ_verify`): provider error according to the type
/// of the key `pkey`, then ASN.1's `EVP lib`, like OpenSSL.
///
/// # Safety
///
/// `pkey`: null or valid key.
pub(crate) unsafe fn raise_item_verify_failure(pkey: *const EvpPkey) {
    // SAFETY: (a) `pkey`: null (gives `None`) or a live object handed out by
    // this library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    let kind = unsafe { pkey_ref(pkey) }.and_then(|k| k.key.kind());
    match kind {
        Some(Kind::Ec) => raise!(
            lib::EVP,
            reason::EVP_PROVIDER_SIGNATURE_FAILURE,
            c"EVP_DigestVerifyFinal",
            "ECDSA digest_verify_final:"
        ),
        Some(
            k @ (Kind::Ed25519
            | Kind::Ed448
            | Kind::MlDsa(_)
            | Kind::FnDsa(_)
            | Kind::Composite(_)
            | Kind::Lms
            | Kind::Xmss
            | Kind::XmssMt),
        ) => raise!(
            lib::EVP,
            reason::EVP_PROVIDER_SIGNATURE_FAILURE,
            c"EVP_DigestVerify",
            &format!("{} digest_verify:", k.name().to_string_lossy())
        ),
        Some(k @ Kind::SlhDsa(_)) => raise!(
            lib::EVP,
            reason::EVP_PROVIDER_SIGNATURE_FAILURE,
            c"EVP_DigestVerify",
            &format!(
                "{} digest_verify:{}",
                k.name().to_string_lossy(),
                k.description().to_string_lossy()
            )
        ),
        _ => {
            raise!(lib::RSA, reason::RSA_BAD_SIGNATURE, c"ossl_rsa_verify");
            raise!(lib::PROV, reason::RSA_LIB, c"rsa_verify_directly");
        }
    }
    raise!(lib::ASN1, reason::EVP_LIB, c"ASN1_item_verify_ctx");
}

/// RSA-PSS restrictions of a key read (DER `RSASSA-PSS-params`, absent:
/// unrestricted); error recorded (SHA-1 proscribed…).
fn pss_from_der(der: Option<&[u8]>, func: &CStr) -> Option<Pss> {
    let Some(der) = der else {
        return Some(Pss::Any);
    };
    match formats_store::signature::PssParams::from_der(der) {
        Ok(p) => Some(Pss::Restricted(PssRestrict {
            digest: p.digest,
            mgf1: Some(p.mgf1),
            salt: p.salt_len,
        })),
        Err(formats_store::Error::Crypto(e @ crypto_core::Error::Prohibited { .. })) => {
            err::prohibited(func, "RSA-PSS key restriction", &e);
            None
        }
        Err(_) => {
            raise!(
                lib::RSA,
                reason::RSA_INVALID_PSS_PARAMETERS,
                c"ossl_rsa_pss_params_30_fromdata"
            );
            None
        }
    }
}

/// Is `name` a key type with a PKCS#8 / SPKI format (`OSSL_DECODER`)? The
/// TLS hybrid KEMs, MAC and KDF "types" have none.
pub(crate) fn has_key_format(name: &str) -> bool {
    Kind::from_name(name).is_some_and(|k| !matches!(k, Kind::Hybrid(_) | Kind::Hmac | Kind::Hkdf))
}

/// New parameter-only EC key (one reference): `PEM_read_bio_Parameters`.
pub(crate) fn ec_params(c: EcCurve) -> *mut EvpPkey {
    new_pkey(Key::EcParams(c))
}

/// New key (one reference) from a private key read by
/// `formats-store`; `None` (error recorded) for refused RSA-PSS
/// restrictions.
pub(crate) fn from_store_private(
    k: formats_store::key::PrivateKey,
    func: &CStr,
) -> Option<*mut EvpPkey> {
    use formats_store::key::PrivateKey as P;
    let key = match k {
        P::X25519(sk) => {
            let pk = sk.public_key();
            Key::X25519 { sk: Some(*sk), pk }
        }
        P::X448(sk) => {
            let pk = sk.public_key();
            Key::X448 { sk: Some(*sk), pk }
        }
        P::Ed25519(sk) => {
            let pk = sk.public_key();
            Key::Ed25519 { sk: Some(*sk), pk }
        }
        P::Ed448(sk) => {
            let pk = sk.public_key();
            Key::Ed448 { sk: Some(*sk), pk }
        }
        P::Ec(sk) => {
            let pk = sk.public_key().clone();
            Key::Ec { sk: Some(sk), pk }
        }
        P::Rsa(sk) => {
            let pk = sk.public_key().clone();
            Key::Rsa {
                sk: Some(Box::new(sk)),
                pk,
                pss: Pss::No,
            }
        }
        P::RsaPss { key, params } => {
            let pss = pss_from_der(params.as_deref(), func)?;
            let pk = key.public_key().clone();
            Key::Rsa {
                sk: Some(Box::new(key)),
                pk,
                pss,
            }
        }
        P::MlKem(sk) => {
            let pk = Box::new(sk.encaps_key());
            Key::MlKem { sk: Some(sk), pk }
        }
        P::MlDsa(sk) => {
            let pk = sk.public_key().clone();
            Key::MlDsa {
                sk: Some(Box::new(sk)),
                pk,
            }
        }
        P::SlhDsa(sk) => {
            let pk = sk.public_key().clone();
            Key::SlhDsa {
                sk: Some(Box::new(sk)),
                pk,
            }
        }
        P::CompositeMlDsa(sk) => Key::composite(*sk),
        P::FnDsa(sk) => {
            if !experimental_decoding(func) {
                return None;
            }
            Key::fn_dsa(*sk)
        }
        _ => return None,
    };
    Some(new_pkey(key))
}

/// New public key (one reference) read by `formats-store`;
/// `None` (error recorded) for refused RSA-PSS restrictions.
pub(crate) fn from_store_public(
    k: formats_store::key::PublicKey,
    func: &CStr,
) -> Option<*mut EvpPkey> {
    use formats_store::key::PublicKey as P;
    let key = match k {
        P::X25519(pk) => Key::X25519 { sk: None, pk },
        P::X448(pk) => Key::X448 { sk: None, pk },
        P::Ed25519(pk) => Key::Ed25519 { sk: None, pk },
        P::Ed448(pk) => Key::Ed448 { sk: None, pk },
        P::Ec(pk) => Key::Ec { sk: None, pk },
        P::Rsa(pk) => Key::Rsa {
            sk: None,
            pk,
            pss: Pss::No,
        },
        P::RsaPss { key, params } => Key::Rsa {
            sk: None,
            pk: key,
            pss: pss_from_der(params.as_deref(), func)?,
        },
        P::MlKem(pk) => Key::MlKem { sk: None, pk },
        P::MlDsa(pk) => Key::MlDsa { sk: None, pk },
        P::SlhDsa(pk) => Key::SlhDsa { sk: None, pk },
        P::CompositeMlDsa(pk) => Key::Composite { sk: None, pk },
        P::Hss(pk) => Key::Hss(Box::new(pk)),
        P::Xmss(pk) => Key::Xmss(Box::new(pk)),
        P::XmssMt(pk) => Key::XmssMt(Box::new(pk)),
        P::FnDsa(pk) => {
            if !experimental_decoding(func) {
                return None;
            }
            Key::FnDsa {
                sk: None,
                pk: Box::new(pk),
            }
        }
        _ => return None,
    };
    Some(new_pkey(key))
}

// ---------------------------------------------------------------------------
// Experimental decoding opt-in (decisions.md §1.36)
// ---------------------------------------------------------------------------

/// Property of OpenTLS's experimental decoders (FN-DSA with provisional
/// private OIDs). OpenSSL property queries name provider-defined
/// properties; this one belongs to OpenTLS.
pub(crate) const EXPERIMENTAL_PROPERTY: &str = "opentls.experimental";

std::thread_local! {
    /// Decoding of experimental key types allowed for the current call
    /// (set by [`experimental_scope`]).
    static EXPERIMENTAL_DECODING: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// Restores the previous opt-in state when dropped.
pub(crate) struct ExperimentalScope(bool);

impl Drop for ExperimentalScope {
    fn drop(&mut self) {
        EXPERIMENTAL_DECODING.with(|e| e.set(self.0));
    }
}

/// Does the property query `propq` select the experimental decoders?
/// True when one of its comma-separated clauses is
/// `opentls.experimental=yes` (or `opentls.experimental`, OpenSSL's
/// shorthand for `=yes`), optionally preceded by `?` (OpenSSL's optional
/// clause, ignored by OpenSSL builds that lack the property).
pub(crate) fn propq_selects_experimental(propq: &[u8]) -> bool {
    propq.split(|b| *b == b',').any(|clause| {
        let c = clause.trim_ascii();
        let c = c.strip_prefix(b"?").unwrap_or(c).trim_ascii();
        let (name, value) = match c.iter().position(|b| *b == b'=') {
            Some(i) => (
                c.get(..i).unwrap_or_default().trim_ascii(),
                c.get(i + 1..).unwrap_or_default().trim_ascii(),
            ),
            None => (c, &b"yes"[..]),
        };
        name.eq_ignore_ascii_case(EXPERIMENTAL_PROPERTY.as_bytes())
            && (value.eq_ignore_ascii_case(b"yes") || value.eq_ignore_ascii_case(b"\"yes\""))
    })
}

/// Opts the current call into decoding experimental key types when the
/// C string `propq` selects them ([`propq_selects_experimental`]); the
/// previous state comes back when the returned scope is dropped.
///
/// # Safety
///
/// `propq`: null or a C string (bounded read).
pub(crate) unsafe fn experimental_scope(propq: *const c_char) -> ExperimentalScope {
    // SAFETY: (a)–(c) `propq`: null (gives `None`) or a NUL-terminated C
    // string (C contract), read at most up to the `ffi` bound, during the
    // call only.
    let on = unsafe { ffi::cstr(propq) }.is_some_and(propq_selects_experimental);
    ExperimentalScope(EXPERIMENTAL_DECODING.with(|e| e.replace(on)))
}

/// May the current call decode an experimental key type? Otherwise the
/// refusal is recorded for `func`.
fn experimental_decoding(func: &CStr) -> bool {
    if EXPERIMENTAL_DECODING.with(core::cell::Cell::get) {
        return true;
    }
    raise!(
        lib::EVP,
        reason::UNSUPPORTED,
        func,
        "FN-DSA key with a provisional, non-interoperable OpenTLS OID (decisions.md \
         §1.36): decode it with the property query \"?opentls.experimental=yes\""
    );
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pss_salt_length_mapping() {
        // OpenSSL's special values: -1 digest, -2 max (sign) / auto
        // (verify), -3 max, -4 auto bounded by the digest.
        assert_eq!(pss_saltlen(None, true), PssSaltLen::AutoDigestMax);
        assert_eq!(pss_saltlen(None, false), PssSaltLen::Auto);
        assert_eq!(pss_saltlen(Some(-1), true), PssSaltLen::Digest);
        assert_eq!(pss_saltlen(Some(-2), true), PssSaltLen::Max);
        assert_eq!(pss_saltlen(Some(-2), false), PssSaltLen::Auto);
        assert_eq!(pss_saltlen(Some(-3), false), PssSaltLen::Max);
        assert_eq!(pss_saltlen(Some(-4), false), PssSaltLen::AutoDigestMax);
        assert_eq!(pss_saltlen(Some(20), true), PssSaltLen::Len(20));
        assert_eq!(pss_saltlen(Some(-9), true), PssSaltLen::Len(0));
    }

    #[test]
    fn curve_names() {
        assert_eq!(curve_by_name("P-256", c"t"), Some(EcCurve::P256));
        assert_eq!(curve_by_name("secp384r1", c"t"), Some(EcCurve::P384));
        assert_eq!(curve_name(EcCurve::P256), c"prime256v1");
        // Removed curves: refused, with an error on the queue.
        crate::err::ERR_clear_error();
        assert_eq!(curve_by_name("secp256k1", c"t"), None);
        assert_ne!(crate::err::ERR_get_error(), 0);
        crate::err::ERR_clear_error();
    }

    #[test]
    fn pss_restrictions() {
        let none = PssGen::default();
        assert_eq!(none.pss(c"t"), Some(Pss::Any));
        // Salt without a digest: RFC 4055 default SHA-1, refused.
        let salt_only = PssGen {
            salt: Some(32),
            ..PssGen::default()
        };
        assert_eq!(salt_only.pss(c"t"), None);
        let refused = PssGen {
            digest: Some(DigestAlgorithm::Sha256),
            refused: true,
            ..PssGen::default()
        };
        assert_eq!(refused.pss(c"t"), None);
        let ok = PssGen {
            digest: Some(DigestAlgorithm::Sha256),
            ..PssGen::default()
        };
        let Some(Pss::Restricted(r)) = ok.pss(c"t") else {
            panic!("expected restriction");
        };
        assert_eq!((r.salt, r.mgf1()), (20, DigestAlgorithm::Sha256));
        // Salt: refusal below the minimum, and of the automatic one at
        // signing only.
        assert!(!pss_saltlen_allowed(r, 19, false));
        assert!(pss_saltlen_allowed(r, 20, false));
        assert!(!pss_saltlen_allowed(r, -2, false));
        assert!(pss_saltlen_allowed(r, -2, true));
        assert!(pss_saltlen_allowed(r, -1, false));
        assert!(!pss_digest_allowed(Some(r), DigestAlgorithm::Sha384, false));
        assert!(pss_digest_allowed(None, DigestAlgorithm::Sha384, false));
        crate::err::clear();
    }
}
