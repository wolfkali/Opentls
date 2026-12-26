//! Post-quantum cryptography (`docs/specs/crypto-core.md` §1.5): ML-KEM (FIPS 203),
//! ML-DSA (FIPS 204), SLH-DSA (FIPS 205), hybrid classical +
//! ML-KEM KEMs (`X25519MLKEM768`…) and composite ML-DSA +
//! classical signatures (RFC 10073, decisions.md §1.15) and FN-DSA
//! (Falcon round 3 pending FIPS 206, decisions.md §1.35), the HQC KEM
//! (specification v5.1 pending FIPS 207, decisions.md §1.35, no TLS group),
//! and the Classic McEliece KEM (round-4 specification, not a NIST standard,
//! decisions.md §1.35; validated by its module's KAT tests and
//! `tests/pqc_mceliece.rs`).
//!
//! Validation: see `tests/pqc_mlkem.rs`, `tests/pqc_mldsa.rs`,
//! `tests/pqc_slhdsa.rs`, `tests/pqc_hybrid.rs` (against OpenSSL 4.0) and
//! `tests/pqc_composite.rs` (vectors of RFC 10073, which OpenSSL 4.0 does
//! not know). Stateful hash-based signatures (LMS / HSS, XMSS / XMSS^MT,
//! verification only, decisions.md §1.35): [`hbs`], validated by
//! `tests/pqc_hbs.rs`.

pub mod composite;
pub mod fndsa;
pub mod hqc;
pub mod hybrid;
pub mod mceliece;
pub mod mlkem;

pub use composite::{CompositeMlDsaParams, CompositeMlDsaPrivateKey, CompositeMlDsaPublicKey};
pub use fndsa::{FnDsaParams, FnDsaPrivateKey, FnDsaPublicKey};
pub use hqc::{HqcDecapsKey, HqcEncapsKey, HqcParams};
pub use hybrid::{HybridDecapsKey, HybridEncapsKey, HybridKemParams};
pub use mceliece::{McElieceDecapsKey, McElieceEncapsKey, McElieceParams};

pub use mlkem::{MlKemDecapsKey, MlKemEncapsKey, MlKemParams};
pub mod mldsa;

pub use mldsa::{MlDsaBatchItem, MlDsaParams, MlDsaPrivateKey, MlDsaPublicKey, mldsa_verify_batch};
pub mod slhdsa;

pub use slhdsa::{SlhDsaParams, SlhDsaPrivateKey, SlhDsaPublicKey};

// Stateful hash-based signatures, verification only (decisions.md §1.35).
pub mod hbs;
