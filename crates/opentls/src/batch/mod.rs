//! Batch operations (`docs/specs/decisions.md` §1.38,
//! `docs/specs/opentls-api.md` §6.6): many independent items in one call,
//! with results never weaker than one call per item.
//!
//! - [`verify_many`]: batch signature verification, with an all-valid fast
//!   path and per-item verdicts ([`BatchVerdict`]).
//! - [`seal_many`] / [`open_many`]: batch AEAD over mixed keys and
//!   algorithms, one result per request (§3.11).
//! - [`hash_many`]: one digest per message (§3.11).

mod aead;
mod hash;
mod verify;

pub use aead::{
    AeadAlgorithm, AeadKey, NONCE_LEN, OpenRequest, SealRequest, TAG_LEN, open_many, seal_many,
};
pub use hash::{HashAlgorithm, hash_many};
pub use verify::{BatchVerdict, verify_many};
