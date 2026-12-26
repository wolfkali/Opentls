//! Batch API (decisions.md §1.38): many **independent** messages or sessions
//! in one call, with SIMD lanes across messages where that pays off.
//!
//! - AEAD: [`chacha20poly1305_seal_many`], [`chacha20poly1305_open_many`],
//!   [`aes_gcm_seal_many`], [`aes_gcm_open_many`] over [`SealItem`] /
//!   [`OpenItem`] lists. Every item has its own key context, nonce,
//!   associated data and buffer, and its own result: a malformed or forged
//!   item fails alone, its buffer stays encrypted (the tag is checked in
//!   constant time before any plaintext is produced) and the other items
//!   are unaffected.
//! - Hashing: [`hash_many`] (SHA-256 / 384 / 512, SHA3-256 / 384 / 512,
//!   SHAKE128 / 256) over a list of messages, digests written side by side.
//!
//! **Results are byte-identical to one-by-one calls** of the single-message
//! API; only the scheduling differs. Below a measured break-even (too few
//! items, or no vector unit), the functions simply loop over the
//! single-message path.
//!
//! Validation: random differential tests batch versus single in
//! `tests/batch.rs` (every algorithm, mixed lengths, mixed failures, lane
//! counts that are not multiples of 8 or 16); constant time:
//! `examples/ct_audit` (section `batch`).

mod aead;
mod hash;

pub use aead::{
    OpenItem, SealItem, aes_gcm_open_many, aes_gcm_seal_many, chacha20poly1305_open_many,
    chacha20poly1305_seal_many,
};
pub use hash::hash_many;

