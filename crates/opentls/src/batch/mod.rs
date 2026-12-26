//! Batch operations (`docs/specs/decisions.md` §1.38,
//! `docs/specs/opentls-api.md` §6.6): many independent items in one call,
//! with results never weaker than one call per item.
//!
//! - [`verify_many`]: batch signature verification, with an all-valid fast
//!   path and per-item verdicts ([`BatchVerdict`]).

mod verify;

pub use verify::{BatchVerdict, verify_many};
