//! Authenticated encryption with associated data
//! (`docs/specs/socle-actif.md` §3): AES-GCM, AES-GCM-SIV,
//! ChaCha20-Poly1305, XChaCha20-Poly1305 (optional) and AES-SIV (active core
//! since 2026-12-05, `docs/specs/decisions.md` §1.17). CCM and OCB are
//! retired (§1.12). QUIC header protection ([`QuicHeaderProtection`],
//! decisions.md §1.19), used to encrypt DTLS 1.3 record numbers (§1.20,
//! §1.21), lives here: it always goes with an AEAD.
//!
//! All operations work **in place** on the caller's buffer; decryption
//! verifies the tag before producing any plaintext.
//!
//! Validation: shared vectors in `tests/aes_aead.rs` and
//! `tests/chacha_poly.rs`.

mod chacha20poly1305;
mod gcm;
mod gcm_siv;
mod quic_hp;
mod siv;

pub use chacha20poly1305::{ChaCha20Poly1305, ChaCha20Poly1305Sealer, XChaCha20Poly1305};
pub use gcm::{Gcm, GcmSealer, MIN_TAG_LEN as GCM_MIN_TAG_LEN};
pub use gcm_siv::AesGcmSiv;
pub use quic_hp::QuicHeaderProtection;
pub use siv::AesSiv;

use crate::cipher::Aes;

/// AES-GCM.
pub type AesGcm = Gcm<Aes>;
