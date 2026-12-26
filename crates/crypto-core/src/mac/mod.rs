//! Active-set message authentication codes (`docs/specs/socle-actif.md` §4).
//!
//! - [`Hmac`] / [`HmacAny`]: HMAC over SHA-2 and SHA-3 (HMAC-SHA1 refused,
//!   `docs/specs/decisions.md` §1.11).
//!
//! Internal building blocks (`pub(crate)`): Poly1305 (ChaCha20-Poly1305),
//! GHASH (AES-GCM), POLYVAL (AES-GCM-SIV) and CMAC (AES-SIV S2V). Public
//! CMAC, GMAC, KMAC, SipHash and BLAKE2MAC are retired (§1.12).
//!
//! Tests: `tests/mac_kdf.rs`.

mod cmac;
mod hmac;
mod poly1305;
mod polyval;

pub(crate) use cmac::Cmac;
pub(crate) use cmac::dbl as cmac_dbl;
pub use hmac::{Hmac, HmacAny, MacDigest};
pub(crate) use poly1305::Poly1305;
pub(crate) use poly1305::{
    key_limbs as poly1305_key_limbs, tag_from_limbs as poly1305_tag_from_limbs,
};
pub(crate) use polyval::{GHash, Polyval};
