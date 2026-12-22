//! GREASE (RFC 8701): reserved values a client advertises so that peers
//! keep tolerating unknown values.
//!
//! Every OpenTLS client `ClientHello` (TLS 1.3, hardened TLS 1.2, DTLS 1.3
//! and 1.2, QUIC) carries, as BoringSSL does by default:
//!
//! - one GREASE cipher suite (first in the list);
//! - one GREASE `supported_groups` entry (first), with a one-byte
//!   (`0x00`) `key_share` entry for it in the first `ClientHello` of a
//!   TLS 1.3 handshake (RFC 8701 §3.1 allows any `key_exchange`; never in
//!   the second `ClientHello`, which holds only the share the
//!   `HelloRetryRequest` asked for, RFC 8446 §4.1.2);
//! - one GREASE `signature_algorithms` value (first);
//! - one GREASE `supported_versions` value (first, TLS 1.3 offered);
//! - one GREASE `psk_key_exchange_modes` value (TLS 1.3, after
//!   `psk_dhe_ke`);
//! - two GREASE extensions with distinct types: an empty one first and a
//!   one-byte (`0x00`) one before the extensions that must end the message
//!   (`encrypted_client_hello` outer, `pre_shared_key`).
//!
//! No GREASE ALPN identifier (BoringSSL does not send one either: a server
//! that picks the first protocol it does not know would break). No GREASE
//! QUIC transport parameter (QUIC transport, out of scope, decisions.md
//! §1.21).
//!
//! The values are drawn once per connection from the crate's DRBG and kept
//! for a second `ClientHello` (after a `HelloRetryRequest` or a DTLS 1.2
//! `HelloVerifyRequest`), which RFC 8446 §4.1.2 requires to be unchanged
//! apart from the listed fields. A server never selects them: the client
//! accepts only the values of its configuration, so a server choosing a
//! GREASE value fails the handshake (RFC 8701 §3.1).
//!
//! Servers (RFC 8701 §3.2): GREASE values received are treated as unknown
//! values (ignored, never negotiated). The OpenTLS server sends no GREASE
//! in `CertificateRequest` or `NewSessionTicket` (§4.1 is a MAY; BoringSSL
//! also leaves it off by default). Clients ignore unknown extensions of a
//! `NewSessionTicket` or a `CertificateRequest` (RFC 8446 §4.6.1, §4.3.2;
//! RFC 8701 §4.2).
//!
//! Validation: this module's tests; `tests/grease.rs`; interoperability
//! with `openssl s_server` (`tests/openssl_interop.rs`).

use crate::Error;

/// Is `v` one of the 16 reserved 16-bit GREASE values (`0x?A?A`, both
/// bytes equal)?
#[cfg(test)]
#[must_use]
const fn is_grease_u16(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && (v >> 8) == (v & 0xff)
}

/// Is `v` one of the 8 reserved `PskKeyExchangeMode` GREASE values
/// (`0x0B + 0x1F·n`)?
#[cfg(test)]
#[must_use]
const fn is_grease_psk_mode(v: u8) -> bool {
    v >= 0x0b && (v - 0x0b).is_multiple_of(0x1f)
}

/// 16-bit GREASE value number `i & 0x0f`.
const fn value_u16(i: u8) -> u16 {
    let b = ((i & 0x0f) << 4) | 0x0a;
    u16::from_be_bytes([b, b])
}

/// GREASE values of one connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Grease {
    /// Cipher suite.
    pub(crate) suite: u16,
    /// Named group (`supported_groups`, `key_share`).
    pub(crate) group: u16,
    /// Signature scheme.
    pub(crate) sigalg: u16,
    /// Version (`supported_versions`).
    pub(crate) version: u16,
    /// Empty extension sent first.
    pub(crate) ext_first: u16,
    /// One-byte extension sent last (before ECH / `pre_shared_key`).
    pub(crate) ext_last: u16,
    /// `PskKeyExchangeMode`.
    pub(crate) psk_mode: u8,
}

impl Grease {
    /// Values drawn from the DRBG.
    ///
    /// # Errors
    ///
    /// Random generator error.
    pub(crate) fn generate() -> Result<Self, Error> {
        let mut seed = [0u8; 7];
        crypto_core::rand::bytes(&mut seed)?;
        Ok(Self::from_seed(seed))
    }

    /// Values derived from `seed` (the two extension types always differ).
    pub(crate) const fn from_seed(seed: [u8; 7]) -> Self {
        let [a, b, c, d, e, f, g] = seed;
        let ext_first = value_u16(e);
        let mut ext_last = value_u16(f);
        if ext_last == ext_first {
            // RFC 8446 §4.2: no duplicate extension type.
            ext_last ^= 0x1010;
        }
        Self {
            suite: value_u16(a),
            group: value_u16(b),
            sigalg: value_u16(c),
            version: value_u16(d),
            ext_first,
            ext_last,
            psk_mode: 0x0b + 0x1f * (g & 0x07),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn reserved_values() {
        let all: Vec<u16> = (0..16).map(value_u16).collect();
        assert_eq!(all.first(), Some(&0x0a0a));
        assert_eq!(all.last(), Some(&0xfafa));
        assert!(all.iter().all(|v| is_grease_u16(*v)));
        let n = (0..=u16::MAX).filter(|v| is_grease_u16(*v)).count();
        assert_eq!(n, 16);
        let modes: Vec<u8> = (0..=u8::MAX).filter(|v| is_grease_psk_mode(*v)).collect();
        assert_eq!(modes, [0x0b, 0x2a, 0x49, 0x68, 0x87, 0xa6, 0xc5, 0xe4]);
        assert!(!is_grease_u16(0x0a1a) && !is_grease_u16(0x1301));
    }

    #[test]
    fn every_seed_gives_valid_distinct_extensions() {
        for e in 0..=u8::MAX {
            for f in 0..=u8::MAX {
                for g in [0u8, 7, 0xff] {
                    let v = Grease::from_seed([e, f, g, e, e, f, g]);
                    assert!(is_grease_u16(v.ext_first) && is_grease_u16(v.ext_last));
                    assert_ne!(v.ext_first, v.ext_last);
                    assert!(is_grease_u16(v.suite) && is_grease_u16(v.group));
                    assert!(is_grease_u16(v.sigalg) && is_grease_u16(v.version));
                    assert!(is_grease_psk_mode(v.psk_mode));
                }
            }
        }
    }

    #[test]
    fn generated_values_vary() {
        let draws: Vec<Grease> = (0..64).map(|_| Grease::generate().unwrap()).collect();
        assert!(draws.iter().any(|g| *g != draws[0]));
    }
}
