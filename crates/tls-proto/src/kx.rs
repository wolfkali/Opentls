//! Key exchange groups (RFC 8446 §4.2.7–4.2.8, RFC 7748, RFC 8422,
//! draft-ietf-tls-ecdhe-mlkem, draft-ietf-tls-mlkem,
//! draft-preussmattsson-tls-mlkem1024-x448).
//!
//! - Classical: X25519, X448, secp256r1, secp384r1 (**uncompressed** EC
//!   points only, validated on the curve; all-zero X25519/X448 outputs
//!   refused by `crypto-core`).
//! - Post-quantum hybrids: `X25519MLKEM768`, `SecP256r1MLKEM768`,
//!   `SecP384r1MLKEM1024`, `MLKEM1024X448`. The client sends an
//!   encapsulation key, the server answers with a ciphertext; the shared
//!   secret is the concatenation of both components
//!   (`crypto-core::pqc::hybrid`). `MLKEM1024X448` (IANA `0x11ef`) uses
//!   the draft's layout `ek ‖ x448` / `ct ‖ x448` / `K ‖ Z`, identical to
//!   the `crypto-core` `X448MLKEM1024` KEM.
//! - Pure post-quantum: `MLKEM512`, `MLKEM768`, `MLKEM1024` (IANA
//!   `0x0200`–`0x0202`): encapsulation key from the client (FIPS 203 §7.2
//!   modulus check), ciphertext from the server, 32-byte shared secret.
//!   Never offered by default: only when configured.
//!
//! Finite-field groups (`ffdhe*`) and all other values are
//! unknown (CLAUDE.md §0.2, decisions.md §1.12).
//!
//! Validation: this module's tests (agreement on both sides for each
//! group, invalid shares refused); X25519 from RFC 8448
//! (`tests/rfc8448.rs`).

use crate::Error;
use crate::alert::AlertDescription;
use crypto_core::curve448::X448PrivateKey;
use crypto_core::curve25519::X25519PrivateKey;
use crypto_core::ec::{EcCurve, EcPrivateKey, EcPublicKey};
use crypto_core::pqc::hybrid::{HybridDecapsKey, HybridEncapsKey, HybridKemParams};
use crypto_core::pqc::mlkem::{MlKemDecapsKey, MlKemEncapsKey, MlKemParams};
use crypto_core::secret::SecretBytes;

/// Accepted named group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NamedGroup {
    /// `secp256r1` (`0x0017`).
    Secp256r1,
    /// `secp384r1` (`0x0018`).
    Secp384r1,
    /// `x25519` (`0x001d`).
    X25519,
    /// `x448` (`0x001e`).
    X448,
    /// `SecP256r1MLKEM768` (`0x11eb`).
    SecP256r1MlKem768,
    /// `X25519MLKEM768` (`0x11ec`).
    X25519MlKem768,
    /// `SecP384r1MLKEM1024` (`0x11ed`).
    SecP384r1MlKem1024,
    /// `MLKEM1024X448` (`0x11ef`, draft-preussmattsson-tls-mlkem1024-x448).
    MlKem1024X448,
    /// `MLKEM512` (`0x0200`, draft-ietf-tls-mlkem).
    MlKem512,
    /// `MLKEM768` (`0x0201`, draft-ietf-tls-mlkem).
    MlKem768,
    /// `MLKEM1024` (`0x0202`, draft-ietf-tls-mlkem).
    MlKem1024,
}

impl NamedGroup {
    /// Default preference: hybrids first (decisions.md §1.18).
    pub const DEFAULT: [Self; 7] = [
        Self::X25519MlKem768,
        Self::SecP256r1MlKem768,
        Self::SecP384r1MlKem1024,
        Self::X25519,
        Self::Secp256r1,
        Self::Secp384r1,
        Self::X448,
    ];

    /// Group associated with `v`, if it is accepted.
    #[must_use]
    pub const fn from_u16(v: u16) -> Option<Self> {
        Some(match v {
            0x0017 => Self::Secp256r1,
            0x0018 => Self::Secp384r1,
            0x001d => Self::X25519,
            0x001e => Self::X448,
            0x11eb => Self::SecP256r1MlKem768,
            0x11ec => Self::X25519MlKem768,
            0x11ed => Self::SecP384r1MlKem1024,
            0x11ef => Self::MlKem1024X448,
            0x0200 => Self::MlKem512,
            0x0201 => Self::MlKem768,
            0x0202 => Self::MlKem1024,
            _ => return None,
        })
    }

    /// Wire value.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::Secp256r1 => 0x0017,
            Self::Secp384r1 => 0x0018,
            Self::X25519 => 0x001d,
            Self::X448 => 0x001e,
            Self::SecP256r1MlKem768 => 0x11eb,
            Self::X25519MlKem768 => 0x11ec,
            Self::SecP384r1MlKem1024 => 0x11ed,
            Self::MlKem1024X448 => 0x11ef,
            Self::MlKem512 => 0x0200,
            Self::MlKem768 => 0x0201,
            Self::MlKem1024 => 0x0202,
        }
    }

    /// Post-quantum group, hybrid or pure ML-KEM? (forbidden in TLS 1.2,
    /// which only negotiates classical ECDHE.)
    #[must_use]
    pub const fn is_hybrid(self) -> bool {
        self.hybrid().is_some() || self.mlkem().is_some()
    }

    /// ML-KEM parameters of a pure post-quantum group, if any.
    const fn mlkem(self) -> Option<MlKemParams> {
        match self {
            Self::MlKem512 => Some(MlKemParams::MlKem512),
            Self::MlKem768 => Some(MlKemParams::MlKem768),
            Self::MlKem1024 => Some(MlKemParams::MlKem1024),
            _ => None,
        }
    }

    /// Hybrid parameters, if any.
    const fn hybrid(self) -> Option<HybridKemParams> {
        match self {
            Self::SecP256r1MlKem768 => Some(HybridKemParams::SecP256r1MlKem768),
            Self::X25519MlKem768 => Some(HybridKemParams::X25519MlKem768),
            Self::SecP384r1MlKem1024 => Some(HybridKemParams::SecP384r1MlKem1024),
            // Same share layout and secret order as the draft (ML-KEM first).
            Self::MlKem1024X448 => Some(HybridKemParams::X448MlKem1024),
            _ => None,
        }
    }

    /// NIST curve, if any.
    const fn ec_curve(self) -> Option<EcCurve> {
        match self {
            Self::Secp256r1 => Some(EcCurve::P256),
            Self::Secp384r1 => Some(EcCurve::P384),
            _ => None,
        }
    }
}

/// Invalid key share received from the peer.
const fn bad_share() -> Error {
    Error::protocol(AlertDescription::IllegalParameter, "invalid key share")
}

/// Decodes an uncompressed EC point of `curve`.
fn ec_point(curve: EcCurve, bytes: &[u8]) -> Result<EcPublicKey, Error> {
    if bytes.len() != 1 + 2 * curve.field_len() || bytes.first() != Some(&4) {
        return Err(bad_share());
    }
    EcPublicKey::from_sec1(curve, bytes).map_err(|_| bad_share())
}

/// Ephemeral secret of a key share (client, or TLS 1.2 server).
enum Ephemeral {
    /// X25519.
    X25519(X25519PrivateKey),
    /// X448.
    X448(X448PrivateKey),
    /// ECDH on a NIST curve.
    Ec(EcPrivateKey),
    /// Hybrid: decapsulation key.
    Hybrid(Box<HybridDecapsKey>),
    /// Pure ML-KEM: decapsulation key.
    MlKem(Box<MlKemDecapsKey>),
}

/// Local ephemeral key share: private secret and public value to send.
pub struct KeyShare {
    /// Group.
    group: NamedGroup,
    /// Private secret (wiped on release by `crypto-core`).
    secret: Ephemeral,
    /// Public value (`key_exchange`).
    public: Vec<u8>,
}

impl core::fmt::Debug for KeyShare {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "KeyShare({:?}, redacted)", self.group)
    }
}

impl KeyShare {
    /// Generates an ephemeral key share for `group`.
    ///
    /// # Errors
    ///
    /// Random generator error.
    pub fn generate(group: NamedGroup) -> Result<Self, Error> {
        let secret = if let Some(h) = group.hybrid() {
            Ephemeral::Hybrid(Box::new(HybridDecapsKey::generate(h)?))
        } else if let Some(p) = group.mlkem() {
            Ephemeral::MlKem(Box::new(MlKemDecapsKey::generate(p)?))
        } else if let Some(c) = group.ec_curve() {
            Ephemeral::Ec(EcPrivateKey::generate(c)?)
        } else if group == NamedGroup::X448 {
            Ephemeral::X448(X448PrivateKey::generate()?)
        } else {
            Ephemeral::X25519(X25519PrivateKey::generate()?)
        };
        Self::from_ephemeral(group, secret)
    }

    /// X25519 share with an imposed scalar (replay of test traces).
    #[must_use]
    pub fn x25519_from_scalar(scalar: &[u8; 32]) -> Self {
        let k = X25519PrivateKey::from_bytes(scalar);
        let public = k.public_key().to_vec();
        Self {
            group: NamedGroup::X25519,
            secret: Ephemeral::X25519(k),
            public,
        }
    }

    /// Computes the public value.
    fn from_ephemeral(group: NamedGroup, secret: Ephemeral) -> Result<Self, Error> {
        let public = match &secret {
            Ephemeral::X25519(k) => k.public_key().to_vec(),
            Ephemeral::X448(k) => k.public_key().to_vec(),
            Ephemeral::Ec(k) => k.public_key().to_sec1(false),
            Ephemeral::Hybrid(k) => k.encaps_key()?.as_bytes().to_vec(),
            Ephemeral::MlKem(k) => k.encaps_key().as_bytes().to_vec(),
        };
        Ok(Self {
            group,
            secret,
            public,
        })
    }

    /// Group.
    #[must_use]
    pub const fn group(&self) -> NamedGroup {
        self.group
    }

    /// Public value to send.
    #[must_use]
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// Completes the exchange with the peer's share (`key_exchange` of the
    /// `ServerHello`, or hybrid ciphertext); consumes the ephemeral secret.
    ///
    /// # Errors
    ///
    /// `illegal_parameter` for an invalid share (size, point off the
    /// curve, zero secret, malformed ciphertext).
    pub fn complete(self, peer: &[u8]) -> Result<SecretBytes, Error> {
        match &self.secret {
            Ephemeral::X25519(k) => {
                let p = <&[u8; 32]>::try_from(peer).map_err(|_| bad_share())?;
                let ss = k.diffie_hellman(p).map_err(|_| bad_share())?;
                Ok(SecretBytes::from_slice(ss.expose_secret()))
            }
            Ephemeral::X448(k) => {
                let p = <&[u8; 56]>::try_from(peer).map_err(|_| bad_share())?;
                let ss = k.diffie_hellman(p).map_err(|_| bad_share())?;
                Ok(SecretBytes::from_slice(ss.expose_secret()))
            }
            Ephemeral::Ec(k) => {
                let q = ec_point(k.public_key().curve(), peer)?;
                k.ecdh(&q).map_err(|_| bad_share())
            }
            Ephemeral::Hybrid(k) => k.decapsulate(peer).map_err(|_| bad_share()),
            Ephemeral::MlKem(k) => {
                let ss = k.decapsulate(peer).map_err(|_| bad_share())?;
                Ok(SecretBytes::from_slice(ss.expose_secret()))
            }
        }
    }
}

/// TLS 1.3 server side: answers the `client_share` share of the group
/// `group`. Returns the server's share and the shared secret.
///
/// # Errors
///
/// `illegal_parameter` for an invalid client share; random
/// generator error.
pub fn respond(group: NamedGroup, client_share: &[u8]) -> Result<(Vec<u8>, SecretBytes), Error> {
    if let Some(h) = group.hybrid() {
        let ek = HybridEncapsKey::from_bytes(h, client_share).map_err(|_| bad_share())?;
        return ek.encapsulate().map_err(|_| bad_share());
    }
    if let Some(p) = group.mlkem() {
        // FIPS 203 §7.2 size and modulus check: `illegal_parameter`.
        let ek = MlKemEncapsKey::from_bytes(p, client_share).map_err(|_| bad_share())?;
        let (ct, ss) = ek.encapsulate().map_err(|_| bad_share())?;
        return Ok((ct, SecretBytes::from_slice(ss.expose_secret())));
    }
    let local = KeyShare::generate(group)?;
    let public = local.public.clone();
    let ss = local.complete(client_share)?;
    Ok((public, ss))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every accepted group (default list plus the configurable ones).
    const ALL: [NamedGroup; 11] = [
        NamedGroup::X25519MlKem768,
        NamedGroup::SecP256r1MlKem768,
        NamedGroup::SecP384r1MlKem1024,
        NamedGroup::MlKem1024X448,
        NamedGroup::MlKem512,
        NamedGroup::MlKem768,
        NamedGroup::MlKem1024,
        NamedGroup::X25519,
        NamedGroup::Secp256r1,
        NamedGroup::Secp384r1,
        NamedGroup::X448,
    ];

    #[test]
    fn every_group_agrees() {
        for g in ALL {
            assert_eq!(NamedGroup::from_u16(g.to_u16()), Some(g));
            let client = KeyShare::generate(g).unwrap();
            let (server_share, s_ss) = respond(g, client.public()).unwrap();
            let c_ss = client.complete(&server_share).unwrap();
            assert_eq!(c_ss.expose_secret(), s_ss.expose_secret(), "{g:?}");
        }
        assert_eq!(NamedGroup::from_u16(0x0100), None); // ffdhe2048
        assert_eq!(NamedGroup::from_u16(0x11ee), None); // curveSM2MLKEM768
        // Pure ML-KEM groups are never offered by default.
        assert!(NamedGroup::DEFAULT.iter().all(|g| g.mlkem().is_none()));
        assert!(!NamedGroup::DEFAULT.contains(&NamedGroup::MlKem1024X448));
    }

    #[test]
    fn share_sizes_follow_the_drafts() {
        // (group, client share, server share, shared secret).
        let sizes = [
            (NamedGroup::MlKem512, 800, 768, 32),
            (NamedGroup::MlKem768, 1184, 1088, 32),
            (NamedGroup::MlKem1024, 1568, 1568, 32),
            (NamedGroup::MlKem1024X448, 1624, 1624, 88),
        ];
        for (g, c, s, k) in sizes {
            assert!(g.is_hybrid(), "{g:?} must be refused in TLS 1.2");
            let client = KeyShare::generate(g).unwrap();
            assert_eq!(client.public().len(), c, "{g:?}");
            let (server_share, ss) = respond(g, client.public()).unwrap();
            assert_eq!(server_share.len(), s, "{g:?}");
            assert_eq!(ss.expose_secret().len(), k, "{g:?}");
        }
    }

    #[test]
    fn mlkem1024x448_concatenates_mlkem_then_x448() {
        // Server side by hand: the client's X448 public key is the share's
        // tail, the ML-KEM secret comes first in the shared secret.
        let client = KeyShare::generate(NamedGroup::MlKem1024X448).unwrap();
        let (ek, x448_pub) = client.public().split_at(1568);
        let ek = MlKemEncapsKey::from_bytes(MlKemParams::MlKem1024, ek).unwrap();
        let (ct, k) = ek.encapsulate().unwrap();
        let eph = X448PrivateKey::generate().unwrap();
        let z = eph
            .diffie_hellman(<&[u8; 56]>::try_from(x448_pub).unwrap())
            .unwrap();
        let mut share = ct;
        share.extend_from_slice(&eph.public_key());
        let ss = client.complete(&share).unwrap();
        let mut expected = k.expose_secret().to_vec();
        expected.extend_from_slice(z.expose_secret());
        assert_eq!(ss.expose_secret(), expected.as_slice());
    }

    #[test]
    fn invalid_mlkem_shares_are_refused() {
        let illegal = Some(AlertDescription::IllegalParameter);
        for g in [
            NamedGroup::MlKem512,
            NamedGroup::MlKem768,
            NamedGroup::MlKem1024,
        ] {
            let client = KeyShare::generate(g).unwrap();
            // Encapsulation key failing the modulus check (coefficient 0xfff).
            let mut bad = client.public().to_vec();
            bad[0] = 0xff;
            bad[1] |= 0x0f;
            assert_eq!(respond(g, &bad).err().and_then(|e| e.alert()), illegal);
            // Wrong encapsulation key length.
            assert!(respond(g, &client.public()[1..]).is_err());
            // Wrong ciphertext length.
            assert_eq!(
                client.complete(&[0; 100]).err().and_then(|e| e.alert()),
                illegal
            );
        }
        let client = KeyShare::generate(NamedGroup::MlKem1024X448).unwrap();
        let mut bad = client.public().to_vec();
        bad[0] = 0xff;
        bad[1] |= 0x0f;
        assert!(respond(NamedGroup::MlKem1024X448, &bad).is_err());
    }

    #[test]
    fn invalid_shares_are_refused() {
        let alert = |r: Result<SecretBytes, Error>| r.err().and_then(|e| e.alert());
        let illegal = Some(AlertDescription::IllegalParameter);
        // X25519: size, small-order point (zero secret).
        let c = KeyShare::generate(NamedGroup::X25519).unwrap();
        assert_eq!(alert(c.complete(&[1; 31])), illegal);
        let c = KeyShare::generate(NamedGroup::X25519).unwrap();
        assert_eq!(alert(c.complete(&[0; 32])), illegal);
        // P-256: compressed point refused.
        let c = KeyShare::generate(NamedGroup::Secp256r1).unwrap();
        let other = KeyShare::generate(NamedGroup::Secp256r1).unwrap();
        let mut compressed = other.public()[..33].to_vec();
        compressed[0] = 2;
        assert_eq!(alert(c.complete(&compressed)), illegal);
        // Hybrid: truncated ciphertext.
        let c = KeyShare::generate(NamedGroup::X25519MlKem768).unwrap();
        assert_eq!(alert(c.complete(&[0; 100])), illegal);
        assert!(respond(NamedGroup::X25519MlKem768, &[0; 10]).is_err());
    }
}
