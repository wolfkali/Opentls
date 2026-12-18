//! Key exchange groups (RFC 8446 §4.2.7–4.2.8, RFC 7748, RFC 8422,
//! draft-ietf-tls-ecdhe-mlkem).
//!
//! - Classical: X25519, X448, secp256r1, secp384r1 (**uncompressed** EC
//!   points only, validated on the curve; all-zero X25519/X448 outputs
//!   refused by `crypto-core`).
//! - Post-quantum hybrids: `X25519MLKEM768`, `SecP256r1MLKEM768`,
//!   `SecP384r1MLKEM1024`. The client sends an encapsulation key, the
//!   server answers with a ciphertext; the shared secret is the
//!   concatenation of both components (`crypto-core::pqc::hybrid`).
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
        }
    }

    /// Post-quantum hybrid group? (forbidden in TLS 1.2.)
    #[must_use]
    pub const fn is_hybrid(self) -> bool {
        self.hybrid().is_some()
    }

    /// Hybrid parameters, if any.
    const fn hybrid(self) -> Option<HybridKemParams> {
        match self {
            Self::SecP256r1MlKem768 => Some(HybridKemParams::SecP256r1MlKem768),
            Self::X25519MlKem768 => Some(HybridKemParams::X25519MlKem768),
            Self::SecP384r1MlKem1024 => Some(HybridKemParams::SecP384r1MlKem1024),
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
    let local = KeyShare::generate(group)?;
    let public = local.public.clone();
    let ss = local.complete(client_share)?;
    Ok((public, ss))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_group_agrees() {
        for g in NamedGroup::DEFAULT {
            assert_eq!(NamedGroup::from_u16(g.to_u16()), Some(g));
            let client = KeyShare::generate(g).unwrap();
            let (server_share, s_ss) = respond(g, client.public()).unwrap();
            let c_ss = client.complete(&server_share).unwrap();
            assert_eq!(c_ss.expose_secret(), s_ss.expose_secret(), "{g:?}");
        }
        assert_eq!(NamedGroup::from_u16(0x0100), None); // ffdhe2048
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
