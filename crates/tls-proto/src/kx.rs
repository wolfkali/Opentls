//! Key exchange groups (RFC 8446 §4.2.7–4.2.8, RFC 7748, RFC 8422,
//! RFC 10024, draft-ietf-tls-mlkem,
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
//! - **Experimental HQC groups** (decisions.md §1.36): the nine groups of
//!   draft-preussmattsson-tls-hqckem-03 (`HQCKEM128`, `HQCKEM192`,
//!   `HQCKEM256`, `HQCKEM192X25519`, `HQCKEM256X448`, `HQCKEM192MLKEM768`,
//!   `HQCKEM256MLKEM1024`, `HQCKEM192MLKEM768X25519`,
//!   `HQCKEM256MLKEM1024X448`). The draft leaves the code points TBD:
//!   OpenTLS uses **private-use, provisional** values `0xFE30`–`0xFE38`
//!   (RFC 8446 §4.2.7 private-use range `0xFE00`–`0xFEFF`), listed in
//!   [`HQC_GROUPS`] only, **not interoperable** with any other
//!   implementation and replaced by the IANA values once assigned. Layout
//!   per the draft: client share, server share and shared secret are the
//!   concatenations of the components **in the order of the name** (HQC
//!   first, then ML-KEM, then X25519 / X448); HQC per `crypto-core`
//!   (specification v5.1, FIPS 207 unpublished). Never in
//!   [`NamedGroup::DEFAULT`], never in TLS 1.2: used only when configured.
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
use crypto_core::pqc::hqc::{HqcDecapsKey, HqcEncapsKey, HqcParams};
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
    /// Experimental `HQCKEM128` (private-use `0xFE30`, provisional).
    HqcKem128,
    /// Experimental `HQCKEM192` (private-use `0xFE31`, provisional).
    HqcKem192,
    /// Experimental `HQCKEM256` (private-use `0xFE32`, provisional).
    HqcKem256,
    /// Experimental `HQCKEM192X25519` (private-use `0xFE33`, provisional).
    HqcKem192X25519,
    /// Experimental `HQCKEM256X448` (private-use `0xFE34`, provisional).
    HqcKem256X448,
    /// Experimental `HQCKEM192MLKEM768` (private-use `0xFE35`,
    /// provisional).
    HqcKem192MlKem768,
    /// Experimental `HQCKEM256MLKEM1024` (private-use `0xFE36`,
    /// provisional).
    HqcKem256MlKem1024,
    /// Experimental `HQCKEM192MLKEM768X25519` (private-use `0xFE37`,
    /// provisional).
    HqcKem192MlKem768X25519,
    /// Experimental `HQCKEM256MLKEM1024X448` (private-use `0xFE38`,
    /// provisional).
    HqcKem256MlKem1024X448,
}

/// Experimental HQC groups of draft-preussmattsson-tls-hqckem-03 and their
/// **private-use, provisional** code points (decisions.md §1.36): the one
/// place these values are defined. The draft's code points are TBD; these
/// values interoperate with no other implementation.
pub const HQC_GROUPS: [(NamedGroup, u16); 9] = [
    (NamedGroup::HqcKem128, 0xfe30),
    (NamedGroup::HqcKem192, 0xfe31),
    (NamedGroup::HqcKem256, 0xfe32),
    (NamedGroup::HqcKem192X25519, 0xfe33),
    (NamedGroup::HqcKem256X448, 0xfe34),
    (NamedGroup::HqcKem192MlKem768, 0xfe35),
    (NamedGroup::HqcKem256MlKem1024, 0xfe36),
    (NamedGroup::HqcKem192MlKem768X25519, 0xfe37),
    (NamedGroup::HqcKem256MlKem1024X448, 0xfe38),
];

/// Component of an HQC group, in share / secret order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Component {
    /// HQC-KEM.
    Hqc(HqcParams),
    /// ML-KEM.
    MlKem(MlKemParams),
    /// X25519.
    X25519,
    /// X448.
    X448,
}

impl Component {
    /// Client share size (encapsulation key or public key).
    const fn client_len(self) -> usize {
        match self {
            Self::Hqc(p) => p.ek_len(),
            Self::MlKem(p) => p.ek_len(),
            Self::X25519 => 32,
            Self::X448 => 56,
        }
    }

    /// Server share size (ciphertext or ephemeral public key).
    const fn server_len(self) -> usize {
        match self {
            Self::Hqc(p) => p.ct_len(),
            Self::MlKem(p) => p.ct_len(),
            Self::X25519 => 32,
            Self::X448 => 56,
        }
    }

    /// Shared secret size.
    const fn secret_len(self) -> usize {
        match self {
            Self::Hqc(_) | Self::MlKem(_) | Self::X25519 => 32,
            Self::X448 => 56,
        }
    }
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
            0xfe30 => Self::HqcKem128,
            0xfe31 => Self::HqcKem192,
            0xfe32 => Self::HqcKem256,
            0xfe33 => Self::HqcKem192X25519,
            0xfe34 => Self::HqcKem256X448,
            0xfe35 => Self::HqcKem192MlKem768,
            0xfe36 => Self::HqcKem256MlKem1024,
            0xfe37 => Self::HqcKem192MlKem768X25519,
            0xfe38 => Self::HqcKem256MlKem1024X448,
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
            // Private-use, provisional values: see `HQC_GROUPS`.
            Self::HqcKem128 => 0xfe30,
            Self::HqcKem192 => 0xfe31,
            Self::HqcKem256 => 0xfe32,
            Self::HqcKem192X25519 => 0xfe33,
            Self::HqcKem256X448 => 0xfe34,
            Self::HqcKem192MlKem768 => 0xfe35,
            Self::HqcKem256MlKem1024 => 0xfe36,
            Self::HqcKem192MlKem768X25519 => 0xfe37,
            Self::HqcKem256MlKem1024X448 => 0xfe38,
        }
    }

    /// Post-quantum group, hybrid or pure (ML-KEM or experimental HQC)?
    /// (forbidden in TLS 1.2, which only negotiates classical ECDHE.)
    #[must_use]
    pub const fn is_hybrid(self) -> bool {
        self.hybrid().is_some() || self.mlkem().is_some() || self.is_hqc()
    }

    /// Experimental HQC group (decisions.md §1.36, private-use code point)?
    #[must_use]
    pub const fn is_hqc(self) -> bool {
        self.hqc().is_some()
    }

    /// Components of an HQC group, in the order of its name
    /// (draft-preussmattsson-tls-hqckem-03 §3).
    const fn hqc(self) -> Option<&'static [Component]> {
        const H1: Component = Component::Hqc(HqcParams::Hqc1);
        const H3: Component = Component::Hqc(HqcParams::Hqc3);
        const H5: Component = Component::Hqc(HqcParams::Hqc5);
        const M768: Component = Component::MlKem(MlKemParams::MlKem768);
        const M1024: Component = Component::MlKem(MlKemParams::MlKem1024);
        Some(match self {
            Self::HqcKem128 => &[H1],
            Self::HqcKem192 => &[H3],
            Self::HqcKem256 => &[H5],
            Self::HqcKem192X25519 => &[H3, Component::X25519],
            Self::HqcKem256X448 => &[H5, Component::X448],
            Self::HqcKem192MlKem768 => &[H3, M768],
            Self::HqcKem256MlKem1024 => &[H5, M1024],
            Self::HqcKem192MlKem768X25519 => &[H3, M768, Component::X25519],
            Self::HqcKem256MlKem1024X448 => &[H5, M1024, Component::X448],
            _ => return None,
        })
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
    /// Experimental HQC group: one secret per component, in order.
    Hqc(Vec<ComponentSecret>),
}

/// Ephemeral secret of one component of an HQC group (wiped on release by
/// `crypto-core`).
enum ComponentSecret {
    /// HQC decapsulation key.
    Hqc(Box<HqcDecapsKey>),
    /// ML-KEM decapsulation key.
    MlKem(Box<MlKemDecapsKey>),
    /// X25519 scalar.
    X25519(X25519PrivateKey),
    /// X448 scalar.
    X448(X448PrivateKey),
}

impl ComponentSecret {
    /// Generates the secret of `c`.
    fn generate(c: Component) -> Result<Self, Error> {
        Ok(match c {
            Component::Hqc(p) => Self::Hqc(Box::new(HqcDecapsKey::generate(p)?)),
            Component::MlKem(p) => Self::MlKem(Box::new(MlKemDecapsKey::generate(p)?)),
            Component::X25519 => Self::X25519(X25519PrivateKey::generate()?),
            Component::X448 => Self::X448(X448PrivateKey::generate()?),
        })
    }

    /// Appends the public value to `out`.
    fn public(&self, out: &mut Vec<u8>) {
        match self {
            Self::Hqc(k) => out.extend_from_slice(k.encaps_key().as_bytes()),
            Self::MlKem(k) => out.extend_from_slice(k.encaps_key().as_bytes()),
            Self::X25519(k) => out.extend_from_slice(&k.public_key()),
            Self::X448(k) => out.extend_from_slice(&k.public_key()),
        }
    }

    /// Completes the component with the peer's part, writing the secret
    /// into `out` (its slot, of the component's secret size).
    fn complete(&self, peer: &[u8], out: &mut [u8]) -> Result<(), Error> {
        match self {
            Self::Hqc(k) => {
                let ss = k.decapsulate(peer).map_err(|_| bad_share())?;
                put(out, ss.expose_secret());
            }
            Self::MlKem(k) => {
                let ss = k.decapsulate(peer).map_err(|_| bad_share())?;
                put(out, ss.expose_secret());
            }
            Self::X25519(k) => {
                let p = <&[u8; 32]>::try_from(peer).map_err(|_| bad_share())?;
                let ss = k.diffie_hellman(p).map_err(|_| bad_share())?;
                put(out, ss.expose_secret());
            }
            Self::X448(k) => {
                let p = <&[u8; 56]>::try_from(peer).map_err(|_| bad_share())?;
                let ss = k.diffie_hellman(p).map_err(|_| bad_share())?;
                put(out, ss.expose_secret());
            }
        }
        Ok(())
    }
}

/// Server side of one component: encapsulates to (or agrees with) the
/// client's part, appends the server part to `share` and writes the secret
/// into `out`.
fn respond_component(
    c: Component,
    client: &[u8],
    share: &mut Vec<u8>,
    out: &mut [u8],
) -> Result<(), Error> {
    match c {
        Component::Hqc(p) => {
            let ek = HqcEncapsKey::from_bytes(p, client).map_err(|_| bad_share())?;
            let (ct, ss) = ek.encapsulate().map_err(|_| bad_share())?;
            share.extend_from_slice(&ct);
            put(out, ss.expose_secret());
        }
        Component::MlKem(p) => {
            let ek = MlKemEncapsKey::from_bytes(p, client).map_err(|_| bad_share())?;
            let (ct, ss) = ek.encapsulate().map_err(|_| bad_share())?;
            share.extend_from_slice(&ct);
            put(out, ss.expose_secret());
        }
        Component::X25519 | Component::X448 => {
            let local = ComponentSecret::generate(c)?;
            local.public(share);
            local.complete(client, out)?;
        }
    }
    Ok(())
}

/// Splits `bytes` into consecutive parts of the given sizes (exact total).
fn split_parts<'a>(
    mut bytes: &'a [u8],
    parts: &[Component],
    len: fn(Component) -> usize,
) -> Result<Vec<&'a [u8]>, Error> {
    let mut out = Vec::with_capacity(parts.len());
    for &c in parts {
        let (a, b) = bytes.split_at_checked(len(c)).ok_or_else(bad_share)?;
        out.push(a);
        bytes = b;
    }
    if bytes.is_empty() {
        Ok(out)
    } else {
        Err(bad_share())
    }
}

/// Copies `v` into the slot `out` (same size by construction).
fn put(out: &mut [u8], v: &[u8]) {
    for (o, i) in out.iter_mut().zip(v) {
        *o = *i;
    }
}

/// Total shared secret size of an HQC group.
fn secret_len(parts: &[Component]) -> usize {
    parts.iter().map(|c| c.secret_len()).sum()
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
        let secret = if let Some(parts) = group.hqc() {
            let secrets = parts
                .iter()
                .map(|&c| ComponentSecret::generate(c))
                .collect::<Result<Vec<_>, _>>()?;
            Ephemeral::Hqc(secrets)
        } else if let Some(h) = group.hybrid() {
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
            Ephemeral::Hqc(parts) => {
                let mut out = Vec::new();
                for p in parts {
                    p.public(&mut out);
                }
                out
            }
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
            Ephemeral::Hqc(secrets) => {
                let parts = self.group.hqc().ok_or_else(bad_share)?;
                let peers = split_parts(peer, parts, Component::server_len)?;
                let mut ss = SecretBytes::zeroed(secret_len(parts));
                let mut at = 0;
                for ((s, c), p) in secrets.iter().zip(parts).zip(peers) {
                    let end = at + c.secret_len();
                    let slot = ss
                        .expose_secret_mut()
                        .get_mut(at..end)
                        .ok_or_else(bad_share)?;
                    s.complete(p, slot)?;
                    at = end;
                }
                Ok(ss)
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
    if let Some(parts) = group.hqc() {
        let clients = split_parts(client_share, parts, Component::client_len)?;
        let mut share = Vec::with_capacity(parts.iter().map(|c| c.server_len()).sum());
        let mut ss = SecretBytes::zeroed(secret_len(parts));
        let mut at = 0;
        for (&c, p) in parts.iter().zip(clients) {
            let end = at + c.secret_len();
            let slot = ss
                .expose_secret_mut()
                .get_mut(at..end)
                .ok_or_else(bad_share)?;
            respond_component(c, p, &mut share, slot)?;
            at = end;
        }
        return Ok((share, ss));
    }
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

    #[test]
    fn hqc_groups_follow_the_draft_sizes() {
        // draft-preussmattsson-tls-hqckem-03 §3 table: (client share,
        // server share, shared secret).
        let sizes = [
            (NamedGroup::HqcKem128, 2241, 4433, 32),
            (NamedGroup::HqcKem192, 4514, 8978, 32),
            (NamedGroup::HqcKem256, 7237, 14421, 32),
            (NamedGroup::HqcKem192X25519, 4546, 9010, 64),
            (NamedGroup::HqcKem256X448, 7293, 14477, 88),
            (NamedGroup::HqcKem192MlKem768, 5698, 10066, 64),
            (NamedGroup::HqcKem256MlKem1024, 8805, 15989, 64),
            (NamedGroup::HqcKem192MlKem768X25519, 5730, 10098, 96),
            (NamedGroup::HqcKem256MlKem1024X448, 8861, 16045, 120),
        ];
        assert_eq!(sizes.len(), HQC_GROUPS.len());
        for ((g, c, s, k), (hg, code)) in sizes.into_iter().zip(HQC_GROUPS) {
            assert_eq!(g, hg);
            assert_eq!(g.to_u16(), code);
            assert_eq!(NamedGroup::from_u16(code), Some(g));
            assert!((0xfe00..=0xfeff).contains(&code), "private use");
            assert!(g.is_hqc() && g.is_hybrid(), "{g:?} refused in TLS 1.2");
            assert!(!NamedGroup::DEFAULT.contains(&g));
            let client = KeyShare::generate(g).unwrap();
            assert_eq!(client.public().len(), c, "{g:?}");
            let (server_share, s_ss) = respond(g, client.public()).unwrap();
            assert_eq!(server_share.len(), s, "{g:?}");
            assert_eq!(s_ss.expose_secret().len(), k, "{g:?}");
            let c_ss = client.complete(&server_share).unwrap();
            assert_eq!(c_ss.expose_secret(), s_ss.expose_secret(), "{g:?}");
        }
        assert!(!NamedGroup::X25519MlKem768.is_hqc());
    }

    #[test]
    fn hqc_hybrid_concatenates_in_name_order() {
        // HQCKEM192MLKEM768X25519 server side by hand: HQC, then ML-KEM,
        // then X25519, in the shares and in the secret.
        let g = NamedGroup::HqcKem192MlKem768X25519;
        let client = KeyShare::generate(g).unwrap();
        let (hqc_ek, rest) = client.public().split_at(HqcParams::Hqc3.ek_len());
        let (mlkem_ek, x_pub) = rest.split_at(MlKemParams::MlKem768.ek_len());
        let (c1, k1) = HqcEncapsKey::from_bytes(HqcParams::Hqc3, hqc_ek)
            .unwrap()
            .encapsulate()
            .unwrap();
        let (c2, k2) = MlKemEncapsKey::from_bytes(MlKemParams::MlKem768, mlkem_ek)
            .unwrap()
            .encapsulate()
            .unwrap();
        let eph = X25519PrivateKey::generate().unwrap();
        let z = eph
            .diffie_hellman(<&[u8; 32]>::try_from(x_pub).unwrap())
            .unwrap();
        let mut share = c1;
        share.extend_from_slice(&c2);
        share.extend_from_slice(&eph.public_key());
        let ss = client.complete(&share).unwrap();
        let mut expected = k1.expose_secret().to_vec();
        expected.extend_from_slice(k2.expose_secret());
        expected.extend_from_slice(z.expose_secret());
        assert_eq!(ss.expose_secret(), expected.as_slice());
    }

    #[test]
    fn invalid_hqc_shares_are_refused() {
        let illegal = Some(AlertDescription::IllegalParameter);
        let alert = |r: Result<SecretBytes, Error>| r.err().and_then(|e| e.alert());
        for g in [NamedGroup::HqcKem128, NamedGroup::HqcKem256X448] {
            let client = KeyShare::generate(g).unwrap();
            // Wrong client share lengths (short, long).
            let short = &client.public()[1..];
            assert_eq!(respond(g, short).err().and_then(|e| e.alert()), illegal);
            let mut long = client.public().to_vec();
            long.push(0);
            assert_eq!(respond(g, &long).err().and_then(|e| e.alert()), illegal);
            // Non-zero unused high bits of `s` (one encoding per key).
            let mut bad = client.public().to_vec();
            let hqc_len = match g {
                NamedGroup::HqcKem128 => HqcParams::Hqc1.ek_len(),
                _ => HqcParams::Hqc5.ek_len(),
            };
            bad[hqc_len - 1] |= 0x80;
            assert_eq!(respond(g, &bad).err().and_then(|e| e.alert()), illegal);
            // Wrong server share length.
            let (share, _) = respond(g, client.public()).unwrap();
            assert_eq!(alert(client.complete(&share[1..])), illegal);
        }
        // Zero X448 point in the hybrid's server share.
        let g = NamedGroup::HqcKem256X448;
        let client = KeyShare::generate(g).unwrap();
        let (mut share, _) = respond(g, client.public()).unwrap();
        let n = share.len();
        share[n - 56..].fill(0);
        assert_eq!(alert(client.complete(&share)), illegal);
        // A corrupted HQC ciphertext is not an error (implicit rejection):
        // the secrets simply differ.
        let g = NamedGroup::HqcKem128;
        let client = KeyShare::generate(g).unwrap();
        let (mut share, s_ss) = respond(g, client.public()).unwrap();
        share[0] ^= 1;
        let c_ss = client.complete(&share).unwrap();
        assert_ne!(c_ss.expose_secret(), s_ss.expose_secret());
    }
}
