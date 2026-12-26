//! Hybrid classical + post-quantum KEMs: the TLS 1.3 groups of RFC 10024
//! (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) and
//! `X448MLKEM1024`, OpenSSL's KEM (`mlx_kem.c`; not a TLS group in OpenSSL),
//! negotiated by `tls-proto` as the IANA group `MLKEM1024X448`
//! (draft-preussmattsson-tls-mlkem1024-x448, same share and secret order).
//!
//! Construction: plain **concatenation** of the two components, in an
//! order fixed by the variant:
//!
//! | variant | public key | ciphertext | shared secret |
//! |---|---|---|---|
//! | `X25519MLKEM768`, `X448MLKEM1024` | `ek ‖ pk` | `c ‖ pk_e` | `K ‖ Z` |
//! | `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` | `pk ‖ ek` | `pk_e ‖ c` | `Z ‖ K` |
//!
//! (`ek`, `c`, `K`: ML-KEM encapsulation key, ciphertext and secret; `pk`,
//! `pk_e`, `Z`: ECDH/X25519/X448 public key, ephemeral key and secret; EC
//! points are uncompressed.) The private key follows the same order, in the
//! format exported by OpenSSL (`priv`): expanded ML-KEM decapsulation key
//! (FIPS 203) and classical scalar.
//!
//! Guarantees: the hybrid secret stays secure as long as **either**
//! component does. Keys and peer points validated (modulus check of `ek`,
//! FIPS 203 §7.2; point on curve; X25519/X448 zero output refused),
//! intermediate secrets in containers wiped on `Drop`, constant-time
//! operations inherited from the components (ML-KEM decapsulation with
//! implicit rejection).
//!
//! Validation: `tests/pqc_hybrid.rs` (`hybrids_match_openssl`: keys,
//! encapsulation and decapsulation cross-checked with OpenSSL 4.0
//! `libcrypto`, rejection of invalid ciphertexts).

use crate::Error;
use crate::curve448::X448PrivateKey;
use crate::curve25519::X25519PrivateKey;
use crate::ec::{EcCurve, EcPrivateKey, EcPublicKey};
use crate::pqc::mlkem::{MlKemDecapsKey, MlKemEncapsKey, MlKemParams};
use crate::secret::{SecretArray, SecretBytes};

/// Hybrid variant (TLS group name / OpenSSL algorithm).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HybridKemParams {
    /// X25519 + ML-KEM-768 (TLS group `0x11ec`).
    X25519MlKem768,
    /// P-256 + ML-KEM-768 (TLS group `0x11eb`).
    SecP256r1MlKem768,
    /// P-384 + ML-KEM-1024 (TLS group `0x11ed`).
    SecP384r1MlKem1024,
    /// X448 + ML-KEM-1024 (OpenSSL variant).
    X448MlKem1024,
}

/// Classical component.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Classical {
    /// X25519 (RFC 7748).
    X25519,
    /// X448 (RFC 7748).
    X448,
    /// ECDH on a NIST curve (SP 800-56A, uncompressed points).
    Ec(EcCurve),
}

impl Classical {
    /// Public key size (and size of the ciphertext's ephemeral key).
    fn pub_len(self) -> usize {
        match self {
            Self::X25519 => 32,
            Self::X448 => 56,
            Self::Ec(c) => 1 + 2 * c.field_len(),
        }
    }

    /// Private key size.
    fn priv_len(self) -> usize {
        match self {
            Self::X25519 => 32,
            Self::X448 => 56,
            Self::Ec(c) => c.scalar_len(),
        }
    }
}

impl HybridKemParams {
    /// All variants.
    pub const ALL: &'static [Self] = &[
        Self::X25519MlKem768,
        Self::SecP256r1MlKem768,
        Self::SecP384r1MlKem1024,
        Self::X448MlKem1024,
    ];

    /// OpenSSL / TLS name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::X25519MlKem768 => "X25519MLKEM768",
            Self::SecP256r1MlKem768 => "SecP256r1MLKEM768",
            Self::SecP384r1MlKem1024 => "SecP384r1MLKEM1024",
            Self::X448MlKem1024 => "X448MLKEM1024",
        }
    }

    /// Lookup by name (case-insensitive).
    ///
    /// # Errors
    ///
    /// [`Error::UnknownAlgorithm`] if the name is unknown.
    pub fn from_name(name: &str) -> Result<Self, Error> {
        Self::ALL
            .iter()
            .copied()
            .find(|p| p.name().eq_ignore_ascii_case(name))
            .ok_or(Error::UnknownAlgorithm)
    }

    /// ML-KEM parameter set.
    const fn mlkem(self) -> MlKemParams {
        match self {
            Self::X25519MlKem768 | Self::SecP256r1MlKem768 => MlKemParams::MlKem768,
            Self::SecP384r1MlKem1024 | Self::X448MlKem1024 => MlKemParams::MlKem1024,
        }
    }

    /// Classical component.
    const fn classical(self) -> Classical {
        match self {
            Self::X25519MlKem768 => Classical::X25519,
            Self::X448MlKem1024 => Classical::X448,
            Self::SecP256r1MlKem768 => Classical::Ec(EcCurve::P256),
            Self::SecP384r1MlKem1024 => Classical::Ec(EcCurve::P384),
        }
    }

    /// `true` if ML-KEM comes first (Montgomery variants).
    const fn mlkem_first(self) -> bool {
        matches!(self, Self::X25519MlKem768 | Self::X448MlKem1024)
    }

    /// Public key size.
    #[must_use]
    pub fn ek_len(self) -> usize {
        self.mlkem().ek_len() + self.classical().pub_len()
    }

    /// Ciphertext size.
    #[must_use]
    pub fn ct_len(self) -> usize {
        self.mlkem().ct_len() + self.classical().pub_len()
    }

    /// Private key size (OpenSSL `priv` format).
    #[must_use]
    pub fn dk_len(self) -> usize {
        self.mlkem().dk_len() + self.classical().priv_len()
    }

    /// Shared secret size.
    #[must_use]
    pub fn ss_len(self) -> usize {
        32 + match self.classical() {
            Classical::X25519 => 32,
            Classical::X448 => 56,
            Classical::Ec(c) => c.field_len(),
        }
    }

    /// Splits `bytes` into (ML-KEM part, classical part) per the variant's
    /// order; `mlkem_len` is the size of the ML-KEM part.
    fn split(self, bytes: &[u8], mlkem_len: usize) -> Option<(&[u8], &[u8])> {
        if self.mlkem_first() {
            Some(bytes.split_at_checked(mlkem_len)?)
        } else {
            let (c, m) = bytes.split_at_checked(bytes.len().checked_sub(mlkem_len)?)?;
            Some((m, c))
        }
    }

    /// Mutable split of `out` into (ML-KEM slot, classical slot), same order as
    /// [`HybridKemParams::split`].
    fn split_mut(self, out: &mut [u8], mlkem_len: usize) -> Option<(&mut [u8], &mut [u8])> {
        if self.mlkem_first() {
            out.split_at_mut_checked(mlkem_len)
        } else {
            let at = out.len().checked_sub(mlkem_len)?;
            let (c, m) = out.split_at_mut_checked(at)?;
            Some((m, c))
        }
    }

    /// Concatenates (ML-KEM part, classical part) per the order.
    fn join(self, mlkem: &[u8], classical: &[u8], out: &mut [u8]) {
        let (first, second) = if self.mlkem_first() {
            (mlkem, classical)
        } else {
            (classical, mlkem)
        };
        crate::util::copy_at(out, 0, first);
        crate::util::copy_at(out, first.len(), second);
    }
}

/// Validated classical public key.
#[derive(Clone)]
enum ClassicalPublic {
    /// X25519 (32 bytes; any value accepted, zero output is refused at
    /// agreement).
    X25519([u8; 32]),
    /// X448 (56 bytes).
    X448([u8; 56]),
    /// Validated EC point.
    Ec(EcPublicKey),
}

/// Ephemeral classical agreement with `peer`: returns the ephemeral key and
/// writes the secret into `out` (its slot in the hybrid secret). The
/// fixed-size X25519/X448 secrets stay on the stack ([`SecretArray`], wiped
/// on `Drop`): no intermediate locked allocation; only the final hybrid
/// secret is in protected memory.
fn classical_encap(peer: &ClassicalPublic, out: &mut [u8]) -> Result<Vec<u8>, Error> {
    match peer {
        ClassicalPublic::X25519(p) => {
            let e = X25519PrivateKey::generate()?;
            let z = e.diffie_hellman(p)?;
            crate::util::copy_at(out, 0, z.expose_secret());
            Ok(e.public_key().to_vec())
        }
        ClassicalPublic::X448(p) => {
            let e = X448PrivateKey::generate()?;
            let z = e.diffie_hellman(p)?;
            crate::util::copy_at(out, 0, z.expose_secret());
            Ok(e.public_key().to_vec())
        }
        ClassicalPublic::Ec(p) => {
            let e = EcPrivateKey::generate(p.curve())?;
            let z = e.ecdh(p)?;
            crate::util::copy_at(out, 0, z.expose_secret());
            Ok(e.public_key().to_sec1(false))
        }
    }
}

/// Decodes a classical public key (uncompressed EC point required).
fn classical_public(kind: Classical, bytes: &[u8]) -> Result<ClassicalPublic, Error> {
    match kind {
        Classical::X25519 => Ok(ClassicalPublic::X25519(
            bytes.try_into().map_err(|_| Error::InvalidLength)?,
        )),
        Classical::X448 => Ok(ClassicalPublic::X448(
            bytes.try_into().map_err(|_| Error::InvalidLength)?,
        )),
        Classical::Ec(c) => {
            if bytes.first() != Some(&0x04) || bytes.len() != kind.pub_len() {
                return Err(Error::InvalidInput);
            }
            Ok(ClassicalPublic::Ec(EcPublicKey::from_sec1(c, bytes)?))
        }
    }
}

/// Hybrid (encapsulation) public key.
#[derive(Clone)]
pub struct HybridEncapsKey {
    /// Variant.
    params: HybridKemParams,
    /// ML-KEM part (modulus checked).
    mlkem: MlKemEncapsKey,
    /// Validated classical part.
    classical: ClassicalPublic,
    /// Full encoding.
    bytes: Vec<u8>,
}

impl HybridEncapsKey {
    /// Decodes and **validates** a hybrid public key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] for a wrong size; [`Error::InvalidInput`] if the
    /// ML-KEM part fails the modulus check or the EC point is invalid (or
    /// compressed).
    pub fn from_bytes(params: HybridKemParams, ek: &[u8]) -> Result<Self, Error> {
        if ek.len() != params.ek_len() {
            return Err(Error::InvalidLength);
        }
        let (m, c) = params
            .split(ek, params.mlkem().ek_len())
            .ok_or(Error::InvalidLength)?;
        Ok(Self {
            params,
            mlkem: MlKemEncapsKey::from_bytes(params.mlkem(), m)?,
            classical: classical_public(params.classical(), c)?,
            bytes: ek.to_vec(),
        })
    }

    /// Public key encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Variant.
    #[must_use]
    pub fn params(&self) -> HybridKemParams {
        self.params
    }

    /// Encapsulates: returns (ciphertext, shared secret).
    ///
    /// # Errors
    ///
    /// Random generator errors; [`Error::InvalidInput`] if the classical
    /// agreement yields a zero secret (X25519/X448 small-order point).
    pub fn encapsulate(&self) -> Result<(Vec<u8>, SecretBytes), Error> {
        self.encapsulate_with(false)
    }

    /// [`encapsulate`](Self::encapsulate), with the ML-KEM encapsulation on
    /// a helper thread concurrently with the classical agreement if
    /// `parallel` ([`crate::parallel::join`]); same result either way.
    ///
    /// # Errors
    ///
    /// As [`encapsulate`](Self::encapsulate).
    pub fn encapsulate_with(&self, parallel: bool) -> Result<(Vec<u8>, SecretBytes), Error> {
        let p = self.params;
        let mut ss = SecretBytes::zeroed(p.ss_len());
        let (ks, zs) = p
            .split_mut(ss.expose_secret_mut(), 32)
            .ok_or(Error::InvalidLength)?;
        let (pk_e, kem) = crate::parallel::join(
            parallel,
            || classical_encap(&self.classical, zs),
            || self.mlkem.encapsulate(),
        );
        let (c, k) = kem?;
        let pk_e = pk_e?;
        crate::util::copy_at(ks, 0, k.expose_secret());
        let mut ct = vec![0u8; p.ct_len()];
        p.join(&c, &pk_e, &mut ct);
        Ok((ct, ss))
    }
}

impl core::fmt::Debug for HybridEncapsKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "HybridEncapsKey({})", self.params.name())
    }
}

/// Classical private key.
enum ClassicalPrivate {
    /// X25519.
    X25519(X25519PrivateKey),
    /// X448.
    X448(X448PrivateKey),
    /// ECDH.
    Ec(EcPrivateKey),
}

impl ClassicalPrivate {
    /// Fresh key.
    fn generate(kind: Classical) -> Result<Self, Error> {
        Ok(match kind {
            Classical::X25519 => Self::X25519(X25519PrivateKey::generate()?),
            Classical::X448 => Self::X448(X448PrivateKey::generate()?),
            Classical::Ec(c) => Self::Ec(EcPrivateKey::generate(c)?),
        })
    }

    /// Scalar import (raw X25519/X448, big-endian EC).
    fn from_bytes(kind: Classical, b: &[u8]) -> Result<Self, Error> {
        Ok(match kind {
            Classical::X25519 => {
                let k = SecretArray::<32>::new(b.try_into().map_err(|_| Error::InvalidLength)?);
                Self::X25519(X25519PrivateKey::from_bytes(k.expose_secret()))
            }
            Classical::X448 => {
                let k = SecretArray::<56>::new(b.try_into().map_err(|_| Error::InvalidLength)?);
                Self::X448(X448PrivateKey::from_bytes(k.expose_secret()))
            }
            Classical::Ec(c) => Self::Ec(EcPrivateKey::from_bytes(c, b)?),
        })
    }

    /// Encoded public key.
    fn public(&self) -> Vec<u8> {
        match self {
            Self::X25519(k) => k.public_key().to_vec(),
            Self::X448(k) => k.public_key().to_vec(),
            Self::Ec(k) => k.public_key().to_sec1(false),
        }
    }

    /// Secret scalar.
    fn secret(&self) -> SecretBytes {
        match self {
            Self::X25519(k) => SecretBytes::from_slice(k.to_bytes().expose_secret()),
            Self::X448(k) => SecretBytes::from_slice(k.to_bytes().expose_secret()),
            Self::Ec(k) => k.d(),
        }
    }

    /// Agreement with the ciphertext's ephemeral key `pk_e`; secret written into
    /// `out` (X25519/X448 secrets on the stack, see [`classical_encap`]).
    fn agree(&self, kind: Classical, pk_e: &[u8], out: &mut [u8]) -> Result<(), Error> {
        match (self, classical_public(kind, pk_e)?) {
            (Self::X25519(k), ClassicalPublic::X25519(p)) => {
                crate::util::copy_at(out, 0, k.diffie_hellman(&p)?.expose_secret());
            }
            (Self::X448(k), ClassicalPublic::X448(p)) => {
                crate::util::copy_at(out, 0, k.diffie_hellman(&p)?.expose_secret());
            }
            (Self::Ec(k), ClassicalPublic::Ec(p)) => {
                crate::util::copy_at(out, 0, k.ecdh(&p)?.expose_secret());
            }
            _ => return Err(Error::InvalidInput),
        }
        Ok(())
    }
}

/// Hybrid (decapsulation) private key.
pub struct HybridDecapsKey {
    /// Variant.
    params: HybridKemParams,
    /// ML-KEM part.
    mlkem: MlKemDecapsKey,
    /// Classical part.
    classical: ClassicalPrivate,
}

impl HybridDecapsKey {
    /// Generates a key pair.
    ///
    /// # Errors
    ///
    /// Random generator errors.
    pub fn generate(params: HybridKemParams) -> Result<Self, Error> {
        Self::generate_with(params, false)
    }

    /// [`generate`](Self::generate), with the ML-KEM key generated on a
    /// helper thread concurrently with the classical key if `parallel`
    /// ([`crate::parallel::join`]).
    ///
    /// # Errors
    ///
    /// Random generator errors.
    pub fn generate_with(params: HybridKemParams, parallel: bool) -> Result<Self, Error> {
        let (classical, mlkem) = crate::parallel::join(
            parallel,
            || ClassicalPrivate::generate(params.classical()),
            || MlKemDecapsKey::generate(params.mlkem()),
        );
        Ok(Self {
            params,
            mlkem: mlkem?,
            classical: classical?,
        })
    }

    /// Imports a private key in OpenSSL's `priv` format (see the module
    /// header); the ML-KEM part is checked (FIPS 203 §7.3).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] for a wrong size; [`Error::InvalidInput`] for an
    /// invalid part.
    pub fn from_bytes(params: HybridKemParams, dk: &[u8]) -> Result<Self, Error> {
        if dk.len() != params.dk_len() {
            return Err(Error::InvalidLength);
        }
        let (m, c) = params
            .split(dk, params.mlkem().dk_len())
            .ok_or(Error::InvalidLength)?;
        Ok(Self {
            params,
            mlkem: MlKemDecapsKey::from_bytes(params.mlkem(), m)?,
            classical: ClassicalPrivate::from_bytes(params.classical(), c)?,
        })
    }

    /// Export in OpenSSL's `priv` format, in a wiped container.
    #[must_use]
    pub fn to_bytes(&self) -> SecretBytes {
        let p = self.params;
        let m = self.mlkem.to_bytes();
        let c = self.classical.secret();
        let mut out = SecretBytes::zeroed(p.dk_len());
        p.join(
            m.expose_secret(),
            c.expose_secret(),
            out.expose_secret_mut(),
        );
        out
    }

    /// Variant.
    #[must_use]
    pub fn params(&self) -> HybridKemParams {
        self.params
    }

    /// Matching public key.
    ///
    /// # Errors
    ///
    /// None in practice (components valid by construction).
    pub fn encaps_key(&self) -> Result<HybridEncapsKey, Error> {
        let p = self.params;
        let mut ek = vec![0u8; p.ek_len()];
        p.join(
            self.mlkem.encaps_key().as_bytes(),
            &self.classical.public(),
            &mut ek,
        );
        HybridEncapsKey::from_bytes(p, &ek)
    }

    /// Decapsulates `ct` and returns the shared secret. The ML-KEM part uses
    /// implicit rejection (never an error on a tampered ciphertext); the
    /// classical part refuses an invalid point or a zero secret, like OpenSSL.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] for a wrong size; [`Error::InvalidInput`] for an
    /// invalid ephemeral key.
    pub fn decapsulate(&self, ct: &[u8]) -> Result<SecretBytes, Error> {
        self.decapsulate_with(ct, false)
    }

    /// [`decapsulate`](Self::decapsulate), with the ML-KEM decapsulation on
    /// a helper thread concurrently with the classical agreement if
    /// `parallel` ([`crate::parallel::join`]); same result and same error
    /// either way (the classical error, checked first, wins).
    ///
    /// # Errors
    ///
    /// As [`decapsulate`](Self::decapsulate).
    pub fn decapsulate_with(&self, ct: &[u8], parallel: bool) -> Result<SecretBytes, Error> {
        let p = self.params;
        if ct.len() != p.ct_len() {
            return Err(Error::InvalidLength);
        }
        let (c, pk_e) = p
            .split(ct, p.mlkem().ct_len())
            .ok_or(Error::InvalidLength)?;
        let mut ss = SecretBytes::zeroed(p.ss_len());
        let (ks, zs) = p
            .split_mut(ss.expose_secret_mut(), 32)
            .ok_or(Error::InvalidLength)?;
        let (agreed, kem) = crate::parallel::join(
            parallel,
            || self.classical.agree(p.classical(), pk_e, zs),
            || self.mlkem.decapsulate(c),
        );
        agreed?;
        let k = kem?;
        crate::util::copy_at(ks, 0, k.expose_secret());
        Ok(ss)
    }
}

impl core::fmt::Debug for HybridDecapsKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "HybridDecapsKey({}, ..)", self.params.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_sizes() {
        for &p in HybridKemParams::ALL {
            let dk = HybridDecapsKey::generate(p).unwrap();
            let ek = dk.encaps_key().unwrap();
            assert_eq!(ek.as_bytes().len(), p.ek_len());
            let (ct, ss) = ek.encapsulate().unwrap();
            assert_eq!((ct.len(), ss.len()), (p.ct_len(), p.ss_len()));
            assert!(dk.decapsulate(&ct).unwrap().ct_eq(ss.expose_secret()));
            let again = HybridDecapsKey::from_bytes(p, dk.to_bytes().expose_secret()).unwrap();
            assert!(again.decapsulate(&ct).unwrap().ct_eq(ss.expose_secret()));
            assert_eq!(HybridKemParams::from_name(p.name()).unwrap(), p);
            assert!(dk.decapsulate(&ct[1..]).is_err());
        }
    }

    #[test]
    fn parallel_matches_sequential() {
        // Randomised: every mix of sequential / parallel key generation,
        // encapsulation and decapsulation agrees, and the parallel
        // decapsulation of a tampered ciphertext gives the sequential
        // (implicit rejection) secret; a zero classical share fails the same
        // way.
        for &p in HybridKemParams::ALL {
            for mask in 0u8..8 {
                let (g, e, d) = (mask & 1 != 0, mask & 2 != 0, mask & 4 != 0);
                let dk = HybridDecapsKey::generate_with(p, g).unwrap();
                let ek = dk.encaps_key().unwrap();
                let (mut ct, ss) = ek.encapsulate_with(e).unwrap();
                assert!(
                    dk.decapsulate_with(&ct, d)
                        .unwrap()
                        .ct_eq(ss.expose_secret())
                );
                let first = if p.mlkem_first() { 0 } else { ct.len() - 1 };
                ct[first] ^= 1;
                let a = dk.decapsulate_with(&ct, false);
                let b = dk.decapsulate_with(&ct, true);
                match (a, b) {
                    (Ok(a), Ok(b)) => assert!(a.ct_eq(b.expose_secret())),
                    (Err(a), Err(b)) => assert_eq!(a, b),
                    _ => panic!("{p:?}: sequential and parallel disagree"),
                }
            }
        }
        let p = HybridKemParams::X25519MlKem768;
        let dk = HybridDecapsKey::generate(p).unwrap();
        let mut ct = dk.encaps_key().unwrap().encapsulate().unwrap().0;
        let n = ct.len();
        ct[n - 32..].fill(0);
        assert_eq!(
            dk.decapsulate_with(&ct, false).err(),
            dk.decapsulate_with(&ct, true).err()
        );
        assert!(dk.decapsulate_with(&ct, true).is_err());
    }
}
