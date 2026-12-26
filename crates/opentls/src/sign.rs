//! Detached signatures (`docs/specs/opentls-api.md` §6.2,
//! `docs/specs/envelope.md`).
//!
//! [`Signer`] (implemented by [`KeyPair`] and [`Identity`]) produces a
//! [`Signature`] envelope naming its algorithm; [`Verifier`] (implemented by
//! [`PublicKey`] and [`Certificate`]) takes the algorithm from its own key
//! and refuses an envelope naming another one. The algorithm follows the
//! key: ECDSA P-256 / P-384 (deterministic nonces, RFC 6979), Ed25519,
//! Ed448, ML-DSA-44 / 65 / 87 (hedged), RSASSA-PSS with SHA-256 and the
//! twelve SLH-DSA parameter sets of FIPS 205 (hedged; imported keys only,
//! no [`SecurityProfile`](crate::SecurityProfile) generates them), FN-DSA
//! (Falcon round 3, raw keys), the fifteen composite ML-DSA variants of
//! RFC 10073 (imported PKCS#8 keys, empty context) and, for verification
//! only, HSS / LMS, XMSS and XMSS^MT (RFC 8554, RFC 8391; no private key
//! exists, signatures made elsewhere enter through
//! [`Signature::from_raw`]). The signatures themselves are
//! `formats-store`'s and `crypto-core`'s.
//!
//! Validation: this module's tests (vectors, round trips, every refusal);
//! `tests/pqc_signatures.rs` (FN-DSA KAT, RFC 10073 and RFC 9802
//! certificates).

use crate::envelope::{Algorithm, Envelope, EnvelopeKind};
use crate::error::{Error, Facade, Result};
use crate::keys::{KeyPair, PrivateMaterial, PublicKey, PublicMaterial};
use crate::pki::{Certificate, Identity};
use crypto_core::digest::DigestAlgorithm;
use crypto_core::ec::EcCurve;
use crypto_core::pqc::{FnDsaParams, MlDsaParams};
use formats_store::key::PublicKey as CorePublicKey;
use formats_store::signature::{PssParams, SignatureAlgorithm};

/// Something that signs data: a [`KeyPair`] or an [`Identity`].
///
/// ```
/// use opentls::{KeyPair, SecurityProfile, Signer, Verifier};
///
/// let key = KeyPair::generate(SecurityProfile::PostQuantumHybrid)?;
/// let signature = key.sign(b"release 1.2.3")?;
/// key.public_key().verify(b"release 1.2.3", &signature)?;
/// assert!(key.public_key().verify(b"release 1.2.4", &signature).is_err());
/// # Ok::<(), opentls::Error>(())
/// ```
pub trait Signer {
    /// Signs `data` with the algorithm of the key.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for a
    /// key without an envelope signature algorithm (RSA-PSS key
    /// restricted to other parameters);
    /// [`ErrorKind::Crypto`](crate::ErrorKind::Crypto) if signing fails.
    fn sign(&self, data: &[u8]) -> Result<Signature>;
}

/// Something that verifies signatures: a [`PublicKey`] or a
/// [`Certificate`] (its subject key; the certificate itself is not
/// validated here, see [`verify`](crate::verify)).
pub trait Verifier {
    /// Verifies `signature` over `data`. The algorithm comes from the key:
    /// a signature naming another algorithm is refused without
    /// verification.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::BadSignature`](crate::ErrorKind::BadSignature) for a
    /// wrong signature or a signature of another algorithm;
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for a key
    /// that cannot verify; [`ErrorKind::Prohibited`](crate::ErrorKind::Prohibited)
    /// for a refused algorithm.
    fn verify(&self, data: &[u8], signature: &Signature) -> Result<()>;
}

/// A detached signature: an envelope of kind
/// [`EnvelopeKind::Signature`] (algorithm identifier and signature value).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Signature {
    /// Envelope of kind `Signature`.
    envelope: Envelope,
}

impl Signature {
    /// Parses a signature envelope.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for an
    /// invalid envelope or an envelope of another kind.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Self::try_from(Envelope::from_bytes(bytes)?)
    }

    /// Envelope encoding.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.envelope.to_bytes()
    }

    /// Wraps a signature `value` made elsewhere (outside OpenTLS) for
    /// `key` into an envelope naming the key's algorithm, so that
    /// [`Verifier::verify`] can check it: the algorithm's own encoding
    /// (DER `Ecdsa-Sig-Value` for ECDSA, raw bytes otherwise; RFC 8554 /
    /// RFC 8391 signatures for HSS, XMSS, XMSS^MT keys, which OpenTLS never
    /// signs with). Nothing is verified here.
    ///
    /// ```
    /// use opentls::{KeyPair, SecurityProfile, Signature, Signer, Verifier};
    ///
    /// let key = KeyPair::generate(SecurityProfile::Standard)?;
    /// let value = key.sign(b"m")?.raw_value().to_vec();
    /// let public = key.public_key();
    /// public.verify(b"m", &Signature::from_raw(&public, &value)?)?;
    /// # Ok::<(), opentls::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for a key
    /// without envelope signature algorithm or a value outside the
    /// algorithm's size bounds (`envelope.md` §3).
    pub fn from_raw(key: &PublicKey, value: &[u8]) -> Result<Self> {
        let alg = envelope_algorithm(key.material())?;
        Ok(Self {
            envelope: Envelope::new(EnvelopeKind::Signature, alg, vec![value.to_vec()])?,
        })
    }

    /// The signature value (DER `Ecdsa-Sig-Value`, or the algorithm's raw
    /// signature), for a verifier outside OpenTLS.
    #[must_use]
    pub fn raw_value(&self) -> &[u8] {
        self.value()
    }

    /// The signature value (DER `Ecdsa-Sig-Value`, or the algorithm's raw
    /// signature).
    pub(crate) fn value(&self) -> &[u8] {
        self.envelope.field(0).unwrap_or_default()
    }

    /// The algorithm named by the envelope.
    pub(crate) fn algorithm(&self) -> Algorithm {
        self.envelope.algorithm()
    }
}

impl TryFrom<Envelope> for Signature {
    type Error = Error;

    fn try_from(envelope: Envelope) -> Result<Self> {
        if envelope.kind() != EnvelopeKind::Signature {
            return Err(Error::invalid("not a signature envelope"));
        }
        Ok(Self { envelope })
    }
}

impl From<Signature> for Envelope {
    fn from(s: Signature) -> Self {
        s.envelope
    }
}

/// Envelope algorithm and core signature algorithm of `key`.
fn algorithm_for(key: &CorePublicKey) -> Result<(Algorithm, SignatureAlgorithm)> {
    Ok(match key {
        CorePublicKey::Ec(k) => match k.curve() {
            EcCurve::P256 => (
                Algorithm::EcdsaP256Sha256,
                SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
            ),
            EcCurve::P384 => (
                Algorithm::EcdsaP384Sha384,
                SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384),
            ),
        },
        CorePublicKey::Ed25519(_) => (Algorithm::Ed25519, SignatureAlgorithm::Ed25519),
        CorePublicKey::Ed448(_) => (Algorithm::Ed448, SignatureAlgorithm::Ed448),
        CorePublicKey::MlDsa(k) => {
            let alg = match k.params() {
                MlDsaParams::MlDsa44 => Algorithm::MlDsa44,
                MlDsaParams::MlDsa65 => Algorithm::MlDsa65,
                MlDsaParams::MlDsa87 => Algorithm::MlDsa87,
            };
            (alg, SignatureAlgorithm::MlDsa(k.params()))
        }
        CorePublicKey::SlhDsa(k) => (
            Algorithm::SlhDsa(k.params()),
            SignatureAlgorithm::SlhDsa(k.params()),
        ),
        CorePublicKey::Rsa(_) | CorePublicKey::RsaPss { .. } => (
            Algorithm::RsaPssSha256,
            SignatureAlgorithm::RsaPss(PssParams::for_digest(DigestAlgorithm::Sha256)),
        ),
        CorePublicKey::CompositeMlDsa(k) => (
            Algorithm::CompositeMlDsa(k.params()),
            SignatureAlgorithm::CompositeMlDsa(k.params()),
        ),
        CorePublicKey::Hss(_) => (Algorithm::Hss, SignatureAlgorithm::Hss),
        CorePublicKey::Xmss(_) => (Algorithm::Xmss, SignatureAlgorithm::Xmss),
        CorePublicKey::XmssMt(_) => (Algorithm::XmssMt, SignatureAlgorithm::XmssMt),
        // Experimental SPKI form (decisions.md §1.36): same envelope code
        // as the raw form, same signatures.
        CorePublicKey::FnDsa(k) => (
            fn_dsa_algorithm(k.params()),
            SignatureAlgorithm::FnDsa(k.params()),
        ),
        _ => {
            return Err(Error::invalid(
                "no envelope signature algorithm for this key",
            ));
        }
    })
}

/// Envelope algorithm of an FN-DSA key.
const fn fn_dsa_algorithm(params: FnDsaParams) -> Algorithm {
    Algorithm::FnDsa(params)
}

/// Envelope algorithm of any public key.
pub(crate) fn envelope_algorithm(key: &PublicMaterial) -> Result<Algorithm> {
    match key {
        PublicMaterial::Core(k) => Ok(algorithm_for(k)?.0),
        PublicMaterial::FnDsa(k) => Ok(fn_dsa_algorithm(k.params())),
    }
}

/// FN-DSA verification failure: a wrong signature.
fn fn_dsa_error(e: crypto_core::Error) -> Error {
    match e {
        crypto_core::Error::VerificationFailed => Error::new(
            crate::ErrorKind::BadSignature,
            "signature verification failed",
        ),
        other => Error::new(crate::ErrorKind::Crypto, other.to_string()),
    }
}

impl Signer for KeyPair {
    fn sign(&self, data: &[u8]) -> Result<Signature> {
        let (alg, value) = match self.material() {
            PrivateMaterial::Core(k) => {
                let (alg, core) = algorithm_for(&k.public_key())?;
                (alg, k.sign_rfc6979(&core, data).facade()?)
            }
            PrivateMaterial::FnDsa(k) => (
                fn_dsa_algorithm(k.params()),
                k.sign(data).map_err(fn_dsa_error)?,
            ),
        };
        Ok(Signature {
            envelope: Envelope::new(EnvelopeKind::Signature, alg, vec![value])?,
        })
    }
}

impl Signer for Identity {
    fn sign(&self, data: &[u8]) -> Result<Signature> {
        self.key_pair().sign(data)
    }
}

/// Verifies `signature` over `data` with `key`.
pub(crate) fn verify_with(key: &PublicMaterial, data: &[u8], signature: &Signature) -> Result<()> {
    if signature.envelope.algorithm() != envelope_algorithm(key)? {
        return Err(Error::new(
            crate::ErrorKind::BadSignature,
            "the signature algorithm does not match the key",
        ));
    }
    match key {
        PublicMaterial::Core(k) => {
            let (_, core) = algorithm_for(k)?;
            k.verify(&core, data, signature.value()).facade()
        }
        PublicMaterial::FnDsa(k) => k.verify(data, signature.value()).map_err(fn_dsa_error),
    }
}

impl Verifier for PublicKey {
    fn verify(&self, data: &[u8], signature: &Signature) -> Result<()> {
        verify_with(self.material(), data, signature)
    }
}

impl Verifier for Certificate {
    fn verify(&self, data: &[u8], signature: &Signature) -> Result<()> {
        verify_with(self.public_key()?.material(), data, signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ErrorKind, SecurityProfile};
    use crypto_core::ec::EcPrivateKey;
    use formats_store::key::{KeySpec, PrivateKey as CorePrivateKey};

    /// Bytes of a hexadecimal text.
    fn unhex(h: &str) -> Vec<u8> {
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 6979 §A.2.5 P-256 key.
    fn rfc6979_key() -> KeyPair {
        let d = unhex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        KeyPair::from_core(CorePrivateKey::Ec(
            EcPrivateKey::from_bytes(EcCurve::P256, &d).unwrap(),
        ))
        .unwrap()
    }

    /// Known answer: ECDSA P-256 / SHA-256 of "sample" (RFC 6979 §A.2.5) in
    /// a version-1 signature envelope.
    #[test]
    fn ecdsa_vector() {
        let sig = rfc6979_key().sign(b"sample").unwrap();
        let r = "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716";
        let s = "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8";
        // r and s have their high bit set: a zero byte precedes each in DER.
        let expected = unhex(&format!("4F544C5301020101000000483046022100{r}022100{s}"));
        assert_eq!(sig.to_bytes(), expected);
        let back = Signature::from_bytes(&expected).unwrap();
        rfc6979_key().public_key().verify(b"sample", &back).unwrap();
    }

    /// Known answer: Ed25519 (RFC 8032 §7.1, test 1: empty message).
    #[test]
    fn ed25519_vector() {
        let seed = unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let core = CorePrivateKey::Ed25519(Box::new(
            crypto_core::curve25519::Ed25519PrivateKey::from_seed(
                &<[u8; 32]>::try_from(seed.as_slice()).unwrap(),
            ),
        ));
        let key = KeyPair::from_core(core).unwrap();
        let sig = key.sign(b"").unwrap();
        let expected = unhex(concat!(
            "4F544C530102010300000040",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        ));
        assert_eq!(sig.to_bytes(), expected);
        key.public_key().verify(b"", &sig).unwrap();
    }

    #[test]
    fn every_profile_round_trip_and_refusals() {
        for profile in [
            SecurityProfile::Standard,
            SecurityProfile::PostQuantumHybrid,
            SecurityProfile::SovereignPqc,
        ] {
            let key = KeyPair::generate(profile).unwrap();
            let sig = key.sign(b"data").unwrap();
            let pk = key.public_key();
            pk.verify(b"data", &sig).unwrap();
            let back = Signature::from_bytes(&sig.to_bytes()).unwrap();
            pk.verify(b"data", &back).unwrap();
            // Wrong data, wrong key.
            assert_eq!(
                pk.verify(b"datb", &sig).unwrap_err().kind(),
                ErrorKind::BadSignature
            );
            let other = KeyPair::generate(profile).unwrap().public_key();
            assert_eq!(
                other.verify(b"data", &sig).unwrap_err().kind(),
                ErrorKind::BadSignature
            );
            // Tampered value.
            let mut bytes = sig.to_bytes();
            let last = bytes.len() - 1;
            bytes[last] ^= 1;
            let tampered = Signature::from_bytes(&bytes).unwrap();
            assert_eq!(
                pk.verify(b"data", &tampered).unwrap_err().kind(),
                ErrorKind::BadSignature
            );
        }
    }

    /// A signature envelope naming another algorithm than the key's is
    /// refused before verification.
    #[test]
    fn algorithm_mismatch_is_refused() {
        let p256 = KeyPair::generate(SecurityProfile::Standard).unwrap();
        let p384 =
            KeyPair::from_core(CorePrivateKey::generate(KeySpec::Ec(EcCurve::P384)).unwrap())
                .unwrap();
        let sig = p256.sign(b"m").unwrap();
        // Same value, relabelled as ECDSA P-384.
        let relabelled = Signature {
            envelope: Envelope::new(
                EnvelopeKind::Signature,
                Algorithm::EcdsaP384Sha384,
                vec![sig.value().to_vec()],
            )
            .unwrap(),
        };
        let e = p256.public_key().verify(b"m", &relabelled).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::BadSignature);
        assert!(e.to_string().contains("does not match"));
        assert!(p384.public_key().verify(b"m", &sig).is_err());
        let p384_sig = p384.sign(b"m").unwrap();
        p384.public_key().verify(b"m", &p384_sig).unwrap();
    }

    #[test]
    fn signature_from_other_envelopes_is_refused() {
        let ed = KeyPair::from_core(CorePrivateKey::generate(KeySpec::Ed448).unwrap()).unwrap();
        let sig = ed.sign(b"m").unwrap();
        ed.public_key().verify(b"m", &sig).unwrap();
        let env: Envelope = sig.into();
        assert!(Signature::try_from(env).is_ok());
        let sealed = crate::SealingKey::generate()
            .unwrap()
            .seal(b"x", b"")
            .unwrap();
        assert_eq!(
            Signature::from_bytes(&sealed.to_bytes())
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
    }

    /// SLH-DSA key of `params`, imported through PKCS#8 PEM as an
    /// application would (no profile generates SLH-DSA).
    fn slh_key(params: crypto_core::pqc::SlhDsaParams) -> KeyPair {
        let core = CorePrivateKey::generate(KeySpec::SlhDsa(params)).unwrap();
        let pem = core.to_pem().unwrap();
        KeyPair::from_pem(pem.expose_secret(), None).unwrap()
    }

    /// Round trip, envelope code and refusals for one SLH-DSA set.
    fn slh_round_trip(params: crypto_core::pqc::SlhDsaParams, code: u16) {
        let key = slh_key(params);
        assert_eq!(key.profile(), None);
        let sig = key.sign(b"firmware").unwrap();
        let bytes = sig.to_bytes();
        assert_eq!(&bytes[6..8], &code.to_be_bytes());
        assert_eq!(bytes.len(), 12 + params.sig_len());
        let pk = key.public_key();
        pk.verify(b"firmware", &Signature::from_bytes(&bytes).unwrap())
            .unwrap();
        assert_eq!(
            pk.verify(b"firmwarf", &sig).unwrap_err().kind(),
            ErrorKind::BadSignature
        );
        let mut tampered = bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert_eq!(
            pk.verify(b"firmware", &Signature::from_bytes(&tampered).unwrap())
                .unwrap_err()
                .kind(),
            ErrorKind::BadSignature
        );
        // Truncated value: refused by the envelope bounds.
        let mut short = bytes[..bytes.len() - 1].to_vec();
        let len = u32::try_from(params.sig_len() - 1).unwrap();
        short[8..12].copy_from_slice(&len.to_be_bytes());
        assert_eq!(
            Signature::from_bytes(&short).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }

    /// The six fast ("f") SLH-DSA sets: sign, verify, refusals.
    #[test]
    fn slh_dsa_fast_sets() {
        use crypto_core::pqc::SlhDsaParams as P;
        for (params, code) in [
            (P::Sha2_128f, 0x010A),
            (P::Sha2_192f, 0x010C),
            (P::Sha2_256f, 0x010E),
            (P::Shake128f, 0x0110),
            (P::Shake192f, 0x0112),
            (P::Shake256f, 0x0114),
        ] {
            slh_round_trip(params, code);
        }
    }

    /// The six small ("s") SLH-DSA sets: slow key generation and signing
    /// in debug builds, run with `cargo test --release -- --ignored`.
    #[test]
    #[ignore = "slow: SLH-DSA small sets (run with --release -- --ignored)"]
    fn slh_dsa_small_sets() {
        use crypto_core::pqc::SlhDsaParams as P;
        for (params, code) in [
            (P::Sha2_128s, 0x0109),
            (P::Sha2_192s, 0x010B),
            (P::Sha2_256s, 0x010D),
            (P::Shake128s, 0x010F),
            (P::Shake192s, 0x0111),
            (P::Shake256s, 0x0113),
        ] {
            slh_round_trip(params, code);
        }
    }

    /// An SLH-DSA signature relabelled as another set, or checked with
    /// another key or family, is refused.
    #[test]
    fn slh_dsa_mismatches_are_refused() {
        use crypto_core::pqc::SlhDsaParams as P;
        let sha = slh_key(P::Sha2_128f);
        let shake = slh_key(P::Shake128f);
        let sig = sha.sign(b"m").unwrap();
        // Same size, other set: the algorithm does not match the key.
        let relabelled = Signature {
            envelope: Envelope::new(
                EnvelopeKind::Signature,
                Algorithm::SlhDsa(P::Shake128f),
                vec![sig.value().to_vec()],
            )
            .unwrap(),
        };
        let e = sha.public_key().verify(b"m", &relabelled).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::BadSignature);
        assert_eq!(
            shake.public_key().verify(b"m", &sig).unwrap_err().kind(),
            ErrorKind::BadSignature
        );
        assert_eq!(
            shake
                .public_key()
                .verify(b"m", &relabelled)
                .unwrap_err()
                .kind(),
            ErrorKind::BadSignature
        );
        let other = slh_key(P::Sha2_128f);
        assert_eq!(
            other.public_key().verify(b"m", &sig).unwrap_err().kind(),
            ErrorKind::BadSignature
        );
        let ml = KeyPair::generate(SecurityProfile::PostQuantumHybrid).unwrap();
        assert_eq!(
            ml.public_key().verify(b"m", &sig).unwrap_err().kind(),
            ErrorKind::BadSignature
        );
    }
}
