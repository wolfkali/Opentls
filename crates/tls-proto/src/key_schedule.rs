//! TLS 1.3 key schedule (RFC 8446 §7).
//!
//! ```text
//!            0 or PSK ─▶ HKDF-Extract = Early Secret ──▶ PSK binders
//!   (EC)DHE ─▶ HKDF-Extract(Derive-Secret(., "derived", "")) = Handshake Secret
//!                ├─▶ c hs traffic, s hs traffic
//!         0 ─▶ HKDF-Extract(Derive-Secret(., "derived", "")) = Master Secret
//!                ├─▶ c ap traffic, s ap traffic, exp master, res master
//! ```
//!
//! [`KeySchedule`] advances from stage to stage, consuming the previous
//! stage (the previous secret is wiped). All secrets are
//! [`Secret`]s (protected buffer from `crypto-core`, wiped on release,
//! redacted `Debug`). Only SHA-256 and SHA-384 are accepted.
//!
//! Validation: RFC 8448 secrets, keys and `Finished`
//! (`tests/rfc8448.rs`); tests of this module.

use crate::Error;
use crate::alert::AlertDescription;
use crate::suites::AeadAlgorithm;
use crate::transcript::HashValue;
use crypto_core::digest::{DigestAlgorithm, MAX_OUTPUT_LEN};
use crypto_core::kdf::{HkdfPrk, hkdf_extract, tls13_expand_label_with};
use std::sync::OnceLock;
use crypto_core::mac::HmacAny;
use crypto_core::secret::{SecretArray, SecretBytes};

/// Prefix of TLS 1.3 labels.
const PREFIX: &[u8] = b"tls13 ";

/// TLS 1.3 secret (digest size of its hash function).
pub struct Secret {
    /// Associated hash function.
    alg: DigestAlgorithm,
    /// Secret bytes.
    bytes: SecretBytes,
    /// HMAC keyed with `bytes`, built on the first expansion and reused by
    /// the next ones (a secret is expanded several times: traffic secrets,
    /// key, IV, `finished`…). Derived from the secret: wiped on drop.
    /// Boxed: the hash states are large, a `Secret` stays small to move.
    prk: OnceLock<Box<HkdfPrk>>,
}

impl Secret {
    /// Associated hash function.
    #[must_use]
    pub const fn algorithm(&self) -> DigestAlgorithm {
        self.alg
    }

    /// Secret bytes (explicit access, to be kept to a minimum).
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        self.bytes.expose_secret()
    }

    /// Takes over an existing secret (resumption secret of a ticket, …).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] if the length does not match `alg` or
    /// if `alg` is neither SHA-256 nor SHA-384.
    pub fn from_slice(alg: DigestAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
        check_alg(alg)?;
        if bytes.len() != alg.output_len() {
            return Err(Error::InvalidConfig("incorrect secret length"));
        }
        Ok(Self::new(alg, SecretBytes::from_slice(bytes)))
    }

    /// Secret of `alg` holding `bytes` (length checked by the callers).
    const fn new(alg: DigestAlgorithm, bytes: SecretBytes) -> Self {
        Self {
            alg,
            bytes,
            prk: OnceLock::new(),
        }
    }

    /// Explicit duplication.
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self::new(self.alg, self.bytes.duplicate())
    }

    /// The secret keyed for HKDF-Expand (built once).
    fn prk(&self) -> Result<&HkdfPrk, Error> {
        if let Some(p) = self.prk.get() {
            return Ok(p);
        }
        let p = Box::new(HkdfPrk::new(self.alg, self.expose_secret())?);
        // Another thread may have set it meanwhile: same value either way.
        Ok(self.prk.get_or_init(|| p))
    }

    /// `HKDF-Expand-Label(self, label, context, len)`.
    fn expand_label(&self, label: &[u8], context: &[u8], len: usize) -> Result<SecretBytes, Error> {
        let mut out = SecretBytes::zeroed(len);
        tls13_expand_label_with(self.prk()?, PREFIX, label, context, out.expose_secret_mut())?;
        Ok(out)
    }

    /// `Derive-Secret(self, label, context)` for an already computed
    /// `context` digest (RFC 8446 §7.1).
    fn derive(&self, label: &[u8], context: &[u8]) -> Result<Self, Error> {
        Ok(Self::new(
            self.alg,
            self.expand_label(label, context, self.alg.output_len())?,
        ))
    }

    /// `Derive-Secret(self, label, "")`.
    fn derive_empty(&self, label: &[u8]) -> Result<Self, Error> {
        let empty = HashValue::of(self.alg, b"")?;
        self.derive(label, empty.as_slice())
    }
}

impl core::fmt::Debug for Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Secret({:?}, redacted)", self.alg)
    }
}

/// Refuses any hash function other than SHA-256 and SHA-384.
fn check_alg(alg: DigestAlgorithm) -> Result<(), Error> {
    match alg {
        DigestAlgorithm::Sha256 | DigestAlgorithm::Sha384 => Ok(()),
        _ => Err(Error::InvalidConfig("TLS 1.3 uses only SHA-256 or SHA-384")),
    }
}

/// `HKDF-Extract(salt, ikm)`; `ikm` absent ⇒ HashLen zeros.
fn extract(alg: DigestAlgorithm, salt: &[u8], ikm: Option<&[u8]>) -> Result<Secret, Error> {
    let zeros = [0u8; MAX_OUTPUT_LEN];
    let ikm = match ikm {
        Some(k) => k,
        None => zeros.get(..alg.output_len()).unwrap_or(&[]),
    };
    let mut bytes = SecretBytes::zeroed(alg.output_len());
    hkdf_extract(alg, salt, ikm, bytes.expose_secret_mut())?;
    Ok(Secret::new(alg, bytes))
}

/// Schedule stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Early Secret.
    Early,
    /// Handshake Secret.
    Handshake,
    /// Master Secret.
    Master,
}

/// Key schedule of a TLS 1.3 connection.
#[derive(Debug)]
pub struct KeySchedule {
    /// Current stage.
    stage: Stage,
    /// Secret of the current stage.
    secret: Secret,
}

impl KeySchedule {
    /// Early Secret, with the PSK `psk` (resumption) or without (HashLen zeros).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for a hash function that is not accepted.
    pub fn new(alg: DigestAlgorithm, psk: Option<&[u8]>) -> Result<Self, Error> {
        check_alg(alg)?;
        Ok(Self {
            stage: Stage::Early,
            secret: extract(alg, &[], psk)?,
        })
    }

    /// Current stage.
    #[must_use]
    pub const fn stage(&self) -> Stage {
        self.stage
    }

    /// Hash function of the schedule.
    #[must_use]
    pub const fn algorithm(&self) -> DigestAlgorithm {
        self.secret.alg
    }

    /// Requires stage `s`.
    fn expect(&self, s: Stage) -> Result<(), Error> {
        if self.stage == s {
            Ok(())
        } else {
            Err(Error::internal("unexpected key schedule stage"))
        }
    }

    /// Moves to the next stage: `HKDF-Extract(Derive-Secret(., "derived",
    /// ""), ikm)`.
    fn advance(self, next: Stage, ikm: Option<&[u8]>) -> Result<Self, Error> {
        let salt = self.secret.derive_empty(b"derived")?;
        Ok(Self {
            stage: next,
            secret: extract(self.secret.alg, salt.expose_secret(), ikm)?,
        })
    }

    /// PSK binder key (`ext binder` for an external PSK, `res binder`
    /// for a resumption).
    ///
    /// # Errors
    ///
    /// `internal_error` outside the Early stage.
    pub fn binder_key(&self, external: bool) -> Result<Secret, Error> {
        self.expect(Stage::Early)?;
        self.secret.derive_empty(if external {
            b"ext binder"
        } else {
            b"res binder"
        })
    }

    /// Client early data traffic secret (`c e traffic`,
    /// 0-RTT); `transcript`: digest of the `ClientHello` (binders included).
    ///
    /// # Errors
    ///
    /// `internal_error` outside the Early stage.
    pub fn client_early_traffic_secret(&self, transcript: &HashValue) -> Result<Secret, Error> {
        self.expect(Stage::Early)?;
        self.secret.derive(b"c e traffic", transcript.as_slice())
    }

    /// Handshake Secret, from the (EC)DHE / hybrid shared secret.
    ///
    /// # Errors
    ///
    /// `internal_error` outside the Early stage.
    pub fn into_handshake(self, shared_secret: &[u8]) -> Result<Self, Error> {
        self.expect(Stage::Early)?;
        self.advance(Stage::Handshake, Some(shared_secret))
    }

    /// Handshake traffic secrets `(client, server)`;
    /// `transcript`: digest of `ClientHello … ServerHello`.
    ///
    /// # Errors
    ///
    /// `internal_error` outside the Handshake stage.
    pub fn handshake_traffic_secrets(
        &self,
        transcript: &HashValue,
    ) -> Result<(Secret, Secret), Error> {
        self.expect(Stage::Handshake)?;
        Ok((
            self.secret.derive(b"c hs traffic", transcript.as_slice())?,
            self.secret.derive(b"s hs traffic", transcript.as_slice())?,
        ))
    }

    /// Master Secret.
    ///
    /// # Errors
    ///
    /// `internal_error` outside the Handshake stage.
    pub fn into_master(self) -> Result<Self, Error> {
        self.expect(Stage::Handshake)?;
        self.advance(Stage::Master, None)
    }

    /// Application traffic secrets `(client, server)`; `transcript`:
    /// digest of `ClientHello` … server `Finished`.
    ///
    /// # Errors
    ///
    /// `internal_error` outside the Master stage.
    pub fn application_traffic_secrets(
        &self,
        transcript: &HashValue,
    ) -> Result<(Secret, Secret), Error> {
        self.expect(Stage::Master)?;
        Ok((
            self.secret.derive(b"c ap traffic", transcript.as_slice())?,
            self.secret.derive(b"s ap traffic", transcript.as_slice())?,
        ))
    }

    /// Exporter master secret (same transcript as the application
    /// secrets).
    ///
    /// # Errors
    ///
    /// `internal_error` outside the Master stage.
    pub fn exporter_master_secret(&self, transcript: &HashValue) -> Result<Secret, Error> {
        self.expect(Stage::Master)?;
        self.secret.derive(b"exp master", transcript.as_slice())
    }

    /// Resumption master secret; `transcript`: digest up to the
    /// client `Finished`.
    ///
    /// # Errors
    ///
    /// `internal_error` outside the Master stage.
    pub fn resumption_master_secret(&self, transcript: &HashValue) -> Result<Secret, Error> {
        self.expect(Stage::Master)?;
        self.secret.derive(b"res master", transcript.as_slice())
    }
}

/// `verify_data` of a `Finished` (RFC 8446 §4.4.4):
/// `HMAC(Expand-Label(base, "finished", "", HashLen), transcript)`.
///
/// # Errors
///
/// `crypto-core` error.
pub fn finished_verify_data(base: &Secret, transcript: &HashValue) -> Result<SecretBytes, Error> {
    let n = base.alg.output_len();
    let key = base.expand_label(b"finished", b"", n)?;
    let mut mac = HmacAny::new(base.alg, key.expose_secret())?;
    mac.update(transcript.as_slice());
    let mut out = SecretBytes::zeroed(n);
    mac.finalize_into(out.expose_secret_mut())?;
    Ok(out)
}

/// Verifies the received `verify_data` in constant time.
///
/// # Errors
///
/// `decrypt_error` if the value does not match.
pub fn check_finished(base: &Secret, transcript: &HashValue, received: &[u8]) -> Result<(), Error> {
    let expected = finished_verify_data(base, transcript)?;
    if expected.ct_eq(received) {
        Ok(())
    } else {
        Err(Error::protocol(
            AlertDescription::DecryptError,
            "invalid Finished",
        ))
    }
}

/// Next traffic secret after a `KeyUpdate` (RFC 8446 §7.2):
/// `Expand-Label(secret, "traffic upd", "", HashLen)`.
///
/// # Errors
///
/// `crypto-core` error.
pub fn next_traffic_secret(secret: &Secret) -> Result<Secret, Error> {
    Ok(Secret::new(
        secret.alg,
        secret.expand_label(b"traffic upd", b"", secret.alg.output_len())?,
    ))
}

/// Resumption PSK associated with the ticket with nonce `ticket_nonce`
/// (RFC 8446 §4.6.1).
///
/// # Errors
///
/// `crypto-core` error (nonce longer than 255 bytes).
pub fn resumption_psk(resumption_master: &Secret, ticket_nonce: &[u8]) -> Result<Secret, Error> {
    Ok(Secret::new(
        resumption_master.alg,
        resumption_master.expand_label(
            b"resumption",
            ticket_nonce,
            resumption_master.alg.output_len(),
        )?,
    ))
}

/// Keying material exporter (RFC 8446 §7.5):
/// `Expand-Label(Derive-Secret(exp_master, label, ""), "exporter",
/// Hash(context), len)`, written into `out`.
///
/// # Errors
///
/// `crypto-core` error (label too long, output out of bounds).
pub fn export_keying_material(
    exporter_master: &Secret,
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let derived = exporter_master.derive_empty(label)?;
    let ctx = HashValue::of(derived.alg, context)?;
    tls13_expand_label_with(derived.prk()?, PREFIX, b"exporter", ctx.as_slice(), out)?;
    Ok(())
}

/// Traffic key and IV for one direction of communication (RFC 8446 §7.3).
pub struct TrafficKeys {
    /// AEAD algorithm.
    aead: AeadAlgorithm,
    /// AEAD key.
    key: SecretBytes,
    /// IV (base nonce).
    iv: SecretArray<12>,
}

impl TrafficKeys {
    /// Derives the key and IV from `secret` for `aead`.
    ///
    /// # Errors
    ///
    /// `crypto-core` error.
    pub fn derive(secret: &Secret, aead: AeadAlgorithm) -> Result<Self, Error> {
        let key = secret.expand_label(b"key", b"", aead.key_len())?;
        let iv_bytes = secret.expand_label(b"iv", b"", AeadAlgorithm::NONCE_LEN)?;
        let mut iv = SecretArray::<12>::zeroed();
        iv.expose_secret_mut()
            .copy_from_slice(iv_bytes.expose_secret().get(..12).unwrap_or(&[0; 12]));
        Ok(Self { aead, key, iv })
    }

    /// Builds from an already derived key and IV (TLS 1.2, tests).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] if the key does not have the size of `aead`.
    pub fn from_parts(aead: AeadAlgorithm, key: &[u8], iv: [u8; 12]) -> Result<Self, Error> {
        if key.len() != aead.key_len() {
            return Err(Error::InvalidConfig("incorrect AEAD key size"));
        }
        Ok(Self {
            aead,
            key: SecretBytes::from_slice(key),
            iv: SecretArray::new(iv),
        })
    }

    /// AEAD algorithm.
    #[must_use]
    pub const fn aead(&self) -> AeadAlgorithm {
        self.aead
    }

    /// Key (explicit access).
    #[must_use]
    pub fn expose_key(&self) -> &[u8] {
        self.key.expose_secret()
    }

    /// IV (explicit access).
    #[must_use]
    pub fn expose_iv(&self) -> &[u8; 12] {
        self.iv.expose_secret()
    }
}

impl core::fmt::Debug for TrafficKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "TrafficKeys({:?}, redacted)", self.aead)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stages_are_enforced() {
        let ks = KeySchedule::new(DigestAlgorithm::Sha256, None).unwrap();
        assert!(ks.into_master().is_err());
        let ks = KeySchedule::new(DigestAlgorithm::Sha256, None).unwrap();
        let h = HashValue::of(DigestAlgorithm::Sha256, b"").unwrap();
        assert!(ks.handshake_traffic_secrets(&h).is_err());
        let ks = ks.into_handshake(&[1; 32]).unwrap();
        assert!(ks.binder_key(false).is_err());
        assert!(ks.handshake_traffic_secrets(&h).is_ok());
        let ks = ks.into_master().unwrap();
        assert_eq!(ks.stage(), Stage::Master);
        assert!(ks.application_traffic_secrets(&h).is_ok());
    }

    #[test]
    fn other_hashes_are_refused() {
        assert!(KeySchedule::new(DigestAlgorithm::Sha512, None).is_err());
        assert!(Secret::from_slice(DigestAlgorithm::Sha256, &[0; 48]).is_err());
    }

    #[test]
    fn debug_is_redacted() {
        let s = Secret::from_slice(DigestAlgorithm::Sha256, &[0xab; 32]).unwrap();
        assert!(!format!("{s:?}").contains("ab"));
        let k = TrafficKeys::from_parts(AeadAlgorithm::Aes128Gcm, &[0xcd; 16], [0xcd; 12]).unwrap();
        assert!(!format!("{k:?}").contains("cd"));
    }
}
