//! Secrets at rest bound to a TPM 2.0 (`docs/specs/formats-store.md` §1.6):
//! a random AES-256-GCM key encrypts the secret, and the TPM seals that key.
//! The blob opens only with the same TPM, and, at the caller's choice, with
//! an authorization value and unchanged PCRs.
//!
//! Written from the TCG *TPM 2.0 Library* specification (Parts 1 to 3)
//! without any TSS library: a client for nine commands (`client`), strict
//! marshalling (`wire`), `KDFa` / `KDFe` (`kdf`), the blob framing
//! ([`SealedBlob`]) and the transports ([`Transport`]).
//!
//! ## Choices
//!
//! - **The caller requires the TPM**: [`seal`] and [`open`] need a
//!   [`Transport`]; without a TPM, opening the transport fails
//!   ([`TpmError::DeviceMissing`]) and nothing is written. Nothing falls
//!   back to a passphrase; [`Protection`] lets a caller storing a private
//!   key choose one or the other explicitly.
//! - **Only a 32-byte key enters the TPM** (which seals 128 bytes at most);
//!   the secret itself never does. Every byte of the blob is authenticated.
//! - **Nothing secret crosses the bus in clear**, in either direction:
//!   salted sessions (ECDH P-256 to the primary key) with XOR parameter
//!   obfuscation (HMAC-SHA-256 mask, fresh nonces) and HMACs over commands
//!   and responses, compared in constant time.
//! - **No persistent object**: the primary key is derived again from the
//!   owner seed at each use, and every handle is flushed.
//!
//! ## Limits
//!
//! - **First use**: when sealing, nothing proves that the primary key comes
//!   from a TPM. An active interposer on the bus could answer with its own
//!   key and learn the sealed key. [`Access::primary`] closes this if the
//!   name was recorded at a trusted time ([`primary_name`]). When opening,
//!   the name stored in the blob is checked before anything else is sent.
//! - **The TPM does not know its caller**: without an authorization value,
//!   any program allowed to use this TPM can open a stolen blob. This
//!   protects a copied disk, not a compromised machine.
//! - The owner authorization value is not sent, but the HMAC proving it can
//!   be recorded and searched offline if the value is weak.
//! - The blob does not prove its origin nor its freshness: whoever can use
//!   the TPM can seal another secret, and an old blob still opens.
//! - Clearing the TPM destroys its owner seed: every blob is then lost.
//!
//! Validation: byte-exact and truncation tests of each module, end-to-end
//! tests against a software TPM (`swtpm_tests`), including a comparison with
//! `tpm2-tools`; fuzz target `fs-tpm`.

mod blob;
mod client;
mod error;
mod file;
mod kdf;
#[cfg(test)]
#[cfg(target_os = "linux")]
mod swtpm_tests;
mod transport;
mod wire;

pub use blob::{MAX_BLOB_LEN, SealedBlob};
pub use error::TpmError;
pub use file::{Protection, load_pkcs8, open_file, save_pkcs8, seal_to_file};
#[cfg(unix)]
pub use transport::DeviceTransport;
pub use transport::{StreamTransport, Transport};

use crate::Error;
use blob::{NONCE_LEN, TAG_LEN};
use client::SessionKind;
use core::fmt;
use crypto_core::aead::AesGcm;
use crypto_core::cipher::Aes;
use crypto_core::digest::Sha256;
use crypto_core::mac::Hmac;
use crypto_core::secret::SecretBytes;
use crypto_core::vault::{Export, SecretId, SecretVault, Symmetric};

/// Largest secret in a blob (1 MiB).
pub const MAX_SECRET_LEN: usize = 1 << 20;

/// Length of an object name with SHA-256.
const NAME_LEN: usize = 34;
/// Length of the key sealed by the TPM.
const KEY_LEN: usize = 32;
/// Domain separation of the authorization value.
const AUTH_LABEL: &[u8] = b"OpenTLS TPM seal authorization v1";

/// Name of the primary key of a TPM: `0x000B ‖ SHA-256(public area)`. It is
/// public and identifies the TPM and its owner seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrimaryName([u8; NAME_LEN]);

impl PrimaryName {
    /// Name recorded earlier with [`Self::as_bytes`].
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`]: not a SHA-256 name.
    pub fn from_bytes(name: &[u8]) -> Result<Self, Error> {
        match <[u8; NAME_LEN]>::try_from(name) {
            Ok(n) if n.starts_with(&wire::ALG_SHA256.to_be_bytes()) => Ok(Self(n)),
            _ => Err(Error::InvalidKey),
        }
    }

    /// Encoded name.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Non-empty set of PCRs (0 to 23) of the SHA-256 bank.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcrSelection(u32);

impl PcrSelection {
    /// Set of the PCRs `indexes`; `None` if it is empty or an index is above
    /// 23.
    #[must_use]
    pub fn new(indexes: &[u8]) -> Option<Self> {
        let mut bits = 0u32;
        for i in indexes {
            if *i > 23 {
                return None;
            }
            bits |= 1 << i;
        }
        (bits != 0).then_some(Self(bits))
    }

    /// PCRs of the set, in increasing order.
    pub fn indexes(self) -> impl Iterator<Item = u8> {
        (0..24).filter(move |i| self.0 & (1 << i) != 0)
    }

    /// TPM bitmap: PCR `i` is bit `i mod 8` of byte `i / 8`.
    const fn to_bytes(self) -> [u8; 3] {
        let [a, b, c, _] = self.0.to_le_bytes();
        [a, b, c]
    }

    /// Set from its bitmap; `None` if empty.
    const fn from_bytes([a, b, c]: [u8; 3]) -> Option<Self> {
        match u32::from_le_bytes([a, b, c, 0]) {
            0 => None,
            bits => Some(Self(bits)),
        }
    }
}

/// What the caller provides to seal or open a blob. The default is a TPM
/// without owner authorization value and a blob without its own.
#[derive(Clone, Copy, Default)]
pub struct Access<'a> {
    /// Authorization value of the blob (PIN, passphrase…, any length but
    /// not empty), checked by the TPM with its dictionary-attack protection.
    /// Lost value: lost secret.
    pub auth: Option<&'a [u8]>,
    /// Authorization value of the TPM's owner hierarchy, if one is set.
    pub owner_auth: &'a [u8],
    /// Expected primary key, recorded at a trusted time ([`primary_name`]);
    /// another one gives [`TpmError::WrongTpm`].
    pub primary: Option<PrimaryName>,
    /// Application data bound to the blob without being stored in it.
    pub context: &'a [u8],
}

impl fmt::Debug for Access<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Access")
            .field("auth", &self.auth.is_some())
            .field("primary", &self.primary)
            .finish_non_exhaustive()
    }
}

impl Access<'_> {
    /// Authorization value given to the TPM, which takes 32 bytes at most:
    /// HMAC-SHA-256 of the caller's value under a fixed label, without the
    /// trailing zeros that the TPM drops. `None` without a value.
    fn tpm_auth(&self) -> Result<Option<SecretBytes>, Error> {
        match self.auth {
            None => Ok(None),
            Some([]) => Err(Error::PasswordRequired),
            Some(a) => {
                let mut mac = Hmac::<Sha256>::mac(AUTH_LABEL, a);
                let out = SecretBytes::from_slice(client::trim_auth(&mac));
                crypto_core::ct::wipe(&mut mac);
                Ok(Some(out))
            }
        }
    }
}

/// Bytes of an optional secret, empty if absent.
fn exposed(s: Option<&SecretBytes>) -> &[u8] {
    s.map_or(&[], SecretBytes::expose_secret)
}

/// Name of the primary key of the TPM behind `tpm`: to record when the
/// machine is trusted, then to require through [`Access::primary`].
///
/// # Errors
///
/// [`Error::Tpm`], [`Error::Io`].
pub fn primary_name(tpm: &mut dyn Transport, owner_auth: &[u8]) -> Result<PrimaryName, Error> {
    client::with_primary(tpm, owner_auth, None, |_, p| Ok(*p.name()))
}

/// Seals `secret` (1 byte to [`MAX_SECRET_LEN`]) for the TPM behind `tpm`
/// and returns the blob, which is safe to store anywhere.
///
/// With `pcrs`, opening also requires the values these PCRs have now.
///
/// # Errors
///
/// [`Error::Crypto`] (`InvalidLength`): empty or oversized secret;
/// [`Error::PasswordRequired`]: empty authorization value; [`Error::Tpm`]
/// and [`Error::Io`]: the TPM refused or could not be reached.
pub fn seal(
    tpm: &mut dyn Transport,
    secret: &[u8],
    pcrs: Option<PcrSelection>,
    access: &Access<'_>,
) -> Result<Vec<u8>, Error> {
    if secret.is_empty() || secret.len() > MAX_SECRET_LEN {
        return Err(crypto_core::Error::InvalidLength.into());
    }
    let auth = access.tpm_auth()?;
    let mut key = SecretBytes::zeroed(KEY_LEN);
    crypto_core::rand::priv_bytes(key.expose_secret_mut())?;
    let mut nonce = [0; NONCE_LEN];
    crypto_core::rand::bytes(&mut nonce)?;

    let mut out = client::with_primary(
        tpm,
        access.owner_auth,
        access.primary.as_ref(),
        |tpm, primary| {
            let (private, public) =
                client::with_session(tpm, primary, SessionKind::Hmac, |tpm, session| {
                    let policy = pcrs
                        .map(|p| {
                            let values = client::read_pcrs(tpm, session, p)?;
                            Ok::<_, Error>(client::policy_digest(p, &values, auth.is_some()))
                        })
                        .transpose()?;
                    let public = wire::sealed_public_prefix(
                        auth.is_some(),
                        policy.as_ref().map(<[u8; 32]>::as_slice),
                    )?;
                    let (private, created) = client::create_sealed(
                        tpm,
                        session,
                        primary,
                        &public,
                        exposed(auth.as_ref()),
                        key.expose_secret(),
                    )?;
                    if !created.starts_with(&public) {
                        return Err(TpmError::MalformedResponse.into());
                    }
                    Ok((private, created))
                })?;
            blob::header(
                auth.is_some(),
                pcrs,
                primary.name(),
                &public,
                &private,
                &nonce,
                secret.len(),
            )
        },
    )?;

    // Encryption in protected memory; only the ciphertext joins the blob.
    let mut body = SecretBytes::from_slice(secret);
    let aad = [&out, access.context].concat();
    let tag = AesGcm::new(Aes::new(key.expose_secret())?).seal_in_place(
        &nonce,
        &aad,
        body.expose_secret_mut(),
    )?;
    out.reserve_exact(body.len() + TAG_LEN);
    out.extend_from_slice(body.expose_secret());
    out.extend_from_slice(&tag);
    // What is written must be readable: refuses any form of private or
    // public area this version would not accept back.
    SealedBlob::parse(&out).map_err(|_| TpmError::MalformedResponse)?;
    Ok(out)
}

/// Opens `blob` with the TPM behind `tpm` and returns the secret in
/// protected memory. `access` must give the same authorization value and
/// context as for [`seal`].
///
/// # Errors
///
/// - [`Error::UnsupportedVersion`], [`TpmError::InvalidBlob`]: malformed
///   blob (the TPM is not used);
/// - [`Error::PasswordRequired`] / [`TpmError::AuthNotExpected`]:
///   authorization value missing or superfluous (idem);
/// - [`TpmError::WrongTpm`]: other TPM, or cleared since;
/// - [`TpmError::AuthFailed`], [`TpmError::Lockout`],
///   [`TpmError::PolicyFailed`]: refused by the TPM;
/// - [`TpmError::Integrity`], [`Error::DecryptionFailed`]: altered blob, or
///   other context;
/// - other [`Error::Tpm`], [`Error::Io`].
pub fn open(
    tpm: &mut dyn Transport,
    blob: &[u8],
    access: &Access<'_>,
) -> Result<SecretBytes, Error> {
    let blob = SealedBlob::parse(blob)?;
    match (blob.auth, access.auth) {
        (true, None) => return Err(Error::PasswordRequired),
        (false, Some(_)) => return Err(TpmError::AuthNotExpected.into()),
        _ => {}
    }
    if access.primary.is_some_and(|p| p != blob.primary) {
        return Err(TpmError::WrongTpm.into());
    }
    let key = unseal_key(tpm, &blob, access)?;
    let (ct, tag) = blob
        .ciphertext
        .split_at_checked(blob.ciphertext.len().saturating_sub(TAG_LEN))
        .ok_or(TpmError::InvalidBlob)?;
    let mut out = SecretBytes::from_slice(ct);
    let aad = [blob.header, access.context].concat();
    AesGcm::new(Aes::new(key.expose_secret())?)
        .open_in_place(&blob.nonce, &aad, out.expose_secret_mut(), tag)
        .map_err(|_| Error::DecryptionFailed)?;
    Ok(out)
}

/// Key sealed in `blob`, unsealed by the TPM.
fn unseal_key(
    tpm: &mut dyn Transport,
    blob: &SealedBlob<'_>,
    access: &Access<'_>,
) -> Result<SecretBytes, Error> {
    let auth = access.tpm_auth()?;
    let auth = exposed(auth.as_ref());
    let key = client::with_primary(
        tpm,
        access.owner_auth,
        Some(&blob.primary),
        |tpm, primary| {
            client::with_session(tpm, primary, SessionKind::Hmac, |tpm, session| {
                client::with_object(
                    tpm,
                    session,
                    primary,
                    blob.private,
                    blob.public,
                    |tpm, session, object| match blob.pcrs {
                        None => client::unseal(tpm, session, object, auth),
                        Some(pcrs) => client::with_session(
                            tpm,
                            primary,
                            SessionKind::Policy,
                            |tpm, policy| {
                                client::run_policy(tpm, policy, pcrs, blob.auth)?;
                                client::unseal(tpm, policy, object, auth)
                            },
                        ),
                    },
                )
            })
        },
    )?;
    if key.len() == KEY_LEN {
        Ok(key)
    } else {
        Err(TpmError::Integrity.into())
    }
}

/// Seals a symmetric key of `vault`. The vault's own export rule applies: a
/// key stored with [`Export::Never`] is refused, because a blob is a copy of
/// the key that outlives the vault.
///
/// # Errors
///
/// [`Error::Crypto`] (`Unsupported`): key not exportable; as [`seal`].
pub fn seal_from_vault(
    tpm: &mut dyn Transport,
    vault: &SecretVault,
    id: SecretId<Symmetric>,
    pcrs: Option<PcrSelection>,
    access: &Access<'_>,
) -> Result<Vec<u8>, Error> {
    seal(tpm, vault.export(id)?.expose_secret(), pcrs, access)
}

/// Opens `blob` straight into `vault`, as a symmetric key with the export
/// rule `export`.
///
/// # Errors
///
/// As [`open`]; key refused by the vault (above 1024 bytes, vault full).
pub fn open_into_vault(
    tpm: &mut dyn Transport,
    blob: &[u8],
    access: &Access<'_>,
    vault: &mut SecretVault,
    export: Export,
) -> Result<SecretId<Symmetric>, Error> {
    let key = open(tpm, blob, access)?;
    Ok(vault.insert_symmetric(key.expose_secret(), export)?)
}

/// Entry point of the fuzz target `fs-tpm`: response parsers that the public
/// API only reaches after a valid session HMAC. No stability promise.
#[doc(hidden)]
pub fn fuzz_response_parsers(data: &[u8]) {
    for tag in [wire::ST_NO_SESSIONS, wire::ST_SESSIONS] {
        if let Ok(body) = wire::response_body(data, tag) {
            let _ = wire::session_response(body);
        }
    }
    let _ = wire::session_response(data);
    let _ = wire::parse_primary(data);
    let _ = wire::parse_created(data);
    let _ = wire::parse_single(data, KEY_LEN);
    let _ = wire::parse_pcr_read(data);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcr_selection_is_bounded() {
        assert_eq!(PcrSelection::new(&[]), None);
        assert_eq!(PcrSelection::new(&[24]), None);
        let p = PcrSelection::new(&[23, 0, 7, 0]).unwrap();
        assert_eq!(p.indexes().collect::<Vec<_>>(), [0, 7, 23]);
        assert_eq!(PcrSelection::from_bytes(p.to_bytes()), Some(p));
        assert_eq!(PcrSelection::from_bytes([0; 3]), None);
    }

    #[test]
    fn access_is_redacted_and_checked() {
        let a = Access {
            auth: Some(b"hunter2"),
            owner_auth: b"owner",
            ..Access::default()
        };
        let text = format!("{a:?}");
        assert!(
            !text.contains("hunter") && !text.contains("owner\""),
            "{text}"
        );
        assert!(a.tpm_auth().unwrap().unwrap().len() <= 32);
        let empty = Access {
            auth: Some(b""),
            ..Access::default()
        };
        assert!(matches!(empty.tpm_auth(), Err(Error::PasswordRequired)));
        assert_eq!(client::trim_auth(&[1, 0, 2, 0, 0]), [1, 0, 2]);
        assert_eq!(client::trim_auth(&[0, 0]), [0u8; 0]);
        assert!(PrimaryName::from_bytes(&[0; 34]).is_err());
        assert!(PrimaryName::from_bytes(&[0; 33]).is_err());
    }

    /// Transport that must not be used.
    struct Untouched;
    impl Transport for Untouched {
        fn transmit(&mut self, _: &[u8], _: &mut [u8]) -> Result<usize, Error> {
            panic!("TPM used");
        }
    }

    /// Invalid inputs are refused before the TPM is used.
    #[test]
    fn invalid_inputs_do_not_reach_the_tpm() {
        let a = Access::default();
        for secret in [vec![], vec![1; MAX_SECRET_LEN + 1]] {
            assert!(matches!(
                seal(&mut Untouched, &secret, None, &a),
                Err(Error::Crypto(crypto_core::Error::InvalidLength))
            ));
        }
        assert!(open(&mut Untouched, b"OTPM", &a).is_err());
    }
}
