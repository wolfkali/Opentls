//! TPM-sealed files, and the choice of the protection of a private key at
//! rest: TPM required, or passphrase (encrypted PKCS#8). The choice is made
//! by the caller for each call; neither one ever replaces the other.
//!
//! Files are written by [`crate::store`] (atomic, mode `0600`) and only once
//! the protected form is complete: when the TPM is missing or refuses,
//! nothing is written.
//!
//! Validation: `swtpm_tests` and tests of this module.

use super::{Access, MAX_BLOB_LEN, PcrSelection, Transport, open, seal};
use crate::pkcs5::{DecryptLimits, EncryptedPrivateKeyInfo, Pbes2Params, encrypt_private_key_info};
use crate::pkcs8::PrivateKeyInfo;
use crate::{Error, store};
use crypto_core::secret::SecretBytes;
use std::io::Read;
use std::path::Path;

/// Seals `secret` ([`seal`]) into the file `path`, replaced atomically.
///
/// # Errors
///
/// As [`seal`] and [`store::write_secret_file`]; `path` is then unchanged.
pub fn seal_to_file(
    tpm: &mut dyn Transport,
    path: &Path,
    secret: &[u8],
    pcrs: Option<PcrSelection>,
    access: &Access<'_>,
) -> Result<(), Error> {
    store::write_secret_file(path, &seal(tpm, secret, pcrs, access)?)
}

/// Opens ([`open`]) the blob stored in `path`.
///
/// # Errors
///
/// [`Error::Io`]; [`Error::TooLarge`] above [`MAX_BLOB_LEN`]; as [`open`].
pub fn open_file(
    tpm: &mut dyn Transport,
    path: &Path,
    access: &Access<'_>,
) -> Result<SecretBytes, Error> {
    open(tpm, &read_bounded(path)?, access)
}

/// Contents of `path`, at most [`MAX_BLOB_LEN`] bytes.
fn read_bounded(path: &Path) -> Result<Vec<u8>, Error> {
    let io = |e: std::io::Error| Error::Io(e.kind());
    let max = u64::try_from(MAX_BLOB_LEN).map_err(|_| Error::TooLarge)?;
    let mut data = Vec::new();
    std::fs::File::open(path)
        .map_err(io)?
        .take(max.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(io)?;
    if data.len() > MAX_BLOB_LEN {
        return Err(Error::TooLarge);
    }
    Ok(data)
}

/// Protection of a private key at rest.
pub enum Protection<'a> {
    /// A TPM is required ([`seal`] / [`open`]). Without one, no transport
    /// can be built and nothing is stored.
    Tpm {
        /// Channel to the TPM.
        transport: &'a mut dyn Transport,
        /// PCRs to bind to; only used when saving.
        pcrs: Option<PcrSelection>,
        /// Authorization and context.
        access: Access<'a>,
    },
    /// Encrypted PKCS#8 (PBES2, DER) under a passphrase.
    Passphrase {
        /// Passphrase, not empty.
        password: &'a [u8],
        /// Derivation and cipher; only used when saving.
        params: Pbes2Params,
    },
}

impl core::fmt::Debug for Protection<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Tpm { .. } => "Protection::Tpm",
            Self::Passphrase { .. } => "Protection::Passphrase",
        })
    }
}

/// Stores a private key (`PrivateKeyInfo` DER) in the file `path` under
/// `protection`.
///
/// # Errors
///
/// Invalid DER; [`Error::PasswordRequired`]: empty passphrase; as
/// [`seal_to_file`] or [`encrypt_private_key_info`]. `path` is then
/// unchanged.
pub fn save_pkcs8(path: &Path, pkcs8: &[u8], protection: Protection<'_>) -> Result<(), Error> {
    PrivateKeyInfo::parse(pkcs8)?;
    match protection {
        Protection::Tpm {
            transport,
            pcrs,
            access,
        } => seal_to_file(transport, path, pkcs8, pcrs, &access),
        Protection::Passphrase { password: [], .. } => Err(Error::PasswordRequired),
        Protection::Passphrase { password, params } => {
            store::write_secret_file(path, &encrypt_private_key_info(&params, password, pkcs8)?)
        }
    }
}

/// Reads a private key stored by [`save_pkcs8`] with the same kind of
/// protection; a file of the other kind is refused, not tried.
///
/// # Errors
///
/// As [`open_file`] or [`EncryptedPrivateKeyInfo::decrypt`]; contents that
/// are not a `PrivateKeyInfo`.
pub fn load_pkcs8(path: &Path, protection: Protection<'_>) -> Result<SecretBytes, Error> {
    let der = match protection {
        Protection::Tpm {
            transport, access, ..
        } => open_file(transport, path, &access)?,
        Protection::Passphrase { password: [], .. } => return Err(Error::PasswordRequired),
        Protection::Passphrase { password, .. } => {
            let data = read_bounded(path)?;
            EncryptedPrivateKeyInfo::parse(&data)?.decrypt(password, &DecryptLimits::default())?
        }
    };
    PrivateKeyInfo::parse(der.expose_secret())?;
    Ok(der)
}
