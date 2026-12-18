//! Input, output and passwords.
//!
//! - Reads a file or standard input, capped at 64 MiB.
//! - Writes to standard output, or replaces a file atomically (mode `0600`
//!   for private output, symbolic links not followed).
//! - Passwords (`-pass`, `-passin`, `-passout`): read by
//!   `formats_store::password` (`pass:text`, `env:VARIABLE`, `file:path`,
//!   `fd:n`, `stdin`: first line), stored in the vault
//!   (`crypto_core::vault`) immediately.

use crate::CliError;
use crypto_core::secret::SecretBytes;
use crypto_core::vault::{Password, SecretId, SecretVault};
use std::io::{Read, Write};

/// Command-line value holding a secret (`-hmac` key, password source
/// such as `pass:…`): moved into protected memory, the original `String`
/// buffer wiped (`SecretBytes::from_vec`). The copy kept by the operating
/// system in the process arguments is out of reach, as in OpenSSL.
pub(crate) struct SecretArg(SecretBytes);

impl SecretArg {
    /// Takes `s` over (its buffer is wiped).
    pub(crate) fn new(s: String) -> Self {
        Self(SecretBytes::from_vec(s.into_bytes()))
    }

    /// The value as text (always valid UTF-8: built from a `String`).
    pub(crate) fn as_str(&self) -> &str {
        core::str::from_utf8(self.0.expose_secret()).unwrap_or_default()
    }

    /// The value as bytes.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.expose_secret()
    }
}

impl core::fmt::Debug for SecretArg {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretArg(..)")
    }
}

/// `Option<&str>` view of an optional secret argument.
pub(crate) fn secret_str(a: Option<&SecretArg>) -> Option<&str> {
    a.map(SecretArg::as_str)
}

/// Largest input read.
const MAX_INPUT: u64 = 64 << 20;

/// Reads `path` (or standard input if `None`).
///
/// # Errors
///
/// Unreadable or oversized file.
pub(crate) fn read_input(path: Option<&str>) -> Result<Vec<u8>, CliError> {
    match path {
        Some(p) => {
            let f = std::fs::File::open(p).map_err(|e| CliError::new(format!("{p}: {e}")))?;
            read_bounded(f)
        }
        None => {
            let mut buf = Vec::new();
            std::io::stdin()
                .lock()
                .take(MAX_INPUT + 1)
                .read_to_end(&mut buf)?;
            check_size(buf)
        }
    }
}

/// Reads file `path` like [`read_input`]; `None` if it does not exist.
///
/// # Errors
///
/// Unreadable (other than absent) or oversized file.
pub(crate) fn read_existing(p: &str) -> Result<Option<Vec<u8>>, CliError> {
    let f = match std::fs::File::open(p) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(CliError::new(format!("{p}: {e}"))),
    };
    read_bounded(f).map(Some)
}

/// Reads at most [`MAX_INPUT`] bytes of `f` (more: refused).
fn read_bounded(f: std::fs::File) -> Result<Vec<u8>, CliError> {
    let mut buf = Vec::new();
    f.take(MAX_INPUT + 1).read_to_end(&mut buf)?;
    check_size(buf)
}

/// Refuses an input over [`MAX_INPUT`].
fn check_size(buf: Vec<u8>) -> Result<Vec<u8>, CliError> {
    if buf.len() as u64 > MAX_INPUT {
        return Err(CliError::new("input larger than 64 MiB refused"));
    }
    Ok(buf)
}

/// Reads an input that may hold a private key (protected memory).
///
/// # Errors
///
/// See [`read_input`].
pub(crate) fn read_secret_input(path: Option<&str>) -> Result<SecretBytes, CliError> {
    Ok(SecretBytes::from_vec(read_input(path)?))
}

/// Writes `data` to `path` (or standard output); `private`: file in mode
/// `0600`.
///
/// # Errors
///
/// Write failure.
pub(crate) fn write_output(path: Option<&str>, data: &[u8], private: bool) -> Result<(), CliError> {
    write_parts(path, &[data], private)
}

/// Writes the `parts` one after another (without copying them into a common
/// buffer: a private key is not duplicated in memory).
///
/// A file is replaced atomically (`formats_store::store::write_atomic_parts`):
/// a temporary file is created with `O_EXCL` and the final mode (`0600` for
/// private output, `0644` otherwise, reduced by the `umask`), then renamed.
/// An existing file with wider permissions therefore does not keep them, and
/// a symbolic link is replaced without writing the target file. Sole
/// exception: an existing special file (`/dev/null`, named pipe, terminal)
/// is written directly, without creation.
///
/// # Errors
///
/// Write failure.
pub(crate) fn write_parts(
    path: Option<&str>,
    parts: &[&[u8]],
    private: bool,
) -> Result<(), CliError> {
    use formats_store::store::{PUBLIC_FILE_MODE, SECRET_FILE_MODE, write_atomic_parts};
    let Some(p) = path else {
        let mut out = std::io::stdout().lock();
        for d in parts {
            out.write_all(d)?;
        }
        out.flush()?;
        return Ok(());
    };
    let special = std::fs::symlink_metadata(p).is_ok_and(|m| {
        let t = m.file_type();
        !t.is_file() && !t.is_dir() && !t.is_symlink()
    });
    if special {
        // No `create`: the special file already exists.
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(p)
            .map_err(|e| CliError::new(format!("{p}: {e}")))?;
        for d in parts {
            f.write_all(d)?;
        }
        return Ok(());
    }
    let mode = if private {
        SECRET_FILE_MODE
    } else {
        PUBLIC_FILE_MODE
    };
    write_atomic_parts(std::path::Path::new(p), parts, mode)
        .map_err(|e| CliError::new(format!("{p}: {e}")))
}

/// Stores in `vault` the password designated by `source`, read by
/// `formats_store::password` (OpenSSL's `pass:`, `env:`, `file:`, `fd:`,
/// `stdin`; first line without its `\n`, a final `\r` kept as by OpenSSL;
/// read byte by byte into protected memory).
///
/// # Errors
///
/// Unknown source, missing variable, unreadable file, empty source.
pub(crate) fn password(
    source: &str,
    vault: &mut SecretVault,
) -> Result<SecretId<Password>, CliError> {
    let pw = formats_store::password::read(source)?;
    Ok(vault.insert_password(pw.expose_secret())?)
}

/// Password stored in the vault.
pub(crate) type PasswordId = SecretId<Password>;

/// Input and output passwords (`-passin`, `-passout`) stored in `vault`;
/// the same `file:`, `fd:` or `stdin` source for both gives its first line
/// to the input and its second line to the output, as in OpenSSL.
///
/// # Errors
///
/// As [`password`]; shared stream without a second line.
pub(crate) fn password_pair(
    passin: Option<&str>,
    passout: Option<&str>,
    vault: &mut SecretVault,
) -> Result<(Option<PasswordId>, Option<PasswordId>), CliError> {
    let (a, b) = formats_store::password::read_pair(passin, passout)?;
    let mut store = |s: Option<SecretBytes>| -> Result<_, CliError> {
        s.map(|s| vault.insert_password(s.expose_secret()))
            .transpose()
            .map_err(CliError::from)
    };
    let a = store(a)?;
    let b = store(b)?;
    Ok((a, b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_sources() {
        let mut v = SecretVault::new().unwrap();
        let id = password("pass:abc", &mut v).unwrap();
        assert!(v.ct_eq(id, b"abc").unwrap());
        assert!(password("bogus:3", &mut v).is_err());
        let d = std::env::temp_dir().join(format!("opentls-cli-pw-{}", std::process::id()));
        std::fs::write(&d, b"one\ntwo\n").unwrap();
        let src = format!("file:{}", d.display());
        let (a, b) = password_pair(Some(&src), Some(&src), &mut v).unwrap();
        assert!(v.ct_eq(a.unwrap(), b"one").unwrap());
        assert!(v.ct_eq(b.unwrap(), b"two").unwrap());
        let id = password(&src, &mut v).unwrap();
        assert!(v.ct_eq(id, b"one").unwrap());
        std::fs::write(&d, b"crlf\r\n").unwrap();
        let id = password(&src, &mut v).unwrap();
        assert!(v.ct_eq(id, b"crlf\r").unwrap());
        let _ = std::fs::remove_file(&d);
    }

    #[test]
    fn secret_arguments() {
        let a = SecretArg::new("pass:s3cret".to_owned());
        assert_eq!(a.as_str(), "pass:s3cret");
        assert_eq!(a.as_bytes(), b"pass:s3cret");
        assert!(!format!("{a:?}").contains("s3cret"));
        assert_eq!(secret_str(Some(&a)), Some("pass:s3cret"));
        assert_eq!(secret_str(None), None);
    }

    /// An existing `0644` file becomes `0600` for private output; a symbolic
    /// link is replaced without writing the target file.
    #[test]
    fn private_output_is_never_world_readable() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("opentls-cli-io-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let k = d.join("k.pem");
        std::fs::write(&k, b"ancien").unwrap();
        std::fs::set_permissions(&k, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_parts(k.to_str(), &[b"cle", b"texte"], true).unwrap();
        assert_eq!(std::fs::read(&k).unwrap(), b"cletexte");
        let mode = std::fs::metadata(&k).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let victim = d.join("victime");
        std::fs::write(&victim, b"intact").unwrap();
        let link = d.join("lien.pem");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        write_output(link.to_str(), b"cle", true).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"intact");
        assert_eq!(std::fs::read(&link).unwrap(), b"cle");
        write_output(Some("/dev/null"), b"x", true).unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }
}
