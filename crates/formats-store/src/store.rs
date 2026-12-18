//! Safe writing of sensitive files (`docs/specs/formats-store.md` §2): restrictive
//! permissions **from creation** and **atomic** replacement.
//!
//! ## Procedure ([`write_atomic`])
//!
//! 1. Temporary file in the **same directory** as the target (same
//!    file system, a condition for the atomicity of `rename(2)`), random
//!    name, created with `O_CREAT | O_EXCL` (`create_new`) with the requested
//!    mode: never a window in which the file would exist with broader
//!    permissions, and no symbolic link followed (`O_EXCL` fails on an
//!    existing link).
//! 2. Direct writing (no intermediate buffer in ordinary memory),
//!    then `fsync` of the file.
//! 3. `rename(2)` onto the target: a reader sees the old content or the
//!    new one, never a truncated file; if the target is a symbolic
//!    link, the link is replaced, not the file it points to.
//! 4. `fsync` of the directory, so that the rename survives a power cut.
//!
//! On failure, the temporary file is deleted and the target stays intact.
//!
//! ## Deviations and limits
//!
//! - The replaced file receives the requested mode (`0600` for a secret),
//!   even if the old one had broader permissions: OpenSSL
//!   (`bio_open_owner`) keeps the permissions of an existing file; here
//!   the most restrictive ones are always applied (§1.1, confidentiality).
//! - The mode is further reduced by the process `umask` (never widened).
//! - The owner is that of the process (the old file's owner is not
//!   carried over).
//! - Deleting a temporary file does not wipe its blocks on disk (journal,
//!   SSD); the only protection of a secret at rest is its encryption
//!   ([`crate::pkcs5`], [`crate::pkcs12`]).
//! - Outside Unix, permissions are not set (no safe equivalent
//!   without `unsafe`).
//!
//! Validation: module tests (mode `0600`, replacement, symbolic
//! link, failure without residue or alteration of the target).

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::Error;

/// Mode of secret files (private keys, PKCS#12, passwords).
pub const SECRET_FILE_MODE: u32 = 0o600;

/// Mode of public files (certificates, public keys).
pub const PUBLIC_FILE_MODE: u32 = 0o644;

/// Number of attempts to create the temporary file (name collision).
const TEMP_ATTEMPTS: usize = 16;

/// Random temporary name next to `name` in `dir`.
fn temp_path(dir: &Path, name: &std::ffi::OsStr) -> Result<PathBuf, Error> {
    let mut rnd = [0u8; 8];
    crypto_core::rand::bytes(&mut rnd)?;
    let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let mut file = std::ffi::OsString::from(".");
    file.push(name);
    file.push(format!(".{hex}.tmp"));
    Ok(dir.join(file))
}

/// Creates the temporary file with `mode` from creation (`O_EXCL`).
fn create_temp(path: &Path, mode: u32) -> std::io::Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    o.open(path)
}

/// Writes `data` to `path` atomically, the file having `mode`
/// from its creation (see the module header).
///
/// # Errors
///
/// [`Error::Io`] (creation, writing, `fsync`, rename); the target is
/// then not modified and the temporary file is deleted. [`Error::Io`] with
/// `InvalidInput` if `path` has no file name.
pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> Result<(), Error> {
    write_atomic_parts(path, &[data], mode)
}

/// As [`write_atomic`], the content being the pieces `parts` written one
/// after another: a private key followed by its text is not copied into
/// a common buffer in ordinary memory.
///
/// # Errors
///
/// As [`write_atomic`].
pub fn write_atomic_parts(path: &Path, parts: &[&[u8]], mode: u32) -> Result<(), Error> {
    let name = path
        .file_name()
        .ok_or(Error::Io(std::io::ErrorKind::InvalidInput))?;
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut attempt = 0;
    let (tmp, mut file) = loop {
        let tmp = temp_path(dir, name)?;
        match create_temp(&tmp, mode) {
            Ok(f) => break (tmp, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < TEMP_ATTEMPTS => {
                attempt += 1;
            }
            Err(e) => return Err(Error::Io(e.kind())),
        }
    };
    let written = parts
        .iter()
        .try_for_each(|d| file.write_all(d))
        .and_then(|()| file.sync_all())
        .and_then(|()| {
            drop(file);
            fs::rename(&tmp, path)
        });
    if let Err(e) = written {
        // Best effort: the temporary file must not remain.
        let _ = fs::remove_file(&tmp);
        return Err(Error::Io(e.kind()));
    }
    // Durability of the rename. Some file systems refuse
    // `fsync` on a directory: the file is already in place, so this is
    // not reported as a failure.
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// Writes a secret file (mode `0600`) atomically.
///
/// # Errors
///
/// As [`write_atomic`].
pub fn write_secret_file(path: &Path, data: &[u8]) -> Result<(), Error> {
    write_atomic(path, data, SECRET_FILE_MODE)
}

/// Writes a public file (mode `0644`, reduced by the `umask`)
/// atomically.
///
/// # Errors
///
/// As [`write_atomic`].
pub fn write_public_file(path: &Path, data: &[u8]) -> Result<(), Error> {
    write_atomic(path, data, PUBLIC_FILE_MODE)
}

#[cfg(all(test, unix))]
// `cfg(all(test, unix))` is not recognised as test code by clippy.
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Test directory specific to the process and the case.
    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("opentls-store-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// Files present in `d`.
    fn entries(d: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    /// Mode `0600` from creation, replacement of a `0644` file, no
    /// leftover temporary file.
    #[test]
    fn secret_file_mode_and_replacement() {
        let d = dir("mode");
        let p = d.join("key.pem");
        write_secret_file(&p, b"first").unwrap();
        let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        write_secret_file(&p, b"second").unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"second");
        let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(entries(&d), ["key.pem"]);
        write_public_file(&d.join("cert.pem"), b"c").unwrap();
        let mode = fs::metadata(d.join("cert.pem"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode & 0o600, 0o600);
        assert_eq!(mode & 0o022, 0);
        let _ = fs::remove_dir_all(&d);
    }

    /// Pieces written one after another, requested mode.
    #[test]
    fn parts_are_concatenated() {
        let d = dir("parts");
        let p = d.join("k.pem");
        write_atomic_parts(&p, &[b"cle\n", b"", b"texte\n"], SECRET_FILE_MODE).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"cle\ntexte\n");
        let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = fs::remove_dir_all(&d);
    }

    /// A symbolic-link target is replaced; the file it points to stays
    /// intact.
    #[test]
    fn symlink_target_is_replaced_not_followed() {
        let d = dir("link");
        let victim = d.join("victim");
        fs::write(&victim, b"untouched").unwrap();
        let link = d.join("out.pem");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        write_secret_file(&link, b"secret").unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
        assert!(
            !fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(&link).unwrap(), b"secret");
        let _ = fs::remove_dir_all(&d);
    }

    /// Failure (non-writable directory, missing directory): target
    /// intact, no residue.
    #[test]
    fn failure_leaves_target_intact() {
        let d = dir("fail");
        let p = d.join("key.pem");
        write_secret_file(&p, b"old").unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o555)).unwrap();
        let res = write_secret_file(&p, b"new");
        fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
        // Under root, directory permissions do not apply.
        if res.is_err() {
            assert_eq!(fs::read(&p).unwrap(), b"old");
            assert!(matches!(res, Err(Error::Io(_))));
        }
        assert_eq!(entries(&d), ["key.pem"]);
        assert!(matches!(
            write_secret_file(&d.join("absent/key.pem"), b"x"),
            Err(Error::Io(std::io::ErrorKind::NotFound))
        ));
        assert!(write_secret_file(Path::new("/"), b"x").is_err());
        let _ = fs::remove_dir_all(&d);
    }
}
