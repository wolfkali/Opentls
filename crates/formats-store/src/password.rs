//! OpenSSL password sources (`-passin`, `-passout`:
//! `app_passwd` / `app_get_pass` of `apps/lib/apps.c`),
//! `docs/specs/formats-store.md` §2.
//!
//! | Source | Reading |
//! |---|---|
//! | `pass:text` | the text itself (visible in `ps`: not recommended) |
//! | `env:VAR` | value of the environment variable |
//! | `file:path` | first line of the file |
//! | `fd:n` | first line read from descriptor `n` |
//! | `stdin` | first line of standard input |
//!
//! ## Reproduced behaviours (observable contract of OpenSSL 4.0)
//!
//! - A line stops at the first `\n`, which is removed; a final `\r` is
//!   **kept** (OpenSSL removes only `\n`); a line without a final `\n`
//!   is accepted; a line is truncated to 1023 bytes (`APP_PASS_LEN`).
//! - Empty source (no byte): error ([`Error::PasswordUnavailable`]).
//! - Same `file:`, `fd:` or `stdin` source for `-passin` and `-passout`:
//!   the first line is the input password, the second the output
//!   password ([`read_pair`]).
//! - Argument without a recognised prefix: error
//!   ([`Error::InvalidPasswordSource`]), as in OpenSSL 3/4.
//! - The interactive no-echo prompt is not here: it requires `termios`
//!   (hence `unsafe`) and belongs to `cli` (decision of 2026-11-25).
//!
//! ## Confidentiality
//!
//! - The password is returned in a [`SecretBytes`] of the exact size.
//! - Files and descriptors are read **byte by byte** into a protected
//!   buffer, without a standard-library buffer (which would keep an
//!   unwiped copy) and without reading beyond the useful line: on
//!   `stdin`, the following data remain available.
//! - `stdin` and `fd:n` are opened via `/dev/fd/n` (without `unsafe`). For
//!   a regular file, Linux then reopens the file at the start, whereas
//!   OpenSSL reads from the descriptor's current position; for a
//!   pipe or a terminal, the behaviour is identical.
//! - `env:`: the value is copied into protected memory and the intermediate
//!   copy wiped; the process environment keeps the
//!   original (out of reach without `unsafe`). `pass:`: the argument stays
//!   in `argv`. These two limits are those of OpenSSL.
//!
//! Validation: module tests; `tests/store_oracles.rs` (password files
//! read like `openssl -passin/-passout file:`, pair on the
//! same file, `fd:`, `stdin` in a child process).

use std::fs::File;
use std::io::Read;
use std::path::Path;

use crypto_core::secret::SecretBytes;

use crate::Error;

/// Maximum length of a password line (OpenSSL: buffer of
/// `APP_PASS_LEN` = 1024 bytes read by `BIO_gets`, i.e. 1023 useful).
pub const MAX_LINE: usize = 1023;

/// Parsed password source.
#[derive(Clone, PartialEq, Eq)]
pub enum PasswordSource<'a> {
    /// `pass:text`.
    Literal(&'a [u8]),
    /// `env:VAR`.
    Env(&'a str),
    /// `file:path`.
    File(&'a Path),
    /// `fd:n`.
    Fd(u32),
    /// `stdin`.
    Stdin,
}

impl core::fmt::Debug for PasswordSource<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Literal(_) => f.write_str("PasswordSource::Literal(..)"),
            Self::Env(v) => write!(f, "PasswordSource::Env({v})"),
            Self::File(p) => write!(f, "PasswordSource::File({})", p.display()),
            Self::Fd(n) => write!(f, "PasswordSource::Fd({n})"),
            Self::Stdin => f.write_str("PasswordSource::Stdin"),
        }
    }
}

impl<'a> PasswordSource<'a> {
    /// Parses a `-passin` / `-passout` argument.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPasswordSource`]: unknown prefix, non-numeric
    /// `fd:`, empty `file:`.
    pub fn parse(arg: &'a str) -> Result<Self, Error> {
        if let Some(p) = arg.strip_prefix("pass:") {
            Ok(Self::Literal(p.as_bytes()))
        } else if let Some(v) = arg.strip_prefix("env:") {
            Ok(Self::Env(v))
        } else if let Some(p) = arg.strip_prefix("file:") {
            if p.is_empty() {
                return Err(Error::InvalidPasswordSource);
            }
            Ok(Self::File(Path::new(p)))
        } else if let Some(n) = arg.strip_prefix("fd:") {
            n.parse::<u32>()
                .map(Self::Fd)
                .map_err(|_| Error::InvalidPasswordSource)
        } else if arg == "stdin" {
            Ok(Self::Stdin)
        } else {
            Err(Error::InvalidPasswordSource)
        }
    }

    /// True if the source is a line stream (shareable between
    /// `-passin` and `-passout`).
    const fn is_stream(&self) -> bool {
        matches!(self, Self::File(_) | Self::Fd(_) | Self::Stdin)
    }

    /// Opens the stream of a `file:`, `fd:` or `stdin` source.
    fn open(&self) -> Result<File, Error> {
        let r = match self {
            Self::File(p) => File::open(p),
            Self::Fd(n) => File::open(format!("/dev/fd/{n}")),
            Self::Stdin => File::open("/dev/fd/0"),
            Self::Literal(_) | Self::Env(_) => {
                return Err(Error::InvalidPasswordSource);
            }
        };
        r.map_err(|e| Error::Io(e.kind()))
    }

    /// Reads the password.
    ///
    /// # Errors
    ///
    /// [`Error::PasswordUnavailable`] (missing variable, empty source),
    /// [`Error::Io`] (unreadable file or descriptor).
    pub fn read(&self) -> Result<SecretBytes, Error> {
        match self {
            Self::Literal(p) => Ok(SecretBytes::from_slice(p)),
            Self::Env(v) => env_value(v),
            _ => read_line(&mut self.open()?),
        }
    }
}

/// Value of an environment variable, copied into protected memory.
fn env_value(var: &str) -> Result<SecretBytes, Error> {
    let value = std::env::var_os(var).ok_or(Error::PasswordUnavailable)?;
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        // `from_vec` wipes the vector (its whole capacity).
        Ok(SecretBytes::from_vec(value.into_vec()))
    }
    #[cfg(not(unix))]
    {
        let s = value
            .into_string()
            .map_err(|_| Error::PasswordUnavailable)?;
        Ok(SecretBytes::from_vec(s.into_bytes()))
    }
}

/// Reads a line (OpenSSL rules, see the header) byte by byte into
/// a protected buffer.
///
/// # Errors
///
/// [`Error::PasswordUnavailable`] if the stream is empty; [`Error::Io`].
pub fn read_line(r: &mut impl Read) -> Result<SecretBytes, Error> {
    let mut buf = SecretBytes::zeroed(MAX_LINE);
    let mut len = 0usize;
    let mut any = false;
    let mut byte = [0u8; 1];
    let mut failure = None;
    while len < MAX_LINE {
        match r.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                any = true;
                if byte[0] == b'\n' {
                    break;
                }
                if let Some(slot) = buf.expose_secret_mut().get_mut(len) {
                    *slot = byte[0];
                }
                len += 1;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => {
                failure = Some(e.kind());
                break;
            }
        }
    }
    // The last byte read may belong to the password.
    byte.fill(0);
    core::hint::black_box(&byte);
    if let Some(kind) = failure {
        return Err(Error::Io(kind));
    }
    if !any {
        return Err(Error::PasswordUnavailable);
    }
    Ok(SecretBytes::from_slice(
        buf.expose_secret().get(..len).unwrap_or(&[]),
    ))
}

/// Reads the password designated by `arg`.
///
/// # Errors
///
/// As [`PasswordSource::parse`] and [`PasswordSource::read`].
pub fn read(arg: &str) -> Result<SecretBytes, Error> {
    PasswordSource::parse(arg)?.read()
}

/// Reads the input and output passwords (`-passin`, `-passout`),
/// each optional. If both designate the same stream (`file:`, `fd:`,
/// `stdin`, identical argument), the first line goes to the input and the
/// second to the output, like `app_passwd`.
///
/// # Errors
///
/// As [`read`]; [`Error::PasswordUnavailable`] if the shared stream has
/// no second line.
pub fn read_pair(
    pass_in: Option<&str>,
    pass_out: Option<&str>,
) -> Result<(Option<SecretBytes>, Option<SecretBytes>), Error> {
    match (pass_in, pass_out) {
        (Some(a), Some(b)) if a == b => {
            let src = PasswordSource::parse(a)?;
            if src.is_stream() {
                let mut f = src.open()?;
                let first = read_line(&mut f)?;
                let second = read_line(&mut f)?;
                Ok((Some(first), Some(second)))
            } else {
                Ok((Some(src.read()?), Some(src.read()?)))
            }
        }
        (a, b) => Ok((a.map(read).transpose()?, b.map(read).transpose()?)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Line reading: `\n` removed, `\r` kept, truncation, empty.
    #[test]
    fn line_rules() {
        let line = |d: &[u8]| read_line(&mut &d[..]);
        assert!(line(b"abc\nxyz").unwrap().ct_eq(b"abc"));
        assert!(line(b"abc\r\n").unwrap().ct_eq(b"abc\r"));
        assert!(line(b"no newline").unwrap().ct_eq(b"no newline"));
        assert!(line(b"\n").unwrap().ct_eq(b""));
        assert_eq!(line(b"").err(), Some(Error::PasswordUnavailable));
        let long = vec![b'a'; 2000];
        assert_eq!(line(&long).unwrap().len(), MAX_LINE);
        // The next line stays in the stream.
        let mut r = &b"one\ntwo\n"[..];
        assert!(read_line(&mut r).unwrap().ct_eq(b"one"));
        assert!(read_line(&mut r).unwrap().ct_eq(b"two"));
        assert_eq!(read_line(&mut r).err(), Some(Error::PasswordUnavailable));
    }

    /// Argument parsing.
    #[test]
    fn parse_arguments() {
        assert_eq!(
            PasswordSource::parse("pass:a:b"),
            Ok(PasswordSource::Literal(b"a:b"))
        );
        assert_eq!(
            PasswordSource::parse("pass:"),
            Ok(PasswordSource::Literal(b""))
        );
        assert_eq!(PasswordSource::parse("env:X"), Ok(PasswordSource::Env("X")));
        assert_eq!(PasswordSource::parse("fd:3"), Ok(PasswordSource::Fd(3)));
        assert_eq!(PasswordSource::parse("stdin"), Ok(PasswordSource::Stdin));
        for bad in ["abc", "fd:x", "fd:", "file:", "STDIN", "pass"] {
            assert_eq!(
                PasswordSource::parse(bad),
                Err(Error::InvalidPasswordSource),
                "{bad}"
            );
        }
        assert!(!format!("{:?}", PasswordSource::Literal(b"secret")).contains("secret"));
    }

    /// `pass:` and `env:` (variable always defined / absent).
    #[test]
    fn literal_and_env() {
        assert!(read("pass:s3cret").unwrap().ct_eq(b"s3cret"));
        let path = std::env::var_os("PATH").unwrap_or_default();
        assert!(read("env:PATH").unwrap().ct_eq(path.as_encoded_bytes()));
        assert_eq!(
            read("env:OPENTLS_SURELY_UNSET_VARIABLE").err(),
            Some(Error::PasswordUnavailable)
        );
        let (a, b) = read_pair(Some("pass:x"), Some("pass:x")).unwrap();
        assert!(a.unwrap().ct_eq(b"x") && b.unwrap().ct_eq(b"x"));
        let (a, b) = read_pair(None, Some("pass:y")).unwrap();
        assert!(a.is_none() && b.unwrap().ct_eq(b"y"));
    }
}
