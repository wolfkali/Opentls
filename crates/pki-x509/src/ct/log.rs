//! CT logs ([`CtLog`]) and the OpenSSL log list file
//! (`ct_log_list.cnf`, [`parse_log_list_file`]).
//!
//! The file format is the subset of OpenSSL's configuration syntax that
//! `CTLOG_STORE_load_file` reads:
//!
//! ```text
//! enabled_logs = test_log1, test_log2
//!
//! [test_log1]
//! description = Test log 1
//! key = MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE...
//! ```
//!
//! Comments (`#` to end of line), blank lines, `[section]` headers and
//! `name = value` pairs (surrounding blanks trimmed, the last value of a
//! name wins). A name missing from a log's section is looked up in the
//! default section, as `NCONF_get_string` does. Variable expansion (`$`),
//! escapes and quotes (`\`, `"`, `'`), line continuations and directives
//! (`.include`, `.pragma`) are not supported and make the whole file
//! invalid: this is not a general configuration parser. Size bounded by
//! [`MAX_LOG_LIST_FILE`], at most [`MAX_LOGS`] logs.

use formats_store::key::PublicKey;

use super::{LOG_ID_LEN, sha256};
use crate::Error;

/// Largest log list file read (anti-DoS).
pub const MAX_LOG_LIST_FILE: usize = 1 << 20;

/// Largest number of logs in one file.
pub const MAX_LOGS: usize = 4096;

/// A Certificate Transparency log: name, public key, identifier (SHA-256 of
/// the DER `SubjectPublicKeyInfo`) and optional validity interval.
#[derive(Clone)]
pub struct CtLog {
    /// Description.
    name: String,
    /// DER `SubjectPublicKeyInfo`.
    spki: Vec<u8>,
    /// Decoded key.
    key: PublicKey,
    /// Log identifier.
    id: [u8; LOG_ID_LEN],
    /// SCTs timestamped before this instant (ms) are refused.
    not_before_ms: Option<u64>,
    /// SCTs timestamped at or after this instant (ms) are refused.
    not_after_ms: Option<u64>,
}

impl core::fmt::Debug for CtLog {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CtLog")
            .field("name", &self.name)
            .field("not_before_ms", &self.not_before_ms)
            .field("not_after_ms", &self.not_after_ms)
            .finish_non_exhaustive()
    }
}

impl CtLog {
    /// Log `name` with the DER `SubjectPublicKeyInfo` `spki`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidCtLog`]: unreadable key, or a key other than ECDSA
    /// P-256 or RSA of at least 2048 bits (CLAUDE.md §0.2, decisions.md
    /// §1.32).
    pub fn from_spki_der(name: &str, spki: &[u8]) -> Result<Self, Error> {
        let key = PublicKey::from_der(spki).map_err(|_| Error::InvalidCtLog)?;
        let ok = match &key {
            PublicKey::Ec(k) => k.curve() == crypto_core::ec::EcCurve::P256,
            PublicKey::Rsa(k) => k.bits() >= 2048,
            _ => false,
        };
        if !ok {
            return Err(Error::InvalidCtLog);
        }
        Ok(Self {
            name: name.to_owned(),
            spki: spki.to_vec(),
            key,
            id: sha256(spki),
            not_before_ms: None,
            not_after_ms: None,
        })
    }

    /// Log whose key is the base64 DER `SubjectPublicKeyInfo` `key_base64`
    /// (`CTLOG_new_from_base64`).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidCtLog`]: invalid base64 or key refused by
    /// [`Self::from_spki_der`].
    pub fn from_base64(name: &str, key_base64: &[u8]) -> Result<Self, Error> {
        let der = formats_store::base64::decode_public_to_vec(key_base64)
            .map_err(|_| Error::InvalidCtLog)?;
        if der.is_empty() {
            return Err(Error::InvalidCtLog);
        }
        Self::from_spki_der(name, &der)
    }

    /// Restricts the log to SCTs timestamped in `[not_before_ms,
    /// not_after_ms)` (milliseconds since the epoch; `None`: unbounded).
    #[must_use]
    pub const fn with_validity(
        mut self,
        not_before_ms: Option<u64>,
        not_after_ms: Option<u64>,
    ) -> Self {
        self.not_before_ms = not_before_ms;
        self.not_after_ms = not_after_ms;
        self
    }

    /// Description.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Log identifier (SHA-256 of the DER `SubjectPublicKeyInfo`).
    #[must_use]
    pub const fn id(&self) -> &[u8; LOG_ID_LEN] {
        &self.id
    }

    /// DER `SubjectPublicKeyInfo`.
    #[must_use]
    pub fn spki(&self) -> &[u8] {
        &self.spki
    }

    /// Public key.
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.key
    }

    /// Does the validity interval admit the timestamp `ms`?
    #[must_use]
    pub fn admits(&self, ms: u64) -> bool {
        self.not_before_ms.is_none_or(|b| ms >= b) && self.not_after_ms.is_none_or(|a| ms < a)
    }
}

/// Logs read from a log list file.
#[derive(Clone, Debug, Default)]
pub struct LogListFile {
    /// Valid logs, in `enabled_logs` order.
    pub logs: Vec<CtLog>,
    /// Enabled logs that could not be loaded (missing section, description
    /// or key, or key refused). OpenSSL's `CTLOG_STORE_load_file` keeps the
    /// valid ones but reports failure when this is not zero.
    pub invalid_entries: usize,
    /// Why each invalid entry was refused, in order.
    pub problems: Vec<LogEntryProblem>,
    /// The default section has no `enabled_logs` (no log is read; OpenSSL
    /// refuses the file).
    pub missing_enabled_logs: bool,
}

/// Why an enabled log of a log list file was not loaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogEntryProblem {
    /// No `description`.
    MissingDescription,
    /// No `key`.
    MissingKey,
    /// `key` is not base64.
    InvalidBase64,
    /// The key is unreadable or refused by [`CtLog::from_spki_der`].
    InvalidKey,
}

/// Parsed file: `(section, name, value)` in order.
struct Conf<'a> {
    /// Entries.
    entries: Vec<(&'a str, &'a str, &'a str)>,
}

impl<'a> Conf<'a> {
    /// Last value of `name` in `section`, then in the default section.
    fn get(&self, section: &str, name: &str) -> Option<&'a str> {
        let find = |s: &str| {
            self.entries
                .iter()
                .rev()
                .find(|(es, en, _)| *es == s && *en == name)
                .map(|(_, _, v)| *v)
        };
        find(section).or_else(|| find(DEFAULT))
    }
}

/// Name of the default section.
const DEFAULT: &str = "default";

/// Characters allowed in a section or value name.
fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b':' | b';'))
}

/// Parses the configuration subset described in the module documentation.
fn parse_conf(text: &str) -> Result<Conf<'_>, Error> {
    let mut section = DEFAULT;
    let mut entries = Vec::new();
    for line in text.split('\n') {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        if line.contains(['$', '\\', '"', '\'']) || line.starts_with('.') {
            return Err(Error::InvalidCtLog);
        }
        if let Some(inner) = line.strip_prefix('[') {
            let name = inner
                .strip_suffix(']')
                .map(str::trim)
                .filter(|n| is_name(n))
                .ok_or(Error::InvalidCtLog)?;
            section = name;
            continue;
        }
        let (name, value) = line.split_once('=').ok_or(Error::InvalidCtLog)?;
        let name = name.trim();
        if !is_name(name) {
            return Err(Error::InvalidCtLog);
        }
        entries.push((section, name, value.trim()));
    }
    Ok(Conf { entries })
}

/// Reads an OpenSSL `ct_log_list.cnf` file.
///
/// # Errors
///
/// [`Error::InvalidCtLog`]: file larger than [`MAX_LOG_LIST_FILE`], not
/// UTF-8, outside the supported syntax, or naming more than [`MAX_LOGS`]
/// logs. Neither a missing `enabled_logs` ([`LogListFile::missing_enabled_logs`])
/// nor an enabled log that cannot be loaded ([`LogListFile::invalid_entries`])
/// is an error here: the caller decides (OpenSSL refuses the file).
pub fn parse_log_list_file(text: &[u8]) -> Result<LogListFile, Error> {
    if text.len() > MAX_LOG_LIST_FILE {
        return Err(Error::InvalidCtLog);
    }
    let text = core::str::from_utf8(text).map_err(|_| Error::InvalidCtLog)?;
    let conf = parse_conf(text)?;
    let mut out = LogListFile::default();
    let Some(enabled) = conf.get(DEFAULT, "enabled_logs") else {
        out.missing_enabled_logs = true;
        return Ok(out);
    };
    for name in enabled.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        if out.logs.len() + out.invalid_entries >= MAX_LOGS {
            return Err(Error::InvalidCtLog);
        }
        let log = match (conf.get(name, "description"), conf.get(name, "key")) {
            (None, _) => Err(LogEntryProblem::MissingDescription),
            (Some(_), None) => Err(LogEntryProblem::MissingKey),
            (Some(d), Some(k)) => match formats_store::base64::decode_public_to_vec(k.as_bytes()) {
                Ok(der) if !der.is_empty() => {
                    CtLog::from_spki_der(d, &der).map_err(|_| LogEntryProblem::InvalidKey)
                }
                _ => Err(LogEntryProblem::InvalidBase64),
            },
        };
        match log {
            Ok(l) => out.logs.push(l),
            Err(p) => {
                out.invalid_entries += 1;
                out.problems.push(p);
            }
        }
    }
    Ok(out)
}
