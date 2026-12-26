//! `opentls dgst`: digest, HMAC, signing and verification of files (output
//! in `openssl dgst` format).
//!
//! Options: `-<algorithm>` (SHA-2, SHA-3, SHAKE; MD5, SHA-1… refused by the
//! policy), `-xoflen n` (SHAKE, mandatory as in OpenSSL 4.0), `-hex`
//! (default, except for a signature) / `-binary` (last one wins), `-c`
//! (bytes separated by `:`) / `-r` (coreutils format; last one wins),
//! `-out f`, `-hmac key` (key stored in the vault), `-sign key.pem [-passin
//! src]`, `-verify pub.pem` / `-prverify key.pem` with `-signature f`,
//! `-keyform PEM` (only PEM). Any other option is refused.

use crate::args::{self, Form, Item};
use crate::io::{SecretArg, read_input, secret_str, write_output};
use crate::keys::{self, load_private, signature_algorithm};
use crate::{CliError, CliResult};
use crypto_core::digest::{DigestAlgorithm, Hasher};
use crypto_core::vault::{Export, SecretVault};
use formats_store::key::PublicKey;

/// Operation mode.
enum Mode {
    /// Digest.
    Digest,
    /// HMAC with the given key.
    Hmac(SecretArg),
    /// Signing with the private key from the file.
    Sign(String),
    /// Verification with a public (`false`) or private (`true`) key.
    Verify(String, bool),
}

/// Recognised `openssl dgst` options (`Some(true)`: takes a value).
fn spec(name: &str) -> Option<bool> {
    match name {
        "xoflen" | "out" | "hmac" | "sign" | "verify" | "prverify" | "signature" | "passin"
        | "keyform" => Some(true),
        "hex" | "binary" | "r" | "c" => Some(false),
        // Digest names, allowed or prohibited (`-md5` is then refused with
        // the policy text); any other option is unknown.
        n if keys::is_digest_option(n) => Some(false),
        _ => None,
    }
}

/// Runs `dgst`.
///
/// # Errors
///
/// Refused option or algorithm, unreadable file, invalid signature.
pub(crate) fn run(argv: Vec<String>) -> CliResult {
    let mut alg: Option<DigestAlgorithm> = None;
    let mut xoflen: Option<usize> = None;
    // `-hex` / `-binary`: the last one wins (default: binary for a
    // signature, hex otherwise); `-c` / `-r`: the last one wins.
    let mut binary: Option<bool> = None;
    let mut layout = Layout::Plain;
    let mut out: Option<String> = None;
    // Each of `-hmac`, `-sign`, `-verify` / `-prverify` keeps its last
    // value; combining them is refused below.
    let mut hmac: Option<SecretArg> = None;
    let mut sign: Option<String> = None;
    let mut verify: Option<(String, bool)> = None;
    let mut sigfile: Option<String> = None;
    let mut passin: Option<SecretArg> = None;
    let mut files = Vec::new();
    for item in args::parse(argv, spec)? {
        match item {
            Item::Pos(f) => files.push(f),
            Item::Opt(n, v) => match (n.as_str(), v) {
                ("xoflen", Some(x)) => {
                    xoflen = Some(
                        x.parse()
                            .map_err(|_| CliError::new("-xoflen: integer expected"))?,
                    );
                }
                ("out", Some(o)) => out = Some(o),
                ("hmac", Some(k)) => hmac = Some(SecretArg::new(k)),
                ("sign", Some(k)) => sign = Some(k),
                ("verify", Some(k)) => verify = Some((k, false)),
                ("prverify", Some(k)) => verify = Some((k, true)),
                ("signature", Some(s)) => sigfile = Some(s),
                ("passin", Some(p)) => passin = Some(SecretArg::new(p)),
                ("keyform", Some(f)) => {
                    if args::Form::parse(&f)? != args::Form::Pem {
                        return Err(CliError::new("-keyform: only PEM is supported"));
                    }
                }
                ("hex", None) => binary = Some(false),
                ("binary", None) => binary = Some(true),
                ("c", None) => layout = Layout::Colons,
                ("r", None) => layout = Layout::Coreutils,
                (name, None) => alg = Some(DigestAlgorithm::from_name(name)?),
                (name, Some(_)) => return Err(CliError::new(format!("unknown option: -{name}"))),
            },
        }
    }
    let mode = match (hmac, sign, verify) {
        (None, None, None) => Mode::Digest,
        (Some(k), None, None) => Mode::Hmac(k),
        (None, Some(k), None) => Mode::Sign(k),
        (None, None, Some((k, private))) => Mode::Verify(k, private),
        (Some(_), _, _) => {
            // OpenSSL's message.
            return Err(CliError::new(
                "MAC and signing key cannot both be specified",
            ));
        }
        (None, Some(_), Some(_)) => {
            return Err(CliError::new(
                "-sign and -verify / -prverify are mutually exclusive",
            ));
        }
    };
    // Signing digest: the explicit one, else the key's default.
    let sign_md = alg;
    // Digest label: OpenSSL names the implicit default `SHA256`.
    let md_label = alg.map_or("SHA256", DigestAlgorithm::name);
    let alg = alg.unwrap_or(DigestAlgorithm::Sha256);
    let binary = binary.unwrap_or(matches!(mode, Mode::Sign(_)));
    if matches!(mode, Mode::Sign(_) | Mode::Verify(..)) && files.len() > 1 {
        // As in OpenSSL 4.0: a signature covers a single file.
        return Err(CliError::new("only one file to sign or verify"));
    }
    if alg.is_xof() && xoflen.is_none() && matches!(mode, Mode::Digest) {
        return Err(CliError::new(format!("{}: -xoflen required", alg.name())));
    }
    if !alg.is_xof() && xoflen.is_some() {
        return Err(CliError::new("-xoflen is reserved for SHAKE"));
    }
    let mut vault = SecretVault::new()?;
    let mut text = Vec::new();
    let inputs: Vec<Option<&str>> = if files.is_empty() {
        vec![None]
    } else {
        files.iter().map(|f| Some(f.as_str())).collect()
    };
    for input in inputs {
        let shown = input.unwrap_or("stdin");
        if let Mode::Digest = mode {
            // Streamed: no copy of the file in memory, hence no size cap.
            let value = digest_input(alg, xoflen, input)?;
            text.extend_from_slice(&format_value(md_label, shown, &value, binary, layout));
            continue;
        }
        let data = read_input(input)?;
        let (label, value) = match &mode {
            // Handled above (streamed).
            Mode::Digest => continue,
            Mode::Hmac(k) => {
                if alg.is_xof() {
                    return Err(CliError::new("HMAC with SHAKE refused"));
                }
                let id = vault.insert_symmetric(k.as_bytes(), Export::Never)?;
                let tag = vault.hmac(id, alg, &data)?;
                vault.remove(id)?;
                (format!("HMAC-{md_label}"), tag)
            }
            Mode::Sign(path) => {
                let key = load_private(path, Form::Pem, secret_str(passin.as_ref()), &mut vault)?;
                let public = key.public_key();
                let sa = signature_algorithm(&public, sign_md)?;
                // `openssl dgst -sign -hex` label: key type, then digest.
                let label = match sa.digest() {
                    Some(md) => format!("{}-{}", public.algorithm(), md.name()),
                    None => public.algorithm().to_owned(),
                };
                (label, key.sign(&sa, &data)?)
            }
            Mode::Verify(path, private) => {
                let pk = if *private {
                    load_private(path, Form::Pem, secret_str(passin.as_ref()), &mut vault)?
                        .public_key()
                } else {
                    let pk = PublicKey::from_pem(&read_input(Some(path))?)?;
                    crate::experimental::check_key(&pk)?;
                    pk
                };
                let sig = read_input(Some(
                    sigfile
                        .as_deref()
                        .ok_or_else(|| CliError::new("-signature file required"))?,
                ))?;
                let sa = signature_algorithm(&pk, sign_md)?;
                return match pk.verify(&sa, &data, &sig) {
                    Ok(()) => write_output(out.as_deref(), b"Verified OK\n", false),
                    Err(_) => {
                        write_output(out.as_deref(), b"Verification failure\n", false)?;
                        Err(CliError::new("invalid signature"))
                    }
                };
            }
        };
        text.extend_from_slice(&format_value(&label, shown, &value, binary, layout));
    }
    write_output(out.as_deref(), &text, false)
}

/// Digest of `data`.
#[cfg(test)]
fn digest(alg: DigestAlgorithm, xoflen: Option<usize>, data: &[u8]) -> Result<Vec<u8>, CliError> {
    digest_reader(alg, xoflen, data)
}

/// Digest of file `input` (standard input if `None`), read in blocks.
///
/// # Errors
///
/// Unreadable input, invalid `-xoflen`.
fn digest_input(
    alg: DigestAlgorithm,
    xoflen: Option<usize>,
    input: Option<&str>,
) -> Result<Vec<u8>, CliError> {
    match input {
        Some(p) => {
            let f = std::fs::File::open(p).map_err(|e| CliError::new(format!("{p}: {e}")))?;
            digest_reader(alg, xoflen, f)
        }
        None => digest_reader(alg, xoflen, std::io::stdin().lock()),
    }
}

/// Digest of everything `r` yields, read in 64 KiB blocks.
///
/// # Errors
///
/// Read failure, invalid `-xoflen`.
fn digest_reader(
    alg: DigestAlgorithm,
    xoflen: Option<usize>,
    mut r: impl std::io::Read,
) -> Result<Vec<u8>, CliError> {
    if let Some(n) = xoflen
        && (n == 0 || n > 1 << 20)
    {
        return Err(CliError::new("-xoflen: between 1 and 1048576"));
    }
    let mut h = Hasher::new(alg);
    let mut buf = vec![0u8; 64 << 10];
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        h.update(buf.get(..n).unwrap_or_default());
    }
    match xoflen {
        Some(n) => {
            let mut out = vec![0u8; n];
            h.finalize_xof_into(&mut out)?;
            Ok(out)
        }
        None => {
            let mut out = vec![0u8; alg.output_len()];
            let n = h.finalize_into(&mut out)?;
            out.truncate(n);
            Ok(out)
        }
    }
}

/// Hex output layout (`-c`, `-r`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Layout {
    /// `LABEL(file)= hex`.
    Plain,
    /// `LABEL(file)= aa:bb:…` (`-c`).
    Colons,
    /// `hex *file` (`-r`, coreutils style).
    Coreutils,
}

/// One output entry, as `openssl dgst` writes it: raw bytes if `binary`,
/// else a hex line in the given layout.
fn format_value(label: &str, shown: &str, value: &[u8], binary: bool, layout: Layout) -> Vec<u8> {
    if binary {
        return value.to_vec();
    }
    match layout {
        Layout::Plain => format!("{label}({shown})= {}\n", hex(value)),
        Layout::Colons => format!("{label}({shown})= {}\n", hex_colons(value)),
        Layout::Coreutils => format!("{} *{shown}\n", hex(value)),
    }
    .into_bytes()
}

/// Lowercase hex, bytes separated by `:` (`-c`).
fn hex_colons(data: &[u8]) -> String {
    data.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Lowercase hex.
fn hex(data: &[u8]) -> String {
    use core::fmt::Write;
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_abc() {
        let d = digest(DigestAlgorithm::Sha256, None, b"abc").unwrap();
        assert_eq!(
            hex(&d),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(DigestAlgorithm::from_name("md5").is_err());
    }

    #[test]
    fn options() {
        assert_eq!(spec("sha256"), Some(false));
        assert_eq!(spec("shake128"), Some(false));
        assert_eq!(spec("md5"), Some(false));
        assert_eq!(spec("foo"), None);
        assert_eq!(spec("sigopt"), None);
        let a = |v: &[&str]| run(v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>());
        assert!(a(&["-foo"]).is_err());
        assert!(a(&["-hmac", "k", "-sign", "k.pem"]).is_err());
        assert!(a(&["-sign", "k.pem", "-verify", "p.pem"]).is_err());
    }

    #[test]
    fn output_layouts() {
        let v = [0xab, 0x01];
        assert_eq!(format_value("L", "f", &v, true, Layout::Colons), v);
        assert_eq!(
            format_value("L", "f", &v, false, Layout::Plain),
            b"L(f)= ab01\n"
        );
        assert_eq!(
            format_value("L", "f", &v, false, Layout::Colons),
            b"L(f)= ab:01\n"
        );
        assert_eq!(
            format_value("L", "f", &v, false, Layout::Coreutils),
            b"ab01 *f\n"
        );
    }
}
