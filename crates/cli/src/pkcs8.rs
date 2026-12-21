//! `opentls pkcs8`: PKCS#8 conversion, compatible with `openssl pkcs8`.
//!
//! - Without `-topk8`: the input must be PKCS#8, `ENCRYPTED PRIVATE KEY`
//!   (password from `-passin`) or, with `-nocrypt`, `PRIVATE KEY`; other PEM
//!   blocks (traditional forms included) are skipped, as by OpenSSL. Output:
//!   plaintext PKCS#8, or the traditional form with `-traditional`; DER
//!   output is the traditional form whenever the type has one (RSA, EC), as
//!   OpenSSL's `i2d_PrivateKey`.
//! - With `-topk8`: any private key as input (PKCS#8, traditional, encrypted
//!   with `-passin`); output: PBES2-encrypted PKCS#8 with the `-passout`
//!   password, or plaintext PKCS#8 with `-nocrypt` (`-traditional` is then
//!   ignored, as by OpenSSL).
//! - Encryption: PBES2 only (decisions.md §1.10, §1.12): `-v2` `aes-128-cbc`
//!   / `aes-192-cbc` / `aes-256-cbc` (default AES-256-CBC), `-v2prf`
//!   `hmacWithSHA256` / `384` / `512` (default SHA-256), `-iter n` (default
//!   **600,000**, OpenSSL: 2048), `-noiter` (1 iteration), `-saltlen n`
//!   (default 16, at least 8).
//! - Refused with the policy text: `-v1` (PBES1 / PKCS#12 PBE), `-scrypt`
//!   and its parameters (scrypt removed), a prohibited `-v2` cipher or
//!   `-v2prf` (`des3`, `hmacWithSHA1`…).
//! - No interactive prompt: a password needed and not given is an error.
//! - Deviation: `-traditional` (PEM, without `-topk8`) for a type without a
//!   traditional form (EdDSA, X25519 / X448, ML-KEM, ML-DSA, SLH-DSA,
//!   RSA-PSS) is an error; OpenSSL writes nothing and exits with 0.
//!
//! Every output holds a private key: written with mode `0600`.

use crate::args::{self, Form, Item};
use crate::io;
use crate::{CliError, CliResult};
use crypto_core::secret::SecretBytes;
use crypto_core::vault::{Password, SecretId, SecretVault};
use formats_store::key::PrivateKey;
use formats_store::pkcs5::{Cipher, DEFAULT_PBKDF2_ITERATIONS, Kdf, Pbes2Params, Prf};

/// Recognised options (the refused ones included, so that they are refused
/// with the policy text rather than as unknown).
fn spec(name: &str) -> Option<bool> {
    match name {
        "in" | "inform" | "out" | "outform" | "passin" | "passout" | "v2" | "v2prf" | "iter"
        | "saltlen" | "v1" | "scrypt_N" | "scrypt_r" | "scrypt_p" => Some(true),
        "topk8" | "nocrypt" | "traditional" | "noiter" | "scrypt" => Some(false),
        _ => None,
    }
}

/// `-v2` cipher (OpenSSL names, case-insensitive).
///
/// # Errors
///
/// Prohibited cipher (policy text) or cipher outside PBES2-AES-CBC.
fn v2_cipher(v: &str) -> Result<Cipher, CliError> {
    match v.to_ascii_lowercase().as_str() {
        "aes128" | "aes-128-cbc" => Ok(Cipher::Aes128Cbc),
        "aes192" | "aes-192-cbc" => Ok(Cipher::Aes192Cbc),
        "aes256" | "aes-256-cbc" => Ok(Cipher::Aes256Cbc),
        _ => {
            crypto_core::policy::check_name(v)?;
            Err(CliError::new(format!(
                "PBES2 cipher not supported: {v} (aes-128-cbc, aes-192-cbc or aes-256-cbc)"
            )))
        }
    }
}

/// `-v2prf` PRF (OpenSSL names, case-insensitive).
///
/// # Errors
///
/// Prohibited PRF (`hmacWithSHA1`…: policy text) or unknown PRF.
fn v2_prf(v: &str) -> Result<Prf, CliError> {
    match v.to_ascii_lowercase().as_str() {
        "hmacwithsha256" => Ok(Prf::HmacSha256),
        "hmacwithsha384" => Ok(Prf::HmacSha384),
        "hmacwithsha512" => Ok(Prf::HmacSha512),
        _ => {
            crypto_core::policy::check_name(v)?;
            Err(CliError::new(format!(
                "PBES2 PRF not supported: {v} (hmacWithSHA256, hmacWithSHA384 or hmacWithSHA512)"
            )))
        }
    }
}

/// Positive integer option value.
fn positive(name: &str, v: &str) -> Result<u64, CliError> {
    match v.parse::<u64>() {
        Ok(n) if n > 0 => Ok(n),
        _ => Err(CliError::new(format!(
            "-{name}: positive integer expected, got {v}"
        ))),
    }
}

/// Refusal of a scheme outside the policy (`-v1`, `-scrypt…`).
///
/// # Errors
///
/// Always: the policy text of `name`.
fn refuse(name: &str) -> CliResult {
    crypto_core::policy::check_name(name)?;
    Err(CliError::new(format!("{name} is not supported by OpenTLS")))
}

/// Parsed options.
struct Opts {
    /// `-in`.
    input: Option<String>,
    /// `-inform`.
    inform: Form,
    /// `-out`.
    out: Option<String>,
    /// `-outform`.
    outform: Form,
    /// `-passin` (secret source).
    passin: Option<io::SecretArg>,
    /// `-passout` (secret source).
    passout: Option<io::SecretArg>,
    /// `-topk8`.
    topk8: bool,
    /// `-nocrypt`.
    nocrypt: bool,
    /// `-traditional`.
    traditional: bool,
    /// PBES2 parameters for `-topk8` encryption.
    params: Pbes2Params,
}

impl Opts {
    /// Reads the command line.
    ///
    /// # Errors
    ///
    /// Unknown, refused or malformed option; positional argument.
    fn parse(argv: Vec<String>) -> Result<Self, CliError> {
        let mut o = Self {
            input: None,
            inform: Form::Pem,
            out: None,
            outform: Form::Pem,
            passin: None,
            passout: None,
            topk8: false,
            nocrypt: false,
            traditional: false,
            params: Pbes2Params::recommended(),
        };
        let (mut prf, mut iterations) = (Prf::HmacSha256, DEFAULT_PBKDF2_ITERATIONS);
        for item in args::parse(argv, spec)? {
            let Item::Opt(n, v) = item else {
                return Err(CliError::new("unexpected argument (use -in)"));
            };
            match (n.as_str(), v) {
                ("in", Some(f)) => o.input = Some(f),
                ("inform", Some(f)) => o.inform = Form::parse(&f)?,
                ("out", Some(f)) => o.out = Some(f),
                ("outform", Some(f)) => o.outform = Form::parse(&f)?,
                ("passin", Some(p)) => o.passin = Some(io::SecretArg::new(p)),
                ("passout", Some(p)) => o.passout = Some(io::SecretArg::new(p)),
                ("topk8", None) => o.topk8 = true,
                ("nocrypt", None) => o.nocrypt = true,
                ("traditional", None) => o.traditional = true,
                ("v2", Some(c)) => o.params.cipher = v2_cipher(&c)?,
                ("v2prf", Some(p)) => prf = v2_prf(&p)?,
                ("iter", Some(i)) => iterations = positive("iter", &i)?,
                ("noiter", None) => iterations = 1,
                ("saltlen", Some(s)) => {
                    o.params.salt_len = usize::try_from(positive("saltlen", &s)?)
                        .map_err(|_| CliError::new("-saltlen: value too large"))?;
                }
                ("v1", Some(c)) => {
                    // Named scheme first (PBE-SHA1-3DES…), then PBES1 itself.
                    crypto_core::policy::check_name(&c)?;
                    refuse("PBES1")?;
                }
                ("scrypt" | "scrypt_N" | "scrypt_r" | "scrypt_p", _) => refuse("scrypt")?,
                (name, _) => return Err(CliError::new(format!("unknown option: -{name}"))),
            }
        }
        o.params.kdf = Kdf::Pbkdf2 { prf, iterations };
        Ok(o)
    }
}

/// Reads a strict PKCS#8 input (without `-topk8`): plaintext with
/// `-nocrypt`, encrypted otherwise. The password is removed from the vault
/// once used.
///
/// # Errors
///
/// No block with the expected label, missing or wrong password, refused key.
fn read_pkcs8(
    path: Option<&str>,
    form: Form,
    passin: Option<SecretId<Password>>,
    encrypted: bool,
    vault: &mut SecretVault,
) -> Result<PrivateKey, CliError> {
    let data = io::read_secret_input(path)?;
    let raw = data.expose_secret();
    let expecting = |e: formats_store::Error, label: &str| match e {
        formats_store::Error::PemNoStartLine => {
            CliError::new(format!("no PEM start line (expecting: {label})"))
        }
        e => CliError::from(e),
    };
    if !encrypted {
        return match form {
            Form::Pem => PrivateKey::from_pkcs8_pem(raw, None),
            Form::Der => PrivateKey::from_der(raw),
        }
        .map_err(|e| expecting(e, "PRIVATE KEY"));
    }
    let id = passin.ok_or_else(|| {
        CliError::new("encrypted PKCS#8 expected: password required (-passin), or -nocrypt")
    })?;
    let r = vault.with_secret(id, |pw| match form {
        Form::Pem => PrivateKey::from_pkcs8_pem(raw, Some(pw)),
        Form::Der => PrivateKey::from_encrypted_der(raw, pw),
    })?;
    vault.remove(id)?;
    r.map_err(|e| expecting(e, "ENCRYPTED PRIVATE KEY"))
}

/// Runs `pkcs8`.
///
/// # Errors
///
/// Invalid or refused option, unreadable or refused key, missing or wrong
/// password, write failure.
pub(crate) fn run(argv: Vec<String>) -> CliResult {
    let o = Opts::parse(argv)?;
    let encrypted_in = !o.topk8 && !o.nocrypt;
    let encrypt_out = o.topk8 && !o.nocrypt;
    // Passwords read first and as a pair: the same `file:` / `fd:` /
    // `stdin` stream gives `-passin` its first line and `-passout` its
    // second, as in OpenSSL.
    let mut vault = SecretVault::new()?;
    let (passin, passout) = io::password_pair(
        if encrypted_in || o.topk8 {
            io::secret_str(o.passin.as_ref())
        } else {
            None
        },
        if encrypt_out {
            io::secret_str(o.passout.as_ref())
        } else {
            None
        },
        &mut vault,
    )?;
    let key = if o.topk8 {
        crate::keys::load_private_id(o.input.as_deref(), o.inform, passin, &mut vault)?
    } else {
        read_pkcs8(
            o.input.as_deref(),
            o.inform,
            passin,
            encrypted_in,
            &mut vault,
        )?
    };
    let out: SecretBytes = if encrypt_out {
        let id =
            passout.ok_or_else(|| CliError::new("password required (-passout), or -nocrypt"))?;
        let r = vault.with_secret(id, |pw| match o.outform {
            Form::Pem => key.to_encrypted_pem(pw, &o.params),
            Form::Der => key
                .to_encrypted_der(pw, &o.params)
                .map(SecretBytes::from_vec),
        })?;
        vault.remove(id)?;
        r?
    } else if !o.topk8 && o.outform == Form::Der {
        // OpenSSL writes DER without `-topk8` with `i2d_PrivateKey`: the
        // traditional form when the type has one (RSA, EC), PKCS#8
        // otherwise, whatever `-traditional` says.
        match key.to_traditional_der() {
            Ok((_, der)) => der,
            Err(formats_store::Error::Unsupported) => key.to_der()?,
            Err(e) => return Err(e.into()),
        }
    } else {
        let traditional = o.traditional && !o.topk8;
        crate::pkey::encode_private_id(&key, o.outform, None, None, &mut vault, traditional)
            .map_err(|e| {
                // OpenSSL ignores this failure: it writes nothing and exits
                // with 0. An empty "successful" key output is refused here.
                if traditional && key.to_traditional_der().is_err() {
                    CliError::new(format!(
                        "{} keys have no traditional form (drop -traditional)",
                        key.algorithm()
                    ))
                } else {
                    e
                }
            })?
    };
    io::write_output(o.out.as_deref(), out.expose_secret(), true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn options_and_policy() {
        let o = Opts::parse(s(&[
            "-topk8",
            "-v2",
            "AES-128-CBC",
            "-v2prf",
            "hmacWithSHA512",
            "-iter",
            "5",
            "-saltlen",
            "8",
        ]))
        .unwrap();
        assert_eq!(o.params.cipher, Cipher::Aes128Cbc);
        assert_eq!(o.params.salt_len, 8);
        assert_eq!(
            o.params.kdf,
            Kdf::Pbkdf2 {
                prf: Prf::HmacSha512,
                iterations: 5
            }
        );
        let o = Opts::parse(s(&["-noiter"])).unwrap();
        assert_eq!(
            o.params.kdf,
            Kdf::Pbkdf2 {
                prf: Prf::HmacSha256,
                iterations: 1
            }
        );
        // Default: 600,000 iterations, AES-256-CBC (decisions.md §1.10).
        let o = Opts::parse(s(&[])).unwrap();
        assert_eq!(o.params, Pbes2Params::recommended());
        for bad in [
            &["-v1", "PBE-SHA1-3DES"][..],
            &["-v1", "AES-256-CBC"],
            &["-scrypt"],
            &["-scrypt_N", "1024"],
            &["-v2", "des3"],
            &["-v2prf", "hmacWithSHA1"],
        ] {
            let e = Opts::parse(s(bad)).err().unwrap();
            assert!(e.to_string().contains("prohibited"), "{bad:?}: {e}");
        }
        assert!(Opts::parse(s(&["-v2", "aes-256-gcm"])).is_err());
        assert!(Opts::parse(s(&["-iter", "0"])).is_err());
        assert!(Opts::parse(s(&["k.pem"])).is_err());
    }

    /// `-topk8` encryption then strict reading; plaintext input refused
    /// without `-nocrypt`, encrypted input refused with it.
    #[test]
    fn round_trip() {
        use formats_store::key::KeySpec;
        let d = std::env::temp_dir().join(format!("opentls-cli-pkcs8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let p = |n: &str| d.join(n).to_str().unwrap().to_owned();
        let key = PrivateKey::generate(KeySpec::Ed25519).unwrap();
        std::fs::write(p("k.pem"), key.to_pem().unwrap().expose_secret()).unwrap();
        let go = |v: &[&str]| run(s(v));
        // Low iteration count: 600,000 is slow in debug (covered by cli-diff).
        go(&[
            "-topk8",
            "-in",
            &p("k.pem"),
            "-passout",
            "pass:pw",
            "-iter",
            "2",
            "-out",
            &p("e.pem"),
        ])
        .unwrap();
        assert!(
            std::fs::read_to_string(p("e.pem"))
                .unwrap()
                .starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----")
        );
        go(&[
            "-in",
            &p("e.pem"),
            "-passin",
            "pass:pw",
            "-out",
            &p("back.pem"),
        ])
        .unwrap();
        assert_eq!(
            std::fs::read(p("back.pem")).unwrap(),
            key.to_pem().unwrap().expose_secret()
        );
        assert!(go(&["-in", &p("e.pem"), "-passin", "pass:bad"]).is_err());
        assert!(go(&["-in", &p("e.pem")]).is_err());
        let e = go(&["-in", &p("k.pem"), "-passin", "pass:pw"]).unwrap_err();
        assert!(e.to_string().contains("ENCRYPTED PRIVATE KEY"), "{e}");
        assert!(go(&["-in", &p("e.pem"), "-nocrypt"]).is_err());
        go(&["-in", &p("k.pem"), "-nocrypt", "-out", &p("plain.pem")]).unwrap();
        assert_eq!(
            std::fs::read(p("plain.pem")).unwrap(),
            key.to_pem().unwrap().expose_secret()
        );
        assert!(go(&["-topk8", "-in", &p("k.pem")]).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
