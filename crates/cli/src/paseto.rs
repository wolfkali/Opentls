//! `opentls paseto`: PASETO v5 / v6.public tokens (decisions.md §1.24,
//! §1.26). No `openssl` equivalent: the subcommand is OpenTLS-specific.
//!
//! Modes (exactly one):
//! - `-genkey -out f`: random `v5.local` key, 32 raw bytes, mode `0600`;
//! - `-encrypt -keyfile f`: `v5.local` token of the input;
//! - `-decrypt -keyfile f`: payload of a `v5.local` token;
//! - `-sign -inkey f [-keyform] [-passin]`: `v5.public` (ML-DSA-87 key) or
//!   `v6.public` (ML-DSA-44 key) token of the input;
//! - `-verify -inkey f [-pubin] [-keyform] [-passin]`: payload of a signed
//!   token.
//!
//! Common options: `-in f`, `-out f`, `-footer text`, `-implicit text`.
//! On `-decrypt` / `-verify`, `-footer` is the **expected** footer
//! (constant-time comparison); without it, any footer is accepted (it is
//! always authenticated).
//!
//! Algorithm lucidity (decisions.md §1.24): the version is chosen by the
//! key, never by the token. An ML-DSA-87 key makes `v5.public` tokens, an
//! ML-DSA-44 key `v6.public` tokens; any other key is refused. Keys come from
//! `opentls genpkey -algorithm ML-DSA-87 | ML-DSA-44` (PKCS#8 / SPKI);
//! PASERK is out of scope. Refused tokens (v1 to v4, `v6.local`) fail with
//! the policy text.
//!
//! Secrets: the `v5.local` key goes into the vault (`crypto_core::vault`)
//! as soon as it is read, the file buffer is wiped; plaintext to encrypt is
//! read into protected memory; a decrypted payload is written as a private
//! output (`0600`). The cryptography is in `formats_store::paseto` and
//! `crypto_core::paseto`.

use crate::args::{self, Form, Item};
use crate::io;
use crate::{CliError, CliResult};
use crypto_core::vault::{Export, SecretId, SecretVault, Symmetric};
use formats_store::key::{PrivateKey, PublicKey};
use formats_store::paseto;

/// Size of a `v5.local` key file (raw bytes).
const LOCAL_KEY_LEN: usize = 32;

/// Recognised options.
fn spec(name: &str) -> Option<bool> {
    match name {
        "in" | "out" | "keyfile" | "inkey" | "keyform" | "passin" | "footer" | "implicit" => {
            Some(true)
        }
        "genkey" | "encrypt" | "decrypt" | "sign" | "verify" | "pubin" => Some(false),
        _ => None,
    }
}

/// Operation requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// `-genkey`.
    GenKey,
    /// `-encrypt`.
    Encrypt,
    /// `-decrypt`.
    Decrypt,
    /// `-sign`.
    Sign,
    /// `-verify`.
    Verify,
}

impl Mode {
    /// Option name.
    const fn name(self) -> &'static str {
        match self {
            Self::GenKey => "-genkey",
            Self::Encrypt => "-encrypt",
            Self::Decrypt => "-decrypt",
            Self::Sign => "-sign",
            Self::Verify => "-verify",
        }
    }
}

/// Parsed options.
#[derive(Debug, Default)]
struct Opts {
    /// Operation.
    mode: Option<Mode>,
    /// `-in`.
    input: Option<String>,
    /// `-out`.
    out: Option<String>,
    /// `-keyfile` (`v5.local` key).
    keyfile: Option<String>,
    /// `-inkey` (ML-DSA key).
    inkey: Option<String>,
    /// `-keyform`.
    keyform: Option<Form>,
    /// `-passin` (secret source, wiped buffer).
    passin: Option<io::SecretArg>,
    /// `-pubin`.
    pubin: bool,
    /// `-footer`.
    footer: Option<String>,
    /// `-implicit`.
    implicit: Option<String>,
}

impl Opts {
    /// Reads the command line.
    ///
    /// # Errors
    ///
    /// Unknown option, positional argument, several modes.
    fn parse(argv: Vec<String>) -> Result<Self, CliError> {
        let mut o = Self::default();
        for item in args::parse(argv, spec)? {
            let Item::Opt(n, v) = item else {
                return Err(CliError::new("unexpected argument (use -in)"));
            };
            let mode = match n.as_str() {
                "genkey" => Some(Mode::GenKey),
                "encrypt" => Some(Mode::Encrypt),
                "decrypt" => Some(Mode::Decrypt),
                "sign" => Some(Mode::Sign),
                "verify" => Some(Mode::Verify),
                _ => None,
            };
            if let Some(m) = mode {
                if o.mode.is_some_and(|old| old != m) {
                    return Err(CliError::new(
                        "only one of -genkey, -encrypt, -decrypt, -sign, -verify",
                    ));
                }
                o.mode = Some(m);
                continue;
            }
            match (n.as_str(), v) {
                ("in", Some(f)) => o.input = Some(f),
                ("out", Some(f)) => o.out = Some(f),
                ("keyfile", Some(f)) => o.keyfile = Some(f),
                ("inkey", Some(f)) => o.inkey = Some(f),
                ("keyform", Some(f)) => o.keyform = Some(Form::parse(&f)?),
                ("passin", Some(p)) => o.passin = Some(io::SecretArg::new(p)),
                ("pubin", None) => o.pubin = true,
                ("footer", Some(f)) => o.footer = Some(f),
                ("implicit", Some(i)) => o.implicit = Some(i),
                (name, _) => return Err(CliError::new(format!("unknown option: -{name}"))),
            }
        }
        Ok(o)
    }

    /// Refuses the options `mode` does not use (rather than ignoring them:
    /// a misplaced `-keyfile` or `-pubin` would otherwise go unnoticed).
    ///
    /// # Errors
    ///
    /// Option not used by `mode`.
    fn check_used(&self, mode: Mode) -> Result<(), CliError> {
        let local = matches!(mode, Mode::Encrypt | Mode::Decrypt);
        let signed = matches!(mode, Mode::Sign | Mode::Verify);
        let unused = [
            ("-in", self.input.is_some() && mode == Mode::GenKey),
            ("-keyfile", self.keyfile.is_some() && !local),
            ("-inkey", self.inkey.is_some() && !signed),
            ("-keyform", self.keyform.is_some() && !signed),
            ("-passin", self.passin.is_some() && !signed),
            ("-pubin", self.pubin && mode != Mode::Verify),
            ("-footer", self.footer.is_some() && mode == Mode::GenKey),
            ("-implicit", self.implicit.is_some() && mode == Mode::GenKey),
        ];
        match unused.iter().find(|(_, u)| *u) {
            Some((name, _)) => Err(CliError::new(format!(
                "{name} is not used with {}",
                mode.name()
            ))),
            None => Ok(()),
        }
    }
}

/// Runs `paseto`.
///
/// # Errors
///
/// Invalid options, unreadable or refused key, malformed, refused or
/// unauthentic token, write failure.
pub(crate) fn run(argv: Vec<String>) -> CliResult {
    let o = Opts::parse(argv)?;
    let mode = o.mode.ok_or_else(|| {
        CliError::new("mode required: -genkey, -encrypt, -decrypt, -sign or -verify")
    })?;
    o.check_used(mode)?;
    let footer = o.footer.as_deref().map(str::as_bytes);
    let implicit = o.implicit.as_deref().unwrap_or_default().as_bytes();
    match mode {
        Mode::GenKey => genkey(o.out.as_deref()),
        Mode::Encrypt | Mode::Decrypt => {
            let path = o
                .keyfile
                .as_deref()
                .ok_or_else(|| CliError::new("-keyfile required (v5.local key)"))?;
            let mut vault = SecretVault::new()?;
            let key = load_local_key(path, &mut vault)?;
            let r = if mode == Mode::Encrypt {
                encrypt(&vault, key, &o, footer.unwrap_or_default(), implicit)
            } else {
                decrypt(&vault, key, &o, footer, implicit)
            };
            vault.remove(key)?;
            r
        }
        Mode::Sign => sign(&o, footer.unwrap_or_default(), implicit),
        Mode::Verify => verify(&o, footer, implicit),
    }
}

/// `-genkey`: 32 random bytes written as a private file. Binary output is
/// not sent to a terminal: `-out` is required.
fn genkey(out: Option<&str>) -> CliResult {
    let out = out.ok_or_else(|| CliError::new("-genkey requires -out (raw 32-byte key)"))?;
    let mut key = crypto_core::secret::SecretBytes::zeroed(LOCAL_KEY_LEN);
    crypto_core::rand::bytes(key.expose_secret_mut())?;
    io::write_output(Some(out), key.expose_secret(), true)
}

/// Reads a `v5.local` key file (exactly 32 raw bytes) into the vault; the
/// read buffer is wiped on return.
///
/// # Errors
///
/// Unreadable file, other size.
fn load_local_key(path: &str, vault: &mut SecretVault) -> Result<SecretId<Symmetric>, CliError> {
    let raw = io::read_secret_input(Some(path))?;
    if raw.expose_secret().len() != LOCAL_KEY_LEN {
        return Err(CliError::new(format!(
            "{path}: a v5.local key is exactly {LOCAL_KEY_LEN} raw bytes \
             (opentls paseto -genkey, or openssl rand -out FILE 32)"
        )));
    }
    Ok(vault.insert_symmetric(raw.expose_secret(), Export::Never)?)
}

/// Reads a token (UTF-8, trailing whitespace such as a final newline
/// removed).
fn read_token(path: Option<&str>) -> Result<String, CliError> {
    let data = io::read_input(path)?;
    let s = String::from_utf8(data).map_err(|_| CliError::new("token is not text"))?;
    Ok(s.trim_end().to_owned())
}

/// Writes a token followed by a newline.
fn write_token(path: Option<&str>, token: &str) -> CliResult {
    io::write_parts(path, &[token.as_bytes(), b"\n"], false)
}

/// `-encrypt`.
fn encrypt(
    vault: &SecretVault,
    key: SecretId<Symmetric>,
    o: &Opts,
    footer: &[u8],
    implicit: &[u8],
) -> CliResult {
    let m = io::read_secret_input(o.input.as_deref())?;
    let token = paseto::encrypt_with_vault(vault, key, m.expose_secret(), footer, implicit)?;
    write_token(o.out.as_deref(), &token)
}

/// `-decrypt`: the payload is a secret, written as a private output.
fn decrypt(
    vault: &SecretVault,
    key: SecretId<Symmetric>,
    o: &Opts,
    footer: Option<&[u8]>,
    implicit: &[u8],
) -> CliResult {
    let token = read_token(o.input.as_deref())?;
    let opened = paseto::decrypt_with_vault(vault, key, &token, footer, implicit)?;
    io::write_output(o.out.as_deref(), opened.payload.expose_secret(), true)
}

/// Error for a key that has no PASETO version.
fn not_a_paseto_key(alg: &str) -> CliError {
    CliError::new(format!(
        "{alg} key: PASETO signs with ML-DSA-87 (v5.public) or ML-DSA-44 (v6.public) only"
    ))
}

/// `-inkey` path, required for `-sign` / `-verify`.
fn inkey(o: &Opts) -> Result<&str, CliError> {
    o.inkey
        .as_deref()
        .ok_or_else(|| CliError::new("-inkey required (ML-DSA-87 or ML-DSA-44 key)"))
}

/// `-sign`: version chosen by the key.
fn sign(o: &Opts, footer: &[u8], implicit: &[u8]) -> CliResult {
    let path = inkey(o)?;
    let mut vault = SecretVault::new()?;
    let key = crate::keys::load_private(
        path,
        o.keyform.unwrap_or(Form::Pem),
        io::secret_str(o.passin.as_ref()),
        &mut vault,
    )?;
    let sk = match key {
        PrivateKey::MlDsa(k) => paseto::SecretKey::from_ml_dsa(k).map_err(|_| {
            CliError::new(
                "ML-DSA-65 key: PASETO signs with ML-DSA-87 (v5.public) or ML-DSA-44 (v6.public) only",
            )
        })?,
        other => return Err(not_a_paseto_key(other.algorithm())),
    };
    let m = io::read_input(o.input.as_deref())?;
    let token = paseto::sign(&sk, &m, footer, implicit)?;
    write_token(o.out.as_deref(), &token)
}

/// `-verify`: public key (`-pubin`) or public part of a private key.
fn verify(o: &Opts, footer: Option<&[u8]>, implicit: &[u8]) -> CliResult {
    let path = inkey(o)?;
    let form = o.keyform.unwrap_or(Form::Pem);
    let public = if o.pubin {
        let data = io::read_input(Some(path))?;
        match form {
            Form::Pem => PublicKey::from_pem(&data)?,
            Form::Der => PublicKey::from_der(&data)?,
        }
    } else {
        let mut vault = SecretVault::new()?;
        crate::keys::load_private(path, form, io::secret_str(o.passin.as_ref()), &mut vault)?
            .public_key()
    };
    let pk = match &public {
        PublicKey::MlDsa(k) => paseto::PublicKey::from_ml_dsa(k).map_err(|_| {
            CliError::new(
                "ML-DSA-65 key: PASETO signs with ML-DSA-87 (v5.public) or ML-DSA-44 (v6.public) only",
            )
        })?,
        other => return Err(not_a_paseto_key(other.algorithm())),
    };
    let token = read_token(o.input.as_deref())?;
    let opened = paseto::verify(&pk, &token, footer, implicit)?;
    io::write_output(o.out.as_deref(), &opened.payload, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn options() {
        let o = Opts::parse(s(&["-encrypt", "-keyfile", "k", "-footer", "kid"])).unwrap();
        assert_eq!(o.mode, Some(Mode::Encrypt));
        assert!(o.check_used(Mode::Encrypt).is_ok());
        // Two modes, positional argument, unknown option.
        assert!(Opts::parse(s(&["-sign", "-verify"])).is_err());
        assert!(Opts::parse(s(&["-sign", "file"])).is_err());
        assert!(Opts::parse(s(&["-sign", "-hmac", "x"])).is_err());
        // Options foreign to the mode are refused.
        let o = Opts::parse(s(&["-sign", "-keyfile", "k"])).unwrap();
        assert!(o.check_used(Mode::Sign).is_err());
        let o = Opts::parse(s(&["-decrypt", "-pubin"])).unwrap();
        assert!(o.check_used(Mode::Decrypt).is_err());
        let o = Opts::parse(s(&["-verify", "-pubin", "-inkey", "p"])).unwrap();
        assert!(o.check_used(Mode::Verify).is_ok());
        assert!(
            !format!(
                "{:?}",
                Opts::parse(s(&["-sign", "-passin", "pass:zz"])).unwrap()
            )
            .contains("zz")
        );
    }

    /// Full round trips through files: v5.local, v5.public, v6.public;
    /// wrong key, footer and implicit assertion refused.
    #[test]
    fn round_trips() {
        let d = std::env::temp_dir().join(format!("opentls-cli-paseto-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let p = |n: &str| d.join(n).to_str().unwrap().to_owned();
        std::fs::write(p("msg"), b"payload").unwrap();
        let go = |v: &[&str]| run(s(v));

        go(&["-genkey", "-out", &p("k")]).unwrap();
        assert_eq!(std::fs::read(p("k")).unwrap().len(), 32);
        go(&[
            "-encrypt",
            "-keyfile",
            &p("k"),
            "-in",
            &p("msg"),
            "-out",
            &p("t"),
            "-footer",
            "kid",
            "-implicit",
            "ctx",
        ])
        .unwrap();
        assert!(
            std::fs::read_to_string(p("t"))
                .unwrap()
                .starts_with("v5.local.")
        );
        go(&[
            "-decrypt",
            "-keyfile",
            &p("k"),
            "-in",
            &p("t"),
            "-out",
            &p("m2"),
            "-implicit",
            "ctx",
        ])
        .unwrap();
        assert_eq!(std::fs::read(p("m2")).unwrap(), b"payload");
        assert!(
            go(&[
                "-decrypt",
                "-keyfile",
                &p("k"),
                "-in",
                &p("t"),
                "-out",
                &p("m3"),
                "-footer",
                "other",
                "-implicit",
                "ctx"
            ])
            .is_err()
        );
        assert!(
            go(&[
                "-decrypt",
                "-keyfile",
                &p("k"),
                "-in",
                &p("t"),
                "-out",
                &p("m3")
            ])
            .is_err()
        );
        go(&["-genkey", "-out", &p("k2")]).unwrap();
        assert!(
            go(&[
                "-decrypt",
                "-keyfile",
                &p("k2"),
                "-in",
                &p("t"),
                "-out",
                &p("m3"),
                "-implicit",
                "ctx"
            ])
            .is_err()
        );
        std::fs::write(p("short"), [0u8; 16]).unwrap();
        assert!(go(&["-encrypt", "-keyfile", &p("short"), "-in", &p("msg")]).is_err());

        use crypto_core::pqc::MlDsaParams;
        use formats_store::key::KeySpec;
        for (params, prefix) in [
            (MlDsaParams::MlDsa87, "v5.public."),
            (MlDsaParams::MlDsa44, "v6.public."),
        ] {
            let k = PrivateKey::generate(KeySpec::MlDsa(params)).unwrap();
            std::fs::write(p("sk.pem"), k.to_pem().unwrap().expose_secret()).unwrap();
            std::fs::write(p("pk.pem"), k.public_key().to_pem().unwrap()).unwrap();
            go(&[
                "-sign",
                "-inkey",
                &p("sk.pem"),
                "-in",
                &p("msg"),
                "-out",
                &p("st"),
            ])
            .unwrap();
            assert!(
                std::fs::read_to_string(p("st"))
                    .unwrap()
                    .starts_with(prefix)
            );
            go(&[
                "-verify",
                "-inkey",
                &p("pk.pem"),
                "-pubin",
                "-in",
                &p("st"),
                "-out",
                &p("v"),
            ])
            .unwrap();
            assert_eq!(std::fs::read(p("v")).unwrap(), b"payload");
            go(&[
                "-verify",
                "-inkey",
                &p("sk.pem"),
                "-in",
                &p("st"),
                "-out",
                &p("v"),
            ])
            .unwrap();
            assert!(
                go(&[
                    "-verify",
                    "-inkey",
                    &p("pk.pem"),
                    "-pubin",
                    "-in",
                    &p("st"),
                    "-implicit",
                    "x"
                ])
                .is_err()
            );
        }
        // Keys without a PASETO version.
        for spec in [KeySpec::MlDsa(MlDsaParams::MlDsa65), KeySpec::Ed25519] {
            let k = PrivateKey::generate(spec).unwrap();
            std::fs::write(p("bad.pem"), k.to_pem().unwrap().expose_secret()).unwrap();
            assert!(go(&["-sign", "-inkey", &p("bad.pem"), "-in", &p("msg")]).is_err());
        }
        // Prohibited token versions.
        std::fs::write(p("v4"), b"v4.local.AAAA\n").unwrap();
        let e = go(&["-decrypt", "-keyfile", &p("k"), "-in", &p("v4")]).unwrap_err();
        assert!(e.to_string().contains("prohibited"), "{e}");
        let _ = std::fs::remove_dir_all(&d);
    }
}
