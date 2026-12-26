//! `opentls pkey`: reading, converting and printing keys.
//!
//! Options: `-in f`, `-inform PEM|DER`, `-passin src`, `-pubin`, `-out f`,
//! `-outform PEM|DER`, `-pubout`, `-traditional`, `-aes256` / `-aes128`
//! with `-passout src`, `-text`, `-text_pub`, `-noout`. A private key
//! written to a file is created with mode `0600`.
//!
//! `-experimental` (decisions.md §1.36): allows FN-DSA (`FN-DSA-512`,
//! `FN-DSA-1024`) keys, certificates and requests, whose OIDs are
//! provisional private values (not interoperable); refused without it.

use crate::args::{self, Form, Item};
use crate::io;
use crate::{CliError, CliResult};
use crypto_core::secret::SecretBytes;
use crypto_core::vault::{Password, SecretId, SecretVault};
use formats_store::key::{PrivateKey, PublicKey};
use formats_store::pkcs5::{Cipher, Pbes2Params};

/// Options reconnues.
fn spec(name: &str) -> Option<bool> {
    match name {
        "in" | "inform" | "passin" | "out" | "outform" | "passout" => Some(true),
        "pubin"
        | "pubout"
        | "traditional"
        | "text"
        | "text_pub"
        | "noout"
        | crate::experimental::OPTION => Some(false),
        n if args::cipher_option(n).is_some() => Some(false),
        _ => None,
    }
}

/// Encodes a private key (PKCS#8, or traditional form); PBES2-encrypted if
/// `cipher` is given, with the password from `pass`.
///
/// # Errors
///
/// Missing or unreadable password, encoding failure.
pub(crate) fn encode_private(
    key: &PrivateKey,
    form: Form,
    cipher: Option<Cipher>,
    pass: Option<&str>,
    traditional: bool,
) -> Result<SecretBytes, CliError> {
    let mut vault = SecretVault::new()?;
    // The password is only read if the key is encrypted.
    let id = match cipher {
        Some(_) => pass.map(|src| io::password(src, &mut vault)).transpose()?,
        None => None,
    };
    let r = encode_private_id(key, form, cipher, id, &mut vault, traditional);
    if let Some(id) = id {
        vault.remove(id)?;
    }
    r
}

/// As [`encode_private`], with the password `pass` already in `vault` (the
/// caller removes it: it may serve several keys).
///
/// # Errors
///
/// Missing password, encoding failure.
pub(crate) fn encode_private_id(
    key: &PrivateKey,
    form: Form,
    cipher: Option<Cipher>,
    pass: Option<SecretId<Password>>,
    vault: &mut SecretVault,
    traditional: bool,
) -> Result<SecretBytes, CliError> {
    if let Some(cipher) = cipher {
        if traditional {
            return Err(CliError::new(
                "encrypted -traditional refused (PEM Proc-Type/DEK-Info headers proscribed)",
            ));
        }
        let id = pass.ok_or_else(|| CliError::new("password required (-pass / -passout)"))?;
        let params = Pbes2Params {
            cipher,
            ..Pbes2Params::recommended()
        };
        let r = vault.with_secret(id, |pw| match form {
            Form::Pem => key.to_encrypted_pem(pw, &params),
            Form::Der => key.to_encrypted_der(pw, &params).map(SecretBytes::from_vec),
        })?;
        return Ok(r?);
    }
    Ok(match (form, traditional) {
        (Form::Pem, false) => key.to_pem()?,
        (Form::Pem, true) => key.to_traditional_pem()?,
        (Form::Der, _) => key.to_der()?,
    })
}

/// Key read: private, or public only.
enum Loaded {
    /// Private key.
    Private(Box<PrivateKey>),
    /// Public key (`-pubin`).
    Public(PublicKey),
}

/// Runs `pkey`.
///
/// # Errors
///
/// Unreadable or refused key, wrong password, write failure.
pub(crate) fn run(argv: Vec<String>) -> CliResult {
    let mut input: Option<String> = None;
    let mut inform = Form::Pem;
    let mut passin: Option<io::SecretArg> = None;
    let mut out: Option<String> = None;
    let mut outform = Form::Pem;
    let mut passout: Option<io::SecretArg> = None;
    let mut cipher = None;
    let (mut pubin, mut pubout, mut traditional, mut text, mut text_pub, mut noout) =
        (false, false, false, false, false, false);
    let mut experimental = false;
    for item in args::parse(argv, spec)? {
        match item {
            Item::Pos(p) => return Err(CliError::new(format!("unexpected argument: {p}"))),
            Item::Opt(n, v) => match (n.as_str(), v) {
                ("in", Some(f)) => input = Some(f),
                ("inform", Some(f)) => inform = Form::parse(&f)?,
                ("passin", Some(p)) => passin = Some(io::SecretArg::new(p)),
                ("out", Some(f)) => out = Some(f),
                ("outform", Some(f)) => outform = Form::parse(&f)?,
                ("passout", Some(p)) => passout = Some(io::SecretArg::new(p)),
                ("pubin", None) => pubin = true,
                ("pubout", None) => pubout = true,
                ("traditional", None) => traditional = true,
                ("text", None) => text = true,
                ("text_pub", None) => text_pub = true,
                ("noout", None) => noout = true,
                (crate::experimental::OPTION, None) => experimental = true,
                (c, None) => cipher = args::cipher_option(c),
                (name, Some(_)) => return Err(CliError::new(format!("unknown option: -{name}"))),
            },
        }
    }
    let _experimental = crate::experimental::enable(experimental);
    // Passwords read first (a `stdin` source then precedes the data), as
    // a pair: the same stream gives `-passin` then `-passout`.
    let mut vault = SecretVault::new()?;
    let encrypting = cipher.is_some() && !pubin && !pubout && !noout;
    let (passin_id, passout_id) = io::password_pair(
        if pubin {
            None
        } else {
            io::secret_str(passin.as_ref())
        },
        if encrypting {
            io::secret_str(passout.as_ref())
        } else {
            None
        },
        &mut vault,
    )?;
    let key = if pubin {
        let data = io::read_input(input.as_deref())?;
        let k = Loaded::Public(match inform {
            Form::Pem => PublicKey::from_pem(&data)?,
            Form::Der => PublicKey::from_der(&data)?,
        });
        if let Loaded::Public(p) = &k {
            crate::experimental::check_key(p)?;
        }
        k
    } else {
        Loaded::Private(Box::new(crate::keys::load_private_id(
            input.as_deref(),
            inform,
            passin_id,
            &mut vault,
        )?))
    };
    let public = match &key {
        Loaded::Private(k) => k.public_key(),
        Loaded::Public(p) => p.clone(),
    };
    // Parts written one after another (key, then text), with no common
    // buffer that would copy the private key.
    let mut key_out: Option<SecretBytes> = None;
    let mut private_out = false;
    if !noout {
        key_out = Some(match (&key, pubout) {
            (Loaded::Private(k), false) => {
                private_out = true;
                let r = encode_private_id(k, outform, cipher, passout_id, &mut vault, traditional);
                if let Some(id) = passout_id {
                    vault.remove(id)?;
                }
                r?
            }
            _ => SecretBytes::from_vec(match outform {
                Form::Pem => public.to_pem()?.into_bytes(),
                Form::Der => public.to_der()?,
            }),
        });
    }
    let text_out: Option<SecretBytes> = match (&key, text, text_pub) {
        (Loaded::Private(k), true, false) => {
            private_out = true;
            Some(formats_store::display::private_key_text(k, 0)?)
        }
        (_, true, _) | (_, _, true) => Some(SecretBytes::from_vec(
            formats_store::display::public_key_text(&public, 0)?.into_bytes(),
        )),
        _ => None,
    };
    let parts: Vec<&[u8]> = [key_out.as_ref(), text_out.as_ref()]
        .into_iter()
        .flatten()
        .map(SecretBytes::expose_secret)
        .collect();
    io::write_parts(out.as_deref(), &parts, private_out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use formats_store::key::KeySpec;

    #[test]
    fn encode_and_reload() {
        let key = PrivateKey::generate(KeySpec::Ed25519).unwrap();
        let der = key.to_der().unwrap();
        let dir = std::env::temp_dir().join(format!("opentls-cli-pkey-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // One encrypted round trip (600,000 PBKDF2 iterations: slow in
        // debug; the PEM form and wrong passwords are covered by cli-diff).
        let form = Form::Der;
        let enc =
            encode_private(&key, form, Some(Cipher::Aes128Cbc), Some("pass:pw"), false).unwrap();
        let f = dir.join("k");
        std::fs::write(&f, enc.expose_secret()).unwrap();
        let mut v = SecretVault::new().unwrap();
        let back =
            crate::keys::load_private(f.to_str().unwrap(), form, Some("pass:pw"), &mut v).unwrap();
        assert_eq!(back.to_der().unwrap().expose_secret(), der.expose_secret());
        // Plaintext forms; encrypted traditional and missing password refused.
        assert!(
            encode_private(&key, Form::Pem, None, None, false)
                .unwrap()
                .expose_secret()
                .starts_with(b"-----BEGIN PRIVATE KEY-----")
        );
        assert_eq!(
            encode_private(&key, Form::Der, None, None, true)
                .unwrap()
                .expose_secret(),
            der.expose_secret()
        );
        assert!(
            encode_private(
                &key,
                Form::Pem,
                Some(Cipher::Aes256Cbc),
                Some("pass:x"),
                true
            )
            .is_err()
        );
        assert!(encode_private(&key, Form::Pem, Some(Cipher::Aes256Cbc), None, false).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
