//! `opentls pkcs12`: reading and creating PKCS#12 / PFX files.
//!
//! Reading (default): `-in f.p12 -passin src`, PEM output in `openssl pkcs12`
//! format (bag attributes, `subject=` / `issuer=`); `-nokeys`, `-nocerts`,
//! `-clcerts`, `-cacerts`, `-noout`; keys re-encrypted (PBES2, `-passout`)
//! unless `-noenc` / `-nodes`.
//!
//! Creation (`-export`): `-in` (PEM certificates, and the key if `-inkey` is
//! absent), `-inkey`, `-certfile`, `-name`, `-passin`, `-passout`,
//! `-nokeys`, `-keypbe` / `-certpbe` (`AES-128-CBC`, `AES-192-CBC`,
//! `AES-256-CBC` or `NONE`), `-iter`, `-macalg` (SHA-256/384/512);
//! `-pbmac1_pbkdf2` is accepted with no effect (always PBMAC1).
//!
//! `-password src` replaces `-passout` with `-export` and `-passin`
//! otherwise (as in OpenSSL); `-passin` and `-passout` naming the same
//! stream take its first and second lines.
//!
//! Intentional differences from OpenSSL (decisions.md §1.10, §1.14): 600 000
//! iterations by default, PBMAC1 MAC only (classic MAC, `-legacy` and
//! `-nomac` refused; a PFX without a MAC is not read); `localKeyID` =
//! SHA-256 of the certificate; no interactive prompt (`-passin` and
//! `-passout` mandatory, `-noenc` for an unencrypted key); `-info` not
//! supported.
//!
//! `-experimental` (decisions.md §1.36): allows FN-DSA keys and FN-DSA
//! certificates (provisional private OIDs, `formats_store::experimental`),
//! in both directions. Without it, `-export` refuses such a key (`-inkey`,
//! `-in`) or certificate (`-in`, `-certfile`), and reading refuses a PFX
//! holding one (nothing is written), as `pkey` and `x509` do.

use crate::args::{self, Form, Item};
use crate::keys::load_private_id;
use crate::{CliError, CliResult, io, pki};
use crypto_core::digest::DigestAlgorithm;
use crypto_core::vault::SecretVault;
use formats_store::pkcs5::{Cipher, Kdf, Pbes2Params, Prf};
use formats_store::pkcs12::{self, Attributes, ExportParams, MacParams, ParseOptions};
use pki_x509::X509;
use pki_x509::display::flags;

/// Recognised options (`Some(true)`: takes a value).
fn spec(name: &str) -> Option<bool> {
    match name {
        "in" | "out" | "inkey" | "certfile" | "name" | "passin" | "passout" | "password"
        | "keypbe" | "certpbe" | "iter" | "macalg" => Some(true),
        "export"
        | "nokeys"
        | "nocerts"
        | "clcerts"
        | "cacerts"
        | "noenc"
        | "nodes"
        | "noout"
        | "pbmac1_pbkdf2"
        | "nomac"
        | "legacy"
        | "info"
        | crate::experimental::OPTION => Some(false),
        _ => None,
    }
}

/// Options de `pkcs12`.
#[derive(Default)]
struct Opts {
    /// `-in`.
    input: Option<String>,
    /// `-out`.
    out: Option<String>,
    /// `-inkey`.
    inkey: Option<String>,
    /// `-certfile` (in order).
    certfiles: Vec<String>,
    /// `-name`.
    name: Option<String>,
    /// `-passin`.
    passin: Option<io::SecretArg>,
    /// `-passout`.
    passout: Option<io::SecretArg>,
    /// `-password`: replaces `-passout` with `-export`, `-passin` otherwise
    /// (as in OpenSSL).
    password: Option<io::SecretArg>,
    /// `-keypbe` (`Some(None)` : `NONE`).
    keypbe: Option<Option<Cipher>>,
    /// `-certpbe` (`Some(None)` : `NONE`).
    certpbe: Option<Option<Cipher>>,
    /// `-iter`.
    iter: Option<u64>,
    /// `-macalg`.
    macalg: Option<Prf>,
    /// `-export`.
    export: bool,
    /// `-nokeys`.
    nokeys: bool,
    /// `-nocerts`.
    nocerts: bool,
    /// `-clcerts`.
    clcerts: bool,
    /// `-cacerts`.
    cacerts: bool,
    /// `-noenc` / `-nodes`.
    noenc: bool,
    /// `-noout`.
    noout: bool,
    /// `-experimental` (FN-DSA, decisions.md §1.36).
    experimental: bool,
}

impl Opts {
    /// Enregistre l'option `-n v`.
    fn set(&mut self, n: &str, v: Option<String>) -> CliResult {
        match (n, v) {
            ("in", Some(f)) => self.input = Some(f),
            ("out", Some(f)) => self.out = Some(f),
            ("inkey", Some(f)) => self.inkey = Some(f),
            ("certfile", Some(f)) => self.certfiles.push(f),
            ("name", Some(s)) => self.name = Some(s),
            ("passin", Some(p)) => self.passin = Some(io::SecretArg::new(p)),
            ("passout", Some(p)) => self.passout = Some(io::SecretArg::new(p)),
            ("password", Some(p)) => self.password = Some(io::SecretArg::new(p)),
            ("keypbe", Some(c)) => self.keypbe = Some(pbe(&c)?),
            ("certpbe", Some(c)) => self.certpbe = Some(pbe(&c)?),
            ("iter", Some(i)) => {
                self.iter =
                    Some(i.parse().ok().filter(|n| *n >= 1).ok_or_else(|| {
                        CliError::new(format!("-iter: integer >= 1 expected: {i}"))
                    })?);
            }
            ("macalg", Some(m)) => {
                self.macalg = Some(match DigestAlgorithm::from_name(&m)? {
                    DigestAlgorithm::Sha256 => Prf::HmacSha256,
                    DigestAlgorithm::Sha384 => Prf::HmacSha384,
                    DigestAlgorithm::Sha512 => Prf::HmacSha512,
                    _ => {
                        return Err(CliError::new(format!(
                            "-macalg: {m} not supported (sha256, sha384, sha512)"
                        )));
                    }
                });
            }
            ("export", None) => self.export = true,
            ("nokeys", None) => self.nokeys = true,
            ("nocerts", None) => self.nocerts = true,
            ("clcerts", None) => self.clcerts = true,
            ("cacerts", None) => self.cacerts = true,
            ("noenc" | "nodes", None) => self.noenc = true,
            ("noout", None) => self.noout = true,
            ("pbmac1_pbkdf2", None) => {}
            (crate::experimental::OPTION, None) => self.experimental = true,
            // Policy refusals, with the `Error::Prohibited` text (cli.md §1).
            ("nomac", None) => {
                return Err(crypto_core::Error::Prohibited {
                    algorithm: "PKCS#12 without a MAC (-nomac)",
                    reason: "no integrity protection (and not read back by OpenTLS); \
                             PBMAC1 is always used",
                }
                .into());
            }
            ("legacy", None) => {
                return Err(crypto_core::Error::Prohibited {
                    algorithm: "PKCS#12 -legacy (PKCS#12 PBE with RC2 / 3DES, classic MAC)",
                    reason: "broken ciphers and key derivation (decisions.md §1.9, §1.10); \
                             use PBES2 AES and PBMAC1 (the default)",
                }
                .into());
            }
            // Not a policy refusal: the option is not implemented.
            ("info", None) => {
                return Err(CliError::new(
                    "-info not supported (OpenTLS always writes PBES2 AES and PBMAC1)",
                ));
            }
            (name, _) => return Err(CliError::new(format!("unknown option: -{name}"))),
        }
        Ok(())
    }
}

/// Cipher for `-keypbe` / `-certpbe` (`None`: `NONE`).
///
/// # Errors
///
/// Prohibited (PKCS#12 PBE, RC2, 3DES…) or unknown cipher.
fn pbe(v: &str) -> Result<Option<Cipher>, CliError> {
    match v.to_ascii_uppercase().as_str() {
        "NONE" => Ok(None),
        "AES-128-CBC" => Ok(Some(Cipher::Aes128Cbc)),
        "AES-192-CBC" => Ok(Some(Cipher::Aes192Cbc)),
        "AES-256-CBC" => Ok(Some(Cipher::Aes256Cbc)),
        _ => {
            crypto_core::policy::check_name(v)?;
            Err(CliError::new(format!(
                "PKCS#12 encryption not supported: {v} (AES-128-CBC, AES-192-CBC, \
                 AES-256-CBC or NONE)"
            )))
        }
    }
}

/// Runs `pkcs12`.
///
/// # Errors
///
/// Invalid option, unreadable file, wrong password, missing or prohibited
/// MAC, key without a matching certificate, write failure.
pub(crate) fn run(argv: Vec<String>) -> CliResult {
    let mut o = Opts::default();
    for item in args::parse(argv, spec)? {
        match item {
            Item::Pos(p) => return Err(CliError::new(format!("unexpected argument: {p}"))),
            Item::Opt(n, v) => o.set(&n, v)?,
        }
    }
    if let Some(p) = o.password.take() {
        if o.export {
            o.passout = Some(p);
        } else {
            o.passin = Some(p);
        }
    }
    let _experimental = crate::experimental::enable(o.experimental);
    if o.export { export(&o) } else { read(&o) }
}

/// `-export`: creates the PKCS#12.
///
/// # Errors
///
/// See [`run`].
fn export(o: &Opts) -> CliResult {
    if o.nocerts || o.clcerts || o.cacerts || o.noenc || o.noout {
        return Err(CliError::new(
            "-nocerts, -clcerts, -cacerts, -noenc and -noout are only used when reading",
        ));
    }
    let passout = o
        .passout
        .as_ref()
        .map(io::SecretArg::as_str)
        .ok_or_else(|| CliError::new("-export: -passout required (no interactive input)"))?;
    let mut vault = SecretVault::new()?;
    // Read as a pair: the same stream gives -passin then -passout.
    let (passin_id, passout_id) = io::password_pair(
        if o.nokeys {
            None
        } else {
            io::secret_str(o.passin.as_ref())
        },
        Some(passout),
        &mut vault,
    )?;
    let input = o.input.as_deref();
    let mut certs = match input {
        Some(p) => X509::all_from_pem(&io::read_input(Some(p))?)?,
        None => Vec::new(),
    };
    let key = if o.nokeys {
        None
    } else {
        let path =
            o.inkey.as_deref().or(input).ok_or_else(|| {
                CliError::new("-export: key expected (-inkey or -in), or -nokeys")
            })?;
        Some(
            load_private_id(Some(path), Form::Pem, passin_id, &mut vault).map_err(|e| {
                CliError::new(format!("{path}: private key unreadable or missing ({e})"))
            })?,
        )
    };
    // End-entity certificate: the key's; the others form the chain,
    // followed by those from -certfile.
    let entity = match &key {
        Some(k) => {
            let spki = k.public_key().to_der()?;
            let mut found = None;
            for (i, c) in certs.iter().enumerate() {
                if c.cert()?.spki == spki.as_slice() {
                    found = Some(i);
                    break;
                }
            }
            let i = found.ok_or_else(|| CliError::new("No certificate matches private key"))?;
            Some(certs.remove(i))
        }
        None => None,
    };
    for f in &o.certfiles {
        certs.extend(X509::all_from_pem(&io::read_input(Some(f))?)?);
    }
    // Experimental algorithms (FN-DSA, §1.36): `-experimental` only (the
    // key was checked when loaded).
    for x in entity.iter().chain(&certs) {
        check_cert(x)?;
    }
    let chain: Vec<&[u8]> = certs.iter().map(X509::der).collect();
    let mut params = ExportParams::recommended();
    if let Some(c) = o.keypbe {
        params.key_pbe = c.map(|cipher| Pbes2Params {
            cipher,
            ..Pbes2Params::recommended()
        });
    }
    if let Some(c) = o.certpbe {
        params.cert_pbe = c.map(|cipher| Pbes2Params {
            cipher,
            ..Pbes2Params::recommended()
        });
    }
    if let Some(n) = o.iter {
        for p in [&mut params.key_pbe, &mut params.cert_pbe]
            .into_iter()
            .flatten()
        {
            p.kdf = match p.kdf {
                Kdf::Pbkdf2 { prf, .. } => Kdf::Pbkdf2 { prf, iterations: n },
            };
        }
    }
    if let Some(MacParams::Pbmac1 {
        prf,
        iterations,
        salt_len,
    }) = params.mac
    {
        params.mac = Some(MacParams::Pbmac1 {
            prf: o.macalg.unwrap_or(prf),
            iterations: o.iter.unwrap_or(iterations),
            salt_len,
        });
    }
    let id = passout_id.ok_or_else(|| CliError::new("-passout required"))?;
    let pfx = vault.with_secret(id, |pw| {
        pkcs12::export(
            key.as_ref(),
            entity.as_ref().map(X509::der),
            &chain,
            o.name.as_deref(),
            pw,
            &params,
        )
    })?;
    vault.remove(id)?;
    io::write_output(o.out.as_deref(), pfx?.expose_secret(), true)
}

/// Reading: prints the PKCS#12 contents.
///
/// # Errors
///
/// See [`run`].
fn read(o: &Opts) -> CliResult {
    if o.inkey.is_some() || !o.certfiles.is_empty() || o.name.is_some() {
        return Err(CliError::new(
            "-inkey, -certfile and -name are only used with -export",
        ));
    }
    if o.keypbe.is_some() || o.certpbe.is_some() || o.iter.is_some() || o.macalg.is_some() {
        return Err(CliError::new(
            "-keypbe, -certpbe, -iter and -macalg are only used with -export",
        ));
    }
    if o.clcerts && o.cacerts {
        return Err(CliError::new(
            "-clcerts and -cacerts are mutually exclusive",
        ));
    }
    let passin = o
        .passin
        .as_ref()
        .map(io::SecretArg::as_str)
        .ok_or_else(|| CliError::new("-passin required (no interactive input)"))?;
    let encrypt_keys = !o.noout && !o.nokeys && !o.noenc;
    if encrypt_keys && o.passout.is_none() {
        return Err(CliError::new(
            "-passout (encrypted key) or -noenc (plaintext key) required",
        ));
    }
    let mut vault = SecretVault::new()?;
    // Read as a pair, before the data: the same stream gives -passin then
    // -passout.
    let (id, passout_id) = io::password_pair(
        Some(passin),
        if encrypt_keys {
            io::secret_str(o.passout.as_ref())
        } else {
            None
        },
        &mut vault,
    )?;
    let id = id.ok_or_else(|| CliError::new("-passin required"))?;
    let data = io::read_input(o.input.as_deref())?;
    let p12 = vault.with_secret(id, |pw| pkcs12::parse(&data, pw, &ParseOptions::default()))?;
    vault.remove(id)?;
    let p12 = p12.map_err(|e| match e {
        formats_store::Error::Crypto(crypto_core::Error::Prohibited { .. }) => {
            CliError::new(format!(
                "{e}\n(PFX with a classic MAC or PKCS#12 PBE: recreate it with \
             'openssl pkcs12 -export -pbmac1_pbkdf2' or 'opentls pkcs12 -export')"
            ))
        }
        other => CliError::from(other),
    })?;
    // Experimental algorithms (FN-DSA, §1.36): `-experimental` only, for
    // every key and certificate, before anything is written.
    for k in &p12.keys {
        crate::experimental::check_key(&k.key.public_key())?;
    }
    for c in &p12.certs {
        check_cert(&X509::from_der(c.der.clone())?)?;
    }
    if o.noout {
        return Ok(());
    }
    let mut out: Vec<u8> = Vec::new();
    if !o.nocerts {
        for c in &p12.certs {
            let client = c.attributes.local_key_id.is_some();
            if (o.clcerts && !client) || (o.cacerts && client) {
                continue;
            }
            bag_attributes(&mut out, &c.attributes);
            let x = X509::from_der(c.der.clone())?;
            let cert = x.cert()?;
            out.extend(pki::print_name("subject=", &cert.subject, flags::DEFAULT)?);
            out.extend(pki::print_name("issuer=", &cert.issuer, flags::DEFAULT)?);
            out.extend_from_slice(x.to_pem()?.as_bytes());
        }
    }
    // Keys: written encrypted (PBES2) unless -noenc; the output is then
    // private (0600) in every case. As in OpenSSL, `-clcerts` / `-cacerts`
    // only filter certificates: keys are dropped by `-nokeys` alone.
    let mut key_parts = Vec::new();
    if !o.nokeys {
        for k in &p12.keys {
            let mut head = Vec::new();
            bag_attributes(&mut head, &k.attributes);
            head.extend_from_slice(b"Key Attributes: <No Attributes>\n");
            let cipher = passout_id.map(|_| Cipher::Aes256Cbc);
            let enc = crate::pkey::encode_private_id(
                &k.key,
                Form::Pem,
                cipher,
                passout_id,
                &mut vault,
                false,
            )?;
            key_parts.push((head, enc));
        }
    }
    if !p12.secrets.is_empty() || !p12.crls.is_empty() {
        eprintln!(
            "pkcs12: {} secret bag(s) and {} CRL(s) not displayed",
            p12.secrets.len(),
            p12.crls.len()
        );
    }
    if let Some(id) = passout_id {
        vault.remove(id)?;
    }
    let mut parts: Vec<&[u8]> = vec![&out];
    for (head, enc) in &key_parts {
        parts.push(head);
        parts.push(enc.expose_secret());
    }
    io::write_parts(o.out.as_deref(), &parts, !key_parts.is_empty())
}

/// Refuses a certificate whose key or signature is experimental (FN-DSA)
/// without `-experimental`.
///
/// # Errors
///
/// Unreadable certificate; experimental algorithm without the opt-in.
fn check_cert(x: &X509) -> CliResult {
    let c = x.cert()?;
    crate::experimental::check_signed(c.public_key(), &c.signature_algorithm)
}

/// A bag's `Bag Attributes`, in OpenSSL format (`friendlyName` then
/// `localKeyID`); the name is written as OpenSSL does, in Latin-1.
fn bag_attributes(out: &mut Vec<u8>, a: &Attributes) {
    if a.friendly_name.is_none() && a.local_key_id.is_none() {
        out.extend_from_slice(b"Bag Attributes: <No Attributes>\n");
        return;
    }
    out.extend_from_slice(b"Bag Attributes\n");
    if let Some(n) = &a.friendly_name {
        // As OpenSSL (`OPENSSL_uni2asc`): low byte of each UTF-16 unit
        // (exact for Latin-1, truncated beyond).
        out.extend_from_slice(b"    friendlyName: ");
        out.extend(n.encode_utf16().map(|u| u.to_le_bytes()[0]));
        out.push(b'\n');
    }
    if let Some(id) = &a.local_key_id {
        out.extend_from_slice(b"    localKeyID: ");
        for b in id {
            out.extend_from_slice(format!("{b:02X} ").as_bytes());
        }
        out.push(b'\n');
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `-export` then reading back, through the command options.
    #[test]
    fn export_and_read() {
        use formats_store::key::{KeySpec, PrivateKey};
        use pki_x509::issue::CertBuilder;
        let key = PrivateKey::generate(KeySpec::Ed25519).unwrap();
        let subject = pki::parse_subject("/CN=t", "pkcs12").unwrap();
        let (not_before, not_after) =
            pki::validity(Some("20260101000000Z"), None, Some("1")).unwrap();
        let cert = CertBuilder {
            serial: vec![1],
            issuer: subject.clone(),
            subject,
            not_before,
            not_after,
            spki: key.public_key().to_der().unwrap(),
            extensions: Vec::new(),
            force_v1: false,
        }
        .sign(&key, None)
        .unwrap();
        let dir = std::env::temp_dir().join(format!("opentls-cli-p12-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = |n: &str| dir.join(n).to_str().unwrap().to_owned();
        std::fs::write(path("c.pem"), cert.to_pem().unwrap()).unwrap();
        std::fs::write(path("k.pem"), key.to_pem().unwrap().expose_secret()).unwrap();
        let args = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        run(args(&[
            "-export",
            "-in",
            &path("c.pem"),
            "-inkey",
            &path("k.pem"),
            "-name",
            "n",
            "-password",
            "pass:pw",
            "-iter",
            "2048",
            "-out",
            &path("t.p12"),
        ]))
        .unwrap();
        for (opt, key_out) in [("-clcerts", true), ("-nokeys", false)] {
            run(args(&[
                "-in",
                &path("t.p12"),
                "-password",
                "pass:pw",
                "-noenc",
                opt,
                "-out",
                &path("o.pem"),
            ]))
            .unwrap();
            let out = String::from_utf8(std::fs::read(path("o.pem")).unwrap()).unwrap();
            assert!(
                out.starts_with("Bag Attributes\n    friendlyName: n\n"),
                "{out}"
            );
            assert!(out.contains("subject=CN=t\nissuer=CN=t\n-----BEGIN CERTIFICATE-----"));
            assert_eq!(
                out.contains("-----BEGIN PRIVATE KEY-----"),
                key_out,
                "{opt}"
            );
        }
        // Wrong password, key output without -passout / -noenc.
        assert!(
            run(args(&[
                "-in",
                &path("t.p12"),
                "-passin",
                "pass:no",
                "-noout"
            ]))
            .is_err()
        );
        assert!(run(args(&["-in", &path("t.p12"), "-passin", "pass:pw"])).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pbe_names() {
        assert_eq!(pbe("NONE").unwrap(), None);
        assert_eq!(pbe("aes-128-cbc").unwrap(), Some(Cipher::Aes128Cbc));
        assert!(pbe("PBE-SHA1-3DES").is_err());
        assert!(pbe("des-ede3-cbc").is_err());
    }

    #[test]
    fn policy_refusals() {
        let mut o = Opts::default();
        for n in ["legacy", "nomac"] {
            let e = o.set(n, None).unwrap_err().to_string();
            assert!(
                e.contains("is prohibited by the OpenTLS security policy"),
                "{e}"
            );
        }
        assert!(o.set("info", None).is_err());
    }

    #[test]
    fn attributes_format() {
        let mut out = Vec::new();
        bag_attributes(
            &mut out,
            &Attributes {
                friendly_name: Some("n".into()),
                local_key_id: Some(vec![0xab, 0x01]),
            },
        );
        assert_eq!(
            out,
            b"Bag Attributes\n    friendlyName: n\n    localKeyID: AB 01 \n"
        );
        out.clear();
        bag_attributes(&mut out, &Attributes::default());
        assert_eq!(out, b"Bag Attributes: <No Attributes>\n");
        out.clear();
        bag_attributes(
            &mut out,
            &Attributes {
                friendly_name: Some("é".into()),
                local_key_id: None,
            },
        );
        assert_eq!(out, b"Bag Attributes\n    friendlyName: \xe9\n");
    }
}
