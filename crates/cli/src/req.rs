//! `opentls req`: PKCS#10 certificate requests and self-signed certificates.
//!
//! Options: `-new`, `-newkey alg[:bits]` (with `-pkeyopt`; `-keyout f`
//! mandatory, encrypted with PBES2 AES-256 using `-passout` unless `-noenc` /
//! `-nodes`), `-key f [-keyform] [-passin]`, `-subj /C=…/CN=…`, `-x509`
//! (`-days`, `-set_serial`, `-not_before`, `-not_after`, `-addext`,
//! `-copy_extensions`), `-in f [-inform]`, `-out f [-outform]`, `-text`,
//! `-noout`, `-pubkey`, `-subject`, `-nameopt`, `-verify`, `-<digest>`;
//! `-batch`, `-quiet` and `-utf8` are accepted with no effect (never
//! interactive, `-subj` always read as UTF-8).
//!
//! Intentional differences from OpenSSL (no configuration file, removed with
//! the `conf` module, decisions.md §1.12):
//! - default `-x509` extensions: those of the `v3_ca` section of the file
//!   shipped with OpenSSL (`subjectKeyIdentifier = hash`,
//!   `authorityKeyIdentifier = keyid:nonss, issuer:nonss`,
//!   `basicConstraints = critical, CA:true`); `hash` follows RFC 7093
//!   (truncated SHA-256), `hash:sha1` on request (§1.11); an `-addext` with
//!   the same name replaces the default value in place;
//! - a CSR is built without attributes: `-addext` without `-x509` is refused
//!   (writing `extensionRequest` is not restored, decisions.md §1.13);
//! - no interactive prompt: `-subj` and `-keyout` are mandatory, the
//!   password comes from `-passout` / `-passin`.
//!
//! `-experimental` (decisions.md §1.36): allows FN-DSA (`FN-DSA-512`,
//! `FN-DSA-1024`) keys, certificates and requests, whose OIDs are
//! provisional private values (not interoperable); refused without it.

use crate::args::{self, Form, Item};
use crate::io::{SecretArg, secret_str};
use crate::keys::{self, load_private};
use crate::pki;
use crate::{CliError, CliResult};
use crypto_core::digest::DigestAlgorithm;
use crypto_core::secret::SecretBytes;
use crypto_core::vault::SecretVault;
use formats_store::key::PrivateKey;
use pki_x509::X509;
use pki_x509::csr::{Csr, RequestBuilder};
use pki_x509::display;
use pki_x509::issue::{CertBuilder, Issuer};

/// Recognised options (`Some(true)`: takes a value).
fn spec(name: &str) -> Option<bool> {
    match name {
        "in" | "inform" | "out" | "outform" | "key" | "keyform" | "passin" | "passout"
        | "newkey" | "pkeyopt" | "keyout" | "subj" | "addext" | "days" | "set_serial"
        | "not_before" | "not_after" | "nameopt" | "copy_extensions" => Some(true),
        "new"
        | "x509"
        | "text"
        | "noout"
        | "pubkey"
        | "subject"
        | "verify"
        | "noenc"
        | "nodes"
        | "batch"
        | "quiet"
        | "utf8"
        | crate::experimental::OPTION => Some(false),
        n if keys::is_digest_option(n) => Some(false),
        _ => None,
    }
}

/// Default `-x509` extensions (OpenSSL `v3_ca` section).
const DEFAULT_X509_EXTENSIONS: [(&str, &str); 3] = [
    ("subjectKeyIdentifier", "hash"),
    ("authorityKeyIdentifier", "keyid:nonss, issuer:nonss"),
    ("basicConstraints", "critical, CA:true"),
];

/// Runs `req`.
///
/// # Errors
///
/// Invalid option, unreadable key or CSR, policy, write failure.
#[allow(clippy::too_many_lines)]
pub(crate) fn run(argv: Vec<String>) -> CliResult {
    let mut o = Opts::default();
    for item in args::parse(argv, spec)? {
        match item {
            Item::Pos(p) => return Err(CliError::new(format!("unexpected argument: {p}"))),
            Item::Opt(n, v) => o.set(&n, v)?,
        }
    }
    check_combinations(&o)?;
    let _experimental = crate::experimental::enable(o.experimental);
    let mut vault = SecretVault::new()?;
    // Key: generated (`-newkey`, written to `-keyout` only at the end,
    // once everything else has succeeded) or read (`-key`).
    let mut keyout: Option<SecretBytes> = None;
    let key = match (&o.newkey, &o.key) {
        (Some(_), Some(_)) => return Err(CliError::new("-newkey and -key are mutually exclusive")),
        (Some(spec), None) => {
            let (k, enc) = new_key(&o, spec)?;
            keyout = Some(enc);
            Some(k)
        }
        (None, Some(path)) => Some(load_private(
            path,
            o.keyform,
            secret_str(o.passin.as_ref()),
            &mut vault,
        )?),
        (None, None) => None,
    };
    let generate = o.new || o.newkey.is_some() || (o.x509 && o.input.is_none());
    if generate && o.input.is_some() {
        return Err(CliError::new("-new and -in are mutually exclusive"));
    }
    if !o.x509 && !o.addext.is_empty() {
        return Err(CliError::new(
            "-addext without -x509 refused: a CSR is built without attributes \
             (extensionRequest not restored, decisions.md §1.13); extensions \
             are set by the CA at issuance (x509 -req -addext)",
        ));
    }
    // CSR read or built (except `-new -x509`, which produces none).
    let mut csr: Option<Csr> = None;
    let mut cert: Option<X509> = None;
    if generate {
        let k = key
            .as_ref()
            .ok_or_else(|| CliError::new("-new: -key or -newkey required"))?;
        let subj = o
            .subj
            .as_deref()
            .ok_or_else(|| CliError::new("-subj required (no interactive input)"))?;
        let subject = pki::parse_subject(subj, "req")?;
        if o.x509 {
            let spki = k.public_key().to_der()?;
            cert = Some(self_issued(&o, subject, spki, k, &[])?);
        } else {
            let alg = keys::signature_algorithm(&k.public_key(), o.md)?;
            csr = Some(RequestBuilder { subject }.sign(k, Some(&alg))?);
        }
    } else {
        let path = o.input.as_deref();
        let data = crate::io::read_input(path)?;
        let r = match o.inform {
            Form::Pem => Csr::from_pem(&data)?,
            Form::Der => Csr::from_der(data)?,
        };
        let parsed = r.request()?;
        crate::experimental::check_signed(parsed.public_key(), &parsed.signature_algorithm)?;
        if o.subj.is_some() && !o.x509 {
            return Err(CliError::new("-subj with -in: use -new for a new request"));
        }
        if o.x509 {
            let k = key
                .as_ref()
                .ok_or_else(|| CliError::new("-x509 -in: -key required to sign"))?;
            let rq = r.request()?;
            // Proof of possession: no certificate for a request with an
            // invalid signature (refused even without -verify).
            if rq.verify_signature().is_err() {
                return Err(CliError::new(
                    "Certificate request self-signature verify failure: certificate not issued",
                ));
            }
            let subject = match o.subj.as_deref() {
                Some(s) => pki::parse_subject(s, "req")?,
                None => rq.subject.raw.to_vec(),
            };
            cert = Some(self_issued(
                &o,
                subject,
                rq.spki.to_vec(),
                k,
                &rq.extensions,
            )?);
        }
        csr = Some(r);
    }
    // Outputs, in `openssl req` order.
    let nmflags = pki::name_flags(o.nameopt);
    if o.verify {
        let r = csr
            .as_ref()
            .ok_or_else(|| CliError::new("-verify: no request to verify"))?;
        if r.request()?.verify_signature().is_err() {
            return Err(CliError::new(
                "Certificate request self-signature verify failure",
            ));
        }
        println!("Certificate request self-signature verify OK");
    }
    let mut out = Vec::new();
    if o.pubkey {
        let spki = match (&cert, &csr) {
            (Some(c), _) => c.cert()?.public_key()?,
            (None, Some(r)) => r.request()?.public_key()?,
            (None, None) => return Err(CliError::new("-pubkey: no key")),
        };
        out.extend_from_slice(spki.to_pem()?.as_bytes());
    }
    if o.text {
        match (&cert, &csr) {
            (Some(c), _) => out.extend_from_slice(&display::x509_text(&c.cert()?, nmflags)?),
            (None, Some(r)) => out.extend_from_slice(&display::req_text(&r.request()?, nmflags)?),
            (None, None) => {}
        }
    }
    if o.subject {
        match (&cert, &csr) {
            (Some(c), _) => out.extend(pki::print_name("subject=", &c.cert()?.subject, nmflags)?),
            (None, Some(r)) => {
                out.extend(pki::print_name("subject=", &r.request()?.subject, nmflags)?);
            }
            (None, None) => {}
        }
    }
    if !o.noout {
        match (&cert, &csr, o.outform) {
            (Some(c), _, Form::Pem) => out.extend_from_slice(c.to_pem()?.as_bytes()),
            (Some(c), _, Form::Der) => out.extend_from_slice(c.der()),
            (None, Some(r), Form::Pem) => out.extend_from_slice(r.to_pem()?.as_bytes()),
            (None, Some(r), Form::Der) => out.extend_from_slice(r.der()),
            (None, None, _) => {}
        }
    }
    // `-out` first, then `-keyout`: a failure on `-out` leaves no key
    // behind (no orphan key); if `-keyout` fails, the request or
    // certificate just written is removed (it would be useless without
    // its key).
    if !(out.is_empty() && o.noout) {
        crate::io::write_output(o.out.as_deref(), &out, false)?;
    }
    if let (Some(enc), Some(path)) = (&keyout, o.keyout.as_deref())
        && let Err(e) = crate::io::write_output(Some(path), enc.expose_secret(), true)
    {
        if let Some(p) = o.out.as_deref()
            && std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file())
        {
            let _ = std::fs::remove_file(p);
        }
        return Err(e);
    }
    Ok(())
}

/// Rejects or reports option combinations that would otherwise be silently
/// ignored (OpenSSL's behaviour reproduced where it warns or errors).
///
/// # Errors
///
/// `-keyout` without `-newkey`.
fn check_combinations(o: &Opts) -> CliResult {
    if o.keyout.is_some() && o.keyout == o.out {
        return Err(CliError::new("-keyout and -out must name different files"));
    }
    if o.keyout.is_some() && o.newkey.is_none() {
        // OpenSSL re-exports the `-key` key there; OpenTLS only writes a
        // key it has just generated.
        return Err(CliError::new(
            "-keyout is only used with -newkey (to convert a key: opentls pkey)",
        ));
    }
    if !o.x509 {
        // Same warnings as OpenSSL (`-set_serial` is ignored silently, as
        // there).
        for (name, given) in [
            ("days", o.days.is_some()),
            ("not_before", o.not_before.is_some()),
            ("not_after", o.not_after.is_some()),
        ] {
            if given {
                eprintln!("Warning: Ignoring -{name} without -x509; not generating a certificate");
            }
        }
    }
    Ok(())
}

/// `req` options.
struct Opts {
    /// `-in`.
    input: Option<String>,
    /// `-inform`.
    inform: Form,
    /// `-out`.
    out: Option<String>,
    /// `-outform`.
    outform: Form,
    /// `-key`.
    key: Option<String>,
    /// `-keyform`.
    keyform: Form,
    /// `-passin`.
    passin: Option<SecretArg>,
    /// `-passout`.
    passout: Option<SecretArg>,
    /// `-newkey`.
    newkey: Option<String>,
    /// `-pkeyopt` (in order).
    pkeyopts: Vec<String>,
    /// `-keyout`.
    keyout: Option<String>,
    /// `-subj`.
    subj: Option<String>,
    /// `-addext` (in order).
    addext: Vec<(String, String)>,
    /// `-days`.
    days: Option<String>,
    /// `-set_serial`.
    set_serial: Option<String>,
    /// `-not_before`.
    not_before: Option<String>,
    /// `-not_after`.
    not_after: Option<String>,
    /// `-nameopt` flags (`None`: default).
    nameopt: Option<u32>,
    /// `-copy_extensions` (copy policy, `None`: nothing copied).
    copy: Option<pki_x509::issue::RequestedExtensionPolicy>,
    /// `-new`.
    new: bool,
    /// `-x509`.
    x509: bool,
    /// `-text`.
    text: bool,
    /// `-noout`.
    noout: bool,
    /// `-pubkey`.
    pubkey: bool,
    /// `-subject`.
    subject: bool,
    /// `-verify`.
    verify: bool,
    /// `-noenc` / `-nodes`.
    noenc: bool,
    /// Signature digest.
    md: Option<DigestAlgorithm>,
    /// `-experimental` (FN-DSA, decisions.md §1.36).
    experimental: bool,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            input: None,
            inform: Form::Pem,
            out: None,
            outform: Form::Pem,
            key: None,
            keyform: Form::Pem,
            passin: None,
            passout: None,
            newkey: None,
            pkeyopts: Vec::new(),
            keyout: None,
            subj: None,
            addext: Vec::new(),
            days: None,
            set_serial: None,
            not_before: None,
            not_after: None,
            nameopt: None,
            copy: None,
            new: false,
            x509: false,
            text: false,
            noout: false,
            pubkey: false,
            subject: false,
            verify: false,
            noenc: false,
            md: None,
            experimental: false,
        }
    }
}

impl Opts {
    /// Records option `-n v`.
    fn set(&mut self, n: &str, v: Option<String>) -> Result<(), CliError> {
        match (n, v) {
            ("in", Some(f)) => self.input = Some(f),
            ("inform", Some(f)) => self.inform = Form::parse(&f)?,
            ("out", Some(f)) => self.out = Some(f),
            ("outform", Some(f)) => self.outform = Form::parse(&f)?,
            ("key", Some(f)) => self.key = Some(f),
            ("keyform", Some(f)) => self.keyform = Form::parse(&f)?,
            ("passin", Some(p)) => self.passin = Some(SecretArg::new(p)),
            ("passout", Some(p)) => self.passout = Some(SecretArg::new(p)),
            ("newkey", Some(k)) => self.newkey = Some(k),
            ("pkeyopt", Some(k)) => self.pkeyopts.push(k),
            ("keyout", Some(f)) => self.keyout = Some(f),
            ("subj", Some(s)) => self.subj = Some(s),
            ("addext", Some(e)) => self.addext.push(pki::parse_addext(&e)?),
            ("days", Some(d)) => self.days = Some(d),
            ("set_serial", Some(s)) => self.set_serial = Some(s),
            ("not_before", Some(t)) => self.not_before = Some(t),
            ("not_after", Some(t)) => self.not_after = Some(t),
            ("nameopt", Some(f)) => self.nameopt = Some(pki::nameopt(&f, self.nameopt)?),
            ("copy_extensions", Some(c)) => self.copy = pki::copy_policy(&c)?,
            ("new", None) => self.new = true,
            ("x509", None) => self.x509 = true,
            ("text", None) => self.text = true,
            ("noout", None) => self.noout = true,
            ("pubkey", None) => self.pubkey = true,
            ("subject", None) => self.subject = true,
            ("verify", None) => self.verify = true,
            ("noenc" | "nodes", None) => self.noenc = true,
            ("batch" | "quiet" | "utf8", None) => {}
            (crate::experimental::OPTION, None) => self.experimental = true,
            (md, None) => self.md = Some(DigestAlgorithm::from_name(md)?),
            (name, Some(_)) => return Err(CliError::new(format!("unknown option: -{name}"))),
        }
        Ok(())
    }
}

/// Generates the `-newkey alg[:bits]` key and its encoding for `-keyout`
/// (encrypted PEM unless `-noenc`), written by the caller.
fn new_key(o: &Opts, spec: &str) -> Result<(PrivateKey, SecretBytes), CliError> {
    let (name, param) = match spec.split_once(':') {
        Some((n, p)) => (n, Some(p)),
        None => (spec, None),
    };
    let mut bits = None;
    let mut curve = None;
    if let Some(p) = param {
        if !name.to_ascii_lowercase().starts_with("rsa") {
            return Err(CliError::new(format!(
                "-newkey {spec}: parameters from a file not supported (use -pkeyopt)"
            )));
        }
        bits = Some(
            p.parse()
                .map_err(|_| CliError::new(format!("-newkey {spec}: size expected")))?,
        );
    }
    for opt in &o.pkeyopts {
        crate::genpkey::pkeyopt(opt, &mut bits, &mut curve)?;
    }
    if o.keyout.is_none() {
        return Err(CliError::new("-newkey: -keyout required"));
    }
    let (cipher, pass) = if o.noenc {
        (None, None)
    } else {
        let p = secret_str(o.passout.as_ref()).ok_or_else(|| {
            CliError::new("-newkey: -passout (encrypted key) or -noenc (plaintext key) required")
        })?;
        (Some(formats_store::pkcs5::Cipher::Aes256Cbc), Some(p))
    };
    let key = PrivateKey::generate(crate::genpkey::key_spec(name, bits, curve)?)?;
    let enc = crate::pkey::encode_private(&key, Form::Pem, cipher, pass, false)?;
    Ok((key, enc))
}

/// Self-issued certificate (`-x509`) for `subject` and `spki`, signed by
/// `key`; `requested`: extensions requested by the input CSR, copied
/// according to `-copy_extensions`.
fn self_issued(
    o: &Opts,
    subject: Vec<u8>,
    spki: Vec<u8>,
    key: &PrivateKey,
    requested: &[pki_x509::extension::Extension<'_>],
) -> Result<X509, CliError> {
    let (not_before, not_after) = pki::validity(
        o.not_before.as_deref(),
        o.not_after.as_deref(),
        o.days.as_deref(),
    )?;
    let issuer_spki = key.public_key().to_der()?;
    let mut b = CertBuilder {
        serial: pki::serial(o.set_serial.as_deref())?,
        issuer: subject.clone(),
        subject,
        not_before,
        not_after,
        spki,
        extensions: Vec::new(),
        force_v1: false,
    };
    let entries = pki::merge_extensions(&DEFAULT_X509_EXTENSIONS, &o.addext);
    b.add_extensions(
        &entries,
        Issuer::SelfIssued {
            issuer_spki: &issuer_spki,
        },
    )?;
    if let Some(policy) = &o.copy {
        pki::report_refused(&b.apply_requested_extensions(requested, policy)?);
    }
    let alg = keys::signature_algorithm(&key.public_key(), o.md)?;
    Ok(b.sign(key, Some(&alg))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extensions_merge_in_place() {
        let user = vec![
            ("1.2.3.4".to_owned(), "DER:05:00".to_owned()),
            ("subjectKeyIdentifier".to_owned(), "hash:sha1".to_owned()),
        ];
        let m = pki::merge_extensions(&DEFAULT_X509_EXTENSIONS, &user);
        assert_eq!(m.len(), 4);
        assert_eq!(
            m[0],
            ("subjectKeyIdentifier".to_owned(), "hash:sha1".to_owned())
        );
        assert_eq!(m[3].0, "1.2.3.4");
        assert!(pki::parse_addext("sans_egal").is_err());
    }
}
