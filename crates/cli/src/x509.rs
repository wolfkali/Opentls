//! `opentls x509`: printing and converting certificates, issuing a
//! certificate from a CSR (`-req`) or from scratch (`-new`), deriving a
//! request from a certificate (`-x509toreq`).
//!
//! Printing, in option order as in OpenSSL: `-text`, `-subject`, `-issuer`,
//! `-serial`, `-startdate`, `-enddate`, `-dates`, `-fingerprint`, `-hash` /
//! `-subject_hash`, `-issuer_hash`, `-pubkey`, `-ext list`, `-nameopt`;
//! `-checkend n` (exit code 1 if the certificate expires within `n`
//! seconds).
//!
//! Issuing: `-req -in csr` signed by `-CA ca [-CAkey k]` (serial number from
//! `-set_serial`, `-CAserial f`, `-CAcreateserial`, random otherwise) or by
//! `-key k` (self-signed, public key of `k` as in OpenSSL); `-new -key k
//! -subj …`; `-days`, `-not_before`, `-not_after`, `-subj`,
//! `-copy_extensions copy`, `-clrext`, `-<digest>`; `-keyform` /
//! `-CAkeyform` (PEM or DER), `-passin` (key and CA key), `-CAform`
//! (checked, no effect: PEM then DER tried, as in OpenSSL).
//!
//! Intentional differences from OpenSSL:
//! - `-fingerprint` uses SHA-256 by default (OpenSSL: SHA-1);
//!   `-fingerprint -sha1` remains available, for display only
//!   (decisions.md §1.11, case 4);
//! - `-subject_hash_old` / `-issuer_hash_old` (MD5) are refused;
//! - no configuration file (`-extfile`, `conf` module removed, §1.12):
//!   extensions via `-addext name = value` (OpenTLS-specific option), after
//!   OpenSSL's default extensions (`subjectKeyIdentifier = hash`, RFC 7093,
//!   and `authorityKeyIdentifier` unless self-signed);
//! - re-signing an existing certificate (`-in cert -key`/`-CA`) is not
//!   supported: go through a CSR (`-req`);
//! - the `-CAserial` serial number is saved before the certificate is
//!   written, and only if issuance succeeded;
//! - `-x509toreq -key k` refuses a key that does not match the certificate
//!   (OpenSSL silently uses the key's public key).
//!
//! `-experimental` (decisions.md §1.36): allows FN-DSA (`FN-DSA-512`,
//! `FN-DSA-1024`) keys, certificates and requests, whose OIDs are
//! provisional private values (not interoperable); refused without it.

use crate::args::{self, Form, Item};
use crate::keys::{self, load_private};
use crate::{CliError, CliResult, io, pki};
use crypto_core::digest::DigestAlgorithm;
use crypto_core::vault::SecretVault;
use formats_store::der::Time;
use formats_store::key::PrivateKey;
use pki_x509::X509;
use pki_x509::certificate::Certificate;
use pki_x509::csr::{Csr, RequestBuilder};
use pki_x509::display;
use pki_x509::issue::{CertBuilder, Issuer};

/// Recognised options (`Some(true)`: takes a value).
fn spec(name: &str) -> Option<bool> {
    match name {
        "in" | "inform" | "out" | "outform" | "key" | "signkey" | "keyform" | "passin" | "CA"
        | "CAform" | "CAkey" | "CAkeyform" | "CAserial" | "set_serial" | "days" | "not_before"
        | "not_after" | "subj" | "set_subject" | "addext" | "copy_extensions" | "nameopt"
        | "ext" | "checkend" => Some(true),
        "req"
        | "new"
        | "x509toreq"
        | "noout"
        | "nocert"
        | "text"
        | "subject"
        | "issuer"
        | "serial"
        | "startdate"
        | "enddate"
        | "dates"
        | "fingerprint"
        | "hash"
        | "subject_hash"
        | "issuer_hash"
        | "pubkey"
        | "CAcreateserial"
        | "clrext"
        | "subject_hash_old"
        | "issuer_hash_old"
        | crate::experimental::OPTION => Some(false),
        n if keys::is_digest_option(n) => Some(false),
        _ => None,
    }
}

/// Default extensions of an issued certificate (those of `openssl x509`
/// without `-extfile`); `nonss`: no `authorityKeyIdentifier` in a
/// self-signed certificate.
const DEFAULT_EXTENSIONS: [(&str, &str); 2] = [
    ("subjectKeyIdentifier", "hash"),
    ("authorityKeyIdentifier", "keyid:nonss, issuer:nonss"),
];

/// Requested printing (in command-line order).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Print {
    /// `-text`.
    Text,
    /// `-subject`.
    Subject,
    /// `-issuer`.
    Issuer,
    /// `-serial`.
    Serial,
    /// `-startdate`.
    StartDate,
    /// `-enddate`.
    EndDate,
    /// `-fingerprint`.
    Fingerprint,
    /// `-hash`, `-subject_hash`.
    SubjectHash,
    /// `-issuer_hash`.
    IssuerHash,
    /// `-pubkey`.
    Pubkey,
    /// `-ext`: OIDs (content) of the extensions to print.
    Ext(Vec<Vec<u8>>),
}

/// Options de `x509`.
#[derive(Default)]
struct Opts {
    /// `-in`.
    input: Option<String>,
    /// `-inform` (PEM by default).
    inform: Option<Form>,
    /// `-out`.
    out: Option<String>,
    /// `-outform` (PEM by default).
    outform: Option<Form>,
    /// `-key` / `-signkey`.
    key: Option<String>,
    /// `-keyform`.
    keyform: Option<Form>,
    /// `-passin` (key and CA key).
    passin: Option<io::SecretArg>,
    /// `-CA`.
    ca: Option<String>,
    /// `-CAkey`.
    cakey: Option<String>,
    /// `-CAkeyform`.
    cakeyform: Option<Form>,
    /// `-CAserial`.
    caserial: Option<String>,
    /// `-CAcreateserial`.
    cacreateserial: bool,
    /// `-set_serial`.
    set_serial: Option<String>,
    /// `-days`.
    days: Option<String>,
    /// `-not_before`.
    not_before: Option<String>,
    /// `-not_after`.
    not_after: Option<String>,
    /// `-subj` / `-set_subject`.
    subj: Option<String>,
    /// `-addext` (in order).
    addext: Vec<(String, String)>,
    /// `-copy_extensions` (`None`: nothing is copied).
    copy: Option<pki_x509::issue::RequestedExtensionPolicy>,
    /// `-nameopt` flags (`None`: default).
    nameopt: Option<u32>,
    /// `-checkend` (secondes).
    checkend: Option<i64>,
    /// `-req`.
    req: bool,
    /// `-new`.
    new: bool,
    /// `-x509toreq`.
    x509toreq: bool,
    /// `-clrext`.
    clrext: bool,
    /// `-noout` / `-nocert`.
    noout: bool,
    /// Digest name (`-sha256`…), interpreted by use: signature or fingerprint
    /// (`-sha1` is allowed for the fingerprint only).
    md: Option<String>,
    /// Printing, in order.
    prints: Vec<Print>,
    /// `-experimental` (FN-DSA, decisions.md §1.36).
    experimental: bool,
}

impl Opts {
    /// Enregistre l'option `-n v`.
    fn set(&mut self, n: &str, v: Option<String>) -> Result<(), CliError> {
        match (n, v) {
            ("in", Some(f)) => self.input = Some(f),
            ("inform", Some(f)) => self.inform = Some(Form::parse(&f)?),
            ("out", Some(f)) => self.out = Some(f),
            ("outform", Some(f)) => self.outform = Some(Form::parse(&f)?),
            ("key" | "signkey", Some(f)) => self.key = Some(f),
            ("keyform", Some(f)) => self.keyform = Some(Form::parse(&f)?),
            ("passin", Some(p)) => self.passin = Some(io::SecretArg::new(p)),
            ("CA", Some(f)) => self.ca = Some(f),
            // No effect, as in OpenSSL (PEM then DER tried).
            ("CAform", Some(f)) => {
                Form::parse(&f)?;
            }
            ("CAkey", Some(f)) => self.cakey = Some(f),
            ("CAkeyform", Some(f)) => self.cakeyform = Some(Form::parse(&f)?),
            ("CAserial", Some(f)) => self.caserial = Some(f),
            ("set_serial", Some(s)) => self.set_serial = Some(s),
            ("days", Some(d)) => self.days = Some(d),
            ("not_before", Some(t)) => self.not_before = Some(t),
            ("not_after", Some(t)) => self.not_after = Some(t),
            ("subj" | "set_subject", Some(s)) => self.subj = Some(s),
            ("addext", Some(e)) => self.addext.push(pki::parse_addext(&e)?),
            ("copy_extensions", Some(c)) => self.copy = pki::copy_policy(&c)?,
            ("nameopt", Some(f)) => self.nameopt = Some(pki::nameopt(&f, self.nameopt)?),
            ("ext", Some(l)) => self.prints.push(Print::Ext(ext_list(&l)?)),
            ("checkend", Some(s)) => {
                // Negative values refused: OpenSSL 4.0 answers them
                // inconsistently (sometimes no output at all).
                self.checkend =
                    Some(s.parse().ok().filter(|n: &i64| *n >= 0).ok_or_else(|| {
                        CliError::new(format!(
                            "-checkend: non-negative number of seconds expected: {s}"
                        ))
                    })?);
            }
            ("CAcreateserial", None) => self.cacreateserial = true,
            ("req", None) => self.req = true,
            ("new", None) => self.new = true,
            ("x509toreq", None) => self.x509toreq = true,
            ("noout" | "nocert", None) => self.noout = true,
            ("clrext", None) => self.clrext = true,
            (crate::experimental::OPTION, None) => self.experimental = true,
            ("text", None) => self.prints.push(Print::Text),
            ("subject", None) => self.prints.push(Print::Subject),
            ("issuer", None) => self.prints.push(Print::Issuer),
            ("serial", None) => self.prints.push(Print::Serial),
            ("startdate", None) => self.prints.push(Print::StartDate),
            ("enddate", None) => self.prints.push(Print::EndDate),
            ("dates", None) => {
                self.prints.push(Print::StartDate);
                self.prints.push(Print::EndDate);
            }
            ("fingerprint", None) => self.prints.push(Print::Fingerprint),
            ("hash" | "subject_hash", None) => self.prints.push(Print::SubjectHash),
            ("issuer_hash", None) => self.prints.push(Print::IssuerHash),
            ("pubkey", None) => self.prints.push(Print::Pubkey),
            ("subject_hash_old" | "issuer_hash_old", None) => {
                crypto_core::policy::check_name("MD5")?;
                return Err(CliError::new(format!("-{n} refused (MD5)")));
            }
            (md, None) => {
                // Recognised name (allowed or prohibited): any rejection comes
                // at use (`-sha1` allowed for the fingerprint only).
                if !md.eq_ignore_ascii_case("sha1") {
                    DigestAlgorithm::from_name(md)?;
                }
                self.md = Some(md.to_owned());
            }
            (name, Some(_)) => return Err(CliError::new(format!("unknown option: -{name}"))),
        }
        Ok(())
    }

    /// Drapeaux de nom effectifs.
    fn nmflags(&self) -> u32 {
        pki::name_flags(self.nameopt)
    }

    /// Signature digest (`None`: the key's default).
    ///
    /// # Errors
    ///
    /// Digest prohibited for a signature (`-sha1`).
    fn signing_md(&self) -> Result<Option<DigestAlgorithm>, CliError> {
        Ok(self
            .md
            .as_deref()
            .map(DigestAlgorithm::from_name)
            .transpose()?)
    }
}

/// OIDs of the extensions in `-ext name1,name2…`.
///
/// # Errors
///
/// Unknown extension name.
fn ext_list(l: &str) -> Result<Vec<Vec<u8>>, CliError> {
    l.split(',')
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(|n| {
            formats_store::oid::from_openssl_name(n)
                .map_err(|_| CliError::new(format!("-ext: unknown extension: {n}")))
        })
        .collect()
}

/// Runs `x509`.
///
/// # Errors
///
/// Invalid option, unreadable certificate, CSR or key, policy, write
/// failure; `-checkend`: certificate expiring (no error message).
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
    let cert = if o.req || o.new {
        issue(&o, &mut vault)?
    } else {
        let data = io::read_input(o.input.as_deref())?;
        read_cert(data, o.inform)?
    };
    let c = cert.cert()?;
    let mut out = Vec::new();
    for p in &o.prints {
        print(&mut out, p, &c, &o)?;
    }
    if let Some(secs) = o.checkend {
        let limit = Time::now()?.unix().saturating_add(secs);
        let expires = c.not_after.unix() < limit;
        out.extend_from_slice(if expires {
            b"Certificate will expire\n"
        } else {
            b"Certificate will not expire\n"
        });
        io::write_output(o.out.as_deref(), &out, false)?;
        return if expires {
            Err(CliError::silent())
        } else {
            Ok(())
        };
    }
    if !o.noout {
        let form = o.outform.unwrap_or(Form::Pem);
        if o.x509toreq {
            let path = o
                .key
                .as_deref()
                .ok_or_else(|| CliError::new("-x509toreq: -key required to sign"))?;
            let key = load_private(
                path,
                o.keyform.unwrap_or(Form::Pem),
                io::secret_str(o.passin.as_ref()),
                &mut vault,
            )?;
            // OpenSSL silently builds a request for the key's public key,
            // which may not be the certificate's: refused here.
            if key.public_key().to_der()? != c.spki {
                return Err(CliError::new(
                    "-x509toreq: certificate and private key do not match",
                ));
            }
            let alg = keys::signature_algorithm(&key.public_key(), o.signing_md()?)?;
            let r = RequestBuilder {
                subject: c.subject.raw.to_vec(),
            }
            .sign(&key, Some(&alg))?;
            match form {
                Form::Pem => out.extend_from_slice(r.to_pem()?.as_bytes()),
                Form::Der => out.extend_from_slice(r.der()),
            }
        } else {
            match form {
                Form::Pem => out.extend_from_slice(cert.to_pem()?.as_bytes()),
                Form::Der => out.extend_from_slice(cert.der()),
            }
        }
    }
    if out.is_empty() && o.noout {
        return Ok(());
    }
    io::write_output(o.out.as_deref(), &out, false)
}

/// Rejects inconsistent option combinations, before reading anything.
///
/// # Errors
///
/// Combination refused.
fn check_combinations(o: &Opts) -> CliResult {
    let issuing = o.req || o.new;
    let err = |m: &str| Err(CliError::new(m));
    if o.req && o.new {
        return err("-req and -new are mutually exclusive");
    }
    if o.ca.is_some() && o.key.is_some() {
        return err("-CA and -key are mutually exclusive");
    }
    if o.x509toreq && issuing {
        return err("-x509toreq applies to a certificate read in (without -req or -new)");
    }
    if !issuing && !o.x509toreq && (o.key.is_some() || o.ca.is_some()) {
        return err("re-signing an existing certificate not supported: \
             issue from a CSR (-req)");
    }
    if !issuing
        && (!o.addext.is_empty()
            || o.set_serial.is_some()
            || o.days.is_some()
            || o.not_before.is_some()
            || o.not_after.is_some()
            || o.subj.is_some())
    {
        return err(
            "-addext, -set_serial, -days, -not_before, -not_after and -subj \
             are only used when issuing (-req or -new)",
        );
    }
    if o.copy.is_some() && !o.req {
        return err("-copy_extensions is only used with -req");
    }
    // `-clrext`, as in OpenSSL 4.0: incompatible with an extension copy
    // (`-copy_extensions copy`), whatever the order; default extensions
    // are kept; nothing to clear in `-x509toreq` (no extension copied,
    // decisions.md §1.13).
    if o.clrext && o.copy.is_some() {
        return err("Must not use -clrext together with -copy_extensions");
    }
    if o.clrext && !issuing && !o.x509toreq {
        return err("-clrext is only used when issuing (-req or -new) or with -x509toreq");
    }
    if o.new && o.ca.is_some() {
        return err("-new -CA not supported: -new produces a self-signed certificate (-key)");
    }
    if (o.caserial.is_some() || o.cacreateserial || o.cakey.is_some()) && o.ca.is_none() {
        return err("-CAkey, -CAserial and -CAcreateserial require -CA");
    }
    if issuing && o.ca.is_none() && o.key.is_none() {
        return err("issuing: -key (self-signed) or -CA required");
    }
    if issuing || o.x509toreq {
        // Signature digest refused (`-sha1`) before reading anything.
        o.signing_md()?;
    }
    if o.new && o.subj.is_none() {
        return err("-new: -subj required (no interactive input)");
    }
    Ok(())
}

/// Reads a PEM or DER certificate (`form` absent: PEM then DER, as in
/// OpenSSL).
///
/// # Errors
///
/// Unreadable certificate.
fn read_cert(data: Vec<u8>, form: Option<Form>) -> Result<X509, CliError> {
    let x = read_cert_any(data, form)?;
    let c = x.cert()?;
    crate::experimental::check_signed(c.public_key(), &c.signature_algorithm)?;
    Ok(x)
}

/// [`read_cert`] without the experimental-algorithm check.
fn read_cert_any(data: Vec<u8>, form: Option<Form>) -> Result<X509, CliError> {
    Ok(match form {
        Some(Form::Pem) => X509::from_pem(&data)?,
        Some(Form::Der) => X509::from_der(data)?,
        None => match X509::from_pem(&data) {
            Ok(c) => c,
            Err(e) => X509::from_der(data).map_err(|_| CliError::from(e))?,
        },
    })
}

/// Reads a PEM or DER CSR (`form` absent: PEM then DER).
///
/// # Errors
///
/// Unreadable CSR.
fn read_csr(data: Vec<u8>, form: Option<Form>) -> Result<Csr, CliError> {
    let csr = read_csr_any(data, form)?;
    let r = csr.request()?;
    crate::experimental::check_signed(r.public_key(), &r.signature_algorithm)?;
    Ok(csr)
}

/// [`read_csr`] without the experimental-algorithm check.
fn read_csr_any(data: Vec<u8>, form: Option<Form>) -> Result<Csr, CliError> {
    Ok(match form {
        Some(Form::Pem) => Csr::from_pem(&data)?,
        Some(Form::Der) => Csr::from_der(data)?,
        None => match Csr::from_pem(&data) {
            Ok(c) => c,
            Err(e) => Csr::from_der(data).map_err(|_| CliError::from(e))?,
        },
    })
}

/// Issues the certificate for `-req` or `-new`.
///
/// # Errors
///
/// Unreadable CSR or invalid CSR signature, CA key not matching the CA
/// certificate, refused extension, unreadable serial number.
fn issue(o: &Opts, vault: &mut SecretVault) -> Result<X509, CliError> {
    // Request: verified (proof of possession) first.
    let csr = if o.req {
        let r = read_csr(io::read_input(o.input.as_deref())?, o.inform)?;
        let rq = r.request()?;
        if rq.verify_signature().is_err() {
            return Err(CliError::new(
                "Certificate request self-signature did not match the contents",
            ));
        }
        let mut msg = b"Certificate request self-signature ok\n".to_vec();
        msg.extend(pki::print_name("subject=", &rq.subject, o.nmflags())?);
        eprint!("{}", String::from_utf8_lossy(&msg));
        Some(r)
    } else {
        None
    };
    let rq = csr.as_ref().map(Csr::request).transpose()?;
    let subject = match (&o.subj, &rq) {
        (Some(s), _) => pki::parse_subject(s, "x509")?,
        (None, Some(r)) => r.subject.raw.to_vec(),
        (None, None) => return Err(CliError::new("-subj required")),
    };
    let (not_before, not_after) = pki::validity(
        o.not_before.as_deref(),
        o.not_after.as_deref(),
        o.days.as_deref(),
    )?;
    let entries = pki::merge_extensions(&DEFAULT_EXTENSIONS, &o.addext);
    let requested = rq.as_ref().map_or(&[][..], |r| &r.extensions[..]);
    if let Some(ca_path) = &o.ca {
        // Issuance by a CA.
        let ca = read_cert(io::read_input(Some(ca_path))?, None)?;
        let ca_cert = ca.cert()?;
        let key = load_private(
            o.cakey.as_deref().unwrap_or(ca_path),
            o.cakeyform.unwrap_or(Form::Pem),
            io::secret_str(o.passin.as_ref()),
            vault,
        )?;
        if key.public_key().to_der()? != ca_cert.spki {
            return Err(CliError::new(
                "CA certificate and CA private key do not match",
            ));
        }
        let spki = rq
            .as_ref()
            .map(|r| r.spki.to_vec())
            .ok_or_else(|| CliError::new("-CA: -req required"))?;
        let (serial, serial_file) = match &o.set_serial {
            Some(s) => (pki::serial(Some(s))?, None),
            None if o.caserial.is_some() || o.cacreateserial => {
                let path = o
                    .caserial
                    .clone()
                    .unwrap_or_else(|| serial_file_name(ca_path));
                let (content, text) = next_serial(&path, o.cacreateserial)?;
                (content, Some((path, text)))
            }
            None => (pki::serial(None)?, None),
        };
        let mut b = CertBuilder {
            serial,
            issuer: ca_cert.subject.raw.to_vec(),
            subject,
            not_before,
            not_after,
            spki,
            extensions: Vec::new(),
            force_v1: false,
        };
        b.add_extensions(&entries, Issuer::Ca(&ca))?;
        if let Some(policy) = &o.copy {
            pki::report_refused(&b.apply_requested_extensions(requested, policy)?);
        }
        let alg = keys::signature_algorithm(&key.public_key(), o.signing_md()?)?;
        let cert = b.sign(&key, Some(&alg))?;
        // Serial saved before any output: never reused.
        if let Some((path, text)) = serial_file {
            io::write_output(Some(&path), text.as_bytes(), false)?;
        }
        Ok(cert)
    } else {
        // Self-signed by `-key`, whose public key is used.
        let path = o
            .key
            .as_deref()
            .ok_or_else(|| CliError::new("issuing: -key or -CA required"))?;
        let key: PrivateKey = load_private(
            path,
            o.keyform.unwrap_or(Form::Pem),
            io::secret_str(o.passin.as_ref()),
            vault,
        )?;
        let spki = key.public_key().to_der()?;
        let mut b = CertBuilder {
            serial: pki::serial(o.set_serial.as_deref())?,
            issuer: subject.clone(),
            subject,
            not_before,
            not_after,
            spki: spki.clone(),
            extensions: Vec::new(),
            force_v1: false,
        };
        b.add_extensions(&entries, Issuer::SelfIssued { issuer_spki: &spki })?;
        if let Some(policy) = &o.copy {
            pki::report_refused(&b.apply_requested_extensions(requested, policy)?);
        }
        let alg = keys::signature_algorithm(&key.public_key(), o.signing_md()?)?;
        Ok(b.sign(&key, Some(&alg))?)
    }
}

/// Default serial-number file: CA certificate file name without its
/// extension, followed by `.srl` (as in OpenSSL).
fn serial_file_name(ca: &str) -> String {
    let file_start = ca.rfind('/').map_or(0, |i| i + 1);
    let stem = match ca.rfind('.') {
        Some(i) if i > file_start => ca.get(..i).unwrap_or(ca),
        _ => ca,
    };
    format!("{stem}.srl")
}

/// Serial following the one in file `path` (created with a random serial if
/// `create` and absent): INTEGER content and text to save (uppercase hex, as
/// in OpenSSL).
///
/// # Errors
///
/// Missing file without `create`, malformed content, serial longer than
/// 20 bytes.
fn next_serial(path: &str, create: bool) -> Result<(Vec<u8>, String), CliError> {
    // Bounded read (64 MiB, like every input).
    let magnitude: Vec<u8> = match io::read_existing(path)? {
        Some(data) => {
            let text = String::from_utf8_lossy(&data);
            let hex = text.lines().next().unwrap_or("").trim();
            let bad = || CliError::new(format!("{path}: hexadecimal serial number expected"));
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(bad());
            }
            let padded = if hex.len() % 2 == 1 {
                format!("0{hex}")
            } else {
                hex.to_owned()
            };
            let mut m = padded
                .as_bytes()
                .chunks(2)
                .map(|p| {
                    core::str::from_utf8(p)
                        .ok()
                        .and_then(|s| u8::from_str_radix(s, 16).ok())
                        .ok_or_else(bad)
                })
                .collect::<Result<Vec<u8>, CliError>>()?;
            // + 1, retenue comprise.
            let mut carry = true;
            for b in m.iter_mut().rev() {
                let (x, c) = b.overflowing_add(1);
                *b = x;
                if !c {
                    carry = false;
                    break;
                }
            }
            if carry {
                m.insert(0, 1);
            }
            m
        }
        None if create => pki::serial(None)?,
        None => {
            return Err(CliError::new(format!(
                "{path}: serial number file not found (-CAcreateserial creates it)"
            )));
        }
    };
    let skip = magnitude.iter().take_while(|&&b| b == 0).count();
    let mut m: Vec<u8> = magnitude.get(skip..).unwrap_or(&[]).to_vec();
    if m.is_empty() {
        m.push(0);
    }
    if m.len() > 20 {
        return Err(CliError::new(format!(
            "{path}: serial number longer than 20 bytes (RFC 5280)"
        )));
    }
    let text: String = m.iter().map(|b| format!("{b:02X}")).collect::<String>() + "\n";
    let mut content = m;
    if content.first().is_some_and(|b| b & 0x80 != 0) {
        content.insert(0, 0);
    }
    Ok((content, text))
}

/// Appends to `out` the printing `p` of certificate `c`.
///
/// # Errors
///
/// Badly encoded name or key, digest refused for the fingerprint.
fn print(out: &mut Vec<u8>, p: &Print, c: &Certificate<'_>, o: &Opts) -> CliResult {
    match p {
        Print::Text => out.extend_from_slice(&display::x509_text(c, o.nmflags())?),
        Print::Subject => out.extend(pki::print_name("subject=", &c.subject, o.nmflags())?),
        Print::Issuer => out.extend(pki::print_name("issuer=", &c.issuer, o.nmflags())?),
        Print::Serial => out.extend_from_slice(format!("serial={}\n", c.serial_hex()).as_bytes()),
        Print::StartDate => out.extend_from_slice(
            format!("notBefore={}\n", display::time_text(c.not_before)).as_bytes(),
        ),
        Print::EndDate => out.extend_from_slice(
            format!("notAfter={}\n", display::time_text(c.not_after)).as_bytes(),
        ),
        Print::Fingerprint => {
            let (label, fp) = fingerprint(c, o.md.as_deref())?;
            let hex: Vec<String> = fp.iter().map(|b| format!("{b:02X}")).collect();
            out.extend_from_slice(format!("{label} Fingerprint={}\n", hex.join(":")).as_bytes());
        }
        Print::SubjectHash => {
            out.extend_from_slice(format!("{:08x}\n", display::name_hash(&c.subject)?).as_bytes());
        }
        Print::IssuerHash => {
            out.extend_from_slice(format!("{:08x}\n", display::name_hash(&c.issuer)?).as_bytes());
        }
        Print::Pubkey => out.extend_from_slice(c.public_key()?.to_pem()?.as_bytes()),
        Print::Ext(oids) => {
            let sel: Vec<_> = c
                .extensions
                .iter()
                .filter(|e| oids.iter().any(|x| x.as_slice() == e.oid.as_bytes()))
                .cloned()
                .collect();
            if sel.is_empty() {
                out.extend_from_slice(b"No extensions in certificate\n");
            } else {
                display::extensions_print(out, &sel, None, 0)?;
            }
        }
    }
    Ok(())
}

/// `-fingerprint` digest: SHA-256 by default; `-sha1` allowed for display
/// only.
///
/// # Errors
///
/// Unknown, prohibited or variable-output (SHAKE) digest.
fn fingerprint(c: &Certificate<'_>, md: Option<&str>) -> Result<(String, Vec<u8>), CliError> {
    match md {
        // SHA-1 : exception 1.11, cas 4 (empreinte d'affichage).
        Some(n) if n.eq_ignore_ascii_case("sha1") => {
            Ok(("sha1".to_owned(), c.fingerprint_sha1().to_vec()))
        }
        Some(n) => {
            let alg = DigestAlgorithm::from_name(n)?;
            if alg.output_len() == 0 {
                return Err(CliError::new(format!(
                    "-fingerprint: {n} without a fixed length refused"
                )));
            }
            Ok((n.to_ascii_lowercase(), c.fingerprint(alg)?))
        }
        None => Ok(("sha256".to_owned(), c.fingerprint(DigestAlgorithm::Sha256)?)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(args: &[&str]) -> Result<Opts, CliError> {
        let argv: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
        let mut o = Opts::default();
        for item in args::parse(argv, spec)? {
            match item {
                Item::Opt(n, v) => o.set(&n, v)?,
                Item::Pos(p) => return Err(CliError::new(p)),
            }
        }
        check_combinations(&o)?;
        Ok(o)
    }

    #[test]
    fn combinations() {
        let req = ["-req", "-in", "r", "-CA", "c"];
        assert!(opts(&req).is_ok());
        for clr in [
            ["-clrext", "-copy_extensions", "copy"],
            ["-copy_extensions", "copy", "-clrext"],
        ] {
            assert!(opts(&[&req[..], &clr[..]].concat()).is_err());
        }
        assert!(opts(&[&req[..], &["-copy_extensions", "none", "-clrext"][..]].concat()).is_ok());
        assert!(opts(&["-in", "c", "-clrext"]).is_err());
        assert!(opts(&["-in", "c", "-x509toreq", "-key", "k", "-clrext"]).is_ok());
        assert!(opts(&["-req", "-new", "-key", "k"]).is_err());
        assert!(opts(&["-in", "c", "-key", "k"]).is_err());
        assert!(opts(&["-in", "c", "-days", "3"]).is_err());
        assert!(opts(&["-new", "-key", "k"]).is_err());
        assert!(opts(&["-req", "-in", "r", "-CAkey", "k", "-key", "k"]).is_err());
        assert!(opts(&["-req", "-in", "r", "-key", "k", "-sha1"]).is_err());
        assert!(opts(&["-in", "c", "-fingerprint", "-sha1"]).is_ok());
        assert!(opts(&["-in", "c", "-checkend", "0"]).is_ok());
        assert!(opts(&["-in", "c", "-checkend", "-5"]).is_err());
    }

    /// Self-signed Ed25519 test certificate.
    fn self_signed() -> X509 {
        let key = PrivateKey::generate(formats_store::key::KeySpec::Ed25519).unwrap();
        let subject = pki::parse_subject("/CN=t", "x509").unwrap();
        let (not_before, not_after) =
            pki::validity(Some("20260101000000Z"), None, Some("1")).unwrap();
        CertBuilder {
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
        .unwrap()
    }

    #[test]
    fn fingerprints() {
        use crypto_core::digest::Hasher;
        let x = self_signed();
        let c = x.cert().unwrap();
        let mut h = Hasher::new(DigestAlgorithm::Sha256);
        h.update(x.der());
        let mut want = [0u8; 32];
        h.finalize_into(&mut want).unwrap();
        assert_eq!(
            fingerprint(&c, None).unwrap(),
            ("sha256".to_owned(), want.to_vec())
        );
        let (l, fp) = fingerprint(&c, Some("SHA1")).unwrap();
        assert_eq!((l.as_str(), fp.len()), ("sha1", 20));
        let (l, fp) = fingerprint(&c, Some("SHA384")).unwrap();
        assert_eq!((l.as_str(), fp.len()), ("sha384", 48));
        assert!(fingerprint(&c, Some("shake256")).is_err());
        assert!(fingerprint(&c, Some("md5")).is_err());
        let mut out = Vec::new();
        let o = opts(&["-in", "c"]).unwrap();
        print(&mut out, &Print::Serial, &c, &o).unwrap();
        print(&mut out, &Print::Subject, &c, &o).unwrap();
        print(&mut out, &Print::Ext(vec![]), &c, &o).unwrap();
        assert_eq!(
            out,
            b"serial=01\nsubject=CN=t\nNo extensions in certificate\n"
        );
    }

    #[test]
    fn serial_file_names() {
        assert_eq!(serial_file_name("ca.pem"), "ca.srl");
        assert_eq!(serial_file_name("d.ir/ca"), "d.ir/ca.srl");
        assert_eq!(serial_file_name("x/ca.crt.pem"), "x/ca.crt.srl");
    }

    #[test]
    fn serial_increment() {
        let dir = std::env::temp_dir().join(format!("opentls-srl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("s.srl");
        let p = f.to_str().unwrap();
        std::fs::write(&f, "7FFF\n").unwrap();
        assert_eq!(
            next_serial(p, false).unwrap(),
            (vec![0x00, 0x80, 0x00], "8000\n".to_owned())
        );
        std::fs::write(&f, "FF").unwrap();
        assert_eq!(next_serial(p, false).unwrap().1, "0100\n");
        std::fs::write(&f, "zz").unwrap();
        assert!(next_serial(p, false).is_err());
        std::fs::remove_file(&f).unwrap();
        assert!(next_serial(p, false).is_err());
        let (c, t) = next_serial(p, true).unwrap();
        assert!(c.len() <= 21 && t.ends_with('\n'));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
