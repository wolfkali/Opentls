//! Ephemeral test PKI for the C and Python tests of `opentls-ffi`
//! (`scripts/opentls-ffi-tests.sh`): a CA, a server certificate for
//! `server.example` and a client certificate, with fresh P-256 keys on every
//! run (never committed). Issued through the core crates because the
//! native API has no certificate issuance yet.
//!
//! Writes into DIR: `ca.pem`, `other-ca.pem` (an unrelated CA),
//! `server.pem`, `server.key`, `server-enc.key` (PBES2, password in
//! `password.txt`), `client.pem`, `client.key`, `crl.der` (CRL of the CA
//! revoking the client certificate, reason keyCompromise) and
//! `ocsp-server.der` (OCSP response of the CA: the server certificate is
//! good). For the TLS extensions of decisions.md §1.35: `other.pem` /
//! `other.key` (server certificate for `other.example`, exported
//! authenticators), `server-dc.pem` / `server-dc.key` and `client-dc.pem` /
//! `client-dc.key` (certificates allowing delegated credentials:
//! `DelegationUsage` extension), `server-composite.pem` /
//! `server-composite.key` (composite ML-DSA-65 + ECDSA P-256 key).
//!
//! Usage: `cargo run -p opentls-ffi --example gen_test_pki -- DIR`

use crypto_core::ec::{EcCurve, EcPrivateKey};
use formats_store::der::{self, BitStringOctets, Constructed, Primitive, Raw, Tag, Time};
use formats_store::key::PrivateKey;
use formats_store::signature::SignatureAlgorithm;
use pki_x509::X509;
use pki_x509::issue::{CertBuilder, Issuer};
use pki_x509::name::{NameBuilder, StringMask};
use pki_x509::ocsp::{CertId, CertIdHash, CertStatus, ResponseBuilder, SingleResponseSpec};
use std::path::Path;

/// Error of this tool (text).
type Res<T> = Result<T, String>;

/// Turns any error into this tool's error.
trait Ctx<T> {
    /// Error as text.
    fn ctx(self) -> Res<T>;
}

impl<T, E: core::fmt::Debug> Ctx<T> for Result<T, E> {
    fn ctx(self) -> Res<T> {
        self.map_err(|e| format!("{e:?}"))
    }
}

/// Password of `server-enc.key`.
const PASSWORD: &[u8] = b"correct horse battery staple";

/// DER distinguished name `CN=cn`.
fn dn(cn: &str) -> Res<Vec<u8>> {
    let mut b = NameBuilder::new(StringMask::default());
    let o = formats_store::oid::from_openssl_name("CN").ctx().ctx()?;
    b.push(
        formats_store::oid::ObjectIdentifier::from_content(&o).ctx()?,
        cn,
        false,
    )
    .ctx()?;
    b.to_der().ctx()
}

/// Extension list in `CertBuilder::add_extensions` form.
fn entries(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
        .collect()
}

/// Fresh P-256 key.
fn p256() -> Res<PrivateKey> {
    Ok(PrivateKey::Ec(EcPrivateKey::generate(EcCurve::P256).ctx()?))
}

/// Self-signed CA named `name`, with its key.
fn ca(name: &str) -> Res<(X509, PrivateKey)> {
    let key = p256().ctx()?;
    let spki = key.public_key().to_der().ctx()?;
    let now = Time::now().ctx()?.unix();
    let mut b = CertBuilder {
        serial: vec![1],
        issuer: dn(name).ctx()?,
        subject: dn(name).ctx()?,
        not_before: Time::from_unix(now - 3600).ctx()?,
        not_after: Time::from_unix(now + 86_400).ctx()?,
        spki: spki.clone(),
        extensions: Vec::new(),
        force_v1: false,
    };
    b.add_extensions(
        &entries(&[
            ("basicConstraints", "critical,CA:TRUE"),
            ("keyUsage", "critical,keyCertSign,cRLSign"),
            ("subjectKeyIdentifier", "hash"),
        ]),
        Issuer::SelfIssued { issuer_spki: &spki },
    )
    .ctx()?;
    let cert = b.sign(&key, None).ctx()?;
    Ok((cert, key))
}

/// End entity `cn` for `san`, usage `eku`, issued by `ca`.
fn issue(
    ca: &(X509, PrivateKey),
    cn: &str,
    san: &str,
    eku: &str,
    serial: u8,
) -> Res<(X509, PrivateKey)> {
    issue_with(ca, cn, san, eku, serial, p256().ctx()?, &[])
}

/// As [`issue`], for `key`, with the `extra` extensions.
fn issue_with(
    ca: &(X509, PrivateKey),
    cn: &str,
    san: &str,
    eku: &str,
    serial: u8,
    key: PrivateKey,
    extra: &[(&str, &str)],
) -> Res<(X509, PrivateKey)> {
    let now = Time::now().ctx()?.unix();
    let issuer = ca.0.cert().ctx()?.subject.raw.to_vec();
    let mut b = CertBuilder {
        serial: vec![serial],
        issuer,
        subject: dn(cn).ctx()?,
        not_before: Time::from_unix(now - 60).ctx()?,
        not_after: Time::from_unix(now + 86_400).ctx()?,
        spki: key.public_key().to_der().ctx()?,
        extensions: Vec::new(),
        force_v1: false,
    };
    b.add_extensions(
        &entries(&[
            ("basicConstraints", "critical,CA:FALSE"),
            ("keyUsage", "critical,digitalSignature"),
            ("extendedKeyUsage", eku),
            ("subjectAltName", san),
            ("authorityKeyIdentifier", "keyid"),
        ])
        .into_iter()
        .chain(entries(extra))
        .collect::<Vec<_>>(),
        Issuer::Ca(&ca.0),
    )
    .ctx()?;
    let cert = b.sign(&ca.1, None).ctx()?;
    Ok((cert, key))
}

/// DER SEQUENCE of already encoded elements.
fn seq(items: &[&[u8]]) -> Res<Vec<u8>> {
    let raws: Vec<Raw<'_>> = items.iter().map(|i| Raw(i)).collect();
    let dyns: Vec<&dyn der::Encode> = raws.iter().map(|r| r as &dyn der::Encode).collect();
    der::to_vec(&Constructed {
        tag: Tag::SEQUENCE,
        items: &dyns,
    })
    .ctx()
}

/// DER INTEGER with content `c`.
fn int(c: &[u8]) -> Res<Vec<u8>> {
    der::to_vec(&Primitive {
        tag: Tag::INTEGER,
        content: c,
    })
    .ctx()
}

/// CRL v2 of `ca` (valid from an hour ago to tomorrow) revoking `serial`
/// with reason keyCompromise.
fn crl(ca: &(X509, PrivateKey), serial: u8) -> Res<Vec<u8>> {
    let alg = SignatureAlgorithm::default_for(&ca.1.public_key()).ctx()?;
    let alg_der = alg.to_der().ctx()?;
    let now = Time::now().ctx()?.unix();
    let time =
        |s: i64| -> Res<Vec<u8>> { der::to_vec(&Time::from_unix(s).ctx()?.encode_rfc5280()).ctx() };
    // Extension list with one reasonCode = keyCompromise (1).
    let reason = [
        0x30, 0x0A, 0x06, 0x03, 0x55, 0x1D, 0x15, 0x04, 0x03, 0x0A, 0x01, 0x01,
    ];
    let entry = seq(&[&int(&[serial])?, &time(now - 120)?, &seq(&[&reason[..]])?])?;
    let tbs = seq(&[
        &int(&[1])?,
        &alg_der,
        ca.0.cert().ctx()?.subject.raw,
        &time(now - 3600)?,
        &time(now + 86_400)?,
        &seq(&[&entry])?,
    ])?;
    let sig = ca.1.sign(&alg, &tbs).ctx()?;
    der::to_vec(&Constructed {
        tag: Tag::SEQUENCE,
        items: &[&Raw(&tbs), &Raw(&alg_der), &BitStringOctets(&sig)],
    })
    .ctx()
}

/// OCSP response of `ca` itself saying `subject` is good.
fn ocsp_good(ca: &(X509, PrivateKey), subject: &X509) -> Res<Vec<u8>> {
    let now = Time::now().ctx()?.unix();
    let id = CertId::new(
        CertIdHash::DEFAULT,
        &subject.cert().ctx()?,
        &ca.0.cert().ctx()?,
    )
    .ctx()?;
    let b = ResponseBuilder {
        responses: vec![SingleResponseSpec {
            cert_id: id,
            status: CertStatus::Good,
            this_update: Time::from_unix(now - 60).ctx()?,
            next_update: Some(Time::from_unix(now + 86_400).ctx()?),
            extensions: Vec::new(),
        }],
        ..ResponseBuilder::default()
    };
    Ok(b.sign(&ca.1, &ca.0, None).ctx()?.der().to_vec())
}

/// Writes `data` to `dir/name`.
fn write(dir: &Path, name: &str, data: &[u8]) -> Res<()> {
    std::fs::write(dir.join(name), data).ctx()?;
    Ok(())
}

fn main() -> Res<()> {
    let dir = std::env::args().nth(1).ok_or("usage: gen_test_pki DIR")?;
    let dir = Path::new(&dir);
    std::fs::create_dir_all(dir).ctx()?;
    let root = ca("OpenTLS FFI Test CA").ctx()?;
    let other = ca("Unrelated CA").ctx()?;
    write(dir, "ca.pem", root.0.to_pem().ctx()?.as_bytes()).ctx()?;
    write(dir, "other-ca.pem", other.0.to_pem().ctx()?.as_bytes()).ctx()?;
    let server = issue(
        &root,
        "server.example",
        "DNS:server.example",
        "serverAuth",
        2,
    )
    .ctx()?;
    write(dir, "server.pem", server.0.to_pem().ctx()?.as_bytes()).ctx()?;
    write(dir, "server.key", server.1.to_pem().ctx()?.expose_secret()).ctx()?;
    let params = formats_store::pkcs5::Pbes2Params::openssl_default();
    let enc = server.1.to_encrypted_pem(PASSWORD, &params).ctx()?;
    write(dir, "server-enc.key", enc.expose_secret()).ctx()?;
    write(dir, "password.txt", PASSWORD).ctx()?;
    let client = issue(
        &root,
        "client.example",
        "DNS:client.example",
        "clientAuth",
        3,
    )
    .ctx()?;
    write(dir, "client.pem", client.0.to_pem().ctx()?.as_bytes()).ctx()?;
    write(dir, "client.key", client.1.to_pem().ctx()?.expose_secret()).ctx()?;
    write(dir, "crl.der", &crl(&root, 3)?)?;
    write(dir, "ocsp-server.der", &ocsp_good(&root, &server.0)?)?;
    // TLS extensions (decisions.md §1.35).
    let delegation = [("1.3.6.1.4.1.44363.44", "DER:0500")];
    let entities = [
        (
            "other",
            "DNS:other.example",
            "serverAuth",
            p256().ctx()?,
            &[][..],
        ),
        (
            "server-dc",
            "DNS:server.example",
            "serverAuth",
            p256().ctx()?,
            &delegation[..],
        ),
        (
            "client-dc",
            "DNS:client.example",
            "clientAuth",
            p256().ctx()?,
            &delegation[..],
        ),
        (
            "server-composite",
            "DNS:server.example",
            "serverAuth",
            PrivateKey::generate(formats_store::key::KeySpec::CompositeMlDsa(
                crypto_core::pqc::CompositeMlDsaParams::MlDsa65EcdsaP256,
            ))
            .ctx()?,
            &[][..],
        ),
    ];
    for (serial, (name, san, eku, key, extra)) in (10u8..).zip(entities) {
        let (cert, key) = issue_with(&root, name, san, eku, serial, key, extra)?;
        write(dir, &format!("{name}.pem"), cert.to_pem().ctx()?.as_bytes())?;
        write(
            dir,
            &format!("{name}.key"),
            key.to_pem().ctx()?.expose_secret(),
        )?;
    }
    Ok(())
}
