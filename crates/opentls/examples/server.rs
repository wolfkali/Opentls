//! Echo server on the `opentls` API.
//!
//! ```text
//! cargo run -p opentls --example server                       # ephemeral test PKI
//! cargo run -p opentls --example server -- chain.pem key.pem  # your own identity
//! ```
//!
//! Listens on `127.0.0.1:8443` (override with `OPENTLS_ADDR`), answers each
//! client with what it sent, prefixed by `echo: `. Without arguments it
//! creates a throw-away CA and a certificate for `localhost` at start-up
//! (nothing secret is written to disk) and writes the CA certificate to
//! `$TMPDIR/opentls-example-ca.pem` for the `client` example.

use std::io::{Read, Write};
use std::net::TcpListener;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let identity = match args.as_slice() {
        [chain, key] => opentls::Identity::from_pem_files(chain, key, None)?,
        [] => {
            let (ca_pem, identity) = test_pki::localhost()?;
            let path = std::env::temp_dir().join("opentls-example-ca.pem");
            std::fs::write(&path, ca_pem)?;
            println!("CA certificate written to {}", path.display());
            identity
        }
        _ => return Err("usage: server [chain.pem key.pem]".into()),
    };
    let config = opentls::ServerConfig::builder(identity)
        .alpn_protocols(["echo"])
        .session_tickets(true)
        .build()?;
    let addr = std::env::var("OPENTLS_ADDR").unwrap_or_else(|_| "127.0.0.1:8443".to_owned());
    let listener = TcpListener::bind(&addr)?;
    println!("listening on {addr}");
    for tcp in listener.incoming() {
        let tcp = tcp?;
        let config = config.clone();
        std::thread::spawn(move || {
            if let Err(e) = serve(&config, tcp) {
                eprintln!("connection failed: {e}");
            }
        });
    }
    Ok(())
}

/// Handshake, one message echoed, `close_notify`.
fn serve(config: &opentls::ServerConfig, tcp: std::net::TcpStream) -> opentls::Result<()> {
    let mut tls = opentls::TlsStream::accept(config, tcp)?;
    let c = tls.connection();
    println!(
        "client connected: {} / {} / {}, resumed: {}",
        c.protocol_version().map_or("?", |v| v.name()),
        c.cipher_suite().map_or("?", |s| s.name()),
        c.key_exchange_group().map_or("?", |g| g.name()),
        c.is_resumed()
    );
    let mut buf = [0u8; 4096];
    let n = tls.read(&mut buf)?;
    tls.write_all(b"echo: ")?;
    tls.write_all(buf.get(..n).unwrap_or_default())?;
    tls.shutdown()?;
    Ok(())
}

/// Throw-away PKI for the example, issued with the OpenTLS core crates
/// (certificate issuance is not part of the `opentls` API).
mod test_pki {
    use crypto_core::ec::{EcCurve, EcPrivateKey};
    use formats_store::der::Time;
    use formats_store::key::PrivateKey;
    use pki_x509::issue::{CertBuilder, Issuer};
    use pki_x509::name::{NameBuilder, StringMask};

    /// Any error of the example.
    type Error = Box<dyn std::error::Error>;

    /// Distinguished name `CN=cn`.
    fn dn(cn: &str) -> Result<Vec<u8>, Error> {
        let mut b = NameBuilder::new(StringMask::default());
        let o = formats_store::oid::from_openssl_name("CN")?;
        let oid =
            formats_store::oid::ObjectIdentifier::from_content(&o).map_err(|e| format!("{e:?}"))?;
        b.push(oid, cn, false)?;
        Ok(b.to_der()?)
    }

    /// Extensions in `-addext` form.
    fn ext(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect()
    }

    /// CA certificate (PEM) and an identity for `localhost` / `127.0.0.1`.
    pub(crate) fn localhost() -> Result<(String, opentls::Identity), Error> {
        let now = Time::now()?.unix();
        let ca_key = PrivateKey::Ec(EcPrivateKey::generate(EcCurve::P256)?);
        let ca_spki = ca_key.public_key().to_der()?;
        let mut ca = CertBuilder {
            serial: vec![1],
            issuer: dn("OpenTLS example CA")?,
            subject: dn("OpenTLS example CA")?,
            not_before: Time::from_unix(now - 60)?,
            not_after: Time::from_unix(now + 86_400)?,
            spki: ca_spki.clone(),
            extensions: Vec::new(),
            force_v1: false,
        };
        ca.add_extensions(
            &ext(&[
                ("basicConstraints", "critical,CA:TRUE"),
                ("keyUsage", "critical,keyCertSign"),
                ("subjectKeyIdentifier", "hash"),
            ]),
            Issuer::SelfIssued {
                issuer_spki: &ca_spki,
            },
        )?;
        let ca = ca.sign(&ca_key, None)?;

        let key = PrivateKey::Ec(EcPrivateKey::generate(EcCurve::P256)?);
        let mut leaf = CertBuilder {
            serial: vec![2],
            issuer: dn("OpenTLS example CA")?,
            subject: dn("localhost")?,
            not_before: Time::from_unix(now - 60)?,
            not_after: Time::from_unix(now + 86_400)?,
            spki: key.public_key().to_der()?,
            extensions: Vec::new(),
            force_v1: false,
        };
        leaf.add_extensions(
            &ext(&[
                ("basicConstraints", "critical,CA:FALSE"),
                ("keyUsage", "critical,digitalSignature"),
                ("extendedKeyUsage", "serverAuth"),
                ("subjectAltName", "DNS:localhost,IP:127.0.0.1"),
                ("authorityKeyIdentifier", "keyid"),
            ]),
            Issuer::Ca(&ca),
        )?;
        let leaf = leaf.sign(&ca_key, None)?;
        let chain = opentls::Certificate::from_der(leaf.der().to_vec())?;
        let identity = opentls::Identity::from_pkcs8_der(&[chain], key.to_der()?.expose_secret())?;
        Ok((ca.to_pem()?, identity))
    }
}
