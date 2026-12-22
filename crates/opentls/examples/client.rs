//! Client on the `opentls` API, for the `server` example.
//!
//! ```text
//! cargo run -p opentls --example client                    # CA written by the server example
//! cargo run -p opentls --example client -- ca.pem host     # your own anchors and host
//! ```
//!
//! Connects to `127.0.0.1:8443` (override with `OPENTLS_ADDR`), verifies the
//! server's chain against the CA and its name (`localhost` by default),
//! sends a message, prints the answer and the negotiated parameters, then
//! resumes the session on a second connection.

use std::io::{Read, Write};
use std::net::TcpStream;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let default_ca = std::env::temp_dir().join("opentls-example-ca.pem");
    let ca = args.first().map_or(default_ca, std::path::PathBuf::from);
    let host = args.get(1).map_or("localhost", String::as_str);
    let addr = std::env::var("OPENTLS_ADDR").unwrap_or_else(|_| "127.0.0.1:8443".to_owned());

    let config = opentls::ClientConfig::builder()
        .trust_anchors(opentls::TrustAnchors::from_pem_file(&ca)?)
        .alpn_protocols(["echo"])
        .build()?;

    let mut session = None;
    for round in 1..=2 {
        let tcp = TcpStream::connect(&addr)?;
        let mut tls = match session.take() {
            Some(s) => opentls::TlsStream::connect_with_session(&config, host, s, tcp)?,
            None => opentls::TlsStream::connect(&config, host, tcp)?,
        };
        tls.write_all(format!("hello #{round}").as_bytes())?;
        let mut answer = String::new();
        tls.read_to_string(&mut answer)?;
        let c = tls.connection();
        println!("server said: {answer:?}");
        println!(
            "  {} / {} / {}, ALPN {:?}, resumed: {}, server certificate: {}",
            c.protocol_version().map_or("?", |v| v.name()),
            c.cipher_suite().map_or("?", |s| s.name()),
            c.key_exchange_group().map_or("?", |g| g.name()),
            c.alpn_protocol().map(String::from_utf8_lossy),
            c.is_resumed(),
            c.peer_certificates()
                .first()
                .map(opentls::Certificate::subject)
                .unwrap_or_default(),
        );
        tls.shutdown()?;
        session = tls.take_sessions().pop();
    }
    Ok(())
}
