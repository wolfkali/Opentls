# opentls

Native Rust API of OpenTLS (`docs/specs/decisions.md` §1.31): TLS 1.3 clients
and servers (hardened TLS 1.2 on explicit request), identities, trust anchors
and certificate chain verification.

A thin, semver-stable façade over the OpenTLS core crates (`tls-proto`,
`pki-x509`, `formats-store`, `crypto-core`): no protocol, PKI or cryptographic
logic of its own, no third-party dependency, `#![forbid(unsafe_code)]`, and no
core type in its public signatures. The core's fail-closed policy applies
unchanged; no option disables certificate verification.

```rust,no_run
use std::io::{Read, Write};

fn main() -> opentls::Result<()> {
    let config = opentls::ClientConfig::builder()
        .trust_anchors(opentls::TrustAnchors::from_pem_file("ca.pem")?)
        .alpn_protocols(["http/1.1"])
        .build()?;
    let tcp = std::net::TcpStream::connect("example.org:443")?;
    let mut tls = opentls::TlsStream::connect(&config, "example.org", tcp)?;
    tls.write_all(b"GET / HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n")?;
    let mut page = Vec::new();
    tls.read_to_end(&mut page)?;
    Ok(())
}
```

Examples that run against each other (the server creates a throw-away PKI at
start-up and writes only its CA certificate to `$TMPDIR`):

```text
cargo run -p opentls --example server
cargo run -p opentls --example client
```

Asynchronous use: `AsyncTlsStream` works with any runtime once its socket
implements the four-method `AsyncTransport` trait; a Tokio adapter (user code,
no dependency added here) is shown in `docs/specs/opentls-api.md` §6.

Tests: `cargo test -p opentls` (unit tests, `tests/loopback.rs`,
`tests/openssl_interop.rs`, which is skipped without `openssl` 4).
API surface, stability rules and mapping to the core: `docs/specs/opentls-api.md`.
