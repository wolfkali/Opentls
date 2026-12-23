# Specification — `opentls` (native Rust API)

The `opentls` crate (`crates/opentls`) is the second product built on the
OpenTLS core, next to the C ABI of `compat-openssl` (`decisions.md` §1.31). It
is an idiomatic Rust façade with strong types, one error type and a semver
stability promise. It is distributed as a Cargo crate; the `.rpm` / `.deb`
packages keep carrying the C libraries only.

## 1. Rules

- **Thin façade.** No protocol, PKI or cryptographic logic: every operation
  forwards to `tls-proto`, `pki-x509`, `formats-store` or `crypto-core`. The
  only checks of its own are argument checks. Consistency checks live in the
  core: an identity's private key must be the end-entity certificate's
  (`tls_proto::sign::CertifiedKey::new`, family and public value, as
  OpenSSL's `X509_check_private_key`; `tls_proto::Error::KeyMismatch`), and
  certificate refusals carry a typed reason (`tls_proto::Error::Certificate`
  with `tls_proto::CertificateError`) that the façade translates without
  looking at message texts.
- **Dependencies.** The four core crates only; never `compat-openssl` nor
  `cli` (CLAUDE.md §0.1); no third-party crate (§1.3).
- **Hygiene.** `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, workspace
  lints (no `unwrap` / `expect` / `panic` / unchecked indexing in production
  code). Secrets stay in core structures that wipe them; no public type
  prints key material in `Debug`.
- **Policy is the core's.** TLS 1.3 by default; hardened TLS 1.2 only through
  `ProtocolVersions::Tls13AndHardenedTls12`; blacklist (CLAUDE.md §0.2)
  unchanged; the peer chain is always verified with the RFC 9525 host name
  rules. There is no option that disables or relaxes verification.

## 2. Stability

- Semver on the crate version. A public item is removed or changed only in a
  major release.
- **No internal type in public signatures**: parameters, return values,
  public fields, trait bounds and trait implementations use the façade's own
  types or `std` types only. Conversions to and from core types are private
  (`pub(crate)` constructors, the private `Facade` result adapter, private
  wrapper types implementing the core stream traits). The core crates can
  therefore change freely.
- Public enums that may grow are `#[non_exhaustive]`: `ErrorKind`,
  `CertificateError`, `ProtocolVersion`, `ProtocolVersions`, `CipherSuite`,
  `KeyExchangeGroup`, `ClientAuth`, `EarlyDataStatus`, `EchStatus`.
  `Connection` (client or server) is exhaustive.
- Builders: setters never fail; `build()` validates everything and reports
  the first problem as `ErrorKind::Config`. New settings are added as new
  builder methods with conservative defaults (existing programs keep their
  behaviour).
- Error messages are informative text, not part of the API; programs match
  on `Error::kind()`, `Error::certificate_error()` and `Error::alert()`.

## 3. Surface (first version)

| Item | Purpose | Core mapping |
| :--- | :--- | :--- |
| `Error`, `ErrorKind`, `CertificateError`, `Result` | single error type; categories `Io`, `Protocol`, `AlertReceived`, `Certificate(reason)`, `Prohibited`, `Config`, `InvalidInput`, `Decryption`, `Crypto`, `Closed`; `alert()` gives the TLS alert code; `From<std::io::Error>` restores the category of TLS errors returned through `Read` / `Write` | `tls_proto::Error`, `formats_store::Error`, `pki_x509::Error` (private conversions) |
| `Certificate` | DER certificate: `from_der`, `from_pem`, `all_from_pem`, `der`, `to_pem`, `subject`, `issuer` (RFC 2253), `serial_hex`, `not_before`, `not_after` | `pki_x509::X509`, `pki_x509::display` |
| `TrustAnchors` | `new`, `from_pem`, `from_pem_file`, `add_pem`, `add`, `len`, `is_empty`, `certificates` | `pki_x509::verify::TrustStore` |
| `SharedTrustAnchors` | hot-reloadable anchors shared by configurations: `new(anchors)`, `replace(anchors)`, `current()`; each handshake that starts after `replace` verifies against the new set, connections already verified are unaffected, a ticket verified under replaced anchors is not resumed | `tls_proto::verify::SharedTrustStore`, `WebPkiVerifier::with_shared_store` |
| `Identity` | chain + private key: `from_pem`, `from_pem_with_password` (PBES2 `ENCRYPTED PRIVATE KEY`), `from_pem_files`, `from_pkcs8_der`, `from_encrypted_pkcs8_der`, `certificates` | `formats_store::key::PrivateKey`, `tls_proto::sign::{LocalSigningKey, CertifiedKey}` |
| `ClientConfig::builder()` | `trust_anchors` or `shared_trust_anchors` (one required), `alpn_protocols`, `client_identity`, `protocol_versions`, `key_exchange_groups`, `ech_config_list`, `enable_early_data`, `request_ocsp_stapling`, `max_fragment_length` (RFC 6066 §4), `build` | `tls_proto::config::ClientConfig`, `tls_proto::verify::WebPkiVerifier` |
| `ServerConfig::builder(identity)` | `add_sni_identity(name, identity)`, `alpn_protocols`, `client_auth(ClientAuth::{Required, Optional, RequiredShared, OptionalShared})`, `session_tickets(bool)` (on by default), `early_data(max)`, `protocol_versions`, `key_exchange_groups`, `ech_keys`, `build` | `tls_proto::config::ServerConfig`, `SingleCert` or a private `ResolvesServerCert` (SNI lookup), `AeadTicketer` (rotating key, 2 h), `StrikeRegister` |
| `EchKey` | `generate`, `from_pem` (`openssl ech` format), `config_list` | `tls_proto::ech::EchKey` |
| `ProtocolVersions`, `ProtocolVersion`, `CipherSuite`, `KeyExchangeGroup` | parameters, with names and IANA code points | `tls_proto::suites`, `tls_proto::kx` |
| `MaxFragmentLength` | `Bytes512`, `Bytes1024`, `Bytes2048`, `Bytes4096`, `bytes()`: record plaintext limit requested by a client (`ClientConfigBuilder::max_fragment_length`), reported by `max_fragment_length()` on both connections once the server accepted it (a server always does, unless the client also sent `record_size_limit`) | `tls_proto::config::MaxFragmentLength` |
| `ClientConnection`, `ServerConnection` | I/O-free connections: `read_tls`, `process`, `take_tls` / `write_tls`, `send`, `recv`, `close`, `key_update`, negotiated version / suite / group / ALPN / `max_fragment_length`, `peer_certificates`, `is_resumed`, `export_keying_material`; client: `new`, `resume`, `take_sessions`, `write_early_data`, `ech_status`; server: `server_name`, `read_early_data` | `tls_proto::client`, `tls_proto::server` |
| `Session` | opaque resumable session (secret, wiped on drop) | `tls_proto::ticket::StoredSession` |
| `Connection` | either side, as held by the streams | — |
| `TlsStream<T: Read + Write>` | blocking: `connect`, `connect_with_session`, `accept`, `handshake_with`, `Read` / `Write`, `shutdown`, `connection`, `take_sessions`, `into_parts` | `tls_proto::stream::Stream` |
| `AsyncTlsStream<T: AsyncTransport>`, `AsyncTransport` | `Poll`-based stream without executor dependency: `connect`, `accept`, `poll_*` and `async fn handshake / read / write_all / shutdown` | `tls_proto::stream::{AsyncStream, AsyncTransport}` through a private adapter |
| `verify::verify_server_chain`, `verify::verify_client_chain`, `VerifiedChain` | RFC 5280 path validation for the TLS server / client usage, RFC 9525 host check, optional verification time | `pki_x509::verify`, `pki_x509::hostname` |

Defaults (from the core): TLS 1.3 only; groups `X25519MLKEM768`,
`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519`, `secp256r1`,
`secp384r1`, `X448` with key shares for `X25519MLKEM768` and `X25519`; the
three TLS 1.3 AEAD suites (the six hardened TLS 1.2 suites when TLS 1.2 is
enabled); GREASE; no 0-RTT, no ECH. With a custom group list the client
sends a key share for the first group, plus one for the first classical
group when the first is post-quantum.

One façade default differs from the core's: **a server issues session
tickets** (two per full handshake, key rotating every 2 hours) unless
`session_tickets(false)` is set. The core's own default (no tickets) and
the C ABI (`SSL_OP_NO_TICKET` semantics of OpenSSL) are unchanged. Clients
resume only when the application passes a `Session` back, so the default
costs nothing to programs that never resume.

### 3.1 Server identities chosen by SNI

`ServerConfig::builder(default).add_sni_identity(name, identity)` serves
`identity` to clients whose SNI is `name`; any other client (other name, no
SNI) gets `default`. `name` is an exact DNS name (ASCII case ignored) or a
wildcard `*.example.com` standing for exactly one label. Resolution is a
lookup only: the exact entry, then the `*.` entry of the parent domain; an
identity whose signature schemes the client does not accept falls back to
the default. `build()` checks with `pki-x509`'s RFC 9525 matching
(`hostname::check_dns`) that each identity's certificate covers its name;
the client still verifies the served certificate as usual.

### 3.2 Hot-reloadable trust anchors

`SharedTrustAnchors` wraps the core's `SharedTrustStore` (decisions.md
§1.22). Clones share one store; `replace` swaps it atomically (the lock is
never held during a verification). Usable by
`ClientConfigBuilder::shared_trust_anchors` and by
`ClientAuth::RequiredShared` / `OptionalShared` on the server. The
authorities named in a server's `CertificateRequest` are taken from the
anchors current when the configuration is built. `build()` refuses shared
anchors that are empty at that time; a later `replace` with an empty set is
allowed (every peer is then refused until the next replacement).

### 3.3 Typed certificate errors

`ErrorKind::Certificate(CertificateError)` comes from the core's typed
reason (`tls_proto::CertificateError`: `UnknownIssuer`, `Expired`,
`Revoked`, `NameMismatch`, `BadUsage`, `BadStatusResponse`, `Required`,
`DaneMismatch`, `Invalid`). The alert is unchanged (an RFC 9525 name mismatch is still
`bad_certificate`, 42). Refusals that the core does not type (custom
verifiers, alerts chosen by the peer) are categorised by alert, never by
message text.

### 3.4 Raw public keys (RFC 7250)

Promoted under §1.31 because OpenSSL has the same feature (decisions.md
§1.30 note). TLS 1.3 only. `RawPublicKey` (canonical DER
`SubjectPublicKeyInfo`: `from_der`, `from_pem`, `der`, `to_pem`);
key-only identities `Identity::from_key_pem` / `from_key_pkcs8_der`,
`Identity::raw_public_key`, `Identity::has_certificate`. Client:
`ClientConfigBuilder::trusted_raw_public_keys` (alone: only these keys are
accepted and no anchors are needed; with anchors: raw key preferred, X.509
chain still verified as usual); a key-only `client_identity` is presented
as a raw key. Server: `ServerConfig::builder_raw_public_key(identity)`
(key-only identity, or a certified one whose chain still serves clients
that do not accept raw keys; `ServerConfig::builder` refuses a key-only
identity), `ClientAuth::RequiredRawPublicKeys` / `OptionalRawPublicKeys`.
Connections: `peer_raw_public_key`, `server_certificate_type`,
`client_certificate_type` (`CertificateType::{X509, RawPublicKey}`,
non-exhaustive). Refusal: `CertificateError::UntrustedRawPublicKey`. A raw
key carries no name: it is trusted for any server name. Validation:
`tests/raw_public_keys.rs`.

### 3.5 DANE / TLSA (RFC 6698, RFC 7671)

decisions.md §1.32. `TlsaRecord` (`new(usage, selector, mtype, data)`,
`from_rdata` returning `Ok(None)` for an unusable record so callers ignore
it as RFC 7671 §4 requires, `to_rdata`, accessors) with the façade's own
non-exhaustive enums `TlsaUsage`, `TlsaSelector`, `TlsaMatchingType`
(Full, SHA2-256, SHA2-512). Records are given per connection:
`ClientConnection::with_dane(config, server_name, &records)` (records come
from a DNSSEC-validated lookup done by the application: no DNS in the
library); the configuration's trust anchors still serve PKIX usages, and
none are needed for DANE-TA / DANE-EE. DANE-EE(3) skips the name check
(RFC 7671 §5.1); resumption is off for such connections. Refusal:
`CertificateError::DaneMismatch`. Validation: `tests/loopback.rs`
(`dane_tlsa_records_per_connection`).

### 3.6 Certificate Transparency (RFC 6962)

Promoted by decisions.md §1.32, no network access. `CtLog`
(`from_spki_der`, `from_openssl_log_list` for an OpenSSL `ct_log_list.cnf`
text, refused if any entry is invalid; `with_validity`, `name`, `log_id`);
keys ECDSA P-256 or RSA ≥ 2048 only. Client:
`ClientConfigBuilder::certificate_transparency(CtPolicy { logs, min_scts })`
requests SCTs and requires at least `min_scts` valid SCTs from distinct
logs (TLS extension, stapled OCSP response, certificate extension); refusal
`CertificateError::CertificateTransparency`. Off by default.
`ClientConnection::peer_signed_certificate_timestamps()` lists every SCT
seen (`SignedCertificateTimestamp`: `log_id`, `log_name`, `timestamp`,
`source`: `SctSource`, `status`: `SctStatus`, both non-exhaustive). Server:
`Identity::with_signed_certificate_timestamps(list)` sends a serialized SCT
list to clients that ask. Validation: `tests/ct.rs`.

## 4. Not exposed yet (existing in the core)

Kept out of the first version to stay small; each can be added without a
new decision since the core already implements it: CRLs in verification,
custom certificate verifiers and signing keys
(HSM, deferred operations), external PSKs, post-handshake client
authentication, OCSP stapling on the server side, key log, record size
limit, cipher suite selection, DTLS and the QUIC-TLS interface. A system
trust store loader does not exist in the core; the C ABI's default paths are
`compat-openssl` behaviour.

## 5. Promotion of features that need a new API

As decided in §1.31: a feature that needs a new API (Exported
Authenticators RFC 9261, Raw Public Keys RFC 7250 (done, §3.4), certificate compression
RFC 8879, Delegated Credentials RFC 9345, LMS / XMSS, DANE / TLSA without I/O (done, §3.5),
Certificate Transparency (done, §3.6), batch APIs, named validation profiles) is promoted
by its own entry in `decisions.md`, implemented in the core crate that owns
it, then exposed **first** in `opentls` (new builder method or type, the
façade's own types only). It reaches the C ABI only if OpenSSL has the same
API, with OpenSSL's names and semantics. Exclusions recorded earlier (public
HPKE §1.12, CMS §1.12, QUIC transport and HTTP/3 §1.21) are not lifted by the
crate.

## 6. Asynchronous runtimes (Tokio example)

`AsyncTlsStream` depends on no executor: a runtime's socket is adapted by
implementing `AsyncTransport` in user code. With Tokio (a dependency of the
application, not of `opentls`), a newtype is needed because of the orphan
rule:

```rust,ignore
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Any Tokio byte stream (`TcpStream`, `UnixStream`…) as an `opentls`
/// transport.
pub struct TokioIo<T>(pub T);

impl<T: AsyncRead + AsyncWrite + Unpin> opentls::AsyncTransport for TokioIo<T> {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut rb = ReadBuf::new(buf);
        match Pin::new(&mut self.0).poll_read(cx, &mut rb) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(rb.filled().len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

async fn fetch(config: &opentls::ClientConfig) -> opentls::Result<Vec<u8>> {
    let tcp = tokio::net::TcpStream::connect("example.org:443").await?;
    let mut tls = opentls::AsyncTlsStream::connect(config, "example.org", TokioIo(tcp))?;
    tls.handshake().await?;
    tls.write_all(b"GET / HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n")
        .await?;
    let (mut page, mut buf) = (Vec::new(), [0u8; 4096]);
    loop {
        // 0 after the server's close_notify; an end of the TCP stream
        // without it is an error (possible truncation).
        let n = tls.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        page.extend_from_slice(&buf[..n]);
    }
    tls.shutdown().await?;
    Ok(page)
}
```

A server does the same with `AsyncTlsStream::accept(&config,
TokioIo(tcp))` for each accepted `TcpStream`. The snippet is not compiled
in this workspace (no Tokio dependency).

## 7. Validation

- Unit tests of each module (error categories, parameter round trips with
  the core, configuration checks, `Send` / `Sync`).
- `tests/loopback.rs`: client ↔ server through the façade, in memory, over
  TCP sockets (`TlsStream`, threads) and through `AsyncTlsStream` with a
  minimal executor: TLS 1.3 handshake and data both ways, ALPN, exporter,
  key update, wrong host name, untrusted root, mTLS (required, optional,
  wrong CA, missing certificate), shared trust anchors replaced in service
  (client side and client authentication, existing connection unaffected),
  identities chosen by SNI (exact, case, wildcard, default fallback, one
  label only), hardened TLS 1.2 only when opted in (against
  core TLS 1.2-only peers), configured groups (pure ML-KEM, `MLKEM1024X448`,
  `secp384r1`), invalid configurations, ticket resumption (tickets on by
  default, off on request), 0-RTT, ECH,
  identities from every key form (wrong password, mismatched key, legacy PEM
  encryption prohibited), files, certificates, chain verification outside TLS.
- `tests/openssl_interop.rs`: façade client against `openssl s_server`
  (TLS 1.3 hybrid group, TLS 1.2 refused then opted in, wrong name) and
  `openssl s_client` against the façade server (verification by OpenSSL,
  mTLS); skipped without `openssl` 4.
- Documentation tests (`no_run` quick starts) and the `server` / `client`
  examples, which run against each other.
