# Specification — `opentls` (native Rust API)

The `opentls` crate (`crates/opentls`) is the second product built on the
OpenTLS core, next to the C ABI of `compat-openssl` (`decisions.md` §1.31). It
is an idiomatic Rust façade with strong types, one error type and a semver
stability promise. It is distributed as a Cargo crate; the `.rpm` / `.deb`
packages keep carrying the C libraries only.

## 1. Rules

- **Thin façade.** No protocol, PKI or cryptographic logic: every operation
  forwards to `tls-proto`, `pki-x509`, `formats-store` or `crypto-core`. The
  only checks of its own are argument and consistency checks (for example an
  identity's private key must be the certificate's, as
  `SSL_CTX_check_private_key` requires).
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
| `Identity` | chain + private key: `from_pem`, `from_pem_with_password` (PBES2 `ENCRYPTED PRIVATE KEY`), `from_pem_files`, `from_pkcs8_der`, `from_encrypted_pkcs8_der`, `certificates` | `formats_store::key::PrivateKey`, `tls_proto::sign::{LocalSigningKey, CertifiedKey}` |
| `ClientConfig::builder()` | `trust_anchors` (required), `alpn_protocols`, `client_identity`, `protocol_versions`, `key_exchange_groups`, `ech_config_list`, `enable_early_data`, `request_ocsp_stapling`, `build` | `tls_proto::config::ClientConfig`, `tls_proto::verify::WebPkiVerifier` |
| `ServerConfig::builder(identity)` | `alpn_protocols`, `client_auth(ClientAuth::{Required, Optional})`, `session_tickets`, `early_data(max)`, `protocol_versions`, `key_exchange_groups`, `ech_keys`, `build` | `tls_proto::config::ServerConfig`, `SingleCert`, `AeadTicketer` (rotating key, 2 h), `StrikeRegister` |
| `EchKey` | `generate`, `from_pem` (`openssl ech` format), `config_list` | `tls_proto::ech::EchKey` |
| `ProtocolVersions`, `ProtocolVersion`, `CipherSuite`, `KeyExchangeGroup` | parameters, with names and IANA code points | `tls_proto::suites`, `tls_proto::kx` |
| `ClientConnection`, `ServerConnection` | I/O-free connections: `read_tls`, `process`, `take_tls` / `write_tls`, `send`, `recv`, `close`, `key_update`, negotiated version / suite / group / ALPN, `peer_certificates`, `is_resumed`, `export_keying_material`; client: `new`, `resume`, `take_sessions`, `write_early_data`, `ech_status`; server: `server_name`, `read_early_data` | `tls_proto::client`, `tls_proto::server` |
| `Session` | opaque resumable session (secret, wiped on drop) | `tls_proto::ticket::StoredSession` |
| `Connection` | either side, as held by the streams | — |
| `TlsStream<T: Read + Write>` | blocking: `connect`, `connect_with_session`, `accept`, `handshake_with`, `Read` / `Write`, `shutdown`, `connection`, `take_sessions`, `into_parts` | `tls_proto::stream::Stream` |
| `AsyncTlsStream<T: AsyncTransport>`, `AsyncTransport` | `Poll`-based stream without executor dependency: `connect`, `accept`, `poll_*` and `async fn handshake / read / write_all / shutdown` | `tls_proto::stream::{AsyncStream, AsyncTransport}` through a private adapter |
| `verify::verify_server_chain`, `verify::verify_client_chain`, `VerifiedChain` | RFC 5280 path validation for the TLS server / client usage, RFC 9525 host check, optional verification time | `pki_x509::verify`, `pki_x509::hostname` |

Defaults (from the core): TLS 1.3 only; groups `X25519MLKEM768`,
`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519`, `secp256r1`,
`secp384r1`, `X448` with key shares for `X25519MLKEM768` and `X25519`; the
three TLS 1.3 AEAD suites (the six hardened TLS 1.2 suites when TLS 1.2 is
enabled); GREASE; no session tickets, no 0-RTT, no ECH. With a custom group
list the client sends a key share for the first group, plus one for the
first classical group when the first is post-quantum.

## 4. Not exposed yet (existing in the core)

Kept out of the first version to stay small; each can be added without a
new decision since the core already implements it: hot-swappable trust
anchors (`SharedTrustStore`), CRLs in verification, several server
certificates chosen by SNI, custom certificate verifiers and signing keys
(HSM, deferred operations), external PSKs, post-handshake client
authentication, OCSP stapling on the server side, key log, record size
limit, cipher suite selection, DTLS and the QUIC-TLS interface. A system
trust store loader does not exist in the core; the C ABI's default paths are
`compat-openssl` behaviour.

## 5. Promotion of features that need a new API

As decided in §1.31: a feature that needs a new API (Exported
Authenticators RFC 9261, Raw Public Keys RFC 7250, certificate compression
RFC 8879, Delegated Credentials RFC 9345, LMS / XMSS, DANE / TLSA without I/O,
Certificate Transparency, batch APIs, named validation profiles) is promoted
by its own entry in `decisions.md`, implemented in the core crate that owns
it, then exposed **first** in `opentls` (new builder method or type, the
façade's own types only). It reaches the C ABI only if OpenSSL has the same
API, with OpenSSL's names and semantics. Exclusions recorded earlier (public
HPKE §1.12, CMS §1.12, QUIC transport and HTTP/3 §1.21) are not lifted by the
crate.

## 6. Validation

- Unit tests of each module (error categories, parameter round trips with
  the core, configuration checks, `Send` / `Sync`).
- `tests/loopback.rs`: client ↔ server through the façade, in memory, over
  TCP sockets (`TlsStream`, threads) and through `AsyncTlsStream` with a
  minimal executor: TLS 1.3 handshake and data both ways, ALPN, exporter,
  key update, wrong host name, untrusted root, mTLS (required, optional,
  wrong CA, missing certificate), hardened TLS 1.2 only when opted in (against
  core TLS 1.2-only peers), configured groups (pure ML-KEM, `MLKEM1024X448`,
  `secp384r1`), invalid configurations, ticket resumption, 0-RTT, ECH,
  identities from every key form (wrong password, mismatched key, legacy PEM
  encryption prohibited), files, certificates, chain verification outside TLS.
- `tests/openssl_interop.rs`: façade client against `openssl s_server`
  (TLS 1.3 hybrid group, TLS 1.2 refused then opted in, wrong name) and
  `openssl s_client` against the façade server (verification by OpenSSL,
  mTLS); skipped without `openssl` 4.
- Documentation tests (`no_run` quick starts) and the `server` / `client`
  examples, which run against each other.
