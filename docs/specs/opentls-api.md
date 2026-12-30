# Specification — `opentls` (native Rust API)

The `opentls` crate (`crates/opentls`) is the second product built on the
OpenTLS core, next to the C ABI of `compat-openssl` (`decisions.md` §1.38). It
is an idiomatic Rust façade with strong types, one error type and a semver
stability promise. It is distributed as a Cargo crate; the `.rpm` / `.deb`
packages carry the C libraries (its own C ABI `libopentls.so.0` included, §7),
not the crate.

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
  `KeyExchangeGroup`, `ClientAuth`, `EarlyDataStatus`, `EchStatus`,
  `SecurityProfile`, `PeerIdentity`, `EnvelopeKind`, `KemAlgorithm`,
  `ExportedAuthenticator`, `PskHash`, `DelegationRole`, `ConnectionIdUsage`.
  `Connection` (client or server) is exhaustive.
- Builders: setters never fail; `build()` validates everything and reports
  the first problem as `ErrorKind::Config`. New settings are added as new
  builder methods with conservative defaults (existing programs keep their
  behaviour).
- Error messages are informative text, not part of the API; programs match
  on `Error::kind()`, `Error::certificate_error()` and `Error::alert()`.
- **Frozen list of public items** (decisions.md §1.34):
  `crates/opentls/api/public-api.txt` lists every public item of the crate
  with its full signature, one per line, sorted: modules, structs and their
  public fields, enums and their variants, traits and their items, type
  aliases, constants, functions, inherent methods, trait implementations
  (auto traits `Send` / `Sync` / `Unpin` / `UnwindSafe` / `RefUnwindSafe`
  included, blanket implementations excluded) with their associated types,
  and the `#[non_exhaustive]` / `#[deprecated]` markers.
  `scripts/check-api-surface.py` (part of the default `scripts/check.sh`,
  skipped without a nightly toolchain) rebuilds the list from the rustdoc
  JSON of the crate (`cargo +nightly rustdoc -- --output-format json`, format
  version pinned in the script) and fails on any difference, with a diff:
  lines only added mean a minor release, any removed or changed line a
  major one. An intended change is recorded with
  `scripts/check-api-surface.py --update` and the snapshot is committed with
  the code. The same script fails when a type of a core crate
  (`crypto_core`, `formats_store`, `pki_x509`, `tls_proto`) appears in a
  public signature (rule above).

## 3. Surface (first version)

| Item | Purpose | Core mapping |
| :--- | :--- | :--- |
| `Error`, `ErrorKind`, `CertificateError`, `Result` | single error type; categories `Io`, `Protocol`, `AlertReceived`, `Certificate(reason)`, `Prohibited`, `Config`, `InvalidInput`, `Decryption`, `Crypto`, `Closed`, `Policy`; `code()` (§6.5.1); `alert()` gives the TLS alert code; `From<std::io::Error>` restores the category of TLS errors returned through `Read` / `Write` | `tls_proto::Error`, `formats_store::Error`, `pki_x509::Error` (private conversions) |
| `Certificate` | DER certificate: `from_der`, `from_pem`, `all_from_pem`, `der`, `to_pem`, `subject`, `issuer` (RFC 2253), `serial_hex`, `not_before`, `not_after` | `pki_x509::X509`, `pki_x509::display` |
| `TrustStore` (formerly `TrustAnchors`) | `system`, `new`, `from_pem`, `from_pem_file`, `add_pem`, `add`, `len`, `is_empty`, `certificates` | `pki_x509::verify::TrustStore` |
| `SharedTrustStore` (formerly `SharedTrustAnchors`) | hot-reloadable anchors shared by configurations: `new(anchors)`, `replace(anchors)`, `current()`; each handshake that starts after `replace` verifies against the new set, connections already verified are unaffected, a ticket verified under replaced anchors is not resumed | `tls_proto::verify::SharedTrustStore`, `WebPkiVerifier::with_shared_store` |
| `Identity` | chain + private key: `from_pem`, `from_pem_with_password` (PBES2 `ENCRYPTED PRIVATE KEY`), `from_pem_files`, `from_pkcs8_der`, `from_encrypted_pkcs8_der`, `certificates` | `formats_store::key::PrivateKey`, `tls_proto::sign::{LocalSigningKey, CertifiedKey}` |
| `ClientConfig::builder()` | `trust_anchors` or `shared_trust_anchors` (one required), `alpn_protocols`, `client_identity`, `protocol_versions`, `key_exchange_groups`, `ech_config_list`, `enable_early_data`, `request_ocsp_stapling`, `max_fragment_length` (RFC 6066 §4), `build` | `tls_proto::config::ClientConfig`, `tls_proto::verify::WebPkiVerifier` |
| `ServerConfig::builder(identity)` | `add_sni_identity(name, identity)`, `alpn_protocols`, `client_auth(ClientAuth::{Required, Optional, RequiredShared, OptionalShared})`, `session_tickets(bool)` (on by default), `early_data(max)`, `protocol_versions`, `key_exchange_groups`, `ech_keys`, `build` | `tls_proto::config::ServerConfig`, `SingleCert` or a private `ResolvesServerCert` (SNI lookup), `AeadTicketer` (rotating key, 2 h), `StrikeRegister` |
| `EchKey` | `generate`, `from_pem` (`openssl ech` format), `config_list` | `tls_proto::ech::EchKey` |
| `ProtocolVersions`, `ProtocolVersion`, `CipherSuite`, `KeyExchangeGroup` | parameters, with names and IANA code points; `KeyExchangeGroup` also has nine `#[doc(hidden)]` experimental HQC variants (`HqcKem128` … `HqcKem256MlKem1024X448`, decisions.md §1.36): private-use, provisional code points `0xFE30`–`0xFE38`, not interoperable, no semver promise, never default, outside both post-quantum security profiles, usable only through `key_exchange_groups` under `SecurityProfile::Standard` | `tls_proto::suites`, `tls_proto::kx` |
| `MaxFragmentLength` | `Bytes512`, `Bytes1024`, `Bytes2048`, `Bytes4096`, `bytes()`: record plaintext limit requested by a client (`ClientConfigBuilder::max_fragment_length`), reported by `max_fragment_length()` on both connections (TLS and DTLS) once the server accepted it (a server always does, unless the client also sent `record_size_limit`); not used on QUIC-TLS endpoints | `tls_proto::config::MaxFragmentLength` |
| `ClientConnection`, `ServerConnection` | I/O-free connections: `read_tls`, `process`, `take_tls` / `write_tls`, `send`, `recv`, zero-copy data path (`tls_read_buffer` + `commit_tls_read`: receive straight into the input buffer; `peek_plaintext` + `consume_plaintext`: decrypted data lent from where its record was decrypted in place; `append_tls`: output buffer swapped, no copy; see §3.8), `close`, `key_update`, negotiated version / suite / group / ALPN / `max_fragment_length`, `peer_certificates`, `is_resumed`, `export_keying_material`; client: `new`, `resume`, `take_sessions`, `write_early_data`, `ech_status`; server: `server_name`, `read_early_data` | `tls_proto::client`, `tls_proto::server` |
| `Session` | opaque resumable session (secret, wiped on drop) | `tls_proto::ticket::StoredSession` |
| `Connection` | either side, as held by the streams | — |
| `TlsStream<T: Read + Write>` | blocking: `connect`, `connect_with_session`, `accept`, `handshake_with`, `Read` / `BufRead` (zero copy) / `Write`, `shutdown`, `connection`, `take_sessions`, `into_parts` | `tls_proto::stream::Stream` |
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

`SharedTrustStore` wraps the core's `SharedTrustStore` (decisions.md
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

Promoted under §1.38 because OpenSSL has the same feature (decisions.md
§1.30 note). TLS 1.3 and hardened TLS 1.2 (decisions.md §1.36), DTLS
included. `RawPublicKey` (canonical DER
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
`tests/raw_public_keys.rs`, `tests/dtls_quic.rs` (`dtls12_raw_public_keys`).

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

### 3.7 TLS extensions with their own API (decisions.md §1.35, wave D)

Façade over the wave B features of `tls-proto` (`docs/specs/tls-proto.md`
§1.4, §2.2 points 14–16), with the façade's own types; every setting is
off by default. Validation: `tests/tls_extensions.rs` (both directions and
a refusal per feature), unit tests of each module.

- **Exported Authenticators (RFC 9261)**, `src/exported_auth.rs`, on
  established TLS 1.3 and hardened TLS 1.2 connections (`ClientConnection`,
  `ServerConnection`), DTLS 1.3 and hardened DTLS 1.2 connections
  (`DtlsClientConnection`, `DtlsServerConnection`; the messages use TLS
  framing, carried as application data) and QUIC-TLS endpoints
  (`QuicTlsClient`, `QuicTlsServer`; carried on QUIC streams), with the
  same methods on each client type and on each server type
  (decisions.md §1.36). Client:
  `exported_authenticator_request(server_name: Option<&str>)`,
  `exported_authenticator(request, identity: Option<&Identity>)` (`None`
  declines), `validate_exported_authenticator(request: Option<&[u8]>,
  authenticator)` (`None`: spontaneous server authenticator). Server:
  `exported_authenticator_request(authorities: Option<&TrustStore>)` (the
  store's subjects as `certificate_authorities`),
  `exported_authenticator(request: Option<&[u8]>, identity)`,
  `validate_exported_authenticator(request, authenticator)`.
  `ExportedAuthenticatorRequest::parse` (`is_from_client`, `context`,
  `server_name`) lets the application choose its identity.
  `ExportedAuthenticator` (non-exhaustive): `Certificate { context, chain }`
  or `Declined { context }`; `context_of(bytes)` (RFC 9261 §7
  `get_context`). **The chain is not verified by the validation**: the
  identity asserted (for example another host name) is the application's
  choice, so it verifies with `ExportedAuthenticator::verify(&anchors,
  &Purpose, time)` (a declined request gives
  `CertificateError::Required`) or `CertificateChain::verify`. Errors:
  `InvalidInput` (not established, TLS 1.2, too many contexts), `Protocol`
  with the alert (malformed, replayed, foreign request, bad signature or
  MAC); the connection is never affected.
- **External PSK importer (RFC 9258)**, `src/psk_import.rs`:
  `ImportedPsk::new(external_identity, key, PskHash)` (identity 1 to 1024
  bytes, key 16 to 256 bytes, `PskHash::{Sha256, Sha384}`,
  non-exhaustive), `with_context` (≤ 1024 bytes), redacted `Debug`, key
  wiped with the last clone. `ClientConfigBuilder::imported_psk(psk)`,
  `ServerConfigBuilder::imported_psks(iter)` (TLS 1.3 and DTLS 1.3,
  `psk_dhe_ke`, no 0-RTT; without a match the certificate is used).
  `external_psk_identity()` on both TLS connections: external identity of
  the selected PSK (`PeerIdentity::None` then). External PSKs used as is
  stay unexposed (§4).
- **Delegated Credentials (RFC 9345)**, `src/delegated.rs`:
  `DelegatedCredential::issue(&identity, &credential_public_key,
  DelegationRole::{Server, Client}, lifetime)` (certificate with
  `DelegationUsage`, at most 7 days, not past `notAfter`; schemes follow
  the keys: the certificate key's first TLS 1.3 scheme, the credential
  key's first scheme allowed for credentials), `from_bytes`, `to_bytes`,
  `public_key`, `expires_at(&certificate)`;
  `Identity::with_delegated_credential(&dc, &key_pair)` (checked against
  the certificate by the core); `ClientConfigBuilder::accept_delegated_credentials()`,
  `ServerConfigBuilder::accept_client_delegated_credentials()` (accepted
  credential schemes: the configuration's signature schemes allowed for
  credentials, composites included when enabled); `peer_delegated_credential()`
  and `used_delegated_credential()` on both TLS connections. Refusals at
  issuance or attachment: `InvalidInput`; in a handshake, the core's
  alerts.
- **DTLS connection IDs (RFC 9146, RFC 9147 §9)**, `src/dtls_cid.rs`:
  `dtls_connection_ids(length)` on both builders (0 to 255; `build()`
  refuses more, or a maximum datagram size below 256 + length:
  `ErrorKind::Config`). Each DTLS connection draws a random ID of that
  length (a server object keeps the same one across restarts before the
  hello is accepted). On `DtlsClientConnection` / `DtlsServerConnection`:
  `connection_id_negotiated`, `peer_connection_id`, `local_connection_ids`
  (routing table keys), `spare_peer_connection_ids`,
  `use_spare_connection_id`, `take_connection_id_request`,
  `send_new_connection_ids(count, ConnectionIdUsage::{Immediate, Spare})`
  (random IDs, returned; DTLS 1.3 only), `request_connection_ids(count)`,
  `last_datagram_is_newest` (RFC 9146 §6, before moving a peer address);
  `DtlsServerConnection::datagram_connection_id(datagram, length)` for
  routing by ID instead of by address.
- **Composite ML-DSA signature schemes (RFC 10073 keys,
  draft-ietf-tls-composite-mldsa), experimental**:
  `enable_experimental_composite_signatures()` on the client builder
  (offered in `signature_algorithms`) and on the server builder (requested
  from authenticating clients). Code points `0x0A04`–`0x0A13` as
  requested by draft-ietf-tls-composite-mldsa-01 (private-use `0xFE07` for
  ML-DSA-65 with Ed25519, `tls-proto.md` §1.4); IANA has not assigned
  them yet (2026-12-30), so they may still change. An identity with a composite key, built through any `Identity`
  constructor (PEM, encrypted PEM, PKCS#8 DER, encrypted PKCS#8 DER,
  `from_key_pair`, PKCS#12), signs with it when the peer offered the
  scheme, as a server or as an authenticating client;
  `ConnectionInfo::peer_signature_is_post_quantum` counts composite schemes
  as post-quantum. Without the peer's opt-in the identity still builds: a
  server falls back to another SNI identity whose key suits the offered
  schemes, otherwise aborts with `handshake_failure` (`ErrorKind::Protocol`
  on the server, `AlertReceived` on the client); a client sends no
  certificate (`Certificate(Required)` if the server requires one). The
  RSASSA-PKCS1-v1_5 composites (`.38`, `.42`, `.44`) have no
  `CertificateVerify` scheme: identities with such keys are refused
  (`InvalidInput`); their keys still sign certificates, CSRs and envelopes.
  Composite keys are generated on explicit request only
  (`KeyPair::generate_composite`, §6.2.2; `KeyPair::generate` follows the
  security profiles, which exclude composites, §1.34), or come from
  `opentls genpkey` or another PKCS#8 source.
- **Merkle Tree certificates and trust anchor IDs
  (draft-ietf-plants-merkle-tree-certs-09, draft-ietf-tls-trust-anchor-ids-08),
  experimental and hidden** (`#[doc(hidden)] opentls::experimental::mtc`,
  outside the frozen list of §6, no semver promise, not in `opentls-ffi`):
  `MerkleTreeCa` (from the CA certificate; `trust_landmark_subtree` for
  subtrees from a trusted update service; `landmark_group_id`),
  `MerkleTreeTrust` (`with_ca`, `with_requested`) passed to
  `ClientConfigBuilder::experimental_merkle_tree_trust`;
  `TrustAnchorCandidate::{standalone, landmark_relative}` passed to
  `ServerConfigBuilder::experimental_trust_anchor_candidates` (the
  configuration's identity stays the X.509 fallback); for client
  certificates, `ServerConfigBuilder::experimental_client_merkle_tree_trust`
  (with `client_auth`) and
  `ClientConfigBuilder::experimental_client_trust_anchor_candidates`;
  getters `experimental_server_trust_anchors`,
  `experimental_peer_is_merkle_tree_certificate`,
  `experimental_selected_trust_anchor`,
  `experimental_selected_client_trust_anchor`,
  `experimental_client_is_merkle_tree_certificate`,
  `experimental_trust_anchor_matched`. Completion (2026-12-26,
  decisions.md §1.36): `MerkleTreeTrust::with_x509_anchor` (names an X.509
  anchor by its trust anchor ID) and `with_strict_paths` (§5.5);
  `TrustAnchorCandidate::x509` (an X.509 path announced under its anchor's
  ID), `with_timestamped_standalone_groups` and
  `with_timestamped_landmark_group` with `TimestampedGroups`
  (`relying_party_id`, MTC §8.2.2); recovery (§5.6):
  `ClientConnection::experimental_trust_anchor_retry(&config)` (the
  configuration requesting one trusted ID of the server's list, at most
  once) and `TlsStream::experimental_connect_with_trust_anchor_retry(config,
  name, open_transport)`, which retries once, over a second transport the
  application's closure opens, after a connection error or an untrusted
  certificate (`UnknownIssuer`, `Invalid`, or any certificate error on a
  refused Merkle Tree certificate); Exported Authenticators on both sides:
  `experimental_trust_anchor_authenticator(request, fallback)` and
  `experimental_validate_trust_anchor_authenticator` returning
  `TrustAnchorAuthenticator { authenticator, trust_anchor_matched,
  merkle_tree_verified }`. Post-handshake requests need no façade item
  (post-handshake authentication is not exposed, §4). Validation:
  `tests/experimental_mtc.rs`.


### 3.8 Parallelism inside one handshake (decisions.md §1.37)

`HandshakeParallelism` (`#[non_exhaustive]`: `Sequential`, `Auto`
(default), `Parallel`) and `handshake_parallelism(p)` on
`ClientConfigBuilder` and `ServerConfigBuilder`: one setting for both the
key exchange halves (`tls_proto` `with_parallelism`) and the verification
of the peer's chain (`WebPkiVerifier::with_parallelism`; on a server, the
client chain under `ClientAuth`). The outcome is identical in every mode;
`Auto` starts threads only where measured to help (P-256 / P-384 / SLH-DSA
chains, HQC + X448 groups). Not exposed in `opentls-ffi` (frozen list,
§1.34). Test: `tests/tls_extensions.rs`
(`handshake_parallelism_does_not_change_the_outcome`).

### 3.9 Zero-copy data path

Received records are decrypted **in place** in the connection's input
buffer and their application data stays there until it is read (core:
`tls_proto::record::inbuf`). Per direction, the copies are:

- receive: transport → input buffer (none with `tls_read_buffer` /
  `commit_tls_read`, which `TlsStream` / `AsyncTlsStream` use; one with
  `read_tls`), decryption in place, then input buffer → caller with `recv`
  (one copy) or nothing with `peek_plaintext` / `consume_plaintext` and
  `TlsStream`'s `BufRead::fill_buf` / `consume`;
- send: caller → record buffer (one copy, encrypted in place there), then
  the record buffer is handed over without copy (`take_tls` moves it,
  `append_tls` swaps it with an empty caller vector whose capacity is then
  reused; the streams do the same with their transport buffer).

Back-pressure is unchanged in spirit: decryption pauses while unread data
spans 64 KiB of records or 64 records; the input buffer is bounded (two
records of unprocessed bytes, compaction amortised). Validation:
`tests/loopback.rs` (`zero_copy_io_free_data_path`, `tls_stream_buf_read`),
`tls-proto` unit tests (fragmented records, short reads, `KeyUpdate` and
`close_notify` between records, back-pressure), C and Python tests of the
FFI (`otls_connection_peek_plaintext`, `otls_connection_consume_plaintext`,
`otls_connection_read_buffer`, `otls_connection_commit_read`). Benchmark:
`cargo bench -p opentls`.

### 3.10 Linux kernel TLS (decisions.md §1.38)

Opt-in, per stream: `TlsStream::enable_ktls(&mut self) -> Result<KernelTls>`
(transport `Read + Write + AsFd`: a connected, blocking TCP socket) hands
the record protection of the established connection to the kernel, direction
by direction (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305; TLS 1.3 and
hardened TLS 1.2), and returns the directions offloaded (`KernelTls { send,
receive }`, also `TlsStream::kernel_tls()`). Nothing offloaded (no `tls`
module, other system, record size limit below 2^14 bytes for sending, data
not processed yet) is not an error: the stream keeps working in user space.
Afterwards `Read` / `Write` / `BufRead` behave as before, including session
tickets, key updates in both directions (the kernel is rekeyed; Linux ≥
6.14) and `close_notify`; the keys handed over are wiped from user space.
`AsyncTlsStream` and the I/O-free connections do not offload (the core's
`ktls_*` methods stay internal). Not in `opentls-ffi`. Test:
`tests/ktls.rs` (skipped without the kernel module).

### 3.11 Batch AEAD and hashing (decisions.md §1.38)

Module `opentls::batch` (with `verify_many`, §6.6): many independent messages in one call, the
SIMD lanes of the core running across messages (`crypto_core::batch`).

- `AeadKey::new(AeadAlgorithm, key)` (`Aes128Gcm`, `Aes256Gcm`,
  `ChaCha20Poly1305`; `#[non_exhaustive]`), `algorithm()`.
- `seal_many(&mut [SealRequest]) -> Vec<Result<[u8; TAG_LEN]>>` and
  `open_many(&mut [OpenRequest]) -> Vec<Result<()>>`: each request borrows
  its key, a 12-byte nonce, its AAD and a buffer encrypted or decrypted in
  place; keys and algorithms may be mixed in one call. One result per
  request, in order. Opening verifies every tag in constant time first and
  decrypts only the requests whose tag is valid: a failed request
  (`Error::Decryption`) keeps its ciphertext.
- `hash_many(HashAlgorithm, &[&[u8]], output_len) -> Result<Vec<u8>>`
  (SHA-256 / 384 / 512, SHA3-256 / 384 / 512, SHAKE128 / 256): digests
  concatenated, `output_len` fixed by the algorithm except for SHAKE.

Outputs are byte-identical to one-by-one calls (differential tests,
`crypto-core/tests/batch.rs`); below a measured number of messages the
core just loops. Gains and break-evens: `docs/performance-x86_64.md`
(Batch API). C ABI: `otls_aead_seal_many`, `otls_aead_open_many`,
`otls_hash_many` (`docs/specs/opentls-ffi.md`).

## 4. Not exposed yet (existing in the core)

Kept out of the first version to stay small; each can be added without a
new decision since the core already implements it: CRLs in verification,
custom certificate verifiers and signing keys
(HSM, deferred operations), external PSKs used as is (imported ones are
exposed, §3.7), post-handshake client
authentication, OCSP stapling on the server side, key log, record size
limit, cipher suite selection. DTLS and the QUIC-TLS interface are exposed
by §6 items 24 and 25, with the datagram size and retransmission timers
(builder settings), the DTLS 1.2 cookie bound to the peer address
(`DtlsServerConnection::for_peer`), QUIC 0-RTT and server transport
parameters chosen from the client's (`QuicTlsServer::with_responder`). A system
trust store loader does not exist in the core; the C ABI's default paths are
`compat-openssl` behaviour.

## 5. Promotion of features that need a new API

As decided in §1.38: a feature that needs a new API (Exported
Authenticators RFC 9261 (done, §3.7), Raw Public Keys RFC 7250 (done, §3.4), certificate compression
RFC 8879, Delegated Credentials RFC 9345 (done, §3.7), PSK importer RFC 9258 and DTLS
connection IDs (done, §3.7), LMS / XMSS (verification done, §6.2.2), DANE / TLSA without I/O (done, §3.5),
Certificate Transparency (done, §3.6), batch APIs (AEAD and hashing done, §3.11; signature verification done, §6.6), named validation profiles) is promoted
by its own entry in `decisions.md`, implemented in the core crate that owns
it, then exposed **first** in `opentls` (new builder method or type, the
façade's own types only). It reaches the C ABI only if OpenSSL has the same
API, with OpenSSL's names and semantics. Exclusions recorded earlier (public
HPKE §1.12, CMS §1.12, QUIC transport and HTTP/3 §1.21) are not lifted by the
crate.

## 6. High-level API in five blocks (`decisions.md` §1.34)

Frozen list of the public entry points to reach. Names are binding; method
details (extra getters, builder setters with conservative defaults) may be
added in the same spirit. Rules: no algorithm name, key size, nonce or tag
length in any signature; no plaintext export of a private or sealing key;
every enum `#[non_exhaustive]`; a policy that cannot be met is a typed error.
Each item is also exposed through `opentls-ffi` (§7).

### 6.1 Identities and keys

| # | Item | Contract | Core mapping |
| :- | :--- | :--- | :--- |
| 1 | `SecurityProfile` | `Standard`, `PostQuantumHybrid`, `SovereignPqc` (`#[non_exhaustive]`, `Default` = `Standard`); `is_post_quantum()`. **Implemented** | — |
| 2 | `KeyPair::generate(profile)` | new private key for the profile (P-256, ML-DSA-65, ML-DSA-87); `KeyPair::profile()`; cheap clone (shared, wiped with the last clone), redacted `Debug`. **Implemented** | `formats_store::key::PrivateKey::generate` |
| 3 | `KeyPair::from_pem(text, password: Option<&[u8]>)` / `from_pkcs8_der` / `from_encrypted_pkcs8_der` | import (unencrypted PKCS#8, PKCS#1, SEC 1 accepted on import); only signing keys (X25519, ML-KEM refused: `InvalidInput`); wrong password: `Decryption`. **Implemented** | `formats_store::key` |
| 4 | `KeyPair::to_encrypted_pkcs8_pem(password)` / `_der` | the only export: PBES2 (PBKDF2-HMAC-SHA-256 600,000 iterations, AES-256-CBC as §1.12 allows); empty password refused (`InvalidInput`). **Implemented** | `formats_store::key`, `pkcs5` |
| 5 | `KeyPair::public_key()` → `PublicKey` | `from_pem`, `from_der`, `to_pem`, `to_der`, `profile()` when known; `Eq` / `Hash` on the canonical DER. **Implemented** | `formats_store::key::PublicKey` |
| 6 | `Identity::from_pem` / `from_pem_with_password` / `from_pkcs12(der, password)`, `Identity::from_key_pair(chain, &KeyPair)` | chain + key; key must match the end-entity certificate; PKCS#12: exactly one key, its certificate first, the file's other certificates after; legacy protection `Prohibited`, wrong password `Decryption`. **Implemented** | `formats_store::pkcs12`, `tls_proto::sign::CertifiedKey` |
| 7 | `Identity::to_encrypted_pkcs8_pem(password)` (key only; chain from `certificates()`), `Identity::to_pkcs12(password)` (PBES2 AES-256 + PBMAC1, `localKeyID`) | export, encrypted only; empty password or identity without certificate: `InvalidInput`. **Implemented** | `formats_store::pkcs12::export` |
| 8 | `TrustStore` (renames `TrustAnchors`), `TrustStore::system()`, `SharedTrustStore` (renames `SharedTrustAnchors`); the old names stay as `#[deprecated]` type aliases | `system()` reads the first readable bundle of `TrustStore::SYSTEM_BUNDLES` (`/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`, `/etc/pki/tls/certs/ca-bundle.crt`, `/etc/ssl/certs/ca-certificates.crt`), leaving out certificates OpenTLS refuses; `Io` error if none is readable, `InvalidInput` if no usable certificate. **Implemented** | `pki_x509::verify::TrustStore` |

### 6.2 Signatures and encryption at rest

| # | Item | Contract | Core mapping |
| :- | :--- | :--- | :--- |
| 9 | trait `Signer` (`KeyPair`, `Identity`) | `sign(data) -> Result<Signature>`. **Implemented**; also the twelve SLH-DSA sets (FIPS 205, hedged, envelope codes `0x0109`–`0x0114`, `envelope.md` §3) for imported keys: no security profile generates SLH-DSA keys | `formats_store::key::PrivateKey::sign_rfc6979` (ECDSA deterministic RFC 6979, EdDSA, ML-DSA and SLH-DSA hedged, RSA-PSS SHA-256) |
| 10 | trait `Verifier` (`PublicKey`, `Certificate`) | `verify(data, &Signature) -> Result<()>`; the algorithm comes from the key, a signature envelope naming another one is refused without verification (`BadSignature`, also between two SLH-DSA sets); a wrong signature is `BadSignature` too. **Implemented** | `formats_store::key::PublicKey::verify` |
| 11 | `Signature` | envelope (kind "signature"): `from_bytes`, `to_bytes`; `TryFrom<Envelope>`, `Into<Envelope>`. **Implemented** | `docs/specs/envelope.md` |
| 12 | `SealingKey::generate()` | 256-bit key, `SealingKey::id() -> [u8; 8]` (public identifier, `envelope.md` §5). **Implemented** | `crypto_core::aead::AesGcmSiv`, `crypto_core::mac::Hmac` |
| 13 | `SealingKey::seal(plaintext, aad) -> Result<Envelope>` | random nonce, key id in the envelope, plaintext ≤ 1 GiB. **Implemented** | idem |
| 14 | `SealingKey::open(&Envelope, aad) -> Result<Secret>` | `Secret`: plaintext in protected memory, wiped on drop, `expose_secret()`, redacted `Debug`; wrong key, AAD or tampering: `ErrorKind::Decryption`. **Implemented** | idem |
| 15 | `SealingKey::to_protected(password) -> Result<Vec<u8>>` / `from_protected(bytes, password)` | export only under Argon2id (64 MiB, 3 passes, 4 lanes) + AES-256-GCM-SIV (envelope kind "protected key"). **Implemented** | `crypto_core::kdf::argon2` |
| 16 | `Envelope`, `EnvelopeKind` | `from_bytes`, `to_bytes`, `kind()`, `key_id()`; unknown version / kind / algorithm refused (`InvalidInput`). **Implemented** | `docs/specs/envelope.md` |
| 17 | `PasswordHash::new(password)` / `verify(password)` / `to_bytes` / `from_bytes` | Argon2id (64 MiB, 3 passes, 4 lanes), random salt, constant-time comparison; wrong password: `Decryption`. **Implemented** | `crypto_core::kdf::argon2` |
| 18 | `PasswordKdf::new(profile)` (`Default` = `Standard`), `.derive(password, salt) -> Result<SealingKey>` | Argon2id with the profile's parameters (`envelope.md` §6); salt 16 to 1024 bytes. **Implemented** | idem |

#### 6.2.1 Key encapsulation (decisions.md §1.35)

KEMs outside TLS: ML-KEM (FIPS 203), HQC (specification v5.1) and Classic
McEliece (round-4 specification, the ten non-`pc` sets). HQC and Classic
McEliece have no standard TLS group (HQC's experimental groups, §1.36, are
the hidden `KeyExchangeGroup::HqcKem*` variants; Classic McEliece cannot
have one) and no standard key container, so this
block names its algorithm where the bytes need one; requests by intent
still go through the profile. **Implemented** (`src/kem.rs`).

**Warning, Classic McEliece**: the German BSI advises against it in new
developments since 1 October 2026, after key-recovery estimates below the
claimed security levels; no practical attack is known. Sources and open
decision in `crypto-core.md` §1.5. No profile selects it; prefer ML-KEM.

| Item | Contract | Core mapping |
| :--- | :--- | :--- |
| `KemAlgorithm` | `#[non_exhaustive]`: `MlKem512`, `MlKem768`, `MlKem1024`, `Hqc1`, `Hqc3`, `Hqc5`, `McEliece348864`, `McEliece348864f`, `McEliece460896`, `McEliece460896f`, `McEliece6688128`, `McEliece6688128f`, `McEliece6960119`, `McEliece6960119f`, `McEliece8192128`, `McEliece8192128f`; `ALL`, `for_profile(profile)` (ML-KEM-768 for `Standard` and `PostQuantumHybrid`, ML-KEM-1024 for `SovereignPqc`), `name()`, `encapsulation_key_len()`, `ciphertext_len()` | `crypto_core::pqc::{MlKemParams, HqcParams, McElieceParams}` |
| `DecapsulationKey` | `generate(profile)` (ML-KEM only), `generate_with(algorithm)`, `from_bytes(algorithm, raw)` (expanded FIPS 203 key, HQC seed, McEliece private key; the public key is computed once, recomputed from the private key for McEliece), `from_pem(text, password)` / `from_pkcs8_der` (ML-KEM only), `algorithm()`, `encapsulation_key()`, `decapsulate(ciphertext) -> Secret` (32 bytes; implicit rejection: a well-formed foreign ciphertext gives an unrelated secret; a wrong size is `InvalidInput`), `to_protected(password)` / `from_protected(bytes, password)` (envelope kind `ProtectedKemKey`, Argon2id 64 MiB / 3 / 4 + AES-256-GCM-SIV, `envelope.md` §2, §5; the only export; empty password `InvalidInput`, wrong password or change `Decryption`); cheap clone, redacted `Debug` | `crypto_core::pqc::{MlKemDecapsKey, HqcDecapsKey, McElieceDecapsKey}` |
| `EncapsulationKey` | `from_bytes(algorithm, raw)`, `to_bytes()`, `algorithm()`, `encapsulate() -> (ciphertext, Secret)`; `Eq` / `Hash` on algorithm and bytes | `crypto_core::pqc::{MlKemEncapsKey, HqcEncapsKey, McElieceEncapsKey}` |

#### 6.2.2 Signature algorithms of decisions.md §1.35

Through the existing `KeyPair`, `PublicKey`, `Signer`, `Verifier`,
`Signature` items (new envelope codes, `envelope.md` §3). None of these
algorithms belongs to a security profile (`profile()` is `None`) and
`KeyPair::generate` never produces them. **Implemented** (`src/keys.rs`,
`src/sign.rs`; `tests/pqc_signatures.rs`).

- **FN-DSA** (Falcon round 3, FIPS 206 not published, no OID assigned):
  `KeyPair::from_raw_private_key(bytes)` (Falcon encoding, recognised by
  its size and header byte), `PublicKey::from_raw(bytes)`,
  `PublicKey::to_raw()` (`None` for keys with a DER form). Such keys sign
  and verify (codes `0x0115`, `0x0116`); they have no PKCS#8 / SPKI form, so
  `to_encrypted_pkcs8_*`, `PublicKey::to_pem`, CSRs and identities refuse
  them (`InvalidInput`) and `PublicKey::to_der()` is empty. Hedged
  signing only (random salt).
  **Experimental containers** (decisions.md §1.36, hidden, no semver
  promise): `opentls::experimental::fn_dsa` (`generate`,
  `key_pair_from_pem`, `key_pair_from_pkcs8_der`, `public_key_from_der`,
  `public_key_from_pem`, `identity_from_pem`, `verify_chain`) handles
  FN-DSA PKCS#8 / SPKI / certificates with **provisional private OIDs**
  (`2.25.24361394971048676516136515358588443976.1.1` / `.1.2`, not
  interoperable); such key pairs export encrypted PKCS#8, sign CSRs and
  form identities. `ClientConfigBuilder::experimental_fn_dsa` /
  `ServerConfigBuilder::experimental_fn_dsa` (hidden) offer / request the
  TLS 1.3 schemes `0xFE20` / `0xFE21` and accept FN-DSA peer chains; the
  same switches accept FN-DSA delegated credential keys
  (`accept_delegated_credentials`, without them a server falls back to its
  certificate key) and request FN-DSA in Exported Authenticators (without
  them an FN-DSA identity yields a declined authenticator; the returned
  chain is verified with `fn_dsa::verify_chain`). The
  stable imports (`KeyPair::from_pem`, `PublicKey::from_der`,
  `Identity::from_pem`, `Certificate::public_key`, `CertificateChain::verify`…)
  refuse FN-DSA containers (`InvalidInput` / certificate error). Not in
  the C ABI (hidden items). Tests: `tests/experimental_fn_dsa.rs`.
- **Composite ML-DSA** (RFC 10073, fifteen variants, codes `0x0117` to
  `0x0125`, empty context): PKCS#8 keys through the existing `KeyPair`
  imports and encrypted exports, certificates and chains through the PKI
  block, CSRs through `CsrBuilder`. Out of every profile until §1.15
  promotion (§1.34). TLS identities with composite keys: §3.7
  (experimental code points). Generation (decisions.md §1.36):
  `KeyPair::generate_composite(CompositeAlgorithm)` for one of the fifteen
  variants (`CompositeAlgorithm`, `#[non_exhaustive]`, `ALL` in RFC 10073
  order, `name()` = RFC name without `id-`, `oid()`); the key belongs to no
  profile (`profile()` is `None`) and leaves the process only as encrypted
  PKCS#8 like every key pair; `KeyPair::composite_algorithm()` /
  `PublicKey::composite_algorithm()` report the variant (`None` for other
  keys). Tests: `src/composite.rs` (generation, signature, encrypted PKCS#8
  and SPKI round trips).
- **HSS / LMS, XMSS, XMSS^MT**, verification only: `PublicKey::from_der`
  / `Certificate::public_key` (RFC 9802 SPKI), `Verifier` (codes `0x0126`
  to `0x0128`); certificate chains signed with them verify through
  `CertificateChain::verify`. No private key type exists (§1.35: stateful
  keys are refused), so signatures come from elsewhere:
  `Signature::from_raw(&key, value)` wraps a value in an envelope naming
  the key's algorithm (any algorithm; nothing is verified there), and
  `Signature::raw_value()` gives it back.

### 6.3 TLS / DTLS sessions and QUIC-TLS

| # | Item | Contract | Core mapping |
| :- | :--- | :--- | :--- |
| 19 | `ClientConfig::builder()` | existing (§3) plus `security_profile(profile)`, `audit_hook(hook)`. **Implemented.** | `tls_proto::config` |
| 20 | `ServerConfig::builder(identity)` | existing (§3) plus `security_profile(profile)`, `audit_hook(hook)`. **Implemented.** | idem |
| 21 | `SecurityProfile` applied to TLS | `Standard`: defaults; `PostQuantumHybrid`: hybrid groups only (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024X448`; pure ML-KEM is not hybrid); `SovereignPqc`: `SecP384r1MLKEM1024`, `MLKEM1024X448`, AES-256 suites (`TLS_AES_256_GCM_SHA384`). Both post-quantum profiles require TLS 1.3; `key_exchange_groups` may narrow the profile's groups, never widen them; a contradiction is `ErrorKind::Config` at `build()`. A peer that cannot meet the profile fails the handshake with `ErrorKind::Policy` on the side holding the profile (6.5.1). **Implemented** (`tests/profiles.rs`, `tests/openssl_interop.rs`).; ECH stays allowed and the peer signature algorithm is not constrained under any profile (decisions.md §1.34; reported by `peer_signature_is_post_quantum()`) | `tls_proto::kx`, `tls_proto::suites` |
| 22 | `ClientConnection`, `ServerConnection` | existing I/O-free connections | `tls_proto::client`, `server` |
| 23 | `TlsStream`, `AsyncTlsStream` | existing | `tls_proto::stream` |
| 24 | `DtlsClientConnection`, `DtlsServerConnection` | **Implemented** (`src/dtls.rs`). I/O-free DTLS 1.3 from the TLS `ClientConfig` / `ServerConfig`: `read_datagram(now, datagram)`, `take_datagrams(now)`, `send`, `recv` (one datagram), `handle_timeout(now)`, `next_timeout()`, `close`, `key_update`, negotiated getters (`protocol_version` = `ProtocolVersion::Dtls13` / `Dtls12`, suite, group, ALPN, `max_fragment_length`, peer certificates or raw key, `is_resumed`, exporter), `max_send_size()` (largest `send`: datagram size and negotiated record limit combined), `info()`. Client: `new`, `resume(session)`, `new_hardened_dtls12` (only with `ProtocolVersions::Tls13AndHardenedTls12`, otherwise `ErrorKind::Config`), `take_sessions`. Server: `new(config)`, `for_peer(config, SocketAddr)` (the DTLS 1.2 cookie is bound to the client's address and port: a cookie obtained from another address is refused; with `new` it is bound to nothing), version chosen from the first datagram that parses as a `ClientHello` (DTLS 1.2 only if the configuration enables it), cookie always demanded (`hello_accepted`), `server_name`. Before a hello is accepted with its cookie the server keeps no state pinned by the sender: other datagrams are ignored, a DTLS 1.2 hello gets a stateless `HelloVerifyRequest` (cookie key per server object) and a DTLS 1.3 hello with a new random starts afresh, so a spoofed hello cannot fix the version nor block the real client (residual limit: a spoofed hello between the client's HelloRetryRequest and its second hello can still make a DTLS 1.3 handshake fail). Builder settings `dtls_max_datagram_size(256..=16384 bytes, default 1200)` and `dtls_retransmission_timeout(initial 100 ms..=10 s, max ≥ initial and ≤ 120 s; default 1 s doubling to 60 s)`, out of range = `ErrorKind::Config` at `build`; 60 s handshake limit (`ErrorKind::Io` when exceeded); no ECH, no 0-RTT. `info()` returns `ConnectionInfo`; the configuration's `AuditHook` is called once per established connection; under a post-quantum profile a negotiation failure is `ErrorKind::Policy` | `tls_proto::dtls` |
| 25 | `QuicTlsClient`, `QuicTlsServer` | **Implemented** (`src/quic.rs`). TLS for an external QUIC stack (RFC 9001 §4): `read_handshake(level, data)`, `write_handshake() -> (level, bytes)`, `keys(level) -> QuicKeys` (write and / or read secret and suite, wiped on drop, redacted `Debug`), `local_transport_parameters`, `peer_transport_parameters`, `crypto_error_code` (`CRYPTO_ERROR`, RFC 9001 §4.8), negotiated getters, `info()`; client `new`, `resume`, `take_sessions`; server `new`, `with_responder(config, zero_rtt_context, Fn(&[u8]) -> Option<Vec<u8>>)` (server parameters chosen after seeing the client's; `None` refuses them: `illegal_parameter`, `CRYPTO_ERROR` 0x12f; context ≤ 4096 bytes), `server_name`. `EncryptionLevel::{Initial, Handshake, OneRtt, ZeroRtt}` (non-exhaustive; `ZeroRtt` carries keys only, `read_handshake` refuses it). 0-RTT (RFC 9001 §4.6): with `enable_early_data` on the client, `early_data` on the server and a resumed session, `keys(ZeroRtt)` gives the client's write secret before the first flight and the server's read secret once accepted; the server accepts only if its 0-RTT context (its transport parameters with `new`, the given context with `with_responder`) equals the ticket's; `Session::quic_transport_parameters()` gives the server parameters remembered by a ticket. ALPN mandatory (`ErrorKind::InvalidInput` without it); TLS 1.3 only (a configuration that also enables TLS 1.2 is used with TLS 1.3). `info()`, `AuditHook` and profile errors as for item 24 | `tls_proto::quic` |
| 26 | ECH, 0-RTT, ALPN, OCSP stapling | existing builder settings (§3) | — |

### 6.4 PKI and validation

| # | Item | Contract | Core mapping |
| :- | :--- | :--- | :--- |
| 27 | `Certificate` | existing (§3), plus `public_key()`, `subject_alt_names()` → `Vec<SubjectAltName>` (`Dns`, `Ip`, `Email`, `Uri`; other kinds skipped). **Implemented** | `pki_x509` |
| 28 | `CertificateChain` | `new(Vec<Certificate>)` (never empty), `from_pem`, `certificates()`, `end_entity()`, `to_pem()`. **Implemented** | — |
| 29 | `CertificateChain::verify(&TrustStore, &Purpose, time: Option<SystemTime>) -> VerifiedChain` | `Purpose::Server(name)` (`Purpose::server(name)`; empty name refused), `Purpose::Client`, `Purpose::Any`; replaces `verify::verify_server_chain` / `verify_client_chain` (kept as deprecated aliases). **Implemented** | `pki_x509::verify`, `hostname` |
| 30 | `CsrBuilder::new()` | `subject_common_name`, `organization`, `country`, `dns_name`, `ip_address`, `email`; `build(&KeyPair) -> CertificateRequest`; requested names written as an `extensionRequest` `subjectAltName` (critical when the subject is empty). **Implemented** | `pki_x509::csr` (`RequestBuilder::sign_with_extensions`, `subject_alt_name`) |
| 31 | `CertificateRequest` | `from_pem`, `from_der`, `to_pem`, `to_der`, `verify_signature()`, `subject()`, `subject_alt_names()`. **Implemented** | `pki_x509::csr` |
| 32 | `Crl`, `OcspResponse` | `from_der`, `from_pem` / `to_pem` / `issuer` / `this_update` / `next_update` (CRL), `der`. **Implemented** | `pki_x509::crl`, `ocsp` |
| 33 | `RevocationStatus::check(&cert, &issuer, RevocationSource, time: Option<SystemTime>)` | `RevocationSource::{Crl(&Crl), Ocsp(&OcspResponse)}`; result `Good`, `Revoked { reason: Option<RevocationReason>, time }`, `Unknown`; a bad signature, data not issued by the issuer, an unauthorized OCSP signer, stale data (`nextUpdate` past or absent), a wrong `CertID`, an out-of-scope or delta CRL is an error (`ErrorKind::Certificate(BadStatusResponse)`), never `Good`. **Implemented** | `pki_x509::revocation_status` (`crl_status`, `ocsp_status`) |

### 6.5 Diagnostics and errors

| # | Item | Contract | Core mapping |
| :- | :--- | :--- | :--- |
| 34 | `ConnectionInfo` | one snapshot: `protocol_version`, `cipher_suite`, `key_exchange_group`, `alpn_protocol`, `is_resumed`, `early_data_status`, `ech_status`, `peer_identity`, `is_post_quantum`; also `is_handshake_complete`, `security_profile` (of the local configuration). Public facts only, `Clone + Eq`. **Implemented.** | — |
| 35 | `info()` on every connection (TLS, DTLS, QUIC-TLS) and stream | returns `ConnectionInfo`. **Implemented** for `ClientConnection`, `ServerConnection`, `Connection`, `TlsStream`, `AsyncTlsStream`, `DtlsClientConnection`, `DtlsServerConnection`, `QuicTlsClient`, `QuicTlsServer`. | — |
| 36 | `PeerIdentity` | `None`, `Certificates(Vec<Certificate>)`, `RawPublicKey(RawPublicKey)` (`#[non_exhaustive]`, `end_entity()`). **Implemented.** | — |
| 37 | `ConnectionInfo::is_post_quantum()` | true when the key exchange is hybrid or pure ML-KEM; signature algorithm reported separately (`peer_signature_is_post_quantum`: ML-DSA, SLH-DSA or experimental composite ML-DSA handshake signature of the peer). **Implemented.** | — |
| 38 | `Error` | existing, plus `ErrorKind::Policy`. **Implemented.** | — |
| 39 | `ErrorKind`, `CertificateError` | existing, `#[non_exhaustive]`; `CertificateError::code()` gives the reason's stable code (6.5.1). **Implemented.** | — |
| 40 | `AuditHook` (trait) | `ServerConfigBuilder::audit_hook`, `ClientConfigBuilder::audit_hook`: called once per completed handshake with `&ConnectionInfo`; no secret passed; any `Fn(&ConnectionInfo) + Send + Sync` is a hook. Called on the thread driving the connection, no lock held; a panicking hook is an application bug (it unwinds through the calling function; the FFI catches it). Not called for a failed handshake. **Implemented.** | — |
| 41 | `Error::code()` | stable numeric code per `ErrorKind` (`i32`, table 6.5.1), shared with the FFI; 0 is reserved for success. **Implemented.** | — |
| 42 | `version()` | `&'static str`: `OpenTLS <semver> (<arch>, <debug or release>)`; the core crates share the version. **Implemented.** | — |

#### 6.5.1 Error codes and policy failures

`ErrorKind::code()` (equal to `Error::code()`) and `CertificateError::code()`
are stable: a code is never renumbered nor reused, a new category takes a
new code. The FFI's `otls_status` values are these codes, 0 meaning success.

| Code | `ErrorKind` | | Code | `CertificateError` |
| ---: | :--- | :- | ---: | :--- |
| 1 | `Io` | | 1 | `UnknownIssuer` |
| 2 | `Protocol` | | 2 | `Expired` |
| 3 | `AlertReceived` | | 3 | `Revoked` |
| 4 | `Certificate(_)` (reason in the right column) | | 4 | `NameMismatch` |
| 5 | `Prohibited` | | 5 | `BadUsage` |
| 6 | `Config` | | 6 | `BadStatusResponse` |
| 7 | `InvalidInput` | | 7 | `Required` |
| 8 | `Decryption` | | 8 | `UntrustedRawPublicKey` |
| 9 | `Crypto` | | 9 | `CertificateTransparency` |
| 10 | `Closed` | | 10 | `DaneMismatch` |
| 11 | `Policy` | | 11 | `Invalid` |
| 12 | `BadSignature` (signature that does not verify; a malformed signature envelope stays `InvalidInput`) | | | |

Policy failures: under `PostQuantumHybrid` or `SovereignPqc`, a handshake
that fails on negotiation (the core's `handshake_failure` or
`insufficient_security` alert, sent because no group, suite or signature
scheme is shared, or received from the peer for the same reason) is
reported as `ErrorKind::Policy`, with the alert in `Error::alert()`. The
category is taken from the alert, never from a message. A peer without a
profile sees its usual category (`AlertReceived` or `Protocol`). The
profiles are compatible with each other: every pair of profiles negotiates
(`tests/profiles.rs`).

### 6.6 Batch signature verification (`decisions.md` §1.38)

Module `opentls::batch` (file `batch/verify.rs`; other batch operations
join the same module). Additions under the semver rules of §2.

| Item | Contract | Core mapping |
| :--- | :--- | :--- |
| `batch::verify_many(&[(&PublicKey, &[u8], &Signature)]) -> BatchVerdict` | item `i` is valid exactly when `key.verify(data, signature)` (`Verifier`) accepts it, with the same error otherwise; items may mix keys and algorithms. Ed25519 and ML-DSA items go through the core's batch verifiers, the others one by one; an item a batch verifier refuses is verified again alone for its exact error. **Implemented** | `crypto_core::curve25519::ed25519_verify_batch`, `crypto_core::pqc::mldsa_verify_batch` |
| `BatchVerdict` | `all_valid()` (fast path; true for an empty batch), `len()`, `is_empty()`, `is_valid(i)` (false past the end), `invalid_indices()`, `error(i)`, `into_results()`. `Debug`, `Send + Sync`. **Implemented** | — |

Verdicts are never weaker than one call per item: the Ed25519 batch is
one-by-one verification with shared work (keys decoded once, final
inversions merged), the ML-DSA batch the same computation with keys
expanded once and hashes 8 items per Keccak permutation. Gains:
`docs/performance-x86_64.md`, "Batch signature verification". C ABI:
`otls_verify_many` (`opentls-ffi.md` §6.1.1).

## 7. C FFI (`opentls-ffi`, `decisions.md` §1.34)

Specified in `docs/specs/opentls-ffi.md`. Summary: `libopentls.so.0`,
header `include/opentls.h`, prefix `otls_`, opaque handles with
`otls_*_free`, `otls_status` return codes equal to `Error::code()`,
`otls_last_error_message()` per thread, buffers passed as `(ptr, len)` and
variable-length results returned as `otls_buffer` objects freed (and
wiped) by `otls_buffer_free`, without size queries, no callbacks except
the TLS transport and audit hook, panic guard and pointer / length
validation on every entry point (CLAUDE.md §0.3).
Python binding: `bindings/python/opentls` (`ctypes`, no dependency).

## 8. Asynchronous runtimes (Tokio example)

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

## 9. Validation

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
  `secp384r1`, experimental HQC), invalid configurations, ticket resumption (tickets on by
  default, off on request), 0-RTT, ECH,
  identities from every key form (wrong password, mismatched key, legacy PEM
  encryption prohibited), files, certificates, chain verification outside TLS.
- `tests/dtls_quic.rs`: DTLS 1.3 and hardened 1.2 handshakes, losses,
  resumption, key update, exporter; settings (bounds, 512-byte datagrams,
  first retransmission time), server start hardening (garbage first,
  spoofed DTLS 1.2 or 1.3 hello first, then the real client), `for_peer`;
  QUIC-TLS handshake, keys, transport parameters, resumption, 0-RTT accepted
  and rejected (other parameters), responder (echo, refusal, context size).
- `src/kem.rs`: every KEM algorithm (round trip, raw imports, wrong
  sizes, implicit rejection), profiles, ML-KEM PKCS#8 import, protected
  export (wrong password, tampering, relabelled algorithm).
- `tests/pqc_signatures.rs`: FN-DSA with the official Falcon round-3 KAT
  keys and signature, composite ML-DSA with the RFC 10073 Appendix E keys
  and certificates, HSS / XMSS / XMSS^MT with the RFC 9802 example
  certificates and generated XMSS / XMSS^MT CA chains, each with its
  refusals.
- `src/sign.rs`: SLH-DSA "f" sets (sign, verify, wrong data, changed and
  truncated signature, other set refused); "s" sets in an ignored test
  (`cargo test -p opentls --release --lib -- --ignored slh_dsa_small_sets`).
- `tests/tls_extensions.rs` (§3.7): exported authenticators both ways
  (named host verified by the application, wrong name, replay, tampered,
  declined, spontaneous, wrong direction, before the handshake); on
  hardened TLS 1.2 against a TLS 1.2-only core peer
  (`tests/loopback.rs`), on DTLS 1.3, hardened DTLS 1.2 and QUIC-TLS
  endpoints (`tests/dtls_quic.rs`); imported
  PSK selected (SHA-256, SHA-384 under `SovereignPqc`), other context
  (certificate fallback), other key (refused), DTLS 1.3; server and client
  delegated credentials, fallback to the certificate key, refusals (no
  `DelegationUsage`, over 7 days, wrong key, other certificate); composite
  server and client signatures only when opted in; DTLS connection IDs
  (asymmetric lengths, one side only, routing, replay not newest, spare IDs
  used on a new path, request, settings refused).
- `tests/composite_identities.rs` (§3.7): composite identities from every
  import path (and a mismatched key refused), server and client
  authentication for ML-DSA-44 + Ed25519, ML-DSA-65 + P-256, ML-DSA-87 +
  P-384 and ML-DSA-44 + RSA-2048-PSS, typed errors without the peer's
  opt-in, SNI fallback to a classical identity, RSASSA-PKCS1-v1_5 variants
  refused for TLS, CSRs signed with composite keys.
- `tests/openssl_interop.rs`: façade client against `openssl s_server`
  (TLS 1.3 hybrid group, TLS 1.2 refused then opted in, wrong name) and
  `openssl s_client` against the façade server (verification by OpenSSL,
  mTLS); security profiles both ways (post-quantum groups negotiated,
  `Policy` against classical-only or AES-128-only OpenSSL peers); skipped
  without `openssl` 4.
- `tests/profiles.rs`: every client profile against every server profile,
  policy failures (groups, suites), contradictory settings, `ConnectionInfo`
  and `PeerIdentity` (ML-DSA-65 peer signature, mTLS), audit hook (once per
  handshake, never on failure), blocking streams.
- Documentation tests (`no_run` quick starts) and the `server` / `client`
  examples, which run against each other.
