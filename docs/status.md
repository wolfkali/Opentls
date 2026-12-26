# Implementation status (2026-12-26)

What is implemented and what is not, against a review of possible next
steps (performance, standards, targets, API, assurance, secret storage).
Figures are OpenTLS / OpenSSL 4.0.4 ratios on the reference machine
(`docs/performance-x86_64.md`); above 1 means OpenTLS is faster.

Legend: ✅ done · 🟡 partial · ❌ not done · ⛔ refused by design

## 1. Instruction-level optimisations

| Item | Status | Detail |
|---|---|---|
| Stitched AES-GCM (VAES + VPCLMULQDQ) | ✅ | about parity with OpenSSL |
| AVX-512 IFMA: X25519 4-way ladder, Ed25519, RSA, Poly1305 | ✅ | |
| MULX/ADX field arithmetic | ✅ | P-384 |
| AVX2/AVX-512 NTT and multi-lane Keccak (ML-KEM, ML-DSA) | ✅ | |
| SHA-NI | ✅ | |
| No global lock, no blocking I/O in the libraries | ✅ | CLAUDE.md §0.1 |

## 2. Architectural optimisations

| Item | Status | Detail |
|---|---|---|
| Per-thread pool of locked memory for secrets | ✅ | decisions.md §1.33 |
| Dedicated P-256 | 🟡 | sign 1.08, verify 1.21, ECDH 0.82 (2026-12-26, machine not fully quiet; the same-cycle comparison gives 1.10 / 1.19 / 0.84). Wave 3: `a = −3` complete formulas, new MULX/ADX product and square, halving in assembly: sign −4.7 % cycles, ECDH −2.4 % cycles (−7.4 % instructions), verify unchanged. Complete formulas kept (§1.7); `docs/performance-x86_64.md` wave 3 |
| PBKDF2 | ✅ | 1.56 |
| SLH-DSA-SHA2 | ✅ | single thread, SHA2-128f: sign 2.23 – 2.54, verify 2.05 – 2.20 (SHAKE-128f: 5.61 – 5.96 / 5.16 – 6.00); multi-buffer SHA-256 ×16 / SHA-512 ×8 (AVX-512) and Keccak ×8, `docs/performance-x86_64.md` |
| Certificate and key cached per `SSL_CTX` | ✅ | wave 2 |
| HKDF with precomputed HMAC, fewer copies, reused read buffer | ✅ | wave 2 |
| Full zero copy (in-place decryption on the TLS path) | ✅ | TLS records decrypted in place, application data left in the input buffer until read (`tls_proto::record::inbuf`): `recv` copies once, `peek_plaintext` / `consume_plaintext` and `TlsStream: BufRead` lend it without copy, `tls_read_buffer` / `commit_tls_read` let the transport receive straight into the input buffer (used by `TlsStream` / `AsyncTlsStream`), output handed over by swap (`append_tls`); C ABI `otls_connection_peek_plaintext` / `consume_plaintext` / `read_buffer` / `commit_read` (opentls-api.md §3.9). In-memory A/B on the same loaded machine (`cargo bench -p opentls`, `-p tls-proto`): façade 16 KiB sends 661 → 2350 MB/s, `TlsStream` 776 → 2235 MB/s, 1 KiB records 574 → 1099 MB/s; core AES-128-GCM 1035 → 2447 MB/s; idle server buffers 32.8 → 16.5 KB. DTLS keeps its datagram copy |
| Hot / cold split of connection state (SoA) | ✅ | `Core` keeps the record path (buffers, record ciphers, flags, limits); handshake / key-update secrets, secret log, observer, `Finished` values, early data go to a boxed `CoreCold`, negotiated values (`Negotiated`) are boxed: `size_of` `Core` 816 → 408 B, `ClientConnection` 1632 → 608 B, `ServerConnection` 1600 → 576 B (regression test `hot_state_stays_compact`); throughput gain within noise, heap per connection unchanged (+16 B of pointers) |
| Multi-buffer SIMD (8 – 16 sessions per register) | ❌ | ACTIVE since §1.38 (batch API), in progress |
| Batch signature verification (Ed25519 / ML-DSA) | ✅ | §1.38: `opentls::batch::verify_many` / `otls_verify_many` / Python `verify_many`, verdicts identical to one-by-one verification. Ed25519: shared decoding and merged inversions, +23 – 27 % per signature with one key, +11 – 12 % with distinct keys (8 – 256 items); random linear combination implemented but slower (exactness needs a torsion check of every `R`). ML-DSA: hashes 8 items per Keccak ×8, +5 – 25 % with expanded keys, ×2.2 – ×3.1 with cold keys (expanded once per batch). `docs/performance-x86_64.md` |
| Parallelism inside one handshake (X.509 chain, X25519 ∥ ML-KEM) | ✅ | §1.37: scoped threads, `Auto` by default (cost estimate ≥ 150 µs saved), `Sequential` / `Parallel` settings in `tls-proto`, `pki-x509` and `opentls`; chain signatures: P-384 -40 %, SLH-DSA -42 to -45 %, P-256 -21 % (two links); hybrid halves: no gain possible on the ML-KEM hybrids (ML-KEM half < thread cost, kept sequential), split only for HQC + X448 (gain within noise); `compat-openssl` stays sequential |
| Linux kTLS | ✅ | §1.38: `tls-proto` export / commit of each direction after the handshake (AES-128/256-GCM, ChaCha20-Poly1305; TLS 1.3 and hardened TLS 1.2), control records (`NewSessionTicket`, `KeyUpdate`, post-handshake auth, alerts) through `TLS_SET_RECORD_TYPE` / `TLS_GET_RECORD_TYPE`, kernel rekeyed on TLS 1.3 `KeyUpdate`, transparent user-space fallback; system calls in `crypto-core` `sys::ktls`; `compat-openssl`: `SSL_OP_ENABLE_KTLS`, `BIO_get_ktls_send` / `recv`, `SSL_sendfile`; `opentls`: `TlsStream::enable_ktls`. Validated with the `tls` module loaded: loopback tests run (no skip) for the six suites, OpenTLS both sides / one side, against `openssl s_server` / `s_client`, `libssl_ktls.c` identical to OpenSSL (all four directions offloaded, `SSL_sendfile`); also against a user-space stand-in for the kernel. Measured, 64 MiB over loopback (`cargo test --release -p tls-proto --test ktls -- --ignored --nocapture throughput`, two runs): kTLS **slower** here, AES-128-GCM 960 – 1250 → 660 – 830 MB/s, AES-256-GCM 810 – 1190 → 580 – 780, ChaCha20-Poly1305 600 – 815 → 360 – 460 (TLS 1.3 and 1.2 alike): the kernel picks `gcm-aes-lib` / `poly1305-generic` on this machine (VAES-AVX512 driver at priority 1), slower than OpenTLS's SIMD, and loopback puts both ends in the kernel. The gain is for `SSL_sendfile` (no copy to user space) and NIC offload; opt-in, never the default |
| aarch64 (NEON / SVE2 / Crypto Extensions) | 🟡 | §1.38: implemented, validated by emulation only (no ARM hardware): `crypto-core::arch::aarch64` with run-time detection: AES (AESE/AESMC, 8 blocks, CTR32, CBC, CMAC, KW, key schedule), GHASH / POLYVAL by PMULL (8-block aggregation), ChaCha20 NEON (4 blocks), SHA-256 / SHA-512 extensions, Keccak with the SHA-3 extension (single and ×8, plain NEON ×8 fallback). Cross clippy clean; whole `crypto-core` test suite passes under `qemu-aarch64` (`QEMU_CPU=max` and `cortex-a53`, `scripts/test-aarch64.sh`). Not done: measurements, constant-time audit on hardware, Poly1305 / NTT / curve arithmetic / stitched GCM / SVE2. `docs/performance-aarch64.md` |
| PGO / BOLT | 🟡 | optional build, never the default: `scripts/build-pgo.sh` (instrumented build, training with the CLI, `scripts/pgo/workload.c` on libssl / libcrypto and the `opentls-ffi` C tests, `-Cprofile-use`, then BOLT if `llvm-bolt` is present), `OPENTLS_PGO=1` for the packages; bit-reproducible with a pinned profile (`--profile`, checked). Measured: no gain (ratios 0.86 – 1.08, Ed25519 0.86 – 0.92); BOLT path written but not run (`llvm-bolt` absent). docs/packaging.md §9 |

## 3. Standards

| Item | Status |
|---|---|
| Raw Public Keys (RFC 7250) | ✅ TLS 1.3 and hardened TLS 1.2 (§1.36), DTLS 1.3 and 1.2 included: `tls-proto` (TLS 1.2: types answered in the `ServerHello`, `Certificate` carrying the SPKI alone, `ServerKeyExchange` / `CertificateVerify` checked with the raw key; `tests/raw_public_keys_tls12.rs`), `opentls` / `libopentls.so.0`, `compat-openssl` C ABI with OpenSSL's names (`libssl_rpk.c` identical to OpenSSL 4.0.4 in TLS 1.3 and 1.2); interop with `s_server` / `s_client` in both versions |
| DANE / TLSA (RFC 6698, RFC 7671) | ✅ |
| Certificate Transparency (RFC 6962) | ✅ without network I/O (§1.32) |
| `max_fragment_length` (RFC 6066) | ✅ TLS 1.3, hardened TLS 1.2, DTLS 1.3 and DTLS 1.2 (§1.36; not QUIC, which has no records): DTLS handshake fragments and records within the negotiated length and the MTU, `send` refusing more, `record_overflow` on a larger protected record; `record_size_limit` (RFC 8449) also applied in DTLS, with its §5 precedence; `opentls` (`max_fragment_length`, `max_send_size` on the DTLS connections), `compat-openssl` (`SSL_SESSION_get_max_fragment_length` in DTLS, `libssl_dtls.c`); interop with `s_server` / `s_client -dtls1_2 -maxfraglen 512` |
| Composite ML-DSA signatures (RFC 10073) | ✅ `crypto-core`, PKCS#8 / SPKI, X.509 (certificates, CSRs, chains, OCSP), CLI and TLS 1.3 (experimental, off by default: draft-ietf-tls-composite-mldsa-00 code points still TBD, private-use `0xFE01`–`0xFE10` meanwhile, `docs/specs/tls-proto.md` §1.4); `opentls` / `opentls-ffi`: PKCS#8 key pairs (`KeyPair`), `Signer` / `Verifier` (envelope codes `0x0117`–`0x0125`), certificates and chains, out of every security profile (§1.34); TLS 1.3 schemes opt-in in `opentls` (`enable_experimental_composite_signatures`, counted by `peer_signature_is_post_quantum`) and `libopentls.so.0` / Python (`docs/specs/opentls-api.md` §3.7); TLS identities with composite keys (server and client, any `Identity` constructor, SNI fallback; RSASSA-PKCS1-v1_5 variants refused, `tests/composite_identities.rs`); key generation outside the profiles in `opentls` (`KeyPair::generate_composite(CompositeAlgorithm)`) and `libopentls.so.0` / Python (`otls_key_pair_generate_composite`, `OTLS_COMPOSITE_*`); `compat-openssl`: generic `EVP_PKEY` functions by name (RFC 10073 names, OIDs, oqs-provider aliases; generation, raw keys, `EVP_DigestSign` / `EVP_DigestVerify` with context string, SPKI / PKCS#8; OpenSSL 4.0 has no composites, so no differential oracle, `docs/compat-openssl-abi.md` §1.36) (§1.15, §1.35, §1.36) |
| Certificate compression (RFC 8879) | ❌ excluded for now |
| TLS 1.3 revision (RFC 9846) | ✅ reviewed against RFC 8446 (32 items, `docs/specs/tls-proto.md` §1.1 ter); DTLS 1.3 labels now `"dtls13"` |
| Exported Authenticators (RFC 9261) | ✅ `tls-proto` (requests, authenticators, empty and spontaneous authenticators, validation) on TLS 1.3 (QUIC included), hardened TLS 1.2 (RFC 5705 exporter with the Extended Master Secret, checked again, §1.36), DTLS 1.3 and hardened DTLS 1.2 (`DtlsConnection`), `docs/specs/tls-proto.md` §1.4; `opentls` (`ExportedAuthenticator`, `ExportedAuthenticatorRequest`, the chain left to the application's verification) on `ClientConnection` / `ServerConnection`, `DtlsClientConnection` / `DtlsServerConnection` and `QuicTlsClient` / `QuicTlsServer`, and `libopentls.so.0` (`otls_connection_*`, `otls_dtls_connection_*`, `otls_quic_tls_*`) / Python (`docs/specs/opentls-api.md` §3.7); X.509 only (RFC 9261 §5.2.1); no OpenSSL C ABI (OpenSSL 4.0 has no such API) |
| PSK Importer (RFC 9258) | ✅ `tls-proto` (TLS 1.3 and DTLS 1.3, SHA-256 / SHA-384 target KDFs, coexistence with non-imported PSKs, `docs/specs/tls-proto.md` §1.4); `opentls` (`ImportedPsk`, `imported_psk` / `imported_psks`, `external_psk_identity`) and `libopentls.so.0` / Python (wave D); no OpenSSL C ABI (OpenSSL 4.0 has no importer) |
| DTLS Connection ID (RFC 9146, RFC 9147 §9) | ✅ `tls-proto` (§1.35): DTLS 1.2 `tls12_cid` records and DTLS 1.3 unified header with CID, `NewConnectionId` / `RequestConnectionId`, routing helper `datagram_connection_id`; opt-in `DtlsConfig::connection_id`; `opentls` (`dtls_connection_ids(length)`, random IDs per connection, `ConnectionIdUsage`, routing by `DtlsServerConnection::datagram_connection_id`) and `libopentls.so.0` / Python (wave D); no OpenSSL C ABI (OpenSSL 4.0 has no CID API); no interop oracle (`docs/specs/tls-proto.md` §2.2 point 16) |
| Delegated Credentials (RFC 9345) | ✅ TLS 1.3, server and client credentials, `tls-proto` core (`docs/specs/tls-proto.md` §1.4); `opentls` (`DelegatedCredential::issue`, `Identity::with_delegated_credential`, `accept_delegated_credentials`) and `libopentls.so.0` / Python (wave D); no OpenSSL C ABI (OpenSSL 4.0 has none) (§1.35) |
| LMS / HSS (RFC 8554, RFC 9858), XMSS / XMSS^MT (RFC 8391), SP 800-208 sets | ✅ verification only (§1.35): `crypto-core` `pqc::hbs`, SPKI and certificates (RFC 9802) in `formats-store` / `pki-x509`; no signing, stateful private keys refused; `opentls` / `opentls-ffi`: `PublicKey` from SPKI, `Verifier` (envelope codes `0x0126`–`0x0128`, external signatures through `Signature::from_raw` / `otls_signature_from_raw`), `CertificateChain::verify` of RFC 9802 chains; `compat-openssl`: `LMS` by name with the semantics of OpenSSL 3.6+'s verification-only type (HSS public key through `pub` / `encoded-pub-key` / raw / SPKI, `EVP_DigestVerify` with a null digest, signing and private keys refused; the system OpenSSL 4.0.4 is built without LMS, so no differential oracle), `XMSS` / `XMSSMT` alike (OpenTLS names) (§1.36) |
| HQC, Classic McEliece | HQC: 🟡 (§1.35, §1.36): HQC-1/3/5 per spec v5.1 (FIPS 207 not published), byte-exact with the v5.1.1 KATs; **experimental TLS groups** (§1.36): the nine groups of `draft-preussmattsson-tls-hqckem-03` (`HQCKEM128/192/256`, `HQCKEM192X25519`, `HQCKEM256X448`, `HQCKEM192MLKEM768`, `HQCKEM256MLKEM1024`, `HQCKEM192MLKEM768X25519`, `HQCKEM256MLKEM1024X448`; shares and secret concatenated in name order, sizes equal to the draft's table) with **private-use, provisional code points `0xFE30`–`0xFE38`** (the draft's are TBD; not interoperable, replaced by the IANA values once assigned), TLS 1.3 / DTLS 1.3 / QUIC interface with `HelloRetryRequest`, never in the defaults nor in TLS 1.2, used only when configured (`tls_proto::kx::HQC_GROUPS`; hidden `opentls::KeyExchangeGroup::HqcKem*` variants, no semver promise; not configurable through `opentls-ffi`; `compat-openssl`: the draft's names accepted by `SSL_CTX_set1_groups_list` / `SSL_set1_groups_list`, never in the default list, `policy_libssl_hqc_groups.c`). Classic McEliece: 🟡 `pqc::mceliece` (round-4 specification 2022-10-23, not a NIST standard): the ten non-`pc` sets, byte-exact with the official KATs; no TLS group and none possible (§1.36: its smallest public key, 261 120 bytes, exceeds the 65 535-byte `key_share` limit of RFC 8446 §4.2.8). Both in `opentls` / `opentls-ffi` (KEM API: `DecapsulationKey`, `EncapsulationKey`, `KemAlgorithm`; raw key bytes, no standard container exists; private keys exported only in a password-protected envelope, kind `0x05`); `compat-openssl`: generic `EVP_PKEY` functions by name (`HQC-1/3/5`, aliases `HQC-128/192/256`; `mceliece348864`… and `Classic-McEliece-…`; OpenTLS names, OpenSSL 4.0 has neither): generation, raw keys, `EVP_PKEY_encapsulate` / `decapsulate` (§1.36) |
| FN-DSA / Falcon (FIPS 206) | 🟡 Falcon round 3 (v1.2) in `crypto-core`, byte-exact with the round-3 KATs; FIPS 206 not published, differences unverified. **Experimental X.509 / PKCS#8 / TLS / CLI** (§1.36) with **provisional private, non-interoperable** identifiers, because none is assigned (`draft-ietf-lamps-fn-dsa-certificates-00` OIDs and `draft-song-tls-fndsa-00` code points still TBD, no NIST CSOR entry; checked 2026-12-26): OIDs `2.25.24361394971048676516136515358588443976.1.1` (FN-DSA-512) / `.1.2` (FN-DSA-1024), TLS `SignatureScheme` `0xFE20` / `0xFE21`, defined once in `formats_store::experimental`; replaced by the official values when assigned. SPKI (raw key) / PKCS#8 (raw `f ‖ g ‖ F`, not the draft's planned seed) / signature algorithm in `formats-store`; certificates, CSRs and chain verification behind `VerifyParams::experimental_fn_dsa` (off: `UNSUPPORTED_SIGNATURE_ALGORITHM`); TLS 1.3 schemes only when listed explicitly (`sigs::FN_DSA_SCHEMES`) plus `WebPkiVerifier::experimental_fn_dsa` for peer chains, refused in TLS 1.2; the same opt-in for delegated credentials (FN-DSA credential or certificate keys, RFC 9345) and Exported Authenticators (RFC 9261; otherwise an empty authenticator); CLI `-experimental` on `genpkey` / `pkey` / `req` / `x509` / `pkcs12` (export and reading; other commands refuse); `opentls`: hidden `experimental::fn_dsa` (PKCS#8 / SPKI keys, identities, chain verification) and hidden `experimental_fn_dsa()` builder switches (also FN-DSA delegated credential keys and Exported Authenticators), the stable API refusing FN-DSA containers; stable raw-key API unchanged (`KeyPair::from_raw_private_key`, `PublicKey::from_raw`, envelope codes `0x0115`, `0x0116`, also in `opentls-ffi`); `compat-openssl`: raw keys by name (`FN-DSA-512` / `FN-DSA-1024`, aliases `Falcon-512` / `Falcon-1024`; generation, `EVP_DigestSign` / `EVP_DigestVerify`, §1.36); SPKI / PKCS#8 with the provisional OIDs written for keys obtained by name (`i2d_PUBKEY`, `i2d_PrivateKey`, PEM, `PKCS12_create`) and read only with the property query `?opentls.experimental=yes` (`d2i_PUBKEY_ex`, `d2i_AutoPrivateKey_ex`, `PEM_read_bio_*_ex`); no FN-DSA X.509 nor TLS in the C ABI (`docs/compat-openssl-abi.md` §1.36) |
| Merkle Tree Certificates, chameleon certificates | 🟡 experimental (§1.35, `pki_x509::experimental`, hidden, no semver promise): MTC per `draft-ietf-plants-merkle-tree-certs-09` (subtrees, inclusion / consistency proofs, issuance log, cosignatures, landmarks, certificate issuance and relying-party verification; all Appendix C vectors pass); chameleon per `draft-bonnell-lamps-chameleon-certs-07` (DCD parsing, delta rebuild byte-exact with the Appendix B examples, base issuance, verification; §5 paired certificate requests: `deltaCertificateRequest` / `deltaCertificateRequestSignature` attributes, signing and both-signature verification, round-trip tested since the draft has no CSR example); §7.4 reference checkpoints through consistency proofs; TLS 1.3 integration (trust anchor IDs, draft-ietf-tls-trust-anchor-ids-08, `trust_anchors` = 51764 as printed in the draft): server path selection by the client's IDs with X.509 fallback, client verification of MTC end entities, and the same for client certificates (`trust_anchors` in the in-handshake `CertificateRequest`, client path selection, server verification of MTC client certificates with `clientAuth`), opt-in on both sides; completed per §1.36 (2026-12-26): `trust_anchors` in post-handshake `CertificateRequest`s (client candidate selection, server verification of MTC client certificates) and in Exported Authenticator requests (candidate selection and marking, verification of MTC end entities, strict check of marked X.509 chains); §5.5 strict certification paths (opt-in: a marked X.509 path must be complete, ordered and end at a requested X.509 anchor named by its trust anchor ID, no path building); §5.6 recovery as a helper (`trust_anchor_retry`: one trusted ID of the server's list, refused MTC CAs excluded, at most once) and an opt-in single retry in the façade's blocking connect over a transport the application opens; timestamped landmark groups (MTC §8.2.2: `base.V` / `base.V.T` IDs and the CA-side group patterns, usable as requested IDs and candidate patterns); MTC log side without network I/O (§1.36, `experimental::mtc::{note, tlog, witness, state}`): checkpoints as signed notes (C2SP `signed-note` v1.1.0, `tlog-checkpoint` v1.1.0; ML-DSA-44 cosigners use the standard key ID), serving per `mtc-tlog` v0.2.0 / `tlog-tiles` v1.0.0 as a pure request → response function (checkpoint, tiles, entry bundles, landmarks document, `id-mtcTlogPrefixURLs` extension), the `tlog-witness` v1.1.0 cosigner protocol (`add-checkpoint`, `sign-subtree`: messages, witness state machine with the protocol's status codes, CA-side request building and verified absorption), versioned persistence of CA and witness states with integrity checks (private keys supplied on load, never stored); hidden `opentls::experimental::mtc` façade, not in the C ABI (hidden items) |

## 4. Target applications

| Scope | Status |
|---|---|
| nginx, Apache httpd, lighttpd, curl, Python, wget, git, rsync | ✅ system integration: 103 passed, 0 failed |
| PostgreSQL, HAProxy, Redis / Valkey | ❌ v2 |
| OpenSSH, modern profile | ❌ |
| Node.js, OpenVPN, `openssl` CLI, old rpm | ⛔ would need CMS, CBC, SHA-1, … |

## 5. Native Rust API (`opentls` crate)

| Item | Status |
|---|---|
| `ClientConfig` / `ServerConfig`, I/O-free connections, `TlsStream`, `AsyncTlsStream` | ✅ |
| `Identity`, `TrustStore` (hot reload), chain verification | ✅ |
| Connection information: version, suite, group, `is_post_quantum`, peer, ALPN | ✅ |
| One typed error | ✅ |
| High-level `Signer` / `Verifier` / `SealingKey` / `PasswordHash` / `PasswordKdf`, OpenTLS envelope | ✅ (§1.34, `docs/specs/envelope.md`) |
| Key generation by security profile, "post-quantum required" policy (`ErrorKind::Policy`) | ✅ |
| `CsrBuilder`, `CertificateChain::verify`, revocation status (CRL / OCSP) | ✅ |
| DTLS and QUIC-TLS connections, sessions, exporters, `ConnectionInfo`, `AuditHook` | ✅ |
| Key encapsulation outside TLS (`DecapsulationKey`, `EncapsulationKey`, `KemAlgorithm`: ML-KEM by profile, HQC, Classic McEliece), FN-DSA, composite ML-DSA and hash-based (verification only) signatures (§1.35) | ✅ (`docs/specs/opentls-api.md` §6.2.1, §6.2.2) |
| TLS extensions of §1.35 (wave D): Exported Authenticators, PSK importer, Delegated Credentials, DTLS connection IDs, experimental composite ML-DSA schemes | ✅ (`docs/specs/opentls-api.md` §3.7, `tests/tls_extensions.rs`) |
| Composite ML-DSA key generation outside the profiles (`KeyPair::generate_composite`, `CompositeAlgorithm`, §1.36) | ✅ |
| C ABI `libopentls.so.0` (284 `otls_*` functions, `opentls.h`) and Python `ctypes` binding | ✅ |
| Frozen list of public items: `opentls` API and `libopentls.so.0` ABI snapshots checked by `scripts/check.sh` (`scripts/check-api-surface.py`, `scripts/check-abi-surface.py`) | ✅ |

## 6. Assurance

| Item | Status |
|---|---|
| Wycheproof and ACVP vectors | ✅ found one Ed448 bug, fixed |
| Independent pure-Python reference (`tools/mathref`) | ✅ 14,402 checks, 0 mismatches (Argon2 and envelope vectors included) |
| C ABI under ASan / UBSan / LSan / TSan and valgrind; header as C99–C17 and C++17 (`scripts/opentls-ffi-tests.sh --sanitize`) | ✅ |
| Constant-time audit (dudect, `scripts/ct-audit.sh`) | ✅ |
| Local fuzzing (`fuzz/`) | ✅ |
| Z3 solver proofs of bounds | ❌ waiting for Z3 on the build machine |
| Kani | ❌ |
| GitHub Actions CI and badges | ❌ |
| Package signing (Sigstore / Cosign) | ❌ |
| Reproducible builds | 🟡 required by the packaging spec, not checked |
| OSS-Fuzz, funded audits (NLnet, OSTIF, Sovereign Tech Fund), academic review, IETF interop | ❌ external steps |

## 7. Secrets and vault

| Item | Status |
|---|---|
| Secrets locked in memory, excluded from core dumps, wiped | ✅ |
| Vault with typed handles, export refused by default | ✅ |
| Ticket key rotation | ✅ (§1.30) |
| Encrypted PKCS#8 / PKCS#12 keys at rest (PBES2) | ✅ |
| Ephemeral master seed and HKDF-encrypted RAM | ❌ |
| `memfd_secret` | ❌ |
| TPM 2.0 required for persistent storage | ❌ |
