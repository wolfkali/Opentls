# Bounded exceptions to the blacklist

CLAUDE.md §0.2 forbids a list of algorithms, modes and protocols. A few of them stay reachable for **one narrow use each**, fixed by a section of `docs/specs/decisions.md`. This document is the single list of those exceptions. In the code they are named by the closed enum `crypto_core::policy::exception::Exception`, and every place that grants one calls `crypto_core::policy::exception::grant(Exception::…)`. To find them all, grep for `exception::grant(`.

The bounds are **enforced** where each construction lives: by typing (SHA-1 is not a `DigestAlgorithm`), by visibility (`pub(crate)` modes), or by a dedicated, narrow API (`pbes2_cbc`, `QuicHeaderProtection`, `paseto::v5_local_*`). The registry does not enforce anything. It **names and traces** the exceptions, so an application or a test can see which ones a process actually used. Recording never changes behaviour: `grant` returns nothing and cannot fail.

Adding an exception needs a decision in `docs/specs/decisions.md`, a new `Exception` variant, a row below, and a test showing it is granted only in its scope.

## List

| `Exception` | Decision | Scope (the only place it applies) | Why | Granted at | Still refused |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `Sha1CapathIndex` | §1.11 case 1 | `CApath` index / subject hash (`X509_NAME_hash`, `x509 -hash`) | Index only locates candidates; trust comes from path validation | `crypto_core::sha1_id` (`Sha1Use::CapathIndex`), called by `pki-x509` `display::name_hash`, `verify` | SHA-1 as a generic digest (`check_name("SHA1")`) |
| `Sha1SubjectKeyId` | §1.11 case 2 | SKI issuance with the explicit `hash:sha1` option | OpenSSL-compatible identifier; the default is the RFC 7093 SHA-256 method | `sha1_id` (`Sha1Use::SubjectKeyId`), called by `pki-x509` `v3conf` | Automatic SKI uses SHA-256 |
| `Sha1OcspId` | §1.11 case 3 | OCSP `CertID` and by-key `ResponderID` | Mandated by RFC 6960 or by the responder; the response signature must be SHA-2+ | `sha1_id` (`Sha1Use::Ocsp`), called by `pki-x509` `ocsp` | SHA-1-signed OCSP responses |
| `Sha1Fingerprint` | §1.11 case 4 | Certificate and CRL fingerprints (display) | Informational output, never a trust decision | `sha1_id` (`Sha1Use::Fingerprint`), called by `pki-x509` `Certificate::fingerprint_sha1`, `Crl::fingerprint_sha1` | Pinning, identity comparison |
| `Sha1CAbiDigest` | §1.29 (§1.11 case 5) | C ABI plain hash: `EVP_Digest*`, `X509_digest`, `X509_NAME_digest`, `X509_pubkey_digest` (§1.29 also allows `ASN1_item_digest`, which is not exported) | nginx builds a cache partition key with it and stops if it fails | `sha1_id` (`Sha1IdHasher::new(Sha1Use::CAbiDigest)`), called by `compat-openssl` `digest.rs` | SHA-1 in signatures, HMAC, PBKDF2 / HKDF / PRF, MGF1, OAEP / PSS, TLS, one-shot `SHA1()`; CLI `dgst -sha1` |
| `AesCbcInPbes2` | §1.12 | AES-CBC + PKCS#7 inside PBES2 (PKCS#8 `EncryptedPrivateKeyInfo`, PKCS#12 bags) | The only encryption OpenSSL reads and writes there | `crypto_core::cipher::pbes2_cbc::{encrypt, decrypt}` (one grant per call), called by `formats-store` `cbc.rs` | Every `*-CBC` cipher name, CBC in TLS, `enc` |
| `AesCtrInPasetoV5` | §1.24 | AES-256-CTR inside PASETO `v5.local`, after the HMAC-SHA-384 check | Required by the `v5.local` specification | `crypto_core::paseto` (internal `ctr`), called by `formats-store` `paseto` | Every `*-CTR` cipher name; no CTR when the tag is wrong |
| `HeaderProtectionMask` | §1.19, §1.20 | One-block AES-ECB / ChaCha20 mask, 5 bytes out (DTLS 1.3 record numbers, RFC 9147 §4.2.3) | Mandated by RFC 9147 / RFC 9001 §5.4 | `crypto_core::aead::QuicHeaderProtection::{aes, chacha20}` (one grant per key), called by `tls-proto` `dtls.rs` | `*-ECB`, raw `ChaCha20`, in the C ABI too (§1.21) |
| `HpkeForEch` | §1.20 | HPKE base mode, inside ECH | Mandated by ECH | `crypto_core::hpke::{setup_base_sender, setup_base_receiver}`, called by `tls-proto` `ech.rs` | The name `HPKE` (C ABI, CLI) |
| `Tls12Hardened` | §1.18 | TLS 1.2 / DTLS 1.2 with ECDHE + AEAD + EMS, no renegotiation, on explicit request | Interoperability with peers that lack TLS 1.3 | `tls-proto` `tls12::client::server_hello12` and `tls12::server::client_hello12` (once per side and handshake, after the version is accepted) | Any other TLS 1.2 form, SSLv2/3, TLS 1.0/1.1, DTLS 1.0; the generic `TLS1-PRF` KDF |
| `RsaPkcs1v15Signature` | §1.25 | RSASSA-PKCS1-v1_5 signature / verification with a base digest, RSA ≥ 2048 | Most common Web PKI signature | `crypto_core::rsa::{RsaPrivateKey::sign_pkcs1v15, RsaPublicKey::verify_pkcs1v15}` with `Some(digest)`, called by `formats-store` `signature.rs`, composites, `compat-openssl` `pkey.rs` | In TLS handshakes (`rsa_pkcs1_*`), with SHA-1 or MD5, below 2048 bits, RSAES-PKCS1-v1_5 encryption |
| `RsaPkcs1v15WithoutDigest` | §1.25 | C ABI `EVP_PKEY_sign` / `verify` / `verify_recover` without a signature digest (type-1 padding, no `DigestInfo`) | `pkeyutl -sign` compatibility | Same functions with `alg = None`, and `RsaPublicKey::verify_recover_pkcs1v15` | `RSA_NO_PADDING` (raw RSA) |

The pairwise consistency test run on RSA key generation and the power-on self-tests (KATs) use these constructions internally. They are **not** recorded: they are not a use granted to a caller.

## Observing

All in `crypto_core::policy::exception`:

- `count(e)` / `snapshot()`: process-wide counters (relaxed atomics), monotonic since process start.
- `thread_count(e)` / `thread_snapshot()`: counters of the calling thread. They are exact even when tests run in parallel, so use them to assert that an operation granted *exactly* some exceptions.
- `set_observer(fn(Exception))`: a callback called on every grant, from any thread. It can be set once per process, so the application owns it. It must be fast and must not panic.
- `Exception::{ALL, name, decision, scope}`: metadata for reports.

There is no global lock and no logging dependency. A grant costs one relaxed atomic add, one thread-local add and one `OnceLock` read.

## Tests

- `crates/crypto-core/tests/exceptions.rs`: each crypto-core exception is granted exactly when its construction is used, and the same primitive is still refused by name outside it. For example, no CTR grant when a `v5.local` tag is wrong, no grant from RSA key generation, and none from RSA-PSS.
- `crates/compat-openssl/src/digest.rs` (`sha1_exception_is_granted_only_for_plain_digests`): `EVP_Digest(EVP_sha1())` grants `Sha1CAbiDigest`, while `HMAC` and `PKCS5_PBKDF2_HMAC` with `EVP_sha1()` are refused and grant nothing.
- `crates/tls-proto/tests/tls12.rs` (`tls12_exception_is_traced_only_when_negotiated`): granted once per side for a TLS 1.2 handshake, never for TLS 1.3 or for a refused TLS 1.2.
- `crates/crypto-core/src/policy/exception.rs`: registry consistency (indexes, unique names, decision references).
