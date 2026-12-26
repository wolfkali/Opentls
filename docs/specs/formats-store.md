# Specification — `formats-store` (v1 active)

`formats-store` handles encoding, decoding, serialisation and secure management of keys, certificates, containers and secrets in memory and at rest.

- **Dependencies**: may build on `crypto-core` for cryptographic operations; depends on neither `pki-x509`, `tls-proto`, `compat-openssl` nor `cli`.
- **Safety**: `#![forbid(unsafe_code)]` mandatory; no `unwrap`/`expect`/`panic!`/`slice[i]` in production; `Zeroize` + `ZeroizeOnDrop` on every secret buffer, password, private key or intermediate material.

---

## 1. v1 active formats & encodings scope

### 1.1 ASN.1 & strict DER (*ITU-T X.680 / X.690*)
- **Canonical DER only**: explicitly reject non-canonical BER forms (indefinite lengths `0x80`, non-minimal lengths, non-minimal integers/booleans, non-zero padding bits in `BIT STRING`).
- **Anti-DoS bounds**: cap the maximum nesting depth (`der::MAX_DEPTH`, 32), the size of an element (`der::MAX_ELEMENT_LEN`, 64 MiB) and the number of elements per sequence/set (`der::MAX_ELEMENTS`, 2^20 per level) before any allocation. The text form of an OID read from the input is bounded too (`oid::MAX_DISPLAY_OID_LEN`, 586 bytes like `OBJ_obj2txt`; policy checks format only the first 24 bytes).
- **Zero-copy**: work on borrowed `&[u8]` slices as much as possible and reject any trailing byte after the expected structure.

### 1.2 Base64 & PEM (*RFC 4648* / *RFC 7468*)
- **PEM (`RFC 7468`) with OpenSSL's reading tolerances** (deliberate, for interoperability with `PEM_read_bio_ex`): explanatory text around blocks, `\n` or `\r\n`, trailing whitespace and Base64 lines of any length are accepted; the `-----BEGIN <LABEL>-----` and `-----END <LABEL>-----` labels must match exactly. The Base64 is strict where it matters for integrity: alphabet, mandatory padding, nothing after it, and zero unused bits in the last group (stricter than OpenSSL: no malleable encodings). Decoding is constant time for every label that may carry a secret (including unknown labels); public labels (certificates, CRLs, CSRs, public keys, parameters) use a table decoder accepting exactly the same language. Writing is the exact OpenSSL form (64-character lines).
- **Active labels**: `CERTIFICATE`, `X509 CRL`, `CERTIFICATE REQUEST`, `PRIVATE KEY`, `ENCRYPTED PRIVATE KEY`, `PUBLIC KEY`.
- **Rejection of forbidden legacy formats**: reject `Proc-Type: 4,ENCRYPTED` and `DEK-Info` envelopes/headers (either one is enough), and OpenSSH private keys (`bcrypt_pbkdf`), with `Error::Prohibited`, through every entry point (`PrivateKey::from_pem*`, `decoder::load`).

### 1.3 Public & private keys (`SPKI`, `PKCS#8`, `AES-KW/KWP`)
- **SPKI (`RFC 5280` / `RFC 8410` / PQC profiles)**: canonical encoding and decoding of public keys (`SubjectPublicKeyInfo`) for the active algorithms (`P-256/384`, `X25519/X448`, `Ed25519/Ed448`, `RSA` $\ge 2048$ bits, `ML-KEM`, `ML-DSA`, `SLH-DSA`, composite ML-DSA), and, for verification only (decisions.md §1.35), HSS / LMS (`id-alg-hss-lms-hashsig`), XMSS (`id-alg-xmss-hashsig`) and XMSS^MT (`id-alg-xmssmt-hashsig`) public keys and signature algorithms per RFC 9802: parameters absent, raw RFC 8554 / RFC 8391 key in the BIT STRING (`PublicKey::Hss` / `Xmss` / `XmssMt`, `SignatureAlgorithm::Hss` / `Xmss` / `XmssMt`). A PKCS#8 private key with one of these OIDs (plaintext or encrypted) is refused with `Prohibited` (stateful keys, SP 800-208 §8); tests `tests/hbs_keys.rs`.
- **Composite ML-DSA (RFC 10073, Proposed Standard, November 2026; decisions.md §1.15, §1.35)**: the 15 retained variants (`formats_store::composite`, OIDs `1.3.6.1.5.5.7.6.37`–`.53` without `.47`, `.50`; `.47`, `.50`, `.54` refused `Prohibited`). `AlgorithmIdentifier` with parameters **absent** (any parameters, NULL included: `UnsupportedParameters`); `subjectPublicKey` = raw `pkML ‖ pkTrad`; PKCS#8 `privateKey` OCTET STRING = raw `seed (32 bytes) ‖ skTrad`, decoded and re-encoded by `crypto_core::pqc::composite` (strict DER for the RSA / EC components, attached public key checked). Key types `PublicKey::CompositeMlDsa` / `PrivateKey::CompositeMlDsa`, `KeySpec::CompositeMlDsa`; signature algorithm `SignatureAlgorithm::CompositeMlDsa` (same OID as the key, empty context as RFC 10073 §5.2 requires for X.509); `sign_composite` / `verify_composite` take an explicit application context, and `SignatureAlgorithm::matches_key` is the key-type side of a protocol scheme mapping (hook for TLS 1.3 composites). The OIDs are not in the OpenSSL name registry: OpenSSL 4.0 does not know them and prints them dotted, as OpenTLS does; `-text` prints `<RFC name> Public-Key:` / `Private-Key:` with the raw encodings (no OpenSSL format exists). Validation: the RFC 10073 appendix E certificates and PKCS#8 keys of the 15 variants (`crates/pki-x509/tests/data/composite_mldsa_rfc10073/`, lamps-wg/draft-composite-sigs commit `f0627ab`) parse and re-encode byte for byte; no differential test (no OpenSSL implementation).
- **FN-DSA — experimental, provisional, non-interoperable (decisions.md §1.36)**: no OID is assigned (draft-ietf-lamps-fn-dsa-certificates-00: TBD; no NIST CSOR entry), so `formats_store::experimental` — the **single place** for provisional values — defines OIDs `2.25.24361394971048676516136515358588443976.1.1` (FN-DSA-512) / `.1.2` (FN-DSA-1024), TLS `SignatureScheme` `0xFE20` / `0xFE21`. Arc `2.25.<UUID>` (X.667 UUID arc, random v4 UUID `1253d581-6dce-4ac9-adb7-694ebb1c9d48`): needs no registration and squats no one's arc. `AlgorithmIdentifier` parameters absent; SPKI = raw public key (897 / 1793 bytes); PKCS#8 `privateKey` = raw Falcon `f ‖ g ‖ F` (1281 / 2305 bytes; the draft plans a 32-byte seed, not reproducible with round-3 Falcon); signature = raw padded signature over the message (pure). `PublicKey::FnDsa` / `PrivateKey::FnDsa` / `SignatureAlgorithm::FnDsa` / `KeySpec::FnDsa`; this crate only decodes and encodes (`is_experimental_key`, `is_experimental_signature`): the opt-ins live in `pki-x509`, `tls-proto`, the CLI and `opentls`. Text form marked `(experimental)`. `Oid::from_dotted` accepts arcs up to `u128` for this. Fuzz target `fs-fn-dsa-experimental`.
- **PKCS#8 (`RFC 5208` / `RFC 5958`)**: strict PEM reading of a single expected label (`PrivateKey::from_pkcs8_pem`, used by `opentls pkcs8`); support of `PrivateKeyInfo` and of `EncryptedPrivateKeyInfo` based exclusively on **PKCS#5 PBES2** (*RFC 8018*): `PBKDF2-HMAC` derivation with SHA-256 or stronger (600,000 iterations by default on emission, decision 1.10; PBKDF2-HMAC-SHA1 refused, including as the default PRF), `AES-128/192/256-CBC` encryption internal to PBES2 (bounded exception of decision 1.12, AES-256 by default). Other schemes (GCM…) are refused (`UnsupportedParameters`). `PBES1` is totally forbidden.
- **Key wrapping**: support of `AES-KW` (*RFC 3394*) and `AES-KWP` (*RFC 5649*) for wrapping cryptographic material.

### 1.4 Modern PKCS#12 / PFX container (*RFC 7292*)
- Reading and generating `.p12` / `.pfx` containers using **PBES2** and modern `AES` / `SHA-2`-based suites.
- Explicit rejection of obsolete schemes (`PBES1`, `3DES`, `RC2`, `RC4`, `MD5`, `SHA-1` for protecting secrets).

---

### 1.5 PASETO v5 tokens (`paseto`, decisions.md §1.24)

Signed or encrypted tokens per `paseto-standard/paseto-spec` (version 5 merged on 2026-12-04): `vX.purpose.payload[.footer]`, base64url. The module handles the token format; the `v5.local` cryptography is in `crypto_core::paseto` (`crypto-core.md` §1.9).

**Versions**

| Header | Construction | Key | Token overhead |
| :--- | :--- | :--- | :--- |
| `v5.local.` | AES-256-CTR + HMAC-SHA-384 (*encrypt-then-MAC*), keys derived by HKDF-SHA-384 with the nonce | symmetric, 32 bytes | nonce 32 + tag 48 bytes |
| `v5.public.` | pure ML-DSA-87 (FIPS 204), empty context | public 2,592 bytes | signature 4,627 bytes |
| `v6.public.` | pure ML-DSA-44, empty context | public 1,312 bytes | signature 2,420 bytes |

- **Refused** (`Error::Prohibited`, explicit text): PASETO v1 to v3 (obsolete), **v4** (user decision), `v6.local` (XChaCha20 + BLAKE2b, removed: decision 1.12). The refusal also applies to a received token, not only on emission.
- **Out of scope**: PASERK (key serialisation and sealing), CBOR format (`v5c`), interpretation of JSON claims (`exp`, `nbf`, `aud`…: the application's role).

**Keys and algorithm lucidity**
- The algorithm is carried by the **key type**, never by the token header: `LocalKey` (`v5.local`, 32 bytes as `SecretBytes`, `new` or `generate`), `SecretKey` (32-byte ML-DSA seed and version, `from_seed` or `generate`), `PublicKey` (`from_bytes` with checked version and length). A token of another version or purpose than the key is refused (`Error::InvalidToken`).
- **Vault** (`crypto-core.md` §1.8): `encrypt_with_vault` / `decrypt_with_vault` (32-byte `SecretId<Symmetric>` key) and `sign_with_vault` (`SecretId<Signing>` key, ML-DSA-87 for v5, ML-DSA-44 for v6; any other kind: `Error::InvalidKey`).

**Operations**
- `encrypt(key, message, footer, implicit assertion)`: 32-byte nonce drawn from the CSPRNG; `decrypt(token, expected footer, implicit assertion)`.
- `sign(key, message, footer, implicit assertion)`: randomised ML-DSA signature; `verify(token, public key, expected footer, implicit assertion)`.
- Opening result: `Opened { payload, footer }`; `v5.local` payload in protected memory (`SecretBytes`), actual footer always returned.
- The **implicit assertion** (data bound to the token without appearing in it) enters the PAE of the tag or signature.

**Checks (*fail-closed*)**
- Structure: three or four components, non-empty payload, non-empty footer if present, canonical base64url (no padding, no superfluous bits).
- The actual footer is always authenticated; an expected footer is compared in constant time.
- `v5.local`: tag checked in constant time before any decryption; failure: `Error::DecryptionFailed`. `public`: invalid signature: `VerificationFailed`.

**Validation**: official vectors `v5.json` and `v6.json` from `paseto-standard/test-vectors` (`tests/vectors/paseto/`, converted to text), tokens reproduced byte for byte (fixed nonce; ML-DSA deterministic with zero randomness); module tests: version refusals, key lucidity, footers, vault.

**CLI**: `opentls paseto` subcommand (`cli.md` §5, decision 1.26); keys from ML-DSA keys read as PKCS#8 / SPKI: `SecretKey::from_ml_dsa`, `PublicKey::from_ml_dsa` (version chosen by the parameters, `Version::for_params`).

## 2. Password management & secret hygiene

- **Password sources**: controlled support for input from file, environment variable, file descriptor, callback/string or interactive entry without terminal echo (`TTY`), with size caps and clean rejection of missing passwords when required.
- **Memory wiping**: explicit zeroization (`ZeroizeOnDrop`) of passwords, salts, derived keys, decoded private keys and temporary buffers as soon as the operation ends; never expose these values in `Debug` or error messages.
- **Writing to disk**: create sensitive files with restrictive permissions from the moment they are opened (and a controlled `umask` / mode); prefer atomic writes (temporary file then rename) to avoid partially written files on error.

---

## 3. `display` module & tests

- **Shared printing**: serialisation/text display functions shared between `cli` and `compat-openssl` (e.g. PEM formatting, ASN.1/key dump) live in a `display` submodule of `formats-store`, independent of CLI logic.
- **Tests & fuzzing**: maintain unit tests on edge cases (truncated DER, invalid lengths, malformed PEM, wrong passwords), differential tests against `openssl` on the active formats, and *fuzzing* targets (`fuzz/`) for the ASN.1/DER, PEM, PKCS#8 and PKCS#12 parsers.

> **Beyond OpenSSL:** Rather than reproduce OpenSSL's historical inertia, configuration complexity or stacked *legacy* layers, `OpenTLS` relies on the safety guarantees of modern Rust (`#![forbid(unsafe_code)]` in the core layers, no panics in production, systematic memory wiping and an isolated FFI boundary) to offer a sounder, more predictable base. This lets it impose strict safeguards by design (*fail-closed*, canonical DER validation, strict SAN with no `CN` fallback, *Sans-IO* model with no hidden network blocking) and natively integrate current and post-quantum cryptographic standards (`ML-KEM`, `ML-DSA`, `SLH-DSA` and hybrid key exchange), while keeping targeted ABI compatibility where the ecosystem requires it.

## 4. Advanced requirements (canonical DER, KDF bounds & `display` contract)

- **Detailed DER canonicity**: reject indefinite (`0x80`) or non-minimal lengths, `BOOLEAN` values other than `0x00`/`0xFF`, `INTEGER`s with redundant sign/zero bytes, non-zero unused bits in `BIT STRING` and any trailing byte after the decoded structure, under strict depth and size caps (anti-DoS).
- **Security bounds on PKCS#8 / PKCS#12**: frame the `PBES2` and `PBMAC1` parameters (`PBKDF2` only: no other KDF exists in these formats here) with robustness floors and anti-DoS caps on CPU cost, while strictly rejecting `PBES1` schemes and forbidden symmetric algorithms/hashes:
  - salt of at least 8 bytes (`pkcs5::MIN_SALT_LEN`, RFC 8018 §4.1), when reading as when writing (OpenSSL writes 16);
  - at least 1 iteration when reading (no higher floor: `openssl pkcs12 -iter 1` produces such files deliberately), 600,000 by default when writing (§1.10);
  - at most `DecryptLimits::max_pbkdf2_iterations` (10 million) per derivation and `DecryptLimits::max_total_pbkdf2_iterations` (30 million) summed over one file (PKCS#12 MAC and every encrypted bag), charged before each derivation (`Error::KdfLimit`).
- **Stability of the `display` contract**: keep a clear, stable surface for the serialisation/display functions shared between `cli` and `compat-openssl`, with no secret leakage and no dependency on user-interface options.
