# Settled technical decisions — OpenTLS

This document collects OpenTLS's structural technical decisions. When a general rule conflicts with an explicitly bounded exception, the exception applies only within the scope it defines.

## 1.1 Design priority order (2026-11-24)
In case of conflict, this order decides, without exception:
1. **Confidentiality**: protection of keys, secrets and sensitive data in memory, at rest and in transit.
2. **Integrity & safety**: data authenticity, strict validation of inputs/formats, no panic or undefined behaviour (UB), especially at the C ABI boundary.
3. **Performance**: data-oriented design (DOD), zero copy, parallelism and hardware acceleration (phase 2), always subordinate to points 1 and 2.

Concrete consequences:
- **Typed secrets**: every secret (key, password, hash/MAC state derived from a key, secret integer, KDF output) lives in a dedicated `crypto-core` type (`Secret*`): wiped on `Drop`, no implicit `Clone`, redacted `Debug`, constant-time comparison; plaintext export is explicit (`expose_secret()`). No public API returns a secret in a bare `Vec<u8>`.
- **Wiping by construction, not by hand**: secret working buffers (big integers, blocks, states) are wiped by construction (`Drop`), not by scattered `zeroize` calls.
- **Constant time verified**, not just intended: statistical test bench (*dudect*-style) and checking of branches on secret data in CI; no table indexed by a secret, even if faster.
- **Anything that costs performance in favour of 1 or 2 is accepted by default** (wiping, blinding, verification of produced RSA signatures, public-key validation beyond OpenSSL when the difference prevents a vulnerability).
- **C boundary**: every `extern "C"` function is wrapped (`catch_unwind`, pointer/length validation) and returns an OpenSSL error code; no panic crosses it. Checked arithmetic (explicit `checked_*` / `wrapping_*`) in parsers and the shim.
- **Phase 2 (acceleration)**: allowed only if it keeps constant time, has a portable twin tested bit for bit, and does not copy secrets outside `Secret*` types.

## 1.2 Reference and definition of "ABI compatibility"
- **Terminology**: the project speaks of **ABI compatibility** with OpenSSL (C ABI of `libcrypto`/`libssl` and the CLI interface), no longer of "1:1". The contract covers **only observable behaviour** at these boundaries (symbols, types, return and error codes, bytes produced, formats); **the internal implementation is free** and must be the best available (see section 1.7).
- **Reference: upstream OpenSSL 4.0** (not distribution-patched). The primary target ABI is `libcrypto.so.4` / `libssl.so.4` (symbol nodes `OPENSSL_3.0.0` … `OPENSSL_4.0.0`); the `.so.3` ABI (3.5 LTS) may follow, sharing the same business logic. An optional "system policy" mode may read `/etc/crypto-policies` (Fedora/RHEL behaviour), but it is not the test reference.
- **ABI compatibility = same call, same observable result**, depending on the kind of operation:
  - *Deterministic* (`dgst`, `-text`, PEM/DER conversions, Ed25519, RSA PKCS#1 v1.5, return codes): **identical bytes**.
  - *Random by nature* (`rand`, key generation, ECDSA, RSA-PSS, salts/IVs, serial numbers): **equivalence** — same ASN.1 structure, same default algorithms and parameters, same lengths, interoperable with OpenSSL in both directions.
  - *Time-dependent*: identical when the clock is frozen in tests.
  - *Errors*: same exit code, same API error codes (`ERR_get_error`, `SSL_get_error`, `X509_V_ERR_*`) and same message format; the `file.c:line` part and the thread identifier are normalised in differential tests.
  - *Historical quirks* are reproduced and documented, **except known vulnerabilities**, which are never reproduced.

## 1.3 Dependency choices
- **`crypto-core` is written from scratch, with no external dependency** (Rust + `std` only). Third-party libraries (RustCrypto, aws-lc-rs) remain a later option behind the trait facade, not a current dependency.
- **Test oracles**: the system `openssl` binary and official vectors (NIST CAVP/ACVP, RFC appendices, Wycheproof) — never embedded in the shipped binary.
- **Non-shipped verification tooling**: fuzzing (`fuzz/`, separate crate outside the workspace, `cargo-fuzz` + `libfuzzer-sys`, nightly toolchain) is the only third-party dependency allowed; it never enters the graph of shipped crates. Benchmarks (`benches/`) stay dependency-free (timing via `std::time`).
- **TLS**: `tls-proto` is written **from scratch, without an external library** (no rustls), on the primitives of `crypto-core`, `formats-store` and `pki-x509`: decision of 2026-12-05, section 1.18 (replaces the initial choice of rustls).
- **Project licence: Apache-2.0** (same as OpenSSL 3/4, which allows reuse of its test suite and public headers).

## 1.4 `unsafe` policy in `crypto-core`
- Crate root: `#![deny(unsafe_code)]`. `unsafe` is allowed (`#[allow(unsafe_code)]`) **only** in:
  - `arch/`: CPU intrinsics (AES-NI, PCLMULQDQ, SHA-NI, AVX2/AVX-512, NEON) with runtime selection, done **once** and then frozen (`OnceLock`, read-only, no lock);
  - `sys/`: guaranteed wiping of secrets (`write_volatile` + `compiler_fence`), system calls (`getrandom(2)`, `pthread_atfork`) declared directly as `extern "C"`.
- Every `unsafe` block carries a `// SAFETY:` comment (bounds invariant, alignment, verified CPU feature) — enforced by `clippy::undocumented_unsafe_blocks`.
- **Every accelerated implementation has a portable safe-Rust twin**, stored with its algorithm (e.g. `digest::sha2::sha256`, `digest::sha3::keccak`, `cipher::aes::portable`; the `portable/` directory was dissolved on 2026-12-05), which serves as the reference; tests check that both are bit-for-bit equal. Miri runs in CI on `unsafe` paths.

## 1.5 Data-oriented programming in `crypto-core`
- Zero allocation on the hot path (fixed arrays, const generics, reusable contexts); work **in place** on the caller's buffers.
- Compression/encryption functions take **batches of blocks** (`&[[u8; 64]]`) rather than one block at a time, to amortise implementation selection and allow SIMD interleaving; batch APIs (multi-buffer, batch verification) where relevant.
- Per-key precomputations stored contiguously and aligned (`#[repr(C, align(64))]`), hot state separated from cold metadata, algorithms represented by data (`enum`, function tables) rather than cascades of `Box<dyn Trait>`.
- Parallelism without shared state: independent `Send` contexts, `std::thread::scope` over disjoint data.

## 1.6 `crypto-core` implementation order
1. SHA-224/256/384/512, SHA-512/224, SHA-512/256 (portable, then SHA-NI / AVX2 multi-buffer)
2. HMAC, HKDF, PBKDF2
3. Entropy (`getrandom`) + HMAC-DRBG (with `fork()` handling)
4. ChaCha20-Poly1305
5. AES (bitsliced, then AES-NI) + GCM/CTR
6. X25519/Ed25519, constant-time big integers, RSA, NIST curves, then ML-KEM / ML-DSA / SLH-DSA

## 1.7 Search for the best implementation (2026-11-24)
OpenSSL is the reference for the **contract** (what is observable through the C ABI and the CLI), **never for the implementation**. For each algorithm, before writing code:
1. **Start from the standard** (FIPS, RFC, NIST SP) for the mathematics, validated by official vectors (CAVP/ACVP, RFC appendices, Wycheproof).
2. **Survey the state of the art** for the same standard, judged in the order of section 1.1 (confidentiality, then integrity/safety, then performance): reference publications and recognised implementations (BoringSSL, BearSSL, libsodium, fiat-crypto, HACL\*/EverCrypt, s2n, Go `crypto`, PQClean/mlkem-native…), known attacks (side channels, faults, malformed inputs), and proven or formally verified formulations where they exist (e.g. complete addition formulas, fiat-crypto-generated field arithmetic, *safegcd* for inversion).
3. **Record the choice** at the top of the module: sources used, alternatives rejected and why, guaranteed properties (constant time, no allocation, bounds).
4. **Port OpenSSL code only when it fixes an observable byte** of the ABI contract (e.g. synthetic message of RSA implicit rejection, KDF parameter bounds, `security_bits` rounding); such a port is then documented as such.
5. **Deliberate deviation allowed** when it removes a vulnerability (stricter validation, constant time where OpenSSL is not), as long as no legitimate caller breaks; it is documented and tested.
6. **Verify**: differential tests against `openssl` (contract), official vectors (standard), constant-time tests and performance measurements compared with OpenSSL.

## 1.8 Code documentation rules (2026-11-24)
All documentation and comments in OpenTLS Rust code follow these rules (priorities of section 1.1: confidentiality, then integrity and zero-panic safety, then performance).

1. **Audience**: a technical reviewer or security auditor. Explain the **why**, invariants, assumptions and edge cases — never what the code already says line by line.
2. **Structure**:
  - `//!` at the top of a module: role, standards followed (RFC, FIPS, reference papers) and security guarantees (see section 1.7, point 3).
  - `///` on public items, with the relevant sections: contract, possible errors (`# Errors`), constant-time / protected-memory guarantees, behaviour at the FFI boundary (zero panic).
  - `//` inside code only for non-trivial algorithmic steps, countermeasures (e.g. scalar masking, memory wiping, optimisation barrier) and the mandatory `// SAFETY:` justifications before each `unsafe` block (section 1.4).
3. **Traceability**: give exact normative references and the tests that validate the behaviour (official vectors, differential tests against OpenSSL, constant-time audit), **without** pasting raw terminal output or unstable benchmark figures into `.rs` files (such measurements go into commit messages or reports).
4. **Style**: clear, concise, factual technical English, without filler. Changed 2026-12-14 at the user's request: code comments and documentation are written in English.
5. **Scope**: a documentation task changes no code logic unless explicitly requested.
6. **Automatic check**: `clippy::missing_docs_in_private_items` (every item, even internal, is documented) and warning-free `cargo doc --document-private-items` are checked by `scripts/check.sh`. Generated files get their documentation from their generator (`tools/`).

## 1.9 Proscribed primitives: do not develop (2026-11-24)
The primitives and protocols below are broken, outdated or dangerous. **No new development** is devoted to them (no implementation, variant, optimisation or phase-2 hardware acceleration).

1. **Broken or outdated hashes**
  - **MD2, MD4, MD5**: collision-broken (MD4/MD5 very weak even for integrity/fingerprinting against targeted attacks); banned for any cryptographic or certificate use.
  - **SHA-0**: collision-broken, abandoned very early in favour of SHA-1.
  - **SHA-1**: practically collision-broken (SHAttered, chosen-prefix collisions); proscribed for TLS, certificate/code signatures and any modern security.
  - **RIPEMD-128** (and short/old variants): output too short (128 bits) for current standards.
2. **Weak or dangerous symmetric ciphers and modes**
  - **DES** (56 bits): key too short, broken long ago.
  - **3DES / TDEA**: obsolete, removed or deprecated in modern protocols (*meet-in-the-middle*, Sweet32 on large volumes).
  - **RC2, RC4, IDEA, Blowfish, CAST5** (64-bit blocks): RC4 is broken as a stream cipher and forbidden in TLS; Blowfish and 3DES, with 64-bit blocks, are exposed to birthday attacks (Sweet32) on large volumes.
  - **ECB, and CBC without authentication (MAC/AEAD)**: ECB leaks patterns; bare CBC is exposed to *padding oracles* and MAC implementation mistakes.
3. **Broken or deprecated asymmetric algorithms, key exchange and signatures**
  - **Short RSA keys** (< 2048 bits: 512, 768, 1024): outdated given current computing power; avoid supporting new short-key generation or signatures.
  - **RSA PKCS#1 v1.5 encryption**: historically subject to Bleichenbacher-style attacks; prefer RSA-OAEP or modern schemes.
  - **DSA** (FIPS 186-4 and older variants): deprecated or removed from modern standards (FIPS 186-5 keeps it for verification only) in favour of ECDSA, EdDSA and post-quantum cryptography.
  - **Diffie-Hellman** with small groups, unverified or *export*-grade parameters: vulnerable to discrete log over small primes and to downgrades (Logjam, FREAK).
  - **Unvalidated, old or disputed elliptic curves**: avoid curves outside safe standards, without point / subgroup validation, or too weak.
4. **Historical protocols and primitives**
  - **SSLv2, SSLv3, TLS 1.0, TLS 1.1**: obsolete or broken (POODLE, BEAST, etc.); do not rewrite them in Rust to secure traffic.
  - **Non-cryptographic pseudo-random generators** (classic `rand`/`srand`): never for keys, nonces or IVs.

**Practical consequences (decision of 2026-11-24: removal)**
- **Removed from `crypto-core`**: MD4, MD5, MD5-SHA1, DES/3DES (and CMAC-3DES, KRB5KDF-3DES, KEK `DES3-WRAP`), RC2, RC4, IDEA, Blowfish, CAST5 (64-bit blocks), RSA PKCS#1 v1.5 encryption (and implicit rejection), DSA, TLS 1.0/1.1 PRF, DH groups `modp_1536` and `dh_1024_160`.
- **ECB**: the raw block primitive is no longer reachable outside the crate (`RawBlocks` token); only modes, AEADs, MACs and KDFs use it.
- **CBC**: governed by section 1.12. `AES-CBC` now exists only internally, for `PBES2` (`PKCS#8` / `PKCS#12`).
- **SHA-1**: governed by section 1.11. It remains allowed only as an identifier or index, in the bounded cases listed in section 1.11. **HMAC-SHA1 is no longer allowed.**
- **RSA**: moduli below 2048 bits refused everywhere (generation, import, signing, verification, encryption).
- **Finite-field DH**: moduli below 2048 bits refused (explicit parameters, named groups, generation).
- **Error message**: every proscribed primitive yields `Error::Prohibited { algorithm, reason }` ("… is prohibited by the OpenTLS security policy: …"), including when requested by its OpenSSL name (`crypto_core::policy::check_name`), instead of a plain "unknown algorithm".
- **Also removed**: RIPEMD-160 and PBKDF1 (OpenSSL names refused by `policy::check_name`).
- **Crate-internal only** (`pub(crate)` at most, never public nor in the ABI): the raw unpadded RSA operation (`RSA_NO_PADDING`).
- **What does not exist is not created**: MD2, SHA-0, RIPEMD-128, SSLv2/SSLv3/TLS 1.0/TLS 1.1, *export* suites, nor any similar algorithm (DES derivatives such as DESX or MDC-2, binary or old curves), even if OpenSSL still exposes them.
- A compatibility request involving one of these primitives is first reported as a deviation from this section, and is handled only on explicit decision.

## 1.10 Password-based encryption defaults (2026-11-25)
- **PBKDF2: 600,000 iterations by default** (PBKDF2-HMAC-SHA256, AES-256-CBC, 16-byte salt; OWASP 2023 recommendation), instead of OpenSSL's 2048, for every key or encrypted container **created** by OpenTLS (encrypted PKCS#8, PKCS#12, CLI: `genpkey`, `pkcs8`, `pkey`, `pkcs12`…). Deliberate deviation from section 1.2 in favour of section 1.1 (confidentiality): each password guess costs an attacker about 300 times more, for a few tens of milliseconds at opening; the files remain readable by OpenSSL.
- **PKCS#12: the MAC follows**, otherwise it would offer a cheap password test that cancels the gain: **PBMAC1** MAC (RFC 9579, PBKDF2-HMAC-SHA256, 600,000 iterations), read by OpenSSL ≥ 3.4. The classic MAC (PKCS12KDF) is not used by default: one iteration costs one digest versus two for PBKDF2-HMAC, so it would remain half as expensive to attack.
- `-iter` (and equivalent options) takes precedence; the `openssl_default()` presets of `formats-store` reproduce OpenSSL exactly on request.
- Reading: anti-DoS bounds in `formats_store::pkcs5::DecryptLimits` (PBKDF2 ≤ 10 million iterations), configurable. `scrypt` is removed (section 1.12).

## 1.11 SHA-1 policy: general prohibition, bounded exception for identifiers (2026-11-30)
This section replaces the SHA-1 rule of section 1.9.

**Forbidden (refused with `Error::Prohibited`, for generation and verification alike):**
- **Digital signatures**: RSA PKCS#1 v1.5 / PSS, ECDSA, or any other signature scheme using SHA-1.
- **Certificates, CSRs, CRLs and OCSP responses** signed with SHA-1: refused at issuance and at validation.
- **Modern cryptographic constructions**: HMAC-SHA1, SHA-1-based KDFs and PRFs (HKDF, PBKDF2, TLS PRF, PKCS12KDF, X9.63 ECDH KDF, MGF1 of OAEP/PSS…).
- **Any new emission** where SHA-256 or stronger can be required: OpenTLS never emits SHA-1 by default, even if OpenSSL does.

**Allowed only as a bounded, documented exception.** These uses are limited to identification or indexing. No security property relies on SHA-1's collision resistance:
1. **`CApath` index / subject hash** (`X509_NAME_hash`, `x509 -hash`, `-subject_hash`, `c_rehash` links): the index only locates candidates. Trust comes from full path verification (SHA-2+ signature, constraints).
2. **Existing SKI**: reading and `AKI`/`SKI` comparison of an identifier already present in a certificate. For new certificates, the SKI is computed by default with the truncated SHA-256 method (RFC 7093). The SHA-1 method (RFC 5280 §4.2.1.2) is used only on explicit compatibility request.
3. **OCSP `CertID` when the peer or responder requires it**: requests use SHA-256 by default. SHA-1 is used only on explicit request or if the responder does not recognise the SHA-256 `CertID`. On verification, a SHA-1 `CertID` in a response is accepted, but the response **signature** must be SHA-2+.
4. **Display and compatibility fingerprints** (`x509 -fingerprint -sha1`, `-text`, logs): informational output only, never used for a trust decision (pinning, identity comparison).

**Framing of the exception:**
- SHA-1 is reachable only through `crypto_core::sha1_id::sha1_identifier(usage, parts)` (introduced 2026-11-30). The use case is a mandatory parameter from the closed enum `Sha1Use` (`CapathIndex` = case 1, `SubjectKeyId` = case 2, `Ocsp` = case 3, `Fingerprint` = case 4), checked at compile time.
- SHA-1 is **neither** a `DigestAlgorithm` variant **nor** a `Digest`: HMAC, KDF, PRF, DRBG, signatures, MGF1 and OAEP cannot use it (enforced by typing). Requested by name as a generic digest (`SHA1`, `SHA-1`, OID `1.3.14.3.2.26`, `sha1WithRSAEncryption`, `ecdsa-with-SHA1`), it is refused (`Prohibited`).
- Current call sites: `x509 -hash` and `CApath` index (`pki-x509`: `display::name_hash`, `verify`), explicit `hash:sha1` option for SKI issuance (`pki-x509`), OCSP `CertID` (`ocsp::CertIdHash::Sha1`) and by-key `ResponderID` (RFC 6960), `fingerprint_sha1()` fingerprints of certificates and CRLs.
- Consequences: automatic SKI computation uses the RFC 7093 method (SHA-256 truncated to 160 bits), `hash:sha1` uses OpenSSL's SHA-1 method; RSA-PSS parameters whose digest or MGF1 is SHA-1, including by default (RFC 4055, or a key from `openssl genpkey -algorithm RSA-PSS -pkeyopt rsa_pss_keygen_md:sha256` without `rsa_pss_keygen_mgf1_md`), are refused; RSA-OAEP over SHA-1 no longer exists.
- Each call site cites this section (`// SHA-1: exception §1.11, case n`) and is covered by a test.
- Any new use outside cases 1 to 4 requires an explicit decision added here.

## 1.12 Removed primitives and formats, CBC exception (2026-11-30)
Decision of 2026-11-30, complementing section 1.9: the items below are **deleted from the code**. As in section 1.9, a request by OpenSSL name (OID, digest or cipher name) yields `Error::Prohibited` instead of a plain "unknown", wherever the name is recognisable. No new development is devoted to them.

- **Removed**: `SM2`, `SM3`, `SM4`, `Camellia`, `ARIA`, `SEED`, `scrypt`, `Ed25519ctx`, `Ed25519ph`, `Ed448ph`, `PKCS#9`, `conf`, `tls1_prf`, plus explicit *fail-closed* rejection of `TLS 1.2` (in addition to the obsolete versions `SSLv2`, `SSLv3`, `TLS 1.0` and `TLS 1.1` of section 1.9). **Changed 2026-12-05 (section 1.18)**: the TLS 1.2 PRF (`P_SHA256` / `P_SHA384`) is restored, and TLS 1.2 is allowed in the hardened profile only.
- **`CBC` exception (`PBES2`)**: bare or unauthenticated `CBC` encryption remains forbidden for transport or general encryption; `AES-CBC` is kept only internally (`pub(crate)`) for `PBES2` (`PKCS#8` / `PKCS#12`), with random salt, bounded derivation and strict validation of padding/decoding.

## 1.13 Extensions requested in a CSR: isolated reading, explicit filtered copy (2026-11-30)
Complements section 1.12 (`PKCS#9` module removed), without restoring it.

- **Isolated reading** (`pki-x509::csr`): CSR (`PKCS#10`) attributes are parsed only structurally (`SEQUENCE { type, SET OF value }`), to find `extensionRequest` (`PKCS#9`, `1.2.840.113549.1.9.14`) or, failing that, `msExtReq` (`1.3.6.1.4.1.311.2.1.14`), in OpenSSL's order. Other attributes (`challengePassword`, etc.) stay uninterpreted. An ambiguous list (duplicate attribute, empty set, several values, repeated or malformed extension) makes the CSR rejected.
- **Inspection**: requested extensions are exposed (`CertificationRequest::extensions`) and shown by `req -text`, but **never copied automatically**.
- **Explicit filtered copy** (`CertBuilder::apply_requested_extensions(requested, &RequestedExtensionPolicy)`):
  - allow-list of types, **empty by default** (nothing is copied without a CA decision); no equivalent of `copy_extensions = copyall`;
  - CA-reserved extensions are **never copied**, even if allow-listed: `SKI`, `AKI`, `nameConstraints`, `policyConstraints`, `policyMappings`, `inhibitAnyPolicy`;
  - an extension already set by the CA takes precedence over the request;
  - per-type checks: `basicConstraints` with `cA = TRUE` refused unless `allow_ca`; `keyUsage` bits outside `key_usage_mask` refused; `subjectAltName` decoded, non-empty, and each name subjected to the CA's `name_check`; any other type must be a single DER element;
  - report (`RequestedExtensionsReport`) of copied and discarded extensions with their reason, for logging; fail-closed mode `reject_on_refusal`: a single discarded extension makes issuance fail (`Error::RequestedExtensionRefused`).
- A CSR built by OpenTLS has no attributes, except the `extensionRequest` written on explicit request: the C ABI's `X509_REQ_add_extensions` and the high-level `opentls::CsrBuilder` (section 1.34, requested `subjectAltName`), through `pki_x509::csr::RequestBuilder::sign_with_extensions`. The CLI `req` still writes none; other PKCS#9 attributes stay retired.

## 1.14 `PKCS#12` bag attributes: isolated reading and writing (2026-11-30)
Complements section 1.12 (`PKCS#9` module removed), without restoring it.

- **Isolated reading** (`formats_store::pkcs12`): `bagAttributes` is parsed only structurally (`SEQUENCE { type, SET OF value }`). Only `friendlyName` (`1.2.840.113549.1.9.20`, a single `BMPString`, Basic Multilingual Plane, at most 255 characters) and `localKeyID` (`1.2.840.113549.1.9.21`, a single `OCTET STRING`) are interpreted; other attributes are ignored, as in OpenSSL. Duplicate type, empty set, multiple or mistyped values: PFX rejected.
- **Writing** (`pkcs12::export(key, cert, chain, friendly_name, password, params)`): optional `friendlyName` and `localKeyID` on the key and on its certificate; sorted `SET OF` (DER, X.690 §11.6); chain certificates without attributes.
- **`localKeyID` = `SHA-256` of the certificate** (32 bytes), a deliberate deviation from OpenSSL (`SHA-1`): it is a matching tag compared for equality, with no security requirement, and `SHA-1` is not an allowed case of section 1.11. OpenSSL reads and matches these PFX files; a `SHA-1` `localKeyID` produced by OpenSSL is read as is (no `SHA-1` computation).
- Unchanged: the classic MAC (`PKCS12KDF`) and `BER` remain removed (section 1.12); an OpenSSL PFX is readable only if produced with `-pbmac1_pbkdf2`.

## 1.15 ML-DSA + classical composite signatures (RFC 10073) (2026-12-02)
Decision of 2026-12-02, at the user's request. Hybrid signatures were deferred "until a chosen standard is settled" (`crypto-core.md` §1.6). That standard now exists: **RFC 10073** (*Composite ML-DSA for use in X.509 PKI*, Proposed Standard, November 2026, formerly `draft-ietf-lamps-pq-composite-sigs`). They therefore move into the active scope.

- **Module**: `crypto_core::pqc::composite` (`CompositeMlDsaParams`, `CompositeMlDsaPrivateKey`, `CompositeMlDsaPublicKey`). No new primitive: `M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ PH(M)`, then an ML-DSA signature (context = `Label`) and a classical signature over `M'`, concatenated. The signature is valid only if both components are.
- **Variants kept**: the 15 RFC variants whose two components are in the base. The RSA PKCS#1 v1.5 variants (`.38`, `.42`, `.44`) use the existing RSASSA-PKCS1-v1_5 signature (needed for X.509, `socle-actif.md`): its use is limited to these composites and to X.509 verification. RSAES-PKCS1-v1_5 decryption remains forbidden (§0.2).
- **Variants refused** (`Error::Prohibited`, `policy.rs`): `id-MLDSA65-ECDSA-brainpoolP256r1-SHA512` (`.47`), `id-MLDSA87-ECDSA-brainpoolP384r1-SHA512` (`.50`), `id-MLDSA87-ECDSA-P521-SHA512` (`.54`), because Brainpool and P-521 are removed (§1.12).
- **Encoding** (RFC 10073 §4): public key `pkML ‖ pkTrad`, private key `ML-DSA seed (32 bytes) ‖ skTrad`, signature `sigML ‖ sigTrad`. Classical components in strict DER (`RSAPublicKey`, `RSAPrivateKey` version 0, `ECPrivateKey` without public key, `Ecdsa-Sig-Value`) or raw (EdDSA). Since `crypto-core` does not depend on `formats-store`, a minimal DER reader/writer limited to these four structures is internal to the module.
- **Validation**: vectors from the RFC's appendix E (`tests/data/composite_mldsa_rfc10073.txt`, repository `lamps-wg/draft-composite-sigs`, commit `f0627ab`). OpenSSL 4.0 does not know these algorithms: no differential test.
- **Outside this decision**: OIDs in `pki-x509` (certificates, CSRs), PKCS#8 in `formats-store`, `compat-openssl` ABI and CLI. Each will be a separate batch. *(Done since: sections 1.35 and 1.36.)*

## 1.16 AEAD decryption through the C ABI: a single `Update`, tag set first (2026-12-02)
Decision of 2026-12-02, chosen by the user for the `EVP_CIPHER` batch of `compat-openssl`.

OpenSSL returns plaintext from `EVP_DecryptUpdate` onwards and checks the tag only in `EVP_DecryptFinal_ex`, which contradicts OpenTLS's rule: never return unauthenticated plaintext. Holding the plaintext until `Final` is not safely possible: `EVP_DecryptFinal_ex` does not receive the output buffer size, and OpenSSL documents that it writes at most one block (0 bytes in GCM). A program decrypting piecewise into a small buffer would suffer a memory overflow.

- **Rule**: for AES-GCM, ChaCha20-Poly1305 and AES-GCM-SIV, the expected tag must be set (`EVP_CTRL_AEAD_SET_TAG` or the `tag` parameter) **before** the ciphertext, and the whole ciphertext must be passed in **a single** `EVP_DecryptUpdate`. That call checks the tag and then writes the plaintext; otherwise it writes nothing and returns 0, and `EVP_DecryptFinal_ex` also returns 0.
- **Explicit rejections**: ciphertext without a prior tag (`tag not set`), second data `Update` (`update call out of order`), wrong tag (`cipher operation failed`). Each carries a text explaining the rule.
- **Consequence**: OpenSSL's example that sets the tag just before `Final` is rejected. Programs must set the tag before the ciphertext, which OpenSSL already allows.
- **Encryption**: stays streaming, as in OpenSSL, since partial ciphertext reveals nothing. `crypto-core` provides `Gcm::sealer` and `ChaCha20Poly1305::sealer` for this. There is deliberately no decryption equivalent.
- **Short tags**: on decryption, a GCM tag shorter than 12 bytes is refused (SP 800-38D appendix C). ChaCha20-Poly1305 and GCM-SIV require 16 bytes.
- AES-KW / KWP wrapping is not affected: integrity is checked in the same call.

## 1.17 Added to the base: AES-192, AES-SIV, Argon2d / Argon2i, inverse AES-KW wrapping (2026-12-05)
Decision of 2026-12-05, taken by the user. These items were in the code, neither in the base nor in the removal list (`socle-actif.md` §9); they are **promoted** to the active base, as kept and maintained primitives:

- **AES-192** (FIPS 197): same core as AES-128/256, used by existing files (PKCS#8 / PKCS#12 read, `enc`, AES-KW-192).
- **AES-SIV** (RFC 5297): deterministic, nonce-misuse-resistant AEAD. **CMAC** stays an **internal** building block (S2V): CMAC, GMAC, KMAC as public MACs remain removed (§1.12).
- **Argon2d and Argon2i** (RFC 9106): variants of the same function; **Argon2id remains the default** for any password-based encryption emitted by OpenTLS (§1.10). BLAKE2b stays internal to Argon2.
- **Inverse AES-KW / KWP wrapping** (OpenSSL's `AES-*-WRAP-INV`, `AES-*-WRAP-PAD-INV`): same RFC 3394 / 5649 construction with the inverse block function; integrity is checked in the same call (§1.16 does not apply).

RSA PKCS#1 v1.5 signatures with SHA-2, pending here, were settled on 2026-12-18 (section 1.25).

## 1.18 Hardened TLS 1.2 and a TLS stack without external library (2026-12-05)
Decision of 2026-12-05, taken by the user. It changes CLAUDE.md §0.2 and §0.4, and sections 1.3 (rustls dropped) and 1.12 (TLS 1.2 PRF and TLS 1.2 rejection). **Changed 2026-12-06 (sections 1.20 to 1.22)**: 0-RTT (opt-in), DTLS 1.3 and hardened DTLS 1.2, ECH and external PSKs are allowed; contrary statements below ("DTLS refused", "without 0-RTT", ECH deferred) are superseded by those sections.

- **In-house stack**: `tls-proto` is written entirely within the project, without rustls or any other TLS library, on `crypto-core`, `formats-store` and `pki-x509`, as a state machine without network I/O (`docs/specs/tls-proto.md`).
- **Versions**: **TLS 1.3 by default**. TLS 1.2 is negotiated only if the application explicitly allows it (lowered minimum version); downgrade protection (`ServerHello.random` sentinel values, RFC 8446 §4.1.3) stays active. SSLv2, SSLv3, TLS 1.0, TLS 1.1 and DTLS remain refused *fail-closed*. [Superseded by §1.20–§1.22 for DTLS (DTLS 1.3 and hardened DTLS 1.2 allowed); kept as recorded.]
- **Hardened TLS 1.2 profile**, limited to the `crypto-core` base algorithms:
  - **ECDHE-only** key exchange: `X25519`, `X448`, `secp256r1`, `secp384r1` (RFC 8422), with validation of received points; no RSA key exchange, no DHE, no static DH; no post-quantum hybrid (no standard for TLS 1.2);
  - **AEAD-only** suites: `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` (`0xC02B`), `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` (`0xC02C`), `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` (`0xC02F`), `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` (`0xC030`), `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256` (`0xCCA9`), `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256` (`0xCCA8`); no CBC, RC4, 3DES, NULL, export or SHA-1 suite;
  - AES-GCM explicit nonce equal to the sequence number (never random), ChaCha20-Poly1305 per RFC 7905;
  - **PRF** `P_SHA256` / `P_SHA384` (RFC 5246 §5), restored in `crypto-core` for this sole use; the C ABI `EVP_KDF` `TLS1-PRF` stays refused;
  - handshake signatures: `rsa_pss_rsae_*` / `rsa_pss_pss_*` (SHA-256/384/512), `ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384`, `ed25519`, `ed448`; neither RSA PKCS#1 v1.5 nor SHA-1 in the handshake (PKCS#1 v1.5 stays accepted in certificate signatures, as in TLS 1.3);
  - **Extended Master Secret** (RFC 7627) **mandatory**: without it, the handshake is refused;
  - **renegotiation refused** (the RFC 5746 extension only signals it); no compression, *Heartbeat*, truncated HMAC or *Encrypt-then-MAC* (irrelevant without CBC);
  - resumption via **tickets** (RFC 5077) bound to the *Extended Master Secret*; no server-side session IDs.
- **TLS 1.3** unchanged: 1-RTT, `HelloRetryRequest`, `KeyUpdate`, PSK resumption in `psk_dhe_ke` mode only, without 0-RTT [superseded by §1.20: opt-in 0-RTT; kept as recorded]; hybrid groups `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` preferred; ML-DSA allowed in `signature_algorithms`.
- **Common to both versions**: SNI, ALPN, `status_request` (OCSP stapling), `record_size_limit` (RFC 8449), optional client authentication; identity per RFC 9525 via `pki-x509`. Deferred: certificate compression (RFC 8879), ECH [superseded by §1.20: ECH implemented; kept as recorded], SCT, composite signatures in TLS, `max_fragment_length`.
- **Secret log** (`SSLKEYLOGFILE`): refused by default, only through an explicit API setting, never through an environment variable.
- **Validation**: interoperability with `openssl s_client` / `s_server` in both versions, RFC 8448 traces, fuzzing of the record layer and messages.

## 1.19 QUIC version 1 on the TLS 1.3 stack (2026-12-05)
Decision of 2026-12-05, taken by the user. It changes CLAUDE.md §0.4: QUIC, absent from the v1 scope, is **promoted** into `tls-proto`. **Changed 2026-12-06 (section 1.21)**: only the TLS interface for an external QUIC stack remains; the transport (RFC 9000, 9002) is removed.

- **Scope**: QUIC version 1 (RFC 9000), its TLS 1.3 security (RFC 9001) and loss detection and congestion control (RFC 9002), in `tls-proto` (module `quic`), as a state machine **without I/O** like TLS: the application supplies and collects UDP datagrams, and the clock. Deferred: QUIC v2 (RFC 9369), multipath, unreliable datagrams (RFC 9221), HTTP/3.
- **TLS**: TLS 1.3 only (RFC 9001 §4.2), same suites, groups (post-quantum hybrids preferred) and signatures as TLS 1.3; ALPN **mandatory** (otherwise `no_application_protocol` alert); `quic_transport_parameters` extension; no `ChangeCipherSpec`, no TLS `KeyUpdate`, no `EndOfEarlyData`. **No 0-RTT** (as in TLS); ticket resumption in `psk_dhe_ke`.
- **Packet protection** (RFC 9001 §5): base AEADs (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305), nonce = IV ⊕ packet number, confidentiality and integrity limits of §6.6 enforced (key update or close). *Initial* keys derive from a public salt and the connection ID: they only protect against off-path tampering, not confidentiality, as the RFC intends.
- **Bounded exception to ECB mode** (§1.9): header protection (RFC 9001 §5.4) encrypts **a single block** of ciphertext sample with AES (or draws 5 bytes of ChaCha20 keystream) to mask the first byte and the packet number. It is provided by a dedicated `crypto-core` construction (`aead::QuicHeaderProtection`), which returns only the 5-byte mask; raw block encryption stays unreachable outside the crate.
- **Retry packet integrity** (RFC 9001 §5.8): AES-128-GCM under the public key and nonce fixed by the RFC; an integrity check against errors and off-path tampering, with no confidentiality value.
- **Validation**: RFC 9001 appendix A vectors; interoperability with `openssl s_client -quic` and the OpenSSL 4.0 QUIC server (`SSL_new_listener`: `s_server` has no QUIC mode); mutated datagrams and truncated frames.


## 1.20 0-RTT, DTLS, ECH, QUIC v2 and HTTP/3 (2026-12-06)
Decision of 2026-12-06, taken by the user. It changes CLAUDE.md §0.4 and section 1.19: these five items, deferred until then, are **promoted** into `tls-proto`, still as state machines **without I/O**. **Changed the same day (section 1.21)**: QUIC version 2 and HTTP/3 are removed; 0-RTT, DTLS 1.3 / 1.2 and ECH remain.

- **0-RTT** (RFC 8446 §2.3, §4.2.10, §8; RFC 9001 §4.6): TLS 1.3 and QUIC only, never TLS 1.2. **Disabled by default** on both sides; the server advertises it in its tickets (`max_early_data_size`) only on explicit request. Early data is neither *forward secret* nor replay-protected: the API delivers it separately (`early data`) so the application does not confuse it with 1-RTT data. Server-side anti-replay (§8): **single-use** ticket (bounded registry of consumed identifiers, kept until expiry) and a freshness window on the ticket age; any doubt **rejects the 0-RTT** (fallback to 1-RTT), never the connection. `EndOfEarlyData` in TLS; absent in QUIC.
- **DTLS**: **DTLS 1.3** (RFC 9147) by default; **DTLS 1.2** (RFC 6347) only in the hardened profile on explicit request, with the same constraints as TLS 1.2 (section 1.18: ECDHE + AEAD, *Extended Master Secret* mandatory, no renegotiation). DTLS 1.0 remains forbidden (§0.2). *Cookie* exchange (`HelloRetryRequest` in 1.3, `HelloVerifyRequest` in 1.2), anti-replay window, retransmission driven by a caller-supplied timer, record number protection (RFC 9147 §4.2.3): the bounded ECB exception of section 1.19 (one-block mask, `aead::QuicHeaderProtection`) also applies to this mask, derived from `sn_key`. No 0-RTT, `KeyUpdate` or ECH in DTLS.
- **ECH** (Encrypted Client Hello, draft-ietf-tls-esni-25 [published as RFC 9849], the profile implemented by OpenSSL 4.0): client and server, TLS 1.3 and QUIC, `retry_configs`, GREASE. **Bounded exception to section 1.12 for HPKE** (RFC 9180): *base* mode only, KEMs `DHKEM(X25519, HKDF-SHA256)` and `DHKEM(P-256, HKDF-SHA256)`, KDF HKDF-SHA256/384/512, base AEADs (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305). It lives in `crypto-core` (module `hpke`) for ECH's sole use; the name "HPKE" stays refused (`Error::Prohibited`) in `compat-openssl` and `cli`, which do not expose it.
- **QUIC version 2** (RFC 9369) and **compatible version negotiation** (RFC 9368, `version_information` parameter); version 1 stays the default initial version.
- **HTTP/3** (RFC 9114) and **QPACK** (RFC 9204) over `quic::Connection`, module `h3` of `tls-proto`. QPACK without dynamic table (`SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0`, compliant with RFC 9204 §3.2.3): static table, literals and Huffman decoding. No *server push* (the client never sends `MAX_PUSH_ID`), no extended CONNECT, no HTTP datagrams.
- **Still deferred**: QUIC multipath, unreliable datagrams (RFC 9221), renegotiation.
- **Validation**: interoperability with OpenSSL 4.0 (`-early_data`, `-ech_*`, `-dtls1_2`, QUIC) and `curl --http3` (ngtcp2/nghttp3) where an oracle exists; RFC vectors (HPKE appendix A, QUIC v2 appendix A, QPACK/Huffman); DTLS 1.3, QUIC v2 and QUIC 0-RTT, which have no system oracle, are validated in memory.

## 1.21 Refocus on TLS / DTLS: QUIC transport and HTTP/3 removed (2026-12-06)
Decision of 2026-12-06, taken by the user after an architecture discussion. It changes CLAUDE.md §0.4 and sections 1.19 and 1.20.

- **Scope**: `tls-proto` is a TLS / DTLS library (with the associated PKI and ALPN negotiation), with no application protocol or transport. Still active: TLS 1.3, hardened TLS 1.2, DTLS 1.3, hardened DTLS 1.2, ticket resumption and 0-RTT (opt-in), `KeyUpdate`, post-quantum hybrids, OCSP *stapling*, mTLS, ALPN, ECH (bounded HPKE, §1.20), controlled exporter and *keylog*, anti-DoS caps. Coming within this scope: external PSKs, hot-swappable *trust store*.
- **QUIC**: only the **TLS interface for an external QUIC stack** is kept (RFC 9001 §4, §8: QUIC-mode handshake, per-level secrets, transport parameters, 0-RTT secret and context), like BoringSSL: transport is left to applications and dedicated libraries (ngtcp2, quiche, web servers). The **QUIC transport** (packets, streams, loss, congestion, migration, endpoint, Retry, QUIC v2 and compatible version negotiation) is **removed from the code**, together with **batch 6d of `compat-openssl`** (`OSSL_QUIC_*_method`, streams, `SSL_new_listener`, `BIO_ADDR`), its tests, fuzz targets and measurements. Git history keeps them. **Note (2026-12-15)**: `BIO_ADDR_*` (with `BIO_s_datagram` and `BIO_dgram_*` controls) was reintroduced in batch 6k of `compat-openssl`, solely to carry DTLS over UDP sockets (`DTLSv1_listen`, peer addresses); no QUIC transport comes back with it.
- **HTTP/3** and **QPACK**: out of scope (application protocols, the role of web servers and libraries such as nghttp3); never to be integrated into the repository.
- **`aead::QuicHeaderProtection` construction** (ECB exception of section 1.19): kept, because DTLS 1.3 uses it to encrypt record numbers (RFC 9147 §4.2.3, §1.20).
- **C ABI QUIC interface** (OpenSSL 3.5's `SSL_set_quic_tls_cbs`, used by ngtcp2): **exposed on 2026-12-06, by user decision** (option "A"): `SSL_set_quic_tls_cbs`, `SSL_set_quic_tls_transport_params`, `SSL_set_quic_tls_early_data_enabled` (with `SSL_get_early_data_status` and `SSL_SESSION_get_max_early_data`), **without relaxing the blacklist**. Packet protection stays with the QUIC stack: `libngtcp2_crypto_ossl` asks libcrypto for `EVP_aes_*_ecb` and raw ChaCha20 for header protection, which OpenTLS refuses (CLAUDE.md §0.2); so ngtcp2 end to end on OpenTLS's libcrypto does not work, while a stack that protects its packets with its own code or another library does. Exposing ECB in the ABI for this sole use (option "B") was rejected: nothing there would restrict ECB to QUIC callers. **Confirmed by the user on 2026-12-06**: no bounded AES-ECB / raw ChaCha20 exception in the libcrypto ABI, even limited to one block per call; the blacklist (CLAUDE.md §0.2) forbids it, the use is very rare and the compatibility risk low. The ngtcp2 limitation stays documented (`docs/compat-openssl-abi.md`, QUIC section); do not propose this exception again. On the `tls-proto` side, the server can choose its transport parameters upon receiving the client's (`TransportParametersResponder`, `ServerConnection::new_quic_responder`), like OpenSSL's `got_transport_params` callback.

## 1.22 External PSKs, DTLS 1.3 `KeyUpdate`, hot-swappable trust store (2026-12-06)
Decision of 2026-12-06, taken by the user ("go pour 1 2 3") on the three remaining items of section 1.21's scope.

- **External PSKs** (RFC 8446 §4.2.11, RFC 9257): TLS 1.3 (and DTLS 1.3, same core) only, **`psk_dhe_ke` mode only** (ephemeral key exchange always present, forward secrecy); `psk_ke` (PSK only) never selected. Key of 16 to 256 bytes, hash function SHA-256 or SHA-384, identity of 1 to 1024 bytes. Client: `ClientConfig::with_external_psk`, offered after any ticket; if not selected, the handshake uses certificates, verified as usual. Server: `ServerConfig::with_external_psks` (trait `PskStore`); if selected, no certificate and no `CertificateRequest` (the PSK authenticates both peers, even if a client certificate is otherwise required), suite chosen from the PSK's hash function. No 0-RTT, no TLS 1.2 (TLS 1.2 PSK suites are outside the hardened profile), no RFC 9258 importer.
- **`KeyUpdate` in DTLS 1.3** (RFC 9147 §8): sent in the current epoch; sending switches epoch only on its ACK, one in flight at most; receiving switches to the next epoch on receipt (two epochs kept); answered when the peer requests it; automatic update before the AES-GCM confidentiality limit. 16-bit epochs (at most 65,532 updates per connection). Not in DTLS 1.2 (absent from the protocol).
- **Hot-swappable trust store**: `SharedTrustStore` replaceable as a whole (anchors and CRLs together, lock owned by the object, no global lock, CLAUDE.md §0.1); each verification takes the current store, already verified connections are not re-evaluated (ongoing sessions are not cut). A ticket records the trust generation under which the peer chain was verified (1 at creation, then one per replacement; `compat-openssl` derives it from the `X509_STORE` content, so equal stores in two processes share it) and is not resumed under another; generation 0 means unknown (session read from the OpenSSL DER format, which has no field for it) and is accepted, as OpenSSL does (2026-12-16).

## 1.23 `c-shim` renamed `compat-openssl`; vault, PASETO and CLI in existing crates (2026-12-07)

Decision of 2026-12-07, taken by the user.

- **Rename**: the `c-shim` crate becomes `compat-openssl` (directory `crates/compat-openssl`, documents `docs/specs/compat-openssl.md` and `docs/compat-openssl-abi.md`, script `scripts/compat-openssl-diff.sh`). The name states the target: the OpenSSL 4.0 C ABI. Nothing changes for programs (`libcrypto.so.4`, `libssl.so.4`, exported names, Rust library `opentls_crypto`). Earlier sections of this file now use the new name.
- **Long-term goal**: a BoringSSL-compatible variant, shipped separately and never installed alongside the OpenSSL variant. Deferred until a target program needs it; when created, the common code of `compat-openssl` will be extracted into an internal crate (`compat-core`). Until then, that code stays as modules of `compat-openssl`.
- **Number of crates**: a crate exists only if the compiler must enforce a boundary there (`unsafe` rule, dependency direction, deliverable type, separate use). Consequently:
  - the **secret vault** (`sealed-data` in working documents) is a module `crypto_core::vault`, built on `crypto_core::secret` (locked memory, wiping): per-context vault (no global lock), typed handles with a generation counter, operations performed inside the vault, explicit export refused by default;
  - **PASETO** is a module `formats_store::paseto` (token format, depends only on `crypto-core`); versions and any exceptions: separate decision, before its batch;
  - the **CLI** is the `cli` crate planned by CLAUDE.md (program `opentls`, specification `docs/specs/cli.md`); the key generation it needs lives in `formats_store::key::PrivateKey::generate`;
  - neither the vault nor PASETO go into `compat-openssl` (CLAUDE.md §0.3: no cryptographic or parsing logic) or into the CLI (not reusable): those only use them.

## 1.24 PASETO v5 and v6.public (2026-12-07)

Decision of 2026-12-07, taken by the user. It promotes PASETO (signed or encrypted tokens) into `formats-store` (module `formats_store::paseto`, §1.23).

- **Allowed versions** (specification `paseto-standard/paseto-spec`, merged 2026-12-04; vectors `paseto-standard/test-vectors` `v5.json`, `v6.json`):
  - **`v5.local`**: AES-256-CTR + HMAC-SHA-384 (*encrypt-then-MAC*), keys derived by HKDF-SHA-384 with the 32-byte nonce in `info`, 48-byte tag checked in constant time **before** any decryption;
  - **`v5.public`**: pure ML-DSA-87, empty context (public key 2592 bytes, signature 4627);
  - **`v6.public`**: pure ML-DSA-44, empty context (public key 1312 bytes, signature 2420).
- **Refused versions** (`Error::Prohibited`, explicit text): **PASETO v1 to v4** (v4 forbidden by user decision; v1 to v3 obsolete) and **`v6.local`** (XChaCha20 + BLAKE2b, removed: §1.12).
- **Bounded AES-256-CTR exception**: CTR mode (unauthenticated, removed from the public API, §1.12) is allowed **only** inside `crypto_core::paseto`, which exposes only the complete authenticated `v5.local` construction (derivation, CTR, HMAC checked before decryption). Same principle as AES-CBC in PBES2 (§1.12) and HPKE for ECH (§1.20).
- **Algorithm lucidity**: the algorithm is bound to the key, never to the token header (distinct key types per version and purpose); the `crypto_core::vault` vault can hold the keys.
- **Out of scope**: PASERK (key serialisation and sealing), CBOR format (`v5c`), interpretation of JSON claims (the content is returned to the application as bytes).

## 1.25 RSASSA-PKCS1-v1_5 signatures in the base (2026-12-18)

Decision of 2026-12-18, taken by the user. It settles the item left pending by section 1.17 and `socle-actif.md` §9. The code already provided these signatures (X.509, composites, CLI, C ABI). They now belong to the base, within the bounds below. RSAES-PKCS1-v1_5 **encryption** is not concerned and stays forbidden.

- **Allowed**: generation and verification of RSASSA-PKCS1-v1_5 signatures (RFC 8017 §8.2) with SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384 or SHA3-512, on keys of at least 2048 bits. Verification re-encodes the expected block and compares it in constant time; it never parses the recovered block. Every produced signature is verified before it is returned (fault countermeasure, section 1.1).
- **Uses**: X.509 certificates, CSRs, CRLs and OCSP responses, at issuance and verification (the most common signature of the Web PKI); the RSA variants `.38`, `.42` and `.44` of RFC 10073 composites (section 1.15); `dgst -sign` / `-verify`, `req` and `x509`; the C ABI (`EVP_DigestSign*`, `EVP_PKEY_sign` with `RSA_PKCS1_PADDING`, lot 4c).
- **C ABI without a digest**: `EVP_PKEY_sign` / `EVP_PKEY_verify` without `EVP_PKEY_CTX_set_signature_md` sign the caller's bytes as given, with type-1 padding and no `DigestInfo` (OpenSSL's `pkeyutl -sign`; `alg = None` in `crypto_core::rsa`). This is padded RSA, not raw RSA (`RSA_NO_PADDING` stays refused). It is kept for ABI compatibility; what is signed is the caller's responsibility.
- **Still refused**:
  - in TLS 1.3 and hardened TLS 1.2 handshakes (`rsa_pkcs1_*` in `CertificateVerify` and `ServerKeyExchange`, section 1.18). Certificate chains signed this way stay accepted (RFC 8446 §4.2.3);
  - with SHA-1, MD5 or any digest outside the base (sections 1.11 and 1.12);
  - with RSA keys below 2048 bits;
  - RSAES-PKCS1-v1_5 encryption and decryption (Bleichenbacher; section 1.9, CLAUDE.md §0.2).
- **Defaults**: where OpenSSL chooses PKCS#1 v1.5 (`req` / `x509` with an RSA key, the default padding of `EVP_DigestSign`), OpenTLS does the same for ABI compatibility (section 1.2). RSA-PSS stays available through the key type (`RSA-PSS`) or an option.
- **Validation (already in place)**: signatures byte-identical to OpenSSL's (`libcrypto_lot4c.c`, `scripts/cli-diff.sh`), RFC 10073 vectors, constant-time audit (`scripts/ct-audit.sh`).

## 1.26 CLI: `paseto` and `pkcs8` subcommands, `enc` refused (2026-12-18)

Decision of 2026-12-18, taken by the user ("short batch"). It completes the CLI lots of section 1.23.

- **`opentls paseto`** (no `openssl` equivalent; specification `docs/specs/cli.md` §5): modes `-genkey`, `-encrypt` / `-decrypt` (`v5.local`), `-sign` / `-verify` (`v5.public`, `v6.public`), with options `-footer` (expected footer on opening, compared in constant time) and `-implicit`.
  - The `v5.local` key is a file of exactly 32 raw bytes. It goes into the vault as soon as it is read, and `-genkey` writes it with mode `0600`.
  - Signing keys are the PKCS#8 / SPKI keys of `genpkey -algorithm ML-DSA-87 | ML-DSA-44` (OpenTLS or OpenSSL), in seed or expanded form. The version follows the key (ML-DSA-87 → v5, ML-DSA-44 → v6; any other key is refused), so there is no `-version` option (algorithm lucidity, section 1.24).
  - PASERK stays out of scope.
  - Library additions in `formats_store::paseto`: `SecretKey::from_ml_dsa`, `PublicKey::from_ml_dsa`, `Version::for_params`.
- **`opentls pkcs8`**: compatible with `openssl pkcs8` (`-topk8`, `-nocrypt`, `-traditional`, `-v2`, `-v2prf`, `-iter`, `-noiter`, `-saltlen`).
  - Without `-topk8`, only PKCS#8 is read, through the new `PrivateKey::from_pkcs8_pem` (`formats-store`).
  - Encryption is PBES2 only (sections 1.10 and 1.12), with 600,000 iterations by default.
  - `-v1` and `-scrypt` are refused with the policy text.
  - Deliberate deviation: `-traditional` on a type without a traditional form is an error, where OpenSSL writes nothing and exits with 0.
- **`enc` refused**: `openssl enc` offers only unauthenticated modes (CBC, CTR, CFB, OFB, ECB, keys from `EVP_BytesToKey` or PBKDF2) and refuses AEAD ciphers ("AEAD ciphers not supported", checked against OpenSSL 4.0). No form of it is both compatible and allowed by CLAUDE.md §0.2. `opentls enc` therefore exits with an explicit text pointing to `paseto -encrypt` for files and to `pkcs8 -topk8` / `-aes256` for private keys. Defining an OpenTLS-specific `enc` format would require a separate decision.
- **Validation**: unit tests of both modules and `scripts/cli-diff.sh` (conversions identical to `openssl pkcs8` for every key family, encrypted files read in both directions, policy refusals, `paseto` round trips with OpenSSL ML-DSA keys).

## 1.28 v1 target programs, C ABI extension, post-handshake auth, `BN_*`, packaging (2026-12-21)

Decision of 2026-12-21, taken by the user. It answers the open points of the v1 exit criteria (roadmap section since deleted, see section 1.38), of `compat-openssl.md` ("Target binaries") and of `docs/packaging.md`.

- **v1 target programs** (Fedora builds, `BIND_NOW`: every OpenSSL symbol imported by the program **and by its libraries** must be exported):
  - servers: **nginx**, **lighttpd** (`mod_openssl`), **Apache httpd** (`mod_ssl`);
  - clients: **curl** and the libraries it loads (libcurl, libldap, libssh, libfido2, libk5crypto; `git-remote-https` and `ldapsearch` follow), **Python** `ssl` and `hashlib`, coreutils **`sha256sum`**;
  - already loading: rsync, sqlcipher.
  - **wget** (wget2; added on 2026-12-22 at the user's request): its TLS goes through GnuTLS, but the OpenSSL symbols imported by its libraries (libunbound: `SHA384`, `SSL_get0_peername`) are exported and it gets functional cases.
  - Not a target: the `openssl` CLI (replaced by `opentls`).
  - On 2026-12-21, 302 symbols are missing for this set (measured with `nm -D` against the Fedora 45 packages). Loading is necessary, not sufficient: each program gets functional cases in `scripts/system-integration.sh`.
- **Forbidden mechanisms imported by these programs: exported and refused**, following the existing rule (`docs/compat-openssl-abi.md`: refused constructors stay exported, the program loads and the call fails with a readable error, never a silent fallback):
  - SRP (`SRP_*`, `SSL_*_srp_*`), renegotiation (`SSL_renegotiate`), compression (`COMP_*`, `SSL_COMP_*`, `SSL_get_current_compression` returns `NULL`);
  - `MD5_*`, `DES_*`, one-shot `SHA1()` (section 1.11: no exception applies to an anonymous one-shot hash);
  - finite-field DH (`DH_*`, `PEM_read*_DHparams` return `NULL` with an error; `SSL_CTX_set0_tmp_dh_pkey` fails);
  - FIPS mode (`EVP_default_properties_enable_fips(…, 1)` fails, `0` succeeds);
  - kTLS (`SSL_sendfile` returns -1 with an error; superseded by section 1.38: kernel TLS is implemented, `SSL_sendfile` works once the sending direction is in the kernel), certificate compression (`SSL_CTX_compress_certs` returns 0: no zlib / brotli / zstd in the project);
  - curves outside the base (`EC_GROUP_new_by_curve_name` for P-521, secp256k1… returns `NULL`), RSA keys below 2048 bits at use.
- **TLS 1.3 post-handshake client authentication is implemented** (RFC 8446 §4.2.6, §4.6.2): client extension `post_handshake_auth`, server `CertificateRequest` after the handshake, client `Certificate` / `CertificateVerify` / `Finished`, in `tls-proto`, exposed by `SSL_CTX_set_post_handshake_auth`, `SSL_set_post_handshake_auth` and `SSL_verify_client_post_handshake`. Not in TLS 1.2 (renegotiation stays forbidden) nor in DTLS.
- **`BN_*` API in constant time**: the bignum API (`BN_CTX_*`, `BN_div`, `BN_sub`, `BN_is_bit_set`, … and the low-level `EC_*`, `ECDSA_SIG_*`, `RSA_*` objects used by libssh and libfido2) is built on the arithmetic of `crypto-core`. Any operation that may involve a secret value (arithmetic, modular exponentiation and inversion, comparisons, `EC_POINT_mul`) runs in time independent of the values (it depends only on public sizes); `BN_FLG_CONSTTIME` is accepted and changes nothing. Only conversions and printing, whose output reveals the value anyway, may be variable-time. Curve operations are limited to the curves of the base (P-256, P-384).
- **Packaging: options A + B of `docs/packaging.md`**: private directory `/usr/lib64/opentls/` (Debian: `/usr/lib/x86_64-linux-gnu/opentls/`), no `ld.so.conf.d` entry and no `ldconfig` call, `/usr/bin/opentls-run` launcher (`LD_LIBRARY_PATH`), `opentls.pc` and development symlinks in the private directory for `RUNPATH` builds. Option C (renamed sonames) is not shipped.

## 1.29 SHA-1 as a plain digest in the C ABI, alignment of four deviations, application ticket keys (2026-12-21)

Decision of 2026-12-21, taken by the user, after running nginx 1.30 (Fedora) on OpenTLS (`scripts/system-integration.sh`, nginx cases).

- **Fifth bounded SHA-1 exception (extends section 1.11): plain digest in the C ABI.** nginx derives its session id context (`ngx_ssl_session_id_context`) from a SHA-1 of its configuration, certificates (`X509_digest`) and CA names (`X509_NAME_digest`) as soon as an `ssl` block exists, and stops at startup if `EVP_DigestInit_ex(EVP_sha1())` fails. That value is a cache partition key; no security property relies on its collision resistance.
  - `EVP_sha1()` and `EVP_MD_fetch("SHA1")` return a usable digest, accepted only for **plain hashing**: `EVP_Digest`, `EVP_DigestInit(_ex)` / `Update` / `Final(_ex)`, `X509_digest`, `X509_NAME_digest`, `X509_pubkey_digest`, `ASN1_item_digest`.
  - Still refused with SHA-1 (section 1.11 unchanged): signing and verification (`EVP_DigestSign*` / `Verify*`, `EVP_PKEY_sign` / `verify` with a SHA-1 signature digest, `X509_sign`, `X509_verify`, OCSP / CRL / CSR signatures), HMAC (`HMAC`, `EVP_MAC` "HMAC" with SHA-1, `EVP_PKEY_new_mac_key` used with SHA-1), every KDF and PRF (PBKDF2, HKDF, TLS PRF, PKCS12KDF, X9.63), MGF1 and OAEP / PSS digests, TLS, and the one-shot `SHA1()` and `SHA1_*` legacy functions (section 1.28).
  - The refusal is applied where the digest is consumed (signature, MAC, KDF contexts), never by the constructor; the error text stays the section 1.11 policy text.
  - The CLI and the Rust API do not change: `opentls dgst -sha1` stays refused (only `x509 -fingerprint -sha1`, exception 4, already exists).
- **Four deviations aligned with OpenSSL** (the user chose OpenSSL's behaviour over the stricter one):
  - `EC_KEY_set_private_key` accepts what OpenSSL accepts; the scalar is still checked when the key is used (signing, ECDH);
  - `EVP_PKEY_assign` and `EVP_PKEY_copy_parameters` modify a key even if it is shared, as OpenSSL;
  - `PEM_read_*` / `PEM_write_*` with neither password callback nor password prompt on the terminal through the default UI method (`UI_OpenSSL`), as OpenSSL; `OSSL_STORE` prompts only when the caller passes a UI method (e.g. `UI_get_default_method()`): with a NULL UI method it fails without prompting ("passed invalid argument", "unable to get passphrase"), as OpenSSL 4.0.4; `PEM_X509_INFO_read_bio` never prompts: an encrypted PKCS#8 key is kept undecrypted (`enc_data`), as OpenSSL;
  - after a TLS 1.3 post-handshake authentication, the server sends a new session ticket, as OpenSSL.
- **Application ticket keys: deviation accepted.** With `SSL_CTX_set_tlsext_ticket_key_evp_cb` (nginx `ssl_session_ticket_key`), OpenSSL seals tickets with AES-CBC + HMAC, forbidden outside PBES2 (section 1.12). OpenTLS seals them with AES-256-GCM under a key derived from the AES and HMAC keys the callback sets. Resumption works between OpenTLS servers sharing a key file; tickets are not interchangeable with OpenSSL servers (a mixed fleet falls back to a full handshake).

## 1.30 TLS additions without new API: pure ML-KEM and MLKEM1024X448 groups, GREASE, must-staple, ticket key rotation (2026-12-22)
Decision of 2026-12-22, taken by the user after triaging a list of suggested additions (`Prompt.md`). Rule of the batch: **no new public API** (no new builder method, no new exported C symbol); features are automatic or configured through existing calls. Items of that list that contradict earlier decisions stay out: ECB / raw AES-CTR / raw ChaCha20 in the ABI (§1.21), public BLAKE2 (§1.12), QUIC transport, DATAGRAM, Retry, QUIC v2, HTTP/3 and MASQUE (§1.21), CMS / CAdES (§1.12), SSH / Noise / WireGuard, AEGIS (draft). Items needing a new API are not done for now: certificate compression (RFC 8879), Raw Public Keys (RFC 7250), Delegated Credentials (RFC 9345), Exported Authenticators (RFC 9261), LMS / XMSS, DTLS Connection ID.

*Note (2026-12-23):* under section 1.38, Raw Public Keys (RFC 7250) have an OpenSSL API (`SSL_set1_server_cert_type`, `SSL_get0_peer_rpk`, …) and are now implemented in TLS 1.3: core `tls-proto` (`rpk`), façade `opentls` (`RawPublicKey`), C ABI with OpenSSL's names (`docs/compat-openssl-abi.md`).

*Note (2026-12-23):* `max_fragment_length` (RFC 6066 §4) also has an OpenSSL API (`SSL_CTX_set_tlsext_max_fragment_length`, `SSL_SESSION_get_max_fragment_length`) and is now implemented in TLS 1.3 and hardened TLS 1.2 (core `tls-proto`, façade `opentls`, C ABI with OpenSSL's names; RFC 8449 §5 precedence of `record_size_limit`). Not used in DTLS or QUIC, not stored in tickets (`docs/compat-openssl-abi.md`). The same wave aligned the C ABI certificate / key setters on OpenSSL's per-key-type slots.

- **Groups** (`tls-proto` `kx.rs`, C ABI names as OpenSSL 4.0.4): pure ML-KEM TLS 1.3 groups `MLKEM512` / `MLKEM768` / `MLKEM1024` (draft-ietf-tls-mlkem, IANA `0x0200`–`0x0202`), and `MLKEM1024X448` (IANA `0x11EF`, draft-preussmattsson-tls-mlkem1024-x448; same share layout and secret order as the `X448MLKEM1024` KEM of `crypto-core`, which is also accepted as an alias in group lists). Negotiated **only when configured**: the default list is unchanged (hybrids first). Post-quantum groups, hybrid or pure, are never used in TLS 1.2. OpenSSL 4.0.4 has no X448 hybrid group: `MLKEM1024X448` is an OpenTLS addition, documented as such.
- **GREASE** (RFC 8701), always on in OpenTLS clients (TLS, DTLS, QUIC-TLS, C ABI), following BoringSSL's default client: one reserved value in cipher suites, groups (with a 1-byte key share in the first `ClientHello`), signature algorithms, supported versions and PSK modes, plus two GREASE extensions; values drawn per connection and kept across `HelloRetryRequest`; no ALPN GREASE. Servers ignore GREASE and never select it. Intended deviation from OpenSSL, which sends none. Also fixed: the client ignores unknown `NewSessionTicket` extensions (RFC 8446 §4.6.1).
- **Must-staple** (RFC 7633): when the client requested OCSP stapling and the server certificate's TLS Feature extension lists `status_request`, a missing stapled response fails the handshake (`bad_certificate_status_response`, `SSL_R_INVALID_STATUS_RESPONSE` in the C ABI), also under `SSL_VERIFY_NONE` (fail-closed choice). A client that did not request stapling is unaffected (RFC 7633 §4.3.3). Intended stricter deviation from OpenSSL, which does not enforce it.
- **Internal ticket key rotation**: the key that seals session tickets when the application supplies none rotates every ticket lifetime; the previous key still opens tickets for one more lifetime, so every ticket stays valid until its own expiry; retired keys are wiped. In the C ABI the period is 7 days (session timeouts clamped to it), so any `SSL_CTX_set_timeout` is honoured. Application ticket keys (ticket key callbacks, nginx `ssl_session_ticket_key`, Apache `SSLSessionTicketKeyFile`, custom ticketers) are never rotated by the library. OpenSSL 4.0 never rotates its internal key: the only visible difference is that a ticket older than two periods is refused.
- **Validation**: `tls-proto` unit and handshake tests (each group with and without `HelloRetryRequest`, GREASE layout and consistency, must-staple with good / missing / revoked / expired responses, resumption and 0-RTT across a rotation with a mock clock), interoperability with `openssl s_server` / `s_client` (pure ML-KEM groups, GREASE, must-staple), C differential tests (`libssl_mlkem_groups.c`) and policy tests for the deviations (`policy_libssl_mlkem_groups.c`, `policy_libssl_must_staple.c`).

## 1.32 DANE / TLSA and Certificate Transparency, without network I/O (2026-12-23)
Decision of 2026-12-23, taken by the user. It promotes two items from DEFERRED to ACTIVE (CLAUDE.md §0.4) because OpenSSL has an API for both, so they serve the two products of section 1.38 without inventing any C function.

- **DANE / TLSA** (RFC 6698, RFC 7671, RFC 7672 usage rules): matching of TLSA records supplied by the application (usage PKIX-TA(0), PKIX-EE(1), DANE-TA(2), DANE-EE(3); selector full certificate or SubjectPublicKeyInfo; matching type exact, SHA-256, SHA-512). No DNS or DNSSEC resolution in the libraries: the application provides records it has already validated, as with OpenSSL. Logic in `pki-x509` (matching) and `tls-proto` (applied during certificate verification; DANE-EE(3) skips name and validity checks per RFC 7671 §5.1, the other usages keep the single validation path). C ABI with OpenSSL's names and semantics: `SSL_CTX_dane_enable`, `SSL_dane_enable`, `SSL_dane_tlsa_add`, `SSL_get0_dane_authority`, `SSL_get0_dane_tlsa`, `SSL_dane_set_flags` / `clear_flags`, `SSL_CTX_dane_mtype_set`. Exposed first in `opentls`.
- **Certificate Transparency** (RFC 6962; RFC 9162 structures where they coincide): parsing and verification of SCTs from the certificate extension, the TLS `signed_certificate_timestamp` extension and the stapled OCSP response; signatures checked against a log list provided by the application (log id, public key ECDSA P-256 or RSA ≥ 2048 per the blacklist, validity interval); policy "at least N valid SCTs from distinct logs", off by default. No network access, no log list download, no inclusion proof fetching. C ABI with OpenSSL's names: `SSL_CTX_enable_ct` / `SSL_enable_ct` (`SSL_CT_VALIDATION_PERMISSIVE`, `STRICT`), `SSL_CTX_set_ct_validation_callback`, `SSL_get0_peer_scts`, `CTLOG_STORE_*`, `CT_POLICY_EVAL_CTX_*`, `SCT_*` accessors needed by target programs. Exposed first in `opentls`. SHA-1 is not involved.
- **Validation**: RFC vectors where they exist; differential tests against OpenSSL 4.0 (`SSL_dane_tlsa_add` with every usage / selector / matching type, `SSL_enable_ct` with test logs); façade loopback tests; fuzzing of the SCT and TLSA parsers.

## 1.33 Per-thread pool of locked memory for secrets (2026-12-23)
Decision of 2026-12-23, taken by the user (option A of `docs/performance-x86_64.md`, "End-to-end (nginx)"). Until now every `SecretBytes`, `KeyLimbs` and ML-DSA NTT key got its own mapping (`mmap`, `mprotect`, `madvise`, `mlock`, then `munlock`, `munmap`): six system calls and a page fault for 32 to 48 bytes, about 20 times per TLS handshake, which made 58 to 62 % of OpenTLS's handshake CPU kernel time (13 to 17 % for OpenSSL).

- **Pool**: `crypto_core::sys::locked` keeps, per thread and per size class (32 bytes to 32 KiB, powers of two), slabs of at most 64 KiB, each one mapping with two guard pages, `MADV_DONTDUMP` and `mlock` applied once. A secret takes a free slot (atomic bitmap, no system call, no lock). Larger buffers keep a dedicated mapping each.
- **Guarantees kept**: memory locked (best effort, `is_locked()` still reports it), excluded from core dumps, wiped on release with volatile writes; a slot handed back is wiped before its bit is cleared (release / acquire ordering), so the next owner sees zeros. A buffer may be released from any thread. No global lock (CLAUDE.md §0.1): the pool is thread-local, cross-thread release is atomic.
- **Guarantee relaxed**: the guard pages surround the slab, not each secret. An overflow from one secret into a neighbouring slot of the same slab is no longer trapped by the MMU; overflows are already excluded by the no-panic, bounds-checked Rust code (`unsafe` only in `sys/` and `arch/`). Same model as OpenSSL's secure heap, which has guard pages around the whole arena only.
- **Memory**: a slab is unmapped once no buffer uses it, except one idle slab kept per class and thread; a thread that only handles a few small secrets locks a few pages per class it uses.
- **Validation**: tests in `sys::locked` (slot reuse zeroed, non-overlapping slots, release from another thread, idle slabs released, wiping of every exposed byte), `scripts/ct-audit.sh` unchanged, nginx end-to-end bench.

## 1.34 High-level `opentls` API in five blocks, and a C FFI for other languages (2026-12-23)
Decision of 2026-12-23, taken by the user. It extends the first scope of the `opentls` crate (section 1.38) from TLS connections to a complete high-level API, and gives other programming languages access to it.

- **Five blocks, about 42 public entry points**, listed and frozen in `docs/specs/opentls-api.md` §6: (1) identities and keys, (2) signatures and encryption at rest, (3) TLS / DTLS sessions and the QUIC-TLS interface, (4) PKI and validation, (5) diagnostics and errors. Requests express an intent, not an algorithm: no algorithm name, key size, nonce or tag length appears in a signature. Every operation is a thin façade over the core crates; nothing cryptographic is implemented in `opentls`.
- **Security profiles** (`SecurityProfile`, `#[non_exhaustive]`): `Standard` (ECDSA P-256 identities, hybrid groups preferred, classical groups allowed), `PostQuantumHybrid` (pure ML-DSA-65 identities, post-quantum hybrid key exchange required), `SovereignPqc` (pure ML-DSA-87 identities, `SecP384r1MLKEM1024` / `MLKEM1024X448` key exchange required, AES-256 suites only). The algorithms behind a profile may change in a minor release when a stronger standard is adopted; a profile never weakens. Composite ML-DSA identities stay out until §1.15 promotes composites to X.509 and TLS.
- **Fail-closed by construction**: private keys and sealing keys leave the process only encrypted (PBES2 PKCS#8 / PKCS#12, Argon2id-protected envelopes); there is no plaintext key export; a policy that cannot be met (for example a peer without a post-quantum group under a post-quantum profile) is a typed error, never a silent downgrade; every public enum is `#[non_exhaustive]`; secrets are `Zeroize` with redacted `Debug`.
- **OpenTLS envelope** (`docs/specs/envelope.md`): one compact, self-describing binary format for sealed data, detached signatures and password hashes (magic, version, kind, algorithm identifier, length-prefixed fields). Unknown versions, kinds or algorithm identifiers are refused. Sealing uses AES-256-GCM-SIV with a random nonce (misuse resistant); password hashing and password-derived keys use Argon2id. It is new to OpenTLS, so it is versioned from 1 and covered by vectors and fuzzing.
- **Scope of the post-quantum profiles** (user decision, 2026-12-24): the profiles constrain the key exchange and the cipher suites only. ECH stays allowed under every profile, although its HPKE is classical (X25519), and the peer's signature algorithm is not constrained: an ECDSA or RSA peer certificate is accepted under `PostQuantumHybrid` and `SovereignPqc`. `ConnectionInfo::peer_signature_is_post_quantum()` reports it, so an application or an `AuditHook` can enforce a stricter rule itself.
- **C FFI** (`crates/opentls-ffi`): a new crate that depends on `opentls` only (never on `compat-openssl`) and builds `libopentls.so.0` (plus a static library) with a hand-written header `opentls.h`. Symbols are prefixed `otls_`; objects are opaque handles freed by their own `*_free` function; every function returns a status code, with a per-thread last-error message; every entry point is wrapped in a panic guard and validates pointers and lengths before use, as CLAUDE.md §0.3 requires. It covers the five blocks. `unsafe` is allowed in this crate, under the same rules as in `compat-openssl` (one unsafe operation per block, each with a `// SAFETY:` comment). The C ABI of `opentls-ffi` is versioned by its soname and is independent of `compat-openssl`'s OpenSSL ABI.
- **Python binding**: a pure `ctypes` module (`bindings/python/opentls`), with no third-party dependency, tested by `scripts/check.sh`.
- **Packaging**: `libopentls.so.0`, `opentls.h` and the Python module join the `.rpm` / `.deb` packages, under the private OpenTLS directory (section 1.28).
- **Validation**: unit and doc tests for every entry point; a frozen list of public items checked by `scripts/check.sh`; envelope vectors and a fuzz target for envelope parsing; C tests and Python tests of the FFI; fuzz targets for the FFI entry points that parse input.

## 1.35 Promotion of the remaining standards, except certificate compression (2026-12-24)
Decision of 2026-12-24, taken by the user. It promotes from DEFERRED to ACTIVE (CLAUDE.md §0.4) every standard still listed as missing in `docs/status.md` §3, except certificate compression (RFC 8879), which stays out. Each item lives in the core crates, is exposed first in `opentls` and `opentls-ffi` (§1.34), and reaches `compat-openssl` only through an existing OpenSSL 4.0 function with OpenSSL's semantics (§1.38).

- **TLS 1.3 revision (RFC 9846)**: the differences from RFC 8446 are listed one by one in `docs/specs/tls-proto.md` and applied to `tls-proto`.
- **Composite ML-DSA (RFC 10073) beyond `crypto-core`**: X.509 certificates and CSRs, PKCS#8 private keys, the CLI (`genpkey`, `pkey`, `req`, `x509`), then TLS 1.3 signature schemes. The TLS code points come from the IETF draft current at implementation time, cited by name and revision, and are marked experimental (off by default) until an RFC assigns them. This supersedes the "deferred" part of section 1.15.
- **LMS / HSS (RFC 8554) and XMSS / XMSS^MT (RFC 8391, NIST SP 800-208), verification only**: signature verification and X.509 certificates signed with them (RFC 9802). No signing: a stateful private key must never reuse a state, which software cannot guarantee across backups, snapshots and clones (SP 800-208 §8). Importing a stateful private key is refused.
- **FN-DSA (FIPS 206, Falcon)**: key generation, signing and verification; signing uses integer-emulated floating point so that it runs in constant time (hardware floating point is not constant time on every CPU). The exact FIPS 206 revision implemented (final or draft) is cited.
- **HQC and Classic McEliece**: KEMs in `crypto-core` and the façade (encapsulate / decapsulate, key formats), **without TLS groups**: no TLS code point is standardised, and McEliece public keys (about 260 KB to 1.3 MB) do not fit a handshake. The exact specification revisions implemented are cited (HQC: NIST standard or its draft; Classic McEliece: the ISO / submission specification; it is not a NIST standard).
- **Exported Authenticators (RFC 9261), Delegated Credentials (RFC 9345), External PSK Importer (RFC 9258), DTLS Connection ID (RFC 9146 for DTLS 1.2, RFC 9147 §9 for DTLS 1.3)**: in `tls-proto`, exposed in `opentls`.
- **Merkle Tree Certificates (`draft-ietf-plants-merkle-tree-certs`) and chameleon certificates (`draft-bonnell-lamps-chameleon-certs`)**: experimental, behind an explicit opt-in, pinned to a cited draft revision, without semver promise (`#[doc(hidden)]` or an `experimental` module) until they become RFCs.
- **Rules unchanged**: the blacklist (CLAUDE.md §0.2), constant time for every secret-dependent operation (verified by `scripts/ct-audit.sh`), official test vectors for every primitive, differential tests where another implementation exists, fuzzing of every new parser.
- **Order**: wave A (core primitives and PKI: RFC 9846, composites in X.509 / PKCS#8 / CLI, LMS / XMSS verification, FN-DSA, HQC / McEliece), wave B (TLS: composites, Exported Authenticators, Delegated Credentials, PSK Importer, DTLS CID), wave C (experimental drafts), wave D (façade and FFI exposure).

## 1.36 Completion of the promoted standards, with experimental code points where none is assigned (2026-12-26)

Decision of 2026-12-26, taken by the user: every limit still noted for the §1.35 standards is lifted, except certificate compression (RFC 8879), which stays out. It supersedes the matching restrictions of §1.35.

- **FN-DSA in X.509 / PKCS#8 / TLS / CLI**: no OID nor TLS code point is assigned yet (`draft-ietf-lamps-fn-dsa-certificates-00` leaves them TBD). They are wired behind an explicit experimental opt-in (off by default, `#[doc(hidden)]` or `experimental` items, no semver promise), with **private, provisional values**: OIDs under a private-use arc documented in one place, TLS signature schemes in the private-use range `0xFE00`–`0xFEFF`. Not interoperable until assigned; replaced by the official values as soon as they exist.
- **HQC TLS groups**: experimental hybrid and pure HQC groups with private-use code points (range `0xFE00`–`0xFEFF` of `NamedGroup`), off by default. **Classic McEliece stays without TLS group**: its smallest public key (261 120 bytes) exceeds the 65 535-byte `key_share` limit of TLS 1.3 (RFC 8446 §4.2.8), so no TLS 1.3 group can carry it.
- **Merkle Tree Certificates, log side**: the log / landmark serving formats, the cosigner request formats and state persistence are implemented as encoders, decoders and state machines **without network I/O** (CLAUDE.md §0.1: the application does the transport). Also lifted: `trust_anchors` in post-handshake and Exported Authenticator requests, the retry of §5.6 (as a helper the application calls), strict path handling (§5.5), timestamped landmark groups (MTC §8.2.2).
- **Other limits lifted**: Exported Authenticators in hardened TLS 1.2, DTLS and the façade's QUIC endpoints; raw public keys in hardened TLS 1.2; `max_fragment_length` in DTLS; composite key generation in `opentls` (outside the security profiles, §1.34); `compat-openssl` entry points for the new algorithms only through existing OpenSSL 4.0 functions with OpenSSL's semantics (generic `EVP_PKEY` by name, §1.38) — protocols OpenSSL has no API for (Exported Authenticators, Delegated Credentials, PSK Importer, Connection ID) stay without C ABI in `compat-openssl`.
- **Rules unchanged**: §1.35's rules (blacklist, constant time, official vectors where they exist, differential tests, fuzzing of every new parser) and CLAUDE.md §0.

## 1.37 Parallelism inside one handshake (2026-12-26)

Decision of 2026-12-26, taken by the user (optimisation table of `docs/status.md` §2, "Parallelism inside one handshake"). Measurements in `docs/performance-x86_64.md`, "Parallelism inside one handshake".

- **What runs in parallel**: the halves of a hybrid key exchange (client key generation, server encapsulation, client decapsulation plus agreement: classical ∥ ML-KEM in `crypto-core::pqc::hybrid`, HQC ∥ the other components in `tls-proto::kx`), and the signatures of a built certificate chain (`pki-x509::verify`, every link plus the anchor with `check_ss_signature`, computed ahead and consumed by the unchanged top-down loop). Revocation (CRL / OCSP) signatures are verified in an earlier step and stay sequential.
- **How**: `crypto_core::parallel` (`join`, `map`) on scoped threads (`std::thread::scope`, `Builder::spawn_scoped`): no thread outlives the call, no shared mutable state, no lock, no `unsafe`; each helper thread wipes its stack on exit; a thread that cannot be created, or a job that panics, is run again in the calling thread. Never parallel on one core or with the `fuzzing-rng` feature. The state machines stay I/O-free and deterministic in their results: same shares layout, secrets, chain, callbacks, error and depth as the sequential order (randomised comparison tests).
- **Policy** (`Parallelism`, `#[non_exhaustive]`): `Sequential`, `Auto` (default), `Parallel`. `Auto` uses threads only when the estimated saving (total cost minus the most expensive job, from per-algorithm estimates) reaches 150 µs, several times the measured cost of a helper thread (23 – 65 µs): in practice P-256, P-384, SLH-DSA, LMS / XMSS and composite chains, and the HQC groups with X448; never the ML-KEM hybrids (their ML-KEM half costs less than a thread), nor two-link Ed25519, RSA or ML-DSA chains, so single-core and small-handshake latency does not regress.
- **Settings**: `tls_proto::config::{ClientConfig, ServerConfig}::with_parallelism` (key exchange), `pki_x509::verify::VerifyParams::parallelism` and `WebPkiVerifier::with_parallelism` (chains), `opentls::HandshakeParallelism` with `handshake_parallelism()` on both builders (both at once). `compat-openssl` keeps OpenSSL's behaviour: OpenSSL has no such setting, so its `X509_VERIFY_PARAM` and `SSL_CTX` paths are always `Sequential` (no hidden thread inside `X509_verify_cert` or `SSL_do_handshake`). `opentls-ffi` does not expose the setting (frozen list, §1.34): C callers get `Auto`.

## 1.38 Two products on one core, without roadmap gate; optimisation table opened (2026-12-26)

Decision of 2026-12-26, taken by the user. Sections 1.27 (v1 / v2 / v3 roadmap) and 1.31 (two products, features needing a new API) are **deleted**; what remains of them is restated here, and their restrictions are lifted. References to "§1.27" or "§1.31" elsewhere now point to this section.

- **Two products, one core** (kept): `compat-openssl` (`libcrypto.so.4`, `libssl.so.4`) keeps OpenSSL 4.0's behaviour and API; the crate **`opentls`** is an idiomatic Rust façade with strong types and a semver promise. Both are thin: protocol, PKI and cryptographic logic stays in `tls-proto`, `pki-x509`, `formats-store` and `crypto-core`; nothing is implemented twice. `opentls` never depends on `compat-openssl`; `#![forbid(unsafe_code)]`, same lints and no-panic rules; no third-party dependency (section 1.3). Public types are the façade's own (no core type in its signatures). `opentls` ships as a Cargo crate, the C libraries as `.rpm` / `.deb` (section 1.28).
- **New APIs** (kept, without a per-feature gate): a feature that needs a new API is implemented in the core and exposed first in `opentls` (and `opentls-ffi`, section 1.34); it reaches the OpenSSL C ABI only if OpenSSL has the same API, with OpenSSL's names and semantics. No OpenTLS-only `SSL_*` / `EVP_*` function is invented. Exclusions recorded elsewhere (RFC 8879, public HPKE, CMS, QUIC transport, HTTP/3, ECB in the ABI) are not lifted.
- **No version gate**: items formerly ordered into v2 / v3 are no longer gated by a roadmap. A BoringSSL-compatible variant still needs its own decision.
- **Optimisation table opened** (`docs/status.md` §2): every remaining row is ACTIVE:
  - **batch APIs** in `crypto-core` and `opentls` / `opentls-ffi`: multi-buffer SIMD over independent sessions or messages (AEAD sealing / opening, hashing) and batch signature verification (Ed25519 random linear combination, ML-DSA by multi-buffer hashing); the result of a batch is all-valid or a per-item verdict, never weaker than one-by-one verification;
  - **aarch64 acceleration** in `crypto-core::arch` (NEON, AES / PMULL, SHA-2 / SHA-3 extensions), same requirements as `x86_64` (tests against the portable code, constant-time audit, Miri, `docs/performance-aarch64.md`); without ARM hardware, validated by cross-compilation and user-mode emulation, measurements marked as pending;
  - **Linux kTLS**: after the handshake, record encryption handed to the kernel (`setsockopt(TCP_ULP, "tls")`, `SOL_TLS` / `TLS_TX` / `TLS_RX`) for the AEADs the kernel supports, with transparent fallback to user-space records; system calls only in an audited `sys/` module (CLAUDE.md §0.1); `SSL_OP_ENABLE_KTLS` and `BIO_get_ktls_send` / `BIO_get_ktls_recv` take effect in `compat-openssl`; opt-in in `opentls`; key material handed to the kernel is wiped from user space afterwards;
  - **P-256** (remaining gap) and **PGO / BOLT** (BOLT run).
- **Rules unchanged**: CLAUDE.md §0 (blacklist, constant time, no panic, zeroization, acyclic dependencies, no global lock).

## 1.39 Secrets at rest: encrypted vault, `memfd_secret`, TPM 2.0 (2026-12-31)

Decision of 2026-12-31: the user asked to complete the "Secrets and vault" table of `docs/status.md`. All three items are **opt-in**; the existing vault (`SecretVault::new`), the pool of locked memory (section 1.33) and every existing format are unchanged.

- **Encrypted vault** (`SecretVault::encrypted`, `crypto-core.md` §1.8): each secret is stored under ChaCha20-Poly1305 with its own key, HKDF-SHA-256 of a random 32-byte seed per vault, never exported nor persisted, and decrypted for one operation only. Key and associated data bind vault, slot, generation, kind, export policy and algorithm; the public key is authenticated too. Signing keys are rebuilt with full validation at each use and their public key compared. An altered entry gives `Error::FaultDetected`. It protects against a partial disclosure of memory (stray read, swap, core dump), **not** against a reader of the whole process memory. Cost measured before the seed moved to `memfd_secret` memory (i7-11390H): about 1.75 µs per symmetric operation; one key rebuild per signature (Ed25519 33 → 43 µs, P-256 13 → 26 µs, ML-DSA-65 114 → 167 µs).
- **`memfd_secret`** (`crypto_core::sys::isolated`, internal): pages outside the kernel's direct map, unreadable through `ptrace` or `/proc/<pid>/mem`. It holds the seed of the encrypted vault only, because the kernel **refuses to hibernate** while such an area exists; hence not the storage of the general pool. The mapping is necessarily shared, so it is excluded from forked children (`MADV_DONTFORK`), and a `MADV_WIPEONFORK` page detects a child, which gets `Error::Unsupported` and neither wipes nor unmaps the parent's area. If the system refuses (old kernel, seccomp, `RLIMIT_MEMLOCK`, other system), fallback to locked memory.
- **TPM 2.0** (`formats_store::tpm`, `formats-store.md` §1.6): persistent storage of a secret encrypted with AES-256-GCM under a key sealed by the TPM, with an optional authorization value and SHA-256 PCR binding. **Requiring a TPM is a choice of the caller, per call**, never a global obligation (machines without a TPM stay supported); without a TPM, a typed error and nothing written, never a silent fallback to a passphrase. Client written from the TCG specification, without a TSS library (section 1.3). Sessions use the XOR parameter obfuscation with HMAC-SHA-256: AES-CFB is not implemented, and the primary key template names it only for the TPM's internal protection of its child objects. The device path is always given by the caller; tests use a software TPM (`swtpm`) only, never the machine's own.
- **Not exposed yet** in `opentls`, `opentls-ffi`, the CLI or the C ABI; not validated on a hardware TPM, nor `memfd_secret` on aarch64 (refused under emulation, only the fallback runs there).

## 1.40 PostgreSQL, HAProxy, Valkey, OpenSSH: settings changed in callbacks, limits (2026-12-31)

- **Settings changed by a server callback apply to the handshake in
  progress.** `SSL_set_verify`, the version bounds, options, suites, groups,
  the early data limit and `SSL_set_SSL_CTX` were silently dropped when called
  from a callback: a client certificate required there was never requested
  (authentication bypass, fixed). Every server callback works on a copy of the
  settings; `tls-proto` asks for the resulting configuration at three points
  (`ClientHelloHook::reconfigure`: after the `ClientHello` callback, after the
  certificate choice, after the ALPN / OCSP / early data callbacks). A setting
  that cannot be applied aborts the handshake.
- **Stricter than OpenSSL**: if a client certificate becomes mandatory after a
  session without one has been resumed (ALPN callback), the handshake is
  refused; OpenSSL continues without the certificate.
- **During a handshake nothing is read past the current record** (unless
  read-ahead is requested): the bytes left in the socket wake the event loop
  of the program.
- `SSL_CTX_add_custom_ext` carries `signed_certificate_timestamp` only, on the
  server side. NPN, asynchronous jobs and configuration files (`NCONF_*`, empty
  object only) are not provided.
- **AES-GCM nonces generated by the context** (`EVP_CTRL_GCM_SET_IV_FIXED`,
  `EVP_CTRL_GCM_IV_GEN`; OpenSSH's `aes*-gcm@openssh.com`) are provided, which
  reverses an earlier refusal. Stricter than OpenSSL: one generated nonce
  serves one message, and a copied context generates none. The TLS 1.2 record
  helpers (`SET_IV_INV`, `TLS1_AAD`) stay refused.
- **Raw AES blocks** (`AES_set_encrypt_key`, `AES_encrypt`) are exported and
  refused. `AES_encrypt` cannot report an error and its callers ignore that of
  the key setup: it writes fresh random bytes, never the input nor a
  predictable value.
- **Locked memory under a system call filter**: `mlock` / `munlock` kill a
  process under OpenSSH's `sshd-auth` filter. `munlock` is no longer called and
  a one-page `MAP_LOCKED` mapping is tried first; if it fails, the secrets stay
  guarded, out of core dumps and wiped, but not locked.
- **Consequences of existing decisions, unchanged**: the PostgreSQL server does
  not start with `ssl = on` (finite-field DH, §1.12, §1.28); HAProxy QUIC does
  not work (raw AES-CTR, P-521, §1.12); Valkey limited to TLS 1.2 without a
  minimum version accepts no connection (§1.18); `ssh` needs SSHKDF (§1.12),
  `sshd` and `ssh-agent` raw AES-256-CTR (§1.12): of OpenSSH, only `ssh-keygen`
  works.

Details: `docs/compat-openssl-abi.md`; validation:
`scripts/system-integration.sh`, `tests/diff/libssl_haproxy.c`,
`crates/tls-proto/tests/hooks.rs`.
