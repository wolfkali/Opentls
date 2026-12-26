# CLAUDE.md — OpenTLS (Rust architecture & OpenSSL compatibility)

**OpenTLS** is a modular **Rust** implementation of OpenSSL's cryptography, PKI, TLS and CLI functions. It exposes targeted ABI compatibility (C API and CLI) and ships as **a single `.rpm` or `.deb` package** that coexists with the system OpenSSL (`/usr/lib64/opentls/` and the `opentls` binary; never overwrites the system one by default).

### Crate architecture

```text
┌──────────────────────────────────────────────────────────────┐
│                 Applications & administration                │
│  [ cli (`opentls`) ]  [ compat-openssl (C ABI) ]  [ opentls ]│
│                                         (native Rust API)    │
└──────────┬───────────────────────────────┬───────────────────┘
           │                               ▼
           │             ┌───────────────────────────────────┐
           │             │            [ tls-proto ]          │
           │             │  TLS 1.3 / hardened 1.2,          │
           │             │  DTLS 1.3 / 1.2, ECH, 0-RTT, PSK, │
           │             │  TLS interface for QUIC           │
           │             └─────────────────┬─────────────────┘
           ▼                               ▼
┌──────────────────────────────────────────────────────────────┐
│                        [ pki-x509 ]                          │
│     X.509 v3, chains, SAN, CSR, CRL v2, OCSP                 │
└──────────────────────────────┬───────────────────────────────┘
                               ▼
┌──────────────────────────────────────────────────────────────┐
│                     [ formats-store ]                        │
│  strict DER / PEM, PKCS#8 / #12, PASETO v5 and v6.public     │
└──────────────────────────────┬───────────────────────────────┘
                               ▼
┌──────────────────────────────────────────────────────────────┐
│                      [ crypto-core ]                         │
│  constant-time primitives, SIMD, secrets and vault           │
└──────────────────────────────────────────────────────────────┘
```

- `tls-proto` depends on `pki-x509`: one single chain and identity validation (RFC 9525), applied automatically to every connection.
- `cli` does not depend on `tls-proto` as long as no network subcommand (`s_client`, `s_server`) exists.
- Two products share one core (`docs/specs/decisions.md` §1.38): `compat-openssl` (C ABI, OpenSSL 4.0 behaviour) and `opentls` (native Rust API, stable semver façade). Logic lives in the core crates; both products are thin façades. `opentls` never depends on `compat-openssl`. `opentls-ffi` is the C ABI of the native API (`libopentls.so.0`, `opentls.h`, prefix `otls_`) for other languages; it depends on `opentls` only (§1.34).
- No JWT / JOSE: PASETO binds the algorithm to the key (`docs/specs/decisions.md` §1.24); JWK / JWKS are removed (§1.12).

---

## 0. NON-NEGOTIABLE RULES (SECURITY & CODE INVARIANTS)

These rules override any OpenSSL compatibility request. When a legacy OpenSSL option conflicts with a rule below, **the rule below always wins** (explicit rejection with a typed error).

### 0.1 Mandatory lints & Rust hygiene
- **No `unsafe` in the core**: `#![forbid(unsafe_code)]` is mandatory in `formats-store`, `pki-x509`, `tls-proto`, `opentls` and `cli`; `#![deny(unsafe_code)]` in `crypto-core`, with `#[allow(unsafe_code)]` limited to the isolated, audited modules `arch/` (SIMD intrinsics) and `sys/` (system calls, locked memory, wiping) (`docs/specs/decisions.md` §1.4). Elsewhere, the `unsafe` keyword is allowed **only** in `compat-openssl` and `opentls-ffi` (§1.34).
- **No panics (`no-panic`)**: `unwrap()`, `expect()`, `panic!()`, `todo!()`, `unimplemented!()` and unbounded direct indexing (`slice[i]`) are strictly forbidden in all production code (unit tests excepted). Enable the Clippy lints `unwrap_used`, `expect_used`, `indexing_slicing`, `panic`.
- **Secret zeroization**: every structure holding a private key, scalar, shared secret, password or intermediate derivation state MUST implement `Zeroize` + `ZeroizeOnDrop` and MUST never implement a `Debug` that prints the raw content.
- **Constant time**: every comparison of a MAC, AEAD tag or signature, and every operation depending on a secret key, MUST run in constant time (`subtle::ConstantTimeEq` or equivalent).
- **Strictly acyclic dependencies**:
  `compat-openssl` ──▶ `tls-proto` ──▶ `pki-x509` ──▶ `formats-store` ──▶ `crypto-core`, `opentls-ffi` ──▶ `opentls` ──▶ `tls-proto` (and lower layers), and `cli` ──▶ `pki-x509` (diagram above). A layer may call any lower layer directly, never a layer at the same level or above.
  No blocking network call and no global lock (shared `Mutex`) in the library layers.

### 0.2 Cryptographic & protocol blacklist (ABSOLUTE PROHIBITION)

It is **strictly forbidden** to implement, accept when parsing, or expose in `compat-openssl` / `cli` the following algorithms, formats and protocols (no "*legacy* compatibility" mode tolerated):

- **Forbidden hashes / MACs**: `MD2`, `MD4`, `MD5`, `RIPEMD-160`, `SHA-1` (signatures, certificates, CSRs, CRLs, OCSP responses, TLS, HMAC/KDF/PRF and any new emission). **Only bounded exception**: identifiers/indexes (`CApath` subject hash, existing SKI, OCSP `CertID` required by the peer, display fingerprints), see `docs/specs/decisions.md` §1.11.
- **Forbidden symmetric ciphers / modes**: `DES`, `3DES` (Triple-DES), `RC2`, `RC4`, `Blowfish`, `IDEA`, `CAST5`, `ECB` mode, unauthenticated `CBC` mode (*Encrypt-then-MAC* mandatory, otherwise rejected; only bounded exception: AES-CBC inside PBES2 for PKCS#8 / PKCS#12, see `docs/specs/decisions.md` §1.12).
- **Forbidden KDFs / key encryption**: `PBES1`, `PKCS#5 v1.5`, `EVP_BytesToKey`, `bcrypt` / `bcrypt_pbkdf` (private keys in the encrypted proprietary OpenSSH format), legacy PEM headers `Proc-Type: 4,ENCRYPTED` / `DEK-Info`.
- **Forbidden asymmetric algorithms / curves**: RSA keys `< 2048 bits`, `RSAES-PKCS1-v1_5` decryption (Bleichenbacher-vulnerable — use `RSA-OAEP`), custom/explicit curves (ASN.1 *explicit curve parameters*), weak curves (`< 224 bits`, binary `sect*` curves).
- **Primitives and formats removed from the project (2026-11-30)**: deleted from the code and refused with `Error::Prohibited` when requested by name. Exhaustive list in `docs/specs/decisions.md` §1.12 (SM2/SM3/SM4, Camellia, ARIA, SEED, public unauthenticated modes, CCM, OCB, SHA-224 and truncated variants, SHA3-224, Keccak, cSHAKE, BLAKE2, CMAC/GMAC/KMAC/SipHash, scrypt, specialised KDFs, P-224/P-521/secp256k1/Brainpool, Ed25519ctx/ph, Ed448ph, RSASVE, multi-prime RSA, finite-field DH, HPKE (except internal use by ECH, §1.20), BER, CMS/PKCS#7, OpenSSH, JWK, MSBLOB/PVK, SPKAC, PKCS#9, `asn1gen`, `conf`). The retained base is described in `docs/specs/socle-actif.md`.
- **Forbidden protocols & encodings**: `SSLv2`, `SSLv3`, `TLS 1.0`, `TLS 1.1` (*fail-closed* rejection), `DTLS 1.0`, non-canonical `BER` (indefinite lengths `0x80` or non-minimal integers/booleans in X.509/PKCS#8). **TLS 1.3 by default**; `TLS 1.2` is allowed only in the **hardened profile**, on explicit request, with only the `crypto-core` base algorithms (ECDHE + AEAD, *Extended Master Secret* mandatory, no renegotiation): `docs/specs/decisions.md` §1.18. Any other form of TLS 1.2 is rejected *fail-closed*.

### 0.3 Strict rules for `compat-openssl` (FFI / ABI boundary)

`compat-openssl` is a thin C ──▶ Rust translation layer. It contains **no cryptographic or business parsing logic**. The same rules apply to `opentls-ffi` (§1.34).

1. **No panic crosses `extern "C"`**: every `pub unsafe extern "C" fn` entry point MUST wrap its body in `std::panic::catch_unwind` (with a controlled `AssertUnwindSafe`) and turn any caught panic into a deterministic fatal error code.
2. **Systematic validation before dereferencing**:
   - Check that every non-optional input/output pointer is non-null (`ptr.is_null()`).
   - Check lengths (`len == 0` vs `ptr.is_null()`, anti-DoS maximum caps, no memory overlap `ptr::overlaps` / no mutable aliasing before `slice::from_raw_parts`).
   - Never trust a C string (`*const c_char`) without an explicit maximum bound (bounded `CStr`).
3. **Explicit memory management & ownership**:
   - Every allocation returned to C (`*_new` / `*_free`) MUST be freed only by its matching `*_free` function (which zeroes secrets before freeing).
   - Never leak a raw internal Rust pointer without a documented opaque `#[repr(C)]` type.
4. **Mandatory `// SAFETY:` comment**: every `unsafe` block MUST justify (a) non-nullness and alignment, (b) validity over the whole `len`, (c) lifetime and exclusive access.

### 0.4 v1 scope: ACTIVE vs DEFERRED (anti-sprawl guard)

The AI MUST code **only** items in the **ACTIVE** column. Any **DEFERRED** item is out of scope until explicitly promoted.

| Crate | v1 ACTIVE scope (allowed now) | DEFERRED / out of v1 scope (forbidden without explicit order) |
| :--- | :--- | :--- |
| **`crypto-core`** | AES-128/256-GCM, ChaCha20-Poly1305, AES-KW/KWP, SHA-256/384/512, SHA3-256/384/512, SHAKE128/256, HMAC, HKDF, Argon2id, PBKDF2, P-256/384, X25519/X448, Ed25519/Ed448, RSA-PSS/OAEP and RSASSA-PKCS1-v1_5 signatures (≥2048, `docs/specs/decisions.md` §1.25), ML-KEM, ML-DSA, SLH-DSA, hybrids (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X448MLKEM1024` = TLS group `MLKEM1024X448`), ML-DSA + classical composite signatures (RFC 10073, 15 variants, `docs/specs/decisions.md` §1.15, in X.509 / PKCS#8 / CLI / TLS per §1.35), AES-GCM-SIV, AES-192, AES-SIV (internal CMAC), Argon2d/Argon2i, inverse AES-KW/KWP wrapping (`docs/specs/decisions.md` §1.17), SIMD acceleration of `AES-GCM` & `ChaCha20`, aarch64 acceleration (NEON, AES / PMULL, SHA-2 / SHA-3 extensions) and batch primitives (multi-buffer AEAD / hashing, batch Ed25519 / ML-DSA verification, `docs/specs/decisions.md` §1.38); FN-DSA (FIPS 206), HQC and Classic McEliece KEMs, LMS / HSS and XMSS / XMSS^MT verification only (`docs/specs/decisions.md` §1.35); experimental FN-DSA OIDs / TLS schemes and HQC TLS groups with private-use values, no McEliece TLS group (§1.36). | `BLS12-381`, `VRF`, `SPAKE2` / `OPAQUE`, `XChaCha20-Poly1305` (code kept, no new development). Removed (§0.2): `SM2/3/4`, `Camellia`, `ARIA`, `scrypt`. |
| **`formats-store`** | Strict DER, PEM (strict RFC 7468), PKCS#8 (`PrivateKeyInfo` & modern `PBES2`), modern PKCS#12 (PBES2 + AES), `AES-KW`/`KWP`, `ZeroizeOnDrop`. | Removed (§0.2): `CMS` / `PKCS#7`, `JWK` / `JWKS`, OpenSSH formats, lenient `BER`, MSBLOB/PVK, SPKAC, PKCS#9, `conf`. |
| **`pki-x509`** | Strict DER X.509 v3, PKCS#10 CSR, chain validation, `BasicConstraints`, `KeyUsage`, `EKU`, strict `SAN` (RFC 9525, no CN fallback), `NameConstraints`, CRL v2 & OCSP (local parsing/verification), DANE / TLSA matching and Certificate Transparency SCT verification without network I/O (`docs/specs/decisions.md` §1.32); composite ML-DSA certificates and CSRs, certificates signed with LMS / XMSS (RFC 9802), experimental Merkle Tree Certificates and chameleon certificates (§1.35). | complex `Delta CRL`, automatic network `AIA`, exotic sector profiles. |
| **`tls-proto`** | Full **TLS 1.3 (RFC 8446)** (1-RTT, hybrid PQC key exchange and configurable pure ML-KEM groups, *key update*, tickets / PSK, opt-in 0-RTT with anti-replay) and **hardened TLS 1.2** on explicit request (decisions.md §1.18); stack written without an external library, state machine without blocking network I/O. **DTLS 1.3** (DTLS 1.2 in the hardened profile), **ECH** (bounded HPKE), OCSP *stapling*, mTLS, ALPN, controlled exporter and *keylog*, anti-DoS caps (decisions.md §1.20). **TLS interface for an external QUIC stack** (RFC 9001 §4, §8), without QUIC transport (decisions.md §1.21). RFC 9846 revision, composite signatures (experimental code points), Exported Authenticators, Delegated Credentials, External PSK Importer, DTLS Connection ID (decisions.md §1.35). TLS 1.1 and earlier and DTLS 1.0 are forbidden (§0.2). | QUIC transport (v1, v2, multipath, RFC 9221 datagrams), HTTP/3 and any application protocol, renegotiation. |
| **`opentls`** (native Rust API, §1.38) | Idiomatic façade over the existing features of the core crates: client / server configuration, connections (blocking, asynchronous, I/O-free), identities and trust anchors, chain verification, strong types, one error type, semver stability; high-level API in five blocks with security profiles and the OpenTLS envelope (`docs/specs/decisions.md` §1.34, frozen list in `docs/specs/opentls-api.md` §6); batch APIs and opt-in Linux kTLS (§1.38). | Certificate compression (RFC 8879, excluded); features needing a new API are implemented in the core and exposed here first (§1.38). |
| **`opentls-ffi`** (C ABI of the native API, §1.34) | `libopentls.so.0` + `opentls.h` covering the five blocks of `opentls`, Python `ctypes` binding. | Any function not backed by an `opentls` item; callbacks other than the TLS transport and audit hook. |
| **`compat-openssl` & `cli`** | Targeted subset of `EVP_*` / `X509_*` / `SSL_*` calls required by the target binaries (with Linux kTLS behind `SSL_OP_ENABLE_KTLS`, §1.38) + essential CLI subcommands (`genpkey`, `pkey`, `pkcs8`, `req`, `x509`, `pkcs12`, `dgst`) and `paseto` (`docs/specs/decisions.md` §1.26). | Full clone of the OpenSSL API (`ENGINE`, full dynamic `OSSL_PROVIDER`, obsolete commands). |

---

## 1. Packaging, performance and verification

- **`.rpm` and `.deb` packages**: one main artefact per format (`opentls-*.rpm` / `opentls-*.deb`) from a reproducible *release* build, installed under `/usr/lib64/opentls/` with `opentls`, coexisting non-destructively with the system OpenSSL (private directory, no `ld.so.conf.d` entry and no `ldconfig` call, idempotent `postinst`/`prerm`/`%post`/`%preun` scripts, `opentls-run` launcher; any replacement stays opt-in: `docs/specs/decisions.md` §1.28, `docs/packaging.md`).
- **Performance & DOD**: prefer *zero-copy* (`&[u8]`) and buffer reuse; SIMD intrinsics (`core::arch`) targeted at bottlenecks (`AES-128-GCM`, `ChaCha20-Poly1305`, modular arithmetic); no blocking network call and no global lock in the libraries.
- **Continuous verification**: maintain unit tests, differential tests against `openssl`, benchmarks (`benches/`) and *fuzzing* (`fuzz/`) of every parser and FFI entry point; never commit private keys, production certificates or real secrets.

*(Detailed specifications per RFC, algorithm and format live in `docs/specs/`. Settled technical decisions (§1.1 to §1.38: priorities, ABI compatibility, dependencies, `unsafe`, documentation, proscribed primitives, PBKDF2, SHA-1, removals, CSR extensions, PKCS#12 attributes, composite signatures, AEAD decryption in the C ABI, additions to the base, hardened TLS 1.2, 0-RTT / DTLS / ECH, TLS / DTLS refocus, external PSKs, crate organisation (vault, PASETO, CLI), PASETO v5 and v6.public, RSASSA-PKCS1-v1_5 signatures, CLI `paseto` / `pkcs8` and `enc` refused, v1 targets and ABI extension, SHA-1 plain digest in the C ABI, TLS additions without new API, two products: C ABI and native Rust API (§1.38, which replaces the deleted §1.27 and §1.31), DANE / TLSA and Certificate Transparency, per-thread pool of locked memory, high-level API in five blocks and its C FFI, promotion of the remaining standards, their completion with experimental code points, parallelism inside one handshake) are in `docs/specs/decisions.md`; a "§1.x" (or "decisions.md §1.x") reference in the code points to that file. The list of primitives and formats to keep (active base) is in `docs/specs/socle-actif.md`.)*
