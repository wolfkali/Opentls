# OpenTLS

**A memory-safe, fail-closed Rust implementation of modern cryptography, X.509 PKI and TLS, with a targeted OpenSSL 4.0 C ABI.**

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](#license)
[![Language](https://img.shields.io/badge/language-Rust%201.96-orange.svg)](#building)
[![Security](https://img.shields.io/badge/security-fail--closed-critical.svg)](#security-invariants)
[![Packaging](https://img.shields.io/badge/packaging-.rpm%20%7C%20.deb-informational.svg)](#packaging-and-coexistence)

OpenTLS is a modular Rust workspace covering cryptographic primitives (classical and post-quantum), strict DER/PEM/PKCS#8/PKCS#12 formats, X.509 v3 PKI, TLS 1.3 / DTLS 1.3 (plus a hardened TLS 1.2 profile on explicit request), an `opentls` command-line tool, `libcrypto.so.4` / `libssl.so.4` libraries exposing **part of the OpenSSL 4.0 C ABI**, and a native API of its own (Rust crate `opentls`, C library `libopentls.so.0`, Python binding). It installs next to the system OpenSSL (`/usr/lib64/opentls/`) and never replaces it unless an administrator opts in.

Developed with the assistance of Claude Code (Anthropic).

> **What "compatibility" means here.** OpenTLS is **not** a drop-in replacement for all of OpenSSL. The C libraries export the subset of `EVP_*`, `X509_*`, `SSL_*`, `BN_*`, `PEM_*`… needed by a fixed list of target programs ([below](#what-runs-on-opentls)), with OpenSSL 4.0.4's public structure layouts, error codes and edge-case behaviour, checked by byte-for-byte differential tests. Anything outside that subset is absent; forbidden mechanisms (MD5, DES, TLS 1.0…) are exported only so that programs load, and fail with an explicit error when called. No `ENGINE`, no dynamic provider loading, no `openssl.cnf`.

---

## Contents

- [What runs on OpenTLS](#what-runs-on-opentls)
- [Design principles](#design-principles)
- [Workspace architecture](#workspace-architecture)
- [Security invariants](#security-invariants)
- [Primitives: verification, constant time, performance](#primitives-verification-constant-time-performance)
- [Standards implemented](#standards-implemented)
- [Standards not implemented](#standards-not-implemented)
- [Building](#building)
- [Testing](#testing)
- [Packaging and coexistence](#packaging-and-coexistence)
- [Documentation](#documentation)
- [Contributing and security reports](#contributing-and-security-reports)
- [License](#license)

---

## What runs on OpenTLS

The v1 targets (`docs/specs/decisions.md` §1.28) are unmodified Fedora 45 binaries run against the OpenTLS libraries (`LD_LIBRARY_PATH`, `LD_BIND_NOW=1`), exercised by `scripts/system-integration.sh` on 127.0.0.1 with throw-away certificates. Last full run (2026-12-22): **103 cases ok, 0 failures** on OpenTLS; the same script gives 97/97 on the system OpenSSL 4.0.4 (the extra OpenTLS cases check policy refusals).

| Program | What is exercised |
| :--- | :--- |
| **nginx** (4 workers) | TLS 1.3 and TLS 1.2, HTTP/2 (ALPN), SNI virtual host, session resumption across workers (tickets and shared cache), OCSP stapling, mTLS, encrypted PKCS#8 key (`ssl_password_file`), TLS 1.1 refused |
| **lighttpd** (4 workers) | TLS 1.3 / 1.2, SNI, certificate chain built at run time (`SSL_build_cert_chain`), resumption |
| **Apache httpd + mod_ssl** (event MPM) | TLS 1.3 / 1.2, SNI, resumption, per-directory client certificate through TLS 1.3 post-handshake authentication |
| **curl / libcurl** | HTTPS, client session cache and resumption, hybrid post-quantum groups (`--curves X25519MLKEM768`) |
| **Python** (`ssl`, `hashlib`, `hmac`) | client and server sockets, `SSLContext` options, digests / HMAC / PBKDF2 identical to the system OpenSSL |
| **wget** (wget2, through libunbound) | HTTPS downloads, unknown CA and wrong host name refused |
| **sha256sum**, git, rsync, ldapsearch | load on OpenTLS; rsync also copies files |
| sqlcipher | loads; its AES-256-CBC pages are refused by policy (CBC is allowed only inside PBES2), checked as a refusal |

Not a target: the `openssl` command-line tool (it needs about 900 symbols outside the v1 subset). Use `opentls` instead.

Operational notes:
- TLS 1.2 is only enabled on **explicit request** (`SSL_CTX_set_min_proto_version(TLS1_2_VERSION)`, nginx `ssl_conf_command MinProtocol TLSv1.2;`, Python `minimum_version`). OpenSSL's `SSL_OP_NO_*` toggles alone, as set by nginx's `ssl_protocols`, do not enable it.
- OpenTLS clients send GREASE values (RFC 8701) and enforce must-staple certificates when they requested OCSP stapling; OpenSSL does neither (decisions.md §1.30).
- nginx application ticket keys (`ssl_session_ticket_key`) are sealed with AES-256-GCM instead of AES-CBC + HMAC: resumption works between OpenTLS servers sharing a key file, not across a mixed OpenTLS / OpenSSL fleet (decisions.md §1.29).

---

## Design principles

1. **Fail closed, no legacy debt.** SSLv2/3, TLS 1.0/1.1, DTLS 1.0, MD5, SHA-1 signatures, DES/3DES, RC4, ECB, unauthenticated CBC, RSA < 2048, RSAES-PKCS1-v1_5 decryption, explicit curves and non-canonical BER are rejected with a typed error (`Error::Prohibited`). No configuration switch re-enables them (`CLAUDE.md` §0.2).
2. **Secret confinement.** Private keys, shared secrets and derivation states are zeroized on drop (`Zeroize` + `ZeroizeOnDrop`), never printed by `Debug`, and compared in constant time.
3. **Post-quantum first.** ML-KEM, ML-DSA and SLH-DSA (FIPS 203/204/205); TLS 1.3 offers hybrid groups by default (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, RFC 10024), and pure ML-KEM groups and `MLKEM1024X448` on request; composite ML-DSA signatures (RFC 10073) are available for keys (PKCS#8, SPKI), X.509 certificates and CSRs, the CLI, and TLS 1.3 as an experimental opt-in (code points not assigned yet).
4. **One validation path.** Every TLS connection goes through the single `pki-x509` chain and RFC 9525 identity validation.
5. **Non-destructive deployment.** A single `.rpm` / `.deb` that coexists with the system OpenSSL.

---

## Workspace architecture

Strictly acyclic dependencies; no blocking network I/O and no global lock in the library crates.

```text
┌──────────────────────────────────────────────────────────────┐
│                 Applications & administration                │
│  [ opentls-ffi (C ABI) ] ──▶ [ opentls (native Rust API) ]   │
│  [ cli (`opentls`) ]         [ compat-openssl (C ABI) ]      │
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

| Crate | Scope |
| :--- | :--- |
| **`crypto-core`** | Primitives (table below), runtime-dispatched SIMD (AES-NI, VAES, (V)PCLMULQDQ, SHA-NI, AVX2, AVX-512, IFMA, MULX/ADX), DRBG, self-tests, sealed secret storage (vault). |
| **`formats-store`** | Strict DER, PEM (RFC 7468), PKCS#8 (PBES2 only), PKCS#12 (PBES2 + AES, PBMAC1), AES-KW/KWP, PASETO `v5.local`, `v5.public`, `v6.public`. |
| **`pki-x509`** | X.509 v3 parsing and issuance, PKCS#10, chain validation, BasicConstraints / KeyUsage / EKU / NameConstraints, strict SAN matching (RFC 9525, no CN fallback), CRL v2, local OCSP. |
| **`tls-proto`** | Sans-I/O TLS 1.3 and DTLS 1.3 written from scratch: 1-RTT, HRR, key update, tickets / PSK, opt-in 0-RTT with anti-replay, post-handshake auth, ECH, mTLS, ALPN, OCSP stapling, exporters, QUIC-TLS interface (RFC 9001 §4/§8, no QUIC transport); hardened TLS 1.2 / DTLS 1.2 on request. |
| **`compat-openssl`** | Thin C ABI layer (`libcrypto.so.4`, `libssl.so.4`): pointer and length validation, `catch_unwind` at every entry point, no cryptographic or parsing logic of its own. |
| **`opentls`** | Native Rust API (decisions.md §1.38, `docs/specs/opentls-api.md`): a thin semver façade over the core crates, own types only. `ClientConfig` / `ServerConfig` builders, `TlsStream` (blocking), `AsyncTlsStream` (no executor dependency), I/O-free connections, identities (PEM, DER, encrypted PKCS#8), trust anchors, chain verification. Never depends on `compat-openssl`. |
| **`opentls-ffi`** | C ABI of the native API (decisions.md §1.34, `docs/specs/opentls-ffi.md`): `libopentls.so.0`, header `opentls.h`, functions prefixed `otls_`, Python `ctypes` binding in `bindings/python/opentls`. Depends on `opentls` only; same pointer, length and `catch_unwind` rules as `compat-openssl`. |
| **`cli`** | `opentls` tool: `genpkey`, `pkey`, `pkcs8`, `req`, `x509`, `pkcs12`, `dgst`, `paseto` (`enc` is refused, decisions.md §1.26). |

---

## Security invariants

Enforced by lints, scripts and review (`CLAUDE.md` §0):

- **`unsafe` policy.** `#![forbid(unsafe_code)]` in `formats-store`, `pki-x509`, `tls-proto`, `opentls` and `cli` (cannot be overridden). `crypto-core` uses `#![deny(unsafe_code)]`, which *can* be locally overridden: `#[allow(unsafe_code)]` appears only on the audited `arch/` (SIMD intrinsics) and `sys/` (system calls, locked memory, wiping) modules. The two C ABI crates, `compat-openssl` and `opentls-ffi`, are the only other ones with `unsafe`. Every `unsafe` block carries a `// SAFETY:` justification.
- **No panics in production code.** `unwrap`, `expect`, `panic!`, `todo!`, `unimplemented!` and unchecked indexing are denied by Clippy (`unwrap_used`, `expect_used`, `indexing_slicing`, `panic`).
- **Panic-safe C boundary.** Every `extern "C"` function runs inside `ffi::guard` or `ffi::call` (`catch_unwind`), checked by `scripts/check-ffi-guard.py`.
- **Constant time.** MAC / tag / signature comparisons and secret-dependent operations use constant-time code; measured with dudect (below).
- **No third-party cryptography.** The whole stack is in-repository.

What is **active at run time** in production builds versus **only in tests/CI**:

| At run time (default) | Only in tests / CI |
| :--- | :--- |
| Known-answer self-test of each algorithm family before first use, permanent error state on failure | Mathematical proofs (`scripts/verify-math.sh`), independent Python reference (`scripts/verify-mathref.sh`) |
| Signature verified before release: Ed25519, Ed448, deterministic (RFC 6979) ECDSA | Constant-time audit, dudect (`scripts/ct-audit.sh`) |
| RSA: private result re-checked with the public exponent, plus blinding | Fuzzing (`scripts/fuzz.sh`) |
| EC: points from secret scalar multiplications checked on the curve | Miri on `arch/` and `sys/` |
| Pairwise consistency test at key generation: RSA, Ed25519, Ed448, ML-DSA, FN-DSA, composite keys | Differential tests against OpenSSL, Go and Python `cryptography` |
| Pairwise test for EC, X25519/X448, ML-KEM, HQC, Classic McEliece, SLH-DSA: only after `selftest::set_full_pairwise_tests(true)` | |

Not done: verify-after-sign for ML-DSA and SLH-DSA, and for ECDSA with random nonces (the default).

---

## Primitives: verification, constant time, performance

Columns:
- **Mathematical verification**: proofs in the `proofs` / `parameter_proofs` modules of `crypto-core` (run by `scripts/verify-math.sh`), published test vectors, and differential tests (byte-for-byte comparison with OpenSSL 4.0, Go's standard library or Python `cryptography`, including hostile inputs). NIST ACVP samples and Project Wycheproof vectors are vendored in `crates/crypto-core/tests/data/` and run by `tests/acvp.rs` and `tests/wycheproof.rs` (algorithms covered: `docs/specs/crypto-core.md` §2.1); ML-KEM, ML-DSA and SLH-DSA are also compared byte for byte with OpenSSL.
- **Constant time**: maximum |t| of the dudect audit (Welch t-test; |t| < 4.5 means no leak detected, not proof of absence). "Public data" means only public inputs are processed.
- **OpenTLS / OpenSSL**: ratio against OpenSSL 4.0.4 with its hardware acceleration, one thread on both sides (> 1: OpenTLS faster). A range covers two runs, a single figure one run or two equal ones; dates and machine load [below the table](#how-these-numbers-were-measured). Basis: MB/s on 16 KiB buffers for symmetric algorithms, operations/s otherwise. Environment and caveats are in the same place.

| Primitive | Mathematical verification | Constant time (max \|t\|) | OpenTLS / OpenSSL 4.0.4 |
| :--- | :--- | :---: | :--- |
| **AES-128/192/256-GCM** | FIPS 197 / SP 800-38D vectors; SIMD paths checked bit for bit against portable code; differential vs `cryptography` and Go (tampered tags) | 2.64 | 128: **0.92 – 0.99**; 256: **0.98 – 1.05** |
| **AES-GCM-SIV** | RFC 8452 vectors; differential vs `cryptography` | 2.49 | **2.53 – 3.10** (OpenSSL's GCM-SIV path is slow, see note 2) |
| **AES-SIV** | RFC 5297 vectors; differential vs `cryptography` | 1.84 | **1.11 – 1.26** |
| **ChaCha20-Poly1305** | RFC 8439 vectors; differential vs `cryptography` | 1.68 | **0.86 – 1.01** |
| **AES-KW / AES-KWP** | RFC 3394 / 5649 vectors; **exhaustive proof** of the branch-free KWP padding check; differential vs `cryptography` and OpenSSL | 1.82 (unwrap) | no `openssl speed` equivalent |
| **AES-CBC** (PBES2 only) | FIPS 197; differential vs `openssl enc` | 2.57 | enc **0.90 – 1.03**, dec **1.76 – 2.00** |
| **SHA-256 / 384 / 512** | FIPS 180-4 vectors; differential vs `openssl dgst` and Go | 1.62 | **1.02 – 1.05** / **0.91 – 0.92** / **0.97** |
| **SHA3-256/384/512, SHAKE128/256** | FIPS 202 vectors; differential vs `openssl dgst` and Go | 1.24 | SHA3: **1.37 – 1.38** |
| **HMAC** (SHA-2) | RFC 4231 vectors; differential vs `openssl mac` and Go | 2.58 | HMAC-SHA-256 **0.94 – 1.03** |
| **HKDF**, TLS 1.2 PRF | RFC 5869 vectors; differential vs `openssl kdf` and Go | 1.36 (PRF not audited) | no `openssl speed` equivalent |
| **PBKDF2-HMAC** (SHA-256+) | known values; differential vs `openssl kdf` and Go | 0.78 | **1.56** (wave 1: dedicated two-compression loop) |
| **Argon2id / d / i** | RFC 9106 vectors; differential vs `openssl kdf` | Argon2i 1.31; Argon2id/d **data-dependent by design** (RFC 9106 §3.4) | Argon2id 64 MiB, t=3: **1.42 – 1.43** |
| **DRBG** (CTR / HMAC / Hash) | NIST CAVP 14.3 vectors (`tests/data/drbg_cavp.txt`); fork safety | not audited | not measured |
| **P-256** ECDH / ECDSA | **Proofs**: field arithmetic vs exact integers, primality of p and n, curve parameters; RFC 6979 signatures byte-identical to OpenSSL; Go oracle with invalid points | 2.89 (inversion) | CPU cycles, 2026-12-26: sign **≈ 1.15**, verify **≈ 1.21**, ECDH **≈ 0.85**; last quiet wall-clock run, 2026-12-23, before that work: 1.07 / 1.23 / 0.73 (ECDH slower: OpenSSL has dedicated `ecp_nistz256` assembly and incomplete formulas; OpenTLS keeps complete formulas, §1.7) |
| **P-384** ECDH / ECDSA | same as P-256 | 2.22 | sign **2.39 – 2.44**, verify **1.53**, ECDH **1.07 – 1.09** |
| **X25519** | **Proofs**: limb bounds (no overflow in any composition), exact-integer checks, curve parameters; RFC 7748 vectors; Go oracle with low-order points | 1.68 | **1.46 – 1.47** |
| **Ed25519** | same proofs; RFC 8032 vectors, signatures byte-identical to OpenSSL; Go oracle | 1.74 (verify: public data) | sign **0.95 – 1.01** (includes verify-after-sign), verify **3.11 – 3.19** |
| **X448 / Ed448** | **Proofs**: field limb bounds, exact integers, Edwards448 parameters; RFC 7748 / 8032 vectors; differential vs OpenSSL | 2.15 / 2.20 | X448 **0.99 – 1.03**; Ed448 sign **0.96**, verify **0.88** |
| **RSA 2048–4096** (PSS, OAEP, PKCS#1 v1.5 signatures) | keys pass `openssl pkey -check`; signatures byte-identical; PSS / OAEP cross-verified; Go oracle | PSS 1.38, v1.5 sign 1.44, **OAEP decryption ≤ 2.81** (failure causes, plaintext and its length, after the 2026-12-22 fix; see note 4) | 2048: sign **1.06**, verify **1.77 – 1.89**; 4096: sign **1.09 – 1.10**, verify **2.24 – 2.27** |
| **Bignum** (behind `BN_*`) | Montgomery arithmetic checked on generic odd moduli | 1.63 | not measured |
| **ML-KEM-512/768/1024** | **Proofs**: Barrett (all 2¹⁶ inputs), `fqmul` on the **full 2³² domain**, Compress/Decompress exhaustive, NTT bounds and equality with the FIPS 203 definition; byte-identical to OpenSSL; Go oracle | 2.78 (9 internal probes), decapsulation 1.18 | ML-KEM-768: keygen **1.33**, encaps **2.52 – 2.57**, decaps **2.44 – 2.66** |
| **Hybrid KEMs** | differential vs OpenSSL `libcrypto` (both directions) | 1.51 | X25519MLKEM768: encaps **1.80 – 1.96**, decaps **1.56 – 1.63** |
| **ML-DSA-44/65/87** | **Proofs**: Shoup's lemma on the **full 3 × 2³² domain**, NTT bounds and equality with FIPS 204, Power2Round for all r < q; keys and deterministic signatures byte-identical to OpenSSL; Go oracle | 2.19 (6 internal probes; full signing not audited end to end) | ML-DSA-65: keygen **0.82**, sign **7.13**, verify **10.53** with a reused key, **3.98** with the key decoded on every call (note 3) |
| **SLH-DSA** (12 FIPS 205 sets) | keys and deterministic signatures byte-identical to OpenSSL (12 sets) | ≤ 1.5 (SHAKE-128f and SHA2-128f, key generation and signing) | single thread: SHAKE-128f sign **5.61 – 5.96**, verify **5.16 – 6.00**; SHA2-128f sign **2.23 – 2.54**, verify **2.05 – 2.20** (note 5) |
| **Composite ML-DSA** (RFC 10073, 15 variants) | RFC 10073 appendix E vectors: signatures, keys, certificates and PKCS#8 (no OpenSSL implementation to compare with) | built from audited parts, not audited as a whole | no OpenSSL equivalent |
| **HPKE** (internal to ECH) | RFC 9180 vectors | not audited separately | not measured |

FN-DSA, HQC, Classic McEliece and the LMS / XMSS verifiers are not in the table: they are checked against their reference vectors (`docs/specs/crypto-core.md` §1.5), and OpenSSL 4.0.4 as packaged has no implementation to compare speed with.

### How these numbers were measured

- **Machine**: Intel Core i7-11390H (Tiger Lake, 4 cores / 8 threads), governor `performance`, turbo on, AC power, Linux 7.3.8 (Fedora 45). **Toolchain**: rustc 1.96.1 (LLVM 22.1.2), release profile `lto = "fat"`, `codegen-units = 1`, **`RUSTFLAGS` empty and no `-C target-cpu`**: SIMD paths are selected at run time from CPUID. **OpenSSL**: 4.0.4, Fedora package.
- **Dates**: 2026-12-22, two quiet runs, except: PBKDF2 (2026-12-23, quiet), Ed448 and ML-DSA-65 (2026-12-23, quiet, one run), X448 (range of both dates), SLH-DSA (2026-12-26, two runs, machine **not** quiet: ratios reliable, absolute values less so), P-256 (2026-12-26, user-mode cycles from hardware counters, shared machine).
- **Commands**: `python3 -I scripts/bench_vs_openssl.py > report.md` (runs `cargo run --release -p crypto-core --example speed_all`, then `openssl speed -seconds 1` with and without `OPENSSL_ia32cap=0:0`, and `openssl kdf` for Argon2id / PBKDF2); `scripts/verify-math.sh` (30 passed, 21 s); `scripts/ct-audit.sh` (two full runs, about 35 s each). The proof and audit figures in this line date from 2026-12-22. Full results and a "Reproducing" section are in `docs/performance-x86_64.md`.
- **Noise**: ±5 – 10 % between runs is normal on this laptop; a run disturbed by a parallel build was discarded.

Notes:
1. **Why OpenTLS is ahead on several public-key algorithms.** OpenSSL 4.0.4 gives nearly the same figures with and without `OPENSSL_ia32cap=0:0` for P-384, Ed25519, Ed448, ML-KEM, ML-DSA and SLH-DSA-SHAKE: it has no AVX2/AVX-512 path for them on this CPU. OpenTLS uses AVX-512 IFMA (X25519 4-way ladder, Ed25519, RSA), MULX/ADX (P-384 field), and AVX2/AVX-512 NTT with multi-lane Keccak (ML-KEM, ML-DSA). For SLH-DSA-SHA2, OpenSSL uses SHA-NI one block at a time, while OpenTLS hashes 16 blocks at a time in AVX-512. OpenTLS stays behind on P-256 ECDH (`ecp_nistz256` assembly), Ed448, SHA-384 and ML-DSA key generation (pairwise test, intended).
2. **AES-GCM-SIV**: OpenSSL runs it about 24 times slower than its own AES-GCM; the ratio says more about OpenSSL's GCM-SIV path than about OpenTLS.
3. **ML-DSA**: an OpenTLS key object caches the expanded matrix Â and the NTT forms after first use. The cold-key row (public key decoded on every verification) shows the lead without that cache: about 4×.
4. **RSA-OAEP decryption** had a real, secret-dependent timing leak, fixed on 2026-12-22. The old audit row (one fixed valid ciphertext vs random invalid ones) intermittently reached |t| = 5.06 – 7.19. Finer probes with chosen encoded messages (`rsa::ct_probes`) traced it to LLVM turning the masked shift of the OAEP decoder into branches on the position of the 0x01 separator. That exposed the plaintext length, and on invalid ciphertexts gave a plaintext-dependent signal of the Manger / Bleichenbacher kind (|t| up to 3 312 on the decoder alone, 16.5 on a full decryption). The masks now go through `black_box` barriers. Five runs plus two full `ct-audit.sh` runs after the fix: failure causes (`Y ≠ 0`, bad lHash, no separator, bad padding, message too long for `out`) 0.32 – 2.74; 1-byte vs 190-byte message 0.39 – 2.81; fixed vs random message 1.07 – 2.00; fixed vs fresh ciphertext 0.31 – 2.01. Valid vs invalid (informational, since the API returns success or failure anyway) gives 0.59 – 2.01 end to end and up to 4.15 on the decoder alone. Details: `docs/performance-x86_64.md`, batch 16. `ct-audit.sh` exits 0 even when it prints "PROBABLE LEAK": read its output.
5. **SLH-DSA**: OpenTLS signs with up to 8 threads by default (`slhdsa::set_signing_threads`); the table shows the single-thread ratio, the only like-for-like comparison with `openssl speed` (multi-threaded, for information: SHAKE-128f 13.74 – 16.92×, SHA2-128f 5.04 – 6.03×).
6. Not covered by the API-level constant-time audit: DRBG, TLS 1.2 PRF, SHAKE alone, SHA-384, HMAC-SHA-384/512, AES-KW wrapping, RSA and ML-KEM key generation, ML-DSA signing end to end (internal steps only), SLH-DSA sets other than SHAKE-128f and SHA2-128f, Argon2d, composite signatures as a whole.

---

## Standards implemented

Each line points to tests that exist in the repository. RFC numbers ≥ 9500 were checked against rfc-editor.org, the IETF datatracker and IANA on 2026-12-22.

| Area | Standards (scope) |
| :--- | :--- |
| **Symmetric & AEAD** | FIPS 197 (AES, never exposed as ECB); NIST SP 800-38D (GCM, tags ≥ 96 bits); RFC 8439 (ChaCha20-Poly1305); RFC 8452 (AES-GCM-SIV); RFC 5297 (AES-SIV, CMAC internal only); RFC 3394 / RFC 5649 / SP 800-38F (AES-KW / KWP); RFC 8018 §6.2 (AES-CBC inside PBES2 only) |
| **Hashes, MAC, KDF, DRBG** | FIPS 180-4 (SHA-256/384/512); FIPS 202 (SHA3-256/384/512, SHAKE128/256); FIPS 198-1 / RFC 2104 (HMAC); RFC 5869 (HKDF); RFC 8018 §5.2 / SP 800-132 (PBKDF2, SHA-256+, 600 000 iterations by default); RFC 9106 (Argon2id/d/i); RFC 5246 §5 (TLS 1.2 PRF, hardened profile only); NIST SP 800-90A Rev. 1 (CTR / HMAC / Hash DRBG) |
| **Classical public key** | RFC 7748 (X25519, X448); RFC 8032 (Ed25519, Ed448, pure variants); FIPS 186-5 / SEC 1 / SP 800-56A (ECDSA, ECDH on P-256 and P-384); RFC 6979 (deterministic ECDSA, optional); RFC 8017 (RSA-PSS, RSA-OAEP, RSASSA-PKCS1-v1_5 signatures; ≥ 2048 bits, two primes) |
| **Post-quantum** | FIPS 203 (ML-KEM-512/768/1024); FIPS 204 (ML-DSA-44/65/87); FIPS 205 (SLH-DSA, 12 sets); RFC 8554 / RFC 9858 (LMS / HSS) and RFC 8391 (XMSS / XMSS^MT) with the NIST SP 800-208 parameter sets, **verification only**, and RFC 9802 (these keys in X.509); RFC 10024 (hybrid TLS 1.3 groups `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`); RFC 10073 (composite ML-DSA, 15 variants: keys, X.509, CLI and C ABI; TLS 1.3 schemes experimental, code points not assigned yet, see below); FN-DSA-512 / FN-DSA-1024 as **Falcon round 3 (spec v1.2)**, byte-exact with the round-3 KATs, pending FIPS 206 (X.509 / PKCS#8 / TLS / CLI only behind an experimental opt-in with provisional private identifiers, decisions.md §1.36); HQC-1 / HQC-3 / HQC-5 KEM per the **HQC specification v5.1**, byte-exact with the reference v5.1.1 KATs, pending FIPS 207 (experimental TLS groups with private-use code points, decisions.md §1.36); Classic McEliece (round-4 specification, ten sets, KEM only: its public keys cannot fit a TLS `key_share`); `X448MLKEM1024` KEM (OpenSSL's construction), negotiated in TLS 1.3 as the IANA group `MLKEM1024X448` (`0x11EF`, an OpenTLS addition: OpenSSL 4.0.4 has no X448 hybrid group) |
| **Encodings & formats** | ITU-T X.680 / X.690 (strict DER, BER refused); RFC 4648 / RFC 7468 (Base64, PEM); RFC 5280 SPKI, RFC 5480, RFC 8410, RFC 4055 (key identifiers); RFC 9881 (ML-DSA keys in X.509); RFC 9909 (SLH-DSA keys); RFC 9935 (ML-KEM keys); RFC 5208 / RFC 5958 (PKCS#8); RFC 8018 (PKCS#5 v2.1, PBES2 only); RFC 7292 (PKCS#12) with RFC 9579 (PBMAC1, Informational); RFC 5915 / SEC 1 (`ECPrivateKey`) |
| **Tokens** | PASETO `v5.local`, `v5.public`, `v6.public` from the community paseto-standard specification (not an IETF standard), validated against its official test vectors |
| **PKI** | RFC 5280 (X.509 v3, CRL v2, path validation); RFC 2986 (PKCS#10); RFC 6960 (OCSP, local verification, no network); RFC 9525 (service identity, SAN only); RFC 6698 / RFC 7671 (DANE TLSA matching, records supplied by the application, no DNS); RFC 3492 (Punycode), RFC 8398, RFC 7093, RFC 9336, RFC 7633, RFC 4514; RFC 6962 (Certificate Transparency: SCT parsing and verification against an application log list, no network) |
| **TLS / DTLS** | RFC 8446 / RFC 9846 (TLS 1.3: 1-RTT, HRR, key update, tickets / PSK `psk_dhe_ke`, opt-in 0-RTT, post-handshake auth, exporters), checked against the RFC 8448 trace byte for byte; RFC 9147 (DTLS 1.3); RFC 5246 / RFC 6347 hardened profile (ECDHE + AEAD suites of RFC 8422 / 5288 / 7905, RFC 7627 EMS mandatory, RFC 5077 tickets, RFC 7507, no renegotiation); RFC 9849 (Encrypted Client Hello) with RFC 9180 HPKE (base mode, internal to ECH); RFC 9001 §4, §5.4, §8 (QUIC-TLS interface); RFC 6066 (SNI, OCSP stapling, `max_fragment_length`); RFC 7301 (ALPN); RFC 8449 (`record_size_limit`); RFC 5705 (exporters); RFC 9257 (external PSKs); RFC 8701 (GREASE, client side, always on); RFC 7633 (must-staple enforced when stapling was requested); RFC 7250 (raw public keys, TLS 1.3 and hardened TLS 1.2, DTLS included); RFC 9261 (Exported Authenticators); RFC 9345 (Delegated Credentials); RFC 9258 (external PSK importer); RFC 9146 and RFC 9147 §9 (DTLS Connection ID); automatic rotation of the internal ticket key |
| **Drafts, not yet standards** | draft-ietf-tls-mlkem (pure ML-KEM groups `MLKEM512` / `MLKEM768` / `MLKEM1024`, `0x0200`–`0x0202`, only when configured); draft-preussmattsson-tls-mlkem1024-x448 (`MLKEM1024X448`); draft-ietf-tls-mldsa-06 (ML-DSA TLS signature schemes 0x0904–0x0906, in the RFC Editor queue); draft-reddy-tls-slhdsa (SLH-DSA schemes 0x0911–0x091C, expired individual draft, codepoints registered at IANA). **Experimental, off by default, provisional values (not interoperable until assigned)**: draft-ietf-tls-composite-mldsa-01 (composite schemes, values requested by the draft, `0x0A04`–`0x0A13`, except private-use `0xFE07` for ML-DSA-65 with Ed25519); draft-preussmattsson-tls-hqckem-03 (HQC groups `0xFE30`–`0xFE38`); FN-DSA (draft-ietf-lamps-fn-dsa-certificates-00, draft-song-tls-fndsa-00: private OIDs, schemes `0xFE20` / `0xFE21`); draft-ietf-plants-merkle-tree-certs-09 and draft-ietf-tls-trust-anchor-ids-08 (Merkle Tree certificates, TLS integration, log side per the C2SP tlog profiles); draft-bonnell-lamps-chameleon-certs-07 (chameleon certificates and paired requests) |
| **Methods** | dudect (constant-time testing method, not a standard); FIPS 140-3 IG 10.3.A self-test and pairwise-test model (**not** a FIPS 140-3 validation) |

## Standards not implemented

| Standard | Status |
| :--- | :--- |
| MD2/MD4/MD5, SHA-1 for security, RIPEMD-160, DES/3DES, RC2, RC4, Blowfish, IDEA, CAST5, ECB, unauthenticated CBC/CTR/CFB/OFB | **Forbidden** (`CLAUDE.md` §0.2). SHA-1 survives only as an identifier and as a plain C ABI digest (decisions.md §1.11, §1.29); every bounded exception is listed and traced in [`docs/specs/exceptions.md`](docs/specs/exceptions.md) |
| SSLv2/3, TLS 1.0/1.1 (RFC 8996), DTLS 1.0, TLS 1.2 outside the hardened profile, renegotiation | **Forbidden**, fail-closed |
| RSAES-PKCS1-v1_5 encryption, RSA < 2048, multi-prime RSA, explicit or binary curves, PBES1, `EVP_BytesToKey`, legacy PEM encryption, BER | **Forbidden** |
| CCM, OCB, GMAC, public CMAC, KMAC / cSHAKE (SP 800-185), SipHash, SHA-224 family, SHA3-224, BLAKE2 as a digest, scrypt, SM2/3/4, Camellia, ARIA, SEED, P-224, P-521, secp256k1, Brainpool, DSA, finite-field DH, Ed25519ctx/ph, Ed448ph, CMS / PKCS#7, JOSE / JWT / JWK, OpenSSH formats, SPKAC | **Removed** from the project (decisions.md §1.12) |
| PASETO v1–v4, `v6.local`, PASERK | Refused / out of scope (§1.24) |
| QUIC transport (RFC 9000 / 9002 / 9369 / 9221), HTTP/3 | Out of scope: only the QUIC-TLS interface is provided (§1.21) |
| Certificate compression (RFC 8879) | Excluded (decisions.md §1.35, §1.36) |
| Certificate Transparency log list download and inclusion proofs (RFC 6962 / 9162), AIA network fetching, complex delta-CRL processing, RFC 3779 resources | Deferred |
| NIST SP 800-90B entropy health tests | Missing (the OS `getrandom` is trusted) |
| FIPS 140-3 validation | Not validated |
| BLS12-381, VRF, SPAKE2, OPAQUE, XChaCha20-Poly1305 (code frozen), BoringSSL ABI | Deferred (each needs its own decision) |
| `ENGINE`, dynamic providers, `openssl.cnf`, `openssl enc` | Out of scope / refused |

---

## Building

Requirements: Rust 1.96.1 (pinned in `rust-toolchain.toml`, installed automatically by `rustup`). Optional: nightly toolchain with Miri and `cargo-fuzz`, OpenSSL 4.0 with its headers (`openssl-devel`), a C compiler, Go and Python `cryptography` for the oracles, `podman` for package tests.

From a checkout of the repository:

```bash
cargo build --release                 # all crates, the opentls binary in target/release/
scripts/build-libcrypto.sh            # target/opentls/libcrypto.so.4
scripts/build-libssl.sh               # target/opentls/libssl.so.4
scripts/build-opentls-ffi.sh          # target/opentls/libopentls.so.0 (C ABI of the native API)
```

Run any program on OpenTLS without installing anything:

```bash
LD_LIBRARY_PATH=$PWD/target/opentls curl https://localhost:8443/
```

---

## Testing

Everything runs from the repository root. Durations were measured on the machine above with a warm `target/` (~ marks an estimate).

| Command | What it covers | Prerequisites | Duration |
| :--- | :--- | :--- | :--- |
| `scripts/check.sh --quick` | fmt, clippy, FFI guard, then the unit tests (`--lib --bins`) of the crates changed since `main` (`CHECK_BASE` to change it) and of the crates that depend on them, every crate when a file outside `crates/` changed; no docs, integration tests, C or optimised build | — | 10 – 20 s after a small change, incremental build |
| `scripts/check.sh` | everything a pull request must pass: fmt, clippy, FFI guard, docs, `cargo test` in debug and in the `release-test` profile, fuzz build check, Miri, `cli-diff`, `compat-openssl-diff`, `libssl-interop`, FFI C / Python tests, frozen API / ABI surfaces; prints the time of each step | as the steps below (missing tools are skipped) | 1.5 min warm, 4.5 – 5.5 min from an empty `target/` |
| `scripts/check.sh --all` | the default tier plus `--math`, `--mathref`, `--ct-audit`, `--ffi-sanitize`, `--aarch64` (`crypto-core` tests under QEMU) and `--fuzz-smoke` (every fuzz target for 10 s, 4 at a time) | nightly, `cargo-fuzz`, `qemu-aarch64`, quiet machine for the constant-time audit | about 20 min from an empty `target/` (sanitizers 7 min, fuzz 5 min) |
| `cargo test --workspace` | unit and integration tests of every crate (about 1 400 test functions and the doc tests), including the differential oracles; `crypto-core` is optimised (`opt-level = 2`, debug assertions and overflow checks kept) in the dev / test profiles, the other crates are not | `openssl` 4.0, Python `cryptography`, Go (missing oracles are skipped) | 25 s + 75 s build |
| `cargo test --workspace --profile release-test` | same, optimised without debug assertions or overflow checks (`release-test` profile: `release` without LTO, 16 code generation units). `--release` also works but links every test binary with fat LTO (about 18 min of build) | same | 35 s + 2 min build |
| `cargo test -p opentls` | native Rust API: loopback client ↔ server (I/O-free, TCP, async), failures by category, resumption, 0-RTT, ECH, interop with `openssl s_server` / `s_client`; `cargo run -p opentls --example server` / `--example client` run against each other | `openssl` 4.0 for interop (skipped otherwise) | ~5 s |
| `cargo test -p crypto-core --test wycheproof --test acvp` and `cargo test -p formats-store --test wycheproof` | vendored Project Wycheproof vectors (AEADs, AES-KW/KWP, HKDF, HMAC, ECDH, X25519/X448, EdDSA, RSA, ECDSA DER, ML-KEM, ML-DSA) and NIST ACVP samples (SHA-2/3, SHAKE, HMAC, HKDF, AES-GCM/-SIV); refused parameters asserted as refused | — | ~10 s (release) |
| `scripts/verify-math.sh` | mathematical proofs, including the full-domain ones (2³² and 3 × 2³²) ignored by default (`release-test` profile) | — | 17 s + build |
| `scripts/verify-mathref.sh` | independent pure-Python reference written from the standards ([`docs/specs/mathref.md`](docs/specs/mathref.md)): validated first against the ACVP / Wycheproof / RFC vectors, then parameter checks (primality, curve orders and cofactors, roots of unity, field polynomials, OpenTLS constant tables recomputed) and cross-checks of OpenTLS outputs on pseudo-random inputs (14 402 checks); a cross-check, not a formal proof | Python 3 | ~1.5 min + build |
| `scripts/ct-audit.sh [section]` | constant-time audit (dudect): harness controls, internal probes (ML-KEM, ML-DSA, FN-DSA, HQC, Classic McEliece, RSA-OAEP, P-256 inversion), 26 API sections | quiet machine (load < 1.5) | 35 s + build |
| `python3 -I scripts/bench_vs_openssl.py [filter]` | performance against `openssl speed` | `openssl` 4.0 | ~4 min |
| `scripts/bench-e2e.sh [--profile]` | end-to-end TLS through nginx, server on OpenTLS vs on the system OpenSSL (clients always on OpenSSL): full and resumed handshakes per second, bulk throughput per AEAD, key exchange groups, server CPU and kernel share; `--profile` adds `perf` profiles | `NGINX_BIN`, `ab`, `curl`, `openssl` 4.0; `perf` for `--profile`; quiet machine | ~10 min + build |
| `cargo bench -p crypto-core --bench primitives` (also `formats-store`, `pki-x509`, `tls-proto`) | fixed-iteration micro-benchmarks | — | ~1 – 3 min each |
| `scripts/cli-diff.sh` | `opentls` CLI against the `openssl` CLI (588 checks) | `openssl` 4.0 | 6 s |
| `scripts/compat-openssl-diff.sh` | C ABI: 101 C programs; 66 run on the system OpenSSL and on OpenTLS, outputs compared byte for byte, and 35 `policy_*.c` run on OpenTLS only, compared with `.expected` files | OpenSSL 4.0 headers, `cc` | ~3 – 5 min |
| `scripts/libssl-interop.sh` | OpenTLS `libssl` clients / servers against `openssl s_server` / `s_client` | libraries built, `openssl`, `ss`, `cc` | ~2 min |
| `scripts/system-integration.sh` | real programs on OpenTLS ([table above](#what-runs-on-opentls)) | libraries built, programs installed | ~5 – 10 min |
| `[FUZZ_JOBS=N] scripts/fuzz.sh [seconds] [target…]` | libFuzzer on 61 targets, `FUZZ_JOBS` at a time (1 by default) (DER, PEM, PKCS#8/#12, PASETO, X.509, CRL, CSR, OCSP, TLS / DTLS client and server, ECH, QUIC-TLS, kTLS control messages, AEAD, HPKE, HQC, Classic McEliece, LMS / XMSS, OpenTLS envelope, Merkle Tree and chameleon certificates, decoders of both C ABIs) | nightly, `cargo-fuzz` | 60 s per target by default |
| `MIRIFLAGS=-Zmiri-disable-isolation cargo +nightly miri test -p crypto-core --lib -- arch:: sys::` | Miri on the `unsafe` modules of `crypto-core` | nightly + Miri | ~10 – 20 min |
| `python3 scripts/check-ffi-guard.py` | every C entry point is wrapped in `ffi::guard` | Python 3 | < 1 s |
| `scripts/package-test.sh [rpm\|deb\|all]` | install, coexistence with the system OpenSSL, removal, in clean containers | `scripts/build-packages.sh` first, `podman` | ~5 – 15 min |

### Common invocations

```bash
# While working: fmt, clippy, unit tests of the changed crates (and their dependents)
scripts/check.sh --quick
# Everything a pull request must pass (fmt, clippy, ffi guard, docs, tests debug + release-test,
# fuzz build check, Miri, cli-diff, compat-openssl-diff, libssl-interop, FFI, API / ABI surfaces):
scripts/check.sh
scripts/check.sh --math --mathref --ct-audit --fuzz-smoke   # or: scripts/check.sh --all

# Static checks only
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items

# One crate, one integration file, CI mode (a missing oracle fails instead of skipping)
cargo test -p crypto-core --test pqc_mldsa
OPENTLS_REQUIRE_ORACLES=1 cargo test --workspace

# Integration: OpenTLS libraries, then the same cases on the system OpenSSL (validates the script)
scripts/build-libcrypto.sh && scripts/build-libssl.sh
scripts/system-integration.sh
scripts/system-integration.sh --lib system
INTEG_ONLY="nginx lighttpd httpd" NGINX_BIN=/usr/sbin/nginx scripts/system-integration.sh
```

`system-integration.sh` options: `--lib opentls|system`, `--strict` (a program that does not load fails the run), `--keep` (keep logs and certificates), `--online` (three read-only HTTPS requests to public sites). Environment: `INTEG_ONLY` (groups `curl python server nginx lighttpd httpd other online`), `INTEG_DIR`, `NGINX_BIN`, `LIGHTTPD_BIN`, `LIGHTTPD_MODDIR`, `HTTPD_BIN`, `MOD_SSL`. Each case prints `ok`, `FAIL`, `GAP` (the program does not load on OpenTLS) or `skip` (program not installed).

---

## Packaging and coexistence

One reproducible `.rpm` and one `.deb` (`scripts/build-packages.sh`, output in `target/packages/`):

- `libcrypto.so.4` / `libssl.so.4` in the private directory `/usr/lib64/opentls/` (Debian: `/usr/lib/x86_64-linux-gnu/opentls/`), with no `ld.so.conf.d` entry and no `ldconfig` call: system programs keep using the system OpenSSL.
- `libopentls.so.0` (C ABI of the native API) and its Python module, in the same private directory.
- `/usr/bin/opentls`, and `opentls-run <program>` to run one program on OpenTLS.
- `opentls-devel` / `opentls-dev` provides `opentls.h`, and `opentls.pc` for programs linked with a `RUNPATH` on the private directory.
- Reproducibility was checked by hand: identical SHA-256 for the binaries built from two source paths (2026-12-15) and for the packages of three successive runs (2026-12-21), both before `libopentls.so.0` was added; `scripts/package-test.sh` checks installation, coexistence and removal in clean Fedora 45 and Debian containers. Details: `docs/packaging.md`.

---

## Documentation

- `docs/specs/decisions.md`: recorded technical and security decisions (§1.1 – §1.38), including the v1 targets (§1.28) and the two products built on one core (§1.38, which replaced the former roadmap).
- `docs/specs/socle-actif.md`: the active set of primitives and formats.
- `docs/specs/*.md`: per-crate specifications (`crypto-core`, `formats-store`, `pki-x509`, `tls-proto`, `cli`, `compat-openssl`), the native Rust API (`opentls-api.md`), its C ABI (`opentls-ffi.md`) and envelope format (`envelope.md`), the bounded exceptions to the blacklist (`exceptions.md`), and the independent Python reference (`mathref.md`).
- `docs/compat-openssl-abi.md`: exported symbols, behaviour and every deviation from OpenSSL 4.0.4.
- `docs/performance-x86_64.md`: hardware acceleration report, full benchmark tables and how to reproduce them.
- `docs/performance-aarch64.md`: aarch64 acceleration, validated under emulation, measurements pending.
- `docs/status.md`: what is implemented and what is not (optimisations, standards, targets, native API, assurance, secrets).
- `docs/packaging.md`: packages, coexistence and installation layout.

---

## Contributing and security reports

- **Vulnerabilities**: please do not open a public issue for a security or cryptographic flaw; report it privately as described in [SECURITY.md](SECURITY.md).
- **Contributions**: changes must keep `scripts/check.sh` green, respect the `unsafe` and no-panic rules above, and add differential tests where an OpenSSL equivalent exists. Project rules: `CLAUDE.md` and `docs/specs/decisions.md`.

---

## License

Licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE)).
