# OpenTLS

**The speed of OpenSSL. The safety of Rust. Zero secret leaks—and drop-in OpenSSL compatibility.**

[![License](https://img.shields.io/badge/Apache--2.0-blue.svg)](#license)
[![Language](https://img.shields.io/badge/language-Rust-orange.svg)](#workspace-architecture)
[![Security](https://img.shields.io/badge/security-fail--closed-critical.svg)](#non-negotiable-security-invariants)
[![Packaging](https://img.shields.io/badge/packaging-.rpm%20%7C%20.deb-informational.svg)](#system-coexistence--packaging)

OpenTLS is a modular, memory-safe, fail-closed implementation of cryptographic primitives, X.509 PKI, TLS 1.3/1.2, and OpenSSL CLI/ABI compatibility written in Rust. Built to coexist cleanly alongside system OpenSSL installations (/usr/lib64/opentls/ and opentls), it combines OpenSSL-class performance with strict secret confinement and zero legacy cryptographic debt. Co-developed with Claude Code v2.1.339 (Opus 5.5 · Claude Pro).

---

## Why OpenTLS?

Legacy TLS stacks carry decades of memory-safety hazards, permissive fallback modes, and obsolete algorithms. OpenTLS takes an uncompromising security-first approach:

1. **Strict Secret Confinement (`sealed-data` API)**  
   Private keys, shared secrets, and derivation states are isolated via a `sealed-data` module/API inside the core crates and accessed through a scoped, type-safe interface. All sensitive structures implement `Zeroize` + `ZeroizeOnDrop` and never leak raw bytes via `Debug`.
2. **Fail-Closed & Zero Legacy Debt**  
   Obsolete protocols (`SSLv2`, `SSLv3`, `TLS 1.0`, `TLS 1.1`, `DTLS 1.0`), weak hashes (`MD5`, `SHA-1` for signatures/TLS), broken ciphers (`DES`, `3DES`, `RC4`, `ECB`, unauthenticated `CBC`), and non-canonical `BER` are strictly prohibited and rejected with typed errors (`Error::Prohibited`).
3. **Post-Quantum & Modern Cryptography Ready**  
   Native support for modern classical primitives alongside NIST PQC (`ML-KEM`, `ML-DSA`, `SLH-DSA`), hybrid key exchanges (`X25519MLKEM768`, `SecP256r1MLKEM768`, etc.), composite signatures (RFC 10073), and signed or encrypted tokens (**PASETO v5** and **v6.public**, algorithm bound to the key; no JWT / JOSE).
4. **Non-Destructive Drop-In Compatibility**  
   `compat-openssl` and the `opentls` CLI expose targeted `EVP_*`, `X509_*`, and `SSL_*` C ABI surfaces while distributing as a single `.rpm` or `.deb` package that never overwrites the host system's OpenSSL.

---

## Performance Highlights (`x86_64`)

`crypto-core` pairs a constant-time, bit-for-bit verified portable Rust baseline with runtime-dispatched hardware acceleration (`AES-NI`, `VAES`, `PCLMULQDQ`, `VPCLMULQDQ`, `AVX2`, `AVX-512`, `IFMA`, `SHA-NI`, `MULX`/`ADX`).

Measured single-threaded on an **Intel Core i7-11390H** (Tiger Lake) against **OpenSSL 4.0.3** (`openssl speed -evp`, 16 KiB buffers for symmetric ciphers/hashes, ops/s for asymmetric & PQC):

| Category / Algorithm | OpenTLS | OpenSSL 4.0.3 | Ratio (`OpenTLS / OpenSSL`) |
| :--- | :---: | :---: | :---: |
| **AES-128-GCM** (stitched VAES + VPCLMULQDQ) | 11,031 – 11,102 MB/s | 11,413 – 11,429 MB/s | **0.97×** |
| **AES-256-GCM** (stitched VAES + VPCLMULQDQ) | 9,768 – 9,809 MB/s | 9,982 – 10,139 MB/s | **0.97 – 0.98×** |
| **ChaCha20-Poly1305** (AVX-512 + IFMA) | 3,993 – 4,116 MB/s | 4,539 – 4,610 MB/s | **0.87 – 0.90×** |
| **AES-SIV-128 / AES-SIV-256** (16 KiB) | 1,724 / 1,321 MB/s | 1,560 / 1,190 MB/s | **1.11×** |
| **SHA-256 / SHA3-256** (SHA-NI / AVX-512VL) | 1,713 – 1,768 / 654 – 660 MB/s | 1,639 – 1,662 / 440 – 454 MB/s | **1.03 – 1.08× / 1.44 – 1.49×** |
| **SHA-512 / SHA-384** (AVX-512 + BMI2) | 690 – 717 / 699 – 727 MB/s | 724 – 750 / 717 – 740 MB/s | **0.93 – 1.00×** |
| **Argon2id** (`m=64 MiB, t=3, p=1`, AVX2) | 94 ms | 130 ms | **1.38× faster** |
| **X25519** (4-way AVX-512 IFMA ladder) | 47,417 – 49,493 ops/s | 33,787 – 34,207 ops/s | **1.39 – 1.46×** |
| **Ed25519** (sign\* / verify, 4-way IFMA) | 26,750 – 27,120 / 29,430 – 32,820 ops/s | 30,117 / 10,555 ops/s | **0.89 – 0.90× / 2.8 – 3.1×** |
| **P-384 ECDH / ECDSA** (sign / verify, MULX/ADX) | 3,555 / 12,176 / 3,530 ops/s | 3,261 / 5,145 / 2,313 ops/s | **1.08× / 2.34× / 1.53×** |
| **RSA-2048** (sign\* / verify, AVX-512 IFMA) | 3,637 – 3,648 / 117,733 – 120,377 ops/s | 3,479 – 3,550 / 63,197 – 64,532 ops/s | **1.02 – 1.05× / 1.86 – 1.87×** |
| **RSA-4096** (sign\* / verify, AVX-512 IFMA) | 622 – 648 / 38,171 – 38,880 ops/s | 579 – 597 / 17,432 – 17,746 ops/s | **1.04 – 1.12× / 2.15 – 2.23×** |
| **ML-KEM-768** (keygen / encaps / decaps) | 32,004 / 93,995 / 56,592 ops/s | 24,182 / 36,827 / 23,625 ops/s | **1.32× / 2.55× / 2.40×** |
| **X25519MLKEM768** (encaps / decaps) | 20,029 – 20,052 / 21,241 – 21,554 ops/s | 10,948 – 10,982 / 13,281 – 13,413 ops/s | **1.82 – 1.83× / 1.58 – 1.62×** |
| **ML-DSA-65** (keygen\* / sign / verify) | 4,112 / 8,456 / 69,798 ops/s | 5,895 / 1,144 / 6,258 ops/s | **0.70× / 7.39× / 11.15×** |
| **SLH-DSA-SHAKE-128f** (sign / verify) | 111 / 658 ops/s | 26.7 / 460 ops/s | **4.15× / 1.43×** |

*\*Note: Private-key signatures (Ed25519, Ed448, RSA) always perform an automatic public-key verification fault-injection countermeasure before returning, and ML-DSA key generation executes a mandatory FIPS 140-3 IG 10.3.A pairwise consistency check. All hardware paths are validated against constant-time `dudect` audits ($\lvert t \rvert < 4.5$).*

See `docs/performance-x86_64.md` for full methodology, microarchitecture port analysis, and per-lot benchmarks.

---

## Workspace Architecture

OpenTLS enforces a **strictly acyclic dependency graph** with zero blocking network I/O and zero global `Mutex` locks inside library crates:

```text
┌──────────────────────────────────────────────────────────────┐
│                 Applications & Administration                │
│        [ cli (`opentls`) ]       [ compat-openssl (C ABI) ]  │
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

### Core Crates & Responsibilities

| Crate | Scope & Capabilities |
| :--- | :--- |
| **`crypto-core`** | Constant-time classical & post-quantum primitives: `AES-128/192/256-GCM`, `AES-GCM-SIV`, `ChaCha20-Poly1305`, `AES-KW/KWP`, `SHA-256/384/512`, `SHA3`, `SHAKE`, `HMAC`, `HKDF`, `Argon2id`, `PBKDF2`, `P-256/384`, `X25519/X448`, `Ed25519/Ed448`, `RSA-PSS/OAEP`, `RSASSA-PKCS1-v1_5` signatures (≥2048), `ML-KEM`, `ML-DSA`, `SLH-DSA`, hybrid KEMs, composite signatures (RFC 10073), targeted SIMD acceleration, and `sealed-data` secret confinement API. |
| **`formats-store`** | Strict `DER` and `PEM` (RFC 7468), modern `PKCS#8` (`PBES2`), modern `PKCS#12`, `AES-KW/KWP`, and **PASETO** tokens (`v5.local`, `v5.public`, `v6.public`; algorithm bound to the key, no JWT / JOSE). |
| **`pki-x509`** | Strict `X.509 v3` DER parsing, `PKCS#10` CSRs, chain validation, `BasicConstraints`, `KeyUsage`, `EKU`, strict `SAN` (RFC 9525, no CN fallback), `NameConstraints`, `CRL v2`, and local `OCSP` verification. |
| **`tls-proto`** | Sans-I/O protocol state machine: **TLS 1.3 (RFC 8446)** by default (1-RTT, PQC hybrids, key updates, PSK/tickets, replay-protected 0-RTT), **hardened TLS 1.2** on explicit opt-in (ECDHE + AEAD, mandatory EMS, no renegotiation), **DTLS 1.3**, **ECH**, mTLS, ALPN, and an external **QUIC TLS interface** (RFC 9001 §4, §8). |
| **`compat-openssl`** | Thin, hardened C FFI/ABI translation layer exposing targeted `EVP_*`, `X509_*`, and `SSL_*` symbols with `catch_unwind` boundaries and strict pointer/length validation. |
| **`cli`** | Administrative and diagnostic CLI (`opentls`) supporting essential commands (`genpkey`, `pkey`, `pkcs8`, `req`, `x509`, `pkcs12`, `dgst`) and PASETO tokens (`paseto`). |

---

## Non-Negotiable Security Invariants

* **No `unsafe` in Core Crates:** `#![forbid(unsafe_code)]` in `formats-store`, `pki-x509`, `tls-proto`, and `cli`; `#![deny(unsafe_code)]` in `crypto-core`, where `unsafe` is allowed only in the isolated, audited `arch/` (SIMD intrinsics) and `sys/` (system calls, locked memory, wiping) modules. Elsewhere, `unsafe` appears only in `compat-openssl`. Every `unsafe` block carries a mandatory `// SAFETY:` justification.
* **Zero-Panic Production Code (`no-panic`):** `unwrap()`, `expect()`, `panic!()`, `todo!()`, `unimplemented!()`, and unchecked slice indexing (`slice[i]`) are forbidden in production paths (enforced via Clippy lints).
* **Panic-Safe FFI Boundary:** Every `pub unsafe extern "C" fn` in `compat-openssl` wraps execution in `std::panic::catch_unwind`, validates all pointers/lengths/bounds before dereferencing, and converts failures into deterministic error codes.
* **Constant-Time Execution:** All MAC, AEAD tag, signature, and secret-dependent comparisons execute in constant time (`subtle::ConstantTimeEq`).
* **Hard Cryptographic Blacklist:** Prohibited primitives and legacy protocol modes cannot be enabled by configuration flags or compatibility switches.

---

## System Coexistence & Packaging

OpenTLS is packaged as a single reproducible **`.rpm`** or **`.deb`** artifact designed to run alongside the distribution's native OpenSSL without conflict:

* **Shared Libraries:** `libcrypto.so.4` / `libssl.so.4` in the private directory `/usr/lib64/opentls/` (Debian: `/usr/lib/x86_64-linux-gnu/opentls/`), with no `ld.so.conf.d` entry and no `ldconfig` call
* **CLI Binary:** `/usr/bin/opentls`
* **Opt-In Integration:** Existing system binaries keep using the system OpenSSL; `opentls-run <program>` runs one program on OpenTLS (`LD_LIBRARY_PATH`), and the `opentls-devel` / `opentls-dev` package provides `opentls.pc` for programs linked with a `RUNPATH` on the private directory
* **Build & test:** `scripts/build-packages.sh` (reproducible `.rpm` / `.deb` in `target/packages/`), `scripts/package-test.sh` (install, coexistence and removal checks in clean Fedora / Debian containers); details in `docs/packaging.md`

---

## Building & Verification

### Build in Release Mode

```bash
git clone https://github.com/<your-org>/opentls.git
cd opentls
cargo build --release
```

### Run Tests, Lints & Benchmarks

```bash
# Enforce strict Clippy safety rules
cargo clippy --workspace --all-targets -- -D warnings

# Run unit and differential test suites
cargo test --workspace

# Run cryptographic benchmarks against OpenSSL
python3 -I scripts/bench_vs_openssl.py
```

---

## Documentation

Detailed architectural decisions, active cryptographic baselines, and RFC specifications live in `docs/specs/`:

* `docs/specs/socle-actif.md` — Active cryptographic primitives and supported formats
* `docs/specs/decisions.md` — Recorded architectural & security decisions (§1.1–§1.28)
* `docs/performance-x86_64.md` — Hardware acceleration report and `x86_64` benchmarks vs. OpenSSL 4.0.3

---

## Contributing & Security Reporting

* **Security Vulnerabilities:** Do not open public GitHub issues for security or cryptographic flaws. Please report them privately to the maintainers.
* **Contributions:** All pull requests must satisfy the `unsafe` policy above, zero-panic lints, and differential tests where applicable. Project rules are in `CLAUDE.md` and `docs/specs/decisions.md`.

---

## License

Licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE)).
