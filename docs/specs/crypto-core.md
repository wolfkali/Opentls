# Specification — `crypto-core` (v1 active)

`crypto-core` provides OpenTLS's cryptographic primitives, random generation (CSPRNG), constant-time utilities and hardware/SIMD acceleration routines.

- **Dependencies**: no external dependency (Rust + `std` only, see decision 1.3); no dependency on `formats-store`, `pki-x509`, `tls-proto`, `compat-openssl` or `cli`.
- **Safety**: `#![deny(unsafe_code)]` at the crate root; `unsafe` allowed only via `#[allow(unsafe_code)]` in the submodules `arch/` (intrinsics/SIMD with a single, frozen runtime selection) and `sys/` (`getrandom(2)`, `pthread_atfork`, `write_volatile` + `compiler_fence`), with a mandatory `// SAFETY:` justification (decision 1.4). No `unwrap`/`expect`/`panic!`/`slice[i]` in production; `Secret*` / `ZeroizeOnDrop` on every secret or sensitive state (decision 1.1).

---

## 1. v1 active cryptographic scope

### 1.1 Symmetric encryption, AEAD & key wrapping
- **Block cipher**: `AES-128`, `AES-192`, `AES-256` (*FIPS 197*; AES-192 in the base since decision 1.17).
- **AEAD**: `AES-128-GCM` and `AES-256-GCM` (*NIST SP 800-38D*), `ChaCha20-Poly1305` (*RFC 8439*), `AES-GCM-SIV` (*RFC 8452*), `AES-SIV` (*RFC 5297*, deterministic, CMAC internal to S2V; decision 1.17), and `XChaCha20-Poly1305` (code kept, no new development), each under its scheme's nonce rules. Reusing a `(key, nonce)` pair on short-nonce (96-bit) schemes is absolutely forbidden.
- **Key wrapping**: `AES-KW` (*RFC 3394*) and `AES-KWP` (*RFC 5649*), and their inverse variants (`AES-*-WRAP-INV`, `AES-*-WRAP-PAD-INV`; decision 1.17).
- **Internal building blocks (`pub(crate)` only)**: `CTR`, `GHASH` (`AES-GCM`), `POLYVAL` (`AES-GCM-SIV`), guarded raw blocks (`RawBlocks`).
- **Bounded public exception**: `cipher::pbes2_cbc`, AES-CBC with PKCS#7 padding for `PBES2` (PKCS#8 / PKCS#12, decisions 1.9 and 1.12). The module is `pub` only because `formats-store` sits above `crypto-core`; its API is deliberately narrow (AES only, whole blocks, caller-supplied IV, no streaming, constant-time padding check indistinguishable from a wrong password) and its only caller is `formats_store` (`cbc`, `pkcs5`).

### 1.2 Hashing, XOF & MAC
- **SHA-2** (*FIPS 180-4*): `SHA-256`, `SHA-384`, `SHA-512`. The variants `SHA-224`, `SHA-512/224` and `SHA-512/256` are removed (decision 1.12) and refused with `Error::Prohibited`.
- **SHA-3 & XOF** (*FIPS 202*; the SP 800-185 functions cSHAKE, KMAC, TupleHash and ParallelHash are removed, decision 1.12): `SHA3-256`, `SHA3-384`, `SHA3-512`, `SHAKE128`, `SHAKE256`.
- **MAC**: `HMAC-SHA256`, `HMAC-SHA384`, `HMAC-SHA512` (*FIPS 198-1*, *RFC 2104*). `Poly1305` (*RFC 8439*) is reserved for the AEAD setting (`ChaCha20-Poly1305` / `XChaCha20-Poly1305`), not exposed as a standalone generic MAC.
- **SHA-1 exception (decision 1.11)**: strictly limited to the dedicated identifier/index API (`Sha1Use`, one-shot `sha1_identifier` or incremental `Sha1IdHasher`), never for signatures, MACs, KDFs or trust validation. Fifth case (decision 1.29): `Sha1Use::CAbiDigest`, the plain digest behind `EVP_sha1()` in the C ABI; SHA-1 is still not a `DigestAlgorithm`.

### 1.3 Key derivation (KDF & password stretching)
- **HKDF** (*RFC 5869*): `HKDF-Extract` and `HKDF-Expand` (SHA-256 / SHA-384), including TLS 1.3 session derivations.
- **Passwords**: `Argon2id` (*RFC 9106*, preferred) and `PBKDF2-HMAC-SHA256 / SHA-512` (*RFC 8018*) with random salt and bounded parameters (decision 1.10; Argon2 memory cost capped at 4 GiB, `kdf::ARGON2_MAX_MEMORY_KIB`, with fallible allocation: an error, never an abort).

### 1.4 Elliptic curves, signatures & classical key exchange
- **Key exchange**: `X25519` and `X448` (*RFC 7748*), `ECDH` on `P-256` (`secp256r1`) and `P-384` (`secp384r1`) (*NIST SP 800-56A*).
- **Classical signatures**: `Ed25519` and `Ed448` (*RFC 8032*, without the `ctx`/`ph` variants, removed by decision 1.12), deterministic `ECDSA` (*RFC 6979* / *FIPS 186-5*) on `P-256` and `P-384`, `RSA-PSS` and `RSASSA-PKCS1-v1_5` with SHA-2 / SHA-3 (*RFC 8017*, keys $\ge 2048$ bits; PKCS#1 v1.5 for X.509, composites, CLI and C ABI, never in TLS handshakes: decision 1.25).
- **Asymmetric encryption**: `RSA-OAEP` (*RFC 8017*, keys $\ge 2048$ bits); prime generation isolated internally (`pub(crate)`) for RSA.

### 1.5 Post-quantum (PQC) & hybrids
- **KEM**: `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` (*FIPS 203*).
- **Signatures**: `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (*FIPS 204*) and `SLH-DSA` (*FIPS 205*).
- **Hybrids**: classical + PQC hybrid combinations, notably `X25519MLKEM768`, and ML-DSA + classical composite signatures (RFC 10073, `pqc::composite`, decisions.md §1.15, §1.35; exposed in PKCS#8 / SPKI, X.509 and the CLI; not yet in TLS; no C ABI, OpenSSL 4.0 having no composites).
- **Stateful hash-based signatures, verification only** (`pqc::hbs`, decisions.md §1.35): LMS / HSS (RFC 8554, April 2019; RFC 9858, October 2025) and XMSS / XMSS^MT (RFC 8391, May 2018), with exactly the parameter sets of NIST SP 800-208 (October 2020): the 20 LMS types `0x05`–`0x18` and 16 LM-OTS types `0x01`–`0x10` (SHA-256/256, SHA-256/192, SHAKE256/256, SHAKE256/192), HSS with 1 to 8 levels; XMSS OIDs `0x01`–`0x03` and `0x0D`–`0x15`; XMSS^MT OIDs `0x01`–`0x08` and `0x21`–`0x38`. The RFC 8391 sets SP 800-208 does not approve (SHA2_*_512, SHAKE128 `SHAKE_*`) are refused (`Unsupported`). No signing and no private key type (SP 800-208 §8: state reuse cannot be prevented across backups and clones). Strict parsing (exact lengths, leaf index below `2^h`, LMS and LM-OTS types of one key on the same hash function, every HSS level on the top-level hash function, SP 800-208 §4); signature sizes capped (`HSS_MAX_SIGNATURE_LEN`, `XMSS_MAX_SIGNATURE_LEN`); only public data, so no constant-time requirement and no dudect probe. Vectors: RFC 8554 Appendix F, RFC 9858 Appendix A, NIST ACVP `LMS-sigVer-1.0` / `LMS-sigVer-SP800-208`, and XMSS / XMSS^MT outputs of the RFC 8391 reference implementation (`tests/data/hbs/`, provenance in each file; RFC 8391 has no official vectors), with negative tests (`tests/pqc_hbs.rs`); the RFC 9802 example certificates are verified in `pki-x509`. Fuzz target `crypto-hbs`.
- **FN-DSA** (`pqc::fndsa`, decisions.md §1.35): `FN-DSA-512` and `FN-DSA-1024`. FIPS 206 is not published (initial public draft announced, not available to the project); the implementation is the **Falcon specification v1.2 (2020-10-01), NIST round 3**, translated from the round-3 reference implementation (`falcon512int` / `falcon1024int`, MIT licence, Falcon Project, notice in the module) with its integer-emulated floating point (no hardware FP in key generation or signing) and constant-time Gaussian sampler. Keys and signatures reproduce the official round-3 KAT files byte for byte (`PQCsignKAT_*.rsp`, AES-256 CTR_DRBG seeding through a test-only path): three vectors per set vendored in `tests/data/fndsa/` (the full files, 100 vectors each, are origin `falcon-round3.zip` from falcon-sign.info, SHA-256 `d625407d…1d47`; `falcon512-KAT.rsp` `dd75c946…b5cd`, `falcon1024-KAT.rsp` `036a0bf5…cb20d`, replayed with `FNDSA_KAT_DIR` by the ignored test `kat_full_files`). Encodings: public key `0x00+logn ‖ 14-bit h` (897 / 1793 bytes), private key `0x50+logn ‖ f ‖ g ‖ F` (1281 / 2305 bytes, `G` recomputed), signature in the padded format only (`0x30+logn ‖ 40-byte salt ‖ compressed s₂ ‖ zeros`, 666 / 1280 bytes), all decoded strictly (header, exact length, `−2^(b−1)` and `≥ q` coefficients, non-zero padding, non-canonical compressed values refused); an imported private key must have `f` invertible modulo `q` and a recomputed `G` within range. Message hashing is round-3 `SHAKE256(salt ‖ msg)` (no context, no pre-hash). **Unverified against FIPS 206** (expected differences, none applied): domain separation / context string and pre-hash variant, public-key hashing into the message (BUFF), salt handling and length, signature and key encodings and headers, KAT vectors, fixed-point arithmetic for key generation. Pairwise test after generation; self-test `Family::FnDsa`. Formats (`formats-store` SPKI / PKCS#8) are not wired: the OIDs are still TBD (draft-ietf-lamps-fn-dsa-certificates-00), wave D. Tables are generated by `tools/gen_fndsa_tables.py` from the reference sources (with mathematical cross-checks).

### 1.6 Deferred or optional extensions
- Building blocks not essential to the v1 base (`BLAKE3`, `SPAKE2` / `OPAQUE`, `VRF`, `HQC`, `McEliece`, `BLS12-381`) stay deferred or optional to keep v1 focused.

### 1.7 CSPRNG
- Generation fed by operating-system entropy (`getrandom`) with safe reseeding, including `fork()` handling. DRBGs follow *NIST SP 800-90A Rev. 1* (`CTR_DRBG`, `HMAC_DRBG`, `Hash_DRBG`). *SP 800-90B* is **not** implemented: there are no entropy-source health tests (repetition count / adaptive proportion); the operating system's `getrandom` output is trusted as the entropy source.

### 1.8 Sealed data: secret containers and vault (`secret`, `vault`, decisions.md §1.1 and §1.23)

*Sealed-data* function: confine secrets (symmetric keys, session secrets, seeds, private keys, passwords, derivation states) in memory. It is not a separate crate (decision 1.23): it lives in `crypto-core`, on two levels.

**Goals**
- **No accidental exposure**: no `Debug` or `Display` reveals a secret (only the length, which is public, is shown).
- **Deterministic wiping**: bytes are overwritten on `Drop`, including on early error exit, by volatile writes and a compiler barrier (`sys/`) that the optimiser cannot remove.
- **Explicit, bounded raw access**: never a silent copy; every plaintext access goes through a method that is easy to search for in review.
- ***Fail-closed***: invalid, removed or wrong-kind handle, empty or consumed state: typed error, never a panic or partial data.
- **No I/O**: no network, no logging.

**Level 1: containers (`crypto_core::secret`)**, for internal code and any secret leaving `crypto-core`:
- `SecretBytes` (size fixed at creation, never reallocated, hence never copied by a resize) and `SecretArray<N>` (constant size, no allocation); `SecretLimbs` (internal) for secret big integers.
- No implicit `Clone`, no `Copy`, no `Deref`, no `Display`; explicit duplication (`duplicate()`); equality only in constant time (`ct_eq`); plaintext via `expose_secret()` / `expose_secret_mut()`.
- **Protected memory** (`sys::locked`, Linux and Android) for `SecretBytes`: anonymous mapping flanked by two guard pages (`PROT_NONE`), locked region (`mlock`, kept out of *swap*) excluded from dumps (`MADV_DONTDUMP`, absent from `core` files), wiped on release. Secrets up to 32 KiB take a slot in a per-thread pool of such mappings (slabs of at most 64 KiB, guard pages around the slab, no system call per secret, release from any thread, decisions.md §1.33); larger ones get their own mapping. Locking is best effort, like OpenSSL's secure heap: if `RLIMIT_MEMLOCK` is reached, the region stays usable with its guards and dump exclusion, and `is_locked()` reports it; elsewhere, fallback to the ordinary heap, still wiped.

**Level 2: vault (`crypto_core::vault::SecretVault`)**, for API boundaries (CLI, PASETO, `compat-openssl`): the caller stores or has the vault generate a secret and receives only a handle; the vault performs the operations.
- **Typed handles** `SecretId<Symmetric>`, `SecretId<Signing>`, `SecretId<Password>`: copyable, with no secret content; a signing key cannot be used as a symmetric key (checked at compile time by a sealed trait).
- **Vault owned by its owner**: no global state, no shared lock (CLAUDE.md §0.1); random vault identifier, a handle from another vault is refused.
- **No reuse**: a freed slot (`remove`) changes generation; the old handle is refused (`Error::InvalidInput`).
- **Storage**: symmetric key of 1 to 1,024 bytes (`insert_symmetric`, `generate_symmetric`), password (`insert_password`), signing key stored or generated in the vault (`insert_signing`, `generate_signing`); at most 65,536 secrets (`MAX_ENTRIES`, anti-DoS).
- **Operations inside the vault**: signing (`SigningAlgorithm`: Ed25519, Ed448, ECDSA P-256 / SHA-256 and P-384 / SHA-384 as `r ‖ s`, ML-DSA and SLH-DSA with empty context) and public key; HMAC and constant-time verification; HKDF into a new vault key; AEAD (`AeadAlgorithm`: AES-128/256-GCM, ChaCha20-Poly1305), `seal` (caller-supplied nonce, uniqueness is the caller's duty) and `seal_random` (fresh 12-byte DRBG nonce, returned) producing `ciphertext ‖ tag`, `open` returning the plaintext in protected memory; key sizes checked (AES-GCM: 16 or 32 bytes, ChaCha20-Poly1305: 32), plaintext copy wiped if sealing fails; constant-time comparison of a candidate (`ct_eq`).
- **Bounded access** (`with_secret`): the reference to the bytes does not leave the closure; reserved for project constructions outside the vault (PASETO `v5.local`, PBKDF2 / Argon2 of a password).
- **Explicit export** (`export`): refused (`Error::Unsupported`) except for a secret stored with `Export::Allowed`; `Export::Never` is the recommended default; passwords and derived keys are never exportable. The exported copy is itself a `SecretBytes`.
- **Current use**: the CLI stores each password (`-pass`, `-passin`, `-passout`) and the `dgst -hmac` key in a vault as soon as they are read; `formats_store::paseto` accepts vault keys.

**Known limits**
- Rust may move a value by bitwise copy: only heap types (`SecretBytes`, `SecretLimbs`) move just their pointer, hence their use for any large or long-lived secret.
- Without effective locking (`RLIMIT_MEMLOCK`) or outside Linux, *swap* and `core` dumps remain possible; it is up to the system to forbid them.
- At the C boundary (`compat-openssl`), the caller's buffers remain its responsibility; `compat-openssl` must store sensitive inputs in a sealed type upon receipt and wipe its temporary buffers (specification `compat-openssl.md` §3).

**Validation**: tests of the modules `secret` (redaction, constant time, locked region), `sys::locked` (wiping), `vault` (revocation, generation, foreign vault, types, each operation).

### 1.9 PASETO (`paseto`, decisions.md §1.24)
- PAE encoding (`pae`) and the complete authenticated `v5.local` construction (`v5_local_seal`, `v5_local_open`): 32-byte key, 32-byte nonce supplied by the caller; HKDF-SHA-384 with empty salt, `info` = label ‖ nonce (`paseto-encryption-key` → `Ek` (32 bytes) ‖ `n2` (16 bytes), `paseto-auth-key-for-aead` → `Ak` (48 bytes)), AES-256-CTR (first block `n2`, 128-bit big-endian counter modulo 2^128), 48-byte HMAC-SHA-384(`Ak`, PAE(header, nonce, ciphertext, footer, implicit assertion)) tag, checked in constant time **before** any decryption; plaintext returned in protected memory, derived keys as `SecretBytes`.
- Bounded exception: CTR mode is used only inside this construction, never exposed. The token format is in `formats_store::paseto` (`formats-store.md` §1.5).

---

## 2. Security requirements

- **Constant time**: every MAC, AEAD tag or signature comparison, and every branch/index depending on a secret, must be constant time and verified in CI (decision 1.1).
- **Zeroization**: automatic wiping (`Secret*` / `Zeroize` / `ZeroizeOnDrop`) of private keys, seeds, derived keys and sensitive buffers; redacted `Debug` on every secret type (decision 1.1).
- **Input validation**: explicit rejection with a typed error (`Error::Prohibited` for primitives forbidden by decision 1.9, dedicated validation errors for invalid sizes/nonces/points/bounds).
- **Traced exceptions**: the bounded exceptions to the blacklist (SHA-1 identifiers and C ABI digest, AES-CBC in PBES2, AES-CTR in PASETO `v5.local`, header-protection mask, HPKE for ECH, hardened TLS 1.2, RSASSA-PKCS1-v1_5) are named by `policy::exception::Exception` and recorded by `policy::exception::grant` at every grant site; process-wide and per-thread counters and an optional observer make them observable without a lock (`docs/specs/exceptions.md`, `tests/exceptions.rs`).

### 2.1 Verification

Four complementary axes; none is a machine-checked proof (no proof assistant in the toolchain), but each is reproducible and fails loudly.

- **Mathematical verification** (`scripts/verify-math.sh`, modules `proofs` and `parameter_proofs`, release):
  - exhaustive proofs over finite domains (ML-KEM / ML-DSA Barrett, Montgomery and Shoup over the whole input domain, Compress/Decompress, Power2Round, centred representative, AES-KWP length check);
  - propagation of upper bounds in checked `u128` proving absence of overflow and closure of unreduced-limb representations (ML-KEM and ML-DSA NTT, Curve25519 and Curve448 fields, lazy forms included);
  - identity with the definition (NTT = evaluation at the roots, product = negacyclic product);
  - generic Montgomery fields and curve parameters checked against Python's exact integer arithmetic (primality by Miller–Rabin with 64 bases, generator on the curve and of exact order, cofactor via the Hasse bound, Edwards constants recomputed and equal to RFC 8032).
- **Independent reference** (`scripts/verify-mathref.sh`, `tools/mathref/`, [`mathref.md`](mathref.md)): a second implementation in pure Python (standard library only, written from the standards, not from the Rust code), validated against the ACVP / Wycheproof / RFC vectors, that recomputes the constant tables from their definition (SHA-2 and Keccak constants, AES S-box, NTT roots and Montgomery / Barrett / Shoup constants, curve parameters), checks the parameters (primality by Baillie–PSW, orders, cofactors, roots of unity, irreducible field polynomials) and cross-checks OpenTLS outputs (through `examples/mathref_oracle.rs`, public API) on pseudo-random inputs for SHA-2/3, HMAC, HKDF, PBKDF2, AES-GCM/-SIV, ChaCha20-Poly1305, AES-KW/KWP, X25519/X448, Ed25519/Ed448, ECDSA/ECDH, ML-KEM, ML-DSA and RSA.
- **Constant time** (`scripts/ct-audit.sh`): dudect (Welch's t-test, threshold 4.5) on the public API (`examples/ct_audit.rs`) and on internal steps over secrets (`ct_probes` modules), with a positive control (an early exit must be detected) and an A/A control. Audits contrast inputs whose difference is not public: valid / invalid only makes sense when the result is masked (ML-KEM implicit rejection, RSA); otherwise two failures are contrasted (wrong tag at the start / at the end, wrong padding / wrong prefix). Argon2id is data-dependent by design. Compiler transformations (masked selects turned into branches) were found this way; secret masks go through `core::hint::black_box`.
- **Vectors and differential tests**: official vectors where the repository carries them (NIST CAVP DRBG vectors and RFC 10073 composite vectors in `tests/data/`, RFC vectors embedded in unit tests and `selftest`; the PBKDF2-HMAC-SHA-256 self-test vector comes from RFC 7914 §11, the scrypt RFC, although scrypt itself is removed), comparison with `openssl` (tests in `tests/`, `selftest`), fuzzing (`fuzz/`). `ML-KEM`, `ML-DSA` and `SLH-DSA` are validated by byte-identical differential tests against OpenSSL 4.0, and `ML-KEM` / `ML-DSA` also against the Go standard library (`tests/go_oracles.rs`); Project Wycheproof vectors are vendored in `tests/data/wycheproof/` (Apache-2.0, pinned commit in `SOURCE`) and run by `tests/wycheproof.rs` (AES-GCM, ChaCha20-Poly1305, AES-GCM-SIV, AES-KW/KWP, HKDF-SHA-2, HMAC-SHA-2/SHA-3, ECDH P-256/P-384 including invalid points, X25519, X448, Ed25519, Ed448, RSASSA-PKCS1-v1_5 and RSA-PSS verification, RSA-OAEP decryption, ML-KEM-768, ML-DSA-44 verification and ML-DSA-65 deterministic signing) and by `formats-store` `tests/wycheproof.rs` (ECDSA DER signatures, RSA / EdDSA / ML-DSA through SPKI); vectors whose parameters are refused (RSA-PSS over SHA-1, asserted refused by name) or cannot be expressed (hedged ML-DSA with a caller-chosen `rnd`) are counted as skipped; ChaCha20-Poly1305 nonces other than 96 bits and malformed lengths are refused by typing. Running the files found one bug, fixed: Ed448 verification accepted an `R` encoding `x = 0` with the sign bit set (tcId 87; RFC 8032 §5.2.3 and OpenSSL refuse it). NIST ACVP-Server samples, trimmed by `scripts/acvp-vectors.py` into `tests/data/acvp/` (byte-oriented AFT, Monte Carlo and VOT tests), are run by `tests/acvp.rs`: SHA-2, SHA-3, SHAKE, HMAC-SHA-2/SHA-3, HKDF as the SP 800-56C rev. 2 KDA, AES-GCM (tags below 96 bits asserted refused) and AES-GCM-SIV. The JSON reader of these tests is `tests/common/json.rs` (no dependency). The `fuzzing-rng` feature (enabled only by the separate `fuzz/` workspace, never by a shipped build) adds `rand::fuzzing_reset(seed)`: the calling thread's process generators are then seeded from a deterministic stream, so a fuzz input replays the same keys (`tls-session` target).

---

## 3. Performance and hardware / SIMD acceleration

- **Optimisation priorities**: `AES-128/256-GCM`, `ChaCha20-Poly1305`, hashing (`SHA-256`/`SHA-3`) and modular arithmetic for curves/fields/PQC, always subordinate to confidentiality and integrity/safety (decision 1.1).
- **Target architectures**: `x86_64` and `aarch64` first (32-bit `arm` as a secondary target); other architectures (`riscv64`, `powerpc64`, `s390x`, `loongarch64`) deferred.
- **Runtime detection & portable twin**: single selection at start-up (`OnceLock`) without requiring `target-cpu=native`; every accelerated routine (`AES-NI`, `PCLMULQDQ`, `VAES`, `AVX2`, `SHA-NI`, `NEON`, `asm!`) has a portable safe-Rust twin tested bit for bit, validated by KATs, differential tests against OpenSSL, `benches/` and `fuzz/` (decisions 1.4 and 1.5).

## 4. Hardware acceleration, assembly and target architectures

`crypto-core` favours pure, safe Rust first (`#![deny(unsafe_code)]` at the crate root, with `#[allow(unsafe_code)]` confined to the `arch/` and `sys/` modules), *zero-panic* and constant time, and resorts to intrinsics (`core::arch`) and inline assembly (`core::arch::asm!`) only where the hardware gain is decisive (notably to close the gap on `AES-128-GCM`, `ChaCha20-Poly1305` and modular arithmetic).

- **Target architectures**: **`x86_64`** and **`aarch64`** first (with **32-bit `arm`** as a secondary target depending on deployment needs); other architectures (`riscv64`, `powerpc64`, `s390x`, `loongarch64`) stay deferred until an explicit need is accepted.
- **Runtime detection & portable fallback**: generic packages must not require `target-cpu=native`; accelerated paths (`AES-NI`, `PCLMULQDQ`, `VAES`, `AVX2` on `x86_64`; `NEON`, `aes`, `pmull`, `sha2`/`sha3` on `aarch64` or `arm`) are selected dynamically at runtime (once, via `OnceLock`), with a safe generic fallback producing exactly the same result.
- **Strict framing of assembly**: every `core::arch::asm!` block or `unsafe` intrinsic must be isolated in a dedicated, audited submodule, with a `// SAFETY:` comment (registers/clobbers, alignment, bounds and no secret leakage), with no secret-dependent branch or index, and validated by KATs, differential tests against OpenSSL, `benches/` and `fuzz/`.
