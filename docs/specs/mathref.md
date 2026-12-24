# Independent mathematical reference (`tools/mathref/`)

**What it is.** A second implementation of the `crypto-core` mathematics in
pure Python 3: standard library only, no third-party code, run with
`python3 -I`. It was written from the standards (FIPS 180-4, 197, 202, 203,
204, SP 800-38D / 38F / 186, RFC 2104, 3394, 5649, 5869, 6979, 7748, 8017,
8018, 8032, 8439, 8452, 9106), **not** translated from the Rust code. It is
used to:

1. check the mathematical parameters (exact integer arithmetic) and compare
   the OpenTLS constant tables with their values recomputed from the
   definition;
2. cross-check OpenTLS outputs against the reference on many pseudo-random
   inputs;
3. recompute the known-answer vectors of the OpenTLS envelope
   (`docs/specs/envelope.md`) from the specification.

**What it is not.** It is an independent cross-check and parameter
verification, **not a formal proof**. A match shows that two implementations
written independently from the same standard agree on the inputs tried. The
parameter checks are exact, but two of their building blocks are
probabilistic or partial (see "Limits"). The machine-checkable proofs over
finite domains are the Rust `proofs` / `parameter_proofs` modules
(`scripts/verify-math.sh`, `docs/specs/crypto-core.md` §2.1); this tool does
not replace them.

## How to run

```bash
scripts/verify-mathref.sh                   # full run (default sizes)
scripts/verify-mathref.sh --quick --n-fast 50 --n-pqc 6   # faster
scripts/verify-mathref.sh --only ML-DSA -v  # one family, every check printed
scripts/verify-mathref.sh --seed other      # other pseudo-random inputs
scripts/verify-mathref.sh --slow            # + envelope vectors with the 64 / 128 MiB profiles
scripts/check.sh --mathref                  # as an opt-in step of check.sh (also in --all)
```

The script builds `crates/crypto-core/examples/mathref_oracle.rs` optimised (`release-test` profile),
runs the ignored `mathref_dump` test (table dump, `crates/crypto-core/src/mathref_dump.rs`),
then `tools/mathref/run.py`. Exit status 0 only if every check passed; a
failure prints the input, the reference value and the OpenTLS value.

**Runtime** (i7-11390H, 4 worker processes, measured while other builds were
running): 76–86 s for the Python part (KAT step about half of it, parameters
under 1 s, cross-checks the rest), about 2 min for the whole script with
incremental release builds of the oracle and the dump test. 14 402 checks,
6 080 OpenTLS requests (Argon2 and the 19 MiB envelope vectors included:
the Python part stayed at 75 s, 2 min 39 s for the whole script after a
rebuild of the oracle). `--slow` adds the 64 / 128 MiB envelope vectors:
222 s on their own (the 128 MiB one dominates; 4 passes over 131 072
blocks, about 150 MB of Python memory), run in parallel with the other
steps. `--jobs` sets the number of worker processes.

## Architecture

| File | Content |
| :--- | :--- |
| `run.py` | entry point, options, report, exit status |
| `nt.py` | number theory: trial division, Baillie–PSW, Jacobi, Tonelli–Shanks, Hasse cofactor, multiplicative order |
| `sha2.py`, `sha3.py` | SHA-256/384/512 (FIPS 180-4), Keccak-f[1600], SHA3, SHAKE (FIPS 202) |
| `hmackdf.py` | HMAC, HKDF, PBKDF2 |
| `aes.py` | AES, GCM, GCM-SIV (POLYVAL), AES-KW / KWP |
| `argon2.py` | Argon2d / Argon2i / Argon2id, versions 0x10 and 0x13 (RFC 9106): H', compression G with BlaMka, indexing, finalisation; only BLAKE2b is taken from `hashlib` |
| `chacha.py` | ChaCha20, Poly1305, ChaCha20-Poly1305 |
| `nist_ec.py` | P-256 / P-384, ECDSA, RFC 6979 nonces, ECDH, SEC 1 encoding |
| `edwards.py` | X25519, X448, Ed25519, Ed448 |
| `mlkem.py`, `mldsa.py` | ML-KEM (FIPS 203), ML-DSA (FIPS 204), plain arithmetic mod q (no Montgomery form) |
| `rsa.py` | key generation, PKCS#1 v1.5 signatures, PSS, OAEP, MGF1 |
| `kats.py` | step 1: the reference against published vectors |
| `params.py` | step 2: parameters and constant tables |
| `cross.py` | step 3: OpenTLS against the reference |
| `envelope.py` | step 4: OpenTLS envelope vectors recomputed from `envelope.md` |
| `util.py` | report, oracle client, Rust-source parsing, dump reader |

OpenTLS side: `examples/mathref_oracle.rs` reads one request per line on
stdin (`<op> <hex args>`) and answers one line (hex results, `ok` or
`ERR <error>`), through the **public** crypto-core API only. Internal tables
that the public API does not expose (NTT roots, SHA-2 constants, S-box,
Keccak permutation, group orders) are printed by the ignored unit test
`mathref_dump` (`#[cfg(test)]`, no public API added); Rust literals that are
plain tables (curve parameters, Keccak round constants including the AVX2 /
AVX-512 copies, inverse NTT factors) are parsed from the source.

## Method

**Step 1: validate the reference first.** Before the reference judges
OpenTLS, it must reproduce the published vectors in
`crates/crypto-core/tests/data/` (NIST ACVP samples, Project Wycheproof) and
the RFC 7748 / 8032 vectors. A failure there means the reference is wrong,
not OpenTLS.

**Step 2: parameters.** Constants are recomputed from their definition, never
typed in, wherever the standard defines them: SHA-2 K and H(0) from exact
integer cube / square roots of primes, Keccak ι constants from the LFSR of
FIPS 202 algorithm 5 and ρ offsets from the walk of §3.2.2, the AES S-box
from GF(2⁸) inversion and the affine map, the NTT roots from ζ and the bit
reversal, the Edwards constants from their RFC definitions (d = −121665/121666,
y = 4/5). Curve parameters that the standards list as numbers (P-256 / P-384
b, G, n; Ed448 base point; group orders) are transcribed from SP 800-186 /
RFC 8032 and compared with the OpenTLS source, and then checked
mathematically.

**Step 3: cross-checks.** For each family, inputs are drawn from
`random.Random("<seed>/<family>/<case>")` (reproducible), the reference
computes the expected output and OpenTLS must return the same bytes. Where
OpenTLS uses its own randomness (ECDSA with a random nonce, RSA-PSS salt,
RSA-OAEP seed, hedged ML-DSA), the reference **judges** the OpenTLS output
instead (verifies the signature, decrypts the ciphertext), and OpenTLS
verifies or decrypts outputs that the reference produced with its own
randomness. Every family also includes negative cases (one flipped bit in a
tag, signature, ciphertext or digest) that OpenTLS must refuse.

## Coverage

Exhaustive = every value of the domain is checked; exact = a single exact
integer computation settles it; sampled = pseudo-random inputs.

### Parameters (step 2)

| Item | Checks | Nature |
| :--- | :--- | :--- |
| P-256, P-384 | OpenTLS p, b, Gx, Gy, n = SP 800-186; p, n prime; a = −3; p ≡ 3 mod 4; 4a³ + 27b² ≠ 0; G on the curve; n·G = O and (n−1)·G ≠ O; cofactor 1 (the only multiple of n in the Hasse interval); n ≠ p; embedding degree > 100 | exact (primality: BPSW) |
| Curve25519 / edwards25519 | p, ℓ prime; OpenTLS ℓ = RFC value; d = −121665/121666 = RFC value, non-square; a = −1 square; √−1; base point on the curve, x = RFC value; ℓ·B = O; cofactor 8 (Hasse); A = 2(a+d)/(a−d) = 486662, a24 = 121665; birational map sends B to u = 9 and its image lies on the Montgomery curve; X25519(k, 9) = u(k·B) on 8 samples | exact (+ 8 samples) |
| Curve448 / edwards448 | OpenTLS base point and ℓ = RFC 8032; p, ℓ prime; d = −39081 non-square; base point on the curve, x recovered from y; ℓ·B = O; cofactor 4 (Hasse); a24 = 39081; 4-isogeny sends B to u = 5 on the Montgomery curve; X448(k, 5) = u(ψ(k·B)) on 6 samples | exact (+ 6 samples) |
| ML-KEM | q = 3329 prime; 17 has order 256; 256 ∣ q − 1, 512 ∤ q − 1 (degree-2 base case); the 128 γᵢ are the roots of Y¹²⁸ + 1; OpenTLS `ZETAS` and `GAMMAS` (Montgomery, centred) = recomputed tables; `QINV` = q⁻¹ mod 2¹⁶; inverse-NTT factor F = 2³²/128 mod q (portable and AVX-512 sources); Barrett V = 20159 and the Barrett reduction over all 2¹⁶ inputs; reference NTT invertible and multiplicative (= negacyclic product) on 3 samples | exhaustive / exact (+ 3 samples) |
| ML-DSA | q = 2²³ − 2¹³ + 1 prime; 1753 has order 512, ζ²⁵⁶ = −1; OpenTLS `ZETAS`, `ZETAS_SHOUP`, `NEG_Z`, `NEG_ZS` = recomputed tables; F = 256⁻¹ mod q (portable, AVX2 and AVX-512 sources); β = τη and 2γ₂ ∣ q − 1 for the three sets; reference NTT invertible and multiplicative on 3 samples | exact (+ 3 samples) |
| SHA-2 | OpenTLS K₂₅₆, K₅₁₂, H(0) of SHA-256 / 384 / 512 = recomputed | exact |
| Keccak-f[1600] | OpenTLS ι constants = LFSR (portable, 8-way AVX2, 4-way AVX2 and AVX-512 copies); ρ offsets distinct; OpenTLS dispatched permutation and 8-way batch = reference permutation on 12 states | exact / sampled |
| AES, GHASH, POLYVAL | OpenTLS S-box and inverse S-box = recomputed (all 256 inputs); x·x⁻¹ = 1 in GF(2⁸); no (opposite) fixed point; x⁸ + x⁴ + x³ + x + 1, x¹²⁸ + x⁷ + x² + x + 1 and x¹²⁸ + x¹²⁷ + x¹²⁶ + x¹²¹ + 1 irreducible (Rabin's test), POLYVAL modulus = reciprocal of the GHASH one | exhaustive / exact |
| Poly1305, ChaCha20 | 2¹³⁰ − 5 prime; constants = "expand 32-byte k" | exact |

### Reference validation (step 1)

All vectors of the repository's files, or one in 8 / 10 with `--quick`:
ACVP SHA-2, SHA-3, SHAKE (AFT, VOT), HMAC-SHA-2/3, AES-GCM, AES-GCM-SIV;
Wycheproof AES-GCM, AES-GCM-SIV, ChaCha20-Poly1305, AES-KW/KWP, HMAC, HKDF,
ECDSA P-256 / P-384 verification (strict DER), ECDH (invalid points
included), X25519, Ed25519, Ed448 verification, RSA PKCS#1 v1.5 and PSS
verification, RSA-OAEP decryption, ML-KEM-768 (seed key generation,
decapsulation including implicit rejection), ML-DSA-65 (seed key generation,
signing with the given `rnd`), ML-DSA-44 verification; RFC 7748 X448, RFC
8032 Ed25519 and Ed448 signing. About 8 200 checks.

RFC 9106 §5 (Argon2d, Argon2i, Argon2id with secret and associated data,
4 lanes) and three Argon2i vectors of the reference implementation
(`phc-winner-argon2` `src/test.c`: version 0x10 and 0x13, 1 and 2 lanes).

### Cross-checks (step 3)

Default sizes: `--n-fast 200`, `--n-pqc 21`.

| Family | Per case | Cases (default) |
| :--- | :--- | :--- |
| SHA-256/384/512, SHA3-256/384/512, SHAKE128/256 | message of length `case mod 300` (every padding boundary up to 299 bytes), SHAKE output length 1–599 | 200 |
| HMAC (6 hashes), HKDF, PBKDF2 | keys 0–199 bytes (longer than the block included), HKDF output up to 599 bytes, PBKDF2 1–39 iterations (one case in 5) | 200 |
| AES-GCM (128/192/256, 96-bit and other IV lengths), AES-GCM-SIV (128/256), ChaCha20-Poly1305, AES-KW / KWP | seal, open, tampered tag or ciphertext refused | 200 (KW/KWP: 50) |
| Argon2d / Argon2i / Argon2id | memory 8p to 8p + 63 KiB, 1–3 passes, 1–4 lanes (1 to `lanes` threads: same result), tag 4–129 bytes (both branches of H'), password 0–39 bytes, salt 8–39 bytes, optional secret and associated data, version 0x10 one case in 7; refusals (salt of 7 bytes, memory < 8 × lanes, 0 passes, 3-byte tag) one case in 5 | 50 |
| X25519, X448 | public key, shared secret with a random u | 50 |
| Ed25519, Ed448 (with context) | public key, signature, verification, tampered signature refused | 50 (Ed448: 25) |
| ECDSA P-256 / P-384 | public key; RFC 6979 signature (SHA2-256/384/512, SHA3-256) byte for byte; random-nonce OpenTLS signature verified by the reference; reference signature verified by OpenTLS; tampered digest refused; ECDH | 50 |
| ML-KEM-512 / 768 / 1024 | key generation from the seed (ek and dk), deterministic encapsulation, decapsulation, implicit rejection of a modified ciphertext | 7 per set |
| ML-DSA-44 / 65 / 87 | key generation from ξ (pk and sk), deterministic signing with context, verification, tampered signature refused; hedged OpenTLS signature verified by the reference, reference signature with random `rnd` verified by OpenTLS | 7 per set |
| RSA 2048 / 3072 / 4096 (keys generated by the reference) | PKCS#1 v1.5 signature byte for byte; PSS both ways (explicit and `auto` salt length); OAEP both ways; 5 hashes | 4 keys × 8 messages |

### Envelope vectors (step 4)

`envelope.py` rebuilds, from `docs/specs/envelope.md` alone, the
known-answer vectors of the `crates/opentls/src/seal.rs` tests and compares
them with the string constants parsed from that file (a vector changed on
one side only is a failure):

| Rust constant | Content | Cost (pure Python) |
| :--- | :--- | :--- |
| `SEALED_VECTOR` | sealed data: key id (HMAC-SHA-256), AAD binding of the header, AES-256-GCM-SIV | instant |
| `PASSWORD_HASH_VECTOR` | password hash, Argon2id 19 MiB / 2 passes / 1 lane | ~11 s |
| `PROTECTED_KEY_VECTOR` | protected sealing key: Argon2id (same parameters), then AES-256-GCM-SIV with the envelope prefix as AAD | ~11 s |
| `KDF_KEY_ID_MIN` | id of the `PasswordKdf` key with the minimum parameters | ~11 s |
| `KDF_KEY_ID_STANDARD` | id of the `PasswordKdf` `Standard` key (64 MiB / 3 / 4) | ~1 min, `--slow` |
| `KDF_KEY_ID_SOVEREIGN` | id of the `PasswordKdf` `SovereignPqc` key (128 MiB / 4 / 4) | ~2.5–3.5 min, `--slow` |

The step is started first in the worker pool, so the 19 MiB vectors run
while steps 1–3 proceed. The id of a derived key (first 8 bytes of
HMAC-SHA-256 keyed by it) stands for the key, which the API never exports
in plaintext.

## Limits

- **Primality** of the 255–521-bit numbers (field primes, group orders) uses
  Baillie–PSW plus 32 Miller–Rabin rounds with pseudo-random bases: no
  composite passing BPSW is known (none below 2⁶⁴), but this is not a
  certificate (no Pratt / Pocklington / ECPP certificate is checked). The
  small moduli of ML-KEM and ML-DSA are proven prime by trial division.
- **Cofactors** follow from the Hasse bound *given* that the group order is
  prime (so the base point has exactly that order).
- **Cross-checks are sampled**: agreement on a few thousand inputs does not
  prove agreement everywhere (rare carries, boundary scalars and hostile
  encodings are the domain of the Rust proofs, Wycheproof and fuzzing).
- **API boundary**: OpenTLS is exercised through its public API; RSA-PSS and
  OAEP randomness cannot be injected, so those outputs are judged by the
  reference instead of being compared byte for byte. SLH-DSA, AES-SIV,
  composite and hybrid schemes are not covered by this tool (they
  are covered by differential tests against OpenSSL / Go, see
  `docs/specs/crypto-core.md` §2.1).
- The reference itself is ordinary code and could share a misreading of a
  standard with OpenTLS; step 1 (published vectors from other
  implementations) is the guard against that.

## Results

Argon2 and envelope vectors (2026-12-23): the reference Argon2 matched the
six published vectors on the first run; it then agreed with crypto-core on
every cross-check (also 3 × 800 cases with other seeds) and reproduced the
existing `SEALED_VECTOR` and `PASSWORD_HASH_VECTOR` byte for byte; the new
`PROTECTED_KEY_VECTOR` and `KDF_KEY_ID_*` values were computed by the
reference and confirmed by the Rust tests.

First full run (2026-12-23, seed `opentls-mathref`): every check passed;
no disagreement between OpenTLS and the reference was found. The only
failures seen during development were bugs of the reference or of the test
harness (a digest bit flipped in the part ECDSA truncates away, a wrongly
stated root-of-unity property), corrected in the reference.
