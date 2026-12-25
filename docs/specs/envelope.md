# Specification — OpenTLS envelope (format version 1)

The OpenTLS envelope is the binary format of the high-level `opentls` API
for data at rest (`decisions.md` §1.34, `opentls-api.md` §6.2): sealed data,
detached signatures, password hashes, password-protected sealing keys and
password-protected KEM private keys.
It is self-describing (the algorithm travels with the data), compact, and
strict: one byte string has exactly one meaning, anything unknown is
refused. It is new to OpenTLS and has no external equivalent; it is
versioned from 1.

Implementation: `crates/opentls/src/envelope.rs` (codec only: framing and
bounds, no cryptography), used by `sign.rs` (signatures) and `seal.rs`
(sealing, password hashing, password-derived keys). The codec lives in the
`opentls` façade and not in `formats-store` because the format belongs to
the façade's stable contract only: no core crate, CLI command or C ABI
function of `compat-openssl` reads it, and it carries no ASN.1.

## 1. Layout

All integers are unsigned, big-endian.

```text
envelope  = header field*
header    = magic version kind algorithm
magic     = 4 bytes  "OTLS" (0x4F 0x54 0x4C 0x53)
version   = 1 byte   0x01
kind      = 1 byte   (§2)
algorithm = 2 bytes  (§3)
field     = length value
length    = 4 bytes  number of bytes of value
value     = length bytes
```

The number of fields, their order and their sizes are fixed by the kind
(§2). Fixed-size fields still carry their length, which must equal the
fixed size.

## 2. Kinds and fields

| Kind | Code | Fields, in order (size in bytes) |
| :--- | :--- | :--- |
| sealed data | `0x01` | key id (8), nonce (12), ciphertext and tag (16 to 2³⁰ + 16) |
| signature | `0x02` | signature (bounds of the algorithm, §3) |
| password hash | `0x03` | Argon2id parameters (12), salt (16 to 64), hash (32) |
| protected key | `0x04` | Argon2id parameters (12), salt (16 to 64), key id (8), nonce (12), wrapped key and tag (48) |
| protected KEM key | `0x05` | Argon2id parameters (12), salt (16 to 64), nonce (12), wrapped private key and tag (size of the algorithm's raw private key + 16, §3) |

Argon2id parameters (12 bytes): memory in KiB (u32), passes (u32), lanes
(u32). Accepted on reading and writing: memory 19,456 to 1,048,576 KiB
(19 MiB to 1 GiB) and at least 8 × lanes, passes 2 to 16, lanes 1 to 16.
The lower bounds are the OWASP minimum for Argon2id (19 MiB, 2 passes): an
envelope with weaker parameters is refused, not verified. The upper bounds
stop an untrusted envelope from exhausting the host. Argon2 version 0x13,
no secret, no associated data, 32-byte output.

Maximum size of an envelope: 2³⁰ + 64 bytes (sealed data of 1 GiB).

## 3. Algorithm registry

| Code | Kind | Algorithm | Field bounds |
| :--- | :--- | :--- | :--- |
| `0x0001` | sealed data | AES-256-GCM-SIV (RFC 8452) | as §2 |
| `0x0101` | signature | ECDSA P-256 with SHA-256, DER `Ecdsa-Sig-Value`, RFC 6979 nonces | 8 to 72 |
| `0x0102` | signature | ECDSA P-384 with SHA-384, idem | 8 to 104 |
| `0x0103` | signature | Ed25519 (pure) | 64 |
| `0x0104` | signature | Ed448 (pure, empty context) | 114 |
| `0x0105` | signature | ML-DSA-44 (pure, empty context, hedged) | 2420 |
| `0x0106` | signature | ML-DSA-65 (idem) | 3309 |
| `0x0107` | signature | ML-DSA-87 (idem) | 4627 |
| `0x0108` | signature | RSASSA-PSS, SHA-256, MGF1-SHA-256, 32-byte salt (key ≥ 2048 bits) | 256 to 1024 |
| `0x0109` | signature | SLH-DSA-SHA2-128s (FIPS 205, pure, empty context, hedged) | 7856 |
| `0x010A` | signature | SLH-DSA-SHA2-128f (idem) | 17088 |
| `0x010B` | signature | SLH-DSA-SHA2-192s (idem) | 16224 |
| `0x010C` | signature | SLH-DSA-SHA2-192f (idem) | 35664 |
| `0x010D` | signature | SLH-DSA-SHA2-256s (idem) | 29792 |
| `0x010E` | signature | SLH-DSA-SHA2-256f (idem) | 49856 |
| `0x010F` | signature | SLH-DSA-SHAKE-128s (idem) | 7856 |
| `0x0110` | signature | SLH-DSA-SHAKE-128f (idem) | 17088 |
| `0x0111` | signature | SLH-DSA-SHAKE-192s (idem) | 16224 |
| `0x0112` | signature | SLH-DSA-SHAKE-192f (idem) | 35664 |
| `0x0113` | signature | SLH-DSA-SHAKE-256s (idem) | 29792 |
| `0x0114` | signature | SLH-DSA-SHAKE-256f (idem) | 49856 |
| `0x0115` | signature | FN-DSA-512 (Falcon round 3, padded signature: header `0x39`, 40-byte salt, compressed `s₂`, zero padding; hedged) | 666 |
| `0x0116` | signature | FN-DSA-1024 (idem, header `0x3A`) | 1280 |
| `0x0117` | signature | composite `id-MLDSA44-RSA2048-PSS-SHA256` (RFC 10073, empty context; ML-DSA signature then classical signature) | 2420 + 256 |
| `0x0118` | signature | composite `id-MLDSA44-RSA2048-PKCS15-SHA256` | 2420 + 256 |
| `0x0119` | signature | composite `id-MLDSA44-Ed25519-SHA512` | 2420 + 64 |
| `0x011A` | signature | composite `id-MLDSA44-ECDSA-P256-SHA256` (DER `Ecdsa-Sig-Value` component) | 2420 + 8 to 2420 + 72 |
| `0x011B` | signature | composite `id-MLDSA65-RSA3072-PSS-SHA512` | 3309 + 384 |
| `0x011C` | signature | composite `id-MLDSA65-RSA3072-PKCS15-SHA512` | 3309 + 384 |
| `0x011D` | signature | composite `id-MLDSA65-RSA4096-PSS-SHA512` | 3309 + 512 |
| `0x011E` | signature | composite `id-MLDSA65-RSA4096-PKCS15-SHA512` | 3309 + 512 |
| `0x011F` | signature | composite `id-MLDSA65-ECDSA-P256-SHA512` | 3309 + 8 to 3309 + 72 |
| `0x0120` | signature | composite `id-MLDSA65-ECDSA-P384-SHA512` | 3309 + 8 to 3309 + 104 |
| `0x0121` | signature | composite `id-MLDSA65-Ed25519-SHA512` | 3309 + 64 |
| `0x0122` | signature | composite `id-MLDSA87-ECDSA-P384-SHA512` | 4627 + 8 to 4627 + 104 |
| `0x0123` | signature | composite `id-MLDSA87-Ed448-SHAKE256` | 4627 + 114 |
| `0x0124` | signature | composite `id-MLDSA87-RSA3072-PSS-SHA512` | 4627 + 384 |
| `0x0125` | signature | composite `id-MLDSA87-RSA4096-PSS-SHA512` | 4627 + 512 |
| `0x0126` | signature | HSS / LMS (RFC 8554, RFC 9858; SP 800-208 sets), verification only | 1 to `HSS_MAX_SIGNATURE_LEN` (`crypto-core`) |
| `0x0127` | signature | XMSS (RFC 8391; SP 800-208 sets), verification only | 1 to `XMSS_MAX_SIGNATURE_LEN` |
| `0x0128` | signature | XMSS^MT (idem), verification only | 1 to `XMSS_MAX_SIGNATURE_LEN` |
| `0x0201` | password hash | Argon2id (RFC 9106) | as §2 |
| `0x0301` | protected key | Argon2id, then AES-256-GCM-SIV | as §2 |
| `0x0501` | protected KEM key | ML-KEM-512 key (expanded FIPS 203 `dk`, 1632 bytes), Argon2id then AES-256-GCM-SIV | as §2 |
| `0x0502` | protected KEM key | ML-KEM-768 (2400) | as §2 |
| `0x0503` | protected KEM key | ML-KEM-1024 (3168) | as §2 |
| `0x0504` | protected KEM key | HQC-1 (32-byte seed, HQC v5.1) | as §2 |
| `0x0505` | protected KEM key | HQC-3 (32) | as §2 |
| `0x0506` | protected KEM key | HQC-5 (32) | as §2 |
| `0x0507` | protected KEM key | Classic McEliece `mceliece348864` (private key of the round-4 specification) | as §2 |
| `0x0508` | protected KEM key | `mceliece348864f` | as §2 |
| `0x0509` | protected KEM key | `mceliece460896` | as §2 |
| `0x050A` | protected KEM key | `mceliece460896f` | as §2 |
| `0x050B` | protected KEM key | `mceliece6688128` | as §2 |
| `0x050C` | protected KEM key | `mceliece6688128f` | as §2 |
| `0x050D` | protected KEM key | `mceliece6960119` | as §2 |
| `0x050E` | protected KEM key | `mceliece6960119f` | as §2 |
| `0x050F` | protected KEM key | `mceliece8192128` | as §2 |
| `0x0510` | protected KEM key | `mceliece8192128f` | as §2 |

A code is valid only with its kind. New algorithms receive new codes;
a code is never reused nor redefined.

The twelve SLH-DSA parameter sets (codes `0x0109` to `0x0114`) are
signature algorithms of `Signer` / `Verifier` only: a key pair is imported
(PKCS#8 / SPKI), none of them belongs to a security profile, so
`KeyPair::generate` never produces one. Their signature lengths are fixed
by FIPS 205 Table 2.

Codes `0x0115` to `0x0128` were added by decisions.md §1.35 (wave D):
FN-DSA keys are imported raw (no OID assigned yet), composite ML-DSA keys
are imported PKCS#8, and none of them belongs to a security profile
(§1.34). HSS, XMSS and XMSS^MT keys exist only as public keys (no
signing, §1.35): an envelope with codes `0x0126` to `0x0128` is built from
a signature made elsewhere (`Signature::from_raw`) and checked by
`Verifier`. The low byte of a protected-KEM-key code is the `OTLS_KEM_*`
value of the C ABI.

## 4. Parsing rules

A reader refuses (`ErrorKind::InvalidInput`), before any cryptographic
operation:

- a total size above the maximum (§2), or a truncated header or field;
- a wrong magic;
- a version other than 1 (no fallback: a future version is refused by a
  version-1 reader);
- an unknown kind, an unknown algorithm, or an algorithm of another kind;
- a field count other than the kind's, a length outside the field's bounds,
  invalid Argon2id parameters;
- trailing bytes after the last field.

Writers produce exactly this form, so encoding a parsed envelope gives back
the same bytes.

## 5. Cryptographic bindings

- **Key id**: the first 8 bytes of HMAC-SHA-256 keyed with the 32-byte
  sealing key, over the ASCII text `OpenTLS sealing key id v1`. It is public;
  it lets a program pick the right key among several (rotation) and lets
  `open` refuse an envelope sealed under another key before decryption.
- **Sealed data**: AES-256-GCM-SIV with a random 12-byte nonce. The AEAD
  associated data is the envelope's first 36 bytes (header, key id field,
  nonce field: everything before the ciphertext field) followed by the
  application's associated data. A wrong key, wrong associated data or any
  change is `ErrorKind::Decryption`. Plaintext at most 2³⁰ bytes.
- **Signature**: the signed message is the application's data as is (no
  envelope prefix). The verifier takes the algorithm from its key; an
  envelope naming another algorithm is refused (`ErrorKind::BadSignature`,
  code 12) without verification. A wrong signature is also
  `ErrorKind::BadSignature`.
- **Password hash**: Argon2id of the password with a random 16-byte salt;
  verification recomputes it and compares in constant time. A wrong
  password is `ErrorKind::Decryption`.
- **Protected key**: a 32-byte wrapping key is derived by Argon2id from the
  password and a random 16-byte salt, then seals the 32-byte sealing key
  with AES-256-GCM-SIV (random nonce). The associated data is everything
  before the wrapped-key field. After decryption the key id is recomputed
  and must match the envelope's (`ErrorKind::Decryption` otherwise).
- **Protected KEM key**: as a protected key, without key id: a 32-byte
  wrapping key derived by Argon2id from the password and a random 16-byte
  salt seals the algorithm's raw private key with AES-256-GCM-SIV (random
  nonce); the associated data is everything before the wrapped-key field
  (so the algorithm code is authenticated). After decryption the raw key
  is imported as by `DecapsulationKey::from_bytes` (ML-KEM hash check,
  McEliece public key recomputed); a failure there is also
  `ErrorKind::Decryption`.
- **Cost of untrusted envelopes**: password-hash and protected-key
  envelopes carry their own Argon2id parameters, so verifying one costs
  what it demands, up to the §2 maximum (1 GiB of memory, 16 passes, before
  the password is even checked). Applications should verify only hashes and
  protected keys they stored themselves, or check the size and origin of an
  envelope before verifying it.

## 6. Argon2id parameters per use

| Use | Memory | Passes | Lanes |
| :--- | :--- | :--- | :--- |
| `PasswordHash::new` | 64 MiB (65,536 KiB) | 3 | 4 |
| `SealingKey::to_protected` | 64 MiB | 3 | 4 |
| `PasswordKdf` `Standard`, `PostQuantumHybrid` | 64 MiB | 3 | 4 |
| `PasswordKdf` `SovereignPqc` | 128 MiB (131,072 KiB) | 4 | 4 |

64 MiB, 3 passes, 4 lanes is the second recommended setting of RFC 9106
§4. Lanes are computed sequentially (no thread is started). `PasswordKdf`
takes a caller salt of 16 to 1024 bytes and stores no parameters: the
caller keeps the profile and the salt.

## 7. Validation

Known-answer vectors, in the unit tests of `crates/opentls/src`:
`seal.rs` (a sealed envelope with a fixed key, nonce and AAD; a password
hash and a protected key with fixed salts, nonce and the minimum
parameters; the ids of `PasswordKdf` keys with the minimum, `Standard` and
`SovereignPqc` parameters), `sign.rs`
(ECDSA P-256 with RFC 6979 §A.2.5 and Ed25519 with RFC 8032 §7.1 test 1,
inside version-1 signature envelopes; SLH-DSA: the six "f" sets sign and
verify, refuse wrong data, a changed signature and a truncated envelope, and
are refused by a verifier of another set; the six "s" sets in an ignored
test, `cargo test -p opentls --release --lib -- --ignored
slh_dsa_small_sets`), `envelope.rs` (registry codes and SLH-DSA lengths, layout and each
refusal of §4: magic, version, kind, algorithm, kind / algorithm mismatch,
length, Argon2id parameters, salt, truncation, trailing bytes; the bounds of
codes `0x0115` to `0x0128` and the layout of every `0x05xx` code), `kem.rs`
(protected KEM keys: round trip, wrong password, tampering, relabelled
algorithm), `tests/pqc_signatures.rs` (FN-DSA: the first official Falcon
round-3 KAT signature of each set, converted to the padded format, verifies
inside a `0x0115` / `0x0116` envelope; composite: the RFC 10073 Appendix E
keys sign under the fifteen codes; HSS / XMSS / XMSS^MT: the RFC 9802
example certificates' own signatures verify inside `0x0126` to `0x0128`
envelopes). Fuzz target
`opentls-envelope` (`fuzz/fuzz_targets/opentls_envelope.rs`, seeds from
`gen-seeds`): parsing never panics, every accepted input re-encodes to
itself, and the typed readers agree with the generic parser on the kind.

**Independent confirmation.** Every `seal.rs` vector above is recomputed
from this specification by the pure-Python reference of
`docs/specs/mathref.md` (step 4, `tools/mathref/envelope.py`): Argon2id
written from RFC 9106 (`tools/mathref/argon2.py`, itself checked against
the RFC 9106 §5 vectors and cross-checked against `crypto-core` on random
small parameter sets), HMAC-SHA-256 and AES-256-GCM-SIV (RFC 8452) of the
same reference; the expected values are parsed from the Rust test source.
`scripts/verify-mathref.sh` checks the sealed-data vector and the three
19 MiB vectors (about 11 s each); `--slow` adds the 64 MiB and 128 MiB
profile vectors (about 1 and 3.5 min, in parallel: 222 s measured). The sealed-data vector was also
cross-checked with Python `cryptography` when it was written.
