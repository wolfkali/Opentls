# Active base — primitives and formats to keep (2026-11-30)

This document lists the OpenTLS algorithms, primitives and formats **to keep**: the v1 active base. It creates no new rule. It gathers what is already required by `CLAUDE.md` (§0.2 blacklist, §0.4 ACTIVE column), `docs/specs/decisions.md` (§1.9, §1.10, §1.11) and each crate's specification (`docs/specs/*.md`). **If they diverge, those texts take precedence.**

**Removed** items are listed exhaustively in `decisions.md` §1.12 (refused with `Error::Prohibited`), broken primitives in §1.9. An item absent from both lists is neither promoted nor removed: it awaits an explicit decision.

---

## 1. Hashing and XOF
- `SHA-256`, `SHA-384`, `SHA-512` (FIPS 180-4).
- `SHA3-256`, `SHA3-384`, `SHA3-512`, `SHAKE128`, `SHAKE256` (FIPS 202).

## 2. Symmetric encryption and key wrapping
- `AES-128`, `AES-192`, `AES-256` (FIPS 197); AES-192 added to the base on 2026-12-05 (`decisions.md` §1.17).
- `AES-KW` (RFC 3394), `AES-KWP` (RFC 5649), and their **inverse variants** (OpenSSL's `AES-*-WRAP-INV`, `AES-*-WRAP-PAD-INV`: encryption with the inverse block function), added on 2026-12-05 (§1.17).
- **Internal building blocks, `pub(crate)` only** (never in the public API, the C ABI or the CLI):
  - raw `ChaCha20` and `HChaCha20`, reserved for building the AEADs;
  - the raw block primitive (`ECB`), limited to the internal `RawBlocks` token: AEAD, key wrapping, DRBG (see `CLAUDE.md` §0.2, `decisions.md` §1.9);
  - the CTR counter and GHASH (AES-GCM), POLYVAL (AES-GCM-SIV), CMAC and CTR (S2V and AES-SIV encryption), the CTR and derivation of `CTR_DRBG`;
  - **bounded exception**: AES-CBC with PKCS#7 padding, usable only by PBES2 (`formats_store::pkcs5`) for PKCS#8 and PKCS#12 (`decisions.md` §1.12); exposed by the public but deliberately narrow module `crypto_core::cipher::pbes2_cbc` (public only because `formats-store` is a higher layer).

## 3. AEAD (authenticated encryption)
- `AES-128-GCM`, `AES-256-GCM` (SP 800-38D).
- `ChaCha20-Poly1305` (RFC 8439).
- `AES-128-GCM-SIV`, `AES-256-GCM-SIV` (RFC 8452), to withstand accidental nonce reuse; `AES-192-GCM-SIV` (same derivation with a 24-byte message key, as OpenSSL; 2026-12-16).
- `AES-SIV` (RFC 5297, 256-, 384- or 512-bit keys), deterministic authenticated encryption; added on 2026-12-05 (§1.17). CMAC stays an internal building block: CMAC as a public MAC remains removed (§1.12).
- **Optional, kept**: `XChaCha20-Poly1305` (`crypto-core.md` §1.6). The existing code is kept. Any new development (acceleration, ABI/CLI exposure) awaits its explicit promotion to the ACTIVE column of `CLAUDE.md` §0.4.

## 4. MAC and KDF
- `HMAC-SHA-256`, `HMAC-SHA-384`, `HMAC-SHA-512` (FIPS 198-1, RFC 2104).
- `Poly1305`, within the AEAD.
- `HKDF` (RFC 5869): `Extract`, `Expand`, plus `HKDF-Expand-Label` and the TLS 1.3 *key schedule* `Extract` (RFC 8446 §7.1).
- TLS 1.2 PRF (RFC 5246 §5) with `P_SHA256` / `P_SHA384` only, reserved for the hardened TLS 1.2 profile (`decisions.md` §1.18, 2026-12-05).
- `Argon2id` (RFC 9106), recommended for password-based encryption; `Argon2d` and `Argon2i` (same RFC) added on 2026-12-05 (§1.17), Argon2id remaining the default. BLAKE2b is an internal building block of Argon2 (BLAKE2 as a digest or MAC remains removed, §1.12).
- `PBKDF2-HMAC` (RFC 8018), **with SHA-256 or stronger only**. Emission parameters per `decisions.md` §1.10: **600,000 iterations by default**, 16-byte salt. A lower value is possible only on explicit request (`-iter`, `openssl_default()` preset). On reading, anti-DoS caps from `DecryptLimits`.

## 5. Elliptic curves, RSA and post-quantum
- `P-256`, `P-384`: ECDH (SP 800-56A) and ECDSA (FIPS 186-5) with random or RFC 6979 deterministic nonce.
- `X25519`, `X448` (RFC 7748).
- `Ed25519`, `Ed448` (RFC 8032).
- `RSA-PSS`, `RSA-OAEP` and `MGF1` (RFC 8017), keys **≥ 2048 bits**.
- `RSASSA-PKCS1-v1_5` signatures (RFC 8017 §8.2) with SHA-256/384/512 or SHA3-256/384/512, keys **≥ 2048 bits**: X.509, CLI and C ABI, and as a component of the RFC 10073 composites in `crypto-core`; refused in TLS handshakes; added on 2026-12-18 (`decisions.md` §1.25). RSAES-PKCS1-v1_5 encryption stays forbidden.
- `ML-KEM-512/768/1024` (FIPS 203), `ML-DSA-44/65/87` (FIPS 204), `SLH-DSA` (FIPS 205, all 12 SHA2/SHAKE parameter sets).
- `FN-DSA-512/1024` (`decisions.md` §1.35): Falcon round 3 (specification v1.2) until FIPS 206 is published. No OID or TLS code point is assigned yet: X.509, PKCS#8, TLS 1.3 and CLI use is an experimental opt-in with provisional private identifiers (§1.36).
- `HQC-1/3/5` KEM (`decisions.md` §1.35): HQC specification v5.1 (2026-11-09) until FIPS 207 is published, byte-exact with the reference v5.1.1 KATs; also in `opentls` / `opentls-ffi` and in the C ABI by name; nine experimental TLS 1.3 groups with private-use code points, only when configured (§1.36, `tls-proto.md` §1.3).
- Classic McEliece KEM (`decisions.md` §1.35): `mceliece348864`, `460896`, `6688128`, `6960119`, `8192128` and their `f` variants, per the round-4 specification (2022-10-23; not a NIST standard); also in `opentls` / `opentls-ffi` and in the C ABI by name; no TLS group is possible (public key larger than a `key_share`, §1.36). The BSI advises against it in new developments since 1 October 2026: warning and open decision in `crypto-core.md` §1.5.
- `LMS` / `HSS` and `XMSS` / `XMSS^MT`, **verification only** (`decisions.md` §1.35): SP 800-208 parameter sets, public keys and certificates of RFC 9802; no signing.
- Classical + ML-KEM hybrids (TLS 1.3 groups, RFC 10024):
  - `X25519MLKEM768` (X25519 + ML-KEM-768), preferred hybrid;
  - `SecP256r1MLKEM768` (P-256 + ML-KEM-768);
  - `SecP384r1MLKEM1024` (P-384 + ML-KEM-1024);
  - `X448MLKEM1024` (X448 + ML-KEM-1024): the `crypto-core` KEM (OpenSSL's name and layout, ML-KEM part first); in TLS 1.3 it is the group `MLKEM1024X448` (IANA `0x11ef`, draft-preussmattsson-tls-mlkem1024-x448), whose share layout (`ek ‖ x448`, `ct ‖ x448`) and secret order (`K ‖ Z`) are identical. OpenSSL 4.0.4 does not offer this TLS group.

  The last three add no primitive: they concatenate two base components. The hybrid secret stays secure as long as either component does.
- Pure ML-KEM TLS 1.3 groups (draft-ietf-tls-mlkem, IANA `0x0200`–`0x0202`): `MLKEM512`, `MLKEM768`, `MLKEM1024`. No new primitive (FIPS 203 ML-KEM alone); negotiated only when configured, never in the default list (hybrids stay preferred), refused in TLS 1.2 like the hybrids.
- ML-DSA + classical composite signatures (RFC 10073, decisions.md §1.15), 15 variants: ML-DSA-44 with RSA-2048 (PSS or PKCS#1 v1.5), Ed25519 or ECDSA P-256; ML-DSA-65 with RSA-3072/4096 (PSS or PKCS#1 v1.5), ECDSA P-256/P-384 or Ed25519; ML-DSA-87 with ECDSA P-384, Ed448 or RSA-3072/4096 PSS. No new primitive: the signature is valid only if both components are. Implemented in `pqc::composite`; usable in PKCS#8 / SPKI, X.509 certificates and CSRs, the CLI, `opentls` / `opentls-ffi`, the C ABI by name, and TLS 1.3 as an experimental opt-in with private-use code points (§1.35, §1.36).

## 6. CSPRNG
- SP 800-90A DRBGs: `CTR_DRBG`, `HMAC_DRBG`, `Hash_DRBG` (with SHA-256 or stronger).
- Kernel entropy (`getrandom`), reseeding and `fork()` handling (`pthread_atfork`).

## 7. Main formats
- **Strict DER** (X.690 §10) and **PEM** (RFC 7468).
- **SPKI** (`SubjectPublicKeyInfo`, RFC 5280 / RFC 8410 / PQC profiles) for the algorithms of §5.
- **PKCS#8** (RFC 5958): `PrivateKeyInfo` and `EncryptedPrivateKeyInfo` in PBES2 (§4 for derivation, AES-256 for encryption, `decisions.md` §1.10).
- **PKCS#12** (RFC 7292): emitted in PBES2 + AES, **PBMAC1** MAC (RFC 9579, PBKDF2-HMAC-SHA-256, 600,000 iterations) per `decisions.md` §1.10.

## 8. Strictly bounded exception: SHA-1
SHA-1 **is not a security use** of the base. It is kept only in an **API dedicated to identifiers and interoperability**, in the cases listed by `decisions.md` §1.11 (authoritative):
1. `CApath` index / subject hash (`x509 -hash`);
2. reading and comparing an **existing** SKI;
3. OCSP `CertID` when the peer or responder requires it;
4. display and compatibility fingerprints;
5. plain digest in the C ABI (`decisions.md` §1.29): `EVP_sha1()` / `EVP_MD_fetch("SHA1")` with `EVP_Digest*`, `X509_digest`, `X509_NAME_digest`, `X509_pubkey_digest` (nginx session id context), computed through `Sha1Use::CAbiDigest`; every signature, MAC, KDF, MGF1/OAEP and TLS consumer still refuses it.

Forbidden for: signatures, certificates, CSRs, CRLs, OCSP responses, HMAC/KDF/PRF, any new emission and any security decision.

---

## 9. Gaps between the code and this base (as of 2026-11-30)
Resolved on 2026-11-30 (`decisions.md` §1.11 and §1.12):
- SHA-1 is no longer a generic digest: only the `crypto_core::sha1_id` API (mandatory use case) gives access to it.
- `ChaCha20`, `HChaCha20`, Poly1305, GHASH, POLYVAL, CMAC and CTR are `pub(crate)`.
- HMAC-SHA1 is refused (`HmacAny` → `Prohibited`; `Hmac<D>` accepts only SHA-2/SHA-3 through a sealed trait), hence also PBKDF2, HKDF, `Hash_DRBG` and `HMAC_DRBG` over SHA-1.
- PBES2 refuses PBKDF2-HMAC-SHA1, including the standard's default PRF.
- PKCS#12: `friendlyName` / `localKeyID` attributes restored through isolated reading and writing, `localKeyID` as SHA-256 (`decisions.md` section 1.14).
- CSR: requested extensions are read (isolated reading of `extensionRequest`) and are copied only through an explicit CA policy (`decisions.md` §1.13).

Remaining:
- None. AES-192, AES-SIV (with internal CMAC), Argon2d / Argon2i and inverse AES-KW wrapping entered the base on 2026-12-05 (`decisions.md` §1.17), RSASSA-PKCS1-v1_5 signatures on 2026-12-18 (§1.25).
