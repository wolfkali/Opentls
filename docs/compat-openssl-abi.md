# libcrypto and libssl C ABI (`crates/compat-openssl`): status and deviations

`compat-openssl` provides `libcrypto.so.4`, the OpenSSL 4.0 C ABI (symbol node
`OPENSSL_4.0.0`, soname `libcrypto.so.4`) translated to `crypto-core`
(specification: `docs/specs/compat-openssl.md`, contract: decisions.md §1.2), and
`libssl.so.4` on top of `tls-proto` ("libssl" sections).

- Build: `scripts/build-libcrypto.sh` → `target/opentls/libcrypto.so.4`;
  `scripts/build-libssl.sh` → `target/opentls/libssl.so.4`.
- Differential tests: `scripts/compat-openssl-diff.sh`, called by `scripts/check.sh`.
- Error tables: `scripts/gen-err-strings.sh` → `src/err/strings.rs`.
- Object table: `scripts/gen-obj-table.sh` → `src/obj/table.rs`.

## Verification method

Each program in `crates/compat-openssl/tests/diff/` is **compiled and linked
once against OpenSSL 4.0.4** (system headers and library; 4.0.3 until 2026-12-21), then run twice:

1. with the system libcrypto;
2. with OpenTLS's, via `LD_LIBRARY_PATH`.

Both outputs must be byte-identical. `LD_BIND_NOW=1` resolves every symbol at
load time, so a missing symbol fails the test. The test therefore checks the real
binary ABI: an executable built for OpenSSL runs unchanged with OpenTLS.

Excluded from the comparison (decisions.md §1.2):
- the thread id;
- for errors raised *inside* the library: the internal file, line and function;
- the `ERR_TXT_MALLOCED` flag alone (see "Deviations").

`policy_*.c` checks the security-policy rejections. It runs only against OpenTLS
and its output is compared with a `.expected` file.

| Lot | Program | Lines compared | Result |
|---|---|---:|---|
| 1 | `libcrypto_lot1.c` | 5,031 | identical |
| 1 | `policy_lot1.c` | 100 lines (rejections and intended deviations) | as expected |
| 2 | `libcrypto_lot2.c` | 2,158 | identical |
| 2 | `policy_lot2.c` | 232 lines (rejections and intended deviations) | as expected |
| 2 (overlap) | `libcrypto_inplace.c` | 76 | identical |
| 2 (overlap) | `policy_overlap.c` | 20 lines (rejections and intended deviations) | as expected |
| 2–3 (§1.17) | `libcrypto_s117.c` | 120 | identical |
| 3 | `libcrypto_lot3.c` | 607 | identical |
| 3 | `policy_lot3.c` | 73 lines (rejections and intended deviations) | as expected |
| 4a | `libcrypto_lot4a.c` | 290 | identical |
| 4a | `policy_lot4a.c` | 21 lines (rejections and intended deviations) | as expected |
| 4b | `libcrypto_lot4b.c` | 171 | identical |
| 4b | `policy_lot4b.c` | 27 lines (rejections and intended deviations) | as expected |
| 4c | `libcrypto_lot4c.c` | 141 | identical |
| 4c | `policy_lot4c.c` | 12 lines (rejections and intended deviations) | as expected |
| 4d | `libcrypto_lot4d.c` | 251 | identical |
| 5 | `libcrypto_lot5.c` | 742 | identical |
| 5 | `policy_lot5.c` | 31 lines (rejections and intended deviations) | as expected |
| 6a | `libcrypto_lot6a.c` | 286 | identical |
| 6a | `policy_lot6a.c` | 26 lines (rejections and intended deviations) | as expected |
| 6b | `libcrypto_lot6b.c` | 1,749 (all 1,493 objects, text forms, DER) | identical |
| 7a | `libcrypto_lot7a.c` | 517 (including full `X509_print`) | identical |
| 7a | `policy_lot7a.c` | 9 lines (rejections and intended deviations) | as expected |
| 7b | `libcrypto_lot7b.c` | 161 | identical |
| 8a | `libcrypto_lot8a.c` | 729 (including byte-identical signed certificates) | identical |
| 8a | `policy_lot8a.c` | 18 lines (rejections and intended deviations) | as expected |
| 8b | `libcrypto_lot8b.c` | 301 (including byte-identical signed requests) | identical |
| 8b | `policy_lot8b.c` | 6 lines (rejections and intended deviations) | as expected |
| 8c | `libcrypto_lot8c.c` | 139 | identical |
| system integration | `libcrypto_provided.c` | 10 (`EVP_MD_do_all_provided`, `EVP_default_properties_is_fips_enabled`) | identical |
| system integration | `policy_scrypt.c` | 3 lines (rejections) | as expected |
| misc | `libcrypto_misc.c` | 64 (stacks, ex_data, extensions, `*_ex` readers, contexts, `ERR_peek_*`) | identical |
| 8c | `policy_lot8c.c` | 10 lines (rejections and intended deviations) | as expected |
| libssl 6a | `libssl_lot6a.c` | 124 | identical |
| libssl 6a | `policy_libssl_lot6a.c` | 14 lines (rejections and intended deviations) | as expected |
| libssl 6b | `libssl_lot6b.c` | 47 | identical |
| libssl 6c | `libssl_lot6c.c` | 61 | identical |
| libssl 6e | `libssl_early_data.c` | 77 | identical |
| libssl 6f | `libssl_psk.c` | 49 | identical |
| libssl 6f | `policy_libssl_psk.c` | 17 lines (rejections and intended deviations) | as expected |
| libssl 6g | `libssl_ech.c` | 83 | identical |
| libssl 6g | `policy_libssl_ech.c` | 14 lines (rejections and intended deviations) | as expected |
| libssl 6h | `libssl_dtls.c` | 28 | identical |
| libssl 6h | `policy_libssl_dtls.c` | 10 lines (rejections and intended deviations) | as expected |
| libssl 6i | `libssl_conf.c` | 88 | identical |
| libssl 6i | `policy_libssl_conf.c` | 17 lines (rejections and intended deviations) | as expected |
| libssl 6j | `libssl_sigalgs.c` | 24 | identical |
| libssl 6j | `libssl_status.c` | 57 | identical |
| libssl 6j | `policy_libssl_status.c` | 57 lines (rejections and intended deviations) | as expected |
| libssl 6k | `libssl_dtls_udp.c` | 26 | identical |
| libssl API | `libssl_conn_api.c` | 44 | identical |
| libssl QUIC | `libssl_quic_tls.c` | 82 | identical |
| libssl export | `policy_libssl_export.c` | 12 lines (rejections and intended deviations) | as expected |
| libssl mTLS | `libssl_mtls.c` | 38 | identical |
| libssl | `scripts/libssl-interop.sh` (against `s_server` / `s_client`, TLS 1.3 and 1.2; sessions, key log, mTLS) | every case | identical |

The table lists the programs of the first lots (2026-12-18); the later
sections name theirs. On 2026-12-31 the directory holds 105 programs: 68
differential and 37 `policy_*.c`.

No run of these programs under sanitizers (ASan / UBSan) or valgrind is
recorded yet.

## Lot 1 — libcrypto base (146 symbols)

| Family | Functions |
|---|---|
| Error stack | `ERR_get_error*`, `ERR_peek_error*`, `ERR_peek_last_error*`, `ERR_clear_error`, `ERR_error_string(_n)`, `ERR_lib/func/reason_error_string`, `ERR_print_errors_cb/_fp`, `ERR_new`, `ERR_set_debug`, `ERR_set_error`, `ERR_vset_error`, `ERR_add_error_data/_vdata`, `ERR_set_mark`, `ERR_pop_to_mark`, `ERR_clear_last_mark`, `ERR_count_to_mark`, `ERR_pop` |
| Memory | `CRYPTO_malloc/zalloc/realloc/free`, `CRYPTO_clear_free/clear_realloc`, `CRYPTO_strdup/strndup/memdup`, `OPENSSL_cleanse`, `CRYPTO_memcmp` |
| Version | `OPENSSL_init_crypto`, `OPENSSL_cleanup`, `OpenSSL_version(_num)`, `OPENSSL_version_major/minor/patch/pre_release/build_metadata` |
| Randomness | `RAND_bytes(_ex)`, `RAND_priv_bytes(_ex)`, `RAND_status`, `RAND_poll`, `RAND_seed`, `RAND_add` |
| Digests | `EVP_MD_fetch/free/up_ref`, `EVP_get_digestbyname`, `EVP_sha256/384/512`, `EVP_sha1` (plain digest only, decisions.md §1.29), `EVP_sha3_256/384/512`, `EVP_shake128/256`, `EVP_MD_get_size/block_size/type/pkey_type/flags/0_name/0_description`, `EVP_MD_xof`, `EVP_MD_is_a`, `EVP_MD_names_do_all`, `EVP_MD_CTX_new/free/reset/copy(_ex)/dup/md/get0_md/get1_md/get_size_ex/set_flags/clear_flags/test_flags`, `EVP_DigestInit(_ex/_ex2)`, `EVP_DigestUpdate`, `EVP_DigestFinal(_ex)`, `EVP_DigestFinalXOF`, `EVP_Digest`, `EVP_Q_digest` |
| HMAC | `HMAC`, `HMAC_CTX_new/free/reset/copy/get_md/set_flags`, `HMAC_Init(_ex)`, `HMAC_Update`, `HMAC_Final`, `HMAC_size` |
| KDF | `PKCS5_PBKDF2_HMAC` |
| Parameters | `OSSL_PARAM_construct_int/uint/long/ulong/int32/uint32/int64/uint64/size_t/utf8_string/octet_string/end` |
| Explicit rejections | `EVP_md4`, `EVP_md5`, `EVP_md5_sha1`, `EVP_sha224`, `EVP_sha512_224`, `EVP_sha512_256`, `EVP_sha3_224`, `EVP_ripemd160`, `EVP_blake2b512`, `EVP_blake2s256`, `EVP_whirlpool`, `EVP_md_null`, `PKCS5_PBKDF2_HMAC_SHA1` |

OpenSSL 4.0 behaviours reproduced (found by probing, then checked by the
differential test):
- the 16-slot ring keeps 15 errors;
- marks work as in OpenSSL: `ERR_set_mark` on an empty stack returns 0, and
  `ERR_pop_to_mark` without a mark empties the stack;
- `ERR_error_string_n` switches to the short form `err:%lx:%lx:0:%lx` when the
  buffer is exactly full;
- an error text longer than 1,023 bytes becomes empty, as with OpenSSL's
  `BIO_vsnprintf`;
- SHAKE has no default length: `EVP_DigestFinal_ex` and `EVP_Digest` fail
  without an error unless `xoflen` is set;
- `EVP_DigestFinalXOF` remembers the output length;
- legacy objects (`EVP_sha256()`) and `EVP_MD_fetch` objects differ in name
  (`SHA256` / `SHA2-256`), key type, and size for SHAKE;
- `HMAC` with a negative key length reports `malloc failure`;
- `PKCS5_PBKDF2_HMAC` reports `invalid iteration count` for 0 and
  `param unsigned integer negative value unsupported` for a negative count;
- `RAND_bytes_ex` with a strength above 256 raises two errors;
- `CRYPTO_memcmp` returns 0 or 1.

## Lot 2 — symmetric ciphers `EVP_CIPHER` (199 more symbols, 345 total)

| Family | Functions |
|---|---|
| Algorithms | `EVP_CIPHER_fetch/free/up_ref`, `EVP_get_cipherbyname`, `EVP_aes_128/192/256_gcm`, `EVP_chacha20_poly1305`, `EVP_aes_128/192/256_wrap(_pad)`, `EVP_CIPHER_get_nid/type/block_size/key_length/iv_length/flags/mode/0_name/0_description`, `EVP_CIPHER_is_a`, `EVP_CIPHER_names_do_all`; AES-128/192/256-GCM-SIV (AES-192 since 2026-12-16), AES-128/192/256-WRAP-INV and -WRAP-PAD-INV, AES-128/192/256-SIV via `EVP_CIPHER_fetch` (no constructor, as in OpenSSL; added 2026-12-15, decisions.md §1.17, `libcrypto_s117.c`) |
| Context | `EVP_CIPHER_CTX_new/free/reset/copy/dup`, `EVP_CIPHER_CTX_get0_cipher/get1_cipher/cipher`, `EVP_CIPHER_CTX_get_nid/block_size/key_length/iv_length/tag_length`, `EVP_CIPHER_CTX_is_encrypting`, `EVP_CIPHER_CTX_set_key_length/set_padding`, `EVP_CIPHER_CTX_ctrl`, `EVP_CIPHER_CTX_get_params/set_params`, `EVP_CIPHER_CTX_set/clear/test_flags`, `EVP_CIPHER_CTX_get/set_app_data` |
| Operations | `EVP_EncryptInit(_ex/_ex2)`, `EVP_DecryptInit(_ex/_ex2)`, `EVP_CipherInit(_ex/_ex2)`, `EVP_EncryptUpdate`, `EVP_DecryptUpdate`, `EVP_CipherUpdate`, `EVP_EncryptFinal(_ex)`, `EVP_DecryptFinal(_ex)`, `EVP_CipherFinal(_ex)` |
| Explicit rejections | the 132 other OpenSSL 4.0 constructors (`EVP_aes_*_cbc/ecb/ctr/cfb*/ofb/xts/ccm/ocb`, `EVP_aes_*_cbc_hmac_*`, ARIA, Blowfish, Camellia, CAST5, bare ChaCha20, DES/3DES/DESX, `EVP_enc_null`, IDEA, RC2, RC4, RC5, SEED) |

OpenSSL 4.0 behaviours reproduced, then checked by the differential test:
- legacy objects (`EVP_aes_128_gcm()`, name `id-aes128-GCM`) differ from `fetch` objects (`AES-128-GCM`) in name and flags. A context initialised with a legacy object returns the `fetch` object;
- `EVP_get_cipherbyname("AES-128-GCM-SIV")` returns `NULL` without an error;
- GCM IVs range from 1 to 128 bytes and beyond; ChaCha20-Poly1305 accepts only 12 bytes;
- tags can be read truncated to 1–16 bytes after `Final`;
- `EVP_CTRL_GET_IVLEN` is not implemented (error `ctrl operation not implemented`), whereas `EVP_CTRL_RAND_KEY` is;
- ChaCha20-Poly1305 reports a tag length of 0 until it is set, and fails without an error on late associated data;
- AES-KW / KWP: a single `Update`, `NULL` output to query the size, and the same length errors (`invalid input length`, `cipher operation failed`).
- AES-SIV: no IV, 16-byte tag; every `Update` with a `NULL` output adds one associated data component (S2V, at most 126); the data go in a single `Update`, which on decryption checks the tag set beforehand (even for an empty message) and refuses with no plaintext otherwise.

Intended deviations of this lot (decisions.md §1.16), checked by `policy_lot2.c`:

| Point | OpenSSL 4.0.3 | OpenTLS |
|---|---|---|
| AEAD decryption | plaintext returned by `Update`, tag checked in `Final` | tag set before the ciphertext; a single `Update` checks, then writes; otherwise nothing is written and an explicit rejection is raised |
| Short expected tag | GCM and ChaCha20-Poly1305: 1 to 16 bytes | GCM: at least 12 bytes; ChaCha20-Poly1305 and GCM-SIV: 16 bytes |
| Encrypting without key or IV | accepted depending on the algorithm | refused (`no key set`, `no IV set`) |
| ChaCha20-Poly1305 tag before `Final` | value returned | refused (`invalid tag`) |
| GCM-SIV | plaintext returned even with a wrong tag; encryption tag unreadable | common AEAD rule; tag readable after `Final` |
| Custom AES-KW IV | accepted | refused (not provided) |
| GCM TLS 1.2 helpers (`TLS1_AAD`, `SET_IV_INV`; `SET_IV_FIXED` and `IV_GEN` are provided since the OpenSSH section below) | provided | refused: TLS 1.2 (hardened profile, decisions.md §1.18) is handled by `tls-proto`, not by the C ABI's `EVP_CIPHER` |
| Copying a context mid-stream | accepted | refused |
| `EVP_CIPHER_get_key_length(NULL)` and similar accessors | dereference `NULL` (crash) | 0 / `NULL` |
| Partially overlapping `in` / `out` in `*Update` | processed silently by the providers (unspecified output) | refused with `EVP_R_PARTIALLY_OVERLAPPING` (`030000A2`, CLAUDE.md §0.3.2); exact in-place operation (`out == in`) is accepted and gives OpenSSL's output (`libcrypto_inplace.c`, `policy_overlap.c`, 2026-12-15) |

## Lot 3 — `EVP_MAC` and `EVP_KDF` (36 more symbols, 381 total)

| Family | Functions |
|---|---|
| MAC (HMAC) | `EVP_MAC_fetch/free/up_ref`, `EVP_MAC_get0_name/get0_description`, `EVP_MAC_is_a`, `EVP_MAC_names_do_all`, `EVP_MAC_CTX_new/free/dup/get0_mac/get_mac_size/get_block_size/set_params/get_params`, `EVP_MAC_init`, `EVP_MAC_update`, `EVP_MAC_final`, `EVP_MAC_finalXOF`, `EVP_Q_mac` |
| KDF | `EVP_KDF_fetch/free/up_ref`, `EVP_KDF_get0_name/get0_description`, `EVP_KDF_is_a`, `EVP_KDF_names_do_all`, `EVP_KDF_CTX_new/free/dup/reset/kdf/get_kdf_size/set_params/get_params`, `EVP_KDF_derive`: `HKDF` (three modes), `HKDF-SHA256/384/512`, `TLS13-KDF`, `PBKDF2`, `ARGON2ID`, `ARGON2I`, `ARGON2D` (decisions.md §1.17, 2026-12-15) |
| Explicit rejections | MAC: CMAC, GMAC, KMAC, SipHash, bare Poly1305, BLAKE2-MAC. KDF: scrypt, TLS1-PRF, SSHKDF, KBKDF, X963/X942KDF, SSKDF, KRB5KDF, SRTPKDF, SNMPKDF, PKCS12KDF, HMAC-DRBG-KDF |

OpenSSL 4.0 behaviours reproduced, then checked by the differential test:
- the HMAC size is known only after `EVP_MAC_init` (before: 0 and `message digest is null`);
- `EVP_MAC_init` without a digest or key fails without an error; a null key reuses the previous one;
- `EVP_MAC_final`: null `out` returns the size, a too-small buffer gives `buffer too small`, a second finalisation `final error`;
- `EVP_Q_mac` allocates the result if `out` is null;
- HKDF: errors `missing message digest`, then `missing key`, then `invalid key length`. Extract mode imposes the digest length (`wrong output buffer size`). `info` parameters of one call are concatenated. An XOF is refused (`xof digests not allowed`) but kept. Beyond 255 × the digest size, failure is silent;
- `HKDF-SHA256/384/512`: changing the digest gives `param digest is unsupported`;
- `TLS13-KDF`: extract with the "derived" step when a salt is given; `Expand-Label` with prefix, label and context. Mode 0 raises `invalid mode` twice;
- `PBKDF2`: 2,048 iterations by default, no lower bound, `invalid iteration count` for 0, then `missing pass` and `missing salt`;
- `ARGON2ID` (and `ARGON2I` / `ARGON2D`): same defaults (t = 3, m = 8 KiB, 1 lane). The checks `invalid salt length` (min. 8), `invalid memory size` (min. 8) and `invalid output length` (min. 4) are reproduced with their text, as is `invalid thread pool size` for more than one thread.

Intended deviations of this lot, checked by `policy_lot3.c`:

| Point | OpenSSL 4.0.3 | OpenTLS |
|---|---|---|
| HMAC / HKDF / TLS13-KDF / PBKDF2 with MD5, SHA-1, SHA-224, SHA-512/256, SHA3-224, RIPEMD-160, SM3 | accepted | refused at `set_params`, with the policy text |
| HMAC with an XOF (SHAKE) | accepted at `set_params` | refused with an explicit text |
| `PBKDF2` without `digest` | implicit HMAC-SHA1 | refused at derivation, with a text pointing to `digest=SHA256` |
| `EVP_MAC_CTX_new(NULL)`, failed `EVP_MAC_final` | crash / undefined value in `outl` | `NULL` / 0 |

## Lot 4a — `EVP_PKEY`: X25519, X448, Ed25519, Ed448 (49 more symbols, 430 total)

`EVP_PKEY` is split into sub-lots: 4a (Montgomery and Edwards curves), 4b (EC P-256/P-384 and minimal `BIGNUM`), 4c (RSA-PSS/OAEP), 4d (ML-KEM, ML-DSA, SLH-DSA, hybrids). `RSA-PSS` keys (a separate, possibly restricted type) arrived in lot 6a.

| Family | Functions |
|---|---|
| Keys | `EVP_PKEY_new/free/up_ref`, `EVP_PKEY_new_raw_private_key(_ex)`, `EVP_PKEY_new_raw_public_key(_ex)`, `EVP_PKEY_get_raw_private_key/public_key`, `EVP_PKEY_get_id/base_id/bits/security_bits/size`, `EVP_PKEY_get0_type_name/get0_description`, `EVP_PKEY_is_a`, `EVP_PKEY_eq`, `EVP_PKEY_get_octet_string_param` (`pub`, `priv`), `EVP_PKEY_get_int_param` (`bits`, `security-bits`, `max-size`), `EVP_PKEY_Q_keygen` |
| Contexts | `EVP_PKEY_CTX_new/new_id/new_from_name/new_from_pkey/free/dup/get0_pkey/get0_peerkey`, `EVP_PKEY_keygen_init`, `EVP_PKEY_keygen`, `EVP_PKEY_generate`, `EVP_PKEY_fromdata_init`, `EVP_PKEY_fromdata` |
| Key agreement | `EVP_PKEY_derive_init(_ex)`, `EVP_PKEY_derive_set_peer(_ex)`, `EVP_PKEY_derive` |
| Signature | `EVP_DigestSignInit(_ex)`, `EVP_DigestSign`, `EVP_DigestVerifyInit(_ex)`, `EVP_DigestVerify`, `EVP_DigestSignUpdate/Final`, `EVP_DigestVerifyUpdate/Final` (refused for EdDSA, as in OpenSSL) |

OpenSSL 4.0 behaviours reproduced, then checked by the differential test (including RFC 7748 and 8032 vectors):
- sizes, bits and security bits. An empty key raises `unknown bits`, `unknown security bits` and `unknown max size`;
- a wrong raw key length gives `key setup failed`;
- a too-short buffer gives `too small buffer`, returning the required size;
- `EVP_PKEY_eq` returns -1 and `different key types` for two different types;
- uninitialised operations: -1 and `operation not initialized`, except `fromdata` (-2 and `operation not supported for this keytype`);
- derivation: size first, then `output buffer too small`, `failed during derivation` (zero secret) and `internal error` if the peer has another type;
- `EVP_DigestSign` and `EVP_DigestVerify` work once per initialisation (`final error`). An invalid signature gives `provider signature failure` ("`ED25519 digest_verify:`"). An explicit digest with EdDSA is refused (`Explicit digest not allowed with EdDSA operations`), as are the streaming functions;
- Ed448 with context (`context-string`).

Intended deviations of this sub-lot, checked by `policy_lot4a.c`:

| Point | OpenSSL 4.0.3 | OpenTLS |
|---|---|---|
| `instance` = `Ed25519ph`, `Ed25519ctx`, `Ed448ph`, or Ed25519 with `context-string` | accepted | refused (§1.12) with the policy text |
| DSA, DH, DHX, SM2 types | accepted | refused with the policy text |
| `EVP_PKEY_keygen` / `fromdata` with non-null `*ppkey` | existing key completed | refused: OpenTLS keys are immutable ("pass a pointer to NULL") |
| `EVP_PKEY_get_bits(NULL)`, `EVP_DigestSign` after a failed initialisation | crash | 0 with an error |

## Lot 4b — `EVP_PKEY` EC: P-256, P-384, minimal `BIGNUM` (34 more symbols, 464 total)

| Family | Functions |
|---|---|
| EC keys | `EVP_PKEY_CTX_new_id(EVP_PKEY_EC)`, `EVP_PKEY_CTX_new_from_name("EC")`, `EVP_PKEY_CTX_set_ec_paramgen_curve_nid`, `EVP_PKEY_CTX_set_group_name`, `EVP_PKEY_CTX_set_params` (`group`), `EVP_PKEY_Q_keygen(…, "EC", curve)`, `EVP_PKEY_fromdata` (`group`, `pub`, `priv` as `BIGNUM`), `EVP_PKEY_get_utf8_string_param` (`group`), `EVP_PKEY_get_bn_param` (`priv`, `qx`, `qy`), `EVP_PKEY_get_octet_string_param` (`pub`, `encoded-pub-key`) |
| ECDSA | `EVP_DigestSignInit(_ex)` / `EVP_DigestVerifyInit(_ex)` with SHA-2 or SHA-3 (SHA-256 by default), `nonce-type` parameter (1: RFC 6979), `EVP_DigestSign/Verify`, `EVP_DigestSignUpdate/Final`, `EVP_DigestVerifyUpdate/Final`; `EVP_PKEY_sign_init/sign`, `EVP_PKEY_verify_init/verify`, `EVP_PKEY_CTX_set_signature_md` |
| ECDH | `EVP_PKEY_derive` (peer on the same curve) |
| `BIGNUM` | `BN_new/free/clear_free/clear/dup/copy`, `BN_num_bits`, `BN_is_zero/is_one`, `BN_cmp/ucmp`, `BN_set_word/get_word`, `BN_bn2bin/bn2binpad/bn2lebinpad/bn2nativepad`, `BN_bin2bn/lebin2bn/native2bn`, `BN_bn2hex/bn2dec/hex2bn`, `OSSL_PARAM_construct_BN` (container only: no arithmetic exposed) |

OpenSSL 4.0 behaviours reproduced, then checked by the differential test:
- byte-identical deterministic ECDSA signatures (RFC 6979, SHA-2 and SHA-3);
- one-shot `EVP_DigestSign` / `EVP_DigestVerify` accumulate data in the context digest (a second call signs "message ‖ message");
- `EVP_DigestSignFinal` can be called again;
- malformed DER signature: -1 without an error; wrong signature: `provider signature failure` ("`ECDSA digest_verify_final:`");
- ECDH truncates the secret to the buffer size. A peer on another curve gives `mismatching domain parameters`;
- generation without a curve: `provider keymgmt failure`; invalid point on import: `point is not on curve`;
- `EVP_PKEY_eq` is 0 for two different curves. The alias `secp256r1` is unknown, as in OpenSSL.

Intended deviations, checked by `policy_lot4b.c`: curves P-224, P-521, secp256k1 and Brainpool are refused on every path (generation, `group`, NID, import) with the policy text. ECDSA with SHA-1, SHA-224 or MD5 is refused likewise.

## Lot 4c — `EVP_PKEY` RSA (12 more symbols, 476 total)

| Family | Functions |
|---|---|
| Keys | `EVP_PKEY_CTX_new_id(EVP_PKEY_RSA)`, `EVP_PKEY_CTX_set_rsa_keygen_bits`, `EVP_PKEY_CTX_set1_rsa_keygen_pubexp`, `EVP_PKEY_Q_keygen(…, "RSA", bits)`, `EVP_PKEY_fromdata` (`n`, `e`, `d`, factors, exponents, coefficient), `EVP_PKEY_get_bn_param` (same names) |
| Signature | PKCS#1 v1.5 (default) and PSS via `EVP_DigestSign*` / `EVP_DigestVerify*` and `EVP_PKEY_sign` / `verify`; `EVP_PKEY_CTX_set_rsa_padding`, `EVP_PKEY_CTX_get_rsa_padding`, `EVP_PKEY_CTX_set_rsa_pss_saltlen`, `EVP_PKEY_CTX_set_rsa_mgf1_md` |
| Encryption | RSA-OAEP: `EVP_PKEY_encrypt_init/encrypt`, `EVP_PKEY_decrypt_init/decrypt`, `EVP_PKEY_CTX_set_rsa_oaep_md`, `EVP_PKEY_CTX_set0_rsa_oaep_label` |

Validated with the public test key `testRSA2048` from RFC 9500:
- byte-identical PKCS#1 v1.5 signatures (SHA-2, SHA-3, with or without `EVP_PKEY_CTX_set_signature_md`);
- PSS (salts -1 to -4, 0, 32, 48, distinct MGF1) and OAEP (SHA-256/384/512, label) checked by round trips between the two libraries;
- errors reproduced: `invalid signature size`, `wrong signature length`, `PSS saltlen can only be specified if PSS padding has been specified first`, `OAEP padding not allowed for signing / verifying`, `invalid padding mode`, `data too large for key size`, `oaep decoding error`, `bad length`, `output buffer too small`.

Unintended but accepted deviation: for a rejected RSA signature, OpenSSL reports the cause (`invalid padding`, `first octet invalid`, `salt length check failed`…). OpenTLS returns the same return code with `bad signature` then `RSA lib`, because `crypto-core` does not reveal the cause; this avoids a padding oracle.

Intended deviations, checked by `policy_lot4c.c`:

| Point | OpenSSL 4.0.3 | OpenTLS |
|---|---|---|
| Encryption without `EVP_PKEY_CTX_set_rsa_padding` | RSAES-PKCS1-v1_5 (default) | refused: `RSA_PKCS1_OAEP_PADDING` must be requested |
| Explicit RSAES-PKCS1-v1_5 or `RSA_NO_PADDING` | accepted | refused (Bleichenbacher, raw RSA) |
| OAEP without `EVP_PKEY_CTX_set_rsa_oaep_md` | OAEP-SHA-1 | refused: `EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256())` must be called |
| X9.31 padding | accepted | refused (not provided) |
| Key < 2048 bits (generation, size, import) | accepted | refused (§0.2) |
| Restricted `RSA-PSS` key type | provided | provided since lot 6a |

## Lot 4d — post-quantum `EVP_PKEY` (4 more symbols, 480 total)

| Family | Functions |
|---|---|
| Keys | ML-KEM-512/768/1024, ML-DSA-44/65/87, SLH-DSA (12 parameter sets), `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X448MLKEM1024` via `EVP_PKEY_CTX_new_from_name`, `EVP_PKEY_Q_keygen`, deterministic generation (context `seed` parameter), `fromdata` import (`seed` for ML-KEM / ML-DSA, `priv`, `pub`) and raw import (`EVP_PKEY_new_raw_*_key_ex`), export (`pub`, `priv`, `seed`, `encoded-pub-key`) |
| Signature | ML-DSA and SLH-DSA via `EVP_DigestSign` / `EVP_DigestVerify` (one-shot), `context-string` and `deterministic` parameters |
| KEM | `EVP_PKEY_encapsulate_init/encapsulate`, `EVP_PKEY_decapsulate_init/decapsulate` (implicit rejection of a tampered ciphertext) |

OpenSSL 4.0 behaviours reproduced, then checked by the differential test:
- identical public keys from the same seeds, on import and on generation;
- byte-identical deterministic ML-DSA and SLH-DSA signatures, with or without context;
- `id` -1 and `base_id` 0, OpenSSL descriptions ("`X25519+ML-KEM-768 TLS hybrid implementation`"…);
- no raw key for EC hybrids;
- raw ML-DSA private key of seed size refused (`Invalid ML-DSA-65 private key length`);
- `ciphertext buffer too small` / `shared-secret buffer too small`;
- signature not replayable (`final error`), explicit digest refused (`Explicit digest not supported for ML-DSA operations`);
- for SLH-DSA, the verification failure text includes the key description.

## §1.36 — further post-quantum `EVP_PKEY` types by name (no new symbol, 2026-12-26)

decisions.md §1.36 lets the algorithms of §1.35 reach the C ABI only
through existing OpenSSL 4.0 functions with OpenSSL's semantics: the
generic `EVP_PKEY` functions by name. No symbol is added; the names below
are understood by `EVP_PKEY_CTX_new_from_name`, `EVP_PKEY_new_raw_*_key_ex`,
`EVP_PKEY_is_a`, and returned by `EVP_PKEY_get0_type_name`. Lookup is
case-insensitive, ignores hyphens and an `id-` prefix, and accepts OIDs
where one exists. `EVP_PKEY_get_id` is -1, as for OpenSSL's provider-only
types. Code: `crates/compat-openssl/src/pkey.rs` (`PQ`, `ALIASES`).

| Type | Name (`get0_type_name`) | Other names accepted | Operations |
|---|---|---|---|
| HQC (spec v5.1) | `HQC-1`, `HQC-3`, `HQC-5` | `HQC-128`, `HQC-192`, `HQC-256` (round-4 names, liboqs / oqs-provider `hqc128`…) | `EVP_PKEY_generate`, raw keys (private: the 32-byte seed), `EVP_PKEY_encapsulate` / `decapsulate` (32-byte secret) |
| Classic McEliece (round 4) | `mceliece348864` … `mceliece8192128f` (ten sets, the specification's names) | `Classic-McEliece-348864`… (liboqs) | as HQC; generation takes up to seconds, public keys 261 KB to 1.3 MB; the BSI advises against it in new developments since 1 October 2026 (`docs/specs/crypto-core.md` §1.5) |
| FN-DSA (Falcon round 3) | `FN-DSA-512`, `FN-DSA-1024` | `Falcon-512`, `Falcon-1024` (oqs-provider `falcon512`) | generation, raw keys (Falcon encodings), `EVP_DigestSign` / `EVP_DigestVerify` with a null digest, no context string; **experimental** SPKI / PKCS#8 with OpenTLS's provisional private OIDs (see below) |
| Composite ML-DSA (RFC 10073) | `MLDSA44-RSA2048-PSS-SHA256` … (the fifteen RFC names without `id-`) | `id-` names, OIDs `1.3.6.1.5.5.7.6.37`…, oqs-provider names (`mldsa44_pss2048`, `mldsa44_rsa2048`, `mldsa44_ed25519`, `mldsa44_p256`, `mldsa65_pss3072`, `mldsa65_rsa3072`, `mldsa65_pss4096`, `mldsa65_rsa4096`, `mldsa65_p256`, `mldsa65_p384`, `mldsa65_ed25519`, `mldsa87_p384`, `mldsa87_ed448`, `mldsa87_pss3072`, `mldsa87_pss4096`) | generation, raw keys (RFC 10073 encodings), `EVP_DigestSign` / `EVP_DigestVerify` with a null digest and the `context-string` parameter, SPKI and PKCS#8 (`i2d_PUBKEY`, `d2i_PUBKEY`, `i2d_PrivateKey`, `d2i_AutoPrivateKey`, PEM). Brainpool and P-521 variants refused by policy |
| LMS / HSS (RFC 8554) | `LMS` (OpenSSL's name) | `HSS`, `id-alg-hss-lms-hashsig`, `1.2.840.113549.1.9.16.3.17` | verification only, as OpenSSL 3.6+'s `LMS`: public key in XDR (HSS) form through `pub` or `encoded-pub-key` (`EVP_PKEY_fromdata`) or `EVP_PKEY_new_raw_public_key_ex`, SPKI (`d2i_PUBKEY`), `EVP_DigestVerify` with a null digest; signing, key generation and private keys refused |
| XMSS, XMSS^MT (RFC 8391) | `XMSS`, `XMSSMT` | `XMSS-MT`, `id-alg-xmss-hashsig`, `id-alg-xmssmt-hashsig`, OIDs | as `LMS` (OpenTLS names: OpenSSL 4.0 has no XMSS) |

**FN-DSA SPKI / PKCS#8 (experimental, provisional OIDs).** No OID is
assigned yet (`draft-ietf-lamps-fn-dsa-certificates-00`: TBD), so OpenTLS
uses private, non-interoperable values (`formats_store::experimental`:
`2.25.24361394971048676516136515358588443976.1.1` / `.1.2`, decisions.md
§1.36). OpenSSL 4.0 parses neither these nor any FN-DSA OID; with a
provider (oqs-provider), a provider-only key type is encoded and decoded
by that provider's encoders and decoders. OpenTLS keeps those semantics,
split by direction:

- **Encoding** (`i2d_PUBKEY`, `i2d_PrivateKey` (PKCS#8, no traditional
  form), `PEM_write_bio_PUBKEY`, `PEM_write_bio_PrivateKey`,
  `PEM_write_bio_PKCS8PrivateKey` (encrypted or not), the `_bio` / `_ex`
  variants, the key bag of `PKCS12_create`): allowed. An FN-DSA `EVP_PKEY` exists only because the
  application asked for it by name (`EVP_PKEY_CTX_new_from_name`,
  `EVP_PKEY_new_raw_*_key_ex` with `FN-DSA-512` / `FN-DSA-1024` / `Falcon-*`),
  which is the explicit opt-in.
- **Decoding** (`d2i_PUBKEY_ex`, `d2i_AutoPrivateKey_ex`,
  `d2i_PrivateKey_ex`, `PEM_read_bio_PUBKEY_ex`,
  `PEM_read_bio_PrivateKey_ex`): only when the property query selects
  OpenTLS's experimental decoders, `"?opentls.experimental=yes"` (also
  `opentls.experimental=yes`, `opentls.experimental`, combined with other
  clauses by commas). The generic decoders take no key type, so accepting
  the provisional OIDs by default would hand every application that parses
  keys a non-interoperable algorithm it never asked for (decisions.md
  §1.36: off by default). Property queries are OpenSSL's own mechanism to
  select provider implementations by provider-defined properties; the `?`
  (optional) form is ignored by an OpenSSL build without the property, so
  the same C code stays valid there. Without it (and through the
  non-`_ex` functions, `OSSL_STORE`, `PEM_X509_INFO_read_bio`, PKCS#12
  parsing and `X509_get_pubkey`), an FN-DSA key is refused with
  `ERR_R_UNSUPPORTED` naming the property query. The opt-in lasts for the
  call only.
- X.509 and TLS stay without FN-DSA in the C ABI: `X509_set_pubkey` /
  `X509_REQ_set_pubkey` refuse an FN-DSA key (so no certificate or request
  is built), FN-DSA certificates are not verified (`X509_verify`,
  `X509_verify_cert`: the experimental chain opt-in
  `VerifyParams::experimental_fn_dsa` has no OpenSSL counterpart), and
  `SSL_CTX_set1_sigalgs_list` knows no FN-DSA name (the provisional TLS
  code points `0xFE20` / `0xFE21` are never offered).

Tests: `src/pkey/s136_tests.rs` (`fn_dsa_spki_and_pkcs8_with_provisional_oids`,
round trips against `formats-store`, refusals without the property,
`experimental_property_query`).

Deviations: OpenSSL's `LMS` accepts only one HSS level and offers
`EVP_PKEY_verify_message_init` / `EVP_PKEY_verify`; OpenTLS accepts up to 8
levels and offers the backwards-compatible `EVP_DigestVerifyInit_ex` /
`EVP_DigestVerify` path only (`EVP_SIGNATURE_fetch` is not provided). The
`HQC`, McEliece, FN-DSA, composite and XMSS names are OpenTLS-specific:
OpenSSL 4.0 has no such provider. There is therefore no differential
oracle (the system OpenSSL 4.0.4 also builds without `enable-lms`): tests
are `src/pkey/s136_tests.rs` (official vectors: Falcon KAT key, RFC 8554 /
RFC 9858 / XMSS reference vectors; round trips for the KEMs and composites)
and the OpenTLS-only program `tests/diff/policy_s136_pqc_by_name.c`; fuzz
target `compat-pkey-raw`.

## Lot 5 — `BIO`, PEM and DER keys (56 more symbols, 536 total)

| Family | Functions |
|---|---|
| Memory BIO | `BIO_s_mem`, `BIO_s_secmem`, `BIO_new(_ex)`, `BIO_new_mem_buf` (read-only), read / write (`BIO_read(_ex)`, `BIO_write(_ex)`, `BIO_puts`, `BIO_gets`), `BIO_ctrl` and its macros (`BIO_reset`, `BIO_eof`, `BIO_get_mem_data`, `BIO_get_mem_ptr`, `BIO_set_mem_eof_return`, `BIO_seek`, `BIO_tell`, `BIO_set_close`…), `BIO_ctrl_pending/wpending`, flags (`BIO_should_retry`…), counters, `BIO_up_ref`, `BIO_free(_all)`, `BIO_vfree` |
| File BIO | `BIO_s_file`, `BIO_new_file`, `BIO_new_fp`, `BIO_read_filename` / `BIO_write_filename` / `BIO_append_filename`, `BIO_get_fp`, on the libc `FILE *` as in OpenSSL |
| Formatting | `BIO_printf`, `BIO_vprintf`, `BIO_snprintf`, `BIO_vsnprintf` (in C, `c/varargs.c`) |
| PEM | `PEM_read_bio_PrivateKey(_ex)`, `PEM_read_bio_PUBKEY(_ex)`, `PEM_write_bio_PrivateKey(_ex)`, `PEM_write_bio_PKCS8PrivateKey`, `PEM_write_bio_PrivateKey_traditional`, `PEM_write_bio_PUBKEY(_ex)` |
| DER | `i2d_PrivateKey`, `i2d_PUBKEY`, `d2i_PrivateKey(_ex)`, `d2i_AutoPrivateKey(_ex)`, `d2i_PUBKEY(_ex)`, `i2d_PrivateKey_bio`, `i2d_PUBKEY_bio`, `d2i_PrivateKey_bio`, `d2i_PUBKEY_bio`, `i2d_PKCS8PrivateKey_bio` |

Formats (`formats-store`): PKCS#8 plaintext or PBES2-encrypted, SPKI, PKCS#1 and
SEC 1 ("traditional" form of `i2d_PrivateKey` and
`PEM_write_bio_PrivateKey_traditional` for RSA and EC), for every lot 4 family
except hybrid KEMs (OpenSSL 4.0 has no encoder for them either).

OpenSSL 4.0 behaviours reproduced, then checked by the differential test:
- memory BIO: return values, retry flags (`eof_return` −1 by default, 0 for
  `BIO_new_mem_buf`), `BIO_gets` (line with its `\n`), read-only
  (`write to read only BIO`), `BIO_reset` that empties or rewinds,
  `BIO_seek` / `BIO_tell`;
- file BIO: system errors (`calling fopen(…)`, `no such file`, `system lib`),
  reading a file opened for writing, `BIO_reset` returning 0 (`fseek`);
- PEM: byte-identical PKCS#8 for every family (ML-KEM and ML-DSA: seed and
  expanded key); blocks of another type skipped, unreadable block skipped in
  favour of the next one; BIO position after a successful or failed read;
  passwords via callback (`size` 1024, `rwflag`) or string `u`, callback taking
  precedence over `kstr`, failing callback (`interrupted or cancelled`), empty
  password (`empty password`), wrong password (`bad decrypt`);
- DER: `*pp` advanced, buffer allocated if `*pp` is null, `*a` replaced,
  trailing data ignored, structure named in the error (`PrivateKeyInfo` or
  `type-specific`);
- first errors for keys without a private part (family-specific), and for
  empty, null or hybrid keys.

Lot 5 deviations:

| Point | OpenSSL 4.0.3 | OpenTLS |
|---|---|---|
| Key encryption (`enc`) | any block cipher (3DES, AES-WRAP…) | PBES2 with AES-128/192/256-CBC only; PBKDF2-HMAC-SHA256 at **600,000** iterations (decisions.md §1.10), readable by OpenSSL |
| `EVP_aes_*_cbc()`, `fetch("AES-256-CBC")` | usable cipher | object reserved for PBES2 (§1.12): accepted as `enc`, refused by every `EVP_*Init*` |
| Constructor of a refused cipher (`EVP_des_ede3_cbc()`…) | usable object | unusable object (never `NULL`), explicit error on the call and on every use: `NULL` would make `PEM_write_bio_PrivateKey(…, EVP_des_ede3_cbc(), …)` write the key **in plaintext** |
| Legacy PEM encryption (`Proc-Type: 4,ENCRYPTED`), PBES1 | read, written by `PEM_write_bio_PrivateKey_traditional` | refused (`EVP_BytesToKey` with MD5, 3DES) |
| Error stack of a failed decode | decoder error then internal ASN.1 errors (`nested asn1 error`…) | same first errors, without the internal ASN.1 errors |
| Memory BIO buffer | wiped only for `BIO_s_secmem` | always wiped (free, reset, growth) |
| `BIO_new_mem_buf` | references the caller's buffer | copies it (`BIO_get_mem_data` points to the copy) |
| `BIO_puts(b, NULL)`, `BIO_gets(b, NULL, n)`, `BIO_new(NULL)` | crash | error (`passed a null parameter`, `unsupported method`) |
| `BIO_printf` of exactly 512 bytes | last byte lost | full text |
| RSA keys < 2048 bits, DSA, DH | read | refused (RSA-PSS: provided since lot 6a, except when restricted to SHA-1) |

## Lot 6a — `RSA-PSS` keys (7 more symbols, 543 total)

| Family | Functions |
|---|---|
| `RSA-PSS` type (`id-RSASSA-PSS`, NID 912) | `EVP_PKEY_CTX_new_from_name("RSA-PSS")`, `EVP_PKEY_CTX_new_id(EVP_PKEY_RSA_PSS)`, `fromdata` import (RSA components and `digest`, `mgf1-digest`, `saltlen` restrictions), generation, accessors (`digest`, `mgf1-digest`, `saltlen`), PEM / DER (SPKI and PKCS#8 with `RSASSA-PSS-params`) |
| Restricted generation | `EVP_PKEY_CTX_set_rsa_pss_keygen_md(_name)`, `EVP_PKEY_CTX_set_rsa_pss_keygen_mgf1_md(_name)`, `EVP_PKEY_CTX_set_rsa_pss_keygen_saltlen`, `EVP_PKEY_CTX_set_params` parameters |
| Default digest | `EVP_PKEY_get_default_digest_name`, `EVP_PKEY_get_default_digest_nid` (all types) |

OpenSSL 4.0 behaviours reproduced, then checked by the differential test:
- PSS padding enforced (`PKCS#1 padding not allowed with RSA-PSS`, `No
  padding…`, `X.931 padding…`), encryption refused (`operation not
  supported for this keytype`, `operation: 512` / `1024`);
- restricted key: digest and MGF1 enforced (`digest not allowed`), default
  digest is the restricted one (code 2: mandatory), default salt is the
  minimum, a smaller salt refused when set (`pss saltlen too small`,
  "`Should be more than 32, but would be set to 16`"), automatic salt refused
  when signing (`Cannot use autodetected salt length`), accepted when verifying;
- byte-identical encoding of the restrictions in SPKI and PKCS#8; no
  traditional form; `EVP_PKEY_eq` between RSA and RSA-PSS: different types;
- generation settings before `keygen_init` (`no operation set`, -1) or on an
  RSA context (-2 without an error).

Lot 6a deviations:

| Point | OpenSSL 4.0.3 | OpenTLS |
|---|---|---|
| Restriction to SHA-1 (digest or MGF1, explicit or RFC 4055 default: empty parameters, salt only) | accepted | refused (§1.11), on import and on generation |
| Restriction without an explicit MGF1 | MGF1-SHA-1 (RFC 4055 default), field absent from the encoding | MGF1 with the message digest, encoded explicitly; such a key written by OpenSSL is refused (SHA-1) |
| Generation after a refused restriction setting | key generated without the restriction | generation refused (the key would lack the intended restriction) |
| XOF digest requested as a restriction | `invalid digest` | `xof digests not allowed` |

## Lot 6b — object identifiers `OBJ_*` (19 more symbols, 562 total)

| Family | Functions |
|---|---|
| Table | `OBJ_nid2obj`, `OBJ_nid2sn`, `OBJ_nid2ln`, `OBJ_sn2nid`, `OBJ_ln2nid`, `OBJ_obj2nid`, `OBJ_txt2nid` |
| Text | `OBJ_txt2obj`, `OBJ_obj2txt`, `i2t_ASN1_OBJECT` |
| Objects | `OBJ_cmp`, `OBJ_dup`, `ASN1_OBJECT_free`, `OBJ_length`, `OBJ_get0_data`, `i2d_ASN1_OBJECT`, `d2i_ASN1_OBJECT` |
| Signatures | `OBJ_find_sigid_algs`, `OBJ_find_sigid_by_algs` |

The table (1,493 objects: NID, names, OID; 68 signature algorithms) is OpenSSL
4.0.4's (4.0.3's until 2026-12-21: only the BF-CBC OID changed), generated by `scripts/gen-obj-table.sh` into `src/obj/table.rs`. These
are identifiers only: a listed name (MD5, DES…) does not make the algorithm
available. Text ⇄ DER conversions live in `formats_store::oid` (`openssl_a2d`,
`openssl_obj2txt`), with OpenSSL's quirks: space separator (`1 2 3`), empty arc
read as 0 (`1..2` = `1.0.2`), arcs of any size, same error reasons
(`first num too large`, `missing second number`, `invalid digit`,
`invalid separator`, `second number too large`).

OpenSSL 4.0 behaviours reproduced, then checked by the differential test:
- table object returned as is (same pointer) by `OBJ_nid2obj`, `OBJ_dup` and
  `OBJ_txt2obj` of a known OID; nameless dynamic object for an unknown OID;
- case-sensitive names; name shared by several NIDs (`NULL`): the NID OpenSSL
  returns;
- `OBJ_obj2txt`: length of the full text, truncation, object without OID (0);
- `d2i_ASN1_OBJECT`: non-minimal or truncated encoding refused;
- `OBJ_find_sigid_by_algs` does not find digest-less signatures (EdDSA,
  ML-DSA, SLH-DSA).

Deviations: no object creation (`OBJ_create`, `OBJ_add_object`,
`OBJ_new_nid`, `ASN1_OBJECT_create`); null pointers dereferenced by OpenSSL
(`OBJ_sn2nid(NULL)`, `OBJ_cmp(NULL, …)`): `NID_undef` / -1 without a crash.

## Lot 7 — X.509 certificates (137 more symbols, 699 total)

### 7a — certificate, names, strings, checks

| Family | Functions |
|---|---|
| Certificate | `d2i_X509`, `i2d_X509`, `d2i_X509_bio`, `i2d_X509_bio`, `PEM_read_bio_X509(_AUX)`, `PEM_write_bio_X509`, `X509_free`, `X509_up_ref`, `X509_dup`, `X509_get_version`, `X509_get(0)_serialNumber`, `X509_get_subject_name`, `X509_get_issuer_name`, `X509_get0_notBefore/notAfter`, `X509_get(0)_pubkey`, `X509_get_signature_nid` |
| Extensions | `X509_get_ext_count`, `X509_get_ext`, `X509_get_ext_by_NID`, `X509_EXTENSION_get_object/critical/data`, `X509_get_extension_flags`, `X509_get_key_usage`, `X509_get_extended_key_usage`, `X509_check_ca` |
| Names | `X509_NAME_oneline`, `X509_NAME_print_ex`, `X509_NAME_entry_count`, `X509_NAME_get_entry`, `X509_NAME_ENTRY_get_object/data`, `X509_NAME_ENTRY_set`, `X509_NAME_get_index_by_NID`, `X509_NAME_get_text_by_NID`, `X509_NAME_cmp`, `X509_NAME_hash_ex`, `X509_NAME_dup/free`, `i2d/d2i_X509_NAME` |
| ASN.1 strings | `ASN1_STRING_length/get0_data/type/to_UTF8`, `ASN1_INTEGER_get`, `ASN1_INTEGER_to_BN`, `ASN1_TIME_print`, `ASN1_TIME_to_tm`, `ASN1_TIME_diff`, `X509_cmp_time`, `X509_cmp_current_time` |
| Checks | `X509_verify`, `X509_check_private_key`, `X509_check_issued`, `X509_self_signed`, `X509_cmp`, `X509_issuer_name_cmp`, `X509_subject_name_cmp`, `X509_digest`, `X509_pubkey_digest`, `X509_check_host`, `X509_check_email`, `X509_check_ip(_asc)` |
| Printing | `X509_print`, `X509_print_ex` |

Translated to `pki-x509` (strict parsing, names, extensions, printing); peer
identity is in `pki_x509::hostname`. An `X509` is immutable: its sub-objects
(names, serial number, dates, extensions, public key) live as long as it does,
like OpenSSL's internal pointers.

OpenSSL 4.0 behaviours reproduced, then checked by the differential test:
byte-identical `X509_print`; names (`oneline` truncated at a whole attribute,
`print_ex` in every format, multi-valued entries, UTF-8);
`ASN1_STRING_to_UTF8` following the `tag2nbyte` table (dates as text, -1
without an error for an integer); `ASN1_INTEGER_get` (-1 and `too large` beyond
a `long`); `EXFLAG_*` flags, usages; `X509_check_issued` (name, AKID, key type,
`keyCertSign`); `X509_verify` (-1 for an unsuitable key type); DNS alternative
names, wildcard, addresses, IPv4 / IPv6.

Lot 7 deviations:

| Point | OpenSSL 4.0.3 | OpenTLS |
|---|---|---|
| `X509_check_host` / `X509_check_email` with no alternative name of the requested type | compares the subject `commonName` / `emailAddress` | never (RFC 9525 §6.3), even with `X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT` |
| Partial (`f*.example.net`) or multi-label wildcard | accepted (without `NO_PARTIAL_WILDCARDS`, with `MULTI_LABEL_WILDCARDS`) | refused |

### 7b — store and chain verification

| Family | Functions |
|---|---|
| Store | `X509_STORE_new/free/up_ref`, `X509_STORE_add_cert`, `X509_STORE_load_file/path/locations`, `X509_STORE_set_flags/depth/purpose/verify_cb` |
| Context | `X509_STORE_CTX_new/free/init/cleanup`, `X509_verify_cert`, `X509_STORE_CTX_get_error(_depth)`, `X509_STORE_CTX_set_error`, `X509_STORE_CTX_get_current_cert`, `X509_STORE_CTX_get0_cert/chain/store/param`, `X509_STORE_CTX_get1_chain`, `X509_STORE_CTX_set_verify_cb/flags/time/depth/purpose`, `X509_verify_cert_error_string` |
| Parameters | `X509_VERIFY_PARAM_new/free`, `_set_flags/clear_flags/get_flags`, `_set_depth`, `_set_time`, `_set_purpose`, `_set1_host`, `_set_hostflags`, `_set1_email`, `_set1_ip_asc` |
| Stacks | `OPENSSL_sk_*` (`sk_X509_*` macros and those of other types) |

Verification by `pki_x509::verify` (chain, signatures, dates, constraints,
usages, policies, CRL); same `verify_cb(ok, ctx)` callback on every anomaly and
at every depth, same codes and texts; expected identity checked at the same
point as OpenSSL (`check_id`, before the signatures). The store has its own lock
(like OpenSSL's) and verification works on a copy, so a callback may add to it.

## Lot 8 — building and signing certificates and requests (152 more symbols, 851 total)

### 8a — ASN.1 strings, names, certificates, extensions, signing

| Family | Functions |
|---|---|
| ASN.1 strings (`asn1.rs`) | `ASN1_STRING_new/type_new/free/set/dup/copy/cmp`, `ASN1_OCTET_STRING_new/free/set/dup/cmp`, `ASN1_INTEGER_new/free/dup/cmp/set/set_int64/set_uint64/get_int64/get_uint64`, `i2d_ASN1_INTEGER`, `BN_to_ASN1_INTEGER`, `ASN1_TIME_new/free/dup/set/adj/set_string/set_string_X509/check/compare/cmp_time_t`, `X509_time_adj(_ex)`, `X509_gmtime_adj`, `BN_zero_ex` |
| Names | `X509_NAME_new`, `X509_NAME_add_entry(_by_txt/_by_NID/_by_OBJ)`, `X509_NAME_delete_entry`, `X509_NAME_ENTRY_create_by_txt/NID/OBJ`, `X509_NAME_ENTRY_set_data/set_object/dup/free` |
| Certificate (`x509_set.rs`) | `X509_new`, `X509_set_version`, `X509_set_serialNumber`, `X509_set_subject_name/issuer_name`, `X509_getm_notBefore/notAfter`, `X509_set1_notBefore/notAfter`, `X509_set_pubkey`, `X509_add_ext`, `X509_delete_ext`, `X509_get_ext_by_OBJ/by_critical`, `X509_sign`, `X509_sign_ctx` |
| Extensions | `X509_EXTENSION_new/dup/free/create_by_NID/create_by_OBJ/set_critical/set_data/set_object`; text (`x509v3.rs`): `X509V3_set_ctx`, `X509V3_set_issuer_pkey`, `X509V3_EXT_conf(_nid)`, `X509V3_EXT_nconf(_nid)` |

The certificate fields are authoritative: the encoding is recomputed on every
read, so a serial number or date modified in place (`X509_get_serialNumber`,
`X509_getm_notBefore`) is taken into account. Extensions via
`pki_x509::v3conf` (same bytes as OpenSSL); signing via the existing
`EVP_DigestSignInit` context.

OpenSSL 4.0 behaviours reproduced, then checked by the differential test:
- `ASN1_INTEGER`: zero on one byte, negative type `0x102`, `too large` beyond
  64 bits, `illegal negative value` for `get_uint64`;
- dates: `ossl_asn1_time_to_tm` syntax (optional seconds, fractions, `+hhmm`
  offset), `UTCTime` from 1950 to 2049, type kept by `X509_time_adj_ex` for a
  caller-created date, RFC 5280 form enforced by `ASN1_TIME_set_string_X509`;
- names: string type selection (`ASN1_STRING_set_by_NID`, `utf8only` mask),
  `minsize` / `maxsize` bounds, `MBSTRING_ASC` / `UTF8` / `BMP` / `UNIV`,
  multi-valued RDNs (`set` -1 / 0 / 1), renumbering after deletion, printed in
  insertion order, DER sorted;
- `X509_new`: version 0, empty serial number, untyped dates, `decode error` for
  the key, `illegal zero content` on encoding;
- `X509_sign`: v3 as soon as there are extensions, same `AlgorithmIdentifier`
  in the TBS and the envelope, PSS with OpenSSL's salt (at most the default
  digest size), errors for an explicit digest with EdDSA, a public-only key, a
  missing key;
- extension flags computed on first read then kept
  (`EXFLAG_NO_FINGERPRINT` for an unfinished certificate, `EXFLAG_NSCERT`);
  `X509_cmp` on two certificates modified since they were read returns 0;
- extensions: detailed causes (`invalid boolean string`, `unknown bit string
  argument`, `unsupported option`…), `error in extension` for by-name
  variants, `no config database` for `certificatePolicies`,
  `unknown extension (name)`.

Intended deviations of this lot, checked by `policy_lot8a.c`:

| Point | OpenSSL 4.0.3 | OpenTLS |
|---|---|---|
| `X509_sign` / `EVP_DigestSignInit` with `EVP_sha1()`, `EVP_md5()`… | signs | explicit rejection; refused constructors return an unusable object (never `NULL`, which would mean "default digest" and silently sign with SHA-256); `EVP_sha1()` is a usable plain digest since decisions.md §1.29, refused here at use |
| `subjectKeyIdentifier = hash` | SHA-1 | RFC 7093 (truncated SHA-256, §1.11); `hash:sha1` gives OpenSSL's value |
| `ASN1:` (generic value described for `asn1gen`) | accepted | refused (`asn1gen` removed, §1.12); `DER:` still accepted |
| Described but unprovided extensions (`tlsfeature`, `sbgp-*`…) | provided | explicit rejection |
| Sections (`@section`), `CONF` databases | read | refused (`conf` removed, §1.12) |
| RSA-SHA3 | `NULL` parameters | absent parameters (RFC 9688) |
| `X509_set_pubkey` | keeps the caller's key | keeps a public copy (`X509_get0_pubkey` does not return the same pointer) |
| Failed signing (public-only key) | the certificate algorithm may already be replaced | certificate unchanged |

### 8b — certificate requests `X509_REQ`

| Family | Functions |
|---|---|
| Object | `X509_REQ_new/free/dup`, `X509_REQ_get/set_version`, `X509_REQ_get/set_subject_name`, `X509_REQ_get_pubkey/get0_pubkey/set_pubkey`, `X509_REQ_get_signature_nid`, `X509_to_X509_REQ` |
| Requested extensions | `X509_REQ_add_extensions` (replaces an extension of the same type, as OpenSSL 4.0), `X509_REQ_get_extensions`; `X509V3_CTX` context on a request (`email:copy`, `subjectKeyIdentifier`) |
| Signature | `X509_REQ_sign`, `X509_REQ_sign_ctx`, `X509_REQ_verify`, `X509_REQ_check_private_key` |
| Encoding | `d2i/i2d_X509_REQ`, `d2i/i2d_X509_REQ_bio`, `PEM_read_bio_X509_REQ`, `PEM_write_bio_X509_REQ(_NEW)`, `X509_REQ_print(_ex)` |

Strict parsing by `pki_x509::csr` (version 1 only). Attributes other than the
extension request (PKCS#9, removed, §1.12) are kept as is and printed
"uninterpreted"; an extension request is never copied into a certificate by
default (§1.13). `policy_lot8b.c` checks the rejection of SHA-1 / MD5 for
signing and the public copy of the key.

### 8c — attributes, `ASN1_TYPE`, `X509_ALGOR`, raw signature (45 symbols)

| Family | Functions |
|---|---|
| Request attributes (read) | `X509_REQ_get_attr_count`, `X509_REQ_get_attr_by_NID/OBJ`, `X509_REQ_get_attr`, `X509_REQ_delete_attr`; `X509_ATTRIBUTE_count/get0_object/get0_type/get0_data/dup/free`, `i2d_X509_ATTRIBUTE` |
| Attribute writing | `X509_REQ_add1_attr`, `X509_REQ_add1_attr_by_OBJ/NID/txt`: refused (§1.13); `X509_REQ_add_extensions_nid` (`NID_ext_req` only), `X509_REQ_extension_nid`, `X509_REQ_get/set_extension_nids` |
| Generic values | `ASN1_TYPE_new/free/get/set/set1/cmp` (OpenSSL's public struct reproduced) |
| Algorithms | `X509_ALGOR_new/free/dup/get0/set0/set_md/cmp/copy`, `i2d/d2i_X509_ALGOR` |
| Raw signature | `X509_REQ_get0_signature`, `X509_REQ_set0_signature`, `X509_REQ_set1_signature_algo`, `X509_get0_signature`, `X509_get0_tbs_sigalg` |
| Miscellaneous | `X509_REQ_digest`, `X509_REQ_new_ex`, `X509_REQ_verify_ex`, `X509_REQ_to_X509` |

OpenSSL behaviours reproduced: attribute lookup (`-2` for an unknown NID,
negative `lastpos`), `passed invalid argument` out of bounds, `wrong type` from
`X509_ATTRIBUTE_get0_data`, `SEQUENCE` / `SET` kept as full DER in an
`ASN1_TYPE`, hand-set BIT STRING encoded without its trailing zeros,
`ASN1_TYPE_get` returning 0 for an empty value, `X509_ALGOR` without parameters
for digests (`X509_ALGOR_set_md`), empty version of a new request written as 0
but refused on verification (`unsupported version`), errors for a wrong
signature depending on key type (provider then `EVP lib`, also for
`X509_verify`). `X509_REQ_to_X509` signs with MD5 as OpenSSL does: with EdDSA,
OpenSSL already fails ("Explicit digest not allowed") and OpenTLS returns the
same error.

Intended deviations of this sub-lot, checked by `policy_lot8c.c`:

| Point | OpenSSL 4.0.3 | OpenTLS |
|---|---|---|
| `X509_REQ_add1_attr*`, `X509_REQ_add_extensions_nid` other than `NID_ext_req` | writes the attribute | explicit rejection (decisions.md §1.13: a request built by OpenTLS carries only the extension request) |
| `X509_REQ_to_X509` with an RSA or EC key | `md5WithRSAEncryption` certificate | explicit rejection (MD5 prohibited, §0.2) |
| `X509_ALGOR_set_md(EVP_md5())` | writes the MD5 identifier | rejection |
| `X509_REQ_set_extension_nids` | replaces the list process-wide | no effect (no mutable global state); `X509_REQ_get_extension_nids` returns a read-only array |

Not exported: `X509_REQ_get0/set0_distinguishing_id` (SM2, removed, §1.12),
`X509_REQ_get_X509_PUBKEY` (`X509_PUBKEY` family), `X509_REQ_print_fp`
(`FILE *` variants).

## Lot 9 — CRL, OCSP and PKCS#12 (2026-12-16)

### 9a — certificate revocation lists `X509_CRL` (26 symbols)

| Family | Functions |
|---|---|
| Reading and writing | `d2i_X509_CRL`, `i2d_X509_CRL`, `d2i_X509_CRL_bio`, `i2d_X509_CRL_bio`, `PEM_read_bio_X509_CRL`, `PEM_write_bio_X509_CRL`, `X509_CRL_free`, `X509_CRL_up_ref` |
| Accessors | `X509_CRL_get_version`, `X509_CRL_get0_lastUpdate`, `X509_CRL_get0_nextUpdate`, `X509_CRL_get_issuer`, `X509_CRL_get_REVOKED`, `X509_CRL_get0_signature`, `X509_CRL_get_signature_nid`, `X509_CRL_get_ext_count`, `X509_CRL_get_ext`, `X509_CRL_get_ext_by_NID`; `X509_REVOKED_get0_serialNumber`, `X509_REVOKED_get0_revocationDate`, `X509_REVOKED_get_ext_count`, `X509_REVOKED_get_ext` |
| Checks | `X509_CRL_verify`, `X509_CRL_get0_by_serial`, `X509_CRL_get0_by_cert` (2 for `removeFromCRL`), `X509_STORE_add_crl` (duplicates accepted, store trust generation renewed); `X509_V_FLAG_CRL_CHECK(_ALL)` in `X509_verify_cert` |

Strict reading through `pki_x509::crl` (DER, v1 / v2); the DER read is
re-emitted unchanged. Checked by `libcrypto_crl.c` (EC P-256 CA, revoked and
valid leaves, v2 CRL with extensions; identical output). Read-only: building
and signing (`X509_CRL_new`, `X509_CRL_set*`, `X509_CRL_sign`,
`X509_REVOKED_new`…) not provided. Indirect CRLs: an entry's
`certificateIssuer` is not used by `X509_CRL_get0_by_cert` (matched on the
CRL issuer). A CRL signed with a prohibited digest (SHA-1, MD5) fails
`X509_CRL_verify` with the policy text.

### 9b — OCSP responses, local processing (21 symbols)

| Family | Functions |
|---|---|
| Response | `d2i_OCSP_RESPONSE`, `i2d_OCSP_RESPONSE`, `OCSP_RESPONSE_free`, `OCSP_response_status`, `OCSP_response_get1_basic`, `OCSP_BASICRESP_free`, `OCSP_resp_get0_produced_at` |
| Status | `OCSP_cert_to_id`, `OCSP_CERTID_free`, `OCSP_id_cmp`, `OCSP_id_issuer_cmp`, `OCSP_resp_count`, `OCSP_resp_get0`, `OCSP_resp_find`, `OCSP_resp_find_status`, `OCSP_single_get0_status`, `OCSP_check_validity` (first failure only, as OpenSSL 4.0) |
| Verification | `OCSP_basic_verify` (`OCSP_NOINTERN`, `NOSIGS`, `NOCHAIN`, `NOVERIFY`, `NOEXPLICIT`, `NOCHECKS`, `TRUSTOTHER`, `PARTIAL_CHAIN`; signer chain against the `X509_STORE` and its parameters) |
| Strings | `OCSP_response_status_str`, `OCSP_cert_status_str`, `OCSP_crl_reason_str` |

Through `pki_x509::ocsp` (strict DER, no network transport, CLAUDE.md
§0.4). Checked by `libcrypto_ocsp.c` (responses from `openssl ocsp` with
SHA-1 and SHA-256 `CertID`s, with and without the signer certificate;
identical output). `OCSP_cert_to_id(NULL, …)` gives a SHA-1 `CertID` as
OpenSSL: it only serves to find a certificate in a received response, whose
identifier the responder chose (decisions.md §1.11, case 3).
`OCSP_cert_to_id(EVP_sha1(), …)` gives the same `CertID` (decisions.md
§1.29; it was refused before, `libcrypto_v1w7_sha1.c`).
Not provided: signing responses (`OCSP_basic_sign`…), `OCSP_sendreq_*`
(network). Building requests came later ("v1 targets: X.509 extensions,
store lookups and OCSP requests").

### 9c — PKCS#12 (9 symbols)

`d2i_PKCS12`, `i2d_PKCS12`, `d2i_PKCS12_bio`, `i2d_PKCS12_bio`,
`PKCS12_free`, `PKCS12_mac_present`, `PKCS12_verify_mac`, `PKCS12_parse`,
`PKCS12_create`, through `formats_store::pkcs12` (PBES2 bags with PBKDF2 and
AES-CBC, PBMAC1 MAC: decisions.md §1.10, §1.12, §1.14). `PKCS12_parse`
gives the first private key, the certificate whose public key matches it,
and appends the other certificates to `*ca` (created if needed), as
OpenSSL does; a file without a MAC is read. The object keeps the DER in
wiped memory. Checked by `libcrypto_pkcs12.c` (create, DER and BIO round
trips, MAC, partial outputs, wrong password, no MAC or encryption,
mismatched key; same observable results; the bytes differ).

Deviations (`policy_pkcs12.c`):

- reading: a classic MAC (PKCS12KDF, what `openssl pkcs12 -export` writes
  by default) and PKCS#12 PBE bags are refused with the policy text, then
  `mac verify failure` (`PKCS12_parse`). Recreate the file with
  `openssl pkcs12 -export -pbmac1_pbkdf2` or `opentls pkcs12 -export`;
- `PKCS12_create` writes a PBMAC1 MAC (PBKDF2-HMAC-SHA256, HMAC-SHA256)
  instead of the classic one. `nid_key` / `nid_cert` accept 0 (AES-256-CBC),
  `NID_aes_{128,192,256}_cbc` and -1 (no encryption); the PKCS#12 PBEs
  (3DES, RC2, RC4) are refused with the policy text. An iteration count of
  0 means 600,000 (decisions.md §1.10; OpenSSL: 2048). `keytype` is
  ignored.

Not provided: the low-level bag API (`PKCS12_SAFEBAG_*`,
`PKCS12_add_*`, `PKCS12_pack_*`), `PKCS12_set_mac`, `PKCS12_newpass`,
public-key integrity mode.

## libssl, lot 6a — TLS connections (117 symbols)

**Build.** The libssl code lives in `libcrypto.so.4` (`ssl` module of
`compat-openssl`) under private names `opentls_libssl_<name>` (node
`OPENTLS_LIBSSL_PRIVATE`). `libssl.so.4` (soname `libssl.so.4`, node
`OPENSSL_4.0.0`, depends on `libcrypto.so.4`) contains only `<name>` →
`opentls_libssl_<name>` trampolines generated by `scripts/build-libssl.sh`. The
error stack and the `X509`, `EVP_PKEY`, `BIO` and `X509_STORE` objects are
therefore shared with libcrypto, as in OpenSSL; every exported name is checked
against the system libssl. `scripts/gen-err-strings.sh` also reads the
`SSL routines` reasons.

**Provided.** `TLS_method` / `TLS_client_method` / `TLS_server_method`,
`OPENSSL_init_ssl`; `SSL_CTX_new(_ex)` / `free` / `up_ref`, `SSL_CTX_ctrl`
(min/max versions, groups, mode, session cache, extra chain), options,
verification (`set_verify`, depth, store, `load_verify_*`,
`set_default_verify_paths`), certificate and key (objects and PEM/DER files, PEM
chain, `check_private_key`), ALPN (list and selection callback,
`SSL_select_next_proto`), suites (`set_ciphersuites`, `set_cipher_list`),
tickets; `SSL_new` / `free`, `set_fd` / `rfd` / `wfd`, `set_bio`,
`get_rbio` / `wbio`, `connect` / `accept` / `do_handshake`, `read(_ex)` /
`peek(_ex)` / `write(_ex)`, `pending` / `has_pending`, `shutdown`, `get_error`,
`want`, `SSL_ctrl` (SNI, negotiated group), expected identity
(`SSL_set1_dnsname`, `SSL_set1_ipaddr`, `SSL_set1_host`), negotiated
information (version, suite, group, ALPN, SNI, peer certificates and chain,
verification result, resumption), sessions (`SSL_get1_session`,
`SSL_set_session`, `SSL_SESSION_*`), `SSL_export_keying_material`,
`SSL_key_update`, `SSL_CIPHER_*`.

**Behaviours taken from OpenSSL.** The peer is always verified with the
context's `X509_STORE`, the `SSL_CTX_set_verify` callback and the
`SSL_set1_dnsname` identity (no name check without it); the result is in
`SSL_get_verify_result`. Verification aborts the handshake only in
`SSL_VERIFY_PEER` mode (alert per OpenSSL's `x509table`, error
`certificate verify failed`). Received alert: reason `1000 + code`
("tlsv1 alert …"). `SSL_ERROR_WANT_READ` / `WANT_WRITE` on a non-blocking
transport; an interrupted `SSL_write` completes on repeated calls
(`bad write retry` if the length shrinks). End of stream without
`close_notify`: `unexpected eof while reading` (unless
`SSL_OP_IGNORE_UNEXPECTED_EOF`). Default orders of suites (TLS 1.3:
AES-256-GCM, ChaCha20, AES-128-GCM) and groups (`X25519MLKEM768`, `x25519`,
`secp256r1`, `x448`, `secp384r1`; key shares `X25519MLKEM768` + `x25519`)
match OpenSSL 4.0, within the supported set.

**Intended deviations.**
- TLS 1.3 only by default; TLS 1.2 only if the application asks for it (min or
  max at `TLS1_2_VERSION`); `SSLv3`, `TLSv1`, `TLSv1.1` as bounds: refused
  (`unsupported protocol` + explicit text), where OpenSSL accepts them
  (decisions.md §1.18).
- Suite, group and scheme lists limited to the supported set; other names are
  ignored (`no cipher match` if nothing remains).
- Post-quantum groups (2026-12-22): `MLKEM512`, `MLKEM768`, `MLKEM1024`
  (draft-ietf-tls-mlkem) are accepted by `SSL_CTX_set1_groups_list` /
  `SSL_set1_groups_list` with OpenSSL 4.0.4's names (case-insensitive; not
  `ML-KEM-768`), are absent from the default list as in OpenSSL, and report
  `TLSEXT_nid_unknown | 0x0200…0x0202` through `SSL_get_negotiated_group`,
  `SSL_group_to_name` and `SSL_get0_group_name` exactly as OpenSSL
  (differential `libssl_mlkem_groups.c`: direct share, `HelloRetryRequest`,
  server preference, TLS 1.2 fallback with a classical group).
  `MLKEM1024X448` (IANA `0x11ef`, draft-preussmattsson-tls-mlkem1024-x448;
  alias `X448MLKEM1024`) is an OpenTLS extension: OpenSSL 4.0.4 refuses both
  names; negotiated group `TLSEXT_nid_unknown | 0x11ef`, name
  `MLKEM1024X448` (`policy_libssl_mlkem_groups.c`). A client limited to
  TLS 1.2 whose list holds only post-quantum groups fails locally (the
  `tls-proto` configuration is refused: TLS 1.2 without a classical group)
  where OpenSSL sends a `ClientHello` the server then refuses (same policy
  file).
- Experimental HQC groups (decisions.md §1.36, 2026-12-26): the nine names
  of draft-preussmattsson-tls-hqckem-03 (`HQCKEM128`, `HQCKEM192`,
  `HQCKEM256`, `HQCKEM192X25519`, `HQCKEM256X448`, `HQCKEM192MLKEM768`,
  `HQCKEM256MLKEM1024`, `HQCKEM192MLKEM768X25519`, `HQCKEM256MLKEM1024X448`;
  case-insensitive) are accepted by `SSL_CTX_set1_groups_list` /
  `SSL_set1_groups_list`, as OpenSSL accepts the TLS group names a provider
  declares (OpenSSL 4.0.4 has no HQC provider and refuses them). Their code
  points are OpenTLS's **provisional private-use values `0xFE30`–`0xFE38`**
  (the draft's are TBD): OpenTLS-to-OpenTLS only, replaced by the IANA
  values once assigned. Never in the default list; TLS 1.3 / DTLS 1.3 only
  (a TLS 1.2-only client with only HQC groups fails locally, as above);
  negotiated group `TLSEXT_nid_unknown | 0xFE3x`, named by
  `SSL_group_to_name` / `SSL_get0_group_name`. Policy file
  `policy_libssl_hqc_groups.c` (every name, direct share, hybrid,
  `HelloRetryRequest`, default client against an HQC-preferring and an
  HQC-only server, TLS 1.2 refusal).
- Server side: resumption by tickets only (no session-id cache);
  `SSL_CTX_set_session_id_context` accepted with no effect.
- Error texts for local handshake failures: closest OpenSSL reason followed by
  the exact `tls-proto` text.

## libssl, lot 6b — callbacks and application data (128 symbols)

- Server name callback (`SSL_CTX_set_tlsext_servername_callback` / `_arg` via
  `SSL_CTX_callback_ctrl` / `SSL_CTX_ctrl`), called with the received name (or
  none) before the certificate is chosen; `SSL_set_SSL_CTX` changes the served
  certificate (virtual hosting); `SSL_TLSEXT_ERR_ALERT_FATAL` sends the chosen
  alert (`unrecognized_name` by default) and raises `callback failed`, as
  OpenSSL does.
- Application data: `CRYPTO_get_ex_new_index`, `CRYPTO_set_ex_data` /
  `get_ex_data`, `CRYPTO_new_ex_data` / `free_ex_data`, `CRYPTO_free_ex_index`
  (libcrypto, `ex_data` module: lock-free registry, 64 indices per class, index
  0 reserved, `new` / `free` callbacks) and `SSL_*`, `SSL_CTX_*`,
  `SSL_SESSION_*`, `X509_STORE_CTX_*` `set_ex_data` / `get_ex_data`;
  `SSL_get_ex_data_X509_STORE_CTX_idx` (the verify callback finds the `SSL *`).
- Info callback (`SSL_CTX_set_info_callback` / `get`): `SSL_CB_HANDSHAKE_START`
  before any processing and `SSL_CB_HANDSHAKE_DONE`, taken from the current
  context (after `SSL_set_SSL_CTX`, the new context's, as in OpenSSL). Other
  events (`SSL_CB_LOOP`, alerts, tickets received after the handshake) are not
  emitted.
- Reentrancy: an `SSL`'s state is split between operations (`RefCell`) and what
  callbacks read or modify (server name, context, application data, role), so a
  callback can call back into the API without concurrent access. During a
  callback, the operation-state accessors return their default value; the
  settings of a server connection stay readable and changeable from its
  callbacks since 2026-12-31 (section "HAProxy", settings changed in a
  callback).
- Deviation: on session resumption (TLS 1.3 via PSK, TLS 1.2 via ticket), the
  server name callback is not called (OpenSSL calls it); the name remains
  available via `SSL_get_servername`.

## libssl, lot 6c — socket BIO, stored sessions, key log (140 symbols; 10 more in libcrypto, 869 total)

- Descriptor BIO (libcrypto): `BIO_s_socket`, `BIO_new_socket`, `BIO_s_fd`,
  `BIO_new_fd`, `BIO_set_fd` / `BIO_get_fd` (via `BIO_int_ctrl` / `BIO_ctrl`),
  `BIO_sock_should_retry`, `BIO_fd_should_retry`, `BIO_sock_non_fatal_error`,
  `BIO_fd_non_fatal_error`, `BIO_socket_nbio`. Same retry and end-of-stream
  flags as OpenSSL (`errno` reset before each system call), line-by-line
  `BIO_gets` on `BIO_s_fd` and `unsupported method` (−2) on `BIO_s_socket`,
  `BIO_CLOSE` closes the descriptor. No `BIO_s_connect` / `BIO_s_accept`
  (blocking resolution and connection, CLAUDE.md §0.1); kernel TLS on socket
  BIOs only (section "Linux kernel TLS"); PEM reading
  from a descriptor BIO is not supported.
- `SSL_set_fd`, `SSL_set_rfd`, `SSL_set_wfd` install a `BIO_NOCLOSE` socket BIO
  (returned by `SSL_get_rbio`), reused across directions for the same
  descriptor; `SSL_get_fd` reads the BIO's descriptor.
- Sessions: `i2d_SSL_SESSION`, `d2i_SSL_SESSION`,
  `PEM_write(_bio)_SSL_SESSION`, `PEM_read(_bio)_SSL_SESSION` in OpenSSL's
  `SSL_SESSION` format (`tls_proto::ticket`, `der` module): a session written by
  `openssl s_client -sess_out` is resumed by OpenTLS and vice versa
  (`scripts/libssl-interop.sh`); byte-identical re-encoding.
  `SSL_SESSION_get_time`, `_get_timeout`, `_get_ticket_lifetime_hint`,
  `_has_ticket`. The server verification result is stored and restored by
  `SSL_get_verify_result` after resumption; a session whose connection is freed
  without sending `close_notify` is no longer offered
  (`SSL_SESSION_is_resumable` = 0, like `ssl_clear_bad_session`); after a
  resumption without a new ticket, the resumed session stays current.
- Key log: `SSL_CTX_set_keylog_callback` / `get` (`SSLKEYLOGFILE` lines:
  `CLIENT_RANDOM` in TLS 1.2, five secrets in TLS 1.3), disabled until the
  application sets a callback; the line is wiped after the call. Lines are
  identical to `s_server -keylogfile`'s.
- Intended deviations: `i2d_SSL_SESSION` of a session without a ticket fails
  (nothing to resume: no session-id cache); a decoded session without a ticket,
  with a suite outside the supported set, or TLS 1.2 without *Extended Master
  Secret* is refused (`d2i` returns `NULL`, reason `bad data` or
  `unsupported protocol` with explicit text); only the server certificate is
  kept (as in OpenSSL).

## libssl — TLS interface for an external QUIC stack (145 symbols)

Decision: decisions.md §1.21 (option "A", 2026-12-06).

- `SSL_set_quic_tls_cbs` (six required `OSSL_FUNC_SSL_QUIC_TLS_*` callbacks,
  before the handshake; minimum version set to TLS 1.3),
  `SSL_set_quic_tls_transport_params` (copied, at most 4096 bytes, usable in
  `got_transport_params`), `SSL_set_quic_tls_early_data_enabled` (server:
  tickets at 0xffffffff, anti-replay registry per `SSL_CTX`; client: only with
  an installed session that allows it, as in OpenSSL),
  `SSL_get_early_data_status`, `SSL_SESSION_get_max_early_data`. Built on the
  `tls-proto` QUIC mode.
- `SSL_do_handshake` and `SSL_read*` (post-handshake messages, never
  application data) call the callbacks **outside any borrow of the state**: the
  QUIC stack can call back into the API during `yield_secret`
  (`SSL_get_current_cipher`…). Guaranteed order: CRYPTO data of a level after
  that level's send secret and before the next one; server parameters before
  the client's 1-RTT secrets; received record copied and released immediately
  (`crypto_release_rcd`); partial send resumed, `SSL_ERROR_WANT_WRITE` if
  nothing is taken; fatal error alert delivered via `alert`. `SSL_write`
  refused.
- Differential (`libssl_quic_tls.c`, in-memory QUIC stack): order of secrets
  per direction, parameters before 1-RTT, level of received data, matching
  secrets, chunked sending, parameters set in `got_transport_params`, ALPN
  rejection (alert 120) and certificate rejection (alert 48), resumption and
  accepted 0-RTT.
- Intended deviations: the interleaving of receive and send secrets is not
  contractual (OpenSSL changes it depending on 0-RTT); a server accepting 0-RTT
  completes its handshake only at the client's `Finished` (OpenSSL returns 1
  after its flight and finishes in `SSL_read`); a refused 0-RTT still lets
  resumption proceed (RFC 8446 §4.2.10; OpenSSL redoes a full handshake).
  **Limitation**: packet protection stays with the QUIC stack;
  `libngtcp2_crypto_ossl` requires AES-ECB and bare ChaCha20 from libcrypto
  (header protection), which are refused (CLAUDE.md §0.2).

## libssl, lot 6e — TLS 1.3 early data (155 symbols)

- `SSL_write_early_data` (client), `SSL_read_early_data` (server,
  `SSL_READ_EARLY_DATA_SUCCESS` / `FINISH` / `ERROR`),
  `SSL_CTX_set_max_early_data` / `get`, `SSL_CTX_set_recv_max_early_data` /
  `get`, `SSL_set_max_early_data` / `get`, `SSL_set_recv_max_early_data` /
  `get`; `SSL_get_early_data_status`, `SSL_SESSION_get_max_early_data` (QUIC
  lot) also apply to TLS. Module `ssl/conn/early.rs`.
- As in OpenSSL, 0-RTT exists only on explicit application request, per
  connection: the client offers early data only via `SSL_write_early_data`
  before the handshake, with a session whose ticket allows it
  (`ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED` otherwise, `too much early data` beyond
  the ticket limit, nothing sent); the server advertises 0-RTT in its tickets
  as soon as `max_early_data` is non-zero (0 by default) but accepts it only on
  a connection opened by `SSL_read_early_data`: a server calling `SSL_accept`
  directly skips the data and the client sees it refused
  (`ServerConfig::with_early_data_refused` in `tls-proto`). A ticket serves
  0-RTT only once (`SSL_CTX` anti-replay registry).
- Differential (`libssl_early_data.c`): settings and inheritance, calls outside
  the expected state, 0-RTT accepted and read, replayed ticket (refused),
  server without `SSL_read_early_data` (refused), limit exceeded, server
  without 0-RTT.
- Intended deviations: no server sending before the client's `Finished`
  (`SSL_write_early_data` on the server, "0.5-RTT" to an unauthenticated
  client: explicit rejection); tickets advertise
  `min(max_early_data, recv_max_early_data)`; `SSL_READ_EARLY_DATA_FINISH` is
  returned at the end of the handshake (OpenSSL: at `EndOfEarlyData`, sent
  with the `Finished`); a replayed ticket keeps resumption without 0-RTT
  (OpenSSL redoes a full handshake).
- `SSL_CTX_set_allow_early_data_cb` / `SSL_set_allow_early_data_cb`
  (2026-12-15): asked once every other 0-RTT condition holds (ticket, suite,
  ALPN, freshness), as in OpenSSL; a veto keeps the resumption without 0-RTT
  (`libssl_early_data.c`).

## libssl, lot 6f — TLS 1.3 external PSKs (173 symbols)

- Session callbacks: `SSL_CTX_set_psk_use_session_callback` (client),
  `SSL_CTX_set_psk_find_session_callback` (server), and their `SSL_set_*`
  variants; application-built sessions: `SSL_SESSION_new`,
  `SSL_SESSION_set1_master_key`, `SSL_SESSION_set_cipher`,
  `SSL_SESSION_set_protocol_version`, `SSL_SESSION_set_max_early_data`,
  `SSL_CIPHER_find`. Legacy callbacks: `SSL_CTX_set_psk_client_callback`,
  `SSL_CTX_set_psk_server_callback` (and `SSL_set_*`), with SHA-256 as OpenSSL
  does in TLS 1.3. `SSL_get_psk_identity`, `SSL_get_psk_identity_hint`,
  `SSL_CTX_use_psk_identity_hint`, `SSL_use_psk_identity_hint`. Module
  `ssl/conn/psk.rs`, on `tls-proto` external PSKs (decisions.md §1.22:
  `psk_dhe_ke` only, so always with an ephemeral key exchange).
- Server without a certificate allowed if it has a PSK callback (fails if the
  client offers none); PSK selected: neither certificate nor
  `CertificateRequest`.
- Boundary: the session returned by a callback is taken over by the library
  and freed after reading; identity copied immediately and bounded (1024 bytes;
  256 for the legacy interface, no interior NUL); legacy-interface key in a
  wiped buffer, a returned length beyond the buffer is refused; session key
  under a per-session lock (sessions shared across threads). Server callbacks
  are called only once per identity and per handshake.
- Differential (`libssl_psk.c`, 39 lines): `SSL_CIPHER_find`, PSK session,
  hints, certificate-less server with SHA-256 and SHA-384, unknown identity,
  wrong key, server with a certificate that selects the PSK or falls back to
  the certificate, legacy callbacks, callback call counts. Policy
  (`policy_libssl_psk.c`): rejections below, returned identity, 0.5-RTT
  refused.
- Intended deviations: key outside 16–256 bytes, TLS 1.2 suite or version,
  0-RTT on an external PSK: rejection with explicit text
  (`passed invalid argument` on the session, `bad psk` during the handshake;
  OpenSSL accepts them); the server picks a suite compatible with the PSK
  (OpenSSL picks without looking, then discards it); `SSL_get_psk_identity`
  returns the selected identity in TLS 1.3 (OpenSSL: `NULL`); client callback
  called once (null `md`), PSK dropped without a new call after a
  `HelloRetryRequest` with another hash function; a server callback returning
  0 means unknown identity (OpenSSL: fatal error); the identity hint (TLS 1.2)
  is checked (at most 128 bytes) then ignored.

## libssl, lot 6g — ECH (198 symbols)

- `OSSL_ECHSTORE` store (`ssl/ech.rs`): `new`, `free`, `new_config` (server
  key, chosen HPKE suite, maximum name length), `write_pem` / `read_pem`
  (`openssl ech` format), `set1_key_and_read_pem` (X25519 or P-256 key from an
  `EVP_PKEY`), `read_echconfiglist` (binary or Base64 without whitespace),
  `get1_info` (OpenSSL-format description), `downselect`, `num_entries`,
  `num_keys`, `flush_keys`; `SSL_CTX_set1_echstore` / `get1`,
  `SSL_set1_echstore` / `get1` (copies, shared keys).
- Connection (`ssl/conn/ech.rs`): `SSL_set1_ech_config_list`,
  `SSL_ech_set1_server_names`, `SSL_ech_set1_outer_server_name`,
  `SSL_ech_set1_outer_alpn_protos` and `SSL_CTX_ech_set1_outer_alpn_protos`,
  `SSL_ech_get1_status` (statuses and inner / outer names on both sides),
  `SSL_ech_get1_retry_config`, `SSL_ech_set1_grease_suite`,
  `SSL_ech_set_grease_type`; `SSL_OP_ECH_GREASE`. ECH rejected by the server:
  `ech required` (424) on the client.
- Security: retry configurations returned only if the public-name certificate
  is verified; inputs bounded (64 KiB); keys wiped on the last reference.
- Differential (`libssl_ech.c`, 79 lines; identifier and public key masked):
  store, PEM, lists, selection, flush, contexts, ECH accepted, client without
  ECH, wrong configuration with retry, GREASE. Policy: `policy_libssl_ech.c`.
- Intended deviations: P-384, P-521 and X448 KEMs refused (bounded HPKE,
  decisions.md §1.20); forced or absent outer name and distinct outer ALPN
  refused (the `ClientHelloOuter` carries the configuration's public name and
  the connection's ALPN); GREASE client: retry configurations ignored as the
  RFC requires (§6.2; OpenSSL keeps them, status `GREASE_ECH`); GREASE suite
  and type have no effect; no `SSL_ech_set_callback` (`tls-proto` reports
  the ECH outcome only through the connection status, read by
  `SSL_ech_get1_status`; a callback would need a server-side hook in
  `tls-proto`).

## libssl, lot 6h — DTLS (204 symbols; 2 more in libcrypto, 871 total)

- `DTLS_method`, `DTLS_client_method`, `DTLS_server_method`, `SSL_is_dtls`,
  `DTLS_get_data_mtu`, `DTLS_set_timer_cb` (no effect); `SSL_ctrl`:
  `DTLSv1_get_timeout`, `DTLSv1_handle_timeout`, `SSL_set_mtu`,
  `DTLS_set_link_mtu`, `DTLS_get_link_min_mtu`. libcrypto: `BIO_s_dgram_pair`,
  `BIO_new_bio_dgram_pair` (in-memory datagram pair, queue bounded to 1 MiB per
  direction). Module `ssl/conn/dtls.rs`, on `tls_proto::dtls`.
- Versions: DTLS 1.3 by default; hardened DTLS 1.2 only on explicit request
  (`DTLS1_2_VERSION` bound); DTLS 1.0 and TLS versions refused as bounds of a
  DTLS context (and vice versa), with explicit text. A server allowing both
  versions creates its connection on the first datagram, in the `ClientHello`
  version (`tls_proto::dtls::client_hello_version`).
- Same verification as TLS (`X509_STORE`, callback, expected name) via the
  suspended operations of `DtlsConnection`; *cookie* always requested
  (anti-amplification); an expired timeout is handled on the way through
  `SSL_read` / `SSL_do_handshake`.
- Differential (`libssl_dtls.c`, 26 lines, DTLS 1.2): methods, bounds, verified
  handshake, data (partial read, `peek`), timers, server's first flight lost
  then retransmitted, ALPN, resumption, shutdown. Policy
  (`policy_libssl_dtls.c`): DTLS 1.3 by default, 1.2 + 1.3 server, bound
  rejections.
- Intended deviations: client allowing both versions: DTLS 1.3 only (no
  fallback); MTU from `SSL_set_mtu` (1200 by default), not queried from the
  BIO; `DTLS_set_timer_cb` has no effect (1 s doubled up to 60 s); no 0-RTT,
  ECH or renegotiation in DTLS; the datagram pair truncates a datagram too
  long for the buffer (OpenSSL behaves differently here).

## libssl, lot 6i — suite order, signatures, OCSP stapling (206 symbols)

- Suite order: the client's by default, the server's with
  `SSL_OP_CIPHER_SERVER_PREFERENCE`, as in OpenSSL
  (`ServerConfig::with_client_suite_order` in `tls-proto`); an external PSK
  always imposes its hash function.
- Signatures: `SSL_get_peer_signature_type_nid`, `SSL_get_signature_type_nid`,
  `SSL_get_peer_signature_nid` and `SSL_get_signature_nid` (`SSL_ctrl`);
  schemes recorded by `tls-proto` (`peer_signature_scheme`,
  `local_signature_scheme`).
- OCSP stapling: `SSL_set_tlsext_status_type` / `get` (connection and context),
  `SSL_CTX_set_tlsext_status_cb` / `arg` / `get`,
  `SSL_set_tlsext_status_ocsp_resp`, `SSL_get_tlsext_status_ocsp_resp`.
  Server: callback called only if the client requests stapling
  (`OcspResponder` in `tls-proto`); `SSL_get_certificate` returns the served
  certificate there. Client: callback called after chain verification,
  **outside the state borrow** (it can read the peer certificate); 0 →
  `invalid status response` (alert `bad_certificate_status_response`),
  negative → `ocsp callback failure`. Response bounded to 64 KiB;
  buffer handed over by the application is freed.
- Differential (`libssl_status.c`, 57 lines, TLS 1.3 and 1.2): suite order,
  signature NIDs, callbacks on both sides, `NOACK`, rejection and client
  callback error. Policy (`policy_libssl_status.c`): stapled response read by
  the client callback.
- Intended deviation: the response set by the server callback is stapled as is
  (uninterpreted, like `tls-proto`'s fixed response); OpenSSL 4.0 staples only
  a response it can tie to the certificate.
- Intended deviation (2026-12-22): must-staple (RFC 7633) is enforced for a
  client that requested stapling: a server certificate whose TLS Feature
  extension lists `status_request` and comes without a stapled response fails
  the handshake (`bad_certificate_status_response`, reason
  `invalid status response`, 328); OpenSSL 4.0.4 completes it. Policy test
  `policy_libssl_must_staple.c` (TLS 1.3 and 1.2: no request, no response
  with and without a callback, response accepted and refused by the callback).
  Any `bad_certificate_status_response` raised by `tls-proto` now maps to that
  reason (it was `internal error`).

## libssl, lot 6j — `SSL_CONF` and signature scheme lists (219 symbols)

- `SSL_CONF_CTX_new` / `free`, `set_flags` / `clear_flags`, `set1_prefix`,
  `set_ssl_ctx` / `set_ssl`, `SSL_CONF_cmd`, `SSL_CONF_cmd_argv`,
  `SSL_CONF_cmd_value_type`, `SSL_CONF_CTX_finish` (module `ssl/conf.rs`):
  OpenSSL's tables (file and command-line commands, valueless options,
  `Options`, `Protocol`, `VerifyMode`), same return codes, same restrictions by
  role and by `SSL_CONF_FLAG_CERTIFICATE`, prefix, `SHOW_ERRORS`. Commands go
  through the same paths as the dedicated functions (identical policy).
- `SSL_CTX_set1_sigalgs_list` / `SSL_set1_sigalgs_list` (and the client
  variant `SSL_CTX_set1_client_sigalgs_list`, since 2026-12-16 the schemes
  of the server's `CertificateRequest`, failing that the general list, as in
  OpenSSL; a client key without a listed scheme sends no certificate): IANA names or `ALGO+DIGEST`; schemes outside the supported
  set ignored; applied to the schemes offered by the client and, since
  2026-12-15, to the local signature (server `CertificateVerify`, client
  authentication): a key without a listed scheme fails the handshake, as in
  OpenSSL (`libssl_sigalgs.c`).
- Differential (`libssl_conf.c`, 88 lines). Policy (`policy_libssl_conf.c`).
- Intended deviations: `MinProtocol TLSv1` and other out-of-policy bounds
  refused (0); `DHParameters`, `ServerInfoFile`, URI stores (`*CAStore`),
  `SSL_config` / `SSL_CTX_config` (`conf` module removed) refused with text;
  `RecordPadding`, `*CAPath` outside verification and CA names
  (`RequestCAFile`, `ClientCAFile`, file checked) have no effect;
  `ChainCAFile` adds the certificates to the sent chain; `VerifyCAFile` /
  `VerifyCAPath` load the context store (context only).

## libssl, lot 6k — DTLS over UDP sockets (222 symbols; 14 more in libcrypto, 885 total)

- libcrypto: `BIO_s_datagram`, `BIO_new_dgram` (`recvfrom` read that records
  the peer, `sendto` write to it, or `send` once connected), controls
  `BIO_ctrl_dgram_connect`, `BIO_ctrl_set_connected`, `BIO_dgram_set_peer` /
  `get_peer` (only the relevant `struct sockaddr` is written),
  `SO_RCVTIMEO` / `SO_SNDTIMEO` timeouts, set MTU, fallback MTU and overhead;
  `BIO_dgram_non_fatal_error`; `BIO_ADDR_new` / `free` / `clear` / `family` /
  `rawport` / `rawaddress` / `rawmake` / `copy` / `dup` / `hostname_string` /
  `service_string` (module `bio_addr.rs`, IPv4 and IPv6, in `struct sockaddr`
  layout like OpenSSL's union).
- libssl: `DTLSv1_listen` (0 until a `ClientHello` with a valid *cookie*
  arrives, 1 with the client address; stateless *cookie* via
  `HelloVerifyRequest` in DTLS 1.2, `HelloRetryRequest` in DTLS 1.3;
  `DtlsConnection::hello_accepted` in `tls-proto`),
  `SSL_CTX_set_cookie_generate_cb` / `verify_cb`.
- Differential (`libssl_dtls_udp.c`, 26 lines, DTLS 1.2 over loopback):
  addresses, datagram BIO, listening with *cookie*, handshake, data.
- Intended deviations: host strings always numeric (no blocking name
  resolution, CLAUDE.md §0.1); *cookies* computed by `tls-proto` (HMAC-SHA-256
  under a per-connection key), application callbacks accepted with no effect;
  MTU not queried from the kernel (`BIO_dgram_query_mtu`: 0); in DTLS 1.3,
  listening keeps the state of the first `ClientHello` until its second one
  (an ordinary `HelloRetryRequest`), one client at a time.

**`SSL_CTX_set_tlsext_ticket_key_evp_cb`**: provided since the v1 targets
(nginx `ssl_session_ticket_key`); see "Ticket keys" in the v1 targets table
and decisions.md §1.29 for the AEAD ticket format (tickets are not
interchangeable with OpenSSL servers).

**Outside these lots (later).** `BIO_s_connect` (blocking connection,
CLAUDE.md §0.1), info callback events other than start and done, QUIC transport
(out of scope).

## libssl — client authentication (mTLS) (232 symbols)

**Provided (2026-12-15).** `SSL_CTX_set_client_cert_cb` / `get_client_cert_cb`,
`SSL_CTX_set_default_passwd_cb(_userdata)` and their getters (encrypted PEM
private keys in `SSL_CTX_use_PrivateKey_file`), `SSL_CTX_set_client_CA_list`
/ `SSL_CTX_get_client_CA_list` / `SSL_get_client_CA_list`,
`SSL_load_client_CA_file`. The server side (`SSL_VERIFY_PEER |
SSL_VERIFY_FAIL_IF_NO_PEER_CERT`) existed since lot 6a. Checked by
`libssl_mtls.c` (both ends in one process) and `scripts/libssl-interop.sh`
(program client against `openssl s_server -Verify`, program server against
`openssl s_client -cert`, with and without a client certificate, TLS 1.3
and 1.2).

**Intended deviations.**
- The client certificate callback is called on the server's
  `CertificateRequest`, as in OpenSSL (since 2026-12-16; it was called when
  the connection started before), and `SSL_get_client_CA_list` already
  returns the names received inside it. A negative return (suspend,
  `SSL_ERROR_WANT_X509_LOOKUP`) means "no certificate": the handshake is not
  suspended.
- The client CA list is sent in the `CertificateRequest`
  (`certificate_authorities` extension in TLS 1.3, field in TLS 1.2) when
  the server requests a certificate; on the client side,
  `SSL_get_client_CA_list` returns the names received (owned by the
  connection), like OpenSSL (`libssl_mtls.c`, interop `mtls_server`).

## System programs (`scripts/system-integration.sh`) (2026-12-18)

Real system programs run against `target/opentls` (`LD_LIBRARY_PATH`,
`LD_BIND_NOW=1`) on 127.0.0.1: curl, Python's `ssl` / `hashlib`, the
`openssl` CLI as clients and servers against the system `openssl s_server` /
`s_client`, curl and a Python HTTPS server; rsync, sqlcipher. `--lib system`
runs the same cases with the system OpenSSL (baseline, all `ok`).

**Current state: every v1 target program of decisions.md §1.28 loads and
passes its cases.** Last recorded full run, 2026-12-22: 103 cases ok,
0 failures (nginx, lighttpd, Apache httpd, curl, Python `ssl` / `hashlib`,
wget, git, rsync, `sha256sum`, ldapsearch; sqlcipher loads and its CBC
encryption is refused, as intended). The missing symbols were added by the
"v1 targets" sections below. Only the `openssl` CLI does not load: it is not
a target.

Fedora links its programs with `BIND_NOW`: a program loads only if every
OpenSSL symbol imported by it **and by its libraries** is exported. A program
that does not load is reported `GAP` with the missing symbols (`--strict`
makes it a failure).

**Historical**, state on 2026-12-18, before the "v1 targets" work:

| Program | Loads | Missing exports (program / its libraries) |
|---|---|---|
| Python `_hashlib` (hashlib, hmac, pbkdf2) | yes (since 2026-12-18) | — |
| rsync, sqlcipher | yes | — |
| Python `_ssl` (`import ssl`, urllib HTTPS) | no | 51 (`GENERAL_NAME_*`, `X509_get_ext_d2i`, `SSL_CIPHER_get_*_nid`, post-handshake auth, `SSL_*_msg_callback`, `X509_OBJECT_*`, `X509_get_default_cert_*`…) |
| curl, git-remote-https (libcurl) | no | libcurl 79, libldap 30, libssh 47, libfido2 37, libk5crypto 5 |
| `openssl` CLI | no | 1,045 |
| ldapsearch, coreutils `sha256sum` (`SHA256_Init`…) | no | 30, 3 |
| wget2 / wget | no (libunbound: 12) | TLS is done with GnuTLS anyway (loads since 2026-12-22, see "v1 targets: wget") |

Added for this integration: `EVP_MD_do_all_provided` (lists the 8 provided
digests of the active set), `EVP_default_properties_is_fips_enabled` (0: no
FIPS provider) and `EVP_PBE_scrypt` (exported but refused, below).

Behaviour observed on 2026-12-18 with the programs that loaded then (SHA-1
has since become usable as a plain digest, see "SHA-1 plain digest"):
- Python `hashlib` / `hmac` / `pbkdf2_hmac`: SHA-2, SHA-3, SHAKE, HMAC and
  PBKDF2-HMAC-SHA-256 values identical to the system OpenSSL. `_hashlib`
  refuses MD5, SHA-1, SHA-224, SHA3-224 and BLAKE2 (policy); Python then uses
  its own built-in implementations for them (outside OpenTLS's control).
  `pbkdf2_hmac("sha1")` and `hashlib.scrypt` raise (policy).
- sqlcipher: refused (`EVP_CipherInit_ex` with AES-256-CBC, reserved for
  PBES2, see lot 5); the program reports "out of memory", its own mapping of
  the failure. Nothing is written in clear.
- rsync: works (default checksum xxHash; SHA-1 disappears from its checksum
  list, MD4 / MD5 come from its built-in code).

## Security-policy rejections

A prohibited algorithm (CLAUDE.md §0.2, decisions.md §1.9, §1.11, §1.12) is
**refused**: `NULL` or 0 depending on the function. The error raised is the one
OpenSSL uses for an unavailable algorithm, so a caller that handles "algorithm
absent" behaves correctly. It also carries an explicit text naming the
requested algorithm, the rule family and the reason:

```
error:0308010C:digital envelope routines::unsupported
  -> SHA3-224 (SHA-224 / truncated SHA-2 / SHA3-224 / Keccak / cSHAKE / BLAKE2) is prohibited
     by the OpenTLS security policy: hash function removed from OpenTLS (out of scope);
     use SHA-256/384/512, SHA3-256/384/512 or SHAKE128/256
```

`EVP_PBE_scrypt` (scrypt removed, §1.12) is exported so that programs
referencing it load (Python's `_hashlib`), and refuses both the parameter
check (`key` null) and the derivation with this policy text
(`policy_scrypt.c`).

An algorithm OpenSSL knows that is outside the supported set without being
prohibited (`WHIRLPOOL`, `NULL`) gets the same code with the text
"`… is not provided by OpenTLS (outside the supported algorithm set)`". A name
unknown to both gets exactly OpenSSL's text
("`Global default library context, Algorithm (FOO : 0), Properties (<null>)`").

Constructors of refused algorithms (`EVP_md5`, …) remain exported, so a program
that references them loads and then gets a readable error instead of failing at
load time on a missing symbol. They return an unusable object rather than
`NULL`: `NULL` means "no encryption" for PEM key writers (ciphers, lot 5), which
would then write the key in plaintext, and "default digest" for
`EVP_DigestSignInit`, `X509_sign`… (digests, lot 8a), which would then sign with
SHA-256 without failing.

## Intended deviations (non-contractual or safer)

| Point | OpenSSL 4.0.3 | OpenTLS |
|---|---|---|
| `OpenSSL_version(OPENSSL_VERSION)` | `OpenSSL 4.0.4 1 Dec 2026` | `OpenTLS 0.1.0 (OpenSSL 4.0.4 compatible)`: logs do not confuse the two libraries; `OpenSSL_version_num()` is still `0x40000040` |
| `ERR_TXT_MALLOCED` alone (reused ring slot, empty text) | depends on internal error traffic | same, with different internal traffic: only `ERR_TXT_STRING` is contractual |
| Internal function shown by `ERR_print_errors` | `inner_evp_generic_fetch`, … | same names when known, otherwise the API name |
| `EVP_MD_get_type(NULL)`, `EVP_MD_get0_name(NULL)` | dereferences `NULL` (crash) | 0 / `NULL`; a foreign `EVP_MD` pointer is refused without being read |
| `ERR_error_string(e, NULL)`, `HMAC(…, md = NULL, …)` | global static buffer (not thread-safe) | thread-local buffer |
| `RAND_seed`, `RAND_add` | mixed into the DRBG | no effect: the DRBG is fed by `getrandom` and reseeds itself, `fork` included |
| `EVP_MD_free`, `EVP_MD_up_ref` | reference counter | no effect (static objects) |
| Oversized XOF output | bounded by memory | refused beyond 256 MiB per call (`invalid length`) |
| `SSL_export_keying_material` output in TLS 1.2 | any length | refused beyond 12,240 bytes (255 × 48, the TLS 1.3 HKDF bound that OpenSSL also applies in TLS 1.3) with OpenSSL's TLS 1.3 error (`internal error`); the temporary buffer is wiped (`policy_libssl_export.c`) |
| GREASE (RFC 8701) in the client `ClientHello` | not sent (OpenSSL has no GREASE) | always sent by every OpenTLS client (TLS 1.3, TLS 1.2, DTLS, QUIC): one reserved cipher suite, group (with a one-byte key share in the first `ClientHello`), signature scheme, version, PSK mode and two extensions, drawn per connection, unchanged after a `HelloRetryRequest`; never ALPN. Servers that ignore unknown values (RFC 8446 §4.1.2, all current stacks) are unaffected; a server receiving an OpenTLS `ClientHello` through `SSL_client_hello_get*` sees the GREASE values as Chrome's are seen. No switch (no new API, user decision 2026-12-22); details in `docs/specs/tls-proto.md` §1.4 |
| Must-staple (RFC 7633): server certificate with the TLS Feature extension `status_request`, client that called `SSL_set_tlsext_status_type(TLSEXT_STATUSTYPE_ocsp)`, no stapled response | handshake completes (OpenSSL 4.0.4 does not enforce the TLS Feature extension; the status callback, if any, is called with no response) | handshake fails before the status callback: alert `bad_certificate_status_response`, `SSL_R_INVALID_STATUS_RESPONSE` (`invalid status response`), whatever the verify mode (`SSL_VERIFY_NONE` included) and with or without a status callback. A stapled response still goes to the application's callback, which decides as in OpenSSL; a client that did not request stapling is unaffected (RFC 7633 §4.3.3); `status_request_v2` (never offered) binds nothing (`policy_libssl_must_staple.c`) |
| Session resumption after the trust store changed (`X509_STORE_add_cert`, `X509_STORE_load_file` / `_path` / `_locations` on the context's store) | resumed | not resumed (full handshake): each store carries a trust generation, renewed on every change and recorded in the session; a session verified under another generation is not resumed, on the client side and on the server side with client authentication (decisions.md §1.22, `policy_libssl_trustgen.c`) |

## Still not exported (checked in the source on 2026-12-30)

- Ciphers: `EVP_CIPHER_do_all*`, ASN.1 parameters
  (`EVP_CIPHER_param_to_asn1`…), pipelines.
- `EVP_PKEY_CTX_get_rsa_pss_saltlen`; `OBJ_NAME_*`.
- X.509: `X509V3_EXT_i2d`, `X509_STORE_set_default_paths`, CRL building and
  signing, OCSP response signing.
- BIO: `BIO_f_buffer`, `BIO_f_md`, `BIO_s_connect` / `BIO_s_accept`,
  `BUF_MEM_*`; PEM / DER:
  `PEM_write_bio_Parameters`, `PEM_read_bio_RSAPrivateKey`, `PKCS8_*`.

Functions first left out and added by the "v1 targets" sections below:
`EVP_Cipher`, `OBJ_create` (refused for a new object), `X509_get_ext_d2i`,
`X509_get0_extensions`, `X509_get_X509_PUBKEY`, `X509_LOOKUP_*`, `BIO_f_base64`,
`BIO_push`, `BIO_meth_*`, `PEM_read_bio_Parameters`, `PEM_read_PrivateKey`.

## v1 targets: TLS 1.3 post-handshake authentication (2026-12-21)

Decision: `docs/specs/decisions.md` §1.28 (TLS 1.3 only; neither TLS 1.2,
where renegotiation stays forbidden, nor DTLS, nor QUIC). Protocol in
`tls-proto` (`client/pha.rs`, `server/pha.rs`), C layer in
`crates/compat-openssl/src/ssl/conn/pha.rs`. Users: Apache httpd `mod_ssl`
(per-directory `SSLVerifyClient`), Python `ssl`
(`SSLContext.post_handshake_auth`, `SSLSocket.verify_client_post_handshake`).

Implemented (3 symbols):

- `SSL_CTX_set_post_handshake_auth(ctx, val)`,
  `SSL_set_post_handshake_auth(s, val)`: client offers the
  `post_handshake_auth` extension in TLS 1.3 (read when the `ClientHello` is
  built; no effect on a server). A request is then answered while reading
  (`SSL_read`, `SSL_peek`...) with the certificate of
  `SSL_use_certificate` / `SSL_CTX_use_certificate*` or of
  `SSL_CTX_set_client_cert_cb` (called on the first request only: as
  OpenSSL, the certificate it returns is kept for the connection's later
  requests); empty `Certificate` if none fits. The answer is flushed by the
  same call.
- `SSL_verify_client_post_handshake(s)`: OpenSSL's error cases in its order,
  `SSL_R_WRONG_SSL_VERSION` (not TLS 1.3, handshake not done),
  `SSL_R_NOT_SERVER`, `SSL_R_STILL_IN_INIT`,
  `SSL_R_EXTENSION_NOT_RECEIVED`, `SSL_R_STILL_IN_INIT` (request queued but
  not sent yet, as OpenSSL "in init") / `SSL_R_REQUEST_SENT` (answer
  awaited), `SSL_R_INVALID_CONFIG` (`SSL_VERIFY_PEER` unset, or
  `SSL_VERIFY_CLIENT_ONCE` after a first `CertificateRequest`). On success
  the request is queued and leaves at the next `SSL_do_handshake`,
  `SSL_write` or `SSL_read`. The verify mode and CA names are read at request
  time (mod_ssl calls `SSL_set_verify` just before). The answer is verified
  like the in-handshake chain (context store, verify callback,
  `SSL_get_verify_result`, error `SSL_R_CERTIFICATE_VERIFY_FAILED` and alert
  in `SSL_VERIFY_PEER` mode); `SSL_VERIFY_FAIL_IF_NO_PEER_CERT` turns an
  empty answer into `SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE` and a
  `certificate_required` alert. `SSL_get0_peer_certificate`,
  `SSL_get1_peer_certificate` and `SSL_get_peer_cert_chain` show the new
  chain once the answer is complete (never a chain that failed).
- `SSL_VERIFY_POST_HANDSHAKE` (`SSL_CTX_set_verify` / `SSL_set_verify`):
  no `CertificateRequest` during a TLS 1.3 handshake (TLS 1.2 still
  requests it, as OpenSSL).
- Zero-length `SSL_read` / `SSL_peek` on a server waiting for an answer
  processes it before returning 0 (mod_ssl's `SSL_peek(ssl, buf, 0)` after
  `SSL_do_handshake`); without a pending request it still returns 0 at once.

Deviations from OpenSSL:

- The request is built at `SSL_verify_client_post_handshake` time, not at
  the next `SSL_do_handshake`; `SSL_in_init` stays 0 in between (the error
  reason seen by a second call is the same).
- After an empty answer, `SSL_get_peer_cert_chain` returns `NULL` (OpenSSL:
  an empty stack).
- (Aligned with OpenSSL since decisions.md §1.29: after a complete
  answer the server sends `SSL_CTX_set_num_tickets` new tickets, one after
  a resumed handshake, whose session carries the client certificate; see
  `libssl_v1w8_pha_ticket.c`.)
- The client answers at most 64 requests per connection (anti-DoS) and
  refuses an empty or reused `certificate_request_context`
  (`illegal_parameter`), as RFC 8446 §4.3.2 requires.

Tests: `crates/compat-openssl/tests/diff/libssl_v1w2_pha.c` (identical
output with the system OpenSSL 4.0: error cases, request / answer with data
both ways, two successive requests, `SSL_VERIFY_CLIENT_ONCE`, client without
certificate (optional, required), client certificate callback, untrusted
client certificate, TLS 1.2); `tls-proto` tests listed in
`docs/specs/tls-proto.md` §1.4, interoperability with `openssl s_server` /
`s_client -enable_pha`.

## v1 targets: X.509 extensions, store lookups and OCSP requests (2026-12-21)

64 libcrypto symbols for the v1 target programs (Python `ssl`, curl,
nginx, Apache mod_ssl, lighttpd). Parsing, encoding and printing live in
`pki-x509` (`display::ext_print` / `asn1_string_print_ex`,
`extension::tls_features` / `display_text`, `GeneralName::to_der`,
`ocsp::RequestBuilder::build_with_extensions`, `ocsp::response_create`,
`TrustStore::by_subject_name`); `compat-openssl` only translates
(`asn1_print.rs`, `x509v3_ext.rs`, `x509_lookup.rs`, `x509_more.rs`,
`ocsp_req.rs`). Tests: `libcrypto_v1w4_x509v3.c` (209 lines, identical to
OpenSSL 4.0) and `policy_v1w4_x509v3.c`.

### Implemented

| Area | Symbols | Notes |
|---|---|---|
| Typed extensions | `X509_get_ext_d2i`, `X509V3_EXT_d2i`, `GENERAL_NAME_free`, `GENERAL_NAMES_free`, `AUTHORITY_INFO_ACCESS_free`, `CRL_DIST_POINTS_free`, `BASIC_CONSTRAINTS_free` | public OpenSSL structures reproduced in `#[repr(C)]` (`GENERAL_NAME`, `OTHERNAME`, `BASIC_CONSTRAINTS`, `ACCESS_DESCRIPTION`, `DIST_POINT`, `DIST_POINT_NAME`): Python and curl read their fields directly. Typed forms: subject / issuer alternative names, certificate issuer (GENERAL_NAMES), basic constraints, AIA / SIA, CRL distribution points / freshest CRL, subject key identifier, key usage, extended key usage, TLS feature. `crit` / `idx` follow OpenSSL (-1 absent, -2 duplicated) |
| Printing | `X509V3_EXT_print`, `GENERAL_NAME_print`, `ASN1_STRING_print`, `ASN1_STRING_print_ex`, `ASN1_GENERALIZEDTIME_print`, `i2a_ASN1_INTEGER`, `i2a_ASN1_OBJECT` | same text as OpenSSL (`openssl x509 -text`), TLS feature included |
| X.509 accessors | `X509_get0_extensions`, `X509_get_X509_PUBKEY`, `i2d_X509_PUBKEY`, `X509_PUBKEY_get0_param`, `X509_NAME_get0_der`, `X509_NAME_digest`, `X509_subject_name_hash`, `X509_get_signature_info`, `X509_check_certificate_times`, `X509_chain_up_ref`, `X509_add_cert`, `X509_get_ex_data`, `X509_set_ex_data`, `d2i_X509_AUX`, `X509_get1_ocsp`, `X509_email_free`, `X509V3_add_standard_extensions` | extension stack and `X509_PUBKEY` cached in the certificate (stable pointers, rebuilt after a change); signature information with OpenSSL's security bits (RSA-PSS from its parameters, Ed25519 128, Ed448 224) and `X509_SIG_INFO_TLS` |
| ASN.1 I/O | `ASN1_d2i_bio`, `ASN1_i2d_bio`, `d2i_DISPLAYTEXT`, `a2i_IPADDRESS` | `ASN1_d2i_bio` reads one DER element (bounded); `a2i_IPADDRESS` gives NULL without an error for a non-address, as OpenSSL |
| Store and lookups | `X509_LOOKUP_file`, `X509_LOOKUP_hash_dir`, `X509_STORE_add_lookup`, `X509_LOOKUP_ctrl`, `X509_load_crl_file`, `X509_STORE_get1_objects`, `X509_OBJECT_free`, `X509_OBJECT_get_type`, `X509_OBJECT_get0_X509`, `X509_STORE_CTX_get1_issuer`, `X509_STORE_CTX_get0_current_issuer`, `X509_VERIFY_PARAM_get_hostflags`, `X509_VERIFY_PARAM_set1_ip`, `X509_get_default_cert_file` / `_dir` / `_file_env` / `_dir_env` | lookups feed the store's `pki-x509` trust store (files at once, hashed directories on demand); objects sorted as OpenSSL (certificates, then CRLs, by name); the current issuer is available inside the verification callback |
| OCSP | `OCSP_REQUEST_new`, `OCSP_REQUEST_free`, `OCSP_request_add0_id`, `OCSP_request_add1_nonce`, `OCSP_REQUEST_add_ext`, `i2d_OCSP_REQUEST`, `OCSP_CERTID_dup`, `OCSP_id_get0_info`, `OCSP_check_nonce`, `OCSP_RESPONSE_new`, `OCSP_response_create` | request DER byte-identical to `openssl ocsp -reqout`; a second nonce replaces the first (`X509V3_ADD_REPLACE`); the CertID hash is the one chosen by `OCSP_cert_to_id` (SHA-1 by default, the identifier exception of decisions.md §1.11) |

The build script now also exports the `i2a_` / `a2i_` prefixes
(`scripts/build-libcrypto.sh`).

### Refused (`policy_v1w4_x509v3.c`)

| Call | OpenSSL | OpenTLS |
|---|---|---|
| ~~`X509_NAME_digest(…, EVP_sha1(), …)`~~ | SHA-1 digest | accepted since decisions.md §1.29 (see "v1 targets: SHA-1 plain digest") |
| `OBJ_create` of a new object (mod_ssl `id-on-dnsSRV` on older OpenSSL) | registers a NID | 0, `ERR_R_UNSUPPORTED` ("object registration is not provided by OpenTLS (static OpenSSL 4.0 object table)"); an existing name or OID gives `OBJ_R_OID_EXISTS` as OpenSSL (`id-on-dnsSRV` is already NID 1210) |

### Deviations

- `X509_get_ext_d2i` / `X509V3_EXT_d2i` give NULL (no error) for the
  extension types without a typed form here:
  certificate policies, policy mappings / constraints, name constraints,
  Netscape extensions, CRL / OCSP extensions. None of the target programs
  reads them through these functions.
- `DIST_POINT_NAME` with a relative name: `name.relativename` is NULL;
  `EDIPARTYNAME` fields are NULL; `DIST_POINT.dp_reasons` is 0.
- `X509V3_EXT_print` with `X509V3_EXT_PARSE_UNKNOWN` / `_DUMP_UNKNOWN` on
  an extension without a printer returns 0 without output (OpenSSL dumps
  the ASN.1); `X509V3_EXT_ERROR_UNKNOWN` prints `<Not Supported>` (OpenSSL
  first dumps the value) and `<Parse Error>` as OpenSSL.
- `d2i_X509_AUX` skips the trust / alias auxiliary data (`X509_AUX`): the
  certificate is returned without it.
- `X509_get_ex_new_index` callbacks (`new_func` / `dup_func`) are not
  called; `free_func` follows the existing ex_data module.
- Default paths are Fedora's (`/etc/pki/tls/cert.pem`,
  `/etc/pki/tls/certs`), as the system OpenSSL build; `X509_LOOKUP_ctrl`
  with `X509_FILETYPE_DEFAULT` honours `SSL_CERT_FILE` / `SSL_CERT_DIR`.
- `OCSP_RESPONSE_new` gives an empty response (`OCSP_response_status` -1,
  not encodable until filled), as OpenSSL.

## v1 targets: BIO methods, UI, OSSL_STORE, providers, OSSL_PARAM_BLD, PEM extras (2026-12-21)

83 libcrypto symbols for libcurl, Apache `mod_ssl`, lighttpd, nginx and
Python. Differential programs: `libcrypto_v1w3_bio.c`,
`libssl_v1w3_custombio.c`, `libcrypto_v1w3_ui.c`, `libcrypto_v1w3_store.c`,
`libcrypto_v1w3_params.c`, `libcrypto_v1w3_pem.c`; refusals:
`policy_v1w3_refusals.c`.

### Implemented

| Group | Symbols | Notes |
|---|---|---|
| BIO methods (`bio/meth.rs`) | `BIO_meth_new`, `BIO_meth_free`, `BIO_meth_set_{write,read,puts,gets,ctrl,create,destroy}`, `BIO_set_data`, `BIO_get_data`, `BIO_set_init`, `BIO_set_shutdown`, `BIO_get_shutdown`, `BIO_set_callback_ex`, `BIO_set_callback_arg`, `BIO_get_callback_arg`, `BIO_push` | `bio_lib.c` semantics: `callback_ex` before / after (`BIO_CB_RETURN`, `processed`), -2 + `unsupported method` without a callback, `uninitialized` when `init` is 0, a method without `create` gives an initialised BIO, a failing `create` gives NULL + `ERR_R_INIT_FAIL`, `BIO_free_all` stops at a shared BIO. libssl reads / writes through such BIOs (`SSL_set_bio`) and honours their retry flags |
| Filter | `BIO_f_base64` | encode / decode (constant-time Base64 of `formats-store`), 64-column lines or `BIO_FLAGS_BASE64_NO_NL`, `BIO_flush` writes the remainder |
| UI (`ui.rs`) | `UI_create_method`, `UI_destroy_method`, `UI_method_{set,get}_{opener,writer,reader,closer}`, `UI_OpenSSL`, `UI_null`, `UI_get_default_method`, `UI_set_default_method`, `UI_get0_user_data`, `UI_get0_output_string`, `UI_get_string_type`, `UI_get_input_flags`, `UI_get_result_maxsize`, `UI_set_result`, `UI_UTIL_wrap_read_pem_callback`, `EVP_read_pw_string` | `UI_process` order and return values (reader -1: cancelled); `UI_OpenSSL` reads `/dev/tty` (fallback stdin / stderr) with echo off; results in wiped buffers; `EVP_read_pw_string` verification compared in constant time |
| OSSL_STORE (`store.rs`) | `OSSL_STORE_open`, `OSSL_STORE_open_ex`, `OSSL_STORE_expect`, `OSSL_STORE_load`, `OSSL_STORE_eof`, `OSSL_STORE_close`, `OSSL_STORE_INFO_{get_type,free,get1_CERT,get1_PKEY,get1_PUBKEY}` | `file:` URIs (`file:p`, `file:///p`, `file://localhost/p`) and plain paths; PEM (several objects) or DER; certificates, CRLs, private keys (PBES2 PKCS#8 through the UI method), public keys; decoding by `formats-store` / `pki-x509`. Same sequence as OpenSSL (a final NULL load before `eof`), same errors for a wrong / missing passphrase and for skipped objects under `OSSL_STORE_expect` |
| Providers (`provider.rs`) | `OSSL_PROVIDER_load`, `_try_load`, `_unload`, `_available`, `OSSL_LIB_CTX_new`, `_free`, `_load_config`, `OPENSSL_INIT_new`, `_free`, `_set_config_appname` | `default` and `base` only (bookkeeping: availability, fallback disabled by an explicit load, as OpenSSL); `OSSL_LIB_CTX_load_config(NULL)` and existing files: 1, nothing applied (conf removed, decisions.md §1.12); a missing file: OpenSSL's three errors |
| OSSL_PARAM (`params/bld.rs`) | `OSSL_PARAM_BLD_new`, `_free`, `_push_BN`, `_push_utf8_string`, `_push_octet_string`, `_to_param`, `OSSL_PARAM_free`, `_locate`, `_locate_const`, `_merge`, `_get_BN`, `_get_octet_string_ptr` | one block per array, wiped by `OSSL_PARAM_free` (`OSSL_PARAM_ALLOCATED_END` terminator); negative BIGNUMs as signed integers; merge sorted case-insensitively, the second list wins |
| PEM (`pem_info.rs`) | `PEM_X509_INFO_read_bio`, `X509_INFO_free`, `PEM_bytes_read_bio_secmem`, `PEM_ASN1_read_bio`, `PEM_read_bio_Parameters`, `PEM_write_bio_X509_AUX`, `CRYPTO_secure_clear_free` | `X509_INFO` / `X509_PKEY` with OpenSSL 4.0's public layout, grouped as `pem_info.c`; name matching of `check_pem` (`ANY PRIVATE KEY`, `PARAMETERS`, `X509 CERTIFICATE`…); `PEM_read_bio_Parameters` returns a parameters-only EC key (P-256 / P-384) |

### Refused (`policy_v1w3_refusals.c`)

| Call | OpenSSL | OpenTLS |
|---|---|---|
| `OSSL_PROVIDER_load` / `_try_load` of `legacy`, `fips` or any other name | loads the module | NULL with the errors of a missing module (`DSO ... cannot open shared object file`, `reason(37)` `name=<n>`) |
| `PEM_read_bio_DHparams`, `PEM_read_DHparams` (nginx `ssl_dhparam`, Python) | DH parameters | NULL; a `DH PARAMETERS` block: `EVP_R_UNSUPPORTED` with the DH policy text (decisions.md §1.28); no block: OpenSSL's `no start line` |
| `PEM_read_bio_Parameters` on DH or non-base EC parameters (secp256k1…) | key parameters | NULL, policy text |
| Legacy PEM encryption (`Proc-Type: 4,ENCRYPTED`) in `PEM_bytes_read_bio_secmem` / `PEM_X509_INFO_read_bio` | decrypts with `EVP_BytesToKey` | 0 / NULL, policy text (CLAUDE.md §0.2) |
| `OSSL_STORE_open` on another scheme (`http:`, `pkcs11:`…) | provider loaders | NULL, OpenSSL's "No store loader found" error |

### Deviations

- (Not a deviation: `OSSL_STORE_open` without a UI method cannot ask for
  a passphrase, "No password method specified", exactly as OpenSSL 4.0.4,
  checked on the system library; with `UI_OpenSSL()` /
  `UI_get_default_method()` it asks on the terminal. `PEM_read_bio_*` with
  a NULL callback ask on the terminal, as OpenSSL: decisions.md §1.29.)
- A failed passphrase prompt in OSSL_STORE is asked three times (as
  OpenSSL 4.0's decoder chain); only the last attempt's errors are kept.
- Directory URIs list the entries (`OSSL_STORE_INFO_NAME`) but do not
  reproduce OpenSSL's per-entry errors; `OSSL_STORE_INFO_get1_NAME` is not
  exported.
- `OSSL_PARAM_BLD_to_param` copies the keys into the block (OpenSSL keeps
  the caller's key pointers).
- `PEM_write_bio_X509_AUX` writes the certificate without trust / alias
  data (OpenTLS keeps none); `PEM_ASN1_read_bio` and
  `PEM_bytes_read_bio_secmem` ignore the password callback (legacy PEM
  encryption is refused).
- An `ENCRYPTED PRIVATE KEY` block is kept undecrypted, as OpenSSL: its DER in
  `X509_INFO.enc_data` / `enc_len`, an `X509_PKEY` without `dec_pkey`, and the
  password callback is not called (a CA bundle never prompts). Deviation:
  `X509_PKEY.enc_algor` / `enc_pkey` stay NULL (OpenSSL parses them; no
  target reads them). `enc_cipher` is never set (no legacy PEM encryption).
- Grouping as `pem_info.c`: a new `X509_INFO` only when the slot of the
  object read (certificate, CRL or key) is already taken.
- libssl calls `BIO_flush` on the write BIO after handshake flights and
  alerts, not after application data records, as OpenSSL (buffering BIOs
  such as `mod_ssl`'s rely on it).
- `ERR_error_string_n` prints an unknown reason without its flags
  (`reason(37)`, not `reason(524325)`), as OpenSSL.

## v1 targets: BN, EC, RSA, EVP legacy and refused digests (2026-12-21)

Symbols needed by libssh, libfido2, libk5crypto, libcurl, Python, nginx,
mod_ssl and coreutils `sha256sum` (decisions.md §1.28). Modules:
`bn.rs`, `ec_key.rs`, `rsa_key.rs`, `pkey/lowlevel.rs`,
`cipher/oneshot.rs`, `legacy.rs`. The arithmetic lives in `crypto-core`
(`bignum`, `ec::lowlevel`), the DER parsing in `formats-store`
(`ecdsa_signature_from_der_prefix`, `DomainParams::ec_from_der_prefix`).
Tests: `libcrypto_v1w5_bn_ec.c`, `libcrypto_v1w5_evp.c` (differential),
`policy_v1w5_refused.c` (refusals); constant-time audit sections `bignum`
and `ec-lowlevel` in `scripts/ct-audit.sh`.

### Implemented

| Family | Symbols | Notes |
|---|---|---|
| BIGNUM | `BN_sub`, `BN_div`, `BN_is_bit_set`, `BN_value_one`, `BN_set_flags`, `BN_print`, `BN_CTX_new` / `free` / `start` / `get` / `end` | Constant time (decisions.md §1.28): public widths (the longest operand + one limb), no branch or index on the values; `BN_div` is a bit-serial restoring division (truncated quotient, remainder with the sign of the dividend, as OpenSSL); `BN_cmp` / `BN_ucmp` are branch-free. Results are trimmed to their minimal length afterwards: only that length is revealed. `BN_set_flags` accepts `BN_FLG_CONSTTIME` (and anything) with no effect. `BN_print` is variable-time (it prints the value). `BN_CTX_get` is capped at 65536 numbers per context |
| EC groups | `EC_GROUP_new_by_curve_name(_ex)`, `EC_GROUP_free`, `EC_GROUP_get_curve_name`, `OSSL_EC_curve_nid2name`, `d2i_ECPKParameters` | P-256 (`prime256v1`) and P-384 (`secp384r1`) only. `d2i_ECPKParameters` accepts a named-curve OID only |
| EC points | `EC_POINT_new` / `free` / `is_on_curve` / `point2oct` / `oct2point` / `get_affine_coordinates_GFp` / `set_affine_coordinates_GFp` / `mul` | `EC_POINT_mul` (`n·G + m·Q`): constant-time blinded scalar multiplication of `crypto-core` (scalars reduced modulo n in constant time; negative scalars allowed). `oct2point` checks that the point is on the curve (compressed, uncompressed, hybrid forms; `00` is the point at infinity) |
| EC keys and signatures | `EC_KEY_new_by_curve_name` / `free` / `get0_group` / `get0_private_key` / `get0_public_key` / `set_private_key` / `set_public_key`, `ECDSA_SIG_new` / `free` / `get0` / `set0`, `i2d_ECDSA_SIG`, `d2i_ECDSA_SIG` | Private scalars are wiped on free; `d2i_ECDSA_SIG` is strict DER (trailing data after the first TLV is left unread, as OpenSSL) |
| RSA | `RSA_new` / `free` / `bits` / `flags` / `get0_key` / `set0_key` | `RSA_flags` gives 0x400, the value OpenSSL 4.0 reports; keys below 2048 bits are refused when used (`EVP_PKEY_assign`) |
| EVP_PKEY bridges | `EVP_PKEY_assign` (RSA, EC), `EVP_PKEY_get0_RSA`, `EVP_PKEY_get1_RSA`, `EVP_PKEY_get0_EC_KEY`, `EVP_PKEY_copy_parameters`, `EVP_PKEY_get_group_name`, `EVP_PKEY_paramgen_init`, `EVP_PKEY_paramgen`, `EVP_PKEY_todata` | `get0` views are built once and cached in the key (OpenSSL 3+ semantics: changing them does not change the key). `paramgen` produces EC parameters for the base curves. `todata` returns one `CRYPTO_zalloc` block (array, names, values; integers native-endian unsigned), wiped and freed by `OSSL_PARAM_free` |
| HKDF | `EVP_PKEY_CTX_set_hkdf_md` / `set_hkdf_mode` / `set1_hkdf_salt` / `set1_hkdf_key` / `add1_hkdf_info` | Through `EVP_PKEY_derive` (`EVP_PKEY_HKDF`), delegated to the `EVP_KDF` HKDF; extract-only gives the digest size; `info` capped at 32 KiB; -2 on a context that is not an HKDF derivation |
| HMAC | `EVP_PKEY_new_mac_key` | `EVP_PKEY_HMAC` only, used through `EVP_DigestSign*` (SHA-2 / SHA-3 digests) |
| Ciphers | `EVP_Cipher`, `EVP_CIPHER_CTX_get_updated_iv` | `EVP_Cipher` follows the provider ("custom cipher") convention: bytes written or -1; NULL input finishes, NULL output feeds AAD |
| KEM | `EVP_KEM_fetch`, `EVP_KEM_free` | ML-KEM-512/768/1024 (and `MLKEMxxx`, OID aliases) and the hybrids `X25519MLKEM768`, `X448MLKEM1024`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`; static objects (`free` is a no-op) |
| SHA-256 | `SHA256`, `SHA256_Init` / `Update` / `Final` | `SHA256_CTX` has the OpenSSL layout (112 bytes; `Nl` / `Nh` count bits); `sha256sum` gives the same output as with the system libcrypto. `SHA256(…, NULL)` uses a per-thread buffer |
| FIPS | `EVP_default_properties_enable_fips` | 0 returns 1 |

### Refused (`policy_v1w5_refused.c`)

| Call | OpenTLS |
|---|---|
| `MD5_Init` / `MD5_Update` / `MD5_Final` | 0, MD5 policy text; `MD5_Init` zeroes the context, `MD5_Final` zeroes the 16-byte output |
| `SHA1` (one-shot) | NULL, SHA-1 policy text, 20-byte output zeroed (no identifier exception applies, decisions.md §1.11) |
| `DES_ecb_encrypt`, `DES_set_key_unchecked`, `DES_set_odd_parity` | `void`: DES policy error queued; the output block / key schedule are zeroed; `DES_set_odd_parity` leaves the key unchanged |
| `DH_free` | no-op (no DH object can exist), accepts NULL |
| `EVP_default_properties_enable_fips(…, 1)` | 0, `EVP_R_UNSUPPORTED` ("FIPS mode (fips=yes) is not provided by OpenTLS") |
| `EC_GROUP_new_by_curve_name*`, `EC_KEY_new_by_curve_name` on P-224, P-521, secp256k1, Brainpool, SM2 | NULL with the removed-curve policy text; unknown NIDs give `EC_R_UNKNOWN_GROUP` as OpenSSL |
| `OSSL_EC_curve_nid2name` on removed curves | NULL (no error) |
| `d2i_ECPKParameters` with explicit parameters, or a removed curve | NULL, policy text ("explicit EC parameters") |
| `EVP_PKEY_assign` of RSA < 2048 bits, of DH / DSA | 0, policy text; the caller keeps its reference |
| `EVP_PKEY_new_mac_key` other than HMAC (CMAC, SipHash, Poly1305) | NULL, policy text |
| `EVP_KEM_fetch("RSA")` | NULL, RSASVE policy text; `EC` / `X25519` / `X448` (DHKEM): not provided; unknown names: OpenSSL's fetch error |
| `EVP_PKEY_paramgen_init` on a non-EC context | -2; DH contexts are refused at creation |

### Deviations

- `EC_KEY_set_private_key` stores any value, as OpenSSL (decisions.md
  §1.29), but the scalar is checked (`1 ≤ d < n`, constant time) when the
  key is used: an `EVP_PKEY` built from such an `EC_KEY` has no usable
  private key, so `EVP_PKEY_sign`, `EVP_DigestSign*` and `EVP_PKEY_derive`
  fail (OpenSSL signs with `d = 0`, `n`, `n + 1` or `-1`). Same for a
  scalar that does not match the public point.
- `EC_POINT_set_affine_coordinates_GFp` refuses negative or unreduced
  coordinates (`EC_R_POINT_IS_NOT_ON_CURVE`).
- `EC_GROUP_new_by_curve_name` and `OSSL_EC_curve_nid2name` give NULL for
  removed curves (OpenSSL knows P-521 and secp256k1).
- `EVP_default_properties_enable_fips(…, 1)` fails (OpenSSL returns 1 and
  fails later when fetching).
- `EVP_KEM_fetch` of the DHKEMs (`EC`, `X25519`, `X448`) fails: HPKE is
  internal to ECH only (decisions.md §1.12).
- (Aligned with OpenSSL since decisions.md §1.29: `EVP_PKEY_assign` and
  `EVP_PKEY_copy_parameters` modify a shared key in place; the key must
  not be used concurrently while it is modified, OpenSSL's rule.)
- An RSA object with `d` but without the CRT factors is accepted as a
  private key (non-CRT private operation).
- `EVP_Cipher` decryption with a wrong tag fails at the data step
  (single-update AEAD decryption, decisions.md §1.16), not at the final
  step.
- HMAC `EVP_DigestVerifyInit` is refused as in OpenSSL; HMAC with SHA-1 is
  refused (policy).
- `EVP_PKEY_todata` returns one block terminated like the
  `OSSL_PARAM_BLD_to_param` arrays (`OSSL_PARAM_ALLOCATED_END` with the
  block size), so that `OSSL_PARAM_free` wipes the private components
  before freeing; OpenSSL allocates the values separately.

## v1 targets: libssl server and client completions (W1) (2026-12-21)

libssl calls imported by nginx, lighttpd, Apache `mod_ssl`, Python `_ssl`
and libcurl (decisions.md §1.28). Validation:
`tests/diff/libssl_v1w1_{session,ticketkey,hooks,info}.c` (OpenSSL and
OpenTLS outputs identical) and `tests/diff/policy_libssl_v1w1_refused.c`.
Code: `src/ssl/{session_cache,session_v1,v1,v1_info,v1_refused}.rs`,
`src/ssl/conn/hooks_v1.rs`, `src/srp_v1.rs`; protocol side in `tls-proto`
(`hooks.rs`: `ClientHello` hook and message observer; `ticket.rs`:
`SessionStore`, `StatefulTicketer`, `AeadTicketer::derived`, server
session DER; TLS 1.2 session identifiers).

### Implemented

| Area | Functions | Behaviour |
|---|---|---|
| Session cache | `SSL_CTX_sess_set_new_cb`, `SSL_CTX_sess_set_get_cb`, `SSL_CTX_sess_set_remove_cb`, `SSL_CTX_remove_session`, `SSL_CTX_set_timeout`, `SSL_CTX_get_timeout`, `SSL_set_session_id_context` (and `SSL_CTX_set_session_id_context`, now stored), ctrls `SSL_CTX_sess_number` / `_set_cache_size` / `_get_cache_size` | as OpenSSL: TLS 1.3 tickets get a random 32-byte identifier and go to the new-session callback (internal cache only if a remove callback is set); `SSL_OP_NO_TICKET` gives TLS 1.3 stateful tickets and TLS 1.2 session identifiers, kept in the internal cache (`SSL_SESS_CACHE_SERVER`, `NO_INTERNAL_LOOKUP` / `_STORE` honoured) then looked up through the get-session callback; sessions are resumed only under the same `sid_ctx` and before their timeout; `SSL_CTX_free` flushes the cache through the remove callback; one ticket after a TLS 1.3 resumption; a TLS 1.3 client session is single use, a TLS 1.2 one is replaced by a renewed ticket |
| Sessions | `SSL_SESSION_get_id`, `SSL_SESSION_set1_id_context`, `SSL_SESSION_get_time_ex`, `SSL_SESSION_set_time`, `SSL_SESSION_set_timeout`, `SSL_SESSION_set1_ticket_appdata`, `SSL_SESSION_get0_ticket_appdata`, `SSL_SESSION_get_compress_id` (0) | server sessions serialise with `i2d_SSL_SESSION` (external caches of nginx / Apache) and resume from `d2i_SSL_SESSION`; `set1_id_context` above 32 bytes: `SSL_R_SSL_SESSION_ID_CONTEXT_TOO_LONG` |
| Ticket keys | `SSL_CTX_set_tlsext_ticket_key_evp_cb`, legacy `SSL_CTX_set_tlsext_ticket_key_cb` (`SSL_CTX_callback_ctrl` 72, `HMAC_CTX`) | same calls and return codes as OpenSSL (1 use, 2 renew, 0 unknown key: full handshake, < 0 handshake aborted); see the deviation below for the ticket format |
| Callbacks | `SSL_CTX_set_client_hello_cb`, `SSL_client_hello_get0_ext`, `SSL_CTX_set_cert_cb`, `SSL_CTX_set_msg_callback`, `SSL_set_msg_callback`, `SSL_use_cert_and_key` | the `ClientHello` callback runs before any negotiation and may switch context (`SSL_set_SSL_CTX`, session context follows) or refuse with its alert; the certificate callback runs after the server name callback and may set the certificate (`SSL_use_certificate` / `_PrivateKey` / `SSL_use_cert_and_key`, also from the `ClientHello` callback); a server without a certificate is accepted when such a callback exists |
| Verification | `SSL_CTX_get0_param`, `SSL_get0_param`, `SSL_get0_verified_chain`, `SSL_CTX_get_verify_callback`, `SSL_CTX_get_verify_depth`, `SSL_get_verify_callback`, `SSL_get_verify_depth` | context parameters are copied into each connection and applied (host, IP, flags, depth, purpose, time) when the peer is verified |
| Client CA lists | `SSL_CTX_add_client_CA`, `SSL_set_client_CA_list`, `SSL_dup_CA_list`, `SSL_add_file_cert_subjects_to_stack`, `SSL_add_dir_cert_subjects_to_stack` | the per-connection list takes precedence over the context's in the `CertificateRequest` |
| Ciphers | `SSL_CIPHER_get_cipher_nid`, `_digest_nid`, `_kx_nid`, `_auth_nid`, `SSL_CIPHER_is_aead`, `SSL_CIPHER_description`, `SSL_get_ciphers`, `SSL_get_client_ciphers` | OpenSSL's NIDs and description line for the active-core suites; client ciphers are known after the `ClientHello` callback |
| Connection | `SSL_get_finished`, `SSL_get_peer_finished`, `SSL_group_to_name`, `SSL_alert_desc_string_long`, `SSL_alert_type_string_long`, `SSL_state_string_long`, `SSL_set0_rbio`, `SSL_set0_wbio`, `SSL_set_quiet_shutdown`, `SSL_set_read_ahead`, `SSL_get_read_ahead`, `SSL_CTX_set_security_level`, `SSL_CTX_get_security_level`, `SSL_CTX_set_default_read_buffer_len`, `SSL_CTX_get0_certificate`, `SSL_get1_builtin_sigalgs` | `SSL_get_negotiated_group` now returns the NID (or `TLSEXT_nid_unknown \| id` for hybrids) as OpenSSL, the form `SSL_group_to_name` takes |

### Refused (`policy_libssl_v1w1_refused.c`)

| Call | OpenTLS |
|---|---|
| `SSL_CTX_set_srp_username`, `_password`, `_cb_arg`, `_username_callback`, `SSL_set_srp_server_param` | 0 (-1 for `set_srp_server_param`), `SSL_R_UNINITIALIZED` "SRP is not provided by OpenTLS …"; `SSL_get_srp_username` / `_userinfo` NULL |
| `SRP_VBASE_new`, `SRP_VBASE_init`, `SRP_VBASE_get1_by_user`, `SRP_VBASE_free`, `SRP_user_pwd_free` (libcrypto) | NULL with `ERR_R_UNSUPPORTED`, `SRP_ERR_OPEN_FILE`, NULL, no-ops |
| `SSL_renegotiate` | 0, `SSL_R_NO_RENEGOTIATION` (prohibited, CLAUDE.md §0.2) |
| `SSL_get_current_compression`, `SSL_COMP_get_compression_methods`, `COMP_get_type` (libcrypto), `SSL_CTX_compress_certs` | NULL, an empty list, 0, 0 with `SSL_R_UNSUPPORTED_COMPRESSION_ALGORITHM` |
| `SSL_CTX_set0_tmp_dh_pkey` | 0 (key left to the caller), finite-field DH removed (§1.12) |

### Deviations

- **Ticket format with application keys**: the callback initialises
  AES-CBC and its HMAC key as with OpenSSL, but AES-CBC exists only inside
  PBES2 (§1.12): the cipher context handed to the callback only records
  the key, and the ticket is sealed with AES-256-GCM under
  HKDF-SHA-256(AES key ‖ HMAC(label), salt = key name). Tickets issued by
  OpenSSL with the same key file are not accepted (full handshake) and
  conversely; servers sharing a key file must all run OpenTLS.
- **Internal ticket key rotation** (2026-12-22): without a ticket key
  callback, each `SSL_CTX` seals its tickets under internal keys that
  `tls-proto` rotates automatically every 7 days, the previous key still
  opening for 7 more days (session timeouts are clamped to 7 days, so
  every ticket stays valid until its own expiry). OpenSSL 4.0 draws one
  internal key per `SSL_CTX` and never rotates it (BoringSSL rotates every
  2 days); the difference is not observable through the C ABI apart from
  a ticket older than two periods being refused (full handshake).
  `SSL_CTX_get_tlsext_ticket_keys` / `SSL_CTX_set_tlsext_ticket_keys`
  (`SSL_CTRL_GET/SET_TLSEXT_TICKET_KEYS`) are not provided, so the
  internal keys cannot be read or replaced; with a ticket key callback
  (nginx `ssl_session_ticket_key`, Apache `SSLSessionTicketKeyFile`) the
  internal keys are unused and the application controls the rotation.
- `SSL_CLIENT_HELLO_RETRY` from the `ClientHello` callback and a negative
  certificate callback result (retry) abort the handshake (no suspension).
- The message callback reports handshake messages, alerts and
  `change_cipher_spec` (version 0x0304, or 0x0303 without TLS 1.3), not
  the record headers (`SSL3_RT_HEADER`) or inner content types.
- `SSL_state_string_long` gives only "before SSL initialization", the
  read / write `ClientHello` texts during the handshake and "SSL
  negotiation finished successfully".
- The security level is recorded and returned; the OpenTLS policy,
  stricter than level 2, applies whatever its value.
  `SSL_CTX_set_default_read_buffer_len` is recorded only.
  `SSL_set_read_ahead` matters during the handshake: without it, no read
  goes past the current record, as OpenSSL; after the handshake, records
  are read in chunks of 16 KiB whatever its value.
- `SSL_get1_builtin_sigalgs` lists the active-core schemes only (no SHA-1,
  PKCS#1 in TLS 1.3, P-521, brainpool, DSA).

## v1 targets: OpenSSL-aligned deviations (decisions.md §1.29) (2026-12-21)

Worker 8. Four deviations formerly documented above now follow OpenSSL
4.0.4, each checked first against the system library with small C
programs.

| Point | OpenSSL 4.0.4 (checked) | OpenTLS now |
|---|---|---|
| `EC_KEY_set_private_key` | stores any value (0, `n`, `n + 1`, negative, wider than the order) and returns 1; NULL clears and returns 0; `EVP_PKEY_assign` accepts the key; **signs** with `d = 0`, `n`, `n + 1`, `-1` | stores any value (sign kept), returns 1; `EVP_PKEY_assign` accepts the key and `EVP_PKEY_get0_EC_KEY` gives it back unchanged. The scalar is validated (constant time) when the `EVP_PKEY` material is built: out of range or not matching the public point, the `EVP_PKEY` keeps only the public point (or the curve), so signing and ECDH fail with `provider signature failure` / `failed during derivation`. Never a signature or a shared secret from an invalid scalar (intended remaining difference) |
| `EVP_PKEY_assign`, `EVP_PKEY_copy_parameters` on a shared key | modify it in place | modify it in place: the material and its `RSA` / `EC_KEY` views live in an interior cell (`pkey::InPlace`) replaced behind the shared handle; the reference counter stays outside it, so `EVP_PKEY_up_ref` / `free` from other threads remain sound. Threading contract, OpenSSL's: nobody uses the key while it is modified. Copies made earlier (an `SSL_CTX` certificate and key) are not updated; an `EVP_PKEY_CTX` created before reads the new material |
| `PEM_read_bio_PrivateKey` (and `SSL_CTX_use_PrivateKey_file` without a password callback), `PEM_write_bio_*PrivateKey` / `PKCS8PrivateKey` with a cipher, with neither callback nor string | `PEM_def_callback`: `Enter PEM pass phrase:` through the default UI method (`/dev/tty`, echo off; standard input / error without a terminal); writing: at least 4 characters and `Verifying - ` prompt; reading asks twice when the first prompt fails | same, through `UI_OpenSSL` (answers in wiped memory, line feed after a hidden answer, prompts shown just before their answer is read); on failure: `UI routines::processing error`, `PEM routines::problems getting password`, then the caller's cancellation errors (`bad password read` when reading). A failing password callback is also called twice when reading, as OpenSSL |
| `OSSL_STORE_open` without a UI method | no prompt: "No password method specified" | unchanged (already identical) |
| TLS 1.3 server after a post-handshake authentication | sends `SSL_CTX_set_num_tickets` new tickets right after the client's `Finished` (before the next application data), the session holding the client certificate | same (`tls-proto`: `ServerConnection` issues them once the answer is verified, unique nonces on the connection, trust generation of the verifier that checked the chain); no ticket after a failed answer |

New exports: `PEM_def_callback` (OpenSSL semantics: user data copied
without NUL, at most `num` bytes; otherwise the terminal), and
`EVP_read_pw_string_min`.

Remaining differences: a negative `num` / NULL `buf` for
`PEM_def_callback` and `EVP_read_pw_string_min` return -1 (OpenSSL
crashes); a typed password is at most `len - 1` bytes so that the NUL
always fits (OpenSSL may write one byte past a `len`-byte buffer); when a
reading prompt fails, OpenTLS's error stack holds each error once
(OpenSSL repeats some).

Tests: `libcrypto_v1w8_ec_shared.c` (scalars, shared keys, differential),
`policy_v1w8_ec_scalar.c` (signing / ECDH refused with an invalid scalar),
`libcrypto_v1w8_pem_prompt.c` (prompts in child processes without a
controlling terminal, `setsid`, standard input a pipe or `/dev/null`:
never waits; prompts compared too), `libssl_v1w8_pha_ticket.c` (ticket
counts and timing, resumption with the post-authentication ticket);
`policy_lot5.c` and `policy_v1w5_refused.c` updated; `tls-proto` tests
`post_handshake_auth.rs` (`new_tickets_after_the_answer`,
`no_ticket_after_a_failed_answer`) and `openssl_interop_pha.rs`
(`openssl_client_gets_tickets_after_the_answer`: `s_client -enable_pha
-sess_out` sees 2 + 2 tickets, `-sess_in` resumes with the client
certificate).

## v1 targets: SHA-1 plain digest (2026-12-21)

decisions.md §1.29, first bullet (fifth bounded §1.11 exception): nginx
derives its session id context from `EVP_DigestInit_ex(EVP_sha1())`,
`X509_digest` and `X509_NAME_digest` and stops at startup if they fail.

Implemented (`digest.rs`, differential test `libcrypto_v1w7_sha1.c`,
identical to OpenSSL 4.0):

- `EVP_sha1()`, `EVP_MD_fetch(…, "SHA1" / "SHA-1" / "SSL3-SHA1" /
  "1.3.14.3.2.26", …)` and `EVP_get_digestbyname` (same names plus
  `RSA-SHA1`, `sha1WithRSAEncryption`, `RSA-SHA1-2`, which return
  `EVP_sha1()` as OpenSSL) give a usable `EVP_MD`: size 20, block 64,
  `NID_sha1` (64), pkey type 65 (legacy object) or 0 (fetched), flags
  `EVP_MD_FLAG_DIGALGID_ABSENT`, name `SHA1`, description `sha1`.
- Accepted for plain hashing only: `EVP_Digest`, `EVP_Q_digest`,
  `EVP_DigestInit(_ex/_ex2)` / `Update` / `Final(_ex)`,
  `EVP_MD_CTX_copy(_ex)` / `dup`, `X509_digest`, `X509_NAME_digest`,
  `X509_pubkey_digest`, `OCSP_cert_to_id` (same `CertID` as `NULL`), and
  `X509_REQ_digest` (same `EVP_Digest` path, not in the differential
  test). The computation goes through
  `crypto_core::sha1_id::Sha1IdHasher` (`Sha1Use::CAbiDigest`); SHA-1 is
  still not a `DigestAlgorithm`.
- `EVP_MD_is_a` on a legacy object (`EVP_sha1()`, `EVP_sha256()`…) now
  matches the object table names only (short name, long name, OID), as
  OpenSSL: `EVP_MD_is_a(EVP_sha256(), "SHA2-256")` is 0.

Refused at use (`policy_v1w7_sha1.c`, `policy_libssl_v1w7_sha1.c`), with
the §1.11 policy text (`EVP_R_UNSUPPORTED`, then the consumer's own
OpenSSL error such as `invalid digest`): `EVP_DigestSignInit(_ex)` /
`EVP_DigestVerifyInit(_ex)` (EC, RSA, HMAC keys from
`EVP_PKEY_new_mac_key`), `EVP_PKEY_CTX_set_signature_md`,
`EVP_PKEY_CTX_set_rsa_mgf1_md`, `EVP_PKEY_CTX_set_rsa_oaep_md`,
`EVP_PKEY_CTX_set_rsa_pss_keygen_md`, `X509_sign`, `X509_REQ_sign`,
`X509_ALGOR_set_md` (no new SHA-1 `AlgorithmIdentifier`), `HMAC`,
`HMAC_Init_ex` (HMAC-SHA1 text), `EVP_MAC` HMAC with `digest=SHA1`,
`PKCS5_PBKDF2_HMAC` (PBKDF2-HMAC-SHA1 text), `PKCS5_PBKDF2_HMAC_SHA1`,
`EVP_PKEY_CTX_set_hkdf_md`, `EVP_KDF` HKDF / PBKDF2 / TLS13-KDF with
`digest=SHA1` (TLS1-PRF, X963KDF, SSKDF, KBKDF, SSHKDF, PKCS12KDF are not
provided at all), the one-shot `SHA1()` (§1.28). TLS signature algorithm
lists: SHA-1 schemes are filtered out and never offered (a list of SHA-1
schemes only is refused). `opentls dgst -sha1` stays refused.

Not provided: `ASN1_item_digest` (listed by §1.29, but OpenTLS has no
`ASN1_ITEM` support and no target program imports it); `X509_CRL_sign`,
`OCSP_basic_sign`, `PKCS12_set_mac`, `EVP_SignFinal` are not exported, so
they cannot receive SHA-1.


## v1 targets: wget (wget2) through libunbound (2026-12-22)

wget (Fedora: wget2, `/usr/bin/wget` → `wget2`) does its TLS with GnuTLS,
but links `libunbound.so.8` (and `libngtcp2_crypto_ossl.so.0`), which import
OpenSSL; with `BIND_NOW` it did not load until these two symbols were
exported. wget is a v1 target since 2026-12-22 (decisions.md §1.28).

Implemented (differential test `libssl_v1w9_wget.c`, identical to OpenSSL
4.0.4):

| Function | Symbols | Notes |
|---|---|---|
| SHA-384 | `SHA384` | one-shot through `crypto_core::digest::Sha384`; `SHA384(…, NULL)` returns a per-thread buffer (OpenSSL 4.0.4 returns its static buffer, so the same pointer on every call of a thread); `d` null with `n == 0` hashes the empty message |
| peer name | `SSL_get0_peername` | DNS name **of the certificate** that matched the expected host (`SSL_set1_host`, `SSL_set1_dnsname`, or `X509_VERIFY_PARAM_set1_host` on `SSL_get0_param`) during the last peer verification, as OpenSSL's `check_hosts` / `X509_VERIFY_PARAM_move_peername`: `*.wild.example` for host `www.wild.example`, the certificate spelling for a host given in another case. `NULL` before the handshake, without an expected host, for an IP address, on a mismatch (even with `SSL_VERIFY_NONE`), when the chain is not built (untrusted certificate), on the server side and for a `NULL` connection. The string belongs to the connection |

The matched name is recorded by `X509_verify_cert` in the context's
`X509_VERIFY_PARAM` (only when the identity check runs, like OpenSSL) and
copied into the connection after the verification of the peer chain.
`scripts/system-integration.sh` (group `other`): wget loads, downloads over
HTTPS from the system `openssl s_server` and from the Python HTTPS server
running on OpenTLS (`--ca-certificate`), and refuses an unknown CA and a
wrong host name; host names resolve through the system resolver (libunbound
is loaded, no DNSSEC validation path is used).

## Raw public keys (RFC 7250) (2026-12-23)

OpenSSL 3.2+ API, OpenSSL 4.0 semantics (decisions.md §1.38: the feature
reaches the C ABI because OpenSSL has the same functions). Negotiation in
`tls-proto` (module `rpk`), C layer in `crates/compat-openssl/src/ssl/conn/rpk.rs`.
Differential test `libssl_rpk.c` (both endpoints in-process over memory BIOs,
26 handshake cases in TLS 1.3 and again in TLS 1.2, plus list handling):
output identical to OpenSSL 4.0.4, error reasons included.

| Function | Symbols | Notes |
|---|---|---|
| type lists | `SSL_CTX_set1_client_cert_type`, `SSL_CTX_set1_server_cert_type`, `SSL_set1_client_cert_type`, `SSL_set1_server_cert_type` | list of `TLSEXT_cert_type_x509` (0) / `TLSEXT_cert_type_rpk` (2), by preference, each at most once; `NULL`, 0 turns the extension off (default: X.509 only, extension not sent); any other value, a duplicate, `NULL` with a length or a pointer with length 0 → 0 without a queued error, the previous list kept; `SSL_new` copies the context's lists |
| readers | `SSL_CTX_get0_client_cert_type`, `SSL_CTX_get0_server_cert_type`, `SSL_get0_client_cert_type`, `SSL_get0_server_cert_type` | list owned by the object, `NULL` and 0 when off; 0 for a `NULL` output |
| negotiated | `SSL_get_negotiated_client_cert_type`, `SSL_get_negotiated_server_cert_type` | 0 (X.509) before the handshake, when the peer did not send the extension, or when X.509 was chosen; 2 for a raw key. Server type: server preference; client type: client preference, answered only when the server requests a certificate; no common type → `unsupported_certificate` (server error "bad extension") |
| peer key | `SSL_get0_peer_rpk`, `SSL_SESSION_get0_peer_rpk` | the peer's raw key (owned by the connection / session), `NULL` otherwise; the client keeps the server key even when verification refused it; the session of `SSL_get_session` carries it on both sides |
| verification | `X509_STORE_CTX_get0_rpk`, `X509_STORE_CTX_set0_rpk`, `X509_STORE_CTX_init_rpk` (libcrypto) | a received raw key is verified like OpenSSL without DANE: the verify callback is called once with `ok = 0`, `X509_V_ERR_RPK_UNTRUSTED` (95), depth 0, no current certificate and the key in `X509_STORE_CTX_get0_rpk`; `SSL_get_verify_result` keeps 95 even when the callback accepts; under `SSL_VERIFY_PEER` a refusal fails the handshake ("certificate verify failed", alert `certificate_unknown`) |
| expected keys | `SSL_add_expected_rpk` | OpenSSL's wrapper around `SSL_dane_tlsa_add(3, 1, 0)`: 0 without a queued error while DANE is not enabled on the connection (`SSL_CTX_dane_enable` + `SSL_dane_enable`), otherwise 1; a raw key matching one of these records is then verified with `X509_V_OK` (callback `ok = 1`, depth 0), any other with `X509_V_ERR_DANE_NO_MATCH` (65); see the DANE section |
| identity | `SSL_use_PrivateKey`, `SSL_CTX_use_PrivateKey` | without a certificate, the key alone is the identity when the role's list contains RPK (server: `server_cert_type`, client: `client_cert_type`); a server holding only a key fails when X.509 is negotiated ("no suitable signature algorithm", alert `handshake_failure`), a client without a certificate sends an empty `Certificate` |

TLS 1.3 and hardened TLS 1.2 (DTLS 1.3 and 1.2 included, decisions.md
§1.36), as OpenSSL: in TLS 1.2 the types are answered in the `ServerHello`
and the `Certificate` message carries the key alone. Deviation: the server
ticket does not carry the client's raw key: a resumption under a
configuration that requires client authentication falls back to a full
handshake.

## libssl: DANE TLSA (RFC 6698, RFC 7671) (2026-12-23)

decisions.md §1.32, OpenSSL 4.0 names and semantics; matching and chain
building in `pki-x509` (module `dane`, `verify`), C layer in
`crates/compat-openssl/src/ssl/conn/dane.rs`. The application supplies the
records (no DNS). Differential test `libssl_dane.c` (memory BIOs: API error
cases, every usage × selector × matching type matching and not, trust
anchors outside the chain, name checks, verify callback, raw public keys):
output identical to OpenSSL 4.0.4, error reasons included.

| Function | Symbols | Notes |
|---|---|---|
| context | `SSL_CTX_dane_enable`, `SSL_CTX_dane_mtype_set`, `SSL_CTX_dane_set_flags`, `SSL_CTX_dane_clear_flags` | enable: default matching types Full(0), SHA2-256(1), SHA2-512(2), 1 also when already enabled; `mtype_set(md, mtype, ord)`: Full with a digest → 0 (`SSL_R_DANE_CANNOT_OVERRIDE_MTYPE_FULL`), `NULL` disables a type, new types grow the table; the table is read at each `SSL_dane_tlsa_add` and verification, as OpenSSL's shared pointer; flags return the previous value and are copied by `SSL_new` |
| connection | `SSL_dane_enable`, `SSL_dane_set_flags`, `SSL_dane_clear_flags`, `SSL_get0_dane` | `SSL_dane_enable(s, basedomain)`: context not enabled → 0 (`SSL_R_CONTEXT_NOT_DANE_ENABLED`), twice → 0 (`SSL_R_DANE_ALREADY_ENABLED`); sets the SNI name when none is set (empty or longer than 255 → -1, `SSL_R_SSL3_EXT_INVALID_SERVERNAME` then `SSL_R_ERROR_SETTING_TLSA_BASE_DOMAIN`) and makes `basedomain` the only reference identifier; `NULL` is accepted (no name); `DANE_FLAG_NO_DANE_EE_NAMECHECKS` (1) skips the name check after a DANE-EE(3) match; `SSL_get0_dane` returns an opaque non-null pointer owned by the connection |
| records | `SSL_dane_tlsa_add` | OpenSSL's checks in order: DANE not enabled → -1 (`SSL_R_DANE_NOT_ENABLED`), then 0 for a length > `INT_MAX`, usage > 3, selector > 1, matching type without digest, wrong digest length, `NULL` data, Full certificate or SPKI that does not decode (`SSL_R_DANE_TLSA_*`); records sorted as OpenSSL; Full DANE-TA(2) certificates and bare keys become anchors outside the chain |
| names | `SSL_add1_host`, `X509_VERIFY_PARAM_add1_host` | one more accepted DNS name (any matches); an IP address sets the IP identity (a second one → 0, `ERR_R_PASSED_INVALID_ARGUMENT` "IP address was already set"); `SSL_set1_host` / `X509_VERIFY_PARAM_set1_host` replace the list; `NULL` or empty → 1, nothing added |
| result | `SSL_get0_dane_authority`, `SSL_get0_dane_tlsa` | -1 unless DANE is enabled, the peer verified (`X509_V_OK`) and a record matched; otherwise the depth of the matched certificate (of the top certificate for a bare DANE-TA key), `*mcert` the matched certificate (or `NULL`), `*mspki` the bare `2 1 0` key when no certificate matched; `SSL_get0_dane_tlsa` gives the record's fields and data (owned by the connection) |
| verification | `X509_verify_cert` (through libssl) | OpenSSL's `dane_verify`: a DANE-EE(3) match → `X509_V_OK` at depth 0 without chain checks (callback once, depth 0); a DANE-TA(2) match anchors the chain; PKIX usages need a chain valid against the store; no match → `X509_V_ERR_DANE_NO_MATCH` (65) at depth 0; raw public keys: `dane_verify_rpk` |

Deviation: `SSL_CTX_dane_mtype_set` refuses SHA-1 (policy error queued, 0;
CLAUDE.md §0.2) and extendable-output digests (0). The per-record SHA-1
matching types of DNS are therefore unusable records.

## libssl: `max_fragment_length` and certificate / key setters (2026-12-23)

### `max_fragment_length` (RFC 6066 §4)

Implemented (3 symbols; differential test `libssl_mfl.c`, identical to
OpenSSL 4.0.4: setters, negotiated code on both sides, record lengths of
5000 bytes each way for every code in TLS 1.3 and 1.2, invalid code in the
`ClientHello` and another code echoed in a TLS 1.2 `ServerHello`):

| Function | Notes |
|---|---|
| `SSL_CTX_set_tlsext_max_fragment_length(ctx, mode)`, `SSL_set_tlsext_max_fragment_length(s, mode)` | `TLSEXT_max_fragment_length_DISABLED` (0) or `_512` … `_4096` (1 to 4); any other value: 0 and `SSL_R_TLS_EXT_INVALID_MAX_FRAGMENT_LENGTH` (232). The client sends the code; the server needs no setting (it always accepts, as OpenSSL) |
| `SSL_SESSION_get_max_fragment_length(sess)` | code negotiated by the connection that made the session (client and server sessions); 0 when none was negotiated, for `SSL_SESSION_new` and for a session decoded with `d2i_SSL_SESSION` (the value is not serialised) |

Negotiation and record limits are `tls-proto`'s (`docs/specs/tls-proto.md`
§1.4). A refused code is reported as OpenSSL: the side that detects it gets
`SSL_R_TLS_EXT_INVALID_MAX_FRAGMENT_LENGTH`, the peer
`SSL_R_TLSV1_ALERT_ILLEGAL_PARAMETER`. DTLS (decisions.md §1.36): the
extension is negotiated and applied as in OpenSSL (records and handshake
fragments within the limit and the MTU, `SSL_write` of more than the limit
fails), `SSL_SESSION_get_max_fragment_length` reports it (`libssl_dtls.c`,
identical to OpenSSL 4.0.4). Deviations: a resumed session does not impose its original value (OpenSSL's server echoes
the session's code on a TLS 1.3 resumption and refuses a different code on a
TLS 1.2 one; OpenTLS negotiates again from the client's setting).
`SSL_CTX_set_max_send_fragment` / `SSL_CTX_set_split_send_fragment` are not
implemented.

### Certificate / private key setters

OpenSSL keeps one certificate / key pair per key type (RSA, RSA-PSS, EC of
any curve, Ed25519, Ed448, each ML-DSA parameter set) and a current slot,
the last one set; `SSL_CTX_get0_certificate`, `SSL_CTX_get0_privatekey`,
`SSL_get_certificate`, `SSL_get_privatekey` and the `*_check_private_key`
functions see the current slot. OpenTLS now reproduces it (module
`ssl/cert_slots.rs`; differential test `libssl_key_mismatch.c`, identical to
OpenSSL 4.0.4):

- `SSL_CTX_use_PrivateKey` / `SSL_use_PrivateKey` (and `*_PrivateKey_file`):
  when the slot of the key type holds a certificate that does not match,
  0 with `X509_R_KEY_VALUES_MISMATCH` (also for an EC key of another curve)
  and nothing changes;
- `SSL_CTX_use_certificate` / `SSL_use_certificate` (and
  `SSL_CTX_use_certificate_chain_file`): a key of the same slot that does
  not match is dropped silently (OpenSSL clears the error queue);
- a key or certificate of another type switches to its own slot (an RSA key
  set after an EC certificate leaves `SSL_CTX_get0_certificate` null; the
  EC pair comes back when an EC certificate or key is set again);
- `SSL_CTX_use_cert_and_key` (new) / `SSL_use_cert_and_key`:
  `SSL_R_PRIVATE_KEY_MISMATCH` for a non-matching pair (preceded by
  `EVP_R_DIFFERENT_KEY_TYPES` when the types differ, as OpenSSL's
  `EVP_PKEY_eq`), `SSL_R_NOT_REPLACING_CERTIFICATE` without `override` when
  the slot holds a certificate, a key or a chain; a null `chain` empties the
  chain;
- `SSL_CTX_get0_privatekey` (new).

Deviation: the chain (`SSL_CTX_add0_chain_cert`, `*_chain_file`) is shared
by all slots, and the handshake serves the current slot only (OpenSSL picks
among the slots by signature algorithm).

## Certificate Transparency (decisions.md §1.32) (2026-12-23)

OpenSSL 4.0 names and semantics; parsing, log list files and SCT
verification live in `pki_x509::ct` (modules `src/ct.rs` for libcrypto,
`src/ssl/conn/ct.rs` for libssl). Differential test `libssl_ct.c`
(identical to OpenSSL 4.0.4): log list loading with valid, missing and
broken entries and their errors, `CTLOG_new_from_base64`, policy context
accessors, handshakes in TLS 1.3 and 1.2 with SCTs from serverinfo (v1 and
v2) and from the certificate extension, permissive / strict / application
callbacks, `SSL_get_verify_result`, and for each SCT its source, entry
type, version, log, timestamp, signature NID and validation status.

| Group | Symbols | Notes |
|---|---|---|
| SCT (libcrypto) | `SCT_free`, `SCT_LIST_free`, `SCT_get_version`, `SCT_get_log_entry_type`, `SCT_get0_log_id`, `SCT_get_timestamp`, `SCT_get_signature_nid`, `SCT_get0_extensions`, `SCT_get0_signature`, `SCT_get_source`, `SCT_get_validation_status`, `SCT_validation_status_string`, `SCT_validate`, `SCT_LIST_validate` | entry type set by the source (X.509v3 extension: precertificate; TLS extension and OCSP: certificate); statuses and their order as OpenSSL's `SCT_validate` |
| logs (libcrypto) | `CTLOG_new_from_base64`, `CTLOG_free`, `CTLOG_get0_name`, `CTLOG_get0_log_id`, `CTLOG_get0_public_key`, `CTLOG_STORE_new`, `CTLOG_STORE_free`, `CTLOG_STORE_load_file`, `CTLOG_STORE_load_default_file`, `CTLOG_STORE_get0_log_by_id` | a file with an invalid entry keeps the valid logs and returns 0 (`CT_R_LOG_CONF_INVALID`, preceded by `CONF_R_NO_VALUE` + `CT_R_LOG_CONF_MISSING_KEY` / `_DESCRIPTION`, or `CT_R_BASE64_DECODE_ERROR` + `CT_R_LOG_CONF_INVALID_KEY`); missing file: system, `BIO_R_NO_SUCH_FILE`, `CONF_R_NO_SUCH_FILE`, `CT_R_LOG_CONF_INVALID`; default file `$CTLOG_FILE`, else `/etc/pki/tls/ct_log_list.cnf` |
| policy context (libcrypto) | `CT_POLICY_EVAL_CTX_new`, `_free`, `_get0_cert`, `_set1_cert`, `_get0_issuer`, `_set1_issuer`, `_get0_log_store`, `_set_shared_CTLOG_STORE`, `_get_time`, `_set_time` | default time: now + 300 s, in ms |
| libssl | `SSL_CTX_enable_ct`, `SSL_enable_ct`, `SSL_CTX_ct_is_enabled`, `SSL_ct_is_enabled`, `SSL_CTX_set_ct_validation_callback`, `SSL_set_ct_validation_callback`, `SSL_get0_peer_scts`, `SSL_CTX_set_default_ctlog_list_file`, `SSL_CTX_set_ctlog_list_file`, `SSL_CTX_set0_ctlog_store`, `SSL_CTX_get0_ctlog_store`, `SSL_CTX_use_serverinfo`, `SSL_CTX_use_serverinfo_ex` | a callback makes the client request SCTs; `SSL_set_ct_validation_callback` also requests OCSP stapling; invalid mode: `SSL_R_INVALID_CT_VALIDATION_TYPE`; validation after the chain (and the OCSP callback), skipped when the chain failed, has one certificate or matched a DANE-TA / DANE-EE record; refusal: `X509_V_ERR_NO_VALID_SCTS` and, with `SSL_VERIFY_PEER`, `handshake_failure` with `SSL_R_CALLBACK_FAILED` (strict: `SSL_R_NO_VALID_SCTS` first); `SSL_get0_peer_scts`: TLS extension, OCSP, certificate extension, each reversed as OpenSSL's `ct_move_scts`, null before any source |

Deviations:

- serverinfo accepts only `signed_certificate_timestamp` (18) entries with a
  well-formed, non-empty SCT list (anything else:
  `SSL_R_INVALID_SERVERINFO_DATA`); one serverinfo per context, not per
  certificate slot; `SSL_use_serverinfo*` are not provided;
- with `SSL_VERIFY_NONE`, a refusal records `X509_V_ERR_NO_VALID_SCTS` and
  the handshake completes with an empty error queue (OpenSSL 4.0.4 also
  completes on the client side but sends a `handshake_failure` alert that
  ends the connection for the server);
- log keys: ECDSA P-256 or RSA ≥ 2048 only (others:
  `CT_R_LOG_CONF_INVALID_KEY`); an SCT is valid only if its algorithm byte
  matches the log key type; log list files use a strict subset of the
  configuration syntax (no variables, quotes, escapes);
- `CTLOG_STORE_get0_log_by_id` compares the first `len` bytes (at most 32)
  and never reads beyond `len` (OpenSSL reads 32 bytes whatever `len`);
- several OCSP single responses carrying SCTs: their SCTs are reversed as
  one list (OpenSSL reverses each response's list); not applied to DTLS;
  `SCT_print`, `SCT_LIST_print`, `SCT_new*`, `o2i_SCT*` /
  `i2o_SCT*` and `CTLOG_new` are not provided (no target program uses
  them);
- the CT error reason strings (`ERR_LIB_CT`) are absent from the error
  string table: codes are exact, `ERR_error_string` prints them as
  numbers.

## Linux kernel TLS (decisions.md §1.38) (2026-12-26)

No new symbol: `SSL_OP_ENABLE_KTLS`, `SSL_sendfile` and the `BIO_ctrl`
commands behind `BIO_get_ktls_send` / `BIO_get_ktls_recv` (73, 76) already
existed; they now take effect as in OpenSSL 4.0 (`ssl/record/methods/
ktls_meth.c`, `crypto/bio/bss_sock.c`). Core: `tls-proto` §2.3.

| Call | OpenTLS |
|---|---|
| `SSL_CTX_set_options` / `SSL_set_options(SSL_OP_ENABLE_KTLS)` | at the end of the handshake, each direction whose BIO is a socket BIO (`SSL_set_fd`, `BIO_new_socket`) is handed to the kernel when possible: `tls` module present, AES-128-GCM / AES-256-GCM / ChaCha20-Poly1305 in TLS 1.3 or hardened TLS 1.2, no partial record buffered (completed first when the socket allows it), no record size limit below 2^14 for sending; otherwise the connection silently stays in user space, as OpenSSL |
| `BIO_get_ktls_send`, `BIO_get_ktls_recv` | 1 on the socket BIO of an offloaded direction, 0 otherwise (and on every other BIO type); `BIO_set_fd` clears them |
| `SSL_write`, `SSL_read`, `SSL_peek`, `SSL_pending`, `SSL_shutdown`, `SSL_key_update`, `SSL_verify_client_post_handshake` | unchanged behaviour and return codes over the kernel: plaintext written with the same partial-write / `SSL_ERROR_WANT_WRITE` rules, alerts and handshake messages sent with `TLS_SET_RECORD_TYPE`, non-data records received with `TLS_GET_RECORD_TYPE` handed back to the TLS state machine (tickets, `KeyUpdate`, post-handshake authentication, alerts), kernel rekeyed after each TLS 1.3 key update (Linux ≥ 6.14) |
| `SSL_sendfile` | `sendfile(2)` on the socket when the sending direction is in the kernel (pending records and alerts flushed first; `EAGAIN` / `EINTR` / `EBUSY`: -1, `SSL_ERROR_WANT_WRITE`; other errors: `ERR_LIB_SYS` "ktls_sendfile failure"); otherwise -1 with `SSL_R_UNINITIALIZED` (`SSL_R_PROTOCOL_IS_SHUTDOWN` after `close_notify`), as OpenSSL: callers (nginx, Apache) fall back to `SSL_write`. `flags` ignored on Linux, as by OpenSSL |

Deviations: `SSL_OP_ENABLE_KTLS_TX_ZEROCOPY_SENDFILE` is accepted with no
effect (zero-copy `sendfile` seals pages the application may still change);
DTLS and the QUIC interface never use kernel TLS (as OpenSSL). Keys handed to
the kernel are wiped from user space. Validation: `tests/diff/libssl_ktls.c`
(identical output with OpenSSL whether or not the module is loaded: flags,
300 000 bytes each way, key updates both ways, `SSL_sendfile`,
`close_notify`), `policy_libssl_v1w1_refused.c` (`SSL_sendfile` without
kernel TLS).

## PostgreSQL and Valkey (2026-12-31)

Symbols missing for the unmodified Fedora binaries of PostgreSQL 18 and
Valkey 9.1. Validation: `tests/diff/libcrypto_apps_decoder.c`,
`libssl_apps_keyfile.c`, `libssl_apps_readlimit.c` (identical output with
OpenSSL 4.0.4), `policy_apps_dh.c` (refusals), and the `postgres` and
`valkey` groups of `scripts/system-integration.sh`.

| Group | Symbols | Behaviour |
|---|---|---|
| Decoders (`decoder.rs`) | `OSSL_DECODER_CTX_new`, `_free`, `_new_for_pkey`, `_get_num_decoders`, `_set_selection`, `_set_input_type`, `_set_input_structure`, `_set_passphrase`, `_set_pem_password_cb`, `_set_passphrase_ui`, `OSSL_DECODER_from_bio`, `_from_fp`, `_from_data` | key types of the active core, read by `formats-store`; one call reads one PEM block or one DER element (another block type fails, it is not skipped); selection: private key, else public key, else parameters; a context from `_new_for_pkey` is frozen; no terminal prompt for the passphrase |
| Files | `PEM_read_X509`, `SSL_use_PrivateKey_file` | as `PEM_read_bio_X509` and `SSL_CTX_use_PrivateKey_file`; `SSL_use_PrivateKey_file` also works inside the certificate callback |
| BIO | `BIO_get_new_index` | 129 to 255, then -1 |
| Refused | `DH_check` | 0, `*codes` = 1 (`DH_CHECK_P_NOT_PRIME`), DH policy text |

Changed behaviour of existing functions, now as OpenSSL:

- `SSL_CTX_set_cert_cb` is also called on a client, when the server asks for
  a certificate and before the configured certificate or
  `SSL_CTX_set_client_cert_cb`; 0 aborts the handshake;
  `SSL_get_certificate` answers inside it (libpq `sslcertmode=require`);
- during a handshake, nothing is read past the current record (unless
  `SSL_set_read_ahead`): a request sent right after the client's `Finished`
  stays in the socket and wakes the event loop of the server;
- a bad file type in the `*_use_*_file` functions raises
  `SSL_R_BAD_SSL_FILETYPE`.

Deviations:

- `OSSL_DECODER_CTX_get_num_decoders` gives 0 or 1 (OpenSSL counts its
  provider decoders); the provider side of the API (`OSSL_DECODER_fetch`,
  `_CTX_add_decoder`, instances, construct callbacks,
  `_CTX_set_passphrase_cb`) is not exported;
- prohibited types (DH, DHX, DSA, SM2…): `_new_for_pkey` gives a context
  without decoder, and reading fails with the policy text, input unread;
- **PostgreSQL server**: `ssl = on` does not start. The server always loads
  finite-field DH parameters (built in without `ssl_dh_params_file`) and
  stops when `PEM_read_bio_DHparams` refuses them (decisions.md §1.28):
  "DH: could not load DH parameters". `ssl = off` and every client (libpq)
  work. Fedora's `ssl_ciphers = 'PROFILE=SYSTEM'` is a keyword of Fedora's
  OpenSSL patch, refused as by upstream OpenSSL;
- **Valkey**: `tls-dh-params-file` is refused at startup;
  `tls-protocols "TLSv1.2"` starts but accepts no connection, since Valkey
  only disables TLS 1.3 and never lowers the minimum version, which
  decisions.md §1.18 requires.

## HAProxy 3.4 (2026-12-31)

HAProxy 3.4.9 (Fedora build, unmodified) loads and terminates, re-encrypts
and routes TLS on OpenTLS. Validation: `haproxy_cases` of
`scripts/system-integration.sh` (69 cases; peers on the system OpenSSL),
`tests/diff/libcrypto_haproxy.c`, `libssl_haproxy.c`, additions to
`libcrypto_ocsp.c` and `libcrypto_crl.c` (identical output),
`policy_haproxy.c`, `policy_libssl_haproxy.c` (refusals).

### Settings changed in a server callback

The `ClientHello`, server name, certificate, ALPN and OCSP callbacks may read and
change the settings of the connection, as with OpenSSL. **Before this date
the changes were silently dropped**: a client certificate required by
`SSL_set_verify` in a callback (HAProxy `crt-list` line with `verify
required`, or the same call in a server name callback) was not requested.

| Call in the callback | Effect |
|---|---|
| `SSL_set_verify`, `SSL_set_client_CA_list`, `SSL_set1_client_sigalgs_list` | client certificate request and its verification, from any callback that runs before the request (`ClientHello`, server name, certificate, ALPN, OCSP) |
| `SSL_set_min_proto_version`, `SSL_set_max_proto_version`, `SSL_set_options(SSL_OP_NO_TLSv1_x)`, suites, groups | negotiation, from the `ClientHello` callback only (already done afterwards, as in OpenSSL); no version left: handshake refused (`protocol_version`) |
| `SSL_set_max_early_data` | lowers the limit of the context (0: 0-RTT refused); never raises it |
| `SSL_set_SSL_CTX` | certificate, key and chain, certificate callback, signature algorithms, ALPN callback, trust store, OCSP callback, and the suites unless the connection has its own; not the verification mode or options (OpenSSL does not copy them either) |
| `SSL_get_ciphers`, `SSL_get_certificate`, `SSL_get_privatekey`, `SSL_get_verify_mode`, `SSL_get_options`, `SSL_get_min_proto_version`… | current values |

A change that cannot be applied aborts the handshake. Limits:
`SSL_OP_NO_TICKET`, the number of tickets and
`SSL_OP_CIPHER_SERVER_PREFERENCE` set in a callback have no effect on the
current handshake. A resumed session does not run the server name callback
(earlier deviation), so its changes do not apply there; the `ClientHello`
callback always runs, and a session without a client certificate is not
resumed when one is mandatory. If the ALPN callback makes it mandatory once
such a session is resumed, the handshake is refused (OpenSSL lets it through).

### Functions

| Family | Functions | Notes |
|---|---|---|
| Handshake data | `SSL_get_client_random`, `SSL_get_server_random`, `SSL_SESSION_get_master_key`, `SSL_client_hello_get0_ciphers`, `SSL_get_state` | sizes and truncation as OpenSSL. Master key: TLS 1.2 master secret, TLS 1.3 resumption secret; copied to the caller, who must wipe it; the library's copies are wiped. `SSL_get_state`: `TLS_ST_BEFORE`, `TLS_ST_OK`, or during the handshake one state per role (`TLS_ST_SR_CLNT_HELLO`, `TLS_ST_CW_CLNT_HELLO`), not each step |
| Sessions | `SSL_SESSION_set1_id` (at most 32 bytes), `SSL_SESSION_set_time_ex` | |
| Custom extension | `SSL_CTX_add_custom_ext` | only `signed_certificate_timestamp` (18), delivered by a server (HAProxy `.sctl` files); see below |
| Async jobs, renegotiation | `SSL_waiting_for_async`, `SSL_get_all_async_fds`, `SSL_get_changed_async_fds`, `SSL_renegotiate_pending` | none exist: 0 job, 0 descriptor |
| NPN | `SSL_CTX_set_next_protos_advertised_cb`, `SSL_CTX_set_next_proto_select_cb`, `SSL_get0_next_proto_negotiated` | obsolete: the setters return nothing in C, so they queue an error; never negotiated |
| OCSP | `d2i_OCSP_CERTID`, `i2d_OCSP_CERTID`, `OCSP_SINGLERESP_get0_id`, `OCSP_RESPONSE_print` | strict DER; the `flags` of the printer (display of unknown extensions) have no effect |
| X.509 | `X509_CRL_get_ext_d2i` (authority key identifier, CRL number), `AUTHORITY_KEYID_free`, `X509_OBJECT_get0_X509_CRL`, `i2a_ASN1_STRING` | `X509_get_ext_d2i` also gives `AUTHORITY_KEYID` now |
| EC, PEM, RAND | `ECDSA_SIG_get0_r`, `ECDSA_SIG_get0_s`, `EC_POINT_set_affine_coordinates`, `PEM_read_PrivateKey`, `RAND_keep_random_devices_open` | the last one has no effect (no device kept open) |
| Providers | `OSSL_PROVIDER_do_all`, `OSSL_PROVIDER_get0_name`, `OSSL_PROVIDER_set_default_search_path`, `EVP_set_default_properties` | the path is only shown in the error of a refused module |
| Configuration | `NCONF_new`, `NCONF_free` | empty object, for `X509V3_EXT_nconf`; a `CONF_METHOD` is refused (`conf` removed, decisions.md §1.12) |

### Deviations and refusals

- `SSL_CTX_add_custom_ext`: another extension type, a context other than
  `ClientHello`, TLS 1.2 `ServerHello` and TLS 1.3 `Certificate`: 0 with an
  error. A client connection of a context holding such an extension does not
  start. The callback is called for the leaf certificate only, never on a
  resumption; a malformed SCT list fails the handshake.
- `EVP_set_default_properties`: a query that no OpenTLS algorithm satisfies
  (`fips=yes`) is refused at once; OpenSSL accepts it, then every fetch
  fails.
- Info callback: `SSL_CB_ACCEPT_LOOP` is not reported. HAProxy uses it to
  shorten the lifetime of a TLS 1.3 session at each resumption; on OpenTLS
  the lifetime stays the one of the context.
- QUIC (`bind quic4@`): not usable. HAProxy's default curve list contains
  P-521 (removed), so the configuration is refused; with `curves
  X25519:P-256:P-384` HAProxy starts, but its own packet protection needs
  `EVP_aes_128_ctr` (public unauthenticated mode, removed): no connection is
  established. TCP is unaffected.
- Finite-field DH parameters (`ssl-dh-param-file`): removed, refused.

## OpenSSH, modern profile (2026-12-31)

Functions imported by OpenSSH 10.6p1 as built by Fedora (`ssh`, `sshd`,
`sshd-session`, `sshd-auth`, `ssh-keygen`, `ssh-agent`, `ssh-add`): all 228
symbols are exported, 50 of them new. Modules: `bn/arith.rs`,
`ec_key/objects.rs`, `rsa_key/factors.rs`, `pkey/checks.rs`,
`pkey/lowlevel.rs`, `pem/lowlevel.rs`, `asn1/octets.rs`, `cipher/ivgen.rs`,
`legacy/refused.rs`. Tests: `libcrypto_ssh.c` (differential),
`policy_ssh.c` (refusals), group `ssh` of `scripts/system-integration.sh`.

### What works today

| Program | State on OpenTLS |
|---|---|
| `ssh-keygen` | works: Ed25519, ECDSA P-256 / P-384 and RSA keys, fingerprints, passphrases, PEM / PKCS#8 / RFC 4716 conversions, certificates, `sshsig`, hashed `known_hosts` |
| `ssh` | loads, negotiates, then **fails cleanly at the end of the key exchange**: Fedora's OpenSSH derives every session key with `EVP_KDF` `SSHKDF`, removed from OpenTLS (decisions.md §1.12) |
| `sshd` | **does not start** ("no hostkeys available"): OpenSSH keeps private keys encrypted in memory with raw AES-256-CTR (`sshkey_shield_private`, a constant of its source), refused (CLAUDE.md §0.2); then the same `SSHKDF` |
| `ssh-agent` | starts, but **refuses every key** ("agent refused operation"), same in-memory AES-256-CTR |

These two mechanisms are the only obstacles found: with a test-only preload
library (not part of OpenTLS) standing in for them, the whole profile below
passes in both directions against the system OpenSSL and between two
OpenTLS sides, inside the seccomp sandbox. No configuration avoids them.

### Implemented

| Family | Symbols | Notes |
|---|---|---|
| BIGNUM | `BN_add`, `BN_add_word`, `BN_mod_word`, `BN_lshift`, `BN_rshift`, `BN_set_bit`, `BN_is_negative`, `BN_rand`, `BN_is_prime_ex`, `BN_print_fp` | Constant time with respect to the values (shift counts and bit indexes are public), results of at most 32768 bits. `BN_rand` uses the private generator. `BN_is_prime_ex` is the test of RSA key generation, at least 64 rounds (128 above 2048 bits), variable-time; callback never called |
| EC | `EC_GROUP_cmp`, `EC_GROUP_get_order`, `EC_GROUP_get_cofactor`, `EC_GROUP_set_asn1_flag`, `EC_POINT_is_at_infinity`, `EC_POINT_set_affine_coordinates`, `EC_KEY_new`, `EC_KEY_dup`, `EC_KEY_set_group`, `o2i_ECPublicKey` | `EC_KEY_new` has no group; scalar and point are refused until one is set |
| RSA | `RSA_set0_factors`, `RSA_get0_factors`, `RSA_set0_crt_params`, `RSA_get0_crt_params`, `RSA_blinding_on`, `RSAPublicKey_dup` | Private operations are always blinded: `RSA_blinding_on` has nothing to do |
| EVP_PKEY | `EVP_PKEY_set1_RSA`, `EVP_PKEY_set1_EC_KEY`, `EVP_PKEY_get1_EC_KEY`, `EVP_PKEY_cmp`, `EVP_PKEY_public_check`, `EVP_PKEY_set_params` | Public keys are validated when the `EVP_PKEY` is built: `public_check` only tells whether there is one |
| PEM, ASN.1, parameters | `PEM_write(_bio)_RSAPrivateKey`, `PEM_write(_bio)_ECPrivateKey`, `PEM_write_RSAPublicKey`, `PEM_write_RSA_PUBKEY`, `PEM_write_EC_PUBKEY`, `PEM_read_RSAPublicKey`, `PEM_read_PUBKEY`, `d2i_ASN1_OCTET_STRING`, `OSSL_PARAM_BLD_push_int` | |
| AES-GCM (no new symbol) | `EVP_CTRL_GCM_SET_IV_FIXED`, `EVP_CTRL_GCM_IV_GEN` | Nonces generated by the context (SP 800-38D §8.2.1). Refused before 2026-12-31 |

### Refused (`policy_ssh.c`)

| Call | OpenTLS |
|---|---|
| `AES_set_encrypt_key` | -1, ECB policy text, key schedule zeroed |
| `AES_encrypt` | ECB policy text queued; the output block is **fresh random bytes**. It returns `void` and OpenSSH's UMAC ignores the failure of `AES_set_encrypt_key`: an untouched output would give back the plaintext, zeros would give a MAC whose key and pad everybody knows. A random block gives a MAC nobody can predict and that never matches the peer's: the connection fails. If the random generator fails, the process is aborted |
| `DH_new`, `DH_set0_pqg`, `DH_set0_key`, `DH_get0_pqg`, `DH_get0_key` | `NULL` / 0 / outputs set to `NULL`, DH policy text |
| `EC_GROUP_set_asn1_flag(…, 0)`, `EVP_PKEY_set_params` with explicit `encoding` | explicit parameters: policy text, the curve stays named |
| `EVP_PKEY_set_params` with compressed or hybrid `point-format` | 0, not provided |
| Low-level RSA below 2048 bits, PEM encryption (`enc` not null) | 0, policy text, nothing written |

### Deviations

- `SET_IV_FIXED` / `IV_GEN` never give the same nonce twice: data before the
  first `IV_GEN` is refused, an IV passed to `EVP_*Init*` ends the
  generation, and a copied context does not generate.
- `o2i_ECPublicKey` leaves the key unchanged when it fails (OpenSSL leaves
  the invalid point in it). An `EC_KEY` whose group was replaced after its
  point was set cannot become an `EVP_PKEY`.
- `EVP_PKEY_set_params` also works on a key set by `EVP_PKEY_set1_EC_KEY`
  (OpenSSL: `EVP_R_INVALID_KEY`); `encoded-pub-key` is refused on an EC key
  that holds a private scalar.
- A wrong passphrase on an OpenSSH key file encrypted with AES-GCM is
  reported by `ssh-keygen` as "error in libcrypto" instead of "incorrect
  passphrase": the tag is checked before any plaintext is written
  (decisions.md §1.16). PKCS#8 files give the usual message.

### Seccomp sandbox

`sshd-auth` runs under a filter that kills the process on `mlock`,
`munlock`, `prctl`, `memfd_secret`… The locked memory pool of `crypto-core`
called the first two and was killed. It no longer calls `munlock` (`munmap`
unlocks) and first asks for a page with `mmap(MAP_LOCKED)`, which the filter
answers with `EINVAL`: secrets allocated inside the sandbox are then guarded,
excluded from core dumps and wiped, but **not locked against swap**. Outside
such a filter nothing changes. The encrypted vault with `memfd_secret`
(decisions.md §1.39) is not used by the C ABI.

### Profile

Exact lists; the default lists of OpenSSH and of Fedora's crypto policy
prefer or include algorithms that OpenTLS refuses (`chacha20-poly1305`,
`aes*-ctr`, UMAC, `diffie-hellman-*`, P-521), and a connection that
negotiates one of them fails. Client (`ssh_config`) and server
(`sshd_config`):

```text
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,ecdh-sha2-nistp256,ecdh-sha2-nistp384
Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com
MACs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com
HostKeyAlgorithms ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com,ecdsa-sha2-nistp384-cert-v01@openssh.com,ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,rsa-sha2-512,rsa-sha2-256
PubkeyAcceptedAlgorithms ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com,ecdsa-sha2-nistp384-cert-v01@openssh.com,ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,rsa-sha2-512,rsa-sha2-256
CASignatureAlgorithms ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,rsa-sha2-512,rsa-sha2-256
RequiredRSASize 2048
```

(`MACs` is not used with AES-GCM; it is stated so that UMAC is never
offered.) Key files: `ssh-keygen` encrypts with `aes256-ctr` by default,
which fails and leaves the file unchanged. Use one of:

```text
ssh-keygen -t ed25519 -Z aes256-gcm@openssh.com
ssh-keygen -t ed25519 -m PKCS8
```

An existing key encrypted with `aes256-ctr` is converted once with the system
OpenSSL: `ssh-keygen -p -Z aes256-gcm@openssh.com -f KEY`.
