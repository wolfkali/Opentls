# Specification — `compat-openssl` (v1 active)

`compat-openssl` exposes OpenTLS's targeted C ABI compatibility (`extern "C"`) to native callers by translating C calls to the Rust business crates (decision 1.2). Cryptographic logic lives in `crypto-core`, and format/certificate/protocol parsing lives in `formats-store`, `pki-x509` and `tls-proto`.

- **Dependencies**: may depend on `crypto-core`, `formats-store`, `pki-x509` and `tls-proto`; does not depend on `cli` for business logic.
- **Safety & `unsafe`**: with `opentls-ffi`, one of the two crates where `unsafe` is structurally required for a C ABI. Every `unsafe` block must be isolated, minimal and carry a `// SAFETY:` comment stating: (a) non-nullness and alignment, (b) validity of the memory range / bounds, and (c) lifetime and exclusive access.

---

## 1. ABI contracts (`extern "C"`) & v1 active scope

- **Targeted scope**: subset of C symbols needed by the target binaries and integrations (`EVP_*`, `X509_*`, `SSL_*` required by the v1 active scope), explicitly rejecting any algorithm, protocol (`SSLv2` to `TLS 1.1`, `DTLS 1.0`, TLS 1.2 and DTLS 1.2 outside the hardened profile) or format forbidden by the *fail-closed* policy (decisions 1.9, 1.12 and 1.18).
- **Target binaries** (decisions.md §1.28):
  - *Third-party programs*: unmodified Fedora binaries run on OpenTLS by `scripts/system-integration.sh`: nginx, lighttpd, Apache httpd (`mod_ssl`), curl / libcurl, Python (`ssl`, `hashlib`), wget, `sha256sum`, git, ldapsearch, rsync, sqlcipher (its CBC encryption is refused), HAProxy 3.4 (TCP), Valkey 9.1 (TLS 1.3) and PostgreSQL 18 (clients; the server does not start with `ssl = on`, §1.40). Last recorded full run, 2026-12-31: 298 cases ok, 0 failures. The exported symbols are those these programs and the test programs below import, plus their direct OpenSSL 4.0 neighbours.
  - *Test programs*: the differential programs `crates/compat-openssl/tests/diff/libcrypto_*.c` and `libssl_*.c` (each linked once against the system OpenSSL and once against OpenTLS, outputs compared by `scripts/compat-openssl-diff.sh`), the `policy_*.c` programs (OpenTLS only, compared with `.expected`), and the interoperability programs `tests/interop/ssl_client.c`, `ssl_server.c` and `ssl_resume.c` (built on OpenTLS, run against `openssl s_server` / `s_client` by `scripts/libssl-interop.sh`: TLS 1.3 and hardened 1.2, resumption, key log, mTLS).
  - *Not targets*: the `openssl` command-line tool (replaced by `opentls`, §1.28). `ngtcp2` is known not to work end to end (decisions.md §1.21: ECB / raw ChaCha20 refused). `ssh`, `sshd` and `ssh-agent` load but do not work (decisions.md §1.40); `ssh-keygen` does (`docs/status.md` §4).
- **Algorithms without an OpenSSL 4.0 provider** (decisions.md §1.36): HQC, Classic McEliece, FN-DSA, composite ML-DSA, LMS / HSS and XMSS / XMSS^MT are reachable only through the generic `EVP_PKEY` functions by name (`EVP_PKEY_CTX_new_from_name`, `EVP_PKEY_generate`, `EVP_PKEY_new_raw_*_key_ex`, `EVP_PKEY_fromdata`, `EVP_PKEY_encapsulate` / `decapsulate`, `EVP_DigestSign` / `EVP_DigestVerify`), with OpenSSL's semantics; LMS mirrors OpenSSL 3.6+'s verification-only `LMS` type, XMSS / XMSS^MT follow it. No function is invented. The names (OpenTLS-specific except `LMS`) and the deviations are listed in `docs/compat-openssl-abi.md` ("§1.36"). Protocols OpenSSL has no API for (Exported Authenticators, Delegated Credentials, PSK Importer, DTLS Connection ID) stay out of this crate.
- **Opaque types**: expose Rust handles as opaque pointers, declared as incomplete types in the C headers and never dereferenced from C. They are ordinary Rust structures allocated by `Box::into_raw` (`ffi::into_raw`), so their layout is not `#[repr(C)]`. The only `#[repr(C)]` types are the few structures whose fields C code reads or writes directly, as OpenSSL's headers expose them (`OSSL_PARAM`, `ASN1_TYPE`, `BIO_METHOD`-like tables, `struct tm`, callback tables).
- **Printing / formatting (`display`)**: delegate text formatting to the `display` modules of the business crates (`formats-store`, `pki-x509`) rather than reimplementing it in `compat-openssl`.

---

## 2. Runtime safeguards: `catch_unwind` & strict validation

- **Panic safety net**: wrap every `pub unsafe extern "C" fn` entry point in `std::panic::catch_unwind` (with a controlled `AssertUnwindSafe`) so that no panic ever crosses the C ABI boundary (decision 1.1). A caught panic is turned into a deterministic fatal error and recorded in the current error stack; it never replaces normal `Result`-based error handling.
  Implementation: `ffi::guard(failure value, || …)` at the top of every entry point, macros included; the failure value is the function's error value (`NULL`, 0, `()`), and for comparisons the error value they return on a null argument (never "equal"). Checked by `scripts/check-ffi-guard.py`, called by `scripts/check.sh` (2026-12-06: 304 of the 732 entry points were not yet wrapped and have been wrapped); 2026-12-15: 1,119 exported symbols (885 in `libcrypto.so.4`, 234 in `libssl.so.4`), every Rust entry point checked, the body having to be a single `guard` call.
- **Pointer and length validation**:
  - Check `ptr.is_null()` on every mandatory input or output pointer before any access.
  - Check lengths (`len == 0` vs null pointer, anti-DoS caps, explicit checked `checked_*` / `wrapping_*` arithmetic per decision 1.1).
  - Check for no memory overlap and exclusive access (`&mut` vs `&`) before creating any slice or writing into a caller buffer.
    Implementation: `ffi::overlap` classifies an input / output pair (disjoint, exact in-place, partial) from the addresses alone; the `EVP_*Update` entry points refuse a partial overlap (`EVP_R_PARTIALLY_OVERLAPPING`) and copy the input into a wiped internal buffer before writing in place. Every other output is first computed into an internal buffer and copied by `ffi::write` once the borrowed input is no longer used.
  - Strictly bound every C string (`*const c_char`) with an explicit maximum length before reading.
- **Concurrency**: avoid any shared global lock on the hot path; keep state isolated per context/session or in an immutable `OnceLock`.

---

## 3. Ownership, lifecycle & error handling

- **`*_new` / `*_free` pairs**: every resource allocated on the Rust side and handed to the C caller is freed only by its dedicated `*_free` function (idempotent on a null pointer).
- **Zeroization before freeing**: sensitive structures and buffers are wiped (`Secret*` / `Zeroize` / `ZeroizeOnDrop`) before deallocation (decision 1.1).
- **Return codes & error stack**: translate Rust errors (`Result<..., Error>`) into deterministic C return codes and a bounded thread-local error stack (without exposing secrets, per decision 1.2).

---

## 4. Differential tests, sanitizers & fuzzing

- **Differential tests against `openssl`**: compare inputs, outputs, return codes and the error stack (normalising `file.c:line` and the thread ID per decision 1.2) on nominal and error cases (forbidden parameters, truncated buffers, malformed inputs).
- **Fuzzing (`fuzz/`) & sanitizers**: subject the `extern "C"` entry points and exposed decoding layers to *fuzzing* and *sanitizers* (memory, UB, leaks) to guarantee no panic, UB or out-of-bounds access.
  Implementation (2026-12-15): `fuzz/fuzz_targets/compat_*.rs` link the crate as an rlib and call the C entry points (`d2i_X509` with re-encoding check, `d2i_X509_REQ`, `PEM_read_bio_X509` / `PrivateKey` / `PUBKEY`, `d2i_AutoPrivateKey`, `d2i_PUBKEY`, `d2i_SSL_SESSION`, `OBJ_txt2obj`, `BN_hex2bn` / `BN_bin2bn`, `SSL_CONF_cmd`, `OSSL_PARAM` arrays given to AES-GCM / HMAC / HKDF contexts, `OSSL_ECHSTORE_read_echconfiglist` / `read_pem`); a panic hook aborts before `ffi::guard` swallows the panic, so libFuzzer reports it. Run by `scripts/fuzz.sh`. Revocation and PKCS#12 targets (2026-12-18): `compat-crl` (optional issuer certificate then a CRL: `d2i_X509_CRL` with re-encoding check, every accessor, extension and `X509_REVOKED` entry, `X509_CRL_get0_by_serial` / `get0_by_cert`, `X509_CRL_verify` against the issuer's key, `X509_STORE_add_crl` and a `X509_V_FLAG_CRL_CHECK` verification), `compat-ocsp` (issuer and subject certificates then a response: `d2i_OCSP_RESPONSE` with re-encoding check, `OCSP_response_get1_basic`, singles and statuses, `OCSP_check_validity` under several `nsec` / `maxsec`, `OCSP_resp_find_status` / `OCSP_resp_find` with SHA-1 and SHA-256 `CertID`s from `OCSP_cert_to_id`, `OCSP_id_cmp`, `OCSP_basic_verify` with a store and eleven flag combinations), `compat-pkcs12` (`d2i_PKCS12` with re-encoding check, `PKCS12_mac_present`, `PKCS12_verify_mac` and `PKCS12_parse` with all and partial outputs under three passwords; a failed `PKCS12_parse` must leave no object to the caller). Their seeds (`gen-seeds`) are CRLs and OCSP responses signed by a CA generated at seed time, and PKCS#12 files (PBMAC1 + PBES2, plaintext bags, no MAC) at two PBKDF2 iterations. `PKCS12_verify_mac` / `PKCS12_parse` use the default `DecryptLimits` of `formats-store` (10 million PBKDF2 iterations per derivation, 30 million per file), which a C caller cannot lower: a mutated iteration count would make one input take tens of seconds, so `compat-pkcs12` first checks, through `formats_store::pkcs12` with the same password and low bounds, that the input stays within 2,048 iterations per derivation and 8,192 per file, and otherwise only runs the cheap calls. First campaign (900 s per target): `compat-pkcs12` found that a failed `PKCS12_parse` (key read, then a certificate bag that is not a valid certificate) returned 0 with `*pkey` set, so a caller following OpenSSL's contract leaked the key; fixed (objects handed over only on success, regression test `pkcs12::tests::parse_failure_leaves_no_object`), then 0.89 M executions without a crash (3,663 edges); `compat-crl` 5.1 M executions (5,204 edges), `compat-ocsp` 0.87 M executions (5,111 edges): no crash, leak or timeout. No run of these programs under ASan / UBSan or valgrind is recorded yet (the C ABI of the native API has one: `opentls-ffi.md` §14.1).

## 5. Linux coexistence & advanced safeguards

- **Linux coexistence**: control symbol visibility (`OPENSSL_3.0.0` … `OPENSSL_4.0.0`, decision 1.2) to avoid collisions when loading or injecting into `.rpm` / `.deb` packages.
- **Output buffers**: cleanly refuse buffers that are too small, without uncontrolled partial writes or overflow.
- **Deferred extensions**: additional C entry points outside the v1 active scope, or specific third-party adapters, stay framed as deferred or optional extensions.

## Status

Provided symbols, test method and deliberate deviations: `docs/compat-openssl-abi.md`.
