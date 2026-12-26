# `opentls-ffi`: C ABI of the native OpenTLS API

Decision: `decisions.md` §1.34. Crate `crates/opentls-ffi`, header
`crates/opentls-ffi/include/opentls.h`, library `libopentls.so.0`, Python
binding `bindings/python/opentls`. This document fixes the conventions every
function follows; the header is the reference for the exact list.

## 1. Scope and layering

- `opentls-ffi` depends on `opentls` only (never on `compat-openssl` nor on
  the core crates): every function translates one call of the native API.
  No cryptographic, PKI or protocol logic, no parsing of its own (CLAUDE.md
  §0.3, applied to this crate by §1.34).
- It covers the five blocks of `docs/specs/opentls-api.md` §6 as they land
  in `opentls`. A function exists only when it is backed by an `opentls`
  item; nothing is exposed in C first.
- It is independent of `compat-openssl`'s OpenSSL ABI: different library,
  different symbols, different conventions.

## 2. Naming

- Every exported symbol is a function prefixed `otls_`; macros are prefixed
  `OTLS_`; types are `otls_<name>` (opaque structures).
- `otls_<object>_<verb>` (`otls_certificate_from_pem`,
  `otls_connection_send`); constructors `*_new` / `*_from_*`; destructors
  `*_free`. A getter whose name would equal a type name takes `get_`
  (`otls_connection_get_info` returns an `otls_connection_info`), since C
  types and functions share one namespace.

## 3. Safety of every entry point

Same contract as `compat-openssl` (`docs/specs/compat-openssl.md` §2):

1. **Panic guard.** Every `extern "C"` body is one call to `ffi::call`
   (status-returning functions) or `ffi::guard` (accessors, `*_free`),
   which wrap `std::panic::catch_unwind`. A caught panic becomes
   `OTLS_ERR_INTERNAL` with a last-error message; no panic crosses the
   boundary. `scripts/check-ffi-guard.py` checks every entry point.
2. **Validation before dereferencing.** Required pointers are checked for
   NULL (`OTLS_ERR_NULL_POINTER`) before any work is done, so a NULL output
   pointer never wastes or leaks a result. Input buffers: `len == 0` accepts
   a NULL pointer, `len > OTLS_MAX_INPUT` (64 MiB) is refused. C strings are
   read up to `OTLS_MAX_CSTRING` (4096) bytes and must be UTF-8.
3. **`unsafe`.** Allowed in this crate only (with `compat-openssl`): one
   unsafe operation per block, each with a `// SAFETY:` comment stating
   non-nullness and alignment, validity over the length, lifetime and
   exclusive access. All access to caller memory goes through the `ffi`
   module.
4. **Ownership.** A handle returned to C is freed only by its own `*_free`;
   `*_free(NULL)` does nothing. Freeing twice, or using a handle after
   freeing it, is undefined behaviour (as in any C library).

## 4. Status codes and the last error

- Every function returns `otls_status` (`int`) unless documented otherwise
  (accessors of `otls_buffer`, `*_free`, `otls_version`,
  `otls_last_error_*`). `OTLS_OK` is 0.
- Values 1 to 999 are `opentls::Error::code()` (`opentls-api.md` §6.5.1),
  unchanged: `OTLS_ERR_IO` 1, `PROTOCOL` 2, `ALERT_RECEIVED` 3,
  `CERTIFICATE` 4, `PROHIBITED` 5, `CONFIG` 6, `INVALID_INPUT` 7,
  `DECRYPTION` 8, `CRYPTO` 9, `CLOSED` 10, `POLICY` 11, `BAD_SIGNATURE` 12
  (a signature that does not verify; malformed signature bytes stay
  `INVALID_INPUT`). A code is never reused nor renumbered.
- Values from 1000 belong to the C ABI: `OTLS_ERR_INTERNAL` 1000 (panic
  caught), `OTLS_ERR_NULL_POINTER` 1001. A too large input or an unknown
  enumeration value is `OTLS_ERR_INVALID_INPUT`.
- **Last error, per thread.** Each status-returning call clears the calling
  thread's last error on entry and records it on failure:
  - `otls_last_error_message()`: NUL-terminated constant text (never peer
    data, keys or passwords), `""` after a success, never NULL; valid until
    the next `otls_*` call on the same thread (other than
    `otls_last_error_*`);
  - `otls_last_error_alert()`: TLS alert code sent or received, or -1;
  - `otls_last_error_certificate()`: `OTLS_CERT_*` reason
    (`opentls::CertificateError::code()`, 1 to 11) for
    `OTLS_ERR_CERTIFICATE`, otherwise 0.
- On failure, output parameters are left untouched.

## 5. Data types

| C | Meaning |
| :--- | :--- |
| `const uint8_t *ptr, size_t len` | input bytes, borrowed for the call only |
| `otls_buffer **out` | variable-length result, owned by the caller |
| `const char *` | NUL-terminated UTF-8, at most `OTLS_MAX_CSTRING` bytes |
| `int` (boolean) | 1 or 0; inputs: any non-zero value is true |
| `int64_t` | time, seconds since the Unix epoch |
| `const int64_t *time` | optional verification time: NULL means now |
| `uint64_t now_ms` | DTLS clock: milliseconds since the connection's origin (§10.1) |
| `uint16_t` | IANA code points (versions, suites, groups) |
| `int` (enumeration) | `OTLS_*` constants; unknown input values refused, unknown output values read 255 |

**Buffers.** There is no caller-provided output buffer and no size query:
every variable-length result is an `otls_buffer`, read with
`otls_buffer_data` / `otls_buffer_len` and released by `otls_buffer_free`,
which wipes the content (volatile writes) before freeing it. The content is
always followed by one NUL byte not counted in the length, so text results
(PEM, names) can be used as C strings. Two functions lend library memory instead (§8: `otls_connection_read_buffer`, `otls_connection_peek_plaintext`), valid until the next non-const call on the connection. The only caller buffers are receive
buffers (`otls_connection_recv`, `otls_stream_read`), filled up to their
capacity with the count returned. A function that may have nothing to
return ("next datagram", "peer transport parameters", QUIC secrets of a
level) returns `OTLS_OK` with `*out` = NULL. Secret results (opened
plaintext, QUIC traffic secrets) are ordinary buffers: wiped by
`otls_buffer_free`. Optional scalars come with an `int *present` flag.

## 6. Certificates, trust stores, identities

`otls_certificate` (immutable): `from_pem`, `from_der`, `to_pem`, `to_der`,
`subject`, `issuer`, `serial_hex`, `not_before`, `not_after`, `public_key`,
`verify` (signature by the certificate's key; the certificate itself is not
validated), `subject_alt_name_count` / `subject_alt_name(index, &type,
&value)` (`OTLS_SAN_DNS` 1, `IP` 2 in text form, `EMAIL` 3, `URI` 4).
`otls_trust_store` (`opentls::TrustStore`): `new`, `system` (distribution
bundle), `from_pem_file`, `add_pem`, `add_certificate`, `len`.
`otls_shared_trust_store` (`opentls::SharedTrustStore`): `new` (copy of a
store), `replace` (thread-safe; configurations using it see the new anchors
at their next handshake), `free` (configurations keep their reference).
`otls_identity`: `from_pem`, `from_pem_with_password`, `from_pkcs12`
(wrong password: `OTLS_ERR_DECRYPTION`), `from_key_pair(chain, key)`,
`to_encrypted_pkcs8_pem`, `to_pkcs12`, `sign`.

### 6.1 Keys and signatures (API block 1 and §6.2 signatures)

`otls_key_pair`: `generate(profile)` (`OTLS_PROFILE_*`: the algorithm
follows the profile, never named), `from_pem` (`password` NULL for an
unencrypted key), `from_pkcs8_der`, `from_encrypted_pkcs8_der`,
`to_encrypted_pkcs8_pem` / `_der` (the only private key export),
`public_key`, `profile` (`OTLS_PROFILE_UNKNOWN` -1 for a key of no
profile), `sign`. `otls_public_key`: `from_pem`, `from_der`, `to_pem`,
`to_der`, `profile`, `verify`. A signature is the bytes of a signature
envelope (`docs/specs/envelope.md`): `verify` returns `OTLS_OK` only for a
valid one, `OTLS_ERR_BAD_SIGNATURE` when it does not verify (other data,
other key, other algorithm), `OTLS_ERR_INVALID_INPUT` when the bytes are not
a signature envelope. Key pairs imported from PKCS#8 also cover the twelve
SLH-DSA sets (FIPS 205; `envelope.md` §3), which no profile generates
(`profile` returns `OTLS_PROFILE_UNKNOWN`).

#### 6.1.1 Batch signature verification (decisions.md §1.38)

`otls_verify_many(keys, data, data_lens, signatures, signature_lens,
count, verdicts)` (`batch.rs`) verifies `count` items given as parallel
arrays: item `i` is `keys[i]`, `data[i]` over `data_lens[i]` bytes and the
signature envelope `signatures[i]` over `signature_lens[i]` bytes;
`verdicts[i]` receives the status `otls_public_key_verify` would return for
the item (`OTLS_OK`, `OTLS_ERR_BAD_SIGNATURE`, `OTLS_ERR_INVALID_INPUT` for
malformed envelope bytes). Return value: `OTLS_OK` when every item
verified (also `count == 0`, where every array may be NULL),
`OTLS_ERR_BAD_SIGNATURE` when at least one did not (last error: "N of M
signatures did not verify"), otherwise an argument error with `verdicts`
untouched: NULL array, key or data pointer (`OTLS_ERR_NULL_POINTER`),
`count` above `OTLS_MAX_BATCH` (65 536), misaligned array, or `verdicts`
overlapping one of the input arrays (`OTLS_ERR_INVALID_INPUT`). Every
pointer and length is checked before any verification; the verdicts are
written last, once no reference into the caller's memory remains. Over
`opentls::batch::verify_many` (opentls-api.md §6.6): Ed25519 and ML-DSA
items verified together, other algorithms one by one. Python:
`verify_many(items)` → list of statuses.

### 6.2 Encryption at rest and passwords (API block 2)

`otls_sealing_key`: `generate`, `id` (8 bytes), `seal(plaintext, aad)` →
envelope bytes, `open(envelope, aad)` → plaintext buffer (wiped on free;
wrong key, AAD or altered envelope: `OTLS_ERR_DECRYPTION`), `to_protected`
/ `from_protected` (Argon2id under a password, the only export),
`otls_password_kdf_derive(profile, password, salt ≥ 16 bytes)`.
`otls_envelope_kind` (`OTLS_ENVELOPE_SEALED` 1, `SIGNATURE` 2,
`PASSWORD_HASH` 3, `PROTECTED_KEY` 4, `PROTECTED_KEM_KEY` 5) for stored
bytes.
`otls_password_hash` (random salt, envelope bytes to store) and
`otls_password_verify` (`OTLS_OK` or `OTLS_ERR_DECRYPTION`, constant-time
comparison).

### 6.2.1 Key encapsulation, raw and external signatures (decisions.md §1.35)

Backed by `opentls-api.md` §6.2.1 and §6.2.2 (`src/pqc.rs`).

- `OTLS_KEM_*` (1 `ML_KEM_512` to 16 `MCELIECE_8192128F`, in
  `KemAlgorithm::ALL` order; also the low byte of the protected-KEM-key
  envelope code), `otls_kem_algorithm_name`.
- `otls_decapsulation_key`: `generate(profile)` (ML-KEM-768 / 1024),
  `generate_with(algorithm)`, `from_bytes(algorithm, raw)`, `from_pem`
  (ML-KEM PKCS#8, `password` NULL for an unencrypted key),
  `to_protected` / `from_protected` (password envelope, the only export;
  `OTLS_ERR_DECRYPTION` for a wrong password), `algorithm`,
  `encapsulation_key`, `decapsulate` (32-byte secret buffer, wiped on
  free), `free`.
- `otls_encapsulation_key`: `from_bytes(algorithm, raw)`, `to_bytes`,
  `algorithm`, `encapsulate(key, &ciphertext, &secret)` (both outputs
  checked for NULL first; on failure neither is written), `free`.
- FN-DSA: `otls_key_pair_from_raw_private_key`, `otls_public_key_from_raw`,
  `otls_public_key_to_raw` (`*out` NULL for keys with a DER form); signing
  and verification use `otls_key_pair_sign` / `otls_public_key_verify`;
  exports are refused (`OTLS_ERR_INVALID_INPUT`).
- `otls_signature_from_raw(key, value)`: envelope bytes around a signature
  made outside OpenTLS (for HSS / XMSS / XMSS^MT keys, which only verify),
  for `otls_public_key_verify` / `otls_certificate_verify`;
  `otls_signature_raw_value` gives the value of envelope bytes.
- Composite ML-DSA keys and hash-based certificates need no new function
  to be imported and used (`otls_key_pair_from_pem`,
  `otls_certificate_public_key`, `otls_certificate_chain_verify`).
- Composite ML-DSA generation (decisions.md §1.36): `OTLS_COMPOSITE_*`
  (1 `MLDSA44_RSA2048_PSS` to 15 `MLDSA87_RSA4096_PSS`, in
  `CompositeAlgorithm::ALL` order; 0 `OTLS_COMPOSITE_UNKNOWN`: not a
  composite key, 255: a variant unknown to this header),
  `otls_composite_algorithm_name`, `otls_key_pair_generate_composite`
  (outside every profile; exported only through
  `otls_key_pair_to_encrypted_pkcs8_*`), `otls_key_pair_composite_algorithm`,
  `otls_public_key_composite_algorithm`. Python: `KeyPair.generate_composite`,
  `KeyPair.composite_algorithm`, `PublicKey.composite_algorithm`,
  `composite_algorithm_name`, `COMPOSITE_*`.

### 6.2.2 Batch AEAD and hashing (decisions.md §1.38)

`otls_aead_key_new(OTLS_AEAD_*, key)` (`AES_128_GCM` 1, `AES_256_GCM` 2,
`CHACHA20_POLY1305` 3; wiped by `otls_aead_key_free`).
`otls_aead_seal_many(items, count)` / `otls_aead_open_many(items, count)`
over an array of `otls_aead_item` (`key`, 12-byte `nonce`, `aad` /
`aad_len`, `buf` / `len` processed in place, 16-byte `tag` written by
sealing and read by opening, `status` written by the call): one status
per item; the call returns `OTLS_OK` only if every item succeeded, else
the first failed item's status (with its last error), the other items
being processed all the same. Opening verifies every tag in constant time
before decrypting: an item with a wrong tag keeps its ciphertext
(`OTLS_ERR_DECRYPTION`). `otls_hash_many(OTLS_HASH_*, inputs, count,
output_len, out, out_len)` over `otls_hash_input` (`data`, `len`): digest
`i` at `out + i·output_len`, `out_len` exactly `count·output_len`.

Like `otls_verify_many`'s verdicts (§6.1.1), these write into caller
memory (§5): the batch works in place, as `opentls::batch` does
(`batch/aead.rs`). Before any slice is built, the call checks every
pointer (NULL only with a zero length), the caps (`OTLS_MAX_BATCH` items,
64 MiB per buffer) and that
the regions it writes (item array, buffers, tags of sealing, hash output)
are pairwise disjoint and overlap none of the regions it reads (nonces,
AAD, tags of opening, messages, input array): otherwise
`OTLS_ERR_INVALID_INPUT` and nothing is touched. These two structs are the
only `#[repr(C)]` types of the header; the ABI snapshot records their
fields.

### 6.3 PKI and validation (API block 4)

- `otls_certificate_chain`: `from_pem` (end entity first), `len`, `get`,
  `to_pem`, `verify(store, purpose, server_name, time)`:
  `OTLS_PURPOSE_SERVER` 1 with a host name or IP address (RFC 9525),
  `OTLS_PURPOSE_CLIENT` 2 and `OTLS_PURPOSE_ANY` 3 with `server_name` NULL;
  refusal: `OTLS_ERR_CERTIFICATE` with its `OTLS_CERT_*` reason. Result:
  `otls_verified_chain` (`len`, `get`: end entity first, anchor last;
  `end_entity`, `anchor`: new `otls_certificate` copies).
- `otls_csr_builder`: `new`, `set_common_name`, `set_organization`,
  `set_country`, `add_dns_name`, `add_ip_address` (text form), `add_email`,
  `build(key)` (builder stays usable). `otls_certificate_request`:
  `from_pem`, `from_der`, `to_pem`, `to_der`, `subject`, SAN accessors as for
  certificates, `verify_signature` (`OTLS_ERR_BAD_SIGNATURE`).
- `otls_crl`: `from_der`, `from_pem`, `issuer`, `this_update`,
  `next_update` (with `present`), `to_der`. `otls_ocsp_response`:
  `from_der`. Neither is checked when parsed.
- `otls_revocation_check(cert, issuer, crl, ocsp, time, &status, &reason,
  &revocation_time)`: exactly one of `crl` / `ocsp`; `status`
  `OTLS_REVOCATION_GOOD` 0, `REVOKED` 1, `UNKNOWN` 2; only GOOD lets the
  certificate be used. `reason` (RFC 5280 code, -1 if none) and
  `revocation_time` are optional and meaningful for REVOKED. Badly signed,
  stale or unrelated data: `OTLS_ERR_CERTIFICATE` with
  `OTLS_CERT_BAD_STATUS_RESPONSE`; an `issuer` that did not issue `cert`:
  `OTLS_ERR_INVALID_INPUT`.

## 7. Configurations

`otls_client_config_builder` / `otls_server_config_builder` hold settings;
`*_build` produces an immutable configuration and leaves the builder usable.
Objects passed to a setter (trust store, identity) are copied: the caller may
free them right after. Settings: trust store, ALPN (one call per protocol,
1 to 255 bytes, at most 64), versions (`OTLS_VERSIONS_TLS13` default,
`OTLS_VERSIONS_TLS13_AND_HARDENED_TLS12`), client identity, OCSP stapling
request, client authentication (`OTLS_CLIENT_AUTH_REQUIRED` / `OPTIONAL`
with a trust store, or `set_client_auth_shared` with a shared store),
shared trust store for the server chain (`set_shared_trust_store`), audit
hook (§7.1), session tickets, security profile
(`OTLS_PROFILE_STANDARD` 0, `POST_QUANTUM_HYBRID` 1, `SOVEREIGN_PQC` 2). A
DTLS settings on both builders: `set_dtls_max_datagram_size(bytes)` (256 to
16384, default 1200) and `set_dtls_retransmission_timeout(initial_ms,
max_ms)` (initial 100 ms to 10 s, max from initial to 120 s; default 1 s
doubling to 60 s). Early data: `otls_client_config_builder_enable_early_data`
(offered on resumption; QUIC 0-RTT keys, §10.2) and
`otls_server_config_builder_set_early_data(max_bytes)` (0 refused). A
combination that cannot be met, or a setting out of range, is refused by `*_build` with
`OTLS_ERR_CONFIG`; a peer that cannot meet the profile fails the handshake
with `OTLS_ERR_POLICY`. There is no setting that relaxes verification.

### 7.1 Audit hook

`otls_client_config_builder_set_audit_hook(b, callback, user, user_free)`
(and the server equivalent) registers `void callback(void *user, const
otls_connection_info *info)`, called once per completed handshake of every
connection (TLS, DTLS, QUIC) built from the configuration, on the thread
that drives that connection. `info` is valid during the call only (read it
with the `otls_connection_info_*` getters, never free it); `user` is passed
back untouched. The call runs under the panic guard; the callback must not
unwind into the library (C++ exception, `longjmp`) and must not use the
connection that triggered it. A NULL callback is refused
(`OTLS_ERR_NULL_POINTER`).

Lifetime: the hook is shared by the builder, every configuration built from
it and every connection made from those configurations, and a connection
may outlive its configuration (§8). `callback` and `user` must therefore
stay valid, and usable from any thread, until the optional
`void user_free(void *user)` is called: exactly once, on the thread that
frees the last of them (or replaces the builder's hook while nothing else
uses it). With `user_free` NULL, `user` must outlive the builder, every
configuration and every connection built with the hook. When the call
fails, `user_free` is not called and `user` stays the caller's. (Before
this rule the contract said "while the configuration exists", which let a
connection call a released callback: a use after free found in the
Python binding.)

## 8. I/O-free connections

One handle type, `otls_connection`, for either side
(`otls_client_connection_new`, `otls_server_connection_new`); the
configuration may be freed once the connection exists. The application moves
the bytes: `read_tls` (returns how many bytes were accepted) then `process`
for what it received, `take_tls` (a buffer, possibly empty) for what it must
send. `send` / `recv` carry application data after the handshake; `close`
queues `close_notify`. Zero copy (opentls-api.md §3.9):
`otls_connection_read_buffer(c, &space, &len)` lends the free space of the
input buffer (NULL / 0 when unprocessed records fill it), the caller
receives into it and calls `otls_connection_commit_read(c, n)` before any
other call on `c`; `otls_connection_peek_plaintext(c, &data, &len)` lends
the next decrypted data (NULL / 0 when none) from where its record was
decrypted, valid until the next non-const call on `c`, released with
`otls_connection_consume_plaintext(c, n)`. These two loans are the only
pointers into library memory the ABI hands out (§5). State: `is_handshaking`, `wants_write`,
`pending_plaintext`, `peer_has_closed`, `server_name` (server side).
Negotiated parameters: `otls_connection_get_info` (§11).
After the handshake: `otls_connection_export_keying_material(c, label,
label_len, context, context_len, out_len, &out)` (RFC 8446 §7.5: `context`
NULL for none, which differs from an empty context; `out_len` 1 to 16384;
the buffer is wiped when freed), `otls_connection_key_update(c,
request_peer)` (TLS 1.3; send the result with `take_tls`). Both are
refused before the end of the handshake (`OTLS_ERR_INVALID_INPUT`).
Sessions: §10.3.

## 9. Blocking stream over a file descriptor

`otls_stream_connect_fd` / `otls_stream_accept_fd` run the handshake over a
connected, blocking descriptor; `otls_stream_read` (0 bytes: clean close),
`otls_stream_write` (all bytes), `otls_stream_shutdown` (`close_notify`),
`otls_stream_get_info`. **The descriptor stays owned by the caller**: the
library only reads and writes it, never closes it (not even in
`otls_stream_free`), and the caller must keep it open until
`otls_stream_free`. `EINTR` is retried; a non-blocking descriptor gives
`OTLS_ERR_IO` on `EAGAIN`. `otls_stream_export_keying_material` as in §8;
`otls_stream_connect_fd_resume(config, server_name, fd, session, &out)` and
`otls_stream_take_session` (§10.3; tickets arrive with the data, so take
the session after a first read).

## 10. DTLS and TLS for QUIC (API block 3)

### 10.1 I/O-free DTLS

`otls_dtls_connection`, either side: `otls_dtls_client_connection_new`
(DTLS 1.3), `_new_hardened_dtls12` (needs a configuration allowing TLS 1.2),
`otls_dtls_server_connection_new` (cookie always demanded),
`otls_dtls_server_connection_new_for_peer(config, peer_address, &out)`
(`"192.0.2.1:5684"`, `"[2001:db8::1]:5684"`; anything else
`OTLS_ERR_INVALID_INPUT`): the DTLS 1.2 cookie is bound to that address, so
one server object per client address is expected. Before a hello is
accepted with its cookie, a server ignores datagrams that are not a
`ClientHello` and is not pinned by a spoofed one (`opentls-api.md` §6.3
item 24). **Time**: each
connection records a monotonic origin when it is created; every `now_ms`
argument and the deadline returned by `next_timeout` are milliseconds since
that origin, read from the application's monotonic clock
(`CLOCK_MONOTONIC` read just before creating the connection, then
differences). `read_datagram(now_ms, data)`, `take_datagram(now_ms)` (one
datagram per call, NULL when none: call until NULL), `handle_timeout(now_ms)`
when `next_timeout` (with `present`) is reached, `send`, `recv` (NULL when
none), `close`, `is_handshaking`, `is_established`, `is_closed`,
`peer_has_closed`, `server_name` (server only), `get_info`,
`export_keying_material` (as §8), `key_update(request_peer)` (DTLS 1.3;
new keys once the peer acknowledges; a second update before that is
`OTLS_ERR_INVALID_INPUT`), resumption (§10.3).

### 10.2 TLS for an external QUIC stack (RFC 9001)

`otls_quic_tls_client_new(config, server_name, transport_parameters)` (the
configuration needs ALPN, else `OTLS_ERR_INVALID_INPUT`),
`otls_quic_tls_server_new(config, transport_parameters)`. Levels:
`OTLS_LEVEL_INITIAL` 0, `HANDSHAKE` 1, `ONE_RTT` 2, `ZERO_RTT` 3 (keys
only: `read_handshake` refuses it). `read_handshake(level,
data)` for CRYPTO frame contents, `write_handshake(&level, &out)` (NULL when
nothing is pending), `keys(level)` → `otls_quic_keys` or NULL (`level`,
`cipher_suite`, `write_secret`, `read_secret`: secret buffers, NULL when a
direction has none; freed with the secrets wiped), `local_` /
`peer_transport_parameters` (NULL before they arrive),
`crypto_error_code` (with `present`) to close the QUIC connection after a
failure, `is_handshaking`, `server_name` (server only), `get_info`,
`export_keying_material` (as §8).

0-RTT (RFC 9001 §4.6): client configuration with `enable_early_data`,
server configuration with `set_early_data`, client created by
`otls_quic_tls_client_resume(config, server_name, transport_parameters,
transport_parameters_len, session, &out)`: `keys(OTLS_LEVEL_ZERO_RTT)` gives
the client's write secret at once and, once 0-RTT is accepted, the server's
read secret; the outcome is in `otls_connection_info_early_data_status`.
The server accepts 0-RTT only when its 0-RTT context equals the one the
ticket remembers: its transport parameters, or the context given to
`otls_quic_tls_server_new_with_responder(config, zero_rtt_context, len,
callback, user, &out)`. That constructor chooses the server transport
parameters after seeing the client's: `int callback(void *user, const
uint8_t *client, size_t client_len, uint8_t *out, size_t out_cap, size_t
*out_len)` writes at most `out_cap` (`OTLS_QUIC_MAX_TRANSPORT_PARAMETERS`,
4096) bytes and returns 0, or returns non-zero to refuse (handshake failure,
`crypto_error_code` 0x12f). It is called on the thread that drives the
connection, under the panic guard, and must not unwind into the library;
`user` must stay valid while the connection exists. A NULL callback is
`OTLS_ERR_NULL_POINTER`, a context above 4096 bytes
`OTLS_ERR_INVALID_INPUT`.

### 10.3 Resumable sessions

`otls_session` is an opaque client session (a secret: wiped by
`otls_session_free`); it cannot be serialised (the Rust API offers no
serialisation). Taken with `otls_connection_take_session`,
`otls_stream_take_session`, `otls_dtls_connection_take_session`,
`otls_quic_tls_take_session`: the oldest session received and not taken
yet, or NULL (always NULL on a server). Read with
`otls_session_server_name`, `otls_session_is_valid` (still within its
lifetime), `otls_session_quic_transport_parameters` (NULL for TLS and DTLS
sessions). Used by `otls_client_connection_resume`,
`otls_stream_connect_fd_resume`, `otls_dtls_client_connection_resume` and
`otls_quic_tls_client_resume` (same arguments as the `_new` functions plus
the session). Single use: every argument is checked first, then the session
is spent even if the new connection fails; a spent session is refused
(`OTLS_ERR_INVALID_INPUT`) and must still be freed. Resumption falls back to
a full handshake when the server no longer accepts the ticket.

### 10.4 TLS extensions with their own API (decisions.md §1.35)

Module `src/tls_ext.rs`, over `opentls-api.md` §3.7; no new handle type.
OpenSSL 4.0 has none of these APIs, so they exist in this ABI only (never
in `compat-openssl`).

- **Exported Authenticators (RFC 9261)**, on an established TLS 1.3 or
  hardened TLS 1.2 `otls_connection` (`OTLS_ERR_INVALID_INPUT` before the
  end of the handshake); `otls_dtls_connection_exported_authenticator_request`,
  `otls_dtls_connection_exported_authenticator`,
  `otls_dtls_connection_validate_exported_authenticator` (DTLS 1.3 and
  hardened DTLS 1.2) and `otls_quic_tls_exported_authenticator_request`,
  `otls_quic_tls_exported_authenticator`,
  `otls_quic_tls_validate_exported_authenticator` take the same arguments
  on the other handle types (one shared body):
  `otls_connection_exported_authenticator_request(c, server_name,
  authorities, &out)` (client: optional host name, `authorities` NULL;
  server: optional `otls_trust_store` whose subjects are named,
  `server_name` NULL; the wrong one non-NULL is `OTLS_ERR_INVALID_INPUT`),
  `otls_connection_exported_authenticator(c, request, len, identity, &out)`
  (`identity` NULL declines; a server may pass `request` NULL for a
  spontaneous authenticator, a client may not: `OTLS_ERR_NULL_POINTER`),
  `otls_connection_validate_exported_authenticator(c, request, len,
  authenticator, len, &chain)`: `*chain` is a new `otls_certificate_chain`,
  **not verified** (verify it with `otls_certificate_chain_verify` for the
  identity expected), or NULL when the peer declined; invalid, replayed or
  foreign authenticators are `OTLS_ERR_PROTOCOL` and leave the connection
  usable. Readers: `otls_exported_authenticator_request_server_name`,
  `otls_exported_authenticator_context` (NULL for an empty authenticator).
- **PSK importer (RFC 9258)**: `otls_client_config_builder_set_imported_psk(b,
  identity, len, key, len, hash, context, len)` (replaces),
  `otls_server_config_builder_add_imported_psk` (one call per PSK), `hash`
  `OTLS_PSK_HASH_SHA256` 1 / `_SHA384` 2, `context` NULL for none; bounds
  of `opentls::ImportedPsk` (`OTLS_ERR_INVALID_INPUT`); the key is copied
  into the builder and wiped with the last configuration using it.
  `otls_connection_external_psk_identity(c, &out)` (NULL when no PSK was
  selected).
- **Delegated Credentials (RFC 9345)**:
  `otls_client_config_builder_accept_delegated_credentials`,
  `otls_server_config_builder_accept_client_delegated_credentials`,
  `otls_delegated_credential_issue(identity, credential_public_key, role,
  lifetime_seconds, &out)` (`OTLS_DELEGATION_SERVER` 1 / `_CLIENT` 2;
  encoded credential), `otls_identity_with_delegated_credential(identity,
  credential, len, key_pair, &out)` (new identity),
  `otls_connection_peer_delegated_credential` (NULL if none),
  `otls_connection_used_delegated_credential(c, &int)`.
- **Composite ML-DSA schemes, experimental**:
  `otls_client_config_builder_enable_experimental_composite_signatures`,
  `otls_server_config_builder_enable_experimental_composite_signatures`
  (private-use code points, OpenTLS only, subject to change);
  `otls_connection_info_peer_signature_is_post_quantum` reports them as
  post-quantum.
- **DTLS connection IDs (RFC 9146, RFC 9147 §9)**:
  `otls_{client,server}_config_builder_set_dtls_connection_ids(b, length)`
  (0 to 255, datagram size ≥ 256 + length, checked by `*_build`:
  `OTLS_ERR_CONFIG`); on `otls_dtls_connection`:
  `connection_id_negotiated`, `peer_connection_id` (NULL if not
  negotiated), `local_connection_id_count` / `local_connection_id(index)`,
  `spare_peer_connection_ids`, `use_spare_connection_id(&int)`,
  `take_connection_id_request(&size_t)` (0: none),
  `send_new_connection_ids(count, usage)` (`OTLS_CONNECTION_ID_IMMEDIATE`
  0 / `_SPARE` 1), `request_connection_ids(count ≤ 255)`,
  `last_datagram_is_newest`; `otls_dtls_datagram_connection_id(datagram,
  len, cid_length, &out)` for routing (NULL without ID).

The `otls_dtls_connection` handle boxes both sides internally (sizes of
the two variants); nothing visible to C changes.

## 11. Diagnostics

`otls_connection_info` is an immutable snapshot of `opentls::ConnectionInfo`
(`opentls-api.md` §6.5): handshake complete, protocol version (`0x0304`,
`0x0303`), cipher suite, key exchange group (IANA codes), ALPN, resumption,
0-RTT (`OTLS_EARLY_DATA_*`) and ECH (`OTLS_ECH_*`) outcomes, security
profile, `is_post_quantum` (key exchange), `peer_signature_is_post_quantum`,
peer identity (`OTLS_PEER_NONE`, `CERTIFICATES`, `RAW_PUBLIC_KEY`) with the
verified chain (`peer_certificate_count`, `peer_certificate(index)`) or the
raw key (`peer_raw_public_key`, DER SubjectPublicKeyInfo). Taken before the
end of the handshake, it holds what is known so far. Names of the codes:
`otls_protocol_version_name` (`"TLSv1.3"`, `"DTLSv1.3"`…),
`otls_cipher_suite_name`, `otls_key_exchange_group_name` (unknown code:
`OTLS_ERR_INVALID_INPUT`). Versions read `0x0304` / `0x0303` (TLS) and
`0xFEFC` / `0xFEFD` (DTLS).

## 12. Thread safety

| Handle | Rule |
| :--- | :--- |
| `otls_session` | one thread at a time; may move between threads |
| `otls_client_config`, `otls_server_config`, `otls_certificate`, `otls_identity`, `otls_connection_info`, `otls_key_pair`, `otls_public_key`, `otls_sealing_key`, `otls_decapsulation_key`, `otls_encapsulation_key`, `otls_certificate_chain`, `otls_verified_chain`, `otls_certificate_request`, `otls_crl`, `otls_ocsp_response`, `otls_quic_keys` | immutable: any number of threads at once |
| `otls_shared_trust_store` | any number of threads, `replace` included |
| `otls_trust_store` | concurrent reads; `otls_trust_store_add_*` needs exclusive access |
| builders, `otls_connection`, `otls_stream`, `otls_dtls_connection`, `otls_quic_tls`, `otls_buffer` | one thread at a time; may move between threads |
| last error | per thread |

The audit hook (§7.1) and the QUIC transport parameters responder (§10.2)
are the only callbacks; they run on the thread that drives the connection. The TLS transport callbacks allowed by §1.34 are not
exposed.

## 13. Versioning and ABI stability

- Soname `libopentls.so.0`, symbols under the version node `OPENTLS_0`
  (`scripts/build-opentls-ffi.sh`: the crate is built as a static archive and
  linked with a version script exporting only `otls_*`). `otls_version()`
  returns `opentls::version()` (`"OpenTLS 0.1.0 (x86_64, release)"`).
- Within one soname: functions and constants are only added; a signature,
  a constant value or a documented behaviour never changes; structures stay
  opaque (no field, size or layout is part of the ABI). New enumeration
  values may appear in outputs (hence "unknown reads 255" and the stable
  error codes). A breaking change takes a new soname (`libopentls.so.1`).
- The header is hand-written; `scripts/check-ffi-guard.py` fails when an
  exported function is missing from it or a declared function is not
  exported.
- **Frozen ABI** (decisions.md §1.34): `crates/opentls-ffi/abi/abi.txt`
  lists the soname, every exported dynamic symbol with its version node
  (`readelf --dyn-syms`) and every `#define`, typedef, enumeration constant
  (value computed), structure and function prototype of `opentls.h`,
  normalised (comments, layout and parameter names ignored).
  `scripts/check-abi-surface.py` (part of the default `scripts/check.sh`)
  rebuilds `libopentls.so.0`, checks the soname `libopentls.so.0`, that
  every symbol is under `OPENTLS_0` and that the header declares exactly the
  exported functions, then compares with the snapshot: a removed symbol, a
  changed prototype or constant value fails (it would need a new soname);
  an addition fails too until it is reviewed and recorded with
  `scripts/check-abi-surface.py --update`, the snapshot being committed with
  the code. The header parser accepts only the constructs `opentls.h` uses
  (object-like and function-like `#define`, include guard, `#include`,
  `__cplusplus` blocks, typedefs, enums, structures, prototypes) and fails
  on any other preprocessor directive.

## 14. Validation

- Unit tests of the `ffi`, `error` and `buffer` modules (`cargo test -p
  opentls-ffi`).
- C tests (`crates/opentls-ffi/tests/c/*.c`), compiled with `cc -O1 -Wall
  -Wextra -Werror` against `opentls.h` and `libopentls.so.0`: certificates,
  trust stores, identities, configurations and every error path (NULL
  pointers, bad PEM, wrong password, unknown enumeration values, oversized
  inputs and strings); a client / server handshake through the I/O-free API
  with ALPN, client authentication, security profile, diagnostics, data both
  ways and `close_notify`, refusals with their certificate reasons; the fd
  stream over a socketpair (server thread); key pairs of the three
  profiles, signatures (`OTLS_ERR_BAD_SIGNATURE`), encrypted PKCS#8 and
  PKCS#12 round trips with wrong passwords, sealing (wrong AAD, other key,
  tampered envelope), protected export, password hashes and KDF, code
  names (`test_keys.c`); batch verification with Ed25519, ML-DSA and
  ECDSA items mixed, one invalid item at every position, malformed
  envelopes and every argument error (`test_batch.c`); chain verification per purpose and its refusals,
  SAN, CSR, CRL and OCSP revocation including stale and unrelated data
  (`test_pki.c`); DTLS with a lost flight and the retransmission timer, the
  audit hook, shared trust store replacement, QUIC secrets, transport
  parameters and error paths (`test_dtls_quic.c`); exporters (equal on
  both sides, refused before the handshake, bad lengths), key updates,
  resumption and spent sessions for TLS, streams, DTLS and QUIC, DTLS
  settings out of range and 600-byte datagrams, `new_for_peer` with bad
  addresses and garbage before the hello, QUIC 0-RTT accepted and rejected,
  the responder (answer, refusal with 0x12f, NULL callback, oversized
  context), verified chain end entity and anchor (`test_sessions.c`); key
  encapsulation for ML-KEM, HQC and Classic McEliece (profiles, raw keys,
  protected export, wrong password, tampering, unknown values, NULL
  outputs), FN-DSA raw keys from the official Falcon KAT, composite
  ML-DSA keys and certificates of RFC 10073, composite key generation
  (names, algorithm queries, signature, encrypted PKCS#8 round trip,
  unknown values, NULL outputs), RFC 9802 certificates and an
  XMSS CA chain verified only (`test_pqc.c`, vectors read from the source
  tree);
  exported authenticators both ways (tampered, replayed, declined,
  spontaneous, wrong side, before the handshake), also on DTLS 1.3 and
  hardened DTLS 1.2 connections (`test_tls_ext.c`) and QUIC-TLS endpoints
  (`test_dtls_quic.c`), imported PSKs (selected,
  other context, bad arguments), delegated credentials (server and client,
  fallback, refusals), composite schemes only when opted in, DTLS
  connection IDs (routing, newest datagram, spare IDs, request, settings
  out of range, one side only) (`test_tls_ext.c`). The test PKI adds a CRL
  revoking the client certificate and an OCSP response for the server,
  plus `other.example`, `DelegationUsage` and composite ML-DSA
  certificates. Batch AEAD and hashing (`test_batch_aead.c`): the RFC 8439 §2.8.2 vector
  through a batch of one, 21 items over mixed algorithms equal to batches
  of one, two forged tags failing alone with their ciphertext kept,
  NULL / overlapping / bad-length refusals, `otls_hash_many` against a
  known digest and per-message calls for every algorithm. Fuzz target
  `ffi-batch-open` (`fuzz/fuzz_targets/ffi_batch_open.rs`).
- Python tests (`bindings/python/tests/test_opentls.py`, `python3 -I`):
  the same scenarios through the `ctypes` binding.
- Thread safety (`test_threads.c`): 8 threads run handshakes on shared
  configurations (audit hook called concurrently), signatures and sealing,
  while one replaces the shared trust store; each checks that its last
  error (message, alert, certificate reason) is its own across barriers.
- C++ (`tests/cxx/test_header.cpp`): RAII owners over the handles, audit
  callback types, constants in `static_assert`.
- Both run from `scripts/opentls-ffi-tests.sh` (ephemeral PKI from
  `examples/gen_test_pki.rs`), part of the default `scripts/check.sh`.

### 14.1 Memory safety and portability (`--sanitize`)

`scripts/opentls-ffi-tests.sh --sanitize` (also `scripts/check.sh
--ffi-sanitize`, and `--all`) runs, skipping a step with a message when its
tool is missing:

| Step | How | Fails on |
| :--- | :--- | :--- |
| Header | `opentls.h` with gcc and clang as C99, C11, C17 (`-pedantic -Wall -Wextra -Werror -Wstrict-prototypes -Wmissing-prototypes`); `test_header.cpp` with g++ and clang++ as C++17 (`-pedantic -Wall -Wextra -Werror`), linked and run | any warning, missing C linkage |
| ASan + UBSan + LSan | library built by `scripts/build-opentls-ffi.sh --sanitize=address`: nightly `-Zsanitizer=address -Zbuild-std` (the Rust standard library is instrumented too), optimised with debug assertions and overflow checks, linked with clang into `target/opentls-address/`; every C test built with clang `-fsanitize=address,undefined -fno-sanitize-recover=all`, `ASAN_OPTIONS=detect_leaks=1`. Without nightly + rust-src only the C side is instrumented | any report, any leak (tests free every handle) |
| TSan | same with `--sanitize=thread` (`target/opentls-thread/`); `test_threads.c` and `test_stream.c` built with clang `-fsanitize=thread`. Skipped without nightly: an uninstrumented std reports false positives | any report |
| valgrind | memcheck (`--leak-check=full --errors-for-leak-kinds=definite --error-exitcode=1`) on every C test and on the Python tests (`PYTHONMALLOC=malloc`, `python3 -s -P` because `-I` ignores it), optimised library (`release-test` profile) | any error, definite leak |

No suppression is used: the Python suite is clean under memcheck with the
system allocator. Results of the first run (2026-12-23): no ASan, UBSan,
LSan, TSan or memcheck report in the library; the findings fixed with it
are in §16.
- Fuzzing: `fuzz/fuzz_targets/ffi_parse.rs` (PEM / DER certificate and its
  accessors, trust store bundle, identity with and without password, public
  keys, PKCS#8 key pairs, envelope kind, chains, certificate requests, CRLs,
  OCSP responses, FN-DSA raw keys, ML-KEM-768 / HQC-1 raw keys and
  ciphertexts, signature envelope values, through the C entry points,
  panics turned into aborts).
  Password-based parsers are left out (their cost comes from the input).

## 15. Python binding

`bindings/python/opentls/__init__.py`: pure `ctypes`, no dependency. Every
C function is declared with its argument and result types; a failing status
raises `OpenTLSError` (`status`, `message`, `alert`, `certificate_reason`);
handles are freed when the Python object is collected or by `close()` /
`with`. Classes: `Certificate`, `TrustStore`, `Identity`, `ClientConfig`,
`ServerConfig`, `ClientConnection`, `ServerConnection` (I/O-free),
`TlsStream` (over `socket.fileno()`, the socket stays owned by Python),
`ConnectionInfo` (snapshot dataclass), `SharedTrustStore`, `KeyPair`,
`PublicKey`, `SealingKey`, `CertificateChain`, `VerifiedChain`,
`CsrBuilder`, `CertificateRequest`, `Crl`, `OcspResponse`,
`DtlsClientConnection`, `DtlsServerConnection`, `QuicTlsClient`,
`QuicTlsServer`, `QuicKeys`, `Session`, `DecapsulationKey`,
`EncapsulationKey` (with `KEM_*`), `AeadKey` (with `AEAD_*`), and the
functions `seal_many`, `open_many` (per entry a result or an
`OpenTLSError` instance), `hash_many` (`HASH_*`), `envelope_kind`,
`kem_algorithm_name`, `signature_from_raw`, `signature_raw_value`,
`verify_many`,
`password_hash`, `password_verify`, `revocation_check`,
`protocol_version_name`, `cipher_suite_name`, `key_exchange_group_name`.
`audit_hook=` on `ClientConfig` / `ServerConfig` takes a Python callable
receiving a `ConnectionInfo` (its exceptions are printed and ignored). Its
C thunk is kept in a module registry until the library calls the hook's
`user_free` (§7.1), so it survives the configuration object; connections,
streams, DTLS and QUIC objects also keep a reference to their configuration.
Handles are typed: each opaque C type has its own `ctypes` pointer class
used in the declared argument types, so passing a handle of another kind
(for example a `SharedTrustStore` where a `TrustStore` is expected) raises
`ctypes.ArgumentError` instead of reaching the library as the wrong object.
A `str` argument passed as a C string (host names, CSR fields, paths) that
contains a NUL character raises `ValueError` (it would be truncated).
Also: `dtls_max_datagram_size=`, `dtls_retransmission_timeout=(initial_ms,
max_ms)` and `early_data=` (client: bool, server: maximum bytes) on the
configurations; `export_keying_material(label, length, context=None)` and
`take_session()` on every connection and stream; `key_update()` on TLS and
DTLS connections; `session=` on `ClientConnection`,
`DtlsClientConnection`, `QuicTlsClient` and `TlsStream.connect`;
`DtlsServerConnection(config, peer_address=...)`;
`QuicTlsServer(config, responder=callable, zero_rtt_context=...)` (the
callable gets the client parameters and returns the server's, or None to
refuse; an exception refuses); `VerifiedChain.end_entity` / `anchor`;
`LEVEL_ZERO_RTT`; `KeyPair.from_raw_private_key`, `PublicKey.from_raw` /
`to_raw` (FN-DSA).
TLS extensions (§10.4): `ImportedPsk` (frozen dataclass, key not in its
`repr`) with `imported_psk=` / `imported_psks=`,
`accept_delegated_credentials=` / `accept_client_delegated_credentials=`,
`experimental_composite_signatures=`, `dtls_connection_ids=` on the
configurations; `exported_authenticator_request`, `exported_authenticator`,
`validate_exported_authenticator` (a `CertificateChain` to verify, or
None), `external_psk_identity`, `peer_delegated_credential`,
`used_delegated_credential` on TLS connections; the connection ID methods
on DTLS connections; `Identity.with_delegated_credential`, the functions
`delegated_credential_issue`, `exported_authenticator_context`,
`exported_authenticator_request_server_name`,
`dtls_datagram_connection_id` and the `PSK_HASH_*`, `DELEGATION_*`,
`CONNECTION_ID_*` constants.
Secrets returned to Python (opened plaintext, QUIC secrets) are `bytes`
copies: the library wipes its own buffer, Python cannot wipe `bytes`. The library is found through
`$OPENTLS_LIBRARY`, then the packaged layout
(`<privlib>/python/opentls` → `<privlib>/libopentls.so.0`), then the
loader.

## 16. Hardening findings (2026-12-23)

Found by the review of the C ABI and the §14.1 validation; each fix has a
regression test.

| Finding | Fix | Test |
| :--- | :--- | :--- |
| Audit hook use after free: connections keep the hook after their configuration is freed (§8), but the contract only required `user` to live as long as the configuration; the Python binding kept the C thunk on the configuration object only (crash in `otls_connection_process`) | `user_free` argument and lifetime rule (§7.1); Python registry released by `user_free`, connections keep their configuration | `audit_hook_outlives_config` (`test_dtls_quic.c`, state freed by `user_free`, checked by ASan / valgrind); `BindingSafety.test_audit_hook_*` |
| Python handles untyped (`c_void_p`): a handle of another type reached the library as the wrong object (crash) | one `ctypes` pointer class per C type (§15) | `BindingSafety.test_wrong_handle_type` |
| Python `str` with a NUL silently truncated (host name `a\0b` checked as `a`) | `ValueError` | `BindingSafety.test_nul_in_strings` |
| `otls_buffer` `Debug` printed its bytes (may be plaintext or QUIC secrets) | `Debug` shows the length only | `buffer::tests::debug_shows_only_the_length` |
| `OtlsBuffer::from_vec` appended the NUL with `push`, which may reallocate and free the old copy of a secret unwiped | in place when capacity allows, otherwise copy and wipe the source | `buffer::tests::from_vec_appends_nul_without_losing_content` |
| `otls_sealing_key_open` checked `out` for NULL only after decrypting (§3) | `out` checked first | `test_keys.c` (NULL `out` with a valid and an invalid envelope) |
