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
  `DECRYPTION` 8, `CRYPTO` 9, `CLOSED` 10, `POLICY` 11. A code is never
  reused nor renumbered.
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
| `uint16_t` | IANA code points (versions, suites, groups) |
| `int` (enumeration) | `OTLS_*` constants; unknown input values refused, unknown output values read 255 |

**Buffers.** There is no caller-provided output buffer and no size query:
every variable-length result is an `otls_buffer`, read with
`otls_buffer_data` / `otls_buffer_len` and released by `otls_buffer_free`,
which wipes the content (volatile writes) before freeing it. The content is
always followed by one NUL byte not counted in the length, so text results
(PEM, names) can be used as C strings. The only caller buffers are receive
buffers (`otls_connection_recv`, `otls_stream_read`), filled up to their
capacity with the count returned.

## 6. Certificates, trust stores, identities

`otls_certificate` (immutable): `from_pem`, `from_der`, `to_pem`, `to_der`,
`subject`, `issuer`, `serial_hex`, `not_before`, `not_after`.
`otls_trust_store` (`opentls::TrustAnchors`, renamed `TrustStore` in §6.1 of
the API; the C name is already final): `new`, `from_pem_file`, `add_pem`,
`add_certificate`, `len`. `otls_identity`: `from_pem`,
`from_pem_with_password` (wrong password: `OTLS_ERR_DECRYPTION`). Private
keys never leave the library.

## 7. Configurations

`otls_client_config_builder` / `otls_server_config_builder` hold settings;
`*_build` produces an immutable configuration and leaves the builder usable.
Objects passed to a setter (trust store, identity) are copied: the caller may
free them right after. Settings: trust store, ALPN (one call per protocol,
1 to 255 bytes, at most 64), versions (`OTLS_VERSIONS_TLS13` default,
`OTLS_VERSIONS_TLS13_AND_HARDENED_TLS12`), client identity, OCSP stapling
request, client authentication (`OTLS_CLIENT_AUTH_REQUIRED` / `OPTIONAL`
with a trust store), session tickets, security profile
(`OTLS_PROFILE_STANDARD` 0, `POST_QUANTUM_HYBRID` 1, `SOVEREIGN_PQC` 2). A
combination that cannot be met is refused by `*_build` with
`OTLS_ERR_CONFIG`; a peer that cannot meet the profile fails the handshake
with `OTLS_ERR_POLICY`. There is no setting that relaxes verification.

## 8. I/O-free connections

One handle type, `otls_connection`, for either side
(`otls_client_connection_new`, `otls_server_connection_new`); the
configuration may be freed once the connection exists. The application moves
the bytes: `read_tls` (returns how many bytes were accepted) then `process`
for what it received, `take_tls` (a buffer, possibly empty) for what it must
send. `send` / `recv` carry application data after the handshake; `close`
queues `close_notify`. State: `is_handshaking`, `wants_write`,
`pending_plaintext`, `peer_has_closed`, `server_name` (server side).
Negotiated parameters: `otls_connection_get_info` (§10).

## 9. Blocking stream over a file descriptor

`otls_stream_connect_fd` / `otls_stream_accept_fd` run the handshake over a
connected, blocking descriptor; `otls_stream_read` (0 bytes: clean close),
`otls_stream_write` (all bytes), `otls_stream_shutdown` (`close_notify`),
`otls_stream_get_info`. **The descriptor stays owned by the caller**: the
library only reads and writes it, never closes it (not even in
`otls_stream_free`), and the caller must keep it open until
`otls_stream_free`. `EINTR` is retried; a non-blocking descriptor gives
`OTLS_ERR_IO` on `EAGAIN`.

## 10. Diagnostics

`otls_connection_info` is an immutable snapshot of `opentls::ConnectionInfo`
(`opentls-api.md` §6.5): handshake complete, protocol version (`0x0304`,
`0x0303`), cipher suite, key exchange group (IANA codes), ALPN, resumption,
0-RTT (`OTLS_EARLY_DATA_*`) and ECH (`OTLS_ECH_*`) outcomes, security
profile, `is_post_quantum` (key exchange), `peer_signature_is_post_quantum`,
peer identity (`OTLS_PEER_NONE`, `CERTIFICATES`, `RAW_PUBLIC_KEY`) with the
verified chain (`peer_certificate_count`, `peer_certificate(index)`) or the
raw key (`peer_raw_public_key`, DER SubjectPublicKeyInfo). Taken before the
end of the handshake, it holds what is known so far.

## 11. Thread safety

| Handle | Rule |
| :--- | :--- |
| `otls_client_config`, `otls_server_config`, `otls_certificate`, `otls_identity`, `otls_connection_info` | immutable: any number of threads at once |
| `otls_trust_store` | concurrent reads; `otls_trust_store_add_*` needs exclusive access |
| builders, `otls_connection`, `otls_stream`, `otls_buffer` | one thread at a time; may move between threads |
| last error | per thread |

No callback in phase 1. The audit hook (`opentls-api.md` §6.5, item 40)
and the TLS transport are the only callbacks §1.34 allows.

## 12. Versioning and ABI stability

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

## 13. Validation

- Unit tests of the `ffi`, `error` and `buffer` modules (`cargo test -p
  opentls-ffi`).
- C tests (`crates/opentls-ffi/tests/c/*.c`), compiled with `cc -O1 -Wall
  -Wextra -Werror` against `opentls.h` and `libopentls.so.0`: certificates,
  trust stores, identities, configurations and every error path (NULL
  pointers, bad PEM, wrong password, unknown enumeration values, oversized
  inputs and strings); a client / server handshake through the I/O-free API
  with ALPN, client authentication, security profile, diagnostics, data both
  ways and `close_notify`, refusals with their certificate reasons; the fd
  stream over a socketpair (server thread).
- Python tests (`bindings/python/tests/test_opentls.py`, `python3 -I`):
  the same scenarios through the `ctypes` binding.
- Both run from `scripts/opentls-ffi-tests.sh` (ephemeral PKI from
  `examples/gen_test_pki.rs`), part of the default `scripts/check.sh`.
- Fuzzing: `fuzz/fuzz_targets/ffi_parse.rs` (PEM / DER certificate, trust
  store bundle, identity with and without password, through the C entry
  points, panics turned into aborts).

## 14. Python binding

`bindings/python/opentls/__init__.py`: pure `ctypes`, no dependency. Every
C function is declared with its argument and result types; a failing status
raises `OpenTLSError` (`status`, `message`, `alert`, `certificate_reason`);
handles are freed when the Python object is collected or by `close()` /
`with`. Classes: `Certificate`, `TrustStore`, `Identity`, `ClientConfig`,
`ServerConfig`, `ClientConnection`, `ServerConnection` (I/O-free),
`TlsStream` (over `socket.fileno()`, the socket stays owned by Python),
`ConnectionInfo` (snapshot dataclass). The library is found through
`$OPENTLS_LIBRARY`, then the packaged layout
(`<privlib>/python/opentls` → `<privlib>/libopentls.so.0`), then the
loader.
