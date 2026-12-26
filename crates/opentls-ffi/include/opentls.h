/*
 * opentls.h: C ABI of the native OpenTLS API (libopentls.so.0).
 *
 * Specification: docs/specs/opentls-ffi.md (decisions.md section 1.34).
 * Hand-written; scripts/check-ffi-guard.py checks that every exported
 * symbol is declared here and every declared function is exported.
 *
 * Conventions:
 * - every symbol is prefixed `otls_`; objects are opaque handles freed by
 *   their own `otls_*_free` (NULL accepted, does nothing);
 * - functions return an `otls_status` (OTLS_OK = 0) unless documented
 *   otherwise; on failure `otls_last_error_message()` explains it (per
 *   thread) and output parameters are left untouched;
 * - input buffers are `(const uint8_t *ptr, size_t len)`: `ptr` may be
 *   NULL only when `len` is 0; `len` is capped at OTLS_MAX_INPUT;
 * - variable-length results are returned as `otls_buffer` objects owned by
 *   the caller, wiped and freed by `otls_buffer_free`; their content is
 *   always followed by a NUL byte not counted in the length;
 * - C strings are NUL-terminated UTF-8 of at most OTLS_MAX_CSTRING bytes;
 * - booleans are `int` (1 or 0); times are `int64_t` seconds since the
 *   Unix epoch.
 *
 * Thread safety: configurations, certificates and identities are immutable
 * and may be used from several threads at once; trust stores may be read
 * concurrently but `otls_trust_store_add_*` needs exclusive access;
 * builders, connections, streams and buffers must not be used by two
 * threads at the same time (they may move between threads).
 */
#ifndef OPENTLS_H
#define OPENTLS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---------------------------------------------------------------- limits */

/** Largest input buffer accepted by any function (64 MiB). */
#define OTLS_MAX_INPUT ((size_t)64 << 20)
/** Longest C string accepted (host names, paths), terminator excluded. */
#define OTLS_MAX_CSTRING 4096

/* ---------------------------------------------------------------- status */

/**
 * Status returned by most functions. Values 1 to 999 are the stable codes
 * of the native API (`opentls::Error::code()`, docs/specs/opentls-api.md
 * section 6.5.1): never reused nor renumbered. Values from 1000 are
 * specific to the C ABI.
 */
typedef int otls_status;

#define OTLS_OK 0
/** Transport error (including a stream closed without close_notify). */
#define OTLS_ERR_IO 1
/** Protocol violation detected locally (fatal alert queued for the peer). */
#define OTLS_ERR_PROTOCOL 2
/** Fatal alert received from the peer (`otls_last_error_alert()`). */
#define OTLS_ERR_ALERT_RECEIVED 3
/** Certificate chain refused (`otls_last_error_certificate()`). */
#define OTLS_ERR_CERTIFICATE 4
/** Algorithm, version or format refused by the OpenTLS policy. */
#define OTLS_ERR_PROHIBITED 5
/** Invalid configuration. */
#define OTLS_ERR_CONFIG 6
/** Invalid argument, input too large, or call out of sequence. */
#define OTLS_ERR_INVALID_INPUT 7
/** Decryption failed (wrong password, damaged protected input). */
#define OTLS_ERR_DECRYPTION 8
/** Failure of a cryptographic primitive or of the random generator. */
#define OTLS_ERR_CRYPTO 9
/** The connection is closed or has already failed. */
#define OTLS_ERR_CLOSED 10
/** The security profile cannot be met (for example no post-quantum group). */
#define OTLS_ERR_POLICY 11
/** A signature does not verify (wrong key or data, other algorithm). */
#define OTLS_ERR_BAD_SIGNATURE 12
/** Internal error: a panic was caught at the C boundary (a bug). */
#define OTLS_ERR_INTERNAL 1000
/** A required pointer argument was NULL. */
#define OTLS_ERR_NULL_POINTER 1001

/*
 * Reasons for OTLS_ERR_CERTIFICATE (`otls_last_error_certificate()`):
 * `opentls::CertificateError::code()`.
 */
#define OTLS_CERT_NONE 0
#define OTLS_CERT_UNKNOWN_ISSUER 1
#define OTLS_CERT_EXPIRED 2
#define OTLS_CERT_REVOKED 3
#define OTLS_CERT_NAME_MISMATCH 4
#define OTLS_CERT_BAD_USAGE 5
#define OTLS_CERT_BAD_STATUS_RESPONSE 6
#define OTLS_CERT_REQUIRED 7
#define OTLS_CERT_UNTRUSTED_RAW_PUBLIC_KEY 8
#define OTLS_CERT_CERTIFICATE_TRANSPARENCY 9
#define OTLS_CERT_DANE_MISMATCH 10
#define OTLS_CERT_INVALID 11

/**
 * Message of the last error of the calling thread; "" if the last
 * status-returning call succeeded. Never NULL. Valid until the next otls_*
 * call on the same thread (other than otls_last_error_*).
 */
const char *otls_last_error_message(void);
/** TLS alert code (0 to 255) involved in the last error, or -1. */
int otls_last_error_alert(void);
/** OTLS_CERT_* reason of the last error, OTLS_CERT_NONE if none. */
int otls_last_error_certificate(void);
/** Version and build, for example "OpenTLS 0.1.0 (x86_64, release)". */
const char *otls_version(void);

/* ---------------------------------------------------------------- buffers */

typedef struct otls_buffer otls_buffer;

/** Content of `buf` (followed by a NUL byte); NULL if `buf` is NULL. */
const uint8_t *otls_buffer_data(const otls_buffer *buf);
/** Length of the content, NUL excluded; 0 if `buf` is NULL. */
size_t otls_buffer_len(const otls_buffer *buf);
/** Wipes and frees `buf`. */
void otls_buffer_free(otls_buffer *buf);

/* ----------------------------------------------------------- certificates */

typedef struct otls_certificate otls_certificate;

/** First CERTIFICATE block of `pem`. */
otls_status otls_certificate_from_pem(const uint8_t *pem, size_t len,
                                      otls_certificate **out);
/** Strict DER certificate (the whole input). */
otls_status otls_certificate_from_der(const uint8_t *der, size_t len,
                                      otls_certificate **out);
otls_status otls_certificate_to_pem(const otls_certificate *cert,
                                    otls_buffer **out);
otls_status otls_certificate_to_der(const otls_certificate *cert,
                                    otls_buffer **out);
/** Subject distinguished name on one line (text buffer). */
otls_status otls_certificate_subject(const otls_certificate *cert,
                                     otls_buffer **out);
/** Issuer distinguished name on one line (text buffer). */
otls_status otls_certificate_issuer(const otls_certificate *cert,
                                    otls_buffer **out);
/** Serial number, uppercase hexadecimal (text buffer). */
otls_status otls_certificate_serial_hex(const otls_certificate *cert,
                                        otls_buffer **out);
otls_status otls_certificate_not_before(const otls_certificate *cert,
                                        int64_t *out);
otls_status otls_certificate_not_after(const otls_certificate *cert,
                                       int64_t *out);
void otls_certificate_free(otls_certificate *cert);

/* ----------------------------------------------------------- trust stores */

typedef struct otls_trust_store otls_trust_store;

otls_status otls_trust_store_new(otls_trust_store **out);
/** PEM bundle file, for example /etc/pki/tls/certs/ca-bundle.crt. */
otls_status otls_trust_store_from_pem_file(const char *path,
                                           otls_trust_store **out);
/** Adds every CERTIFICATE block (all or nothing); `added` may be NULL. */
otls_status otls_trust_store_add_pem(otls_trust_store *store,
                                     const uint8_t *pem, size_t len,
                                     size_t *added);
otls_status otls_trust_store_add_certificate(otls_trust_store *store,
                                             const otls_certificate *cert);
otls_status otls_trust_store_len(const otls_trust_store *store, size_t *out);
/** Distribution CA bundle; an error if none is found. */
otls_status otls_trust_store_system(otls_trust_store **out);
void otls_trust_store_free(otls_trust_store *store);

/*
 * Shared trust store: anchors replaceable while configurations use them
 * (new handshakes see the new set). Safe to replace from any thread.
 */
typedef struct otls_shared_trust_store otls_shared_trust_store;

/** New shared store holding a copy of `store`. */
otls_status otls_shared_trust_store_new(const otls_trust_store *store,
                                        otls_shared_trust_store **out);
/** Replaces the anchors by a copy of `store`. */
otls_status otls_shared_trust_store_replace(
    const otls_shared_trust_store *shared, const otls_trust_store *store);
void otls_shared_trust_store_free(otls_shared_trust_store *shared);

/* ------------------------------------------------------------- identities */

typedef struct otls_identity otls_identity;

/** PEM chain (end entity first) and unencrypted PEM private key. */
otls_status otls_identity_from_pem(const uint8_t *chain, size_t chain_len,
                                   const uint8_t *key, size_t key_len,
                                   otls_identity **out);
/** PEM chain and ENCRYPTED PRIVATE KEY; wrong password: OTLS_ERR_DECRYPTION. */
otls_status otls_identity_from_pem_with_password(
    const uint8_t *chain, size_t chain_len, const uint8_t *key,
    size_t key_len, const uint8_t *password, size_t password_len,
    otls_identity **out);
void otls_identity_free(otls_identity *identity);

/* --------------------------------------------------------- configurations */

/** TLS 1.3 only (default). */
#define OTLS_VERSIONS_TLS13 0
/** TLS 1.3, falling back to the hardened TLS 1.2 profile. */
#define OTLS_VERSIONS_TLS13_AND_HARDENED_TLS12 1

/*
 * Security profiles: the application states an intent, the library picks
 * the algorithms. A profile never weakens in later versions.
 */
/** Defaults: hybrid post-quantum key exchange preferred, classical allowed. */
#define OTLS_PROFILE_STANDARD 0
/** Hybrid post-quantum key exchange required. */
#define OTLS_PROFILE_POST_QUANTUM_HYBRID 1
/** Category 5 post-quantum key exchange and AES-256 only. */
#define OTLS_PROFILE_SOVEREIGN_PQC 2
/** Output only: a key that belongs to no profile. */
#define OTLS_PROFILE_UNKNOWN (-1)

#define OTLS_CLIENT_AUTH_REQUIRED 1
#define OTLS_CLIENT_AUTH_OPTIONAL 2

typedef struct otls_connection_info otls_connection_info;
typedef void (*otls_audit_callback)(void *user,
                                    const otls_connection_info *info);
/** Releases the `user` pointer of an audit hook (see set_audit_hook). */
typedef void (*otls_audit_user_free)(void *user);
typedef struct otls_client_config_builder otls_client_config_builder;
typedef struct otls_client_config otls_client_config;
typedef struct otls_server_config_builder otls_server_config_builder;
typedef struct otls_server_config otls_server_config;

otls_status otls_client_config_builder_new(otls_client_config_builder **out);
/** Trust anchors for the server chain (copied). Required before build. */
otls_status otls_client_config_builder_set_trust_store(
    otls_client_config_builder *b, const otls_trust_store *store);
/** Appends an ALPN protocol (1 to 255 bytes), in preference order. */
otls_status otls_client_config_builder_add_alpn(otls_client_config_builder *b,
                                                const uint8_t *proto,
                                                size_t len);
/** OTLS_VERSIONS_* */
otls_status otls_client_config_builder_set_versions(
    otls_client_config_builder *b, int versions);
/** Client certificate presented on request (copied). */
otls_status otls_client_config_builder_set_identity(
    otls_client_config_builder *b, const otls_identity *identity);
otls_status otls_client_config_builder_request_ocsp_stapling(
    otls_client_config_builder *b);
/** OTLS_PROFILE_*; a peer that cannot meet it fails with OTLS_ERR_POLICY. */
otls_status otls_client_config_builder_set_security_profile(
    otls_client_config_builder *b, int profile);
/** Hot-reloadable anchors for the server chain. */
otls_status otls_client_config_builder_set_shared_trust_store(
    otls_client_config_builder *b, const otls_shared_trust_store *shared);
/**
 * Audit hook: `callback(user, info)` runs once per completed handshake,
 * possibly on any thread using the configuration; `info` is valid during
 * the call only (copy what you need). The callback must not unwind
 * (C++ exception, longjmp) nor call back into the triggering connection.
 *
 * Lifetime: the hook is shared by the builder, the configurations built
 * from it and their connections, which may outlive their configuration.
 * `callback` and `user` must stay valid until `user_free(user)` is called:
 * once, when the last of them is freed (or the builder's hook replaced and
 * no configuration or connection still uses it), on the freeing thread.
 * `user_free` may be NULL: `user` must then outlive the builder, every
 * configuration and every connection built with the hook. On failure
 * `user_free` is not called.
 */
otls_status otls_client_config_builder_set_audit_hook(
    otls_client_config_builder *b, otls_audit_callback callback, void *user,
    otls_audit_user_free user_free);
/** Builds a configuration; the builder stays usable. */
otls_status otls_client_config_builder_build(
    const otls_client_config_builder *b, otls_client_config **out);
void otls_client_config_builder_free(otls_client_config_builder *b);
void otls_client_config_free(otls_client_config *config);

/** Server builder presenting `identity` (copied). */
otls_status otls_server_config_builder_new(const otls_identity *identity,
                                           otls_server_config_builder **out);
otls_status otls_server_config_builder_add_alpn(otls_server_config_builder *b,
                                                const uint8_t *proto,
                                                size_t len);
otls_status otls_server_config_builder_set_versions(
    otls_server_config_builder *b, int versions);
/** `mode`: OTLS_CLIENT_AUTH_*; client chains verified against `store`. */
otls_status otls_server_config_builder_set_client_auth(
    otls_server_config_builder *b, int mode, const otls_trust_store *store);
/** Session tickets on (`enabled` != 0, default) or off. */
otls_status otls_server_config_builder_set_session_tickets(
    otls_server_config_builder *b, int enabled);
/** OTLS_PROFILE_*; a peer that cannot meet it fails with OTLS_ERR_POLICY. */
otls_status otls_server_config_builder_set_security_profile(
    otls_server_config_builder *b, int profile);
/** Client authentication against hot-reloadable anchors. */
otls_status otls_server_config_builder_set_client_auth_shared(
    otls_server_config_builder *b, int mode,
    const otls_shared_trust_store *shared);
/** Same contract as otls_client_config_builder_set_audit_hook. */
otls_status otls_server_config_builder_set_audit_hook(
    otls_server_config_builder *b, otls_audit_callback callback, void *user,
    otls_audit_user_free user_free);
otls_status otls_server_config_builder_build(
    const otls_server_config_builder *b, otls_server_config **out);
void otls_server_config_builder_free(otls_server_config_builder *b);
void otls_server_config_free(otls_server_config *config);

/* ------------------------------------------------ I/O-free connections */

typedef struct otls_connection otls_connection;

/** Client connection to `server_name` (DNS name or IP address). */
otls_status otls_client_connection_new(const otls_client_config *config,
                                       const char *server_name,
                                       otls_connection **out);
otls_status otls_server_connection_new(const otls_server_config *config,
                                       otls_connection **out);
/** Passes received bytes; `*consumed` = how many were accepted. */
otls_status otls_connection_read_tls(otls_connection *c, const uint8_t *data,
                                     size_t len, size_t *consumed);
/** Processes received bytes (handshake, decryption, alerts). */
otls_status otls_connection_process(otls_connection *c);
/** Bytes to send to the peer (possibly empty buffer). */
otls_status otls_connection_take_tls(otls_connection *c, otls_buffer **out);
/** Encrypts application data (after the handshake). */
otls_status otls_connection_send(otls_connection *c, const uint8_t *data,
                                 size_t len);
/** Decrypted data into `buf`; `*read` = 0 when nothing is pending. */
otls_status otls_connection_recv(otls_connection *c, uint8_t *buf, size_t cap,
                                 size_t *read);
/** Zero copy: lends the next decrypted data (`*data` NULL, `*len` 0 when
 *  nothing is pending), valid until the next non-const call on `c`;
 *  release it with otls_connection_consume_plaintext. */
otls_status otls_connection_peek_plaintext(const otls_connection *c,
                                           const uint8_t **data, size_t *len);
/** Marks `n` bytes of decrypted data as read. */
otls_status otls_connection_consume_plaintext(otls_connection *c, size_t n);
/** Zero copy: lends the free space of the input buffer (`*space` NULL,
 *  `*len` 0 when full); receive into it, then otls_connection_commit_read
 *  before any other call on `c`. */
otls_status otls_connection_read_buffer(otls_connection *c, uint8_t **space,
                                        size_t *len);
/** The first `n` bytes of the lent space were received. */
otls_status otls_connection_commit_read(otls_connection *c, size_t n);
/** Queues close_notify. */
otls_status otls_connection_close(otls_connection *c);
otls_status otls_connection_is_handshaking(const otls_connection *c,
                                           int *out);
otls_status otls_connection_wants_write(const otls_connection *c, int *out);
otls_status otls_connection_pending_plaintext(const otls_connection *c,
                                              size_t *out);
otls_status otls_connection_peer_has_closed(const otls_connection *c,
                                            int *out);
/** SNI host name sent by the client; server connections only. */
otls_status otls_connection_server_name(const otls_connection *c,
                                        otls_buffer **out);
/** Snapshot of the negotiated parameters (see "diagnostics" below). */
otls_status otls_connection_get_info(const otls_connection *c,
                                 otls_connection_info **out);
void otls_connection_free(otls_connection *c);

/* ------------------------------------------- blocking stream over an fd */

/*
 * The file descriptor stays owned by the caller: it must be a connected,
 * blocking socket (or pipe pair end) kept open until otls_stream_free(),
 * which never closes it.
 */
typedef struct otls_stream otls_stream;

/** Connects and completes the handshake (chain and name verified). */
otls_status otls_stream_connect_fd(const otls_client_config *config,
                                   const char *server_name, int fd,
                                   otls_stream **out);
/** Accepts and completes the handshake. */
otls_status otls_stream_accept_fd(const otls_server_config *config, int fd,
                                  otls_stream **out);
/** Blocking read; `*read` = 0 on a clean close (close_notify). */
otls_status otls_stream_read(otls_stream *s, uint8_t *buf, size_t cap,
                             size_t *read);
/** Sends all `len` bytes. */
otls_status otls_stream_write(otls_stream *s, const uint8_t *data,
                              size_t len);
/** Sends close_notify; the descriptor stays open. */
otls_status otls_stream_shutdown(otls_stream *s);
/** Snapshot of the negotiated parameters. */
otls_status otls_stream_get_info(const otls_stream *s, otls_connection_info **out);
/** Frees `s` without sending close_notify nor closing the descriptor. */
void otls_stream_free(otls_stream *s);

/* ------------------------------------------------------------ diagnostics */

/*
 * otls_connection_info: immutable snapshot taken by otls_connection_get_info()
 * or otls_stream_get_info(); before the end of the handshake it holds what is
 * known so far. Enumeration values unknown to this header read as 255.
 */
#define OTLS_EARLY_DATA_NOT_OFFERED 0
#define OTLS_EARLY_DATA_OFFERED 1
#define OTLS_EARLY_DATA_ACCEPTED 2
#define OTLS_EARLY_DATA_REJECTED 3

#define OTLS_ECH_NOT_OFFERED 0
#define OTLS_ECH_OFFERED 1
#define OTLS_ECH_ACCEPTED 2
#define OTLS_ECH_REJECTED 3
#define OTLS_ECH_GREASE 4

#define OTLS_PEER_NONE 0
#define OTLS_PEER_CERTIFICATES 1
#define OTLS_PEER_RAW_PUBLIC_KEY 2

otls_status otls_connection_info_is_handshake_complete(
    const otls_connection_info *info, int *out);
/** 0x0304 (TLS 1.3), 0x0303 (TLS 1.2), 0 if not negotiated yet. */
otls_status otls_connection_info_protocol_version(
    const otls_connection_info *info, uint16_t *out);
/** IANA cipher suite code, 0 if none. */
otls_status otls_connection_info_cipher_suite(const otls_connection_info *info,
                                              uint16_t *out);
/** IANA group code (0x11EC = X25519MLKEM768), 0 if none. */
otls_status otls_connection_info_key_exchange_group(
    const otls_connection_info *info, uint16_t *out);
/** 1 when the key exchange is hybrid or pure ML-KEM. */
otls_status otls_connection_info_is_post_quantum(
    const otls_connection_info *info, int *out);
/** 1 when the peer signed the handshake with ML-DSA or SLH-DSA. */
otls_status otls_connection_info_peer_signature_is_post_quantum(
    const otls_connection_info *info, int *out);
otls_status otls_connection_info_is_resumed(const otls_connection_info *info,
                                            int *out);
/** OTLS_EARLY_DATA_* */
otls_status otls_connection_info_early_data_status(
    const otls_connection_info *info, int *out);
/** OTLS_ECH_* */
otls_status otls_connection_info_ech_status(const otls_connection_info *info,
                                            int *out);
/** OTLS_PROFILE_* of the local configuration. */
otls_status otls_connection_info_security_profile(
    const otls_connection_info *info, int *out);
/** OTLS_PEER_*: how the peer authenticated. */
otls_status otls_connection_info_peer_identity(
    const otls_connection_info *info, int *out);
/** Negotiated ALPN protocol (empty buffer if none). */
otls_status otls_connection_info_alpn_protocol(
    const otls_connection_info *info, otls_buffer **out);
/** Number of certificates of the verified peer chain, 0 if none. */
otls_status otls_connection_info_peer_certificate_count(
    const otls_connection_info *info, size_t *out);
/** Copy of the peer certificate at `index` (0 = end entity). */
otls_status otls_connection_info_peer_certificate(
    const otls_connection_info *info, size_t index, otls_certificate **out);
/** DER SubjectPublicKeyInfo of the peer's raw public key (RFC 7250). */
otls_status otls_connection_info_peer_raw_public_key(
    const otls_connection_info *info, otls_buffer **out);
void otls_connection_info_free(otls_connection_info *info);

/** Name of a version wire code ("TLSv1.3", "DTLSv1.3"...). */
otls_status otls_protocol_version_name(uint16_t code, otls_buffer **out);
/** IANA name of a cipher suite code ("TLS_AES_256_GCM_SHA384"...). */
otls_status otls_cipher_suite_name(uint16_t code, otls_buffer **out);
/** Name of a key exchange group code ("X25519MLKEM768"...). */
otls_status otls_key_exchange_group_name(uint16_t code, otls_buffer **out);

/* ------------------------------------------------------- keys, signatures */

/*
 * Key pairs are created for a security profile, never for a named
 * algorithm. A private key leaves the library only encrypted under a
 * password. Signatures are OpenTLS envelope bytes (self-describing).
 */
typedef struct otls_key_pair otls_key_pair;
typedef struct otls_public_key otls_public_key;

/** P-256 (STANDARD), ML-DSA-65 (POST_QUANTUM_HYBRID), ML-DSA-87 (SOVEREIGN). */
otls_status otls_key_pair_generate(int profile, otls_key_pair **out);
/** PEM key; `password` NULL for an unencrypted key. */
otls_status otls_key_pair_from_pem(const uint8_t *pem, size_t len,
                                   const uint8_t *password,
                                   size_t password_len, otls_key_pair **out);
otls_status otls_key_pair_from_pkcs8_der(const uint8_t *der, size_t len,
                                         otls_key_pair **out);
otls_status otls_key_pair_from_encrypted_pkcs8_der(const uint8_t *der,
                                                   size_t len,
                                                   const uint8_t *password,
                                                   size_t password_len,
                                                   otls_key_pair **out);
/** ENCRYPTED PRIVATE KEY PEM (PBES2): the only private key export. */
otls_status otls_key_pair_to_encrypted_pkcs8_pem(const otls_key_pair *key,
                                                 const uint8_t *password,
                                                 size_t password_len,
                                                 otls_buffer **out);
otls_status otls_key_pair_to_encrypted_pkcs8_der(const otls_key_pair *key,
                                                 const uint8_t *password,
                                                 size_t password_len,
                                                 otls_buffer **out);
otls_status otls_key_pair_public_key(const otls_key_pair *key,
                                     otls_public_key **out);
/** OTLS_PROFILE_* of the key, OTLS_PROFILE_UNKNOWN if none. */
otls_status otls_key_pair_profile(const otls_key_pair *key, int *out);
/** Signature envelope bytes over `data`. */
otls_status otls_key_pair_sign(const otls_key_pair *key, const uint8_t *data,
                               size_t len, otls_buffer **out);
void otls_key_pair_free(otls_key_pair *key);

otls_status otls_public_key_from_pem(const uint8_t *pem, size_t len,
                                     otls_public_key **out);
otls_status otls_public_key_from_der(const uint8_t *der, size_t len,
                                     otls_public_key **out);
otls_status otls_public_key_to_pem(const otls_public_key *key,
                                   otls_buffer **out);
otls_status otls_public_key_to_der(const otls_public_key *key,
                                   otls_buffer **out);
otls_status otls_public_key_profile(const otls_public_key *key, int *out);
/**
 * OTLS_OK only for a valid signature; OTLS_ERR_BAD_SIGNATURE if it does
 * not verify; OTLS_ERR_INVALID_INPUT for malformed signature bytes.
 */
otls_status otls_public_key_verify(const otls_public_key *key,
                                   const uint8_t *data, size_t len,
                                   const uint8_t *signature,
                                   size_t signature_len);
void otls_public_key_free(otls_public_key *key);

/** Largest batch of otls_verify_many (65 536 items). */
#define OTLS_MAX_BATCH ((size_t)1 << 16)
/**
 * Batch signature verification (section 1.38): item i is keys[i],
 * data[i] over data_lens[i] bytes and the signature envelope
 * signatures[i] over signature_lens[i] bytes. verdicts[i] receives the
 * status otls_public_key_verify would return for the item. Returns OTLS_OK
 * when every item verified (also for count 0, where the arrays may be
 * NULL), OTLS_ERR_BAD_SIGNATURE when at least one did not (see verdicts),
 * or an argument error (NULL array, key or data pointer, count above
 * OTLS_MAX_BATCH, verdicts overlapping an input) with verdicts untouched.
 * Ed25519 and ML-DSA items are verified together (faster than one call
 * each), other algorithms one by one.
 */
otls_status otls_verify_many(const otls_public_key *const *keys,
                             const uint8_t *const *data,
                             const size_t *data_lens,
                             const uint8_t *const *signatures,
                             const size_t *signature_lens, size_t count,
                             int *verdicts);

otls_status otls_certificate_public_key(const otls_certificate *cert,
                                        otls_public_key **out);
/** Verifies with the certificate's key (the certificate is not validated). */
otls_status otls_certificate_verify(const otls_certificate *cert,
                                    const uint8_t *data, size_t len,
                                    const uint8_t *signature,
                                    size_t signature_len);

#define OTLS_SAN_DNS 1
#define OTLS_SAN_IP 2
#define OTLS_SAN_EMAIL 3
#define OTLS_SAN_URI 4

otls_status otls_certificate_subject_alt_name_count(
    const otls_certificate *cert, size_t *out);
/** `*type` = OTLS_SAN_*, `*value` = text (IP addresses in text form). */
otls_status otls_certificate_subject_alt_name(const otls_certificate *cert,
                                              size_t index, int *type,
                                              otls_buffer **value);

typedef struct otls_certificate_chain otls_certificate_chain;

/** PKCS#12 (PBES2 / AES); wrong password: OTLS_ERR_DECRYPTION. */
otls_status otls_identity_from_pkcs12(const uint8_t *der, size_t len,
                                      const uint8_t *password,
                                      size_t password_len,
                                      otls_identity **out);
/** Chain (end entity first) and its key pair (copied). */
otls_status otls_identity_from_key_pair(const otls_certificate_chain *chain,
                                        const otls_key_pair *key,
                                        otls_identity **out);
otls_status otls_identity_to_encrypted_pkcs8_pem(const otls_identity *identity,
                                                 const uint8_t *password,
                                                 size_t password_len,
                                                 otls_buffer **out);
otls_status otls_identity_to_pkcs12(const otls_identity *identity,
                                    const uint8_t *password,
                                    size_t password_len, otls_buffer **out);
otls_status otls_identity_sign(const otls_identity *identity,
                               const uint8_t *data, size_t len,
                               otls_buffer **out);

/* ---------------------------------------------- encryption at rest */

#define OTLS_ENVELOPE_SEALED 1
#define OTLS_ENVELOPE_SIGNATURE 2
#define OTLS_ENVELOPE_PASSWORD_HASH 3
#define OTLS_ENVELOPE_PROTECTED_KEY 4
#define OTLS_ENVELOPE_PROTECTED_KEM_KEY 5

typedef struct otls_sealing_key otls_sealing_key;

otls_status otls_sealing_key_generate(otls_sealing_key **out);
/** Public 8-byte identifier, recorded in the envelopes the key seals. */
otls_status otls_sealing_key_id(const otls_sealing_key *key,
                                otls_buffer **out);
/** Seals `plaintext` bound to `aad`; envelope bytes in `*out`. */
otls_status otls_sealing_key_seal(const otls_sealing_key *key,
                                  const uint8_t *plaintext, size_t len,
                                  const uint8_t *aad, size_t aad_len,
                                  otls_buffer **out);
/**
 * Opens an envelope; the plaintext buffer is wiped by otls_buffer_free.
 * Wrong key, AAD or altered data: OTLS_ERR_DECRYPTION.
 */
otls_status otls_sealing_key_open(const otls_sealing_key *key,
                                  const uint8_t *envelope, size_t len,
                                  const uint8_t *aad, size_t aad_len,
                                  otls_buffer **out);
/** Key protected by `password` (Argon2id): the only export. */
otls_status otls_sealing_key_to_protected(const otls_sealing_key *key,
                                          const uint8_t *password,
                                          size_t password_len,
                                          otls_buffer **out);
/**
 * Key from otls_sealing_key_to_protected's output and its password. The
 * Argon2id cost is read from the envelope: an untrusted one may demand up
 * to 1 GiB of memory and 16 passes; only open envelopes you stored.
 */
otls_status otls_sealing_key_from_protected(const uint8_t *bytes, size_t len,
                                            const uint8_t *password,
                                            size_t password_len,
                                            otls_sealing_key **out);
/** Key derived from a password and a salt (>= 16 bytes), Argon2id. */
otls_status otls_password_kdf_derive(int profile, const uint8_t *password,
                                     size_t password_len, const uint8_t *salt,
                                     size_t salt_len, otls_sealing_key **out);
void otls_sealing_key_free(otls_sealing_key *key);

/** OTLS_ENVELOPE_* kind; unknown version / kind / algorithm refused. */
otls_status otls_envelope_kind(const uint8_t *bytes, size_t len, int *out);

/** Argon2id hash with a random salt; store the bytes of `*out`. */
otls_status otls_password_hash(const uint8_t *password, size_t password_len,
                               otls_buffer **out);
/**
 * OTLS_OK if `password` matches, OTLS_ERR_DECRYPTION if not. The Argon2id
 * cost is read from `hash`: an untrusted hash may demand up to 1 GiB of
 * memory and 16 passes; only verify hashes you stored yourself.
 */
otls_status otls_password_verify(const uint8_t *hash, size_t hash_len,
                                 const uint8_t *password,
                                 size_t password_len);

/* ----------------------------------------- batch API (decisions.md §1.38) */

/*
 * Many independent messages in one call (SIMD lanes across messages). Each
 * item has its own status; the call returns OTLS_OK only if every item
 * succeeded, else the first failed item's status (the other items are
 * processed all the same). Buffers, tags written by sealing and the item
 * array must not overlap each other nor any input: overlaps are refused
 * with OTLS_ERR_INVALID_INPUT before any item is touched. Nonces are 12
 * bytes and tags 16 bytes; never reuse a nonce with one key.
 */
#define OTLS_AEAD_AES_128_GCM 1
#define OTLS_AEAD_AES_256_GCM 2
#define OTLS_AEAD_CHACHA20_POLY1305 3

typedef struct otls_aead_key otls_aead_key;

/** Keyed AEAD context (16-byte key for AES-128-GCM, 32 otherwise). */
otls_status otls_aead_key_new(int algorithm, const uint8_t *key,
                              size_t key_len, otls_aead_key **out);
void otls_aead_key_free(otls_aead_key *key);

/** One message of a batch. */
typedef struct otls_aead_item {
    const otls_aead_key *key;
    const uint8_t *nonce; /* 12 bytes */
    const uint8_t *aad;   /* NULL allowed if aad_len is 0 */
    size_t aad_len;
    uint8_t *buf; /* encrypted / decrypted in place */
    size_t len;
    uint8_t *tag;       /* 16 bytes: written by seal, read by open */
    otls_status status; /* set by the call */
} otls_aead_item;

/** Encrypts every `buf` in place and writes its tag. */
otls_status otls_aead_seal_many(otls_aead_item *items, size_t count);
/**
 * Verifies every tag (constant time), then decrypts the valid items; an
 * item with a wrong tag keeps its ciphertext (status OTLS_ERR_DECRYPTION).
 */
otls_status otls_aead_open_many(otls_aead_item *items, size_t count);

#define OTLS_HASH_SHA256 1
#define OTLS_HASH_SHA384 2
#define OTLS_HASH_SHA512 3
#define OTLS_HASH_SHA3_256 4
#define OTLS_HASH_SHA3_384 5
#define OTLS_HASH_SHA3_512 6
#define OTLS_HASH_SHAKE128 7
#define OTLS_HASH_SHAKE256 8

/** One message of otls_hash_many. */
typedef struct otls_hash_input {
    const uint8_t *data; /* NULL allowed if len is 0 */
    size_t len;
} otls_hash_input;

/**
 * Digest i of `messages[i]` at `out + i * output_len`; `output_len` is the
 * digest size (32, 48, 64) or any length for SHAKE, and `out_len` must be
 * `count * output_len`.
 */
otls_status otls_hash_many(int algorithm, const otls_hash_input *messages,
                           size_t count, size_t output_len, uint8_t *out,
                           size_t out_len);

/* ------------------- key encapsulation, raw and external signatures */

/*
 * Key encapsulation outside TLS (decisions.md §1.35). A decapsulation key
 * is generated for a profile (ML-KEM) or for an explicit OTLS_KEM_*
 * algorithm (HQC and Classic McEliece belong to no profile and have no
 * TLS group). Keys are imported and exported as raw bytes; a
 * decapsulation key leaves the library only protected by a password.
 */
#define OTLS_KEM_ML_KEM_512 1
#define OTLS_KEM_ML_KEM_768 2
#define OTLS_KEM_ML_KEM_1024 3
#define OTLS_KEM_HQC_1 4
#define OTLS_KEM_HQC_3 5
#define OTLS_KEM_HQC_5 6
#define OTLS_KEM_MCELIECE_348864 7
#define OTLS_KEM_MCELIECE_348864F 8
#define OTLS_KEM_MCELIECE_460896 9
#define OTLS_KEM_MCELIECE_460896F 10
#define OTLS_KEM_MCELIECE_6688128 11
#define OTLS_KEM_MCELIECE_6688128F 12
#define OTLS_KEM_MCELIECE_6960119 13
#define OTLS_KEM_MCELIECE_6960119F 14
#define OTLS_KEM_MCELIECE_8192128 15
#define OTLS_KEM_MCELIECE_8192128F 16

typedef struct otls_decapsulation_key otls_decapsulation_key;
typedef struct otls_encapsulation_key otls_encapsulation_key;

/** "ML-KEM-768", "HQC-1", "mceliece348864"...; unknown value refused. */
otls_status otls_kem_algorithm_name(int algorithm, otls_buffer **out);
/** ML-KEM-768 (STANDARD, POST_QUANTUM_HYBRID), ML-KEM-1024 (SOVEREIGN). */
otls_status otls_decapsulation_key_generate(int profile,
                                            otls_decapsulation_key **out);
/** Key of an OTLS_KEM_* algorithm (Classic McEliece: up to seconds). */
otls_status otls_decapsulation_key_generate_with(
    int algorithm, otls_decapsulation_key **out);
/** Raw private key: expanded FIPS 203 key, HQC seed, McEliece key. */
otls_status otls_decapsulation_key_from_bytes(int algorithm,
                                              const uint8_t *bytes,
                                              size_t len,
                                              otls_decapsulation_key **out);
/** ML-KEM PKCS#8 PEM; `password` NULL for an unencrypted key. */
otls_status otls_decapsulation_key_from_pem(const uint8_t *pem, size_t len,
                                            const uint8_t *password,
                                            size_t password_len,
                                            otls_decapsulation_key **out);
/** Key protected by `password` (Argon2id envelope): the only export. */
otls_status otls_decapsulation_key_to_protected(
    const otls_decapsulation_key *key, const uint8_t *password,
    size_t password_len, otls_buffer **out);
/** Wrong password or changed bytes: OTLS_ERR_DECRYPTION. */
otls_status otls_decapsulation_key_from_protected(
    const uint8_t *bytes, size_t len, const uint8_t *password,
    size_t password_len, otls_decapsulation_key **out);
otls_status otls_decapsulation_key_algorithm(const otls_decapsulation_key *key,
                                             int *out);
otls_status otls_decapsulation_key_encapsulation_key(
    const otls_decapsulation_key *key, otls_encapsulation_key **out);
/**
 * 32-byte shared secret (wiped by otls_buffer_free). A well-formed
 * ciphertext not made for this key gives an unrelated secret, not an error.
 */
otls_status otls_decapsulation_key_decapsulate(
    const otls_decapsulation_key *key, const uint8_t *ciphertext, size_t len,
    otls_buffer **out);
void otls_decapsulation_key_free(otls_decapsulation_key *key);

otls_status otls_encapsulation_key_from_bytes(int algorithm,
                                              const uint8_t *bytes,
                                              size_t len,
                                              otls_encapsulation_key **out);
otls_status otls_encapsulation_key_to_bytes(const otls_encapsulation_key *key,
                                            otls_buffer **out);
otls_status otls_encapsulation_key_algorithm(const otls_encapsulation_key *key,
                                             int *out);
/** `*ciphertext` to send, `*secret` (32 bytes, wiped when freed). */
otls_status otls_encapsulation_key_encapsulate(
    const otls_encapsulation_key *key, otls_buffer **ciphertext,
    otls_buffer **secret);
void otls_encapsulation_key_free(otls_encapsulation_key *key);

/**
 * Raw private key of an algorithm without standard container (FN-DSA-512
 * / 1024, Falcon round 3 encoding): it signs, belongs to no profile and
 * cannot be exported nor certified (OTLS_ERR_INVALID_INPUT).
 */
otls_status otls_key_pair_from_raw_private_key(const uint8_t *bytes,
                                               size_t len,
                                               otls_key_pair **out);
/** FN-DSA public key from its raw encoding. */
otls_status otls_public_key_from_raw(const uint8_t *bytes, size_t len,
                                     otls_public_key **out);
/** Raw encoding of an FN-DSA key; `*out` NULL for keys with a DER form. */
otls_status otls_public_key_to_raw(const otls_public_key *key,
                                   otls_buffer **out);
/**
 * Signature envelope for `key` around a value made outside OpenTLS (for
 * example an HSS, XMSS or XMSS^MT signature, which OpenTLS only verifies),
 * to pass to otls_public_key_verify. Nothing is verified here.
 */
otls_status otls_signature_from_raw(const otls_public_key *key,
                                    const uint8_t *value, size_t len,
                                    otls_buffer **out);
/** The value inside a signature envelope. */
otls_status otls_signature_raw_value(const uint8_t *signature, size_t len,
                                     otls_buffer **out);

/*
 * Composite ML-DSA key pairs (RFC 10073, decisions.md §1.36): generated on
 * explicit request only, outside every security profile. They sign, are
 * exported as encrypted PKCS#8 like any key pair, and serve as TLS
 * identities when experimental composite signatures are enabled (not the
 * PKCS15 variants).
 */
#define OTLS_COMPOSITE_UNKNOWN 0
#define OTLS_COMPOSITE_MLDSA44_RSA2048_PSS 1
#define OTLS_COMPOSITE_MLDSA44_RSA2048_PKCS15 2
#define OTLS_COMPOSITE_MLDSA44_ED25519 3
#define OTLS_COMPOSITE_MLDSA44_ECDSA_P256 4
#define OTLS_COMPOSITE_MLDSA65_RSA3072_PSS 5
#define OTLS_COMPOSITE_MLDSA65_RSA3072_PKCS15 6
#define OTLS_COMPOSITE_MLDSA65_RSA4096_PSS 7
#define OTLS_COMPOSITE_MLDSA65_RSA4096_PKCS15 8
#define OTLS_COMPOSITE_MLDSA65_ECDSA_P256 9
#define OTLS_COMPOSITE_MLDSA65_ECDSA_P384 10
#define OTLS_COMPOSITE_MLDSA65_ED25519 11
#define OTLS_COMPOSITE_MLDSA87_ECDSA_P384 12
#define OTLS_COMPOSITE_MLDSA87_ED448 13
#define OTLS_COMPOSITE_MLDSA87_RSA3072_PSS 14
#define OTLS_COMPOSITE_MLDSA87_RSA4096_PSS 15

/** "MLDSA65-ECDSA-P256-SHA512"...; unknown value refused. */
otls_status otls_composite_algorithm_name(int algorithm, otls_buffer **out);
/** New key pair of an OTLS_COMPOSITE_* algorithm (RSA variants: slower). */
otls_status otls_key_pair_generate_composite(int algorithm,
                                             otls_key_pair **out);
/** OTLS_COMPOSITE_* of the key, OTLS_COMPOSITE_UNKNOWN if not composite. */
otls_status otls_key_pair_composite_algorithm(const otls_key_pair *key,
                                              int *out);
otls_status otls_public_key_composite_algorithm(const otls_public_key *key,
                                                int *out);

/* ------------------------------------------------- PKI and validation */

#define OTLS_PURPOSE_SERVER 1
#define OTLS_PURPOSE_CLIENT 2
#define OTLS_PURPOSE_ANY 3

typedef struct otls_verified_chain otls_verified_chain;

otls_status otls_certificate_chain_from_pem(const uint8_t *pem, size_t len,
                                            otls_certificate_chain **out);
otls_status otls_certificate_chain_len(const otls_certificate_chain *chain,
                                       size_t *out);
otls_status otls_certificate_chain_get(const otls_certificate_chain *chain,
                                       size_t index, otls_certificate **out);
otls_status otls_certificate_chain_to_pem(const otls_certificate_chain *chain,
                                          otls_buffer **out);
/**
 * Verifies `chain` for `purpose`: OTLS_PURPOSE_SERVER with `server_name`
 * (RFC 9525), OTLS_PURPOSE_CLIENT / OTLS_PURPOSE_ANY with `server_name`
 * NULL; at `*time` (seconds since the epoch) or now if `time` is NULL.
 * Refusal: OTLS_ERR_CERTIFICATE and otls_last_error_certificate().
 */
otls_status otls_certificate_chain_verify(const otls_certificate_chain *chain,
                                          const otls_trust_store *store,
                                          int purpose, const char *server_name,
                                          const int64_t *time,
                                          otls_verified_chain **out);
void otls_certificate_chain_free(otls_certificate_chain *chain);

otls_status otls_verified_chain_len(const otls_verified_chain *chain,
                                    size_t *out);
/** 0 = end entity, last = trust anchor. */
otls_status otls_verified_chain_get(const otls_verified_chain *chain,
                                    size_t index, otls_certificate **out);
void otls_verified_chain_free(otls_verified_chain *chain);

typedef struct otls_csr_builder otls_csr_builder;
typedef struct otls_certificate_request otls_certificate_request;

otls_status otls_csr_builder_new(otls_csr_builder **out);
otls_status otls_csr_builder_set_common_name(otls_csr_builder *b,
                                             const char *value);
otls_status otls_csr_builder_set_organization(otls_csr_builder *b,
                                              const char *value);
otls_status otls_csr_builder_set_country(otls_csr_builder *b,
                                         const char *value);
otls_status otls_csr_builder_add_dns_name(otls_csr_builder *b,
                                          const char *value);
/** IPv4 or IPv6 address in text form. */
otls_status otls_csr_builder_add_ip_address(otls_csr_builder *b,
                                            const char *value);
otls_status otls_csr_builder_add_email(otls_csr_builder *b, const char *value);
/** Builds and signs the request with `key`; the builder stays usable. */
otls_status otls_csr_builder_build(const otls_csr_builder *b,
                                   const otls_key_pair *key,
                                   otls_certificate_request **out);
void otls_csr_builder_free(otls_csr_builder *b);

otls_status otls_certificate_request_from_pem(const uint8_t *pem, size_t len,
                                              otls_certificate_request **out);
otls_status otls_certificate_request_from_der(const uint8_t *der, size_t len,
                                              otls_certificate_request **out);
otls_status otls_certificate_request_to_pem(
    const otls_certificate_request *req, otls_buffer **out);
otls_status otls_certificate_request_to_der(
    const otls_certificate_request *req, otls_buffer **out);
otls_status otls_certificate_request_subject(
    const otls_certificate_request *req, otls_buffer **out);
otls_status otls_certificate_request_subject_alt_name_count(
    const otls_certificate_request *req, size_t *out);
otls_status otls_certificate_request_subject_alt_name(
    const otls_certificate_request *req, size_t index, int *type,
    otls_buffer **value);
/** Proof of possession; OTLS_ERR_BAD_SIGNATURE if it does not verify. */
otls_status otls_certificate_request_verify_signature(
    const otls_certificate_request *req);
void otls_certificate_request_free(otls_certificate_request *req);

typedef struct otls_crl otls_crl;
typedef struct otls_ocsp_response otls_ocsp_response;

otls_status otls_crl_from_der(const uint8_t *der, size_t len, otls_crl **out);
otls_status otls_crl_from_pem(const uint8_t *pem, size_t len, otls_crl **out);
otls_status otls_crl_issuer(const otls_crl *crl, otls_buffer **out);
otls_status otls_crl_this_update(const otls_crl *crl, int64_t *out);
/** `*present` = 0 when the CRL has no nextUpdate. */
otls_status otls_crl_next_update(const otls_crl *crl, int64_t *out,
                                 int *present);
otls_status otls_crl_to_der(const otls_crl *crl, otls_buffer **out);
void otls_crl_free(otls_crl *crl);

otls_status otls_ocsp_response_from_der(const uint8_t *der, size_t len,
                                        otls_ocsp_response **out);
void otls_ocsp_response_free(otls_ocsp_response *resp);

#define OTLS_REVOCATION_GOOD 0
#define OTLS_REVOCATION_REVOKED 1
#define OTLS_REVOCATION_UNKNOWN 2

/**
 * Status of `cert` (issued by `issuer`) from exactly one of `crl` / `ocsp`
 * (the other NULL), at `*time` or now. Only OTLS_REVOCATION_GOOD lets the
 * certificate be used. For REVOKED: `*reason` = RFC 5280 code or -1,
 * `*revocation_time` in seconds (both optional, may be NULL). Bad, stale or
 * unrelated data is OTLS_ERR_CERTIFICATE (OTLS_CERT_BAD_STATUS_RESPONSE);
 * an `issuer` that did not issue `cert` is OTLS_ERR_INVALID_INPUT.
 */
otls_status otls_revocation_check(const otls_certificate *cert,
                                  const otls_certificate *issuer,
                                  const otls_crl *crl,
                                  const otls_ocsp_response *ocsp,
                                  const int64_t *time, int *status,
                                  int *reason, int64_t *revocation_time);

/* ------------------------------------------------------ I/O-free DTLS */

/*
 * Time: each DTLS connection records a monotonic origin when created;
 * every `now_ms` and timeout is in milliseconds since that origin, read
 * from the application's monotonic clock (CLOCK_MONOTONIC).
 */
typedef struct otls_dtls_connection otls_dtls_connection;

/** DTLS 1.3 client; time origin = now. */
otls_status otls_dtls_client_connection_new(const otls_client_config *config,
                                            const char *server_name,
                                            otls_dtls_connection **out);
/** Hardened DTLS 1.2 client (configuration must allow TLS 1.2). */
otls_status otls_dtls_client_connection_new_hardened_dtls12(
    const otls_client_config *config, const char *server_name,
    otls_dtls_connection **out);
/** DTLS server (cookie always demanded); time origin = now. */
otls_status otls_dtls_server_connection_new(const otls_server_config *config,
                                            otls_dtls_connection **out);
otls_status otls_dtls_connection_read_datagram(otls_dtls_connection *c,
                                               uint64_t now_ms,
                                               const uint8_t *data,
                                               size_t len);
/** Next datagram to send, or `*out` = NULL when none; call until NULL. */
otls_status otls_dtls_connection_take_datagram(otls_dtls_connection *c,
                                               uint64_t now_ms,
                                               otls_buffer **out);
otls_status otls_dtls_connection_handle_timeout(otls_dtls_connection *c,
                                                uint64_t now_ms);
/** `*present` = 0 when no timer runs. */
otls_status otls_dtls_connection_next_timeout(const otls_dtls_connection *c,
                                              uint64_t *out_ms, int *present);
otls_status otls_dtls_connection_send(otls_dtls_connection *c,
                                      const uint8_t *data, size_t len);
/** Next received datagram, or `*out` = NULL when none. */
otls_status otls_dtls_connection_recv(otls_dtls_connection *c,
                                      otls_buffer **out);
otls_status otls_dtls_connection_close(otls_dtls_connection *c);
otls_status otls_dtls_connection_is_handshaking(const otls_dtls_connection *c,
                                                int *out);
otls_status otls_dtls_connection_is_established(const otls_dtls_connection *c,
                                                int *out);
otls_status otls_dtls_connection_is_closed(const otls_dtls_connection *c,
                                           int *out);
otls_status otls_dtls_connection_peer_has_closed(
    const otls_dtls_connection *c, int *out);
/** SNI host name; server connections only. */
otls_status otls_dtls_connection_server_name(const otls_dtls_connection *c,
                                             otls_buffer **out);
otls_status otls_dtls_connection_get_info(const otls_dtls_connection *c,
                                          otls_connection_info **out);
void otls_dtls_connection_free(otls_dtls_connection *c);

/* ---------------------------------------- TLS for a QUIC stack (RFC 9001) */

#define OTLS_LEVEL_INITIAL 0
#define OTLS_LEVEL_HANDSHAKE 1
#define OTLS_LEVEL_ONE_RTT 2
/** 0-RTT keys only (`otls_quic_tls_keys`); never handshake data. */
#define OTLS_LEVEL_ZERO_RTT 3

typedef struct otls_quic_tls otls_quic_tls;
typedef struct otls_quic_keys otls_quic_keys;

/** Client endpoint; a configuration without ALPN: OTLS_ERR_INVALID_INPUT. */
otls_status otls_quic_tls_client_new(const otls_client_config *config,
                                     const char *server_name,
                                     const uint8_t *transport_parameters,
                                     size_t len, otls_quic_tls **out);
otls_status otls_quic_tls_server_new(const otls_server_config *config,
                                     const uint8_t *transport_parameters,
                                     size_t len, otls_quic_tls **out);
/** CRYPTO frame contents received at `level` (OTLS_LEVEL_*). */
otls_status otls_quic_tls_read_handshake(otls_quic_tls *q, int level,
                                         const uint8_t *data, size_t len);
/** Next CRYPTO bytes and their level, or `*out` = NULL when none. */
otls_status otls_quic_tls_write_handshake(otls_quic_tls *q, int *level,
                                          otls_buffer **out);
/** Newly available secrets of `level`, or `*out` = NULL. */
otls_status otls_quic_tls_keys(otls_quic_tls *q, int level,
                               otls_quic_keys **out);
otls_status otls_quic_tls_local_transport_parameters(const otls_quic_tls *q,
                                                     otls_buffer **out);
/** `*out` = NULL until the peer's parameters arrive. */
otls_status otls_quic_tls_peer_transport_parameters(const otls_quic_tls *q,
                                                    otls_buffer **out);
/** CRYPTO_ERROR code to close with after a failure (`*present`). */
otls_status otls_quic_tls_crypto_error_code(const otls_quic_tls *q,
                                            uint64_t *out, int *present);
otls_status otls_quic_tls_is_handshaking(const otls_quic_tls *q, int *out);
/** SNI host name; server endpoints only. */
otls_status otls_quic_tls_server_name(const otls_quic_tls *q,
                                      otls_buffer **out);
otls_status otls_quic_tls_get_info(const otls_quic_tls *q,
                                   otls_connection_info **out);
void otls_quic_tls_free(otls_quic_tls *q);

otls_status otls_quic_keys_level(const otls_quic_keys *keys, int *out);
otls_status otls_quic_keys_cipher_suite(const otls_quic_keys *keys,
                                        uint16_t *out);
/** Secret for packets sent (wiped buffer), or `*out` = NULL. */
otls_status otls_quic_keys_write_secret(const otls_quic_keys *keys,
                                        otls_buffer **out);
/** Secret for packets received (wiped buffer), or `*out` = NULL. */
otls_status otls_quic_keys_read_secret(const otls_quic_keys *keys,
                                       otls_buffer **out);
void otls_quic_keys_free(otls_quic_keys *keys);

/* ---------------------------------------------- resumable sessions */

/*
 * A session holds the resumption secret (wiped by otls_session_free, never
 * serialised) and is single use: a *_resume call spends it, whether the new
 * connection is created or not, once its other arguments are checked. A
 * spent session can only be freed (other uses: OTLS_ERR_INVALID_INPUT).
 * Take sessions after the handshake (TLS 1.3 tickets arrive with the
 * server's first data); server connections never have any.
 */
typedef struct otls_session otls_session;

otls_status otls_session_server_name(const otls_session *session,
                                     otls_buffer **out);
otls_status otls_session_is_valid(const otls_session *session, int *out);
/** QUIC sessions: server transport parameters remembered for 0-RTT
 *  (RFC 9000 §7.4.1); `*out` = NULL for TLS and DTLS sessions. */
otls_status otls_session_quic_transport_parameters(
    const otls_session *session, otls_buffer **out);
void otls_session_free(otls_session *session);

/** Oldest session not taken yet, or `*out` = NULL when none. */
otls_status otls_connection_take_session(otls_connection *c,
                                         otls_session **out);
otls_status otls_stream_take_session(otls_stream *s, otls_session **out);
otls_status otls_dtls_connection_take_session(otls_dtls_connection *c,
                                              otls_session **out);
otls_status otls_quic_tls_take_session(otls_quic_tls *q, otls_session **out);

otls_status otls_client_connection_resume(const otls_client_config *config,
                                          const char *server_name,
                                          otls_session *session,
                                          otls_connection **out);
otls_status otls_stream_connect_fd_resume(const otls_client_config *config,
                                          const char *server_name, int fd,
                                          otls_session *session,
                                          otls_stream **out);
otls_status otls_dtls_client_connection_resume(
    const otls_client_config *config, const char *server_name,
    otls_session *session, otls_dtls_connection **out);
/** With early data enabled and a session allowing it, 0-RTT is offered:
 *  secret from otls_quic_tls_keys(q, OTLS_LEVEL_ZERO_RTT, ...). */
otls_status otls_quic_tls_client_resume(const otls_client_config *config,
                                        const char *server_name,
                                        const uint8_t *transport_parameters,
                                        size_t len, otls_session *session,
                                        otls_quic_tls **out);

/* ---------------------------------- exporters, key updates, settings */

/*
 * Keying material (RFC 8446 §7.5; TLS 1.2: RFC 5705 with the Extended
 * Master Secret): `out_len` bytes (1 to 16384) in a buffer wiped on free.
 * `context` NULL means no context (`context_len` 0). Before the end of the
 * handshake or with a reserved label: OTLS_ERR_INVALID_INPUT.
 */
otls_status otls_connection_export_keying_material(
    const otls_connection *c, const uint8_t *label, size_t label_len,
    const uint8_t *context, size_t context_len, size_t out_len,
    otls_buffer **out);
otls_status otls_stream_export_keying_material(
    const otls_stream *s, const uint8_t *label, size_t label_len,
    const uint8_t *context, size_t context_len, size_t out_len,
    otls_buffer **out);
otls_status otls_dtls_connection_export_keying_material(
    const otls_dtls_connection *c, const uint8_t *label, size_t label_len,
    const uint8_t *context, size_t context_len, size_t out_len,
    otls_buffer **out);
otls_status otls_quic_tls_export_keying_material(
    const otls_quic_tls *q, const uint8_t *label, size_t label_len,
    const uint8_t *context, size_t context_len, size_t out_len,
    otls_buffer **out);

/** TLS 1.3 KeyUpdate (send with otls_connection_take_tls); `request_peer`
 *  non-zero asks the peer to update too. TLS 1.2: OTLS_ERR_INVALID_INPUT. */
otls_status otls_connection_key_update(otls_connection *c, int request_peer);
/** DTLS 1.3 KeyUpdate; new keys once acknowledged. DTLS 1.2, or an update
 *  still unacknowledged: OTLS_ERR_INVALID_INPUT. */
otls_status otls_dtls_connection_key_update(otls_dtls_connection *c,
                                            int request_peer);

/*
 * DTLS settings, checked by *_build (OTLS_ERR_CONFIG out of bounds):
 * maximum datagram size 256 to 16384 bytes (default 1200); first
 * retransmission delay 100 to 10000 ms (default 1000), doubling up to
 * `max_ms` (`initial_ms` to 120000, default 60000).
 */
otls_status otls_client_config_builder_set_dtls_max_datagram_size(
    otls_client_config_builder *b, size_t bytes);
otls_status otls_client_config_builder_set_dtls_retransmission_timeout(
    otls_client_config_builder *b, uint32_t initial_ms, uint32_t max_ms);
otls_status otls_server_config_builder_set_dtls_max_datagram_size(
    otls_server_config_builder *b, size_t bytes);
otls_status otls_server_config_builder_set_dtls_retransmission_timeout(
    otls_server_config_builder *b, uint32_t initial_ms, uint32_t max_ms);

/** Offer 0-RTT when resuming a session that allows it (QUIC-TLS). */
otls_status otls_client_config_builder_enable_early_data(
    otls_client_config_builder *b);
/** Accept up to `max_bytes` of 0-RTT per resumed connection (each ticket
 *  once; needs session tickets; 0 is refused by the build). QUIC-TLS: only
 *  with the same transport parameters / 0-RTT context. */
otls_status otls_server_config_builder_set_early_data(
    otls_server_config_builder *b, uint32_t max_bytes);

/** DTLS server for the client at `peer_address` ("192.0.2.1:5684",
 *  "[2001:db8::1]:5684"): the DTLS 1.2 cookie is bound to that address.
 *  Route that address's datagrams, and only those, to it. */
otls_status otls_dtls_server_connection_new_for_peer(
    const otls_server_config *config, const char *peer_address,
    otls_dtls_connection **out);

/** Largest transport parameters a responder may write. */
#define OTLS_QUIC_MAX_TRANSPORT_PARAMETERS 4096

/*
 * QUIC responder: receives the client's transport parameters, writes the
 * server's into `out` (at most `out_cap` bytes, length in `*out_len`) and
 * returns 0, or returns non-zero to refuse them (handshake failure,
 * CRYPTO_ERROR 0x012f). Called at most once, during the
 * otls_quic_tls_read_handshake call that processes the ClientHello, on
 * that thread; it must not unwind nor use the endpoint.
 */
typedef int (*otls_transport_parameters_callback)(void *user,
                                                  const uint8_t *client,
                                                  size_t client_len,
                                                  uint8_t *out, size_t out_cap,
                                                  size_t *out_len);
/** QUIC server choosing its transport parameters from the client's.
 *  `zero_rtt_context` (at most 4096 bytes) is what tickets remember: 0-RTT
 *  is accepted only from tickets issued with the same context. `user` must
 *  stay valid while the endpoint exists. */
otls_status otls_quic_tls_server_new_with_responder(
    const otls_server_config *config, const uint8_t *zero_rtt_context,
    size_t len, otls_transport_parameters_callback callback, void *user,
    otls_quic_tls **out);

/** Copies of the verified chain's end entity and trust anchor. */
otls_status otls_verified_chain_end_entity(const otls_verified_chain *chain,
                                           otls_certificate **out);
otls_status otls_verified_chain_anchor(const otls_verified_chain *chain,
                                       otls_certificate **out);

/* ------------------- TLS extensions with their own API (section 1.35) */

/*
 * Exported Authenticators (RFC 9261), on an established TLS 1.3 or
 * hardened TLS 1.2 connection (OTLS_ERR_INVALID_INPUT before the end of
 * the handshake); the otls_dtls_connection_* and otls_quic_tls_* variants
 * below do the same on DTLS 1.3 / hardened DTLS 1.2 connections and
 * QUIC-TLS endpoints. The bytes travel in the application protocol. A
 * failure never affects the connection.
 */
/** New request. Client: `server_name` (NULL: none) is the host name the
 *  server should prove, `authorities` NULL. Server: `authorities` (NULL:
 *  none) names a trust store's subjects, `server_name` NULL. */
otls_status otls_connection_exported_authenticator_request(
    otls_connection *c, const char *server_name,
    const otls_trust_store *authorities, otls_buffer **out);
/** Authenticator for `identity` (NULL: decline) answering `request`; a
 *  server may pass `request` NULL (length 0) for a spontaneous one, which
 *  needs an identity. */
otls_status otls_connection_exported_authenticator(
    otls_connection *c, const uint8_t *request, size_t request_len,
    const otls_identity *identity, otls_buffer **out);
/** Validates the peer's authenticator for our `request` (client: NULL for
 *  a spontaneous server authenticator). `*out`: the presented chain, NOT
 *  verified yet (use otls_certificate_chain_verify for the expected
 *  identity), or NULL if the peer declined. Invalid, replayed or foreign
 *  authenticator: OTLS_ERR_PROTOCOL. */
otls_status otls_connection_validate_exported_authenticator(
    otls_connection *c, const uint8_t *request, size_t request_len,
    const uint8_t *authenticator, size_t authenticator_len,
    otls_certificate_chain **out);
/** The three calls above on a DTLS connection (same arguments, same
 *  messages: carry them as application data). */
otls_status otls_dtls_connection_exported_authenticator_request(
    otls_dtls_connection *c, const char *server_name,
    const otls_trust_store *authorities, otls_buffer **out);
otls_status otls_dtls_connection_exported_authenticator(
    otls_dtls_connection *c, const uint8_t *request, size_t request_len,
    const otls_identity *identity, otls_buffer **out);
otls_status otls_dtls_connection_validate_exported_authenticator(
    otls_dtls_connection *c, const uint8_t *request, size_t request_len,
    const uint8_t *authenticator, size_t authenticator_len,
    otls_certificate_chain **out);
/** The three calls above on a QUIC-TLS endpoint whose handshake is
 *  complete (carry the messages on QUIC streams). */
otls_status otls_quic_tls_exported_authenticator_request(
    otls_quic_tls *q, const char *server_name,
    const otls_trust_store *authorities, otls_buffer **out);
otls_status otls_quic_tls_exported_authenticator(
    otls_quic_tls *q, const uint8_t *request, size_t request_len,
    const otls_identity *identity, otls_buffer **out);
otls_status otls_quic_tls_validate_exported_authenticator(
    otls_quic_tls *q, const uint8_t *request, size_t request_len,
    const uint8_t *authenticator, size_t authenticator_len,
    otls_certificate_chain **out);
/** Host name named by a request, or `*out` NULL. */
otls_status otls_exported_authenticator_request_server_name(
    const uint8_t *request, size_t request_len, otls_buffer **out);
/** certificate_request_context of an authenticator (to find its request),
 *  or `*out` NULL for an empty (declining) one. */
otls_status otls_exported_authenticator_context(const uint8_t *authenticator,
                                                size_t authenticator_len,
                                                otls_buffer **out);

/*
 * External PSK importer (RFC 9258), TLS 1.3 and DTLS 1.3: identity 1 to
 * 1024 bytes, key 16 to 256 bytes (copied, wiped with the last
 * configuration), optional context (NULL: none; at most 1024 bytes, sent
 * in clear). The certificate is still used when the server does not select
 * the PSK.
 */
#define OTLS_PSK_HASH_SHA256 1
#define OTLS_PSK_HASH_SHA384 2
/** Offered PSK (replaces any previous one). */
otls_status otls_client_config_builder_set_imported_psk(
    otls_client_config_builder *b, const uint8_t *identity,
    size_t identity_len, const uint8_t *key, size_t key_len, int hash,
    const uint8_t *context, size_t context_len);
/** Accepted PSK (one call per PSK). */
otls_status otls_server_config_builder_add_imported_psk(
    otls_server_config_builder *b, const uint8_t *identity,
    size_t identity_len, const uint8_t *key, size_t key_len, int hash,
    const uint8_t *context, size_t context_len);
/** External identity of the PSK that authenticated the handshake, or
 *  `*out` NULL. */
otls_status otls_connection_external_psk_identity(const otls_connection *c,
                                                  otls_buffer **out);

/*
 * Delegated Credentials (RFC 9345), TLS 1.3: the certificate must carry
 * the DelegationUsage extension; credentials last at most 7 days.
 */
#define OTLS_DELEGATION_SERVER 1
#define OTLS_DELEGATION_CLIENT 2
otls_status otls_client_config_builder_accept_delegated_credentials(
    otls_client_config_builder *b);
otls_status otls_server_config_builder_accept_client_delegated_credentials(
    otls_server_config_builder *b);
/** Encoded credential for `credential_key`, signed by `identity`'s
 *  certificate key, valid from now for `lifetime_seconds` (OTLS_DELEGATION_*
 *  `role`). Refusals: OTLS_ERR_INVALID_INPUT. */
otls_status otls_delegated_credential_issue(const otls_identity *identity,
                                            const otls_public_key *credential_key,
                                            int role, uint32_t lifetime_seconds,
                                            otls_buffer **out);
/** New identity holding `credential` and its private key `key`. */
otls_status otls_identity_with_delegated_credential(
    const otls_identity *identity, const uint8_t *credential,
    size_t credential_len, const otls_key_pair *key, otls_identity **out);
/** The peer's verified credential (encoded), or `*out` NULL. */
otls_status otls_connection_peer_delegated_credential(const otls_connection *c,
                                                      otls_buffer **out);
/** `*out` = 1 if this side signed with its credential's key. */
otls_status otls_connection_used_delegated_credential(const otls_connection *c,
                                                      int *out);

/*
 * EXPERIMENTAL composite ML-DSA signature schemes in TLS 1.3 (RFC 10073
 * keys): private-use code points understood only by OpenTLS, subject to
 * change. Off by default.
 */
otls_status otls_client_config_builder_enable_experimental_composite_signatures(
    otls_client_config_builder *b);
otls_status otls_server_config_builder_enable_experimental_composite_signatures(
    otls_server_config_builder *b);

/*
 * DTLS connection IDs (RFC 9146, RFC 9147 section 9): each connection
 * picks random IDs of `length` bytes (0 to 255) for the records it
 * receives; used when both sides enable them. The length and a datagram
 * size of at least 256 + length are checked by *_build.
 */
#define OTLS_CONNECTION_ID_IMMEDIATE 0
#define OTLS_CONNECTION_ID_SPARE 1
otls_status otls_client_config_builder_set_dtls_connection_ids(
    otls_client_config_builder *b, size_t length);
otls_status otls_server_config_builder_set_dtls_connection_ids(
    otls_server_config_builder *b, size_t length);
otls_status otls_dtls_connection_connection_id_negotiated(
    const otls_dtls_connection *c, int *out);
/** ID put in the records sent (possibly empty), or `*out` NULL. */
otls_status otls_dtls_connection_peer_connection_id(
    const otls_dtls_connection *c, otls_buffer **out);
/** This side's IDs (routing table keys): count, then each by index. */
otls_status otls_dtls_connection_local_connection_id_count(
    const otls_dtls_connection *c, size_t *out);
otls_status otls_dtls_connection_local_connection_id(
    const otls_dtls_connection *c, size_t index, otls_buffer **out);
otls_status otls_dtls_connection_spare_peer_connection_ids(
    const otls_dtls_connection *c, size_t *out);
/** Switch to the peer's next spare ID (new path); `*out` 0 if none. */
otls_status otls_dtls_connection_use_spare_connection_id(
    otls_dtls_connection *c, int *out);
/** IDs requested by the peer and not served (0: none); clears it. */
otls_status otls_dtls_connection_take_connection_id_request(
    otls_dtls_connection *c, size_t *out);
/** DTLS 1.3: announce `count` (1 to 8) new IDs (OTLS_CONNECTION_ID_*). */
otls_status otls_dtls_connection_send_new_connection_ids(
    otls_dtls_connection *c, size_t count, int usage);
/** DTLS 1.3: ask the peer for `count` (at most 255) spare IDs. */
otls_status otls_dtls_connection_request_connection_ids(
    otls_dtls_connection *c, size_t count);
/** `*out` = 1 if the last datagram read was newer than all earlier ones:
 *  only then may the peer's address move (RFC 9146 section 6). */
otls_status otls_dtls_connection_last_datagram_is_newest(
    const otls_dtls_connection *c, int *out);
/** ID of the first record of `datagram` for IDs of `cid_length` bytes
 *  (routing), or `*out` NULL. */
otls_status otls_dtls_datagram_connection_id(const uint8_t *datagram,
                                             size_t len, size_t cid_length,
                                             otls_buffer **out);

#ifdef __cplusplus
}
#endif

#endif /* OPENTLS_H */
