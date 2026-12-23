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
void otls_trust_store_free(otls_trust_store *store);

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

#define OTLS_CLIENT_AUTH_REQUIRED 1
#define OTLS_CLIENT_AUTH_OPTIONAL 2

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
otls_status otls_server_config_builder_build(
    const otls_server_config_builder *b, otls_server_config **out);
void otls_server_config_builder_free(otls_server_config_builder *b);
void otls_server_config_free(otls_server_config *config);

/* ------------------------------------------------ I/O-free connections */

typedef struct otls_connection otls_connection;
typedef struct otls_connection_info otls_connection_info;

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

#ifdef __cplusplus
}
#endif

#endif /* OPENTLS_H */
