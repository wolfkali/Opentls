"""OpenTLS for Python: a pure `ctypes` binding of `libopentls.so.0`.

No third-party dependency (decisions.md §1.34). Wraps the C ABI described
in `opentls.h` / `docs/specs/opentls-ffi.md`: every failing call raises
`OpenTLSError` (status code, message, TLS alert, certificate reason), every
handle is freed when its Python object is collected (or explicitly with
`close()` / a `with` block).

The library is looked up, in order: `$OPENTLS_LIBRARY`; the OpenTLS private
directory two levels above this module (packaged layout
`<privlib>/python/opentls/__init__.py`); `libopentls.so.0` through the
dynamic loader.

Example::

    import socket, opentls
    store = opentls.TrustStore.from_pem_file("/etc/pki/tls/certs/ca-bundle.crt")
    config = opentls.ClientConfig(store, alpn=[b"http/1.1"],
                                  security_profile=opentls.PROFILE_POST_QUANTUM_HYBRID)
    sock = socket.create_connection(("example.com", 443))
    with opentls.TlsStream.connect(config, "example.com", sock.fileno()) as tls:
        assert tls.info().is_post_quantum
        tls.write(b"GET / HTTP/1.1\\r\\nHost: example.com\\r\\n\\r\\n")
"""

import ctypes
import itertools
import os
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Sequence, Tuple

__all__ = [
    "OpenTLSError", "version", "Certificate", "TrustStore", "Identity",
    "ClientConfig", "ServerConfig", "ClientConnection", "ServerConnection",
    "ConnectionInfo", "TlsStream", "KeyPair", "PublicKey", "SharedTrustStore",
    "SealingKey", "envelope_kind", "password_hash", "password_verify",
    "CertificateChain", "VerifiedChain", "CsrBuilder", "CertificateRequest",
    "Crl", "OcspResponse", "revocation_check", "RevocationResult",
    "DtlsClientConnection", "DtlsServerConnection", "QuicTlsClient",
    "QuicTlsServer", "QuicKeys", "protocol_version_name", "cipher_suite_name",
    "key_exchange_group_name", "Session", "DecapsulationKey",
    "EncapsulationKey", "kem_algorithm_name", "signature_from_raw",
    "composite_algorithm_name",
    "signature_raw_value", "verify_many",
    "ImportedPsk",
    "delegated_credential_issue", "exported_authenticator_context",
    "exported_authenticator_request_server_name", "dtls_datagram_connection_id",
    "AeadKey", "seal_many", "open_many", "hash_many",
]

# Status codes (otls_status): opentls::Error::code(), then C ABI codes.
OK = 0
ERR_IO = 1
ERR_PROTOCOL = 2
ERR_ALERT_RECEIVED = 3
ERR_CERTIFICATE = 4
ERR_PROHIBITED = 5
ERR_CONFIG = 6
ERR_INVALID_INPUT = 7
ERR_DECRYPTION = 8
ERR_CRYPTO = 9
ERR_CLOSED = 10
ERR_POLICY = 11
ERR_BAD_SIGNATURE = 12
ERR_INTERNAL = 1000
ERR_NULL_POINTER = 1001

# Certificate refusal reasons (otls_last_error_certificate).
CERT_NONE = 0
CERT_UNKNOWN_ISSUER = 1
CERT_EXPIRED = 2
CERT_REVOKED = 3
CERT_NAME_MISMATCH = 4
CERT_BAD_USAGE = 5
CERT_BAD_STATUS_RESPONSE = 6
CERT_REQUIRED = 7
CERT_UNTRUSTED_RAW_PUBLIC_KEY = 8
CERT_CERTIFICATE_TRANSPARENCY = 9
CERT_DANE_MISMATCH = 10
CERT_INVALID = 11

VERSIONS_TLS13 = 0
VERSIONS_TLS13_AND_HARDENED_TLS12 = 1

PROFILE_STANDARD = 0
PROFILE_POST_QUANTUM_HYBRID = 1
PROFILE_SOVEREIGN_PQC = 2
PROFILE_UNKNOWN = -1

SAN_DNS = 1
SAN_IP = 2
SAN_EMAIL = 3
SAN_URI = 4

ENVELOPE_SEALED = 1
ENVELOPE_SIGNATURE = 2
ENVELOPE_PASSWORD_HASH = 3
ENVELOPE_PROTECTED_KEY = 4
ENVELOPE_PROTECTED_KEM_KEY = 5

# Batch API (decisions.md §1.38): AEAD and hash algorithms.
AEAD_AES_128_GCM = 1
AEAD_AES_256_GCM = 2
AEAD_CHACHA20_POLY1305 = 3
HASH_SHA256 = 1
HASH_SHA384 = 2
HASH_SHA512 = 3
HASH_SHA3_256 = 4
HASH_SHA3_384 = 5
HASH_SHA3_512 = 6
HASH_SHAKE128 = 7
HASH_SHAKE256 = 8
_HASH_LEN = {HASH_SHA256: 32, HASH_SHA384: 48, HASH_SHA512: 64,
             HASH_SHA3_256: 32, HASH_SHA3_384: 48, HASH_SHA3_512: 64}

# Key encapsulation algorithms (OTLS_KEM_*).
KEM_ML_KEM_512 = 1
KEM_ML_KEM_768 = 2
KEM_ML_KEM_1024 = 3
KEM_HQC_1 = 4
KEM_HQC_3 = 5
KEM_HQC_5 = 6
KEM_MCELIECE_348864 = 7
KEM_MCELIECE_348864F = 8
KEM_MCELIECE_460896 = 9
KEM_MCELIECE_460896F = 10
KEM_MCELIECE_6688128 = 11
KEM_MCELIECE_6688128F = 12
KEM_MCELIECE_6960119 = 13
KEM_MCELIECE_6960119F = 14
KEM_MCELIECE_8192128 = 15
KEM_MCELIECE_8192128F = 16

# Composite ML-DSA algorithms (OTLS_COMPOSITE_*, RFC 10073 order).
COMPOSITE_UNKNOWN = 0
COMPOSITE_MLDSA44_RSA2048_PSS = 1
COMPOSITE_MLDSA44_RSA2048_PKCS15 = 2
COMPOSITE_MLDSA44_ED25519 = 3
COMPOSITE_MLDSA44_ECDSA_P256 = 4
COMPOSITE_MLDSA65_RSA3072_PSS = 5
COMPOSITE_MLDSA65_RSA3072_PKCS15 = 6
COMPOSITE_MLDSA65_RSA4096_PSS = 7
COMPOSITE_MLDSA65_RSA4096_PKCS15 = 8
COMPOSITE_MLDSA65_ECDSA_P256 = 9
COMPOSITE_MLDSA65_ECDSA_P384 = 10
COMPOSITE_MLDSA65_ED25519 = 11
COMPOSITE_MLDSA87_ECDSA_P384 = 12
COMPOSITE_MLDSA87_ED448 = 13
COMPOSITE_MLDSA87_RSA3072_PSS = 14
COMPOSITE_MLDSA87_RSA4096_PSS = 15

PURPOSE_SERVER = 1
PURPOSE_CLIENT = 2
PURPOSE_ANY = 3

REVOCATION_GOOD = 0
REVOCATION_REVOKED = 1
REVOCATION_UNKNOWN = 2

LEVEL_INITIAL = 0
LEVEL_HANDSHAKE = 1
LEVEL_ONE_RTT = 2
LEVEL_ZERO_RTT = 3  # keys only (0-RTT), never handshake data

QUIC_MAX_TRANSPORT_PARAMETERS = 4096

CLIENT_AUTH_REQUIRED = 1
CLIENT_AUTH_OPTIONAL = 2

EARLY_DATA_NOT_OFFERED = 0
EARLY_DATA_OFFERED = 1
EARLY_DATA_ACCEPTED = 2
EARLY_DATA_REJECTED = 3

ECH_NOT_OFFERED = 0
ECH_OFFERED = 1
ECH_ACCEPTED = 2
ECH_REJECTED = 3
ECH_GREASE = 4

PEER_NONE = 0
PEER_CERTIFICATES = 1
PEER_RAW_PUBLIC_KEY = 2

# TLS extensions with their own API (decisions.md §1.35)
PSK_HASH_SHA256 = 1
PSK_HASH_SHA384 = 2
DELEGATION_SERVER = 1
DELEGATION_CLIENT = 2
CONNECTION_ID_IMMEDIATE = 0
CONNECTION_ID_SPARE = 1


def _load():
    candidates = []
    env = os.environ.get("OPENTLS_LIBRARY")
    if env:
        candidates.append(env)
    here = os.path.dirname(os.path.abspath(__file__))
    candidates.append(os.path.join(here, os.pardir, os.pardir, "libopentls.so.0"))
    candidates.append("libopentls.so.0")
    errors = []
    for c in candidates:
        try:
            return ctypes.CDLL(c)
        except OSError as e:
            errors.append(f"{c}: {e}")
    raise ImportError("libopentls.so.0 not found (" + "; ".join(errors) + ")")


_lib = _load()

_P = ctypes.c_void_p
_PP = ctypes.POINTER(ctypes.c_void_p)
_B = ctypes.c_char_p  # input bytes (read only)
_S = ctypes.c_size_t
_I = ctypes.c_int
_U16 = ctypes.c_uint16
_U64 = ctypes.c_uint64
_I64 = ctypes.c_int64
_IP = ctypes.POINTER(_I)
_SP = ctypes.POINTER(_S)
_I64P = ctypes.POINTER(_I64)
_U64P = ctypes.POINTER(_U64)

# void (*)(void *user, const otls_connection_info *info)
_AUDIT_CB = ctypes.CFUNCTYPE(None, _P, _P)
# void (*)(void *user): release of the audit hook's user pointer
_AUDIT_FREE = ctypes.CFUNCTYPE(None, _P)


class _HandlePointer(ctypes.c_void_p):
    """Pointer to one kind of opaque C handle. As an argument type it only
    accepts pointers of its own kind (or None, passed as NULL), so that a
    handle of another type raises ctypes.ArgumentError instead of reaching
    the library as the wrong object (the C side cannot tell types apart)."""

    @classmethod
    def from_param(cls, obj):
        if obj is None or isinstance(obj, cls):
            return obj
        raise TypeError(f"expected {cls.__name__}, got {type(obj).__name__}")


class _H:
    """One `_HandlePointer` subclass per opaque C type (`otls_<name>`)."""


for _t in ("certificate", "certificate_chain", "certificate_request",
           "client_config", "client_config_builder", "connection",
           "connection_info", "crl", "csr_builder", "dtls_connection",
           "identity", "key_pair", "ocsp_response", "public_key", "quic_keys",
           "quic_tls", "sealing_key", "server_config", "server_config_builder",
           "session", "shared_trust_store", "stream", "trust_store",
           "verified_chain", "decapsulation_key", "encapsulation_key",
           "aead_key"):
    setattr(_H, _t, type("otls_" + _t, (_HandlePointer,), {}))

_SIGS = {
    # errors and version
    "otls_last_error_message": (ctypes.c_char_p, []),
    "otls_last_error_alert": (_I, []),
    "otls_last_error_certificate": (_I, []),
    "otls_version": (ctypes.c_char_p, []),
    # buffers
    "otls_buffer_data": (_P, [_P]),
    "otls_buffer_len": (_S, [_P]),
    "otls_buffer_free": (None, [_P]),
    # certificates
    "otls_certificate_from_pem": (_I, [_B, _S, _PP]),
    "otls_certificate_from_der": (_I, [_B, _S, _PP]),
    "otls_certificate_to_pem": (_I, [_H.certificate, _PP]),
    "otls_certificate_to_der": (_I, [_H.certificate, _PP]),
    "otls_certificate_subject": (_I, [_H.certificate, _PP]),
    "otls_certificate_issuer": (_I, [_H.certificate, _PP]),
    "otls_certificate_serial_hex": (_I, [_H.certificate, _PP]),
    "otls_certificate_not_before": (_I, [_H.certificate, ctypes.POINTER(ctypes.c_int64)]),
    "otls_certificate_not_after": (_I, [_H.certificate, ctypes.POINTER(ctypes.c_int64)]),
    "otls_certificate_free": (None, [_H.certificate]),
    # trust stores
    "otls_trust_store_new": (_I, [_PP]),
    "otls_trust_store_from_pem_file": (_I, [_B, _PP]),
    "otls_trust_store_add_pem": (_I, [_H.trust_store, _B, _S, ctypes.POINTER(_S)]),
    "otls_trust_store_add_certificate": (_I, [_H.trust_store, _H.certificate]),
    "otls_trust_store_len": (_I, [_H.trust_store, ctypes.POINTER(_S)]),
    "otls_trust_store_free": (None, [_H.trust_store]),
    # identities
    "otls_identity_from_pem": (_I, [_B, _S, _B, _S, _PP]),
    "otls_identity_from_pem_with_password": (_I, [_B, _S, _B, _S, _B, _S, _PP]),
    "otls_identity_free": (None, [_H.identity]),
    # configurations
    "otls_client_config_builder_new": (_I, [_PP]),
    "otls_client_config_builder_set_trust_store": (_I, [_H.client_config_builder, _H.trust_store]),
    "otls_client_config_builder_add_alpn": (_I, [_H.client_config_builder, _B, _S]),
    "otls_client_config_builder_set_versions": (_I, [_H.client_config_builder, _I]),
    "otls_client_config_builder_set_identity": (_I, [_H.client_config_builder, _H.identity]),
    "otls_client_config_builder_request_ocsp_stapling": (_I, [_H.client_config_builder]),
    "otls_client_config_builder_set_security_profile": (_I, [_H.client_config_builder, _I]),
    "otls_client_config_builder_build": (_I, [_H.client_config_builder, _PP]),
    "otls_client_config_builder_free": (None, [_H.client_config_builder]),
    "otls_client_config_free": (None, [_H.client_config]),
    "otls_server_config_builder_new": (_I, [_H.identity, _PP]),
    "otls_server_config_builder_add_alpn": (_I, [_H.server_config_builder, _B, _S]),
    "otls_server_config_builder_set_versions": (_I, [_H.server_config_builder, _I]),
    "otls_server_config_builder_set_client_auth": (_I, [_H.server_config_builder, _I, _H.trust_store]),
    "otls_server_config_builder_set_session_tickets": (_I, [_H.server_config_builder, _I]),
    "otls_server_config_builder_set_security_profile": (_I, [_H.server_config_builder, _I]),
    "otls_server_config_builder_build": (_I, [_H.server_config_builder, _PP]),
    "otls_server_config_builder_free": (None, [_H.server_config_builder]),
    "otls_server_config_free": (None, [_H.server_config]),
    # connections
    "otls_client_connection_new": (_I, [_H.client_config, _B, _PP]),
    "otls_server_connection_new": (_I, [_H.server_config, _PP]),
    "otls_connection_read_tls": (_I, [_H.connection, _B, _S, ctypes.POINTER(_S)]),
    "otls_connection_process": (_I, [_H.connection]),
    "otls_connection_take_tls": (_I, [_H.connection, _PP]),
    "otls_connection_send": (_I, [_H.connection, _B, _S]),
    "otls_connection_recv": (_I, [_H.connection, ctypes.c_void_p, _S, ctypes.POINTER(_S)]),
    "otls_connection_peek_plaintext": (_I, [_H.connection, ctypes.POINTER(ctypes.c_void_p),
                                            ctypes.POINTER(_S)]),
    "otls_connection_consume_plaintext": (_I, [_H.connection, _S]),
    "otls_connection_read_buffer": (_I, [_H.connection, ctypes.POINTER(ctypes.c_void_p),
                                         ctypes.POINTER(_S)]),
    "otls_connection_commit_read": (_I, [_H.connection, _S]),
    "otls_connection_close": (_I, [_H.connection]),
    "otls_connection_is_handshaking": (_I, [_H.connection, ctypes.POINTER(_I)]),
    "otls_connection_wants_write": (_I, [_H.connection, ctypes.POINTER(_I)]),
    "otls_connection_pending_plaintext": (_I, [_H.connection, ctypes.POINTER(_S)]),
    "otls_connection_peer_has_closed": (_I, [_H.connection, ctypes.POINTER(_I)]),
    "otls_connection_server_name": (_I, [_H.connection, _PP]),
    "otls_connection_get_info": (_I, [_H.connection, _PP]),
    "otls_connection_free": (None, [_H.connection]),
    # streams
    "otls_stream_connect_fd": (_I, [_H.client_config, _B, _I, _PP]),
    "otls_stream_accept_fd": (_I, [_H.server_config, _I, _PP]),
    "otls_stream_read": (_I, [_H.stream, ctypes.c_void_p, _S, ctypes.POINTER(_S)]),
    "otls_stream_write": (_I, [_H.stream, _B, _S]),
    "otls_stream_shutdown": (_I, [_H.stream]),
    "otls_stream_get_info": (_I, [_H.stream, _PP]),
    "otls_stream_free": (None, [_H.stream]),
    # diagnostics
    "otls_connection_info_is_handshake_complete": (_I, [_H.connection_info, ctypes.POINTER(_I)]),
    "otls_connection_info_protocol_version": (_I, [_H.connection_info, ctypes.POINTER(ctypes.c_uint16)]),
    "otls_connection_info_cipher_suite": (_I, [_H.connection_info, ctypes.POINTER(ctypes.c_uint16)]),
    "otls_connection_info_key_exchange_group": (_I, [_H.connection_info, ctypes.POINTER(ctypes.c_uint16)]),
    "otls_connection_info_is_post_quantum": (_I, [_H.connection_info, ctypes.POINTER(_I)]),
    "otls_connection_info_peer_signature_is_post_quantum": (_I, [_H.connection_info, ctypes.POINTER(_I)]),
    "otls_connection_info_is_resumed": (_I, [_H.connection_info, ctypes.POINTER(_I)]),
    "otls_connection_info_early_data_status": (_I, [_H.connection_info, ctypes.POINTER(_I)]),
    "otls_connection_info_ech_status": (_I, [_H.connection_info, ctypes.POINTER(_I)]),
    "otls_connection_info_security_profile": (_I, [_H.connection_info, ctypes.POINTER(_I)]),
    "otls_connection_info_peer_identity": (_I, [_H.connection_info, ctypes.POINTER(_I)]),
    "otls_connection_info_alpn_protocol": (_I, [_H.connection_info, _PP]),
    "otls_connection_info_peer_certificate_count": (_I, [_H.connection_info, ctypes.POINTER(_S)]),
    "otls_connection_info_peer_certificate": (_I, [_H.connection_info, _S, _PP]),
    "otls_connection_info_peer_raw_public_key": (_I, [_H.connection_info, _PP]),
    "otls_connection_info_free": (None, [_H.connection_info]),
    "otls_protocol_version_name": (_I, [_U16, _PP]),
    "otls_cipher_suite_name": (_I, [_U16, _PP]),
    "otls_key_exchange_group_name": (_I, [_U16, _PP]),
    # shared trust stores, audit hooks
    "otls_trust_store_system": (_I, [_PP]),
    "otls_shared_trust_store_new": (_I, [_H.trust_store, _PP]),
    "otls_shared_trust_store_replace": (_I, [_H.shared_trust_store, _H.trust_store]),
    "otls_shared_trust_store_free": (None, [_H.shared_trust_store]),
    "otls_client_config_builder_set_shared_trust_store": (_I, [_H.client_config_builder, _H.shared_trust_store]),
    "otls_client_config_builder_set_audit_hook": (_I, [_H.client_config_builder, _AUDIT_CB, _P, _AUDIT_FREE]),
    "otls_server_config_builder_set_client_auth_shared": (_I, [_H.server_config_builder, _I, _H.shared_trust_store]),
    "otls_server_config_builder_set_audit_hook": (_I, [_H.server_config_builder, _AUDIT_CB, _P, _AUDIT_FREE]),
    # keys and signatures
    "otls_key_pair_generate": (_I, [_I, _PP]),
    "otls_key_pair_from_pem": (_I, [_B, _S, _B, _S, _PP]),
    "otls_key_pair_from_pkcs8_der": (_I, [_B, _S, _PP]),
    "otls_key_pair_from_encrypted_pkcs8_der": (_I, [_B, _S, _B, _S, _PP]),
    "otls_key_pair_to_encrypted_pkcs8_pem": (_I, [_H.key_pair, _B, _S, _PP]),
    "otls_key_pair_to_encrypted_pkcs8_der": (_I, [_H.key_pair, _B, _S, _PP]),
    "otls_key_pair_public_key": (_I, [_H.key_pair, _PP]),
    "otls_key_pair_profile": (_I, [_H.key_pair, _IP]),
    "otls_key_pair_sign": (_I, [_H.key_pair, _B, _S, _PP]),
    "otls_key_pair_free": (None, [_H.key_pair]),
    "otls_public_key_from_pem": (_I, [_B, _S, _PP]),
    "otls_public_key_from_der": (_I, [_B, _S, _PP]),
    "otls_public_key_to_pem": (_I, [_H.public_key, _PP]),
    "otls_public_key_to_der": (_I, [_H.public_key, _PP]),
    "otls_public_key_profile": (_I, [_H.public_key, _IP]),
    "otls_public_key_verify": (_I, [_H.public_key, _B, _S, _B, _S]),
    "otls_public_key_free": (None, [_H.public_key]),
    "otls_verify_many": (_I, [_P, _P, _P, _P, _P, _S, _IP]),
    "otls_certificate_public_key": (_I, [_H.certificate, _PP]),
    "otls_certificate_verify": (_I, [_H.certificate, _B, _S, _B, _S]),
    "otls_certificate_subject_alt_name_count": (_I, [_H.certificate, _SP]),
    "otls_certificate_subject_alt_name": (_I, [_H.certificate, _S, _IP, _PP]),
    "otls_identity_from_pkcs12": (_I, [_B, _S, _B, _S, _PP]),
    "otls_identity_from_key_pair": (_I, [_H.certificate_chain, _H.key_pair, _PP]),
    "otls_identity_to_encrypted_pkcs8_pem": (_I, [_H.identity, _B, _S, _PP]),
    "otls_identity_to_pkcs12": (_I, [_H.identity, _B, _S, _PP]),
    "otls_identity_sign": (_I, [_H.identity, _B, _S, _PP]),
    # encryption at rest
    "otls_sealing_key_generate": (_I, [_PP]),
    "otls_sealing_key_id": (_I, [_H.sealing_key, _PP]),
    "otls_sealing_key_seal": (_I, [_H.sealing_key, _B, _S, _B, _S, _PP]),
    "otls_sealing_key_open": (_I, [_H.sealing_key, _B, _S, _B, _S, _PP]),
    "otls_sealing_key_to_protected": (_I, [_H.sealing_key, _B, _S, _PP]),
    "otls_sealing_key_from_protected": (_I, [_B, _S, _B, _S, _PP]),
    "otls_password_kdf_derive": (_I, [_I, _B, _S, _B, _S, _PP]),
    "otls_sealing_key_free": (None, [_H.sealing_key]),
    "otls_envelope_kind": (_I, [_B, _S, _IP]),
    "otls_password_hash": (_I, [_B, _S, _PP]),
    "otls_password_verify": (_I, [_B, _S, _B, _S]),
    # PKI and validation
    "otls_certificate_chain_from_pem": (_I, [_B, _S, _PP]),
    "otls_certificate_chain_len": (_I, [_H.certificate_chain, _SP]),
    "otls_certificate_chain_get": (_I, [_H.certificate_chain, _S, _PP]),
    "otls_certificate_chain_to_pem": (_I, [_H.certificate_chain, _PP]),
    "otls_certificate_chain_verify": (_I, [_H.certificate_chain, _H.trust_store, _I, _B, _I64P, _PP]),
    "otls_certificate_chain_free": (None, [_H.certificate_chain]),
    "otls_verified_chain_len": (_I, [_H.verified_chain, _SP]),
    "otls_verified_chain_get": (_I, [_H.verified_chain, _S, _PP]),
    "otls_verified_chain_free": (None, [_H.verified_chain]),
    "otls_csr_builder_new": (_I, [_PP]),
    "otls_csr_builder_set_common_name": (_I, [_H.csr_builder, _B]),
    "otls_csr_builder_set_organization": (_I, [_H.csr_builder, _B]),
    "otls_csr_builder_set_country": (_I, [_H.csr_builder, _B]),
    "otls_csr_builder_add_dns_name": (_I, [_H.csr_builder, _B]),
    "otls_csr_builder_add_ip_address": (_I, [_H.csr_builder, _B]),
    "otls_csr_builder_add_email": (_I, [_H.csr_builder, _B]),
    "otls_csr_builder_build": (_I, [_H.csr_builder, _H.key_pair, _PP]),
    "otls_csr_builder_free": (None, [_H.csr_builder]),
    "otls_certificate_request_from_pem": (_I, [_B, _S, _PP]),
    "otls_certificate_request_from_der": (_I, [_B, _S, _PP]),
    "otls_certificate_request_to_pem": (_I, [_H.certificate_request, _PP]),
    "otls_certificate_request_to_der": (_I, [_H.certificate_request, _PP]),
    "otls_certificate_request_subject": (_I, [_H.certificate_request, _PP]),
    "otls_certificate_request_subject_alt_name_count": (_I, [_H.certificate_request, _SP]),
    "otls_certificate_request_subject_alt_name": (_I, [_H.certificate_request, _S, _IP, _PP]),
    "otls_certificate_request_verify_signature": (_I, [_H.certificate_request]),
    "otls_certificate_request_free": (None, [_H.certificate_request]),
    "otls_crl_from_der": (_I, [_B, _S, _PP]),
    "otls_crl_from_pem": (_I, [_B, _S, _PP]),
    "otls_crl_issuer": (_I, [_H.crl, _PP]),
    "otls_crl_this_update": (_I, [_H.crl, _I64P]),
    "otls_crl_next_update": (_I, [_H.crl, _I64P, _IP]),
    "otls_crl_to_der": (_I, [_H.crl, _PP]),
    "otls_crl_free": (None, [_H.crl]),
    "otls_ocsp_response_from_der": (_I, [_B, _S, _PP]),
    "otls_ocsp_response_free": (None, [_H.ocsp_response]),
    "otls_revocation_check": (_I, [_H.certificate, _H.certificate, _H.crl, _H.ocsp_response, _I64P, _IP, _IP, _I64P]),
    # DTLS
    "otls_dtls_client_connection_new": (_I, [_H.client_config, _B, _PP]),
    "otls_dtls_client_connection_new_hardened_dtls12": (_I, [_H.client_config, _B, _PP]),
    "otls_dtls_server_connection_new": (_I, [_H.server_config, _PP]),
    "otls_dtls_connection_read_datagram": (_I, [_H.dtls_connection, _U64, _B, _S]),
    "otls_dtls_connection_take_datagram": (_I, [_H.dtls_connection, _U64, _PP]),
    "otls_dtls_connection_handle_timeout": (_I, [_H.dtls_connection, _U64]),
    "otls_dtls_connection_next_timeout": (_I, [_H.dtls_connection, _U64P, _IP]),
    "otls_dtls_connection_send": (_I, [_H.dtls_connection, _B, _S]),
    "otls_dtls_connection_recv": (_I, [_H.dtls_connection, _PP]),
    "otls_dtls_connection_close": (_I, [_H.dtls_connection]),
    "otls_dtls_connection_is_handshaking": (_I, [_H.dtls_connection, _IP]),
    "otls_dtls_connection_is_established": (_I, [_H.dtls_connection, _IP]),
    "otls_dtls_connection_is_closed": (_I, [_H.dtls_connection, _IP]),
    "otls_dtls_connection_peer_has_closed": (_I, [_H.dtls_connection, _IP]),
    "otls_dtls_connection_server_name": (_I, [_H.dtls_connection, _PP]),
    "otls_dtls_connection_get_info": (_I, [_H.dtls_connection, _PP]),
    "otls_dtls_connection_free": (None, [_H.dtls_connection]),
    # QUIC
    "otls_quic_tls_client_new": (_I, [_H.client_config, _B, _B, _S, _PP]),
    "otls_quic_tls_server_new": (_I, [_H.server_config, _B, _S, _PP]),
    "otls_quic_tls_read_handshake": (_I, [_H.quic_tls, _I, _B, _S]),
    "otls_quic_tls_write_handshake": (_I, [_H.quic_tls, _IP, _PP]),
    "otls_quic_tls_keys": (_I, [_H.quic_tls, _I, _PP]),
    "otls_quic_tls_local_transport_parameters": (_I, [_H.quic_tls, _PP]),
    "otls_quic_tls_peer_transport_parameters": (_I, [_H.quic_tls, _PP]),
    "otls_quic_tls_crypto_error_code": (_I, [_H.quic_tls, _U64P, _IP]),
    "otls_quic_tls_is_handshaking": (_I, [_H.quic_tls, _IP]),
    "otls_quic_tls_server_name": (_I, [_H.quic_tls, _PP]),
    "otls_quic_tls_get_info": (_I, [_H.quic_tls, _PP]),
    "otls_quic_tls_free": (None, [_H.quic_tls]),
    "otls_quic_keys_level": (_I, [_H.quic_keys, _IP]),
    "otls_quic_keys_cipher_suite": (_I, [_H.quic_keys, ctypes.POINTER(_U16)]),
    "otls_quic_keys_write_secret": (_I, [_H.quic_keys, _PP]),
    "otls_quic_keys_read_secret": (_I, [_H.quic_keys, _PP]),
    "otls_quic_keys_free": (None, [_H.quic_keys]),
}

# int (*)(void *user, const uint8_t *client, size_t client_len,
#        uint8_t *out, size_t out_cap, size_t *out_len)
_TP_CB = ctypes.CFUNCTYPE(_I, _P, _P, _S, _P, _S, _SP)
_U32 = ctypes.c_uint32


def _export(handle):
    """Signature of the *_export_keying_material functions."""
    return (_I, [handle, _B, _S, _B, _S, _S, _PP])


_SIGS.update({
    # sessions and resumption
    "otls_session_server_name": (_I, [_H.session, _PP]),
    "otls_session_is_valid": (_I, [_H.session, _IP]),
    "otls_session_quic_transport_parameters": (_I, [_H.session, _PP]),
    "otls_session_free": (None, [_H.session]),
    "otls_connection_take_session": (_I, [_H.connection, _PP]),
    "otls_stream_take_session": (_I, [_H.stream, _PP]),
    "otls_dtls_connection_take_session": (_I, [_H.dtls_connection, _PP]),
    "otls_quic_tls_take_session": (_I, [_H.quic_tls, _PP]),
    "otls_client_connection_resume": (_I, [_H.client_config, _B, _H.session, _PP]),
    "otls_stream_connect_fd_resume": (_I, [_H.client_config, _B, _I, _H.session, _PP]),
    "otls_dtls_client_connection_resume": (_I, [_H.client_config, _B, _H.session, _PP]),
    "otls_quic_tls_client_resume": (_I, [_H.client_config, _B, _B, _S, _H.session, _PP]),
    # exporters and key updates
    "otls_connection_export_keying_material": _export(_H.connection),
    "otls_stream_export_keying_material": _export(_H.stream),
    "otls_dtls_connection_export_keying_material": _export(_H.dtls_connection),
    "otls_quic_tls_export_keying_material": _export(_H.quic_tls),
    "otls_connection_key_update": (_I, [_H.connection, _I]),
    "otls_dtls_connection_key_update": (_I, [_H.dtls_connection, _I]),
    # settings
    "otls_client_config_builder_set_dtls_max_datagram_size": (_I, [_H.client_config_builder, _S]),
    "otls_client_config_builder_set_dtls_retransmission_timeout": (_I, [_H.client_config_builder, _U32, _U32]),
    "otls_client_config_builder_enable_early_data": (_I, [_H.client_config_builder]),
    "otls_server_config_builder_set_dtls_max_datagram_size": (_I, [_H.server_config_builder, _S]),
    "otls_server_config_builder_set_dtls_retransmission_timeout": (_I, [_H.server_config_builder, _U32, _U32]),
    "otls_server_config_builder_set_early_data": (_I, [_H.server_config_builder, _U32]),
    # DTLS server bound to a peer, QUIC responder, verified chain ends
    "otls_dtls_server_connection_new_for_peer": (_I, [_H.server_config, _B, _PP]),
    "otls_quic_tls_server_new_with_responder": (_I, [_H.server_config, _B, _S, _TP_CB, _P, _PP]),
    "otls_verified_chain_end_entity": (_I, [_H.verified_chain, _PP]),
    "otls_verified_chain_anchor": (_I, [_H.verified_chain, _PP]),
})

_SIGS.update({
    # key encapsulation, raw keys, external signatures (decisions.md §1.35)
    "otls_kem_algorithm_name": (_I, [_I, _PP]),
    "otls_decapsulation_key_generate": (_I, [_I, _PP]),
    "otls_decapsulation_key_generate_with": (_I, [_I, _PP]),
    "otls_decapsulation_key_from_bytes": (_I, [_I, _B, _S, _PP]),
    "otls_decapsulation_key_from_pem": (_I, [_B, _S, _B, _S, _PP]),
    "otls_decapsulation_key_to_protected": (_I, [_H.decapsulation_key, _B, _S, _PP]),
    "otls_decapsulation_key_from_protected": (_I, [_B, _S, _B, _S, _PP]),
    "otls_decapsulation_key_algorithm": (_I, [_H.decapsulation_key, _IP]),
    "otls_decapsulation_key_encapsulation_key": (_I, [_H.decapsulation_key, _PP]),
    "otls_decapsulation_key_decapsulate": (_I, [_H.decapsulation_key, _B, _S, _PP]),
    "otls_decapsulation_key_free": (None, [_H.decapsulation_key]),
    "otls_encapsulation_key_from_bytes": (_I, [_I, _B, _S, _PP]),
    "otls_encapsulation_key_to_bytes": (_I, [_H.encapsulation_key, _PP]),
    "otls_encapsulation_key_algorithm": (_I, [_H.encapsulation_key, _IP]),
    "otls_encapsulation_key_encapsulate": (_I, [_H.encapsulation_key, _PP, _PP]),
    "otls_encapsulation_key_free": (None, [_H.encapsulation_key]),
    "otls_key_pair_from_raw_private_key": (_I, [_B, _S, _PP]),
    "otls_public_key_from_raw": (_I, [_B, _S, _PP]),
    "otls_public_key_to_raw": (_I, [_H.public_key, _PP]),
    "otls_signature_from_raw": (_I, [_H.public_key, _B, _S, _PP]),
    "otls_signature_raw_value": (_I, [_B, _S, _PP]),
    "otls_composite_algorithm_name": (_I, [_I, _PP]),
    "otls_key_pair_generate_composite": (_I, [_I, _PP]),
    "otls_key_pair_composite_algorithm": (_I, [_H.key_pair, _IP]),
    "otls_public_key_composite_algorithm": (_I, [_H.public_key, _IP]),
    # TLS extensions with their own API (decisions.md §1.35)
    "otls_connection_exported_authenticator_request": (_I, [_H.connection, _B, _H.trust_store, _PP]),
    "otls_connection_exported_authenticator": (_I, [_H.connection, _B, _S, _H.identity, _PP]),
    "otls_connection_validate_exported_authenticator": (_I, [_H.connection, _B, _S, _B, _S, _PP]),
    "otls_dtls_connection_exported_authenticator_request": (_I, [_H.dtls_connection, _B, _H.trust_store, _PP]),
    "otls_dtls_connection_exported_authenticator": (_I, [_H.dtls_connection, _B, _S, _H.identity, _PP]),
    "otls_dtls_connection_validate_exported_authenticator": (_I, [_H.dtls_connection, _B, _S, _B, _S, _PP]),
    "otls_quic_tls_exported_authenticator_request": (_I, [_H.quic_tls, _B, _H.trust_store, _PP]),
    "otls_quic_tls_exported_authenticator": (_I, [_H.quic_tls, _B, _S, _H.identity, _PP]),
    "otls_quic_tls_validate_exported_authenticator": (_I, [_H.quic_tls, _B, _S, _B, _S, _PP]),
    "otls_exported_authenticator_request_server_name": (_I, [_B, _S, _PP]),
    "otls_exported_authenticator_context": (_I, [_B, _S, _PP]),
    "otls_client_config_builder_set_imported_psk": (_I, [_H.client_config_builder, _B, _S, _B, _S, _I, _B, _S]),
    "otls_server_config_builder_add_imported_psk": (_I, [_H.server_config_builder, _B, _S, _B, _S, _I, _B, _S]),
    "otls_connection_external_psk_identity": (_I, [_H.connection, _PP]),
    "otls_client_config_builder_accept_delegated_credentials": (_I, [_H.client_config_builder]),
    "otls_server_config_builder_accept_client_delegated_credentials": (_I, [_H.server_config_builder]),
    "otls_delegated_credential_issue": (_I, [_H.identity, _H.public_key, _I, _U32, _PP]),
    "otls_identity_with_delegated_credential": (_I, [_H.identity, _B, _S, _H.key_pair, _PP]),
    "otls_connection_peer_delegated_credential": (_I, [_H.connection, _PP]),
    "otls_connection_used_delegated_credential": (_I, [_H.connection, _IP]),
    "otls_client_config_builder_enable_experimental_composite_signatures": (_I, [_H.client_config_builder]),
    "otls_server_config_builder_enable_experimental_composite_signatures": (_I, [_H.server_config_builder]),
    "otls_client_config_builder_set_dtls_connection_ids": (_I, [_H.client_config_builder, _S]),
    "otls_server_config_builder_set_dtls_connection_ids": (_I, [_H.server_config_builder, _S]),
    "otls_dtls_connection_connection_id_negotiated": (_I, [_H.dtls_connection, _IP]),
    "otls_dtls_connection_peer_connection_id": (_I, [_H.dtls_connection, _PP]),
    "otls_dtls_connection_local_connection_id_count": (_I, [_H.dtls_connection, _SP]),
    "otls_dtls_connection_local_connection_id": (_I, [_H.dtls_connection, _S, _PP]),
    "otls_dtls_connection_spare_peer_connection_ids": (_I, [_H.dtls_connection, _SP]),
    "otls_dtls_connection_use_spare_connection_id": (_I, [_H.dtls_connection, _IP]),
    "otls_dtls_connection_take_connection_id_request": (_I, [_H.dtls_connection, _SP]),
    "otls_dtls_connection_send_new_connection_ids": (_I, [_H.dtls_connection, _S, _I]),
    "otls_dtls_connection_request_connection_ids": (_I, [_H.dtls_connection, _S]),
    "otls_dtls_connection_last_datagram_is_newest": (_I, [_H.dtls_connection, _IP]),
    "otls_dtls_datagram_connection_id": (_I, [_B, _S, _S, _PP]),
})



class _AeadItem(ctypes.Structure):
    """`otls_aead_item`."""
    _fields_ = [("key", _P), ("nonce", _P), ("aad", _P), ("aad_len", _S),
                ("buf", _P), ("len", _S), ("tag", _P), ("status", _I)]


class _HashInput(ctypes.Structure):
    """`otls_hash_input`."""
    _fields_ = [("data", _P), ("len", _S)]


_SIGS.update({
    # batch API (decisions.md §1.38)
    "otls_aead_key_new": (_I, [_I, _B, _S, _PP]),
    "otls_aead_key_free": (None, [_H.aead_key]),
    "otls_aead_seal_many": (_I, [ctypes.POINTER(_AeadItem), _S]),
    "otls_aead_open_many": (_I, [ctypes.POINTER(_AeadItem), _S]),
    "otls_hash_many": (_I, [_I, ctypes.POINTER(_HashInput), _S, _S, _P, _S]),
})

for _name, (_res, _args) in _SIGS.items():
    _f = getattr(_lib, _name)
    _f.restype = _res
    _f.argtypes = _args


class OpenTLSError(Exception):
    """Failure of an OpenTLS call.

    Attributes: `status` (an `ERR_*` code), `message`, `alert` (TLS alert
    code or None), `certificate_reason` (a `CERT_*` code, 0 if none).
    """

    def __init__(self, status, message, alert=None, certificate_reason=0):
        super().__init__(f"{message} (status {status})")
        self.status = status
        self.message = message
        self.alert = alert
        self.certificate_reason = certificate_reason


def _check(status):
    """Raises the thread's last error if `status` is not OK."""
    if status != OK:
        msg = _lib.otls_last_error_message() or b""
        alert = _lib.otls_last_error_alert()
        raise OpenTLSError(status, msg.decode("utf-8", "replace"),
                           None if alert < 0 else alert,
                           _lib.otls_last_error_certificate())


def _bytes(data):
    """Input buffer: (pointer argument, length); text is UTF-8 encoded."""
    data = data.encode() if isinstance(data, str) else bytes(data)
    return data, len(data)


def _cstr(text):
    """C string argument: UTF-8 (or the file system encoding for a path)
    without NUL byte. A NUL would silently truncate the value on the C side
    (for example a host name), so it is refused."""
    raw = text.encode() if isinstance(text, str) else os.fsencode(text)
    if b"\0" in raw:
        raise ValueError("embedded NUL character in C string argument")
    return raw


def _take_buffer(ptr):
    """Copies and frees an otls_buffer."""
    try:
        n = _lib.otls_buffer_len(ptr)
        return ctypes.string_at(_lib.otls_buffer_data(ptr), n) if n else b""
    finally:
        _lib.otls_buffer_free(ptr)


def _buffer_call(fn, *args):
    out = ctypes.c_void_p()
    _check(fn(*args, ctypes.byref(out)))
    return _take_buffer(out)


def _opt_buffer_call(fn, *args):
    """Like _buffer_call, None when the library returns no buffer."""
    out = ctypes.c_void_p()
    _check(fn(*args, ctypes.byref(out)))
    return _take_buffer(out) if out.value else None


def _get(fn, handle, ctype):
    v = ctype()
    _check(fn(handle, ctypes.byref(v)))
    return v.value


def version():
    """Version and build of the library, for example
    'OpenTLS 0.1.0 (x86_64, release)'."""
    return _lib.otls_version().decode()


class _Handle:
    """Owner of one C handle, freed by `_free` (idempotent)."""

    _free = None

    def __init__(self, ptr):
        # The pointer type of the handle is the argument type of its `_free`
        # function (`_H.<name>`): passing the handle to a function expecting
        # another type raises ctypes.ArgumentError (see _HandlePointer).
        ptype = type(self)._free.argtypes[0]
        if ptr and not isinstance(ptr, ptype):
            ptr = ptype(ptr)
        self._ptr = ptr or None

    def close(self):
        """Frees the handle now (the object becomes unusable)."""
        ptr, self._ptr = getattr(self, "_ptr", None), None
        if ptr:
            type(self)._free(ptr)

    def __del__(self):
        self.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    @property
    def _h(self):
        if not self._ptr:
            raise ValueError(f"{type(self).__name__} is closed")
        return self._ptr


def _new(fn, *args):
    out = ctypes.c_void_p()
    _check(fn(*args, ctypes.byref(out)))
    return out.value


class Certificate(_Handle):
    """X.509 certificate (immutable)."""

    _free = _lib.otls_certificate_free

    @classmethod
    def from_pem(cls, pem):
        return cls(_new(_lib.otls_certificate_from_pem, *_bytes(pem)))

    @classmethod
    def from_der(cls, der):
        return cls(_new(_lib.otls_certificate_from_der, *_bytes(der)))

    def to_pem(self):
        return _buffer_call(_lib.otls_certificate_to_pem, self._h).decode()

    def to_der(self):
        return _buffer_call(_lib.otls_certificate_to_der, self._h)

    @property
    def subject(self):
        return _buffer_call(_lib.otls_certificate_subject, self._h).decode()

    @property
    def issuer(self):
        return _buffer_call(_lib.otls_certificate_issuer, self._h).decode()

    @property
    def serial_hex(self):
        return _buffer_call(_lib.otls_certificate_serial_hex, self._h).decode()

    @property
    def not_before(self):
        """Seconds since the Unix epoch."""
        return _get(_lib.otls_certificate_not_before, self._h, ctypes.c_int64)

    @property
    def not_after(self):
        """Seconds since the Unix epoch."""
        return _get(_lib.otls_certificate_not_after, self._h, ctypes.c_int64)

    def public_key(self):
        return PublicKey(_new(_lib.otls_certificate_public_key, self._h))

    def verify(self, data, signature):
        """Raises OpenTLSError (ERR_BAD_SIGNATURE) unless valid."""
        _check(_lib.otls_certificate_verify(self._h, *_bytes(data), *_bytes(signature)))

    @property
    def subject_alt_names(self) -> List[Tuple[int, str]]:
        """[(SAN_*, text), ...]."""
        return _sans(_lib.otls_certificate_subject_alt_name_count,
                     _lib.otls_certificate_subject_alt_name, self._h)


def _sans(count_fn, get_fn, h):
    out = []
    for i in range(_get(count_fn, h, ctypes.c_size_t)):
        t = ctypes.c_int()
        v = ctypes.c_void_p()
        _check(get_fn(h, i, ctypes.byref(t), ctypes.byref(v)))
        out.append((t.value, _take_buffer(v).decode()))
    return out


class TrustStore(_Handle):
    """Set of trust anchors."""

    _free = _lib.otls_trust_store_free

    def __init__(self, ptr=None):
        super().__init__(ptr or _new(_lib.otls_trust_store_new))

    @classmethod
    def from_pem_file(cls, path):
        return cls(_new(_lib.otls_trust_store_from_pem_file, _cstr(os.fspath(path))))

    @classmethod
    def system(cls):
        """Distribution CA bundle."""
        return cls(_new(_lib.otls_trust_store_system))

    def add_pem(self, pem):
        """Adds every CERTIFICATE block (all or nothing); returns the number
        of new anchors."""
        added = ctypes.c_size_t()
        _check(_lib.otls_trust_store_add_pem(self._h, *_bytes(pem), ctypes.byref(added)))
        return added.value

    def add_certificate(self, cert):
        _check(_lib.otls_trust_store_add_certificate(self._h, cert._h))

    def __len__(self):
        return _get(_lib.otls_trust_store_len, self._h, ctypes.c_size_t)


class SharedTrustStore(_Handle):
    """Trust anchors replaceable while configurations use them (new
    handshakes see the new set)."""

    _free = _lib.otls_shared_trust_store_free

    def __init__(self, store: TrustStore):
        super().__init__(_new(_lib.otls_shared_trust_store_new, store._h))

    def replace(self, store: TrustStore):
        _check(_lib.otls_shared_trust_store_replace(self._h, store._h))


# C thunks of the registered audit hooks, by token (the hook's `user`
# pointer). The library shares a hook with every configuration and
# connection built with it, which may outlive the Python ClientConfig /
# ServerConfig object: a thunk stays here until the library calls
# `_AUDIT_RELEASE` with its token, once nothing uses the hook any more.
_AUDIT_HOOKS = {}
_AUDIT_TOKENS = itertools.count(1)


def _release_audit_hook(user, _hooks=_AUDIT_HOOKS):
    _hooks.pop(user or 0, None)


_AUDIT_RELEASE = _AUDIT_FREE(_release_audit_hook)


def _set_audit_hook(setter, builder, hook):
    """Registers `hook(ConnectionInfo)` on `builder` (nothing for None)."""
    if hook is None:
        return

    def call(_user, info):
        hook(ConnectionInfo._read(_H.connection_info(info)))
    thunk = _AUDIT_CB(call)
    token = next(_AUDIT_TOKENS)
    _AUDIT_HOOKS[token] = thunk
    try:
        _check(setter(builder, thunk, token, _AUDIT_RELEASE))
    except BaseException:
        # Refused: the library does not call the release function.
        _AUDIT_HOOKS.pop(token, None)
        raise


class Identity(_Handle):
    """Certificate chain and private key (the key never leaves the library)."""

    _free = _lib.otls_identity_free

    @classmethod
    def from_pem(cls, chain, key, password=None):
        """PEM chain (end entity first) and PEM key; `password` for an
        ENCRYPTED PRIVATE KEY (wrong password: ERR_DECRYPTION)."""
        if password is None:
            return cls(_new(_lib.otls_identity_from_pem, *_bytes(chain), *_bytes(key)))
        return cls(_new(_lib.otls_identity_from_pem_with_password,
                        *_bytes(chain), *_bytes(key), *_bytes(password)))

    @classmethod
    def from_pkcs12(cls, der, password):
        """PKCS#12 (PBES2 / AES); wrong password: ERR_DECRYPTION."""
        return cls(_new(_lib.otls_identity_from_pkcs12, *_bytes(der), *_bytes(password)))

    @classmethod
    def from_key_pair(cls, chain: "CertificateChain", key: "KeyPair"):
        return cls(_new(_lib.otls_identity_from_key_pair, chain._h, key._h))

    def to_encrypted_pkcs8_pem(self, password):
        return _buffer_call(_lib.otls_identity_to_encrypted_pkcs8_pem, self._h,
                            *_bytes(password)).decode()

    def to_pkcs12(self, password):
        return _buffer_call(_lib.otls_identity_to_pkcs12, self._h, *_bytes(password))

    def sign(self, data):
        """Signature envelope bytes."""
        return _buffer_call(_lib.otls_identity_sign, self._h, *_bytes(data))

    def with_delegated_credential(self, credential, key: "KeyPair"):
        """New identity holding the delegated credential `credential` (bytes
        from delegated_credential_issue) and its private key (RFC 9345)."""
        return Identity(_new(_lib.otls_identity_with_delegated_credential, self._h,
                             *_bytes(credential), key._h))


@dataclass(frozen=True)
class ImportedPsk:
    """External PSK offered or accepted through the PSK importer (RFC 9258):
    `identity` 1 to 1024 bytes, `key` 16 to 256 bytes, `hash`
    PSK_HASH_SHA256 / PSK_HASH_SHA384, optional `context` (sent in clear).
    The library copies the key and wipes its copy; this Python object keeps
    an immutable copy that Python cannot wipe."""

    identity: bytes
    key: bytes = field(repr=False)
    hash: int = PSK_HASH_SHA256
    context: Optional[bytes] = None

    def _args(self):
        ctx = (None, 0) if self.context is None else _bytes(self.context)
        return (*_bytes(self.identity), *_bytes(self.key), self.hash, *ctx)


class ClientConfig(_Handle):
    """Client configuration (immutable, shareable)."""

    _free = _lib.otls_client_config_free

    def __init__(self, trust_store, alpn: Sequence[bytes] = (),
                 versions: int = VERSIONS_TLS13, identity: Optional[Identity] = None,
                 security_profile: int = PROFILE_STANDARD, ocsp_stapling: bool = False,
                 audit_hook: Optional[Callable[["ConnectionInfo"], None]] = None,
                 dtls_max_datagram_size: Optional[int] = None,
                 dtls_retransmission_timeout: Optional[Tuple[int, int]] = None,
                 early_data: bool = False,
                 imported_psk: Optional[ImportedPsk] = None,
                 accept_delegated_credentials: bool = False,
                 experimental_composite_signatures: bool = False,
                 dtls_connection_ids: Optional[int] = None):
        """`trust_store`: a TrustStore (copied) or a SharedTrustStore
        (hot-reloadable). `audit_hook(info)` is called once per completed
        handshake, possibly from another thread; its exceptions are
        printed and ignored. `dtls_max_datagram_size` (256 to 16384) and
        `dtls_retransmission_timeout` ((initial_ms, max_ms)) are checked by
        the build (ERR_CONFIG). `early_data`: offer 0-RTT on resumption.
        `imported_psk`: external PSK offered (RFC 9258);
        `accept_delegated_credentials` (RFC 9345);
        `experimental_composite_signatures`: offer the composite ML-DSA
        schemes (private-use code points, OpenTLS only);
        `dtls_connection_ids`: connection ID length (0 to 255, RFC 9146)."""
        b = _H.client_config_builder(_new(_lib.otls_client_config_builder_new))
        try:
            if isinstance(trust_store, SharedTrustStore):
                _check(_lib.otls_client_config_builder_set_shared_trust_store(
                    b, trust_store._h))
            else:
                _check(_lib.otls_client_config_builder_set_trust_store(b, trust_store._h))
            _set_audit_hook(_lib.otls_client_config_builder_set_audit_hook, b, audit_hook)
            for p in alpn:
                _check(_lib.otls_client_config_builder_add_alpn(b, *_bytes(p)))
            _check(_lib.otls_client_config_builder_set_versions(b, versions))
            _check(_lib.otls_client_config_builder_set_security_profile(b, security_profile))
            if identity is not None:
                _check(_lib.otls_client_config_builder_set_identity(b, identity._h))
            if ocsp_stapling:
                _check(_lib.otls_client_config_builder_request_ocsp_stapling(b))
            if dtls_max_datagram_size is not None:
                _check(_lib.otls_client_config_builder_set_dtls_max_datagram_size(
                    b, dtls_max_datagram_size))
            if dtls_retransmission_timeout is not None:
                _check(_lib.otls_client_config_builder_set_dtls_retransmission_timeout(
                    b, *dtls_retransmission_timeout))
            if early_data:
                _check(_lib.otls_client_config_builder_enable_early_data(b))
            if imported_psk is not None:
                _check(_lib.otls_client_config_builder_set_imported_psk(
                    b, *imported_psk._args()))
            if accept_delegated_credentials:
                _check(_lib.otls_client_config_builder_accept_delegated_credentials(b))
            if experimental_composite_signatures:
                _check(_lib.otls_client_config_builder_enable_experimental_composite_signatures(b))
            if dtls_connection_ids is not None:
                _check(_lib.otls_client_config_builder_set_dtls_connection_ids(
                    b, dtls_connection_ids))
            super().__init__(_new(_lib.otls_client_config_builder_build, b))
        finally:
            _lib.otls_client_config_builder_free(b)


class ServerConfig(_Handle):
    """Server configuration (immutable, shareable)."""

    _free = _lib.otls_server_config_free

    def __init__(self, identity: Identity, alpn: Sequence[bytes] = (),
                 versions: int = VERSIONS_TLS13,
                 client_auth: Optional[Tuple[int, TrustStore]] = None,
                 session_tickets: bool = True,
                 security_profile: int = PROFILE_STANDARD,
                 audit_hook: Optional[Callable[["ConnectionInfo"], None]] = None,
                 dtls_max_datagram_size: Optional[int] = None,
                 dtls_retransmission_timeout: Optional[Tuple[int, int]] = None,
                 early_data: Optional[int] = None,
                 imported_psks: Sequence[ImportedPsk] = (),
                 accept_client_delegated_credentials: bool = False,
                 experimental_composite_signatures: bool = False,
                 dtls_connection_ids: Optional[int] = None):
        """`client_auth`: (CLIENT_AUTH_*, TrustStore or SharedTrustStore).
        `audit_hook`, DTLS settings: as for ClientConfig. `early_data`:
        maximum 0-RTT bytes accepted per resumed connection.
        `imported_psks`: external PSKs accepted (RFC 9258);
        `accept_client_delegated_credentials` (RFC 9345);
        `experimental_composite_signatures`: request them from clients;
        `dtls_connection_ids`: as for ClientConfig."""
        b = _H.server_config_builder(_new(_lib.otls_server_config_builder_new, identity._h))
        try:
            _set_audit_hook(_lib.otls_server_config_builder_set_audit_hook, b, audit_hook)
            for p in alpn:
                _check(_lib.otls_server_config_builder_add_alpn(b, *_bytes(p)))
            _check(_lib.otls_server_config_builder_set_versions(b, versions))
            _check(_lib.otls_server_config_builder_set_security_profile(b, security_profile))
            if client_auth is not None:
                mode, store = client_auth
                if isinstance(store, SharedTrustStore):
                    _check(_lib.otls_server_config_builder_set_client_auth_shared(
                        b, mode, store._h))
                else:
                    _check(_lib.otls_server_config_builder_set_client_auth(b, mode, store._h))
            _check(_lib.otls_server_config_builder_set_session_tickets(b, int(session_tickets)))
            if dtls_max_datagram_size is not None:
                _check(_lib.otls_server_config_builder_set_dtls_max_datagram_size(
                    b, dtls_max_datagram_size))
            if dtls_retransmission_timeout is not None:
                _check(_lib.otls_server_config_builder_set_dtls_retransmission_timeout(
                    b, *dtls_retransmission_timeout))
            if early_data is not None:
                _check(_lib.otls_server_config_builder_set_early_data(b, early_data))
            for psk in imported_psks:
                _check(_lib.otls_server_config_builder_add_imported_psk(b, *psk._args()))
            if accept_client_delegated_credentials:
                _check(_lib.otls_server_config_builder_accept_client_delegated_credentials(b))
            if experimental_composite_signatures:
                _check(_lib.otls_server_config_builder_enable_experimental_composite_signatures(b))
            if dtls_connection_ids is not None:
                _check(_lib.otls_server_config_builder_set_dtls_connection_ids(
                    b, dtls_connection_ids))
            super().__init__(_new(_lib.otls_server_config_builder_build, b))
        finally:
            _lib.otls_server_config_builder_free(b)


@dataclass(frozen=True)
class ConnectionInfo:
    """Snapshot of the negotiated parameters."""

    is_handshake_complete: bool
    protocol_version: int
    cipher_suite: int
    key_exchange_group: int
    alpn_protocol: bytes
    is_resumed: bool
    early_data_status: int
    ech_status: int
    security_profile: int
    is_post_quantum: bool
    peer_signature_is_post_quantum: bool
    peer_identity: int
    peer_certificates: Tuple[Certificate, ...]

    @classmethod
    def _from(cls, getter, handle):
        out = ctypes.c_void_p()
        _check(getter(handle, ctypes.byref(out)))
        info = _H.connection_info(out.value)
        try:
            return cls._read(info)
        finally:
            _lib.otls_connection_info_free(info)

    @classmethod
    def _read(cls, info):
        """Snapshot read from a borrowed otls_connection_info pointer."""
        def g(name, ctype=ctypes.c_int):
            return _get(getattr(_lib, "otls_connection_info_" + name), info, ctype)
        u16 = ctypes.c_uint16
        count = g("peer_certificate_count", ctypes.c_size_t)
        certs = tuple(
            Certificate(_new(_lib.otls_connection_info_peer_certificate, info, i))
            for i in range(count))
        return cls(
            is_handshake_complete=bool(g("is_handshake_complete")),
            protocol_version=g("protocol_version", u16),
            cipher_suite=g("cipher_suite", u16),
            key_exchange_group=g("key_exchange_group", u16),
            alpn_protocol=_buffer_call(_lib.otls_connection_info_alpn_protocol, info),
            is_resumed=bool(g("is_resumed")),
            early_data_status=g("early_data_status"),
            ech_status=g("ech_status"),
            security_profile=g("security_profile"),
            is_post_quantum=bool(g("is_post_quantum")),
            peer_signature_is_post_quantum=bool(g("peer_signature_is_post_quantum")),
            peer_identity=g("peer_identity"),
            peer_certificates=certs,
        )


class Session(_Handle):
    """A resumable client session (secret, wiped when closed). Single use:
    resuming with it spends it, even if the new connection fails; a spent
    session raises OpenTLSError (ERR_INVALID_INPUT)."""

    _free = _lib.otls_session_free

    @property
    def server_name(self):
        return _buffer_call(_lib.otls_session_server_name, self._h).decode()

    @property
    def is_valid(self):
        """Still within its lifetime?"""
        return bool(_get(_lib.otls_session_is_valid, self._h, ctypes.c_int))

    @property
    def quic_transport_parameters(self):
        """QUIC: server transport parameters remembered for 0-RTT; None for
        TLS and DTLS sessions."""
        return _opt_buffer_call(_lib.otls_session_quic_transport_parameters, self._h)


def _take_session(fn, handle):
    out = ctypes.c_void_p()
    _check(fn(handle, ctypes.byref(out)))
    return Session(out.value) if out.value else None


def _export(fn, handle, label, length, context):
    """Keying material (RFC 8446 §7.5): `length` bytes; `context` None for
    no context. A bytes copy (the library wipes its own buffer)."""
    ctx = (None, 0) if context is None else _bytes(context)
    return _buffer_call(fn, handle, *_bytes(label), *ctx, length)


class _ExportedAuthenticators:
    """Exported Authenticators (RFC 9261) on an established connection:
    TLS 1.3 / hardened TLS 1.2, DTLS 1.3 / hardened DTLS 1.2, QUIC-TLS.
    `_ea`: prefix of the C functions of the handle type."""

    _ea = "otls_connection"

    def _ea_fn(self, suffix):
        return getattr(_lib, f"{self._ea}_{suffix}")

    def exported_authenticator_request(self, server_name: Optional[str] = None,
                                       authorities: Optional[TrustStore] = None):
        """Exported authenticator request (RFC 9261): a client may name the
        host the server should prove, a server the authorities of a store."""
        name = _cstr(server_name) if server_name is not None else None
        store = authorities._h if authorities is not None else None
        return _buffer_call(self._ea_fn("exported_authenticator_request"),
                            self._h, name, store)

    def exported_authenticator(self, request=None, identity: Optional[Identity] = None):
        """Authenticator for `identity` (None: decline) answering `request`
        (server: None for a spontaneous one)."""
        req = (None, 0) if request is None else _bytes(request)
        ident = identity._h if identity is not None else None
        return _buffer_call(self._ea_fn("exported_authenticator"), self._h,
                            *req, ident)

    def validate_exported_authenticator(self, authenticator, request=None):
        """Validates the peer's authenticator for our `request` (client:
        None for a spontaneous one): the presented CertificateChain, NOT
        verified yet (call its verify() for the identity expected), or None
        when the peer declined."""
        req = (None, 0) if request is None else _bytes(request)
        out = ctypes.c_void_p()
        _check(self._ea_fn("validate_exported_authenticator")(
            self._h, *req, *_bytes(authenticator), ctypes.byref(out)))
        return CertificateChain(out.value) if out.value else None


class _Connection(_ExportedAuthenticators, _Handle):
    """I/O-free connection: the application moves the bytes."""

    _free = _lib.otls_connection_free

    def read_tls(self, data):
        """Passes received bytes; returns how many were accepted."""
        used = ctypes.c_size_t()
        _check(_lib.otls_connection_read_tls(self._h, *_bytes(data), ctypes.byref(used)))
        return used.value

    def process(self):
        _check(_lib.otls_connection_process(self._h))

    def feed(self, data):
        """read_tls + process until `data` is consumed."""
        data = bytes(data)
        while data:
            n = self.read_tls(data)
            self.process()
            if n == 0:
                break
            data = data[n:]

    def take_tls(self):
        """Bytes to send to the peer."""
        return _buffer_call(_lib.otls_connection_take_tls, self._h)

    def send(self, data):
        _check(_lib.otls_connection_send(self._h, *_bytes(data)))

    def recv(self, size=16384):
        buf = ctypes.create_string_buffer(size)
        got = ctypes.c_size_t()
        _check(_lib.otls_connection_recv(self._h, buf, size, ctypes.byref(got)))
        return buf.raw[:got.value]

    def peek_plaintext(self):
        """Next decrypted data (one record at most) as bytes, without
        consuming it (the C library lends it without copy; Python copies it
        into the returned bytes). Release it with consume_plaintext."""
        ptr = ctypes.c_void_p()
        n = ctypes.c_size_t()
        _check(_lib.otls_connection_peek_plaintext(self._h, ctypes.byref(ptr), ctypes.byref(n)))
        return ctypes.string_at(ptr.value, n.value) if n.value else b""

    def consume_plaintext(self, n):
        """Marks n bytes of decrypted data as read."""
        _check(_lib.otls_connection_consume_plaintext(self._h, n))

    def read_tls_in_place(self, data):
        """Like read_tls, copying `data` straight into the connection's input
        buffer (otls_connection_read_buffer / commit_read); returns how many
        bytes were accepted."""
        data = bytes(data)
        space = ctypes.c_void_p()
        room = ctypes.c_size_t()
        _check(_lib.otls_connection_read_buffer(self._h, ctypes.byref(space), ctypes.byref(room)))
        n = min(room.value, len(data))
        if n:
            ctypes.memmove(space.value, data, n)
        _check(_lib.otls_connection_commit_read(self._h, n))
        return n

    def close_notify(self):
        """Queues close_notify."""
        _check(_lib.otls_connection_close(self._h))

    @property
    def is_handshaking(self):
        return bool(_get(_lib.otls_connection_is_handshaking, self._h, ctypes.c_int))

    @property
    def wants_write(self):
        return bool(_get(_lib.otls_connection_wants_write, self._h, ctypes.c_int))

    @property
    def pending_plaintext(self):
        return _get(_lib.otls_connection_pending_plaintext, self._h, ctypes.c_size_t)

    @property
    def peer_has_closed(self):
        return bool(_get(_lib.otls_connection_peer_has_closed, self._h, ctypes.c_int))

    def info(self):
        return ConnectionInfo._from(_lib.otls_connection_get_info, self._h)

    def export_keying_material(self, label, length, context=None):
        return _export(_lib.otls_connection_export_keying_material, self._h,
                       label, length, context)

    def key_update(self, request_peer=True):
        """TLS 1.3 KeyUpdate (send the result with take_tls)."""
        _check(_lib.otls_connection_key_update(self._h, int(request_peer)))

    def take_session(self):
        """Oldest session received and not taken yet (client), or None."""
        return _take_session(_lib.otls_connection_take_session, self._h)

    # TLS extensions with their own API (decisions.md §1.35)

    @property
    def external_psk_identity(self):
        """External identity of the imported PSK that authenticated the
        handshake, or None."""
        return _opt_buffer_call(_lib.otls_connection_external_psk_identity, self._h)

    @property
    def peer_delegated_credential(self):
        """The peer's verified delegated credential (bytes), or None."""
        return _opt_buffer_call(_lib.otls_connection_peer_delegated_credential, self._h)

    @property
    def used_delegated_credential(self):
        """Did this side sign with its delegated credential's key?"""
        return bool(_get(_lib.otls_connection_used_delegated_credential, self._h,
                         ctypes.c_int))


class ClientConnection(_Connection):
    def __init__(self, config: ClientConfig, server_name: str,
                 session: Optional[Session] = None):
        """`session`: resume it (spent by the call)."""
        self._config = config
        if session is None:
            ptr = _new(_lib.otls_client_connection_new, config._h, _cstr(server_name))
        else:
            ptr = _new(_lib.otls_client_connection_resume, config._h,
                       _cstr(server_name), session._h)
        super().__init__(ptr)


class ServerConnection(_Connection):
    def __init__(self, config: ServerConfig):
        self._config = config
        super().__init__(_new(_lib.otls_server_connection_new, config._h))

    @property
    def server_name(self):
        """SNI host name sent by the client ('' if none)."""
        return _buffer_call(_lib.otls_connection_server_name, self._h).decode()


class TlsStream(_Handle):
    """Blocking TLS stream over a connected socket's file descriptor. The
    descriptor stays owned by the caller (keep the socket open until the
    stream is closed; closing the stream does not close the socket)."""

    _free = _lib.otls_stream_free

    @classmethod
    def connect(cls, config: ClientConfig, server_name: str, fd: int,
                session: Optional[Session] = None):
        """`session`: resume it (spent by the call)."""
        if session is None:
            s = cls(_new(_lib.otls_stream_connect_fd, config._h,
                         _cstr(server_name), fd))
        else:
            s = cls(_new(_lib.otls_stream_connect_fd_resume, config._h,
                         _cstr(server_name), fd, session._h))
        s._config = config
        return s

    @classmethod
    def accept(cls, config: ServerConfig, fd: int):
        s = cls(_new(_lib.otls_stream_accept_fd, config._h, fd))
        s._config = config
        return s

    def read(self, size=16384):
        """Blocking read; b'' on a clean close (close_notify)."""
        buf = ctypes.create_string_buffer(size)
        got = ctypes.c_size_t()
        _check(_lib.otls_stream_read(self._h, buf, size, ctypes.byref(got)))
        return buf.raw[:got.value]

    def write(self, data):
        """Sends all of `data`."""
        _check(_lib.otls_stream_write(self._h, *_bytes(data)))

    def shutdown(self):
        """Sends close_notify."""
        _check(_lib.otls_stream_shutdown(self._h))

    def info(self):
        return ConnectionInfo._from(_lib.otls_stream_get_info, self._h)

    def export_keying_material(self, label, length, context=None):
        return _export(_lib.otls_stream_export_keying_material, self._h,
                       label, length, context)

    def take_session(self):
        """Oldest session received (with the first data read), or None."""
        return _take_session(_lib.otls_stream_take_session, self._h)


def protocol_version_name(code):
    """'TLSv1.3', 'DTLSv1.3'... for a version wire code."""
    return _buffer_call(_lib.otls_protocol_version_name, code).decode()


def cipher_suite_name(code):
    return _buffer_call(_lib.otls_cipher_suite_name, code).decode()


def key_exchange_group_name(code):
    return _buffer_call(_lib.otls_key_exchange_group_name, code).decode()


# --------------------------------------------------------------- keys

class PublicKey(_Handle):
    _free = _lib.otls_public_key_free

    @classmethod
    def from_pem(cls, pem):
        return cls(_new(_lib.otls_public_key_from_pem, *_bytes(pem)))

    @classmethod
    def from_der(cls, der):
        return cls(_new(_lib.otls_public_key_from_der, *_bytes(der)))

    def to_pem(self):
        return _buffer_call(_lib.otls_public_key_to_pem, self._h).decode()

    def to_der(self):
        return _buffer_call(_lib.otls_public_key_to_der, self._h)

    @property
    def profile(self):
        """PROFILE_* of the key, PROFILE_UNKNOWN if none."""
        return _get(_lib.otls_public_key_profile, self._h, ctypes.c_int)

    def verify(self, data, signature):
        """Raises OpenTLSError (ERR_BAD_SIGNATURE) unless valid."""
        _check(_lib.otls_public_key_verify(self._h, *_bytes(data), *_bytes(signature)))

    @classmethod
    def from_raw(cls, data):
        """FN-DSA public key from its raw encoding (no OID assigned yet)."""
        return cls(_new(_lib.otls_public_key_from_raw, *_bytes(data)))

    def to_raw(self):
        """Raw encoding of an FN-DSA key, None for keys with a DER form."""
        return _opt_buffer_call(_lib.otls_public_key_to_raw, self._h)

    @property
    def composite_algorithm(self):
        """COMPOSITE_* of the key, COMPOSITE_UNKNOWN if not composite."""
        return _get(_lib.otls_public_key_composite_algorithm, self._h, ctypes.c_int)


class KeyPair(_Handle):
    """Signing key pair of a security profile (exported only encrypted)."""

    _free = _lib.otls_key_pair_free

    @classmethod
    def generate(cls, profile=PROFILE_STANDARD):
        return cls(_new(_lib.otls_key_pair_generate, profile))

    @classmethod
    def from_pem(cls, pem, password=None):
        pw, n = _bytes(password) if password is not None else (None, 0)
        return cls(_new(_lib.otls_key_pair_from_pem, *_bytes(pem), pw, n))

    @classmethod
    def from_pkcs8_der(cls, der):
        return cls(_new(_lib.otls_key_pair_from_pkcs8_der, *_bytes(der)))

    @classmethod
    def from_encrypted_pkcs8_der(cls, der, password):
        return cls(_new(_lib.otls_key_pair_from_encrypted_pkcs8_der, *_bytes(der),
                        *_bytes(password)))

    def to_encrypted_pkcs8_pem(self, password):
        return _buffer_call(_lib.otls_key_pair_to_encrypted_pkcs8_pem, self._h,
                            *_bytes(password)).decode()

    def to_encrypted_pkcs8_der(self, password):
        return _buffer_call(_lib.otls_key_pair_to_encrypted_pkcs8_der, self._h,
                            *_bytes(password))

    def public_key(self):
        return PublicKey(_new(_lib.otls_key_pair_public_key, self._h))

    @property
    def profile(self):
        return _get(_lib.otls_key_pair_profile, self._h, ctypes.c_int)

    def sign(self, data):
        """Signature envelope bytes."""
        return _buffer_call(_lib.otls_key_pair_sign, self._h, *_bytes(data))

    @classmethod
    def from_raw_private_key(cls, data):
        """FN-DSA key from its raw encoding: signs, cannot be exported."""
        return cls(_new(_lib.otls_key_pair_from_raw_private_key, *_bytes(data)))

    @classmethod
    def generate_composite(cls, algorithm):
        """Composite ML-DSA key pair (COMPOSITE_*), outside the profiles."""
        return cls(_new(_lib.otls_key_pair_generate_composite, algorithm))

    @property
    def composite_algorithm(self):
        """COMPOSITE_* of the key, COMPOSITE_UNKNOWN if not composite."""
        return _get(_lib.otls_key_pair_composite_algorithm, self._h, ctypes.c_int)


MAX_BATCH = 1 << 16


def verify_many(items):
    """Batch signature verification (section 1.38): `items` is a sequence
    of (PublicKey, data, signature envelope) tuples. Returns one status per
    item, in order: OK, or the code PublicKey.verify would raise
    (ERR_BAD_SIGNATURE, ERR_INVALID_INPUT for malformed envelope bytes...).
    Ed25519 and ML-DSA items are verified together, faster than one call
    each. Raises OpenTLSError for an argument error (more than MAX_BATCH
    items) and TypeError for an item that is not a PublicKey."""
    items = list(items)
    n = len(items)
    if n == 0:
        return []
    for k, _, _ in items:
        if not isinstance(k, PublicKey):
            raise TypeError(f"expected PublicKey, got {type(k).__name__}")
    datas = [_bytes(d)[0] for _, d, _ in items]
    sigs = [_bytes(s)[0] for _, _, s in items]
    keys = (_P * n)(*[k._h.value for k, _, _ in items])
    data_arr = (ctypes.c_char_p * n)(*datas)
    data_lens = (_S * n)(*[len(d) for d in datas])
    sig_arr = (ctypes.c_char_p * n)(*sigs)
    sig_lens = (_S * n)(*[len(s) for s in sigs])
    verdicts = (_I * n)()
    as_p = lambda a: ctypes.cast(a, _P)  # noqa: E731
    status = _lib.otls_verify_many(as_p(keys), as_p(data_arr), as_p(data_lens),
                                   as_p(sig_arr), as_p(sig_lens), n, verdicts)
    if status not in (OK, ERR_BAD_SIGNATURE):
        _check(status)
    # Keep the keys alive until the call returned.
    del items
    return list(verdicts)


def signature_from_raw(public_key, value):
    """Signature envelope for `public_key` around a value made outside
    OpenTLS (for example an HSS / XMSS signature), for PublicKey.verify."""
    return _buffer_call(_lib.otls_signature_from_raw, public_key._h, *_bytes(value))


def signature_raw_value(signature):
    """The value inside signature envelope bytes."""
    return _buffer_call(_lib.otls_signature_raw_value, *_bytes(signature))


# --------------------------------------------------- key encapsulation

def composite_algorithm_name(algorithm):
    return _buffer_call(_lib.otls_composite_algorithm_name, algorithm).decode()


def kem_algorithm_name(algorithm):
    return _buffer_call(_lib.otls_kem_algorithm_name, algorithm).decode()


class EncapsulationKey(_Handle):
    """KEM public key (raw bytes in and out)."""

    _free = _lib.otls_encapsulation_key_free

    @classmethod
    def from_bytes(cls, algorithm, data):
        return cls(_new(_lib.otls_encapsulation_key_from_bytes, algorithm,
                        *_bytes(data)))

    def to_bytes(self):
        return _buffer_call(_lib.otls_encapsulation_key_to_bytes, self._h)

    @property
    def algorithm(self):
        """KEM_* value."""
        return _get(_lib.otls_encapsulation_key_algorithm, self._h, ctypes.c_int)

    def encapsulate(self):
        """(ciphertext, shared secret). The secret is a bytes copy: the
        library wipes its own, Python cannot wipe bytes."""
        ct, ss = ctypes.c_void_p(), ctypes.c_void_p()
        _check(_lib.otls_encapsulation_key_encapsulate(self._h, ctypes.byref(ct),
                                                       ctypes.byref(ss)))
        return _take_buffer(ct), _take_buffer(ss)


class DecapsulationKey(_Handle):
    """KEM private key: ML-KEM for a profile, or an explicit KEM_*
    algorithm (HQC, Classic McEliece). Exported only protected by a
    password."""

    _free = _lib.otls_decapsulation_key_free

    @classmethod
    def generate(cls, profile=PROFILE_STANDARD, algorithm=None):
        if algorithm is not None:
            return cls(_new(_lib.otls_decapsulation_key_generate_with, algorithm))
        return cls(_new(_lib.otls_decapsulation_key_generate, profile))

    @classmethod
    def from_bytes(cls, algorithm, data):
        return cls(_new(_lib.otls_decapsulation_key_from_bytes, algorithm,
                        *_bytes(data)))

    @classmethod
    def from_pem(cls, pem, password=None):
        """ML-KEM PKCS#8 PEM."""
        pw, n = _bytes(password) if password is not None else (None, 0)
        return cls(_new(_lib.otls_decapsulation_key_from_pem, *_bytes(pem), pw, n))

    @classmethod
    def from_protected(cls, data, password):
        return cls(_new(_lib.otls_decapsulation_key_from_protected, *_bytes(data),
                        *_bytes(password)))

    def to_protected(self, password):
        return _buffer_call(_lib.otls_decapsulation_key_to_protected, self._h,
                            *_bytes(password))

    @property
    def algorithm(self):
        """KEM_* value."""
        return _get(_lib.otls_decapsulation_key_algorithm, self._h, ctypes.c_int)

    def encapsulation_key(self):
        return EncapsulationKey(_new(_lib.otls_decapsulation_key_encapsulation_key,
                                     self._h))

    def decapsulate(self, ciphertext):
        """Shared secret (bytes copy)."""
        return _buffer_call(_lib.otls_decapsulation_key_decapsulate, self._h,
                            *_bytes(ciphertext))


# --------------------------------------------------- encryption at rest

class SealingKey(_Handle):
    """256-bit sealing key. `open()` returns Python bytes: the library
    wipes its own copy, Python cannot wipe immutable bytes."""

    _free = _lib.otls_sealing_key_free

    def __init__(self, ptr=None):
        super().__init__(ptr or _new(_lib.otls_sealing_key_generate))

    @classmethod
    def derive(cls, password, salt, profile=PROFILE_STANDARD):
        """Argon2id key from a password and a salt of 16 bytes or more."""
        return cls(_new(_lib.otls_password_kdf_derive, profile, *_bytes(password),
                        *_bytes(salt)))

    @classmethod
    def from_protected(cls, data, password):
        return cls(_new(_lib.otls_sealing_key_from_protected, *_bytes(data),
                        *_bytes(password)))

    @property
    def id(self):
        return _buffer_call(_lib.otls_sealing_key_id, self._h)

    def seal(self, plaintext, aad=b""):
        return _buffer_call(_lib.otls_sealing_key_seal, self._h, *_bytes(plaintext),
                            *_bytes(aad))

    def open(self, envelope, aad=b""):
        """Wrong key, AAD or altered data: ERR_DECRYPTION."""
        return _buffer_call(_lib.otls_sealing_key_open, self._h, *_bytes(envelope),
                            *_bytes(aad))

    def to_protected(self, password):
        return _buffer_call(_lib.otls_sealing_key_to_protected, self._h,
                            *_bytes(password))


# ------------------------------------------------------------ batch API

class AeadKey(_Handle):
    """Keyed AEAD context for the batch API (AEAD_*; 16-byte key for
    AES-128-GCM, 32 otherwise)."""

    _free = _lib.otls_aead_key_free

    def __init__(self, algorithm, key):
        super().__init__(_new(_lib.otls_aead_key_new, algorithm, *_bytes(key)))


def _aead_batch(fn, entries, with_tag):
    """Runs a batch call; returns the per-item (status, buffer, tag)."""
    n = len(entries)
    items = (_AeadItem * n)()
    keep = []
    for item, e in zip(items, entries):
        key, nonce, aad, data = e[0], bytes(e[1]), bytes(e[2]), bytes(e[3])
        if len(nonce) != 12:
            raise ValueError("nonce must be 12 bytes")
        tag = ctypes.create_string_buffer(bytes(e[4]) if with_tag else 16, 16)
        buf = ctypes.create_string_buffer(data, max(len(data), 1))
        nb = ctypes.create_string_buffer(nonce, 12)
        ab = ctypes.create_string_buffer(aad, max(len(aad), 1))
        keep += [nb, ab, buf, tag]
        item.key = key._h.value
        item.nonce = ctypes.cast(nb, _P)
        item.aad = ctypes.cast(ab, _P)
        item.aad_len = len(aad)
        item.buf = ctypes.cast(buf, _P)
        item.len = len(data)
        item.tag = ctypes.cast(tag, _P)
        item.status = -1
    st = fn(items, n)
    if st not in (OK,) and all(it.status == -1 for it in items):
        _check(st)
    out = []
    for item, (nb, ab, buf, tag) in zip(items, zip(*[iter(keep)] * 4)):
        out.append((item.status, buf.raw[:item.len], tag.raw[:16]))
    return out


def _item_error(status):
    return OpenTLSError(status, "batch item failed")


def seal_many(entries):
    """Seals `(key, nonce, aad, plaintext)` entries in one call; returns,
    per entry, `(ciphertext, tag)` or an OpenTLSError instance."""
    return [(ct, tag) if st == OK else _item_error(st)
            for st, ct, tag in _aead_batch(_lib.otls_aead_seal_many, entries, False)]


def open_many(entries):
    """Opens `(key, nonce, aad, ciphertext, tag)` entries in one call;
    returns, per entry, the plaintext or an OpenTLSError instance (a wrong
    tag gives status ERR_DECRYPTION)."""
    return [pt if st == OK else _item_error(st)
            for st, pt, _ in _aead_batch(_lib.otls_aead_open_many, entries, True)]


def hash_many(algorithm, messages, output_len=None):
    """Digests of `messages` (list of bytes) with HASH_*; `output_len` is
    required for SHAKE, implied otherwise."""
    if output_len is None:
        if algorithm not in _HASH_LEN:
            raise ValueError("output_len is required for SHAKE")
        output_len = _HASH_LEN[algorithm]
    msgs = [bytes(m) for m in messages]
    n = len(msgs)
    inputs = (_HashInput * n)()
    keep = []
    for inp, m in zip(inputs, msgs):
        b = ctypes.create_string_buffer(m, max(len(m), 1))
        keep.append(b)
        inp.data = ctypes.cast(b, _P)
        inp.len = len(m)
    out = ctypes.create_string_buffer(max(n * output_len, 1))
    _check(_lib.otls_hash_many(algorithm, inputs, n, output_len, out, n * output_len))
    raw = out.raw
    return [raw[i * output_len:(i + 1) * output_len] for i in range(n)]


def envelope_kind(data):
    """ENVELOPE_* kind of envelope bytes."""
    k = ctypes.c_int()
    _check(_lib.otls_envelope_kind(*_bytes(data), ctypes.byref(k)))
    return k.value


def password_hash(password):
    """Argon2id hash envelope bytes (random salt)."""
    return _buffer_call(_lib.otls_password_hash, *_bytes(password))


def password_verify(hash_bytes, password):
    """True if `password` matches, False if not; other errors raise."""
    st = _lib.otls_password_verify(*_bytes(hash_bytes), *_bytes(password))
    if st == ERR_DECRYPTION:
        return False
    _check(st)
    return True


# ----------------------------------------------------- PKI and validation

class VerifiedChain(_Handle):
    _free = _lib.otls_verified_chain_free

    @property
    def end_entity(self):
        return Certificate(_new(_lib.otls_verified_chain_end_entity, self._h))

    @property
    def anchor(self):
        """The trust anchor that ends the chain."""
        return Certificate(_new(_lib.otls_verified_chain_anchor, self._h))

    @property
    def certificates(self):
        """End entity first, trust anchor last."""
        n = _get(_lib.otls_verified_chain_len, self._h, ctypes.c_size_t)
        return [Certificate(_new(_lib.otls_verified_chain_get, self._h, i))
                for i in range(n)]


class CertificateChain(_Handle):
    _free = _lib.otls_certificate_chain_free

    @classmethod
    def from_pem(cls, pem):
        return cls(_new(_lib.otls_certificate_chain_from_pem, *_bytes(pem)))

    @property
    def certificates(self):
        n = _get(_lib.otls_certificate_chain_len, self._h, ctypes.c_size_t)
        return [Certificate(_new(_lib.otls_certificate_chain_get, self._h, i))
                for i in range(n)]

    def to_pem(self):
        return _buffer_call(_lib.otls_certificate_chain_to_pem, self._h).decode()

    def verify(self, store: TrustStore, purpose=PURPOSE_ANY,
               server_name: Optional[str] = None, at: Optional[int] = None):
        """Verifies for PURPOSE_* (PURPOSE_SERVER needs `server_name`) at
        `at` (seconds since the epoch) or now."""
        t = ctypes.byref(ctypes.c_int64(at)) if at is not None else None
        name = _cstr(server_name) if server_name is not None else None
        return VerifiedChain(_new(_lib.otls_certificate_chain_verify, self._h, store._h,
                                  purpose, name, t))


class CertificateRequest(_Handle):
    _free = _lib.otls_certificate_request_free

    @classmethod
    def from_pem(cls, pem):
        return cls(_new(_lib.otls_certificate_request_from_pem, *_bytes(pem)))

    @classmethod
    def from_der(cls, der):
        return cls(_new(_lib.otls_certificate_request_from_der, *_bytes(der)))

    def to_pem(self):
        return _buffer_call(_lib.otls_certificate_request_to_pem, self._h).decode()

    def to_der(self):
        return _buffer_call(_lib.otls_certificate_request_to_der, self._h)

    @property
    def subject(self):
        return _buffer_call(_lib.otls_certificate_request_subject, self._h).decode()

    @property
    def subject_alt_names(self):
        return _sans(_lib.otls_certificate_request_subject_alt_name_count,
                     _lib.otls_certificate_request_subject_alt_name, self._h)

    def verify_signature(self):
        """Raises OpenTLSError (ERR_BAD_SIGNATURE) unless valid."""
        _check(_lib.otls_certificate_request_verify_signature(self._h))


class CsrBuilder(_Handle):
    _free = _lib.otls_csr_builder_free

    def __init__(self):
        super().__init__(_new(_lib.otls_csr_builder_new))

    def _set(self, fn, value):
        _check(fn(self._h, _cstr(value)))
        return self

    def common_name(self, v):
        return self._set(_lib.otls_csr_builder_set_common_name, v)

    def organization(self, v):
        return self._set(_lib.otls_csr_builder_set_organization, v)

    def country(self, v):
        return self._set(_lib.otls_csr_builder_set_country, v)

    def dns_name(self, v):
        return self._set(_lib.otls_csr_builder_add_dns_name, v)

    def ip_address(self, v):
        return self._set(_lib.otls_csr_builder_add_ip_address, v)

    def email(self, v):
        return self._set(_lib.otls_csr_builder_add_email, v)

    def build(self, key: KeyPair):
        return CertificateRequest(_new(_lib.otls_csr_builder_build, self._h, key._h))


class Crl(_Handle):
    _free = _lib.otls_crl_free

    @classmethod
    def from_der(cls, der):
        return cls(_new(_lib.otls_crl_from_der, *_bytes(der)))

    @classmethod
    def from_pem(cls, pem):
        return cls(_new(_lib.otls_crl_from_pem, *_bytes(pem)))

    @property
    def issuer(self):
        return _buffer_call(_lib.otls_crl_issuer, self._h).decode()

    @property
    def this_update(self):
        return _get(_lib.otls_crl_this_update, self._h, ctypes.c_int64)

    @property
    def next_update(self):
        """Seconds since the epoch, None if absent."""
        v, present = ctypes.c_int64(), ctypes.c_int()
        _check(_lib.otls_crl_next_update(self._h, ctypes.byref(v), ctypes.byref(present)))
        return v.value if present.value else None

    def to_der(self):
        return _buffer_call(_lib.otls_crl_to_der, self._h)


class OcspResponse(_Handle):
    _free = _lib.otls_ocsp_response_free

    @classmethod
    def from_der(cls, der):
        return cls(_new(_lib.otls_ocsp_response_from_der, *_bytes(der)))


@dataclass(frozen=True)
class RevocationResult:
    """status: REVOCATION_*; reason: RFC 5280 code or None; time: seconds
    since the epoch (revoked only)."""

    status: int
    reason: Optional[int]
    time: Optional[int]


def revocation_check(cert: Certificate, issuer: Certificate, source,
                     at: Optional[int] = None):
    """Status of `cert` from `source` (a Crl or an OcspResponse)."""
    crl = source._h if isinstance(source, Crl) else None
    ocsp = source._h if isinstance(source, OcspResponse) else None
    t = ctypes.byref(ctypes.c_int64(at)) if at is not None else None
    st, reason, when = ctypes.c_int(), ctypes.c_int(), ctypes.c_int64()
    _check(_lib.otls_revocation_check(cert._h, issuer._h, crl, ocsp, t, ctypes.byref(st),
                                      ctypes.byref(reason), ctypes.byref(when)))
    revoked = st.value == REVOCATION_REVOKED
    return RevocationResult(st.value,
                            reason.value if revoked and reason.value >= 0 else None,
                            when.value if revoked else None)


# ------------------------------------------------------------------ DTLS

class _Dtls(_ExportedAuthenticators, _Handle):
    """I/O-free DTLS connection. `now_ms`: milliseconds since the
    connection was created, from a monotonic clock."""

    _free = _lib.otls_dtls_connection_free
    _ea = "otls_dtls_connection"

    def read_datagram(self, now_ms, data):
        _check(_lib.otls_dtls_connection_read_datagram(self._h, now_ms, *_bytes(data)))

    def take_datagrams(self, now_ms):
        out = []
        while True:
            d = _opt_buffer_call(_lib.otls_dtls_connection_take_datagram, self._h, now_ms)
            if d is None:
                return out
            out.append(d)

    def handle_timeout(self, now_ms):
        _check(_lib.otls_dtls_connection_handle_timeout(self._h, now_ms))

    def next_timeout(self):
        """Deadline in milliseconds since the origin, None if no timer."""
        v, present = ctypes.c_uint64(), ctypes.c_int()
        _check(_lib.otls_dtls_connection_next_timeout(self._h, ctypes.byref(v),
                                                      ctypes.byref(present)))
        return v.value if present.value else None

    def send(self, data):
        _check(_lib.otls_dtls_connection_send(self._h, *_bytes(data)))

    def recv(self):
        """Next application datagram or None."""
        return _opt_buffer_call(_lib.otls_dtls_connection_recv, self._h)

    def close_notify(self):
        _check(_lib.otls_dtls_connection_close(self._h))

    def _flag(self, name):
        return bool(_get(getattr(_lib, "otls_dtls_connection_" + name), self._h, ctypes.c_int))

    @property
    def is_handshaking(self):
        return self._flag("is_handshaking")

    @property
    def is_established(self):
        return self._flag("is_established")

    @property
    def is_closed(self):
        return self._flag("is_closed")

    @property
    def peer_has_closed(self):
        return self._flag("peer_has_closed")

    def info(self):
        return ConnectionInfo._from(_lib.otls_dtls_connection_get_info, self._h)

    def export_keying_material(self, label, length, context=None):
        return _export(_lib.otls_dtls_connection_export_keying_material, self._h,
                       label, length, context)

    def key_update(self, request_peer=True):
        """DTLS 1.3 KeyUpdate (take the datagrams); new keys once acked."""
        _check(_lib.otls_dtls_connection_key_update(self._h, int(request_peer)))

    def take_session(self):
        """Oldest session received and not taken yet (client), or None."""
        return _take_session(_lib.otls_dtls_connection_take_session, self._h)

    # Connection IDs (RFC 9146, RFC 9147 §9)

    @property
    def connection_id_negotiated(self):
        return self._flag("connection_id_negotiated")

    @property
    def last_datagram_is_newest(self):
        """Only then may the peer's address move (RFC 9146 §6)."""
        return self._flag("last_datagram_is_newest")

    @property
    def peer_connection_id(self):
        """ID put in the records sent (possibly b''), or None."""
        return _opt_buffer_call(_lib.otls_dtls_connection_peer_connection_id, self._h)

    @property
    def local_connection_ids(self):
        """This side's IDs (routing table keys)."""
        n = _get(_lib.otls_dtls_connection_local_connection_id_count, self._h,
                 ctypes.c_size_t)
        return [_buffer_call(_lib.otls_dtls_connection_local_connection_id, self._h, i)
                for i in range(n)]

    @property
    def spare_peer_connection_ids(self):
        return _get(_lib.otls_dtls_connection_spare_peer_connection_ids, self._h,
                    ctypes.c_size_t)

    def use_spare_connection_id(self):
        """Switches to the peer's next spare ID; False if none is left."""
        return bool(_get(_lib.otls_dtls_connection_use_spare_connection_id, self._h,
                         ctypes.c_int))

    def take_connection_id_request(self):
        """IDs requested by the peer and not served (0: none)."""
        return _get(_lib.otls_dtls_connection_take_connection_id_request, self._h,
                    ctypes.c_size_t)

    def send_new_connection_ids(self, count, usage=CONNECTION_ID_SPARE):
        """DTLS 1.3: announces `count` new IDs (then take the datagrams)."""
        _check(_lib.otls_dtls_connection_send_new_connection_ids(self._h, count, usage))

    def request_connection_ids(self, count):
        """DTLS 1.3: asks the peer for `count` spare IDs."""
        _check(_lib.otls_dtls_connection_request_connection_ids(self._h, count))


class DtlsClientConnection(_Dtls):
    def __init__(self, config: ClientConfig, server_name: str, hardened_dtls12=False,
                 session: Optional[Session] = None):
        """`session`: resume it (DTLS 1.3; spent by the call)."""
        self._config = config
        if session is not None:
            ptr = _new(_lib.otls_dtls_client_connection_resume, config._h,
                       _cstr(server_name), session._h)
        else:
            fn = (_lib.otls_dtls_client_connection_new_hardened_dtls12 if hardened_dtls12
                  else _lib.otls_dtls_client_connection_new)
            ptr = _new(fn, config._h, _cstr(server_name))
        super().__init__(ptr)


class DtlsServerConnection(_Dtls):
    def __init__(self, config: ServerConfig, peer_address: Optional[str] = None):
        """`peer_address` ('192.0.2.1:5684', '[2001:db8::1]:5684'): binds
        the DTLS 1.2 cookie to the client's address."""
        self._config = config
        if peer_address is None:
            ptr = _new(_lib.otls_dtls_server_connection_new, config._h)
        else:
            ptr = _new(_lib.otls_dtls_server_connection_new_for_peer, config._h,
                       _cstr(peer_address))
        super().__init__(ptr)

    @property
    def server_name(self):
        return _buffer_call(_lib.otls_dtls_connection_server_name, self._h).decode()


# ------------------------------------------------------------------ QUIC

class QuicKeys(_Handle):
    """Traffic secrets of one level. The secret properties return Python
    bytes copies (the library wipes its own copy)."""

    _free = _lib.otls_quic_keys_free

    @property
    def level(self):
        return _get(_lib.otls_quic_keys_level, self._h, ctypes.c_int)

    @property
    def cipher_suite(self):
        return _get(_lib.otls_quic_keys_cipher_suite, self._h, ctypes.c_uint16)

    @property
    def write_secret(self):
        return _opt_buffer_call(_lib.otls_quic_keys_write_secret, self._h)

    @property
    def read_secret(self):
        return _opt_buffer_call(_lib.otls_quic_keys_read_secret, self._h)


class _Quic(_ExportedAuthenticators, _Handle):
    """TLS for an external QUIC stack (RFC 9001)."""

    _free = _lib.otls_quic_tls_free
    _ea = "otls_quic_tls"

    def read_handshake(self, level, data):
        _check(_lib.otls_quic_tls_read_handshake(self._h, level, *_bytes(data)))

    def write_handshake(self):
        """(LEVEL_*, bytes) or None when nothing is pending."""
        lvl = ctypes.c_int()
        d = _opt_buffer_call(_lib.otls_quic_tls_write_handshake, self._h, ctypes.byref(lvl))
        return None if d is None else (lvl.value, d)

    def keys(self, level):
        out = ctypes.c_void_p()
        _check(_lib.otls_quic_tls_keys(self._h, level, ctypes.byref(out)))
        return QuicKeys(out.value) if out.value else None

    @property
    def local_transport_parameters(self):
        return _buffer_call(_lib.otls_quic_tls_local_transport_parameters, self._h)

    @property
    def peer_transport_parameters(self):
        return _opt_buffer_call(_lib.otls_quic_tls_peer_transport_parameters, self._h)

    @property
    def crypto_error_code(self):
        v, present = ctypes.c_uint64(), ctypes.c_int()
        _check(_lib.otls_quic_tls_crypto_error_code(self._h, ctypes.byref(v),
                                                    ctypes.byref(present)))
        return v.value if present.value else None

    @property
    def is_handshaking(self):
        return bool(_get(_lib.otls_quic_tls_is_handshaking, self._h, ctypes.c_int))

    def info(self):
        return ConnectionInfo._from(_lib.otls_quic_tls_get_info, self._h)

    def export_keying_material(self, label, length, context=None):
        return _export(_lib.otls_quic_tls_export_keying_material, self._h,
                       label, length, context)

    def take_session(self):
        """Oldest session received (client, after the handshake), or None."""
        return _take_session(_lib.otls_quic_tls_take_session, self._h)


class QuicTlsClient(_Quic):
    def __init__(self, config: ClientConfig, server_name: str, transport_parameters,
                 session: Optional[Session] = None):
        """`session`: resume it (spent by the call); with early data enabled
        and allowed, keys(LEVEL_ZERO_RTT) gives the 0-RTT write secret."""
        self._config = config
        if session is None:
            ptr = _new(_lib.otls_quic_tls_client_new, config._h,
                       _cstr(server_name), *_bytes(transport_parameters))
        else:
            ptr = _new(_lib.otls_quic_tls_client_resume, config._h, _cstr(server_name),
                       *_bytes(transport_parameters), session._h)
        super().__init__(ptr)


def _responder_callback(responder):
    """C responder calling `responder(client) -> bytes or None`;
    exceptions refuse the parameters (and are printed)."""
    def call(_user, client, client_len, out, out_cap, out_len):
        try:
            answer = responder(ctypes.string_at(client, client_len) if client_len else b"")
            if answer is None:
                return 1
            answer = bytes(answer)
            if len(answer) > out_cap:
                return 1
            ctypes.memmove(out, answer, len(answer))
            out_len[0] = len(answer)
            return 0
        except Exception:  # noqa: BLE001 - never unwind into C
            import traceback
            traceback.print_exc()
            return 1
    return _TP_CB(call)


class QuicTlsServer(_Quic):
    def __init__(self, config: ServerConfig, transport_parameters=None,
                 responder: Optional[Callable[[bytes], Optional[bytes]]] = None,
                 zero_rtt_context=b""):
        """Fixed `transport_parameters`, or `responder(client_parameters)`
        returning the server's (None refuses them: handshake failure,
        CRYPTO_ERROR 0x12f), with `zero_rtt_context` remembered by tickets
        (0-RTT accepted only with the same context)."""
        self._config = config
        if responder is None:
            ptr = _new(_lib.otls_quic_tls_server_new, config._h,
                       *_bytes(transport_parameters or b""))
            self._responder = None
        else:
            self._responder = _responder_callback(responder)
            ptr = _new(_lib.otls_quic_tls_server_new_with_responder, config._h,
                       *_bytes(zero_rtt_context), self._responder, None)
        super().__init__(ptr)

    @property
    def server_name(self):
        return _buffer_call(_lib.otls_quic_tls_server_name, self._h).decode()


# ------------------------------- TLS extensions (decisions.md §1.35)

def exported_authenticator_request_server_name(request):
    """Host name named by an exported authenticator request, or None."""
    return _opt_buffer_call(_lib.otls_exported_authenticator_request_server_name,
                            *_bytes(request))


def exported_authenticator_context(authenticator):
    """certificate_request_context of an authenticator (to find its
    request), or None for an empty (declining) one."""
    return _opt_buffer_call(_lib.otls_exported_authenticator_context,
                            *_bytes(authenticator))


def delegated_credential_issue(identity: Identity, credential_key: "PublicKey",
                               role=DELEGATION_SERVER, lifetime_seconds=3600):
    """Delegated credential (RFC 9345, bytes) for `credential_key`, signed by
    `identity`'s certificate key (which needs the DelegationUsage
    extension), valid from now for at most 7 days."""
    return _buffer_call(_lib.otls_delegated_credential_issue, identity._h,
                        credential_key._h, role, lifetime_seconds)


def dtls_datagram_connection_id(datagram, cid_length):
    """Connection ID of the first record of `datagram` (routing), or None."""
    return _opt_buffer_call(_lib.otls_dtls_datagram_connection_id, *_bytes(datagram),
                            cid_length)
