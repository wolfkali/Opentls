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
import os
from dataclasses import dataclass
from typing import Optional, Sequence, Tuple

__all__ = [
    "OpenTLSError", "version", "Certificate", "TrustStore", "Identity",
    "ClientConfig", "ServerConfig", "ClientConnection", "ServerConnection",
    "ConnectionInfo", "TlsStream",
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
    "otls_certificate_to_pem": (_I, [_P, _PP]),
    "otls_certificate_to_der": (_I, [_P, _PP]),
    "otls_certificate_subject": (_I, [_P, _PP]),
    "otls_certificate_issuer": (_I, [_P, _PP]),
    "otls_certificate_serial_hex": (_I, [_P, _PP]),
    "otls_certificate_not_before": (_I, [_P, ctypes.POINTER(ctypes.c_int64)]),
    "otls_certificate_not_after": (_I, [_P, ctypes.POINTER(ctypes.c_int64)]),
    "otls_certificate_free": (None, [_P]),
    # trust stores
    "otls_trust_store_new": (_I, [_PP]),
    "otls_trust_store_from_pem_file": (_I, [_B, _PP]),
    "otls_trust_store_add_pem": (_I, [_P, _B, _S, ctypes.POINTER(_S)]),
    "otls_trust_store_add_certificate": (_I, [_P, _P]),
    "otls_trust_store_len": (_I, [_P, ctypes.POINTER(_S)]),
    "otls_trust_store_free": (None, [_P]),
    # identities
    "otls_identity_from_pem": (_I, [_B, _S, _B, _S, _PP]),
    "otls_identity_from_pem_with_password": (_I, [_B, _S, _B, _S, _B, _S, _PP]),
    "otls_identity_free": (None, [_P]),
    # configurations
    "otls_client_config_builder_new": (_I, [_PP]),
    "otls_client_config_builder_set_trust_store": (_I, [_P, _P]),
    "otls_client_config_builder_add_alpn": (_I, [_P, _B, _S]),
    "otls_client_config_builder_set_versions": (_I, [_P, _I]),
    "otls_client_config_builder_set_identity": (_I, [_P, _P]),
    "otls_client_config_builder_request_ocsp_stapling": (_I, [_P]),
    "otls_client_config_builder_set_security_profile": (_I, [_P, _I]),
    "otls_client_config_builder_build": (_I, [_P, _PP]),
    "otls_client_config_builder_free": (None, [_P]),
    "otls_client_config_free": (None, [_P]),
    "otls_server_config_builder_new": (_I, [_P, _PP]),
    "otls_server_config_builder_add_alpn": (_I, [_P, _B, _S]),
    "otls_server_config_builder_set_versions": (_I, [_P, _I]),
    "otls_server_config_builder_set_client_auth": (_I, [_P, _I, _P]),
    "otls_server_config_builder_set_session_tickets": (_I, [_P, _I]),
    "otls_server_config_builder_set_security_profile": (_I, [_P, _I]),
    "otls_server_config_builder_build": (_I, [_P, _PP]),
    "otls_server_config_builder_free": (None, [_P]),
    "otls_server_config_free": (None, [_P]),
    # connections
    "otls_client_connection_new": (_I, [_P, _B, _PP]),
    "otls_server_connection_new": (_I, [_P, _PP]),
    "otls_connection_read_tls": (_I, [_P, _B, _S, ctypes.POINTER(_S)]),
    "otls_connection_process": (_I, [_P]),
    "otls_connection_take_tls": (_I, [_P, _PP]),
    "otls_connection_send": (_I, [_P, _B, _S]),
    "otls_connection_recv": (_I, [_P, ctypes.c_void_p, _S, ctypes.POINTER(_S)]),
    "otls_connection_close": (_I, [_P]),
    "otls_connection_is_handshaking": (_I, [_P, ctypes.POINTER(_I)]),
    "otls_connection_wants_write": (_I, [_P, ctypes.POINTER(_I)]),
    "otls_connection_pending_plaintext": (_I, [_P, ctypes.POINTER(_S)]),
    "otls_connection_peer_has_closed": (_I, [_P, ctypes.POINTER(_I)]),
    "otls_connection_server_name": (_I, [_P, _PP]),
    "otls_connection_get_info": (_I, [_P, _PP]),
    "otls_connection_free": (None, [_P]),
    # streams
    "otls_stream_connect_fd": (_I, [_P, _B, _I, _PP]),
    "otls_stream_accept_fd": (_I, [_P, _I, _PP]),
    "otls_stream_read": (_I, [_P, ctypes.c_void_p, _S, ctypes.POINTER(_S)]),
    "otls_stream_write": (_I, [_P, _B, _S]),
    "otls_stream_shutdown": (_I, [_P]),
    "otls_stream_get_info": (_I, [_P, _PP]),
    "otls_stream_free": (None, [_P]),
    # diagnostics
    "otls_connection_info_is_handshake_complete": (_I, [_P, ctypes.POINTER(_I)]),
    "otls_connection_info_protocol_version": (_I, [_P, ctypes.POINTER(ctypes.c_uint16)]),
    "otls_connection_info_cipher_suite": (_I, [_P, ctypes.POINTER(ctypes.c_uint16)]),
    "otls_connection_info_key_exchange_group": (_I, [_P, ctypes.POINTER(ctypes.c_uint16)]),
    "otls_connection_info_is_post_quantum": (_I, [_P, ctypes.POINTER(_I)]),
    "otls_connection_info_peer_signature_is_post_quantum": (_I, [_P, ctypes.POINTER(_I)]),
    "otls_connection_info_is_resumed": (_I, [_P, ctypes.POINTER(_I)]),
    "otls_connection_info_early_data_status": (_I, [_P, ctypes.POINTER(_I)]),
    "otls_connection_info_ech_status": (_I, [_P, ctypes.POINTER(_I)]),
    "otls_connection_info_security_profile": (_I, [_P, ctypes.POINTER(_I)]),
    "otls_connection_info_peer_identity": (_I, [_P, ctypes.POINTER(_I)]),
    "otls_connection_info_alpn_protocol": (_I, [_P, _PP]),
    "otls_connection_info_peer_certificate_count": (_I, [_P, ctypes.POINTER(_S)]),
    "otls_connection_info_peer_certificate": (_I, [_P, _S, _PP]),
    "otls_connection_info_peer_raw_public_key": (_I, [_P, _PP]),
    "otls_connection_info_free": (None, [_P]),
}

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
    """Input buffer: (pointer argument, length)."""
    data = bytes(data)
    return data, len(data)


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
        self._ptr = ptr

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


class TrustStore(_Handle):
    """Set of trust anchors."""

    _free = _lib.otls_trust_store_free

    def __init__(self, ptr=None):
        super().__init__(ptr or _new(_lib.otls_trust_store_new))

    @classmethod
    def from_pem_file(cls, path):
        return cls(_new(_lib.otls_trust_store_from_pem_file, os.fsencode(path)))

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


class ClientConfig(_Handle):
    """Client configuration (immutable, shareable)."""

    _free = _lib.otls_client_config_free

    def __init__(self, trust_store: TrustStore, alpn: Sequence[bytes] = (),
                 versions: int = VERSIONS_TLS13, identity: Optional[Identity] = None,
                 security_profile: int = PROFILE_STANDARD, ocsp_stapling: bool = False):
        b = _new(_lib.otls_client_config_builder_new)
        try:
            _check(_lib.otls_client_config_builder_set_trust_store(b, trust_store._h))
            for p in alpn:
                _check(_lib.otls_client_config_builder_add_alpn(b, *_bytes(p)))
            _check(_lib.otls_client_config_builder_set_versions(b, versions))
            _check(_lib.otls_client_config_builder_set_security_profile(b, security_profile))
            if identity is not None:
                _check(_lib.otls_client_config_builder_set_identity(b, identity._h))
            if ocsp_stapling:
                _check(_lib.otls_client_config_builder_request_ocsp_stapling(b))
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
                 security_profile: int = PROFILE_STANDARD):
        b = _new(_lib.otls_server_config_builder_new, identity._h)
        try:
            for p in alpn:
                _check(_lib.otls_server_config_builder_add_alpn(b, *_bytes(p)))
            _check(_lib.otls_server_config_builder_set_versions(b, versions))
            _check(_lib.otls_server_config_builder_set_security_profile(b, security_profile))
            if client_auth is not None:
                mode, store = client_auth
                _check(_lib.otls_server_config_builder_set_client_auth(b, mode, store._h))
            _check(_lib.otls_server_config_builder_set_session_tickets(b, int(session_tickets)))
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
        info = out.value
        try:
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
        finally:
            _lib.otls_connection_info_free(info)


class _Connection(_Handle):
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


class ClientConnection(_Connection):
    def __init__(self, config: ClientConfig, server_name: str):
        super().__init__(_new(_lib.otls_client_connection_new, config._h,
                              server_name.encode()))


class ServerConnection(_Connection):
    def __init__(self, config: ServerConfig):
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
    def connect(cls, config: ClientConfig, server_name: str, fd: int):
        return cls(_new(_lib.otls_stream_connect_fd, config._h, server_name.encode(), fd))

    @classmethod
    def accept(cls, config: ServerConfig, fd: int):
        return cls(_new(_lib.otls_stream_accept_fd, config._h, fd))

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
