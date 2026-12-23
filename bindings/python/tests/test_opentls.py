"""Tests of the ctypes binding (scripts/opentls-ffi-tests.sh): run with
`python3 -I`, OPENTLS_LIBRARY pointing to libopentls.so.0,
OPENTLS_TEST_PKI to the test PKI directory and PYTHONPATH to
bindings/python."""

import os
import socket
import sys
import threading
import unittest

# `python3 -I` ignores PYTHONPATH: add it explicitly.
sys.path.insert(0, os.environ.get("PYTHONPATH", os.path.join(
    os.path.dirname(os.path.abspath(__file__)), os.pardir)))

import opentls  # noqa: E402

PKI = os.environ["OPENTLS_TEST_PKI"]


def read(name):
    with open(os.path.join(PKI, name), "rb") as f:
        return f.read()


def store(name="ca.pem"):
    s = opentls.TrustStore()
    assert s.add_pem(read(name)) == 1
    return s


def server_identity():
    return opentls.Identity.from_pem(read("server.pem"), read("server.key"))


def pump(a, b):
    """Shuttles bytes until nothing moves."""
    for _ in range(64):
        ab = a.take_tls()
        if ab:
            b.feed(ab)
        ba = b.take_tls()
        if ba:
            a.feed(ba)
        if not ab and not ba:
            return


class Basics(unittest.TestCase):
    def test_version(self):
        self.assertTrue(opentls.version().startswith("OpenTLS "))

    def test_certificate(self):
        c = opentls.Certificate.from_pem(read("server.pem"))
        self.assertIn("server.example", c.subject)
        self.assertIn("OpenTLS FFI Test CA", c.issuer)
        self.assertEqual(c.serial_hex, "02")
        self.assertLess(c.not_before, c.not_after)
        self.assertEqual(c.to_pem().encode(), read("server.pem"))
        self.assertEqual(opentls.Certificate.from_der(c.to_der()).subject, c.subject)
        c.close()
        with self.assertRaises(ValueError):
            c.subject

    def test_bad_pem(self):
        with self.assertRaises(opentls.OpenTLSError) as e:
            opentls.Certificate.from_pem(b"-----BEGIN CERTIFICATE-----\nAAAA\n")
        self.assertNotEqual(e.exception.status, opentls.OK)
        self.assertTrue(e.exception.message)

    def test_trust_store(self):
        s = opentls.TrustStore.from_pem_file(os.path.join(PKI, "ca.pem"))
        self.assertEqual(len(s), 1)
        s.add_certificate(opentls.Certificate.from_pem(read("other-ca.pem")))
        self.assertEqual(len(s), 2)
        with self.assertRaises(opentls.OpenTLSError):
            opentls.TrustStore.from_pem_file("/nonexistent/bundle.pem")

    def test_identity_passwords(self):
        pw = read("password.txt")
        opentls.Identity.from_pem(read("server.pem"), read("server-enc.key"), pw)
        with self.assertRaises(opentls.OpenTLSError) as e:
            opentls.Identity.from_pem(read("server.pem"), read("server-enc.key"), b"wrong")
        self.assertEqual(e.exception.status, opentls.ERR_DECRYPTION)
        with self.assertRaises(opentls.OpenTLSError):
            opentls.Identity.from_pem(read("server.pem"), read("client.key"))

    def test_config_errors(self):
        with self.assertRaises(opentls.OpenTLSError) as e:
            opentls.ClientConfig(store(), security_profile=42)
        self.assertEqual(e.exception.status, opentls.ERR_INVALID_INPUT)
        with self.assertRaises(opentls.OpenTLSError) as e:
            opentls.ClientConfig(store(), alpn=[b""])
        self.assertEqual(e.exception.status, opentls.ERR_INVALID_INPUT)
        with self.assertRaises(opentls.OpenTLSError) as e:
            opentls.ClientConfig(store(), security_profile=opentls.PROFILE_SOVEREIGN_PQC,
                                 versions=opentls.VERSIONS_TLS13_AND_HARDENED_TLS12)
        self.assertEqual(e.exception.status, opentls.ERR_CONFIG)


class Loopback(unittest.TestCase):
    def test_handshake_data_and_info(self):
        client_id = opentls.Identity.from_pem(read("client.pem"), read("client.key"))
        cc = opentls.ClientConfig(store(), alpn=[b"h2", b"http/1.1"], identity=client_id,
                                  security_profile=opentls.PROFILE_POST_QUANTUM_HYBRID)
        sc = opentls.ServerConfig(server_identity(), alpn=[b"http/1.1"],
                                  client_auth=(opentls.CLIENT_AUTH_REQUIRED, store()))
        cl = opentls.ClientConnection(cc, "server.example")
        sv = opentls.ServerConnection(sc)
        self.assertTrue(cl.is_handshaking)
        pump(cl, sv)
        self.assertFalse(cl.is_handshaking)
        self.assertFalse(sv.is_handshaking)
        info = cl.info()
        self.assertTrue(info.is_handshake_complete)
        self.assertEqual(info.protocol_version, 0x0304)
        self.assertTrue(info.is_post_quantum)
        self.assertEqual(info.alpn_protocol, b"http/1.1")
        self.assertEqual(info.security_profile, opentls.PROFILE_POST_QUANTUM_HYBRID)
        self.assertEqual(info.peer_identity, opentls.PEER_CERTIFICATES)
        self.assertIn("server.example", info.peer_certificates[0].subject)
        self.assertEqual(sv.info().peer_identity, opentls.PEER_CERTIFICATES)
        self.assertEqual(sv.server_name, "server.example")

        cl.send(b"ping")
        pump(cl, sv)
        self.assertEqual(sv.pending_plaintext, 4)
        self.assertEqual(sv.recv(), b"ping")
        sv.send(b"pong")
        pump(cl, sv)
        self.assertEqual(cl.recv(), b"pong")
        cl.close_notify()
        pump(cl, sv)
        self.assertTrue(sv.peer_has_closed)

    def test_unknown_issuer(self):
        cc = opentls.ClientConfig(store("other-ca.pem"))
        sc = opentls.ServerConfig(server_identity())
        cl = opentls.ClientConnection(cc, "server.example")
        sv = opentls.ServerConnection(sc)
        with self.assertRaises(opentls.OpenTLSError) as e:
            pump(cl, sv)
        self.assertEqual(e.exception.status, opentls.ERR_CERTIFICATE)
        self.assertEqual(e.exception.certificate_reason, opentls.CERT_UNKNOWN_ISSUER)

    def test_name_mismatch(self):
        cl = opentls.ClientConnection(opentls.ClientConfig(store()), "other.example")
        sv = opentls.ServerConnection(opentls.ServerConfig(server_identity()))
        with self.assertRaises(opentls.OpenTLSError) as e:
            pump(cl, sv)
        self.assertEqual(e.exception.certificate_reason, opentls.CERT_NAME_MISMATCH)


class Stream(unittest.TestCase):
    def test_socketpair(self):
        a, b = socket.socketpair()
        sc = opentls.ServerConfig(server_identity())
        errors = []

        def serve():
            try:
                with opentls.TlsStream.accept(sc, b.fileno()) as s:
                    s.write(s.read())
                    self.assertEqual(s.read(), b"")
                    s.shutdown()
            except Exception as e:  # reported by the main thread
                errors.append(e)

        t = threading.Thread(target=serve)
        t.start()
        cc = opentls.ClientConfig(store())
        with opentls.TlsStream.connect(cc, "server.example", a.fileno()) as s:
            self.assertTrue(s.info().is_post_quantum)
            s.write(b"hello")
            self.assertEqual(s.read(), b"hello")
            s.shutdown()
            self.assertEqual(s.read(), b"")
        t.join()
        self.assertEqual(errors, [])
        # The sockets are still open and owned by Python.
        a.close()
        b.close()


if __name__ == "__main__":
    unittest.main(verbosity=1)
