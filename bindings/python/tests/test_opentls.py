"""Tests of the ctypes binding (scripts/opentls-ffi-tests.sh): run with
`python3 -I`, OPENTLS_LIBRARY pointing to libopentls.so.0,
OPENTLS_TEST_PKI to the test PKI directory and PYTHONPATH to
bindings/python."""

import ctypes
import gc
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
        # Zero copy: received into the input buffer, plaintext lent.
        cl.send(b"in place")
        wire = cl.take_tls()
        self.assertEqual(sv.read_tls_in_place(wire), len(wire))
        sv.process()
        self.assertEqual(sv.peek_plaintext(), b"in place")
        sv.consume_plaintext(3)
        self.assertEqual(sv.peek_plaintext(), b"place")
        sv.consume_plaintext(5)
        self.assertEqual(sv.peek_plaintext(), b"")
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


class KeysAndSealing(unittest.TestCase):
    def test_sign_verify(self):
        for profile in (opentls.PROFILE_STANDARD, opentls.PROFILE_POST_QUANTUM_HYBRID):
            k = opentls.KeyPair.generate(profile)
            self.assertEqual(k.profile, profile)
            sig = k.sign(b"msg")
            self.assertEqual(opentls.envelope_kind(sig), opentls.ENVELOPE_SIGNATURE)
            pk = opentls.PublicKey.from_pem(k.public_key().to_pem())
            pk.verify(b"msg", sig)
            with self.assertRaises(opentls.OpenTLSError) as e:
                pk.verify(b"other", sig)
            self.assertEqual(e.exception.status, opentls.ERR_BAD_SIGNATURE)
            with self.assertRaises(opentls.OpenTLSError) as e:
                pk.verify(b"msg", b"junk")
            self.assertEqual(e.exception.status, opentls.ERR_INVALID_INPUT)
            enc = k.to_encrypted_pkcs8_pem(b"pw")
            k2 = opentls.KeyPair.from_pem(enc.encode(), b"pw")
            pk.verify(b"x", k2.sign(b"x"))
            with self.assertRaises(opentls.OpenTLSError) as e:
                opentls.KeyPair.from_pem(enc.encode(), b"bad")
            self.assertEqual(e.exception.status, opentls.ERR_DECRYPTION)

    def test_verify_many(self):
        ed = bytes.fromhex("302e020100300506032b657004220420") + bytes([5]) * 32
        keys = [opentls.KeyPair.from_pkcs8_der(ed),
                opentls.KeyPair.generate(opentls.PROFILE_POST_QUANTUM_HYBRID),
                opentls.KeyPair.generate(opentls.PROFILE_STANDARD)]
        pks = [k.public_key() for k in keys]
        msgs = [bytes([i]) * (i + 1) for i in range(12)]
        items = [(pks[i % 3], m, keys[i % 3].sign(m)) for i, m in enumerate(msgs)]
        self.assertEqual(opentls.verify_many(items), [opentls.OK] * 12)
        self.assertEqual(opentls.verify_many([]), [])
        for bad in range(12):
            it = list(items)
            it[bad] = (it[bad][0], b"other", it[bad][2])
            want = [opentls.OK] * 12
            want[bad] = opentls.ERR_BAD_SIGNATURE
            self.assertEqual(opentls.verify_many(it), want)
        it = list(items)
        it[3] = (it[3][0], it[3][1], b"junk")
        it[4] = (pks[0], it[4][1], it[4][2])
        v = opentls.verify_many(it)
        self.assertEqual(v[3], opentls.ERR_INVALID_INPUT)
        self.assertEqual(v[4], opentls.ERR_BAD_SIGNATURE)
        with self.assertRaises(TypeError):
            opentls.verify_many([(b"not a key", b"m", items[0][2])])

    def test_identity_pkcs12(self):
        chain = opentls.CertificateChain.from_pem(read("server.pem"))
        key = opentls.KeyPair.from_pem(read("server.key"))
        ident = opentls.Identity.from_key_pair(chain, key)
        p12 = ident.to_pkcs12(b"pw")
        again = opentls.Identity.from_pkcs12(p12, b"pw")
        sig = again.sign(b"data")
        cert = chain.certificates[0]
        cert.verify(b"data", sig)
        cert.public_key().verify(b"data", sig)
        self.assertIn("ENCRYPTED PRIVATE KEY", ident.to_encrypted_pkcs8_pem(b"pw"))
        self.assertEqual(cert.subject_alt_names, [(opentls.SAN_DNS, "server.example")])

    def test_sealing(self):
        k = opentls.SealingKey()
        self.assertEqual(len(k.id), 8)
        env = k.seal(b"secret", b"aad")
        self.assertEqual(opentls.envelope_kind(env), opentls.ENVELOPE_SEALED)
        self.assertEqual(k.open(env, b"aad"), b"secret")
        for args in ((env, b"AAD"), (env[:-1] + bytes([env[-1] ^ 1]), b"aad")):
            with self.assertRaises(opentls.OpenTLSError) as e:
                k.open(*args)
            self.assertEqual(e.exception.status, opentls.ERR_DECRYPTION)
        k2 = opentls.SealingKey.from_protected(k.to_protected(b"pw"), b"pw")
        self.assertEqual(k2.open(env, b"aad"), b"secret")
        d1 = opentls.SealingKey.derive(b"pw", b"s" * 16)
        d2 = opentls.SealingKey.derive(b"pw", b"s" * 16)
        self.assertEqual(d1.id, d2.id)

    def test_batch(self):
        import hashlib
        keys = [opentls.AeadKey(opentls.AEAD_AES_128_GCM, b"k" * 16),
                opentls.AeadKey(opentls.AEAD_AES_256_GCM, b"k" * 32),
                opentls.AeadKey(opentls.AEAD_CHACHA20_POLY1305, b"c" * 32)]
        pts = [bytes([i]) * (i * 41) for i in range(19)]
        entries = [(keys[i % 3], bytes([i]) * 12, b"hdr", pts[i]) for i in range(19)]
        sealed = opentls.seal_many(entries)
        # Same bytes as a batch of one.
        for e, s in zip(entries, sealed):
            self.assertEqual(opentls.seal_many([e])[0], s)
        opens = [(e[0], e[1], e[2], ct, tag) for e, (ct, tag) in zip(entries, sealed)]
        bad_ct, bad_tag = opens[5][3], bytearray(opens[5][4])
        bad_tag[3] ^= 1
        opens[5] = opens[5][:4] + (bytes(bad_tag),)
        res = opentls.open_many(opens)
        for i, r in enumerate(res):
            if i == 5:
                self.assertIsInstance(r, opentls.OpenTLSError)
                self.assertEqual(r.status, opentls.ERR_DECRYPTION)
            else:
                self.assertEqual(r, pts[i])
        self.assertNotEqual(bad_ct, pts[5])
        with self.assertRaises(opentls.OpenTLSError) as e:
            opentls.AeadKey(opentls.AEAD_AES_256_GCM, b"short")
        self.assertEqual(e.exception.status, opentls.ERR_INVALID_INPUT)
        msgs = [bytes([i]) * (i * 50) for i in range(20)]
        for alg, h in ((opentls.HASH_SHA256, hashlib.sha256),
                       (opentls.HASH_SHA512, hashlib.sha512),
                       (opentls.HASH_SHA3_256, hashlib.sha3_256)):
            self.assertEqual(opentls.hash_many(alg, msgs), [h(m).digest() for m in msgs])
        self.assertEqual(opentls.hash_many(opentls.HASH_SHAKE128, msgs, 100),
                         [hashlib.shake_128(m).digest(100) for m in msgs])

    def test_password_hash(self):
        h = opentls.password_hash(b"hunter22")
        self.assertEqual(opentls.envelope_kind(h), opentls.ENVELOPE_PASSWORD_HASH)
        self.assertTrue(opentls.password_verify(h, b"hunter22"))
        self.assertFalse(opentls.password_verify(h, b"hunter23"))

    def test_names(self):
        self.assertEqual(opentls.protocol_version_name(0x0304), "TLSv1.3")
        self.assertEqual(opentls.cipher_suite_name(0x1301), "TLS_AES_128_GCM_SHA256")
        self.assertEqual(opentls.key_exchange_group_name(0x11EC), "X25519MLKEM768")


class Pki(unittest.TestCase):
    def test_chain_verify(self):
        chain = opentls.CertificateChain.from_pem(read("server.pem"))
        v = chain.verify(store(), opentls.PURPOSE_SERVER, "server.example")
        self.assertEqual(len(v.certificates), 2)
        with self.assertRaises(opentls.OpenTLSError) as e:
            chain.verify(store(), opentls.PURPOSE_SERVER, "other.example")
        self.assertEqual(e.exception.certificate_reason, opentls.CERT_NAME_MISMATCH)
        with self.assertRaises(opentls.OpenTLSError) as e:
            chain.verify(store("other-ca.pem"))
        self.assertEqual(e.exception.certificate_reason, opentls.CERT_UNKNOWN_ISSUER)

    def test_csr(self):
        key = opentls.KeyPair.generate()
        req = (opentls.CsrBuilder().common_name("api.example").dns_name("api.example")
               .ip_address("192.0.2.7").build(key))
        req.verify_signature()
        again = opentls.CertificateRequest.from_der(req.to_der())
        self.assertIn("api.example", again.subject)
        self.assertEqual(again.subject_alt_names,
                         [(opentls.SAN_DNS, "api.example"), (opentls.SAN_IP, "192.0.2.7")])

    def test_revocation(self):
        ca = opentls.Certificate.from_pem(read("ca.pem"))
        crl = opentls.Crl.from_der(read("crl.der"))
        self.assertIsNotNone(crl.next_update)
        server = opentls.Certificate.from_pem(read("server.pem"))
        client = opentls.Certificate.from_pem(read("client.pem"))
        self.assertEqual(opentls.revocation_check(server, ca, crl).status,
                         opentls.REVOCATION_GOOD)
        r = opentls.revocation_check(client, ca, crl)
        self.assertEqual((r.status, r.reason), (opentls.REVOCATION_REVOKED, 1))
        ocsp = opentls.OcspResponse.from_der(read("ocsp-server.der"))
        self.assertEqual(opentls.revocation_check(server, ca, ocsp).status,
                         opentls.REVOCATION_GOOD)


class DatagramsAndQuic(unittest.TestCase):
    def test_dtls_audit_and_shared_store(self):
        seen = []
        shared = opentls.SharedTrustStore(store("other-ca.pem"))
        cc = opentls.ClientConfig(shared, alpn=[b"coap"], audit_hook=seen.append)
        sc = opentls.ServerConfig(server_identity(), alpn=[b"coap"])

        def run():
            c = opentls.DtlsClientConnection(cc, "server.example")
            s = opentls.DtlsServerConnection(sc)
            err = None
            for _ in range(64):
                moved = False
                for d in c.take_datagrams(0):
                    moved = True
                    try:
                        s.read_datagram(0, d)
                    except opentls.OpenTLSError:
                        pass  # the server sees the client's alert
                for d in s.take_datagrams(0):
                    moved = True
                    try:
                        c.read_datagram(0, d)
                    except opentls.OpenTLSError as e:
                        err = err or e
                if not moved:
                    break
            return c, s, err

        _, _, err = run()
        self.assertEqual(err.status, opentls.ERR_CERTIFICATE)
        shared.replace(store())
        c, s, err = run()
        self.assertIsNone(err)
        self.assertTrue(c.is_established and s.is_established)
        self.assertEqual(s.server_name, "server.example")
        self.assertEqual(opentls.protocol_version_name(c.info().protocol_version), "DTLSv1.3")
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0].alpn_protocol, b"coap")
        c.send(b"ping")
        for d in c.take_datagrams(5):
            s.read_datagram(5, d)
        self.assertEqual(s.recv(), b"ping")
        self.assertIsNone(s.recv())

    def test_quic(self):
        cc = opentls.ClientConfig(store(), alpn=[b"h3"])
        sc = opentls.ServerConfig(server_identity(), alpn=[b"h3"])
        c = opentls.QuicTlsClient(cc, "server.example", b"\x01")
        s = opentls.QuicTlsServer(sc, b"\x02")
        keys = {"c": [], "s": []}
        for _ in range(32):
            moved = False
            while (m := c.write_handshake()) is not None:
                moved = True
                s.read_handshake(*m)
            while (m := s.write_handshake()) is not None:
                moved = True
                c.read_handshake(*m)
            for side, q in (("c", c), ("s", s)):
                for lvl in (opentls.LEVEL_INITIAL, opentls.LEVEL_HANDSHAKE,
                            opentls.LEVEL_ONE_RTT):
                    k = q.keys(lvl)
                    if k is not None:
                        keys[side].append(k)
            if not moved:
                break
        self.assertFalse(c.is_handshaking or s.is_handshaking)
        self.assertEqual(c.peer_transport_parameters, b"\x02")
        self.assertEqual(s.server_name, "server.example")
        def secret(side, write):
            found = [k.write_secret if write else k.read_secret
                     for k in keys[side] if k.level == opentls.LEVEL_ONE_RTT]
            found = [f for f in found if f is not None]
            self.assertEqual(len(found), 1)
            return found[0]
        self.assertEqual(secret("c", True), secret("s", False))
        self.assertEqual(secret("s", True), secret("c", False))
        self.assertIsNone(c.crypto_error_code)


class BindingSafety(unittest.TestCase):
    """Regressions of the binding's memory safety (each case used to crash
    the interpreter or silently change the request)."""

    def test_audit_hook_outlives_config(self):
        # The configurations (and their Python objects) are dropped before
        # the handshake: the C thunk must stay alive with the connections.
        seen = []
        ident = server_identity()

        def make():
            sc = opentls.ServerConfig(ident, audit_hook=lambda i: seen.append("s"))
            cc = opentls.ClientConfig(store(), audit_hook=lambda i: seen.append("c"))
            return (opentls.ClientConnection(cc, "server.example"),
                    opentls.ServerConnection(sc))
        c, s = make()
        gc.collect()
        junk = [bytearray(b"\xcc" * 64) for _ in range(20000)]
        pump(c, s)
        del junk
        self.assertFalse(c.is_handshaking or s.is_handshaking)
        self.assertEqual(sorted(seen), ["c", "s"])
        # The library releases each thunk once nothing uses its hook.
        held = len(opentls._AUDIT_HOOKS)
        del c, s
        gc.collect()
        self.assertEqual(len(opentls._AUDIT_HOOKS), held - 2)

    def test_audit_hook_released_with_config(self):
        before = len(opentls._AUDIT_HOOKS)
        cfg = opentls.ClientConfig(store(), audit_hook=lambda i: None)
        self.assertEqual(len(opentls._AUDIT_HOOKS), before + 1)
        cfg.close()
        self.assertEqual(len(opentls._AUDIT_HOOKS), before)

    def test_wrong_handle_type(self):
        chain = opentls.CertificateChain.from_pem(read("server.pem"))
        shared = opentls.SharedTrustStore(store())
        with self.assertRaises(ctypes.ArgumentError):
            chain.verify(shared, opentls.PURPOSE_SERVER, "server.example")
        key = opentls.KeyPair.generate()
        with self.assertRaises(ctypes.ArgumentError):
            opentls.Identity.from_key_pair(key, chain)
        with self.assertRaises(ctypes.ArgumentError):
            opentls.ClientConnection(opentls.ServerConfig(server_identity()),
                                     "server.example")
        cert = opentls.Certificate.from_pem(read("server.pem"))
        with self.assertRaises(ctypes.ArgumentError):
            opentls.revocation_check(chain, cert, opentls.Crl.from_der(read("crl.der")))
        with self.assertRaises(ctypes.ArgumentError):
            opentls.TrustStore().add_certificate(chain)
        with self.assertRaises(ctypes.ArgumentError):
            opentls.CsrBuilder().common_name("x").build(cert)
        # Raw integers are not handles either.
        with self.assertRaises(ctypes.ArgumentError):
            opentls._lib.otls_certificate_subject(12345, None)

    def test_nul_in_strings(self):
        cc = opentls.ClientConfig(store())
        sc = opentls.ServerConfig(server_identity())
        with self.assertRaises(ValueError):
            opentls.ClientConnection(cc, "server.example\0.evil")
        with self.assertRaises(ValueError):
            opentls.DtlsClientConnection(cc, "a\0b")
        with self.assertRaises(ValueError):
            opentls.QuicTlsClient(cc, "a\0b", b"\x01")
        with self.assertRaises(ValueError):
            opentls.TrustStore.from_pem_file("/etc/\0passwd")
        with self.assertRaises(ValueError):
            opentls.CsrBuilder().common_name("a\0b")
        chain = opentls.CertificateChain.from_pem(read("server.pem"))
        with self.assertRaises(ValueError):
            chain.verify(store(), opentls.PURPOSE_SERVER, "server.example\0x")
        del sc


def quic_run(c, s):
    """QUIC handshake; returns the server's first error or None."""
    err = None
    for _ in range(32):
        moved = False
        while (m := c.write_handshake()) is not None:
            moved = True
            if err is None:
                try:
                    s.read_handshake(*m)
                except opentls.OpenTLSError as e:
                    err = e
        while (m := s.write_handshake()) is not None:
            moved = True
            c.read_handshake(*m)
        if not moved:
            break
    return err


def dtls_run(c, s, max_size=1200):
    """DTLS handshake with retransmission timers fired as needed."""
    now = 0
    for _ in range(64):
        moved = False
        for a, b in ((c, s), (s, c)):
            for d in a.take_datagrams(now):
                assert len(d) <= max_size
                moved = True
                b.read_datagram(now, d)
        if moved:
            continue
        if c.is_established and s.is_established:
            return
        due = [t for t in (c.next_timeout(), s.next_timeout()) if t is not None]
        if not due:
            return
        now = max(now, min(due))
        c.handle_timeout(now)
        s.handle_timeout(now)


class SessionsAndExporters(unittest.TestCase):
    LABEL = b"EXPORTER-test"

    def test_tls_resumption_exporter_key_update(self):
        cc = opentls.ClientConfig(store())
        sc = opentls.ServerConfig(server_identity())
        c = opentls.ClientConnection(cc, "server.example")
        s = opentls.ServerConnection(sc)
        with self.assertRaises(opentls.OpenTLSError) as e:
            c.export_keying_material(self.LABEL, 32)
        self.assertEqual(e.exception.status, opentls.ERR_INVALID_INPUT)
        pump(c, s)
        k = c.export_keying_material(self.LABEL, 32, b"ctx")
        self.assertEqual(len(k), 32)
        self.assertEqual(k, s.export_keying_material(self.LABEL, 32, b"ctx"))
        self.assertNotEqual(k, c.export_keying_material(self.LABEL, 32))
        for bad in (0, 16385):
            with self.assertRaises(opentls.OpenTLSError):
                c.export_keying_material(self.LABEL, bad)
        c.key_update()
        pump(c, s)
        c.send(b"after")
        pump(c, s)
        self.assertEqual(s.recv(), b"after")
        self.assertIsNone(s.take_session())
        session = c.take_session()
        self.assertEqual(session.server_name, "server.example")
        self.assertTrue(session.is_valid)
        self.assertIsNone(session.quic_transport_parameters)
        c = opentls.ClientConnection(cc, "server.example", session=session)
        s = opentls.ServerConnection(sc)
        pump(c, s)
        self.assertTrue(c.info().is_resumed and s.info().is_resumed)
        with self.assertRaises(opentls.OpenTLSError) as e:
            opentls.ClientConnection(cc, "server.example", session=session)
        self.assertEqual(e.exception.status, opentls.ERR_INVALID_INPUT)

    def test_stream_resumption_and_exporter(self):
        cc = opentls.ClientConfig(store())
        sc = opentls.ServerConfig(server_identity())
        session = None
        for expect_resumed in (False, True):
            a, b = socket.socketpair()
            errors, exported = [], []

            def serve():
                try:
                    with opentls.TlsStream.accept(sc, b.fileno()) as s:
                        s.write(s.read())
                        exported.append(s.export_keying_material(self.LABEL, 16))
                        self.assertEqual(s.read(), b"")
                except Exception as e:  # reported by the main thread
                    errors.append(e)

            t = threading.Thread(target=serve)
            t.start()
            with opentls.TlsStream.connect(cc, "server.example", a.fileno(),
                                           session=session) as s:
                s.write(b"hi")
                self.assertEqual(s.read(), b"hi")
                self.assertEqual(s.info().is_resumed, expect_resumed)
                mine = s.export_keying_material(self.LABEL, 16)
                session = s.take_session()
                s.shutdown()
            t.join()
            self.assertEqual(errors, [])
            self.assertEqual(exported, [mine])
            self.assertIsNotNone(session)
            a.close()
            b.close()

    def test_dtls_settings_peer_resumption(self):
        with self.assertRaises(opentls.OpenTLSError) as e:
            opentls.ClientConfig(store(), dtls_max_datagram_size=100)
        self.assertEqual(e.exception.status, opentls.ERR_CONFIG)
        with self.assertRaises(opentls.OpenTLSError) as e:
            opentls.ServerConfig(server_identity(), dtls_retransmission_timeout=(2000, 1000))
        self.assertEqual(e.exception.status, opentls.ERR_CONFIG)
        cc = opentls.ClientConfig(store(), alpn=[b"coap"], dtls_max_datagram_size=600,
                                  dtls_retransmission_timeout=(250, 4000))
        sc = opentls.ServerConfig(server_identity(), alpn=[b"coap"],
                                  dtls_max_datagram_size=600)
        with self.assertRaises(opentls.OpenTLSError) as e:
            opentls.DtlsServerConnection(sc, peer_address="192.0.2.1")
        self.assertEqual(e.exception.status, opentls.ERR_INVALID_INPUT)
        c = opentls.DtlsClientConnection(cc, "server.example")
        self.assertEqual(c.next_timeout(), 250)
        s = opentls.DtlsServerConnection(sc, peer_address="192.0.2.1:5684")
        s.read_datagram(0, b"not a client hello")
        dtls_run(c, s, 600)
        self.assertTrue(c.is_established and s.is_established)
        self.assertEqual(c.export_keying_material(self.LABEL, 24),
                         s.export_keying_material(self.LABEL, 24))
        c.key_update()
        dtls_run(c, s, 600)
        c.send(b"after")
        for d in c.take_datagrams(0):
            s.read_datagram(0, d)
        self.assertEqual(s.recv(), b"after")
        session = c.take_session()
        self.assertIsNotNone(session)
        self.assertIsNone(s.take_session())
        c = opentls.DtlsClientConnection(cc, "server.example", session=session)
        s = opentls.DtlsServerConnection(sc)
        dtls_run(c, s, 600)
        self.assertTrue(c.info().is_resumed)

    def test_quic_zero_rtt_and_responder(self):
        cc = opentls.ClientConfig(store(), alpn=[b"h3"], early_data=True)
        sc = opentls.ServerConfig(server_identity(), alpn=[b"h3"], early_data=16384)
        c = opentls.QuicTlsClient(cc, "server.example", b"\x01")
        s = opentls.QuicTlsServer(sc, b"\x02")
        self.assertIsNone(c.keys(opentls.LEVEL_ZERO_RTT))
        with self.assertRaises(opentls.OpenTLSError):
            s.read_handshake(opentls.LEVEL_ZERO_RTT, b"x")
        s = opentls.QuicTlsServer(sc, b"\x02")
        self.assertIsNone(quic_run(c, s))
        self.assertEqual(c.export_keying_material(self.LABEL, 32),
                         s.export_keying_material(self.LABEL, 32))
        session = c.take_session()
        self.assertEqual(session.quic_transport_parameters, b"\x02")
        self.assertIsNone(s.take_session())

        c = opentls.QuicTlsClient(cc, "server.example", b"\x01", session=session)
        early = c.keys(opentls.LEVEL_ZERO_RTT)
        self.assertEqual(early.level, opentls.LEVEL_ZERO_RTT)
        self.assertIsNone(early.read_secret)
        s = opentls.QuicTlsServer(sc, b"\x02")
        self.assertIsNone(quic_run(c, s))
        self.assertEqual(s.keys(opentls.LEVEL_ZERO_RTT).read_secret, early.write_secret)
        self.assertEqual(c.info().early_data_status, opentls.EARLY_DATA_ACCEPTED)

        seen = []

        def responder(client):
            seen.append(client)
            return b"\x0a" + client

        c = opentls.QuicTlsClient(cc, "server.example", b"\x01")
        s = opentls.QuicTlsServer(sc, responder=responder, zero_rtt_context=b"v1")
        self.assertIsNone(quic_run(c, s))
        self.assertEqual(seen, [b"\x01"])
        self.assertEqual(c.peer_transport_parameters, b"\x0a\x01")

        c = opentls.QuicTlsClient(cc, "server.example", b"\x01")
        s = opentls.QuicTlsServer(sc, responder=lambda client: None)
        self.assertIsNotNone(quic_run(c, s))
        self.assertEqual(s.crypto_error_code, 0x12F)
        with self.assertRaises(opentls.OpenTLSError):
            opentls.QuicTlsServer(sc, responder=responder, zero_rtt_context=bytes(4097))

    def test_verified_chain_ends(self):
        chain = opentls.CertificateChain.from_pem(read("server.pem"))
        v = chain.verify(store(), opentls.PURPOSE_SERVER, "server.example")
        self.assertEqual(v.end_entity.to_der(), chain.certificates[0].to_der())
        self.assertEqual(v.anchor.to_der(), v.certificates[-1].to_der())


# Vectors of the source tree (the tests run from its root).
SRC = os.environ.get("OPENTLS_SOURCE_DIR", os.getcwd())


def src_read(*parts):
    with open(os.path.join(SRC, *parts), "rb") as f:
        return f.read()


class PostQuantumAdditions(unittest.TestCase):
    """Key encapsulation, FN-DSA raw keys, hash-based signatures verified
    only (decisions.md §1.35)."""

    def test_kem_round_trips(self):
        for alg in (opentls.KEM_ML_KEM_768, opentls.KEM_HQC_1,
                    opentls.KEM_MCELIECE_348864F):
            dk = opentls.DecapsulationKey.generate(algorithm=alg)
            self.assertEqual(dk.algorithm, alg)
            ek = dk.encapsulation_key()
            ct, ss = ek.encapsulate()
            self.assertEqual(len(ss), 32)
            self.assertEqual(dk.decapsulate(ct), ss)
            ek2 = opentls.EncapsulationKey.from_bytes(alg, ek.to_bytes())
            ct2, ss2 = ek2.encapsulate()
            self.assertEqual(dk.decapsulate(ct2), ss2)
            with self.assertRaises(opentls.OpenTLSError) as e:
                dk.decapsulate(ct[:-1])
            self.assertEqual(e.exception.status, opentls.ERR_INVALID_INPUT)
            prot = dk.to_protected(b"pw")
            self.assertEqual(opentls.envelope_kind(prot),
                             opentls.ENVELOPE_PROTECTED_KEM_KEY)
            back = opentls.DecapsulationKey.from_protected(prot, b"pw")
            self.assertEqual(back.decapsulate(ct), ss)
            with self.assertRaises(opentls.OpenTLSError) as e:
                opentls.DecapsulationKey.from_protected(prot, b"px")
            self.assertEqual(e.exception.status, opentls.ERR_DECRYPTION)
        self.assertEqual(opentls.DecapsulationKey.generate(
            opentls.PROFILE_SOVEREIGN_PQC).algorithm, opentls.KEM_ML_KEM_1024)
        self.assertEqual(opentls.kem_algorithm_name(opentls.KEM_HQC_5), "HQC-5")
        with self.assertRaises(opentls.OpenTLSError):
            opentls.DecapsulationKey.generate(algorithm=99)

    def test_composite_key_generation(self):
        for alg in (opentls.COMPOSITE_MLDSA44_ED25519,
                    opentls.COMPOSITE_MLDSA65_ECDSA_P256):
            key = opentls.KeyPair.generate_composite(alg)
            self.assertEqual(key.composite_algorithm, alg)
            self.assertEqual(key.profile, opentls.PROFILE_UNKNOWN)
            pub = key.public_key()
            self.assertEqual(pub.composite_algorithm, alg)
            sig = key.sign(b"data")
            pub.verify(b"data", sig)
            pem = key.to_encrypted_pkcs8_pem(b"pw")
            back = opentls.KeyPair.from_pem(pem, b"pw")
            self.assertEqual(back.public_key().to_der(), pub.to_der())
        self.assertEqual(
            opentls.composite_algorithm_name(opentls.COMPOSITE_MLDSA87_ED448),
            "MLDSA87-Ed448-SHAKE256")
        self.assertEqual(
            opentls.KeyPair.generate(opentls.PROFILE_STANDARD).composite_algorithm,
            opentls.COMPOSITE_UNKNOWN)
        with self.assertRaises(opentls.OpenTLSError) as e:
            opentls.KeyPair.generate_composite(16)
        self.assertEqual(e.exception.status, opentls.ERR_INVALID_INPUT)

    def test_fn_dsa_raw_keys(self):
        text = src_read("crates", "crypto-core", "tests", "data", "fndsa",
                        "falcon512-KAT-subset.rsp").decode()
        block = text.split("count = 0", 1)[1]
        field = {k: bytes.fromhex(v) for k, v in
                 (line.split(" = ") for line in block.splitlines()
                  if line.startswith(("pk = ", "sk = ")))}
        key = opentls.KeyPair.from_raw_private_key(field["sk"])
        self.assertEqual(key.profile, opentls.PROFILE_UNKNOWN)
        pub = opentls.PublicKey.from_raw(field["pk"])
        self.assertEqual(key.public_key().to_raw(), field["pk"])
        sig = key.sign(b"firmware")
        pub.verify(b"firmware", sig)
        value = opentls.signature_raw_value(sig)
        self.assertEqual(len(value), 666)
        self.assertEqual(opentls.signature_from_raw(pub, value), sig)
        with self.assertRaises(opentls.OpenTLSError) as e:
            pub.verify(b"other", sig)
        self.assertEqual(e.exception.status, opentls.ERR_BAD_SIGNATURE)
        with self.assertRaises(opentls.OpenTLSError) as e:
            key.to_encrypted_pkcs8_pem(b"pw")
        self.assertEqual(e.exception.status, opentls.ERR_INVALID_INPUT)
        self.assertIsNone(opentls.KeyPair.generate().public_key().to_raw())

    def test_hash_based_chain(self):
        hbs = ("crates", "pki-x509", "tests", "data", "hbs")
        s = opentls.TrustStore()
        s.add_pem(src_read(*hbs, "xmss-ca.pem"))
        chain = opentls.CertificateChain.from_pem(src_read(*hbs, "xmss-leaf.pem"))
        v = chain.verify(s, opentls.PURPOSE_SERVER, "leaf.example",
                         at=1_800_000_000)
        self.assertEqual(len(v.certificates), 2)


def identity(name):
    return opentls.Identity.from_pem(read(name + ".pem"), read(name + ".key"))


def connected(client_config, server_config):
    c = opentls.ClientConnection(client_config, "server.example")
    s = opentls.ServerConnection(server_config)
    pump(c, s)
    return c, s


class TlsExtensions(unittest.TestCase):
    """Exported Authenticators, PSK importer, Delegated Credentials,
    composite schemes, DTLS connection IDs (decisions.md §1.35)."""

    def test_exported_authenticators(self):
        c, s = connected(opentls.ClientConfig(store()),
                         opentls.ServerConfig(server_identity()))
        req = c.exported_authenticator_request("other.example")
        self.assertEqual(opentls.exported_authenticator_request_server_name(req),
                         b"other.example")
        auth = s.exported_authenticator(req, identity("other"))
        self.assertEqual(len(opentls.exported_authenticator_context(auth)), 32)
        chain = c.validate_exported_authenticator(auth, req)
        chain.verify(store(), opentls.PURPOSE_SERVER, "other.example")
        with self.assertRaises(opentls.OpenTLSError) as e:
            c.validate_exported_authenticator(auth, req)  # replay
        self.assertEqual(e.exception.status, opentls.ERR_PROTOCOL)
        # Server asks; the client declines.
        req = s.exported_authenticator_request(authorities=store())
        empty = c.exported_authenticator(req, None)
        self.assertIsNone(opentls.exported_authenticator_context(empty))
        self.assertIsNone(s.validate_exported_authenticator(empty, req))
        with self.assertRaises(opentls.OpenTLSError):
            c.exported_authenticator_request(authorities=store())

    def test_exported_authenticators_on_dtls(self):
        for v12 in (False, True):
            versions = (opentls.VERSIONS_TLS13_AND_HARDENED_TLS12 if v12
                        else opentls.VERSIONS_TLS13)
            c = opentls.DtlsClientConnection(
                opentls.ClientConfig(store(), versions=versions), "server.example",
                hardened_dtls12=v12)
            s = opentls.DtlsServerConnection(
                opentls.ServerConfig(server_identity(), versions=versions))
            with self.assertRaises(opentls.OpenTLSError) as e:
                c.exported_authenticator_request()
            self.assertEqual(e.exception.status, opentls.ERR_INVALID_INPUT)
            dtls_run(c, s)
            req = c.exported_authenticator_request("other.example")
            auth = s.exported_authenticator(req, identity("other"))
            c.validate_exported_authenticator(auth, req).verify(
                store(), opentls.PURPOSE_SERVER, "other.example")
            with self.assertRaises(opentls.OpenTLSError) as e:
                c.validate_exported_authenticator(auth, req)  # replay
            self.assertEqual(e.exception.status, opentls.ERR_PROTOCOL)
            req = s.exported_authenticator_request(authorities=store())
            auth = c.exported_authenticator(req, identity("client"))
            s.validate_exported_authenticator(auth, req).verify(
                store(), opentls.PURPOSE_CLIENT)
            spontaneous = s.exported_authenticator(None, identity("other"))
            self.assertIsNotNone(c.validate_exported_authenticator(spontaneous))

    def test_exported_authenticators_on_quic(self):
        c = opentls.QuicTlsClient(opentls.ClientConfig(store(), alpn=[b"h3"]),
                                  "server.example", b"\x01")
        s = opentls.QuicTlsServer(opentls.ServerConfig(server_identity(), alpn=[b"h3"]),
                                  b"\x02")
        for _ in range(32):
            moved = False
            while (m := c.write_handshake()) is not None:
                moved = True
                s.read_handshake(*m)
            while (m := s.write_handshake()) is not None:
                moved = True
                c.read_handshake(*m)
            if not moved:
                break
        self.assertFalse(c.is_handshaking or s.is_handshaking)
        req = s.exported_authenticator_request()
        empty = c.exported_authenticator(req, None)
        self.assertIsNone(s.validate_exported_authenticator(empty, req))
        req = c.exported_authenticator_request("other.example")
        auth = s.exported_authenticator(req, identity("other"))
        c.validate_exported_authenticator(auth, req).verify(
            store(), opentls.PURPOSE_SERVER, "other.example")

    def test_imported_psk(self):
        psk = opentls.ImportedPsk(b"device-17", b"\x42" * 32, context=b"v1")
        self.assertNotIn("42", repr(psk))
        c, s = connected(opentls.ClientConfig(store(), imported_psk=psk),
                         opentls.ServerConfig(server_identity(), imported_psks=[psk]))
        self.assertEqual(c.external_psk_identity, b"device-17")
        self.assertEqual(s.external_psk_identity, b"device-17")
        other = opentls.ImportedPsk(b"device-17", b"\x42" * 32, context=b"v2")
        c, s = connected(opentls.ClientConfig(store(), imported_psk=other),
                         opentls.ServerConfig(server_identity(), imported_psks=[psk]))
        self.assertIsNone(c.external_psk_identity)
        self.assertFalse(c.is_handshaking)
        with self.assertRaises(opentls.OpenTLSError) as e:
            opentls.ClientConfig(store(), imported_psk=opentls.ImportedPsk(b"x", b"short"))
        self.assertEqual(e.exception.status, opentls.ERR_INVALID_INPUT)

    def test_delegated_credentials(self):
        base = identity("server-dc")
        key = opentls.KeyPair.generate()
        dc = opentls.delegated_credential_issue(base, key.public_key(),
                                                opentls.DELEGATION_SERVER, 3600)
        served = base.with_delegated_credential(dc, key)
        c, s = connected(opentls.ClientConfig(store(), accept_delegated_credentials=True),
                         opentls.ServerConfig(served))
        self.assertEqual(c.peer_delegated_credential, dc)
        self.assertTrue(s.used_delegated_credential)
        c, s = connected(opentls.ClientConfig(store()), opentls.ServerConfig(served))
        self.assertIsNone(c.peer_delegated_credential)
        self.assertFalse(s.used_delegated_credential)
        with self.assertRaises(opentls.OpenTLSError) as e:
            opentls.delegated_credential_issue(server_identity(), key.public_key())
        self.assertEqual(e.exception.status, opentls.ERR_INVALID_INPUT)
        with self.assertRaises(opentls.OpenTLSError):
            base.with_delegated_credential(dc, opentls.KeyPair.generate())

    def test_composite_signatures(self):
        sc = opentls.ServerConfig(identity("server-composite"))
        c, _ = connected(opentls.ClientConfig(store(),
                                              experimental_composite_signatures=True), sc)
        self.assertTrue(c.info().peer_signature_is_post_quantum)
        c = opentls.ClientConnection(opentls.ClientConfig(store()), "server.example")
        s = opentls.ServerConnection(sc)
        with self.assertRaises(opentls.OpenTLSError):
            pump(c, s)

    def test_dtls_connection_ids(self):
        cc = opentls.ClientConfig(store(), dtls_connection_ids=4)
        sc = opentls.ServerConfig(server_identity(), dtls_connection_ids=8)
        c = opentls.DtlsClientConnection(cc, "server.example")
        s = opentls.DtlsServerConnection(sc)
        dtls_run(c, s)
        self.assertTrue(c.connection_id_negotiated and s.connection_id_negotiated)
        [sid] = s.local_connection_ids
        self.assertEqual(c.peer_connection_id, sid)
        c.send(b"ping")
        [d] = c.take_datagrams(0)
        self.assertEqual(opentls.dtls_datagram_connection_id(d, 8), sid)
        s.read_datagram(0, d)
        self.assertTrue(s.last_datagram_is_newest)
        self.assertEqual(s.recv(), b"ping")
        s.send_new_connection_ids(2)
        dtls_run(c, s)
        self.assertEqual(c.spare_peer_connection_ids, 2)
        self.assertTrue(c.use_spare_connection_id())
        c.request_connection_ids(3)
        dtls_run(c, s)
        self.assertEqual(s.take_connection_id_request(), 3)
        with self.assertRaises(opentls.OpenTLSError) as e:
            opentls.ClientConfig(store(), dtls_connection_ids=256)
        self.assertEqual(e.exception.status, opentls.ERR_CONFIG)
        # Only one side: not negotiated.
        c = opentls.DtlsClientConnection(cc, "server.example")
        s = opentls.DtlsServerConnection(opentls.ServerConfig(server_identity()))
        dtls_run(c, s)
        self.assertFalse(c.connection_id_negotiated)
        self.assertIsNone(c.peer_connection_id)


if __name__ == "__main__":
    unittest.main(verbosity=1)
