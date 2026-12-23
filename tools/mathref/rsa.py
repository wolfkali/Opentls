"""RSA (RFC 8017): key generation, RSASSA-PKCS1-v1_5 (EMSA-PKCS1-v1_5 with
a DER DigestInfo built from the hash OID), RSASSA-PSS, RSAES-OAEP, MGF1."""

import math

import hmackdf
import nt

# Hash OIDs (NIST CSOR, 2.16.840.1.101.3.4.2.x).
OIDS = {
    "SHA2-256": "2.16.840.1.101.3.4.2.1",
    "SHA2-384": "2.16.840.1.101.3.4.2.2",
    "SHA2-512": "2.16.840.1.101.3.4.2.3",
    "SHA3-256": "2.16.840.1.101.3.4.2.8",
    "SHA3-384": "2.16.840.1.101.3.4.2.9",
    "SHA3-512": "2.16.840.1.101.3.4.2.10",
}


def _der(tag, body):
    n = len(body)
    if n < 128:
        ln = bytes([n])
    else:
        nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(nb)]) + nb
    return bytes([tag]) + ln + body


def _oid(dotted):
    arcs = [int(x) for x in dotted.split(".")]
    out = bytes([40 * arcs[0] + arcs[1]])
    for a in arcs[2:]:
        enc = [a & 0x7F]
        a >>= 7
        while a:
            enc.append(0x80 | (a & 0x7F))
            a >>= 7
        out += bytes(reversed(enc))
    return _der(0x06, out)


def digest_info(hname, digest):
    alg = _der(0x30, _oid(OIDS[hname]) + _der(0x05, b""))
    return _der(0x30, alg + _der(0x04, digest))


def hash_(hname, data):
    return hmackdf.HASHES[hname][0](data)


def hlen(hname):
    return hmackdf.HASHES[hname][2]


def mgf1(hname, seed, length):
    out = b""
    for c in range(-(-length // hlen(hname))):
        out += hash_(hname, seed + c.to_bytes(4, "big"))
    return out[:length]


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


class Key:
    def __init__(self, n, e, d, p=None, q=None):
        self.n, self.e, self.d, self.p, self.q = n, e, d, p, q
        self.bits = n.bit_length()
        self.k = (self.bits + 7) // 8

    def public(self, m):
        return pow(m, self.e, self.n)

    def private(self, c):
        return pow(c, self.d, self.n)


def random_prime(rng, bits, e):
    while True:
        c = rng.getrandbits(bits) | (3 << (bits - 2)) | 1
        if any(c % p == 0 for p in nt.SMALL_PRIMES):
            continue
        if math.gcd(c - 1, e) == 1 and nt.is_probable_prime(c, extra_rounds=8):
            return c


def generate(rng, bits, e=65537):
    while True:
        p = random_prime(rng, bits // 2, e)
        q = random_prime(rng, bits - bits // 2, e)
        if p != q and (p * q).bit_length() == bits:
            lam = (p - 1) * (q - 1) // math.gcd(p - 1, q - 1)
            return Key(p * q, e, pow(e, -1, lam), p, q)


def pkcs1_sign(key, hname, digest):
    t = digest_info(hname, digest)
    em = b"\x00\x01" + b"\xff" * (key.k - len(t) - 3) + b"\x00" + t
    return key.private(int.from_bytes(em, "big")).to_bytes(key.k, "big")


def pkcs1_verify(key, hname, digest, sig):
    if len(sig) != key.k or int.from_bytes(sig, "big") >= key.n:
        return False
    t = digest_info(hname, digest)
    em = b"\x00\x01" + b"\xff" * (key.k - len(t) - 3) + b"\x00" + t
    return key.public(int.from_bytes(sig, "big")).to_bytes(key.k, "big") == em


def pss_encode(key, hname, digest, salt):
    em_bits = key.bits - 1
    em_len = (em_bits + 7) // 8
    hl = hlen(hname)
    assert em_len >= hl + len(salt) + 2
    hh = hash_(hname, b"\x00" * 8 + digest + salt)
    db = b"\x00" * (em_len - len(salt) - hl - 2) + b"\x01" + salt
    masked = bytearray(_xor(db, mgf1(hname, hh, em_len - hl - 1)))
    masked[0] &= 0xFF >> (8 * em_len - em_bits)
    return bytes(masked) + hh + b"\xbc"


def pss_sign(key, hname, digest, salt):
    em = pss_encode(key, hname, digest, salt)
    return key.private(int.from_bytes(em, "big")).to_bytes(key.k, "big")


def pss_verify(key, hname, digest, sig, salt_len=None):
    """EMSA-PSS-VERIFY; salt_len None = recover it from the encoding."""
    if len(sig) != key.k:
        return False
    s = int.from_bytes(sig, "big")
    if s >= key.n:
        return False
    em_bits = key.bits - 1
    em_len = (em_bits + 7) // 8
    m = key.public(s)
    if m >> (8 * em_len):
        return False
    em = m.to_bytes(em_len, "big")
    hl = hlen(hname)
    if em_len < hl + 2 or em[-1] != 0xBC:
        return False
    masked, hh = em[: em_len - hl - 1], em[em_len - hl - 1 : -1]
    top = 8 * em_len - em_bits
    if top and masked[0] >> (8 - top):
        return False
    db = bytearray(_xor(masked, mgf1(hname, hh, em_len - hl - 1)))
    db[0] &= 0xFF >> (8 * em_len - em_bits)
    if salt_len is None:
        i = 0
        while i < len(db) and db[i] == 0:
            i += 1
        if i == len(db) or db[i] != 1:
            return False
        salt = bytes(db[i + 1 :])
    else:
        ps = em_len - hl - salt_len - 2
        if ps < 0 or any(db[:ps]) or db[ps] != 1:
            return False
        salt = bytes(db[ps + 1 :])
    return hash_(hname, b"\x00" * 8 + digest + salt) == hh


def oaep_encrypt(key, hname, label, msg, seed):
    hl = hlen(hname)
    assert len(msg) <= key.k - 2 * hl - 2 and len(seed) == hl
    db = hash_(hname, label) + b"\x00" * (key.k - len(msg) - 2 * hl - 2) + b"\x01" + msg
    masked_db = _xor(db, mgf1(hname, seed, key.k - hl - 1))
    masked_seed = _xor(seed, mgf1(hname, masked_db, hl))
    em = b"\x00" + masked_seed + masked_db
    return key.public(int.from_bytes(em, "big")).to_bytes(key.k, "big")


def oaep_decrypt(key, hname, label, ct):
    hl = hlen(hname)
    if len(ct) != key.k or key.k < 2 * hl + 2:
        return None
    c = int.from_bytes(ct, "big")
    if c >= key.n:
        return None
    em = key.private(c).to_bytes(key.k, "big")
    masked_seed, masked_db = em[1 : 1 + hl], em[1 + hl :]
    seed = _xor(masked_seed, mgf1(hname, masked_db, hl))
    db = _xor(masked_db, mgf1(hname, seed, key.k - hl - 1))
    if em[0] != 0 or db[:hl] != hash_(hname, label):
        return None
    rest = db[hl:].lstrip(b"\x00")
    if not rest or rest[0] != 1:
        return None
    return rest[1:]
