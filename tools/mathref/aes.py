"""AES (FIPS 197), GCM (SP 800-38D), AES-GCM-SIV (RFC 8452), AES-KW / KWP
(RFC 3394 / RFC 5649, SP 800-38F).

The S-box is computed from its definition (FIPS 197 §5.1.1): inversion in
GF(2^8) = GF(2)[x]/(x^8 + x^4 + x^3 + x + 1) followed by the affine map
b ^ rotl(b,1) ^ rotl(b,2) ^ rotl(b,3) ^ rotl(b,4) ^ 0x63.
"""

AES_POLY = 0x11B  # x^8 + x^4 + x^3 + x + 1


def gf8_mul(a, b):
    p = 0
    while b:
        if b & 1:
            p ^= a
        a <<= 1
        if a & 0x100:
            a ^= AES_POLY
        b >>= 1
    return p


def gf8_inv(a):
    # a^254 = a^-1 in GF(2^8)* (order 255); 0 maps to 0.
    r = 1
    for _ in range(254):
        r = gf8_mul(r, a)
    return r if a else 0


def _rotl8(b, n):
    return ((b << n) | (b >> (8 - n))) & 0xFF


def _affine(b):
    return b ^ _rotl8(b, 1) ^ _rotl8(b, 2) ^ _rotl8(b, 3) ^ _rotl8(b, 4) ^ 0x63


SBOX = [_affine(gf8_inv(x)) for x in range(256)]
INV_SBOX = [0] * 256
for _x, _s in enumerate(SBOX):
    INV_SBOX[_s] = _x


def is_irreducible_gf2(poly):
    """Irreducibility over GF(2) by trial division by every polynomial of degree <= deg/2."""
    deg = poly.bit_length() - 1

    def mod(a, b):
        db = b.bit_length() - 1
        while a and a.bit_length() - 1 >= db:
            a ^= b << (a.bit_length() - 1 - db)
        return a

    return all(mod(poly, d) for d in range(2, 1 << (deg // 2 + 1)))


def key_expansion(key):
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4 * i : 4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = gf8_mul(rcon, 2)
        elif nk > 6 and i % nk == 4:
            t = [SBOX[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    return [sum(w[4 * r : 4 * r + 4], []) for r in range(nr + 1)]


def _xtime(b):
    return gf8_mul(b, 2)


class Aes:
    def __init__(self, key):
        assert len(key) in (16, 24, 32)
        self.rk = key_expansion(bytes(key))

    def encrypt(self, block):
        # State as 16 bytes in FIPS 197 column order: s[r + 4c].
        s = [b ^ k for b, k in zip(block, self.rk[0])]
        nr = len(self.rk) - 1
        for rnd in range(1, nr + 1):
            s = [SBOX[b] for b in s]
            s = [s[(r + 4 * (c + r)) % 16] for c in range(4) for r in range(4)]
            if rnd != nr:
                t = []
                for c in range(4):
                    a = s[4 * c : 4 * c + 4]
                    t += [
                        _xtime(a[0]) ^ _xtime(a[1]) ^ a[1] ^ a[2] ^ a[3],
                        a[0] ^ _xtime(a[1]) ^ _xtime(a[2]) ^ a[2] ^ a[3],
                        a[0] ^ a[1] ^ _xtime(a[2]) ^ _xtime(a[3]) ^ a[3],
                        _xtime(a[0]) ^ a[0] ^ a[1] ^ a[2] ^ _xtime(a[3]),
                    ]
                s = t
            s = [b ^ k for b, k in zip(s, self.rk[rnd])]
        return bytes(s)


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


# --- GCM (SP 800-38D) -------------------------------------------------------

GCM_R = 0xE1 << 120  # x^128 + x^7 + x^2 + x + 1, reflected


def ghash_mul(x, y):
    """SP 800-38D algorithm 1 (blocks as big-endian integers)."""
    z, v = 0, y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        v = (v >> 1) ^ GCM_R if v & 1 else v >> 1
    return z


def ghash(hkey, data):
    hk = int.from_bytes(hkey, "big")
    y = 0
    for i in range(0, len(data), 16):
        y = ghash_mul(y ^ int.from_bytes(data[i : i + 16], "big"), hk)
    return y.to_bytes(16, "big")


def _pad16(b):
    return b + b"\x00" * ((-len(b)) % 16)


def _inc32(cb):
    return cb[:12] + ((int.from_bytes(cb[12:], "big") + 1) % (1 << 32)).to_bytes(4, "big")


def _gctr(aes, icb, data):
    out, cb = bytearray(), icb
    for i in range(0, len(data), 16):
        out += _xor(data[i : i + 16], aes.encrypt(cb))
        cb = _inc32(cb)
    return bytes(out)


def _gcm_j0(hkey, iv):
    if len(iv) == 12:
        return iv + b"\x00\x00\x00\x01"
    return ghash(hkey, _pad16(iv) + b"\x00" * 8 + (8 * len(iv)).to_bytes(8, "big"))


def gcm_seal(key, iv, aad, pt):
    aes = Aes(key)
    hkey = aes.encrypt(b"\x00" * 16)
    j0 = _gcm_j0(hkey, iv)
    ct = _gctr(aes, _inc32(j0), pt)
    s = ghash(hkey, _pad16(aad) + _pad16(ct) + (8 * len(aad)).to_bytes(8, "big") + (8 * len(ct)).to_bytes(8, "big"))
    return ct, _xor(aes.encrypt(j0), s)


def gcm_open(key, iv, aad, ct, tag):
    """Plaintext, or None if the tag (any length 1..16) does not match."""
    aes = Aes(key)
    hkey = aes.encrypt(b"\x00" * 16)
    j0 = _gcm_j0(hkey, iv)
    s = ghash(hkey, _pad16(aad) + _pad16(ct) + (8 * len(aad)).to_bytes(8, "big") + (8 * len(ct)).to_bytes(8, "big"))
    if _xor(aes.encrypt(j0), s)[: len(tag)] != tag:
        return None
    return _gctr(aes, _inc32(j0), ct)


# --- AES-GCM-SIV (RFC 8452) -------------------------------------------------

POLYVAL_POLY = (1 << 128) | (1 << 127) | (1 << 126) | (1 << 121) | 1


def gf128_mulmod(a, b, poly):
    """Plain polynomial product modulo `poly` (bit i = coefficient of x^i)."""
    r = 0
    while b:
        if b & 1:
            r ^= a
        b >>= 1
        a <<= 1
        if a >> 128:
            a ^= poly
    return r


def _x_pow_minus128():
    # x^-1 = P >> 1, since x * (P >> 1) = P + 1 = 1 (P has constant term 1).
    xinv = POLYVAL_POLY >> 1
    r = 1
    for _ in range(128):
        r = gf128_mulmod(r, xinv, POLYVAL_POLY)
    return r


X_INV_128 = _x_pow_minus128()


def polyval_dot(a, b):
    """RFC 8452 §3: dot(a, b) = a * b * x^-128."""
    return gf128_mulmod(gf128_mulmod(a, b, POLYVAL_POLY), X_INV_128, POLYVAL_POLY)


def polyval(hkey, data):
    hk = int.from_bytes(hkey, "little")
    s = 0
    for i in range(0, len(data), 16):
        s = polyval_dot(s ^ int.from_bytes(data[i : i + 16], "little"), hk)
    return s.to_bytes(16, "little")


def _siv_keys(key, nonce):
    aes = Aes(key)
    parts = [aes.encrypt(i.to_bytes(4, "little") + nonce)[:8] for i in range(2 + len(key) // 8)]
    return b"".join(parts[:2]), b"".join(parts[2:])


def _siv_ctr(enc, tag, data):
    aes = Aes(enc)
    cb = bytearray(tag)
    cb[15] |= 0x80
    ctr = int.from_bytes(cb[:4], "little")
    out = bytearray()
    for i in range(0, len(data), 16):
        blk = ctr.to_bytes(4, "little") + bytes(cb[4:])
        out += _xor(data[i : i + 16], aes.encrypt(blk))
        ctr = (ctr + 1) % (1 << 32)
    return bytes(out)


def _siv_tag(auth, enc, nonce, aad, pt):
    lb = (8 * len(aad)).to_bytes(8, "little") + (8 * len(pt)).to_bytes(8, "little")
    s = bytearray(polyval(auth, _pad16(aad) + _pad16(pt) + lb))
    for i in range(12):
        s[i] ^= nonce[i]
    s[15] &= 0x7F
    return Aes(enc).encrypt(bytes(s))


def gcm_siv_seal(key, nonce, aad, pt):
    auth, enc = _siv_keys(key, nonce)
    tag = _siv_tag(auth, enc, nonce, aad, pt)
    return _siv_ctr(enc, tag, pt), tag


def gcm_siv_open(key, nonce, aad, ct, tag):
    auth, enc = _siv_keys(key, nonce)
    pt = _siv_ctr(enc, tag, ct)
    return pt if _siv_tag(auth, enc, nonce, aad, pt) == tag else None


# --- AES-KW / KWP (RFC 3394, RFC 5649) --------------------------------------


def _w(aes, a, r):
    n = len(r)
    for j in range(6):
        for i in range(n):
            b = aes.encrypt(a + r[i])
            a = (int.from_bytes(b[:8], "big") ^ (n * j + i + 1)).to_bytes(8, "big")
            r[i] = b[8:]
    return a + b"".join(r)


def kw_wrap(kek, key):
    assert len(key) % 8 == 0 and len(key) >= 16
    return _w(Aes(kek), b"\xa6" * 8, [key[i : i + 8] for i in range(0, len(key), 8)])


def kwp_wrap(kek, key):
    assert len(key) >= 1
    aiv = b"\xa6\x59\x59\xa6" + len(key).to_bytes(4, "big")
    p = key + b"\x00" * ((-len(key)) % 8)
    aes = Aes(kek)
    if len(p) == 8:
        return aes.encrypt(aiv + p)
    return _w(aes, aiv, [p[i : i + 8] for i in range(0, len(p), 8)])
