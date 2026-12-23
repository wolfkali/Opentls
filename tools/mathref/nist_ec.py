"""NIST P-256 / P-384 (SP 800-186 §3.2.1), ECDSA (FIPS 186-5 §6.4) with
RFC 6979 deterministic nonces, ECDH (SP 800-56A §5.7.1.2), SEC 1 point
encoding.

Curve constants transcribed from SP 800-186 (they are compared with the
OpenTLS source and checked mathematically by `params.py`).
"""

import hmackdf

CURVES = {
    "P-256": dict(
        p=2**256 - 2**224 + 2**192 + 2**96 - 1,
        a=-3,
        b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
        n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        h=1,
    ),
    "P-384": dict(
        p=2**384 - 2**128 - 2**96 + 2**32 - 1,
        a=-3,
        b=0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
        gx=0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
        gy=0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
        n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
        h=1,
    ),
}


class Curve:
    """Short Weierstrass curve y^2 = x^3 + a x + b over F_p; points are
    affine tuples (x, y) or None (point at infinity)."""

    def __init__(self, name, p, a, b, gx, gy, n, h):
        self.name, self.p, self.a, self.b, self.n, self.h = name, p, a % p, b, n, h
        self.g = (gx, gy)
        self.size = (p.bit_length() + 7) // 8

    def on_curve(self, pt):
        if pt is None:
            return True
        x, y = pt
        p = self.p
        return 0 <= x < p and 0 <= y < p and (y * y - (x * x * x + self.a * x + self.b)) % p == 0

    # Jacobian arithmetic (X/Z^2, Y/Z^3); None = infinity.
    def _dbl(self, P):
        if P is None:
            return None
        X, Y, Z = P
        p = self.p
        if Y == 0:
            return None
        S = 4 * X * Y * Y % p
        M = (3 * X * X + self.a * pow(Z, 4, p)) % p
        X3 = (M * M - 2 * S) % p
        return (X3, (M * (S - X3) - 8 * pow(Y, 4, p)) % p, 2 * Y * Z % p)

    def _add(self, P, Q):
        if P is None:
            return Q
        if Q is None:
            return P
        p = self.p
        X1, Y1, Z1 = P
        X2, Y2, Z2 = Q
        Z1s, Z2s = Z1 * Z1 % p, Z2 * Z2 % p
        U1, U2 = X1 * Z2s % p, X2 * Z1s % p
        S1, S2 = Y1 * Z2s * Z2 % p, Y2 * Z1s * Z1 % p
        if U1 == U2:
            return self._dbl(P) if S1 == S2 else None
        H, R = (U2 - U1) % p, (S2 - S1) % p
        H2 = H * H % p
        H3 = H2 * H % p
        X3 = (R * R - H3 - 2 * U1 * H2) % p
        return (X3, (R * (U1 * H2 - X3) - S1 * H3) % p, H * Z1 * Z2 % p)

    def _affine(self, P):
        if P is None:
            return None
        X, Y, Z = P
        zi = pow(Z, -1, self.p)
        return (X * zi * zi % self.p, Y * zi * zi * zi % self.p)

    def mul(self, k, pt):
        """k * pt (any integer k >= 0, no reduction mod n: n * G = O is checkable)."""
        if pt is None:
            return None
        R, Q = None, (pt[0], pt[1], 1)
        for bit in bin(k)[2:] if k else "":
            R = self._dbl(R)
            if bit == "1":
                R = self._add(R, Q)
        return self._affine(R)

    def add(self, P, Q):
        return self._affine(self._add(None if P is None else (*P, 1), None if Q is None else (*Q, 1)))

    def encode(self, pt):
        return b"\x04" + pt[0].to_bytes(self.size, "big") + pt[1].to_bytes(self.size, "big")

    def decode(self, b):
        """SEC 1 §2.3.4 uncompressed / compressed; None if invalid."""
        L = self.size
        if len(b) == 1 + 2 * L and b[0] == 4:
            pt = (int.from_bytes(b[1 : 1 + L], "big"), int.from_bytes(b[1 + L :], "big"))
            return pt if self.on_curve(pt) else None
        if len(b) == 1 + L and b[0] in (2, 3):
            x = int.from_bytes(b[1:], "big")
            if x >= self.p:
                return None
            p = self.p
            y = pow((x * x * x + self.a * x + self.b) % p, (p + 1) // 4, p)  # p = 3 mod 4
            if (y * y - (x * x * x + self.a * x + self.b)) % p:
                return None
            if y % 2 != b[0] % 2:
                y = p - y
            return (x, y)
        return None


def curve(name):
    return Curve(name, **CURVES[name])


def bits2int(c, b):
    v = int.from_bytes(b, "big")
    qlen = c.n.bit_length()
    if 8 * len(b) > qlen:
        v >>= 8 * len(b) - qlen
    return v


def rfc6979_nonces(c, d, digest, hname):
    """RFC 6979 §3.2 candidate nonces k (generator)."""
    rlen = (c.n.bit_length() + 7) // 8
    hlen = hmackdf.HASHES[hname][2]
    x = d.to_bytes(rlen, "big")
    h1 = (bits2int(c, digest) % c.n).to_bytes(rlen, "big")
    V, K = b"\x01" * hlen, b"\x00" * hlen
    K = hmackdf.hmac(hname, K, V + b"\x00" + x + h1)
    V = hmackdf.hmac(hname, K, V)
    K = hmackdf.hmac(hname, K, V + b"\x01" + x + h1)
    V = hmackdf.hmac(hname, K, V)
    while True:
        T = b""
        while len(T) < rlen:
            V = hmackdf.hmac(hname, K, V)
            T += V
        k = bits2int(c, T)
        if 1 <= k < c.n:
            yield k
        K = hmackdf.hmac(hname, K, V + b"\x00")
        V = hmackdf.hmac(hname, K, V)


def ecdsa_sign_k(c, d, digest, k):
    """FIPS 186-5 §6.4.1 with a given nonce; None if r or s is 0."""
    e = bits2int(c, digest)
    R = c.mul(k, c.g)
    r = R[0] % c.n
    s = pow(k, -1, c.n) * (e + r * d) % c.n
    return None if r == 0 or s == 0 else (r, s)


def ecdsa_sign_det(c, d, digest, hname):
    for k in rfc6979_nonces(c, d, digest, hname):
        sig = ecdsa_sign_k(c, d, digest, k)
        if sig:
            return sig


def ecdsa_verify(c, Q, digest, r, s):
    """FIPS 186-5 §6.4.2."""
    if not (1 <= r < c.n and 1 <= s < c.n) or Q is None or not c.on_curve(Q):
        return False
    e = bits2int(c, digest)
    w = pow(s, -1, c.n)
    R = c.add(c.mul(e * w % c.n, c.g), c.mul(r * w % c.n, Q))
    return R is not None and R[0] % c.n == r


def ecdh(c, d, Q):
    """Shared x-coordinate (cofactor 1), or None."""
    if Q is None or not c.on_curve(Q):
        return None
    Z = c.mul(d, Q)
    return None if Z is None else Z[0].to_bytes(c.size, "big")
