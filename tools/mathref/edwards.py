"""X25519 / X448 (RFC 7748) and Ed25519 / Ed448 (RFC 8032, pure variants).

Curve constants are derived from their definition where possible:
d25519 = -121665/121666, base point y = 4/5 with even x, d448 = -39081,
Montgomery a24 = (A - 2)/4. Only the Ed448 base point (RFC 8032 §5.2) and
the group orders are transcribed; `params.py` checks all of them.
"""

import sha2
import sha3

# --- Curve25519 / edwards25519 ---------------------------------------------

P25519 = 2**255 - 19
A25519 = 486662
L25519 = 2**252 + 27742317777372353535851937790883648493
D25519 = -121665 * pow(121666, -1, P25519) % P25519
SQRT_M1 = pow(2, (P25519 - 1) // 4, P25519)  # 2 is a non-square mod p

# --- Curve448 / edwards448 ---------------------------------------------------

P448 = 2**448 - 2**224 - 1
A448 = 156326
L448 = 2**446 - 13818066809895115352007386748515426880336692474882178609894547503885
D448 = -39081 % P448
B448 = (
    224580040295924300187604334099896036246789641632564134246125461686950415467406032909029192869357953282578032075146446173674602635247710,
    298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233503462500531545062832660,
)


def recover_x25519(y, sign):
    """RFC 8032 §5.1.3 steps 2-4; None if no square root."""
    p = P25519
    if y >= p:
        return None
    u, v = (y * y - 1) % p, (D25519 * y * y + 1) % p
    x = u * pow(v, 3, p) * pow(u * pow(v, 7, p), (p - 5) // 8, p) % p
    if (v * x * x - u) % p == 0:
        pass
    elif (v * x * x + u) % p == 0:
        x = x * SQRT_M1 % p
    else:
        return None
    if x == 0 and sign:
        return None
    if x % 2 != sign:
        x = p - x
    return x


def recover_x448(y, sign):
    """RFC 8032 §5.2.3 steps 2-4."""
    p = P448
    if y >= p:
        return None
    u, v = (y * y - 1) % p, (D448 * y * y - 1) % p
    x = pow(u, 3, p) * v * pow(pow(u, 5, p) * pow(v, 3, p), (p - 3) // 4, p) % p
    if (v * x * x - u) % p:
        return None
    if x == 0 and sign:
        return None
    if x % 2 != sign:
        x = p - x
    return x


B25519 = (recover_x25519(4 * pow(5, -1, P25519) % P25519, 0), 4 * pow(5, -1, P25519) % P25519)


class Edwards:
    """Twisted Edwards curve a x^2 + y^2 = 1 + d x^2 y^2, projective
    coordinates with the unified addition law (complete when a is a square
    and d is not)."""

    def __init__(self, p, a, d, base, order, cofactor, enc_len):
        self.p, self.a, self.d, self.B, self.L, self.h, self.enc_len = p, a % p, d % p, base, order, cofactor, enc_len

    def on_curve(self, pt):
        x, y = pt
        p = self.p
        return (self.a * x * x + y * y - 1 - self.d * x * x * y * y) % p == 0

    def _add(self, P, Q):
        p = self.p
        X1, Y1, Z1 = P
        X2, Y2, Z2 = Q
        A = Z1 * Z2 % p
        B = A * A % p
        C = X1 * X2 % p
        D = Y1 * Y2 % p
        E = self.d * C * D % p
        F, G = (B - E) % p, (B + E) % p
        X3 = A * F * ((X1 + Y1) * (X2 + Y2) - C - D) % p
        Y3 = A * G * (D - self.a * C) % p
        return (X3, Y3, F * G % p)

    def mul(self, k, pt):
        R, Q = (0, 1, 1), (pt[0], pt[1], 1)
        for bit in bin(k)[2:] if k else "":
            R = self._add(R, R)
            if bit == "1":
                R = self._add(R, Q)
        zi = pow(R[2], -1, self.p)
        return (R[0] * zi % self.p, R[1] * zi % self.p)

    def add(self, P, Q):
        R = self._add((P[0], P[1], 1), (Q[0], Q[1], 1))
        zi = pow(R[2], -1, self.p)
        return (R[0] * zi % self.p, R[1] * zi % self.p)

    def encode(self, pt):
        x, y = pt
        return (y | ((x & 1) << (8 * self.enc_len - 1))).to_bytes(self.enc_len, "little")


ED25519 = Edwards(P25519, -1, D25519, B25519, L25519, 8, 32)
ED448 = Edwards(P448, 1, D448, B448, L448, 4, 57)


def _decode(curve, b, recover):
    if len(b) != curve.enc_len:
        return None
    v = int.from_bytes(b, "little")
    sign = v >> (8 * curve.enc_len - 1)
    y = v & ((1 << (8 * curve.enc_len - 1)) - 1)
    x = recover(y, sign)
    return None if x is None else (x, y)


# --- Ed25519 (RFC 8032 §5.1) -------------------------------------------------


def _ed25519_expand(seed):
    h = sha2.sha512(seed)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def ed25519_public(seed):
    a, _ = _ed25519_expand(seed)
    return ED25519.encode(ED25519.mul(a, ED25519.B))


def ed25519_sign(seed, msg):
    a, prefix = _ed25519_expand(seed)
    A = ED25519.encode(ED25519.mul(a, ED25519.B))
    r = int.from_bytes(sha2.sha512(prefix + msg), "little") % L25519
    R = ED25519.encode(ED25519.mul(r, ED25519.B))
    k = int.from_bytes(sha2.sha512(R + A + msg), "little") % L25519
    return R + ((r + k * a) % L25519).to_bytes(32, "little")


def ed25519_verify(pub, msg, sig):
    """RFC 8032 §5.1.7 (cofactorless equation [S]B = R + [k]A)."""
    if len(sig) != 64:
        return False
    A = _decode(ED25519, pub, recover_x25519)
    R = _decode(ED25519, sig[:32], recover_x25519)
    S = int.from_bytes(sig[32:], "little")
    if A is None or R is None or S >= L25519:
        return False
    k = int.from_bytes(sha2.sha512(sig[:32] + pub + msg), "little") % L25519
    return ED25519.mul(S, ED25519.B) == ED25519.add(R, ED25519.mul(k, A))


# --- Ed448 (RFC 8032 §5.2) ---------------------------------------------------


def _dom4(ctx):
    return b"SigEd448" + bytes([0, len(ctx)]) + ctx


def _ed448_expand(seed):
    h = sha3.shake256(seed, 114)
    a = bytearray(h[:57])
    a[0] &= 0xFC
    a[55] |= 0x80
    a[56] = 0
    return int.from_bytes(a, "little"), h[57:]


def ed448_public(seed):
    a, _ = _ed448_expand(seed)
    return ED448.encode(ED448.mul(a, ED448.B))


def ed448_sign(seed, msg, ctx=b""):
    a, prefix = _ed448_expand(seed)
    A = ED448.encode(ED448.mul(a, ED448.B))
    r = int.from_bytes(sha3.shake256(_dom4(ctx) + prefix + msg, 114), "little") % L448
    R = ED448.encode(ED448.mul(r, ED448.B))
    k = int.from_bytes(sha3.shake256(_dom4(ctx) + R + A + msg, 114), "little") % L448
    return R + ((r + k * a) % L448).to_bytes(57, "little")


def ed448_verify(pub, msg, sig, ctx=b""):
    if len(sig) != 114:
        return False
    A = _decode(ED448, pub, recover_x448)
    R = _decode(ED448, sig[:57], recover_x448)
    S = int.from_bytes(sig[57:], "little")
    if A is None or R is None or S >= L448:
        return False
    k = int.from_bytes(sha3.shake256(_dom4(ctx) + sig[:57] + pub + msg, 114), "little") % L448
    return ED448.mul(S, ED448.B) == ED448.add(R, ED448.mul(k, A))


# --- X25519 / X448 (RFC 7748 §5) ---------------------------------------------


def _ladder(k, u, p, a24, bits):
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in reversed(range(bits)):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        A, B = (x2 + z2) % p, (x2 - z2) % p
        AA, BB = A * A % p, B * B % p
        E = (AA - BB) % p
        C, D = (x3 + z3) % p, (x3 - z3) % p
        DA, CB = D * A % p, C * B % p
        x3, z3 = (DA + CB) ** 2 % p, x1 * (DA - CB) ** 2 % p
        x2, z2 = AA * BB % p, E * (AA + a24 * E) % p
    if swap:
        x2, z2 = x3, z3
    return x2 * pow(z2, p - 2, p) % p


def x25519(k, u):
    kk = bytearray(k)
    kk[0] &= 248
    kk[31] &= 127
    kk[31] |= 64
    uu = int.from_bytes(u, "little") & ((1 << 255) - 1)
    return _ladder(int.from_bytes(kk, "little"), uu % P25519, P25519, (A25519 - 2) // 4, 255).to_bytes(32, "little")


def x448(k, u):
    kk = bytearray(k)
    kk[0] &= 252
    kk[55] |= 128
    return _ladder(int.from_bytes(kk, "little"), int.from_bytes(u, "little") % P448, P448, (A448 - 2) // 4, 448).to_bytes(56, "little")


X25519_BASE = (9).to_bytes(32, "little")
X448_BASE = (5).to_bytes(56, "little")
