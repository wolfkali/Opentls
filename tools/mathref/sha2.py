"""SHA-256 / SHA-384 / SHA-512 from FIPS 180-4.

The constants are not typed in: they are derived from their definition
(FIPS 180-4 §4.2.2, §4.2.3, §5.3): the first 32 (or 64) bits of the
fractional parts of the cube roots of the first 64 (80) primes, and of the
square roots of the first 8 (9th to 16th for SHA-384) primes, computed with
exact integer roots.
"""

import math


def first_primes(k):
    out, n = [], 2
    while len(out) < k:
        if all(n % p for p in out if p * p <= n):
            out.append(n)
        n += 1
    return out


def icbrt(n):
    """floor(n^(1/3)) for n >= 0 (exact, Newton)."""
    if n == 0:
        return 0
    x = 1 << ((n.bit_length() + 2) // 3)
    while True:
        y = (2 * x + n // (x * x)) // 3
        if y >= x:
            break
        x = y
    while x * x * x > n:
        x -= 1
    while (x + 1) ** 3 <= n:
        x += 1
    return x


def frac_bits_cbrt(p, bits):
    return icbrt(p << (3 * bits)) & ((1 << bits) - 1)


def frac_bits_sqrt(p, bits):
    return math.isqrt(p << (2 * bits)) & ((1 << bits) - 1)


K256 = [frac_bits_cbrt(p, 32) for p in first_primes(64)]
K512 = [frac_bits_cbrt(p, 64) for p in first_primes(80)]
IV256 = [frac_bits_sqrt(p, 32) for p in first_primes(8)]
IV512 = [frac_bits_sqrt(p, 64) for p in first_primes(8)]
IV384 = [frac_bits_sqrt(p, 64) for p in first_primes(16)[8:]]


def _rotr(x, n, w):
    return ((x >> n) | (x << (w - n))) & ((1 << w) - 1)


def _compress(state, block, w, k, sig):
    mask = (1 << w) - 1
    nb = w // 8
    (s0a, s0b, s0c), (s1a, s1b, s1c), (S0a, S0b, S0c), (S1a, S1b, S1c) = sig
    m = [int.from_bytes(block[i : i + nb], "big") for i in range(0, 16 * nb, nb)]
    for t in range(16, len(k)):
        x, y = m[t - 15], m[t - 2]
        s0 = _rotr(x, s0a, w) ^ _rotr(x, s0b, w) ^ (x >> s0c)
        s1 = _rotr(y, s1a, w) ^ _rotr(y, s1b, w) ^ (y >> s1c)
        m.append((m[t - 16] + s0 + m[t - 7] + s1) & mask)
    a, b, c, d, e, f, g, hh = state
    for t in range(len(k)):
        S1 = _rotr(e, S1a, w) ^ _rotr(e, S1b, w) ^ _rotr(e, S1c, w)
        ch = (e & f) ^ (~e & g)
        t1 = (hh + S1 + ch + k[t] + m[t]) & mask
        S0 = _rotr(a, S0a, w) ^ _rotr(a, S0b, w) ^ _rotr(a, S0c, w)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (S0 + maj) & mask
        a, b, c, d, e, f, g, hh = (t1 + t2) & mask, a, b, c, (d + t1) & mask, e, f, g
    return [(x + y) & mask for x, y in zip(state, [a, b, c, d, e, f, g, hh])]


# (sigma0, sigma1, Sigma0, Sigma1) rotation / shift amounts (FIPS 180-4 §4.1).
_SIG256 = ((7, 18, 3), (17, 19, 10), (2, 13, 22), (6, 11, 25))
_SIG512 = ((1, 8, 7), (19, 61, 6), (28, 34, 39), (14, 18, 41))


def _md(msg, w, k, iv, sig, out_words):
    nb = w // 8
    block = 16 * nb
    length = len(msg) * 8
    pad = msg + b"\x80"
    pad += b"\x00" * ((-len(pad) - 2 * nb) % block)
    pad += length.to_bytes(2 * nb, "big")
    st = list(iv)
    for i in range(0, len(pad), block):
        st = _compress(st, pad[i : i + block], w, k, sig)
    return b"".join(x.to_bytes(nb, "big") for x in st[:out_words])


def sha256(msg):
    return _md(bytes(msg), 32, K256, IV256, _SIG256, 8)


def sha384(msg):
    return _md(bytes(msg), 64, K512, IV384, _SIG512, 6)


def sha512(msg):
    return _md(bytes(msg), 64, K512, IV512, _SIG512, 8)
