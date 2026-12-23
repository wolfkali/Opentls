"""ML-KEM-512 / 768 / 1024 from FIPS 203 (internal, seed-driven algorithms).

Straight transcription of the specification's algorithms, plain integers
mod q, no Montgomery form: the NTT roots are zeta^BitRev7(i) with zeta = 17
(FIPS 203 §4.3), computed here.
"""

import sha3

Q = 3329
N = 256
ZETA = 17

PARAMS = {  # k, eta1, eta2, du, dv (FIPS 203 table 2)
    512: (2, 3, 2, 10, 4),
    768: (3, 2, 2, 10, 4),
    1024: (4, 2, 2, 11, 5),
}


def bitrev7(i):
    return int(f"{i:07b}"[::-1], 2)


ZETAS = [pow(ZETA, bitrev7(i), Q) for i in range(128)]
GAMMAS = [pow(ZETA, 2 * bitrev7(i) + 1, Q) for i in range(128)]
INV128 = pow(128, -1, Q)  # 3303


def ntt(f):
    f = list(f)
    i, ln = 1, 128
    while ln >= 2:
        for start in range(0, N, 2 * ln):
            z = ZETAS[i]
            i += 1
            for j in range(start, start + ln):
                t = z * f[j + ln] % Q
                f[j + ln] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        ln //= 2
    return f


def intt(f):
    f = list(f)
    i, ln = 127, 2
    while ln <= 128:
        for start in range(0, N, 2 * ln):
            z = ZETAS[i]
            i -= 1
            for j in range(start, start + ln):
                t = f[j]
                f[j] = (t + f[j + ln]) % Q
                f[j + ln] = z * (f[j + ln] - t) % Q
        ln *= 2
    return [x * INV128 % Q for x in f]


def mul_ntt(f, g):
    h = [0] * N
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * GAMMAS[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def padd(f, g):
    return [(a + b) % Q for a, b in zip(f, g)]


def psub(f, g):
    return [(a - b) % Q for a, b in zip(f, g)]


def byte_encode(f, d):
    bits = 0
    for i, x in enumerate(f):
        bits |= (x % (1 << d)) << (d * i)
    return bits.to_bytes(32 * d, "little")


def byte_decode(b, d):
    v = int.from_bytes(b, "little")
    m = Q if d == 12 else 1 << d
    return [((v >> (d * i)) & ((1 << d) - 1)) % m for i in range(N)]


def compress(x, d):
    # round(2^d x / q) mod 2^d, ties rounded up (q odd: no exact tie).
    return ((x << (d + 1)) + Q) // (2 * Q) % (1 << d)


def decompress(y, d):
    return (Q * y + (1 << (d - 1))) // (1 << d)


def sample_ntt(seed):
    xof = sha3.Xof(168, seed)
    a = []
    while len(a) < N:
        c = xof.read(3)
        d1 = c[0] + 256 * (c[1] % 16)
        d2 = c[1] // 16 + 16 * c[2]
        if d1 < Q:
            a.append(d1)
        if d2 < Q and len(a) < N:
            a.append(d2)
    return a


def cbd(b, eta):
    bits = int.from_bytes(b, "little")
    f = []
    for i in range(N):
        x = sum((bits >> (2 * i * eta + j)) & 1 for j in range(eta))
        y = sum((bits >> (2 * i * eta + eta + j)) & 1 for j in range(eta))
        f.append((x - y) % Q)
    return f


def prf(eta, s, n):
    return sha3.shake256(s + bytes([n]), 64 * eta)


def _matrix(rho, k):
    return [[sample_ntt(rho + bytes([j, i])) for j in range(k)] for i in range(k)]


def kpke_keygen(d, k, eta1):
    g = sha3.sha3_512(d + bytes([k]))
    rho, sigma = g[:32], g[32:]
    A = _matrix(rho, k)
    s = [cbd(prf(eta1, sigma, i), eta1) for i in range(k)]
    e = [cbd(prf(eta1, sigma, k + i), eta1) for i in range(k)]
    sh = [ntt(x) for x in s]
    eh = [ntt(x) for x in e]
    t = []
    for i in range(k):
        acc = eh[i]
        for j in range(k):
            acc = padd(acc, mul_ntt(A[i][j], sh[j]))
        t.append(acc)
    ek = b"".join(byte_encode(x, 12) for x in t) + rho
    dk = b"".join(byte_encode(x, 12) for x in sh)
    return ek, dk


def kpke_encrypt(ek, m, r, k, eta1, eta2, du, dv):
    t = [byte_decode(ek[384 * i : 384 * (i + 1)], 12) for i in range(k)]
    rho = ek[384 * k :]
    A = _matrix(rho, k)
    n = 0
    y = []
    for _ in range(k):
        y.append(cbd(prf(eta1, r, n), eta1))
        n += 1
    e1 = []
    for _ in range(k):
        e1.append(cbd(prf(eta2, r, n), eta2))
        n += 1
    e2 = cbd(prf(eta2, r, n), eta2)
    yh = [ntt(x) for x in y]
    u = []
    for i in range(k):
        acc = [0] * N
        for j in range(k):
            acc = padd(acc, mul_ntt(A[j][i], yh[j]))
        u.append(padd(intt(acc), e1[i]))
    mu = [decompress(b, 1) for b in byte_decode(m, 1)]
    acc = [0] * N
    for j in range(k):
        acc = padd(acc, mul_ntt(t[j], yh[j]))
    v = padd(padd(intt(acc), e2), mu)
    c1 = b"".join(byte_encode([compress(x, du) for x in p], du) for p in u)
    c2 = byte_encode([compress(x, dv) for x in v], dv)
    return c1 + c2


def kpke_decrypt(dk, c, k, du, dv):
    u = [[decompress(x, du) for x in byte_decode(c[32 * du * i : 32 * du * (i + 1)], du)] for i in range(k)]
    v = [decompress(x, dv) for x in byte_decode(c[32 * du * k :], dv)]
    s = [byte_decode(dk[384 * i : 384 * (i + 1)], 12) for i in range(k)]
    acc = [0] * N
    for i in range(k):
        acc = padd(acc, mul_ntt(s[i], ntt(u[i])))
    w = psub(v, intt(acc))
    return byte_encode([compress(x, 1) for x in w], 1)


def keygen(level, seed):
    """ML-KEM.KeyGen_internal(d, z) with seed = d || z (64 bytes)."""
    k, eta1, _, _, _ = PARAMS[level]
    d, z = seed[:32], seed[32:]
    ek, dk_pke = kpke_keygen(d, k, eta1)
    return ek, dk_pke + ek + sha3.sha3_256(ek) + z


def encaps(level, ek, m):
    k, eta1, eta2, du, dv = PARAMS[level]
    g = sha3.sha3_512(m + sha3.sha3_256(ek))
    K, r = g[:32], g[32:]
    return kpke_encrypt(ek, m, r, k, eta1, eta2, du, dv), K


def decaps(level, dk, c):
    k, eta1, eta2, du, dv = PARAMS[level]
    dk_pke = dk[: 384 * k]
    ek = dk[384 * k : 768 * k + 32]
    hh = dk[768 * k + 32 : 768 * k + 64]
    z = dk[768 * k + 64 :]
    m2 = kpke_decrypt(dk_pke, c, k, du, dv)
    g = sha3.sha3_512(m2 + hh)
    K2, r2 = g[:32], g[32:]
    Kbar = sha3.shake256(z + c, 32)
    c2 = kpke_encrypt(ek, m2, r2, k, eta1, eta2, du, dv)
    return K2 if c2 == c else Kbar
