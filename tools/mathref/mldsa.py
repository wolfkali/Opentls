"""ML-DSA-44 / 65 / 87 from FIPS 204 (seed key generation, pure signing with
context, deterministic or with a given rnd, verification).

Straight transcription of the specification's algorithms with plain
integers mod q; NTT roots zeta^BitRev8(m), zeta = 1753 (FIPS 204 §7.5),
computed here.
"""

import sha3

Q = 8380417
N = 256
D = 13
ZETA = 1753

# tau, lambda, gamma1, gamma2, k, l, eta, beta, omega (FIPS 204 table 1)
PARAMS = {
    44: (39, 128, 1 << 17, (Q - 1) // 88, 4, 4, 2, 78, 80),
    65: (49, 192, 1 << 19, (Q - 1) // 32, 6, 5, 4, 196, 55),
    87: (60, 256, 1 << 19, (Q - 1) // 32, 8, 7, 2, 120, 75),
}


def bitrev8(i):
    return int(f"{i:08b}"[::-1], 2)


ZETAS = [pow(ZETA, bitrev8(m), Q) for m in range(256)]
INV256 = pow(256, -1, Q)  # 8347681


def H(data, n):
    return sha3.shake256(data, n)


def ntt(w):
    w = list(w)
    m, ln = 0, 128
    while ln >= 1:
        for start in range(0, N, 2 * ln):
            m += 1
            z = ZETAS[m]
            for j in range(start, start + ln):
                t = z * w[j + ln] % Q
                w[j + ln] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
        ln //= 2
    return w


def intt(w):
    w = list(w)
    m, ln = 256, 1
    while ln < N:
        for start in range(0, N, 2 * ln):
            m -= 1
            z = -ZETAS[m]
            for j in range(start, start + ln):
                t = w[j]
                w[j] = (t + w[j + ln]) % Q
                w[j + ln] = z * (t - w[j + ln]) % Q
        ln *= 2
    return [x * INV256 % Q for x in w]


def pmul(a, b):
    return [x * y % Q for x, y in zip(a, b)]


def padd(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def psub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


def mod_pm(r, alpha):
    """Centred representative in (-alpha/2, alpha/2]."""
    r %= alpha
    return r - alpha if r > alpha // 2 else r


def inf_norm(vec):
    return max(abs(mod_pm(x, Q)) for p in vec for x in p)


# --- Encodings (FIPS 204 §7.1) -------------------------------------------------


def simple_bit_pack(w, b):
    bl = b.bit_length()
    v = 0
    for i, x in enumerate(w):
        v |= x << (bl * i)
    return v.to_bytes(32 * bl, "little")


def simple_bit_unpack(v, b):
    bl = b.bit_length()
    x = int.from_bytes(v, "little")
    return [(x >> (bl * i)) & ((1 << bl) - 1) for i in range(N)]


def bit_pack(w, a, b):
    bl = (a + b).bit_length()
    v = 0
    for i, x in enumerate(w):
        v |= ((b - mod_pm(x, Q)) % (1 << bl)) << (bl * i)
    return v.to_bytes(32 * bl, "little")


def bit_unpack(v, a, b):
    bl = (a + b).bit_length()
    x = int.from_bytes(v, "little")
    return [(b - ((x >> (bl * i)) & ((1 << bl) - 1))) % Q for i in range(N)]


def hint_bit_pack(h, omega, k):
    y = bytearray(omega + k)
    index = 0
    for i in range(k):
        for j in range(N):
            if h[i][j]:
                y[index] = j
                index += 1
        y[omega + i] = index
    return bytes(y)


def hint_bit_unpack(y, omega, k):
    h = [[0] * N for _ in range(k)]
    index = 0
    for i in range(k):
        if y[omega + i] < index or y[omega + i] > omega:
            return None
        first = index
        while index < y[omega + i]:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    if any(y[i] for i in range(index, omega)):
        return None
    return h


# --- Sampling (FIPS 204 §7.3) --------------------------------------------------


def rej_ntt_poly(seed):
    xof = sha3.Xof(168, seed)
    a = []
    while len(a) < N:
        b = xof.read(3)
        z = ((b[2] & 0x7F) << 16) | (b[1] << 8) | b[0]
        if z < Q:
            a.append(z)
    return a


def _half_byte(b, eta):
    if eta == 2 and b < 15:
        return 2 - (b % 5)
    if eta == 4 and b < 9:
        return 4 - b
    return None


def rej_bounded_poly(seed, eta):
    xof = sha3.Xof(136, seed)
    a = []
    while len(a) < N:
        z = xof.read(1)[0]
        for v in (_half_byte(z & 15, eta), _half_byte(z >> 4, eta)):
            if v is not None and len(a) < N:
                a.append(v % Q)
    return a


def expand_a(rho, k, l):
    return [[rej_ntt_poly(rho + bytes([s, r])) for s in range(l)] for r in range(k)]


def expand_s(rho, k, l, eta):
    s1 = [rej_bounded_poly(rho + r.to_bytes(2, "little"), eta) for r in range(l)]
    s2 = [rej_bounded_poly(rho + (r + l).to_bytes(2, "little"), eta) for r in range(k)]
    return s1, s2


def expand_mask(rho, mu, gamma1, l):
    c = 1 + (gamma1 - 1).bit_length()
    return [bit_unpack(H(rho + (mu + r).to_bytes(2, "little"), 32 * c), gamma1 - 1, gamma1) for r in range(l)]


def sample_in_ball(seed, tau):
    xof = sha3.Xof(136, seed)
    hbits = int.from_bytes(xof.read(8), "little")
    c = [0] * N
    for i in range(N - tau, N):
        j = xof.read(1)[0]
        while j > i:
            j = xof.read(1)[0]
        c[i] = c[j]
        c[j] = (1 - 2 * ((hbits >> (i + tau - N)) & 1)) % Q
    return c


# --- Rounding (FIPS 204 §7.4) --------------------------------------------------


def power2round(r):
    rp = r % Q
    r0 = mod_pm(rp, 1 << D)
    return (rp - r0) >> D, r0


def decompose(r, gamma2):
    rp = r % Q
    r0 = mod_pm(rp, 2 * gamma2)
    if rp - r0 == Q - 1:
        return 0, r0 - 1
    return (rp - r0) // (2 * gamma2), r0


def high_bits(r, gamma2):
    return decompose(r, gamma2)[0]


def low_bits(r, gamma2):
    return decompose(r, gamma2)[1]


def make_hint(z, r, gamma2):
    return int(high_bits(r, gamma2) != high_bits(r + z, gamma2))


def use_hint(h, r, gamma2):
    m = (Q - 1) // (2 * gamma2)
    r1, r0 = decompose(r, gamma2)
    if h and r0 > 0:
        return (r1 + 1) % m
    if h and r0 <= 0:
        return (r1 - 1) % m
    return r1


# --- Key generation, signing, verification -------------------------------------


def _mat_vec(A, v_hat):
    out = []
    for row in A:
        acc = [0] * N
        for a, v in zip(row, v_hat):
            acc = padd(acc, pmul(a, v))
        out.append(acc)
    return out


def _w1_encode(w1, gamma2):
    b = (Q - 1) // (2 * gamma2) - 1
    return b"".join(simple_bit_pack(p, b) for p in w1)


def keygen(level, xi):
    """ML-DSA.KeyGen_internal (algorithm 6): (pk, sk)."""
    tau, lam, g1, g2, k, l, eta, beta, omega = PARAMS[level]
    e = H(xi + bytes([k, l]), 128)
    rho, rho1, K = e[:32], e[32:96], e[96:]
    A = expand_a(rho, k, l)
    s1, s2 = expand_s(rho1, k, l, eta)
    t = [padd(intt(p), s) for p, s in zip(_mat_vec(A, [ntt(s) for s in s1]), s2)]
    t1 = [[power2round(x)[0] for x in p] for p in t]
    t0 = [[power2round(x)[1] % Q for x in p] for p in t]
    pk = rho + b"".join(simple_bit_pack(p, (1 << ((Q - 1).bit_length() - D)) - 1) for p in t1)
    tr = H(pk, 64)
    sk = rho + K + tr
    sk += b"".join(bit_pack(p, eta, eta) for p in s1)
    sk += b"".join(bit_pack(p, eta, eta) for p in s2)
    sk += b"".join(bit_pack(p, (1 << (D - 1)) - 1, 1 << (D - 1)) for p in t0)
    return pk, sk


def _sk_decode(sk, level):
    tau, lam, g1, g2, k, l, eta, beta, omega = PARAMS[level]
    rho, K, tr = sk[:32], sk[32:64], sk[64:128]
    off = 128
    eb = 32 * (2 * eta).bit_length()
    s1 = [bit_unpack(sk[off + eb * i : off + eb * (i + 1)], eta, eta) for i in range(l)]
    off += eb * l
    s2 = [bit_unpack(sk[off + eb * i : off + eb * (i + 1)], eta, eta) for i in range(k)]
    off += eb * k
    t0 = [bit_unpack(sk[off + 32 * D * i : off + 32 * D * (i + 1)], (1 << (D - 1)) - 1, 1 << (D - 1)) for i in range(k)]
    return rho, K, tr, s1, s2, t0


def m_prime(msg, ctx):
    assert len(ctx) <= 255
    return bytes([0, len(ctx)]) + ctx + msg


def sign_internal(level, sk, mp, rnd):
    """ML-DSA.Sign_internal (algorithm 7)."""
    tau, lam, g1, g2, k, l, eta, beta, omega = PARAMS[level]
    rho, K, tr, s1, s2, t0 = _sk_decode(sk, level)
    s1h, s2h, t0h = [ntt(p) for p in s1], [ntt(p) for p in s2], [ntt(p) for p in t0]
    A = expand_a(rho, k, l)
    mu = H(tr + mp, 64)
    rho2 = H(K + rnd + mu, 64)
    kappa = 0
    while True:
        y = expand_mask(rho2, kappa, g1, l)
        kappa += l
        w = [intt(p) for p in _mat_vec(A, [ntt(p) for p in y])]
        w1 = [[high_bits(x, g2) for x in p] for p in w]
        ctil = H(mu + _w1_encode(w1, g2), lam // 4)
        ch = ntt(sample_in_ball(ctil, tau))
        cs1 = [intt(pmul(ch, p)) for p in s1h]
        cs2 = [intt(pmul(ch, p)) for p in s2h]
        z = [padd(a, b) for a, b in zip(y, cs1)]
        r = [psub(a, b) for a, b in zip(w, cs2)]
        r0 = [[low_bits(x, g2) for x in p] for p in r]
        if inf_norm(z) >= g1 - beta or max(abs(x) for p in r0 for x in p) >= g2 - beta:
            continue
        ct0 = [intt(pmul(ch, p)) for p in t0h]
        hint = [
            [make_hint((-c) % Q, (a + c) % Q, g2) for c, a in zip(cp, rp)]
            for cp, rp in zip(ct0, r)
        ]
        if inf_norm(ct0) >= g2 or sum(map(sum, hint)) > omega:
            continue
        sig = ctil + b"".join(bit_pack(p, g1 - 1, g1) for p in z)
        return sig + hint_bit_pack(hint, omega, k)


def sign(level, sk, msg, ctx=b"", rnd=b"\x00" * 32):
    """ML-DSA.Sign (algorithm 2) with a given rnd (all-zero = deterministic)."""
    return sign_internal(level, sk, m_prime(msg, ctx), rnd)


def verify(level, pk, msg, sig, ctx=b""):
    """ML-DSA.Verify (algorithm 3 / 8)."""
    tau, lam, g1, g2, k, l, eta, beta, omega = PARAMS[level]
    if len(ctx) > 255:
        return False
    zb = 32 * (1 + (g1 - 1).bit_length())
    if len(pk) != 32 + 320 * k or len(sig) != lam // 4 + l * zb + omega + k:
        return False
    rho = pk[:32]
    t1 = [simple_bit_unpack(pk[32 + 320 * i : 32 + 320 * (i + 1)], 1023) for i in range(k)]
    ctil = sig[: lam // 4]
    z = [bit_unpack(sig[lam // 4 + zb * i : lam // 4 + zb * (i + 1)], g1 - 1, g1) for i in range(l)]
    hint = hint_bit_unpack(sig[lam // 4 + zb * l :], omega, k)
    if hint is None:
        return False
    A = expand_a(rho, k, l)
    tr = H(pk, 64)
    mu = H(tr + m_prime(msg, ctx), 64)
    ch = ntt(sample_in_ball(ctil, tau))
    az = _mat_vec(A, [ntt(p) for p in z])
    t1h = [ntt([(x << D) % Q for x in p]) for p in t1]
    wa = [intt(psub(a, pmul(ch, t))) for a, t in zip(az, t1h)]
    w1 = [[use_hint(hb, x, g2) for hb, x in zip(hp, p)] for hp, p in zip(hint, wa)]
    return inf_norm(z) < g1 - beta and H(mu + _w1_encode(w1, g2), lam // 4) == ctil
