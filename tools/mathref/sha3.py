"""Keccak-f[1600], SHA3-256/384/512 and SHAKE128/256 from FIPS 202.

Round constants come from the LFSR rc(t) of FIPS 202 §3.2.5 (algorithm 5,
polynomial x^8 + x^6 + x^5 + x^4 + 1) and the rho offsets from the walk of
§3.2.2 (algorithm 2); nothing is typed in.
"""


def rc_bit(t):
    """FIPS 202 algorithm 5."""
    if t % 255 == 0:
        return 1
    r = [1, 0, 0, 0, 0, 0, 0, 0]
    for _ in range(t % 255):
        r = [0] + r
        r[0] ^= r[8]
        r[4] ^= r[8]
        r[5] ^= r[8]
        r[6] ^= r[8]
        r = r[:8]
    return r[0]


def round_constant(ir):
    """FIPS 202 algorithm 6, step 3: RC[2^j - 1] = rc(j + 7 ir)."""
    rc = 0
    for j in range(7):
        rc |= rc_bit(j + 7 * ir) << ((1 << j) - 1)
    return rc


RC = [round_constant(i) for i in range(24)]


def _rho_offsets():
    off = [[0] * 5 for _ in range(5)]
    x, y = 1, 0
    for t in range(24):
        off[x][y] = ((t + 1) * (t + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5
    return off


RHO = _rho_offsets()
M64 = (1 << 64) - 1


def _rotl(v, n):
    return ((v << n) | (v >> (64 - n))) & M64 if n else v


def keccak_f(lanes):
    """Keccak-f[1600] on 25 lanes, lane (x, y) at index x + 5y (FIPS 202 §3.1.2)."""
    a = [[lanes[x + 5 * y] for y in range(5)] for x in range(5)]
    for ir in range(24):
        # theta
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        # rho + pi: A'[x, y] = A[(x + 3y) mod 5, x] rotated by its rho offset
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                sx, sy = (x + 3 * y) % 5, x
                b[x][y] = _rotl(a[sx][sy], RHO[sx][sy])
        # chi
        a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        # iota
        a[0][0] ^= RC[ir]
    return [a[i % 5][i // 5] for i in range(25)]


def sponge(rate, msg, suffix, out_len):
    """Keccak[c] sponge with byte-aligned domain suffix (pad10*1, FIPS 202 §5.1)."""
    p = bytearray(msg) + bytes([suffix])
    p += b"\x00" * ((-len(p)) % rate)
    p[-1] |= 0x80
    st = [0] * 25
    for i in range(0, len(p), rate):
        blk = p[i : i + rate]
        for j in range(rate // 8):
            st[j] ^= int.from_bytes(blk[8 * j : 8 * j + 8], "little")
        st = keccak_f(st)
    out = bytearray()
    while True:
        out += b"".join(w.to_bytes(8, "little") for w in st[: rate // 8])
        if len(out) >= out_len:
            return bytes(out[:out_len])
        st = keccak_f(st)


def sha3_256(m):
    return sponge(136, m, 0x06, 32)


def sha3_384(m):
    return sponge(104, m, 0x06, 48)


def sha3_512(m):
    return sponge(72, m, 0x06, 64)


def shake128(m, n):
    return sponge(168, m, 0x1F, n)


def shake256(m, n):
    return sponge(136, m, 0x1F, n)


class Xof:
    """Incremental SHAKE squeeze (absorb once, read in pieces), for ML-KEM / ML-DSA sampling."""

    def __init__(self, rate, msg):
        p = bytearray(msg) + b"\x1f"
        p += b"\x00" * ((-len(p)) % rate)
        p[-1] |= 0x80
        st = [0] * 25
        for i in range(0, len(p), rate):
            for j in range(rate // 8):
                st[j] ^= int.from_bytes(p[i + 8 * j : i + 8 * j + 8], "little")
            st = keccak_f(st)
        self.rate, self.st, self.buf = rate, st, b""

    def read(self, n):
        while len(self.buf) < n:
            self.buf += b"".join(w.to_bytes(8, "little") for w in self.st[: self.rate // 8])
            self.st = keccak_f(self.st)
        out, self.buf = self.buf[:n], self.buf[n:]
        return out
