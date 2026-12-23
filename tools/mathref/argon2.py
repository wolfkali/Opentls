"""Argon2d, Argon2i, Argon2id (RFC 9106), versions 0x10 and 0x13.

Written from RFC 9106 directly: H is BLAKE2b (`hashlib.blake2b`, the only
part taken from the standard library), the variable-length hash H' (§3.3),
the compression function G with the BlaMka permutation P (§3.5, §3.6), the
memory filling, the data-dependent and data-independent indexing (§3.4) and
the finalisation are implemented here. Blocks are lists of 128 64-bit words while computed and are stored packed
(1 KiB each, so that the 64 MiB and 128 MiB settings fit in memory).
Lanes are computed one after the other inside each slice (the result does
not depend on the order, since a slice never references the current slice
of another lane).
"""

import hashlib
import struct

ARGON2D, ARGON2I, ARGON2ID = 0, 1, 2
VARIANTS = {"d": ARGON2D, "i": ARGON2I, "id": ARGON2ID}

M64 = (1 << 64) - 1
M32 = (1 << 32) - 1
SYNC_POINTS = 4  # slices per pass
QWORDS = 128  # 64-bit words per 1 KiB block


def _le32(n):
    return n.to_bytes(4, "little")


def _h(data, n):
    """H^n: BLAKE2b with an n-byte digest (1 <= n <= 64)."""
    return hashlib.blake2b(data, digest_size=n).digest()


def h_prime(data, t):
    """H'^T (RFC 9106 §3.3): variable-length hash built from H."""
    if t <= 64:
        return _h(_le32(t) + data, t)
    r = -(-t // 32) - 2
    v = _h(_le32(t) + data, 64)
    out = bytearray(v[:32])
    for _ in range(2, r + 1):
        v = _h(v, 64)
        out += v[:32]
    out += _h(v, t - 32 * r)
    return bytes(out)


def _gb(a, b, c, d):
    """G_B (RFC 9106 §3.6) on four words, BlaMka multiplications."""
    a = (a + b + 2 * (a & M32) * (b & M32)) & M64
    d ^= a
    d = (d >> 32) | ((d << 32) & M64)
    c = (c + d + 2 * (c & M32) * (d & M32)) & M64
    b ^= c
    b = (b >> 24) | ((b << 40) & M64)
    a = (a + b + 2 * (a & M32) * (b & M32)) & M64
    d ^= a
    d = (d >> 16) | ((d << 48) & M64)
    c = (c + d + 2 * (c & M32) * (d & M32)) & M64
    b ^= c
    b = (b >> 63) | ((b << 1) & M64)
    return a, b, c, d


def _p(v):
    """Permutation P (RFC 9106 §3.6) of 16 words (in place)."""
    v[0], v[4], v[8], v[12] = _gb(v[0], v[4], v[8], v[12])
    v[1], v[5], v[9], v[13] = _gb(v[1], v[5], v[9], v[13])
    v[2], v[6], v[10], v[14] = _gb(v[2], v[6], v[10], v[14])
    v[3], v[7], v[11], v[15] = _gb(v[3], v[7], v[11], v[15])
    v[0], v[5], v[10], v[15] = _gb(v[0], v[5], v[10], v[15])
    v[1], v[6], v[11], v[12] = _gb(v[1], v[6], v[11], v[12])
    v[2], v[7], v[8], v[13] = _gb(v[2], v[7], v[8], v[13])
    v[3], v[4], v[9], v[14] = _gb(v[3], v[4], v[9], v[14])


# The 1024-byte block as an 8 x 8 matrix of 16-byte registers (2 words
# each): row i = words 16i .. 16i+15; column i = registers (r, i) of every
# row r, i.e. words 16r + 2i and 16r + 2i + 1.
_ROWS = [list(range(16 * i, 16 * i + 16)) for i in range(8)]
_COLS = [[16 * r + 2 * i + k for r in range(8) for k in (0, 1)] for i in range(8)]


def compress(x, y):
    """G(X, Y) (RFC 9106 §3.5): R = X xor Y, P on the rows then on the
    columns gives Z, the result is Z xor R."""
    r = [a ^ b for a, b in zip(x, y)]
    q = list(r)
    for idx in _ROWS + _COLS:
        v = [q[k] for k in idx]
        _p(v)
        for k, w in zip(idx, v):
            q[k] = w
    return [a ^ b for a, b in zip(q, r)]


_BLOCK = struct.Struct("<128Q")  # a block as 128 little-endian words


def _block_from_bytes(b):
    return list(_BLOCK.unpack(b))


def _block_to_bytes(w):
    return _BLOCK.pack(*w)


ZERO = [0] * QWORDS


def argon2(variant, password, salt, t, m, p, tag_len, secret=b"", ad=b"", version=0x13):
    """Argon2 tag (RFC 9106 §3.2). `m` in KiB, `t` passes, `p` lanes."""
    assert 1 <= p <= 0xFFFFFF and m >= 8 * p and t >= 1 and tag_len >= 4
    assert version in (0x10, 0x13) and variant in (ARGON2D, ARGON2I, ARGON2ID)
    h0 = _h(
        b"".join(_le32(n) for n in (p, tag_len, m, t, version, variant))
        + _le32(len(password)) + password
        + _le32(len(salt)) + salt
        + _le32(len(secret)) + secret
        + _le32(len(ad)) + ad,
        64,
    )
    m2 = 4 * p * (m // (4 * p))  # m' blocks
    q = m2 // p  # lane length (columns)
    seg = q // SYNC_POINTS
    mem = [[None] * q for _ in range(p)]
    for i in range(p):
        mem[i][0] = h_prime(h0 + _le32(0) + _le32(i), 1024)
        mem[i][1] = h_prime(h0 + _le32(1) + _le32(i), 1024)

    for r in range(t):
        for sl in range(SYNC_POINTS):
            independent = variant == ARGON2I or (variant == ARGON2ID and r == 0 and sl < 2)
            for lane in range(p):
                row = mem[lane]
                addresses = None
                prev = None  # unpacked previous block
                for idx in range(seg):
                    j = sl * seg + idx
                    if r == 0 and j < 2:
                        continue
                    if independent:
                        # §3.4.1.2: address block number idx // 128, counter + 1.
                        if addresses is None or idx % QWORDS == 0:
                            z = [r, lane, sl, m2, t, variant, idx // QWORDS + 1] + [0] * (QWORDS - 7)
                            addresses = compress(ZERO, compress(ZERO, z))
                        rnd = addresses[idx % QWORDS]
                    if prev is None:
                        prev = _block_from_bytes(row[(j - 1) % q])
                    if not independent:
                        rnd = prev[0]  # first word of the previous block
                    j1, j2 = rnd & M32, rnd >> 32
                    # §3.4.2: reference lane, then reference set W.
                    ref_lane = lane if (r == 0 and sl == 0) else j2 % p
                    same = ref_lane == lane
                    if r == 0:
                        size = j - 1 if same else sl * seg - (1 if idx == 0 else 0)
                        start = 0
                    else:
                        size = q - seg + idx - 1 if same else q - seg - (1 if idx == 0 else 0)
                        start = 0 if sl == SYNC_POINTS - 1 else (sl + 1) * seg
                    x = (j1 * j1) >> 32
                    y = (size * x) >> 32
                    zz = size - 1 - y
                    ref = _block_from_bytes(mem[ref_lane][(start + zz) % q])
                    new = compress(prev, ref)
                    if r > 0 and version == 0x13:
                        new = [a ^ b for a, b in zip(new, _block_from_bytes(row[j]))]
                    row[j] = _block_to_bytes(new)
                    prev = new
    c = _block_from_bytes(mem[0][q - 1])
    for lane in range(1, p):
        c = [a ^ b for a, b in zip(c, _block_from_bytes(mem[lane][q - 1]))]
    return h_prime(_block_to_bytes(c), tag_len)


def argon2id(password, salt, t, m, p, tag_len, secret=b"", ad=b""):
    return argon2(ARGON2ID, password, salt, t, m, p, tag_len, secret, ad)
