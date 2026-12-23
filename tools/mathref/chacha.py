"""ChaCha20, Poly1305 and the ChaCha20-Poly1305 AEAD (RFC 8439)."""

M32 = 0xFFFFFFFF
P1305 = (1 << 130) - 5


def _rotl(v, n):
    return ((v << n) | (v >> (32 - n))) & M32


def _qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & M32
    s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & M32
    s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & M32
    s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & M32
    s[b] = _rotl(s[b] ^ s[c], 7)


def block(key, counter, nonce):
    """RFC 8439 §2.3."""
    st = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    st += [int.from_bytes(key[i : i + 4], "little") for i in range(0, 32, 4)]
    st += [counter & M32] + [int.from_bytes(nonce[i : i + 4], "little") for i in range(0, 12, 4)]
    w = list(st)
    for _ in range(10):
        _qr(w, 0, 4, 8, 12)
        _qr(w, 1, 5, 9, 13)
        _qr(w, 2, 6, 10, 14)
        _qr(w, 3, 7, 11, 15)
        _qr(w, 0, 5, 10, 15)
        _qr(w, 1, 6, 11, 12)
        _qr(w, 2, 7, 8, 13)
        _qr(w, 3, 4, 9, 14)
    return b"".join(((x + y) & M32).to_bytes(4, "little") for x, y in zip(w, st))


def chacha20(key, counter, nonce, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = block(key, counter + i // 64, nonce)
        out += bytes(a ^ b for a, b in zip(data[i : i + 64], ks))
    return bytes(out)


def poly1305(key, msg):
    """RFC 8439 §2.5."""
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    acc = 0
    for i in range(0, len(msg), 16):
        n = int.from_bytes(msg[i : i + 16] + b"\x01", "little")
        acc = (acc + n) * r % P1305
    return ((acc + s) % (1 << 128)).to_bytes(16, "little")


def _pad16(b):
    return b + b"\x00" * ((-len(b)) % 16)


def _tag(key, nonce, aad, ct):
    otk = block(key, 0, nonce)[:32]
    data = _pad16(aad) + _pad16(ct) + len(aad).to_bytes(8, "little") + len(ct).to_bytes(8, "little")
    return poly1305(otk, data)


def seal(key, nonce, aad, pt):
    ct = chacha20(key, 1, nonce, pt)
    return ct, _tag(key, nonce, aad, ct)


def open_(key, nonce, aad, ct, tag):
    if _tag(key, nonce, aad, ct) != tag:
        return None
    return chacha20(key, 1, nonce, ct)
